/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.tomcat.util.net.quic.openssl;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Consumer;
import java.util.function.Predicate;

import org.apache.juli.logging.Log;
import org.apache.juli.logging.LogFactory;
import org.apache.tomcat.util.ExceptionUtils;
import org.apache.tomcat.util.res.StringManager;

/**
 * Manages a dynamic set of {@link QuicPollItem} instances for use with
 * {@code SSL_poll()}. The poll set grows and shrinks as connections and
 * streams are added and removed.
 * <p>
 * This class maintains two representations of each poll item:
 * <ul>
 * <li>A Java {@link QuicPollItem} object tracked in a concurrent map keyed
 *     by the SSL pointer address</li>
 * <li>An {@code SSL_POLL_ITEM} struct in a contiguous native array passed
 *     to {@code SSL_poll()}</li>
 * </ul>
 * Each member records a membership slot while it is in the set. The poll
 * loop materialises the current ready subset into the native array via
 * {@link #writePollItems()}, rewriting every selected slot's struct (including
 * revents) on each pass; {@code SSL_poll()} therefore never sees the full
 * membership array, only the subset. Removal is amortized O(1): swap-remove
 * is O(1), with an occasional O(capacity) shrink resize when the set falls to
 * a quarter of its capacity. Add is amortized O(1): capacity doubles on growth
 * and halves when the set falls to a quarter of its capacity, with the native
 * array, slots array and poll-subset array reallocated together (the subset is
 * sized {@code max(newCapacity, pollCount)} so a shrink during event dispatch
 * cannot lose subset entries).
 * <p>
 * The native array is kept on a dedicated {@link Arena} per generation:
 * when the set is resized (growth or shrink) the array is allocated on a fresh
 * arena and the previous arena is closed, so no superseded array is retained. An item owns no native struct of its own: the poll loop's compact
 * subset is materialised into this array by {@link #writePollItems()} at the
 * start of every poll pass.
 * <p>
 * Per SSL_poll(3) (OpenSSL 3.5+), SSL_poll() initialises the revents of all
 * items in the input array upon returning, so no other per-iteration
 * maintenance of the array is required. After {@code SSL_poll()} returns,
 * revents are read back from the compact subset slots via
 * {@link #syncPollRevents()}.
 * <p>
 * While the poll loop runs, membership/poll-subset/want-events state is owned
 * by the QUIC poll thread (worker mutations hop to it via the mailbox).
 * Before the poll thread starts ({@code bind()} adds the listener item) and
 * after the poll thread has been joined/stopped (stop-thread drained poll
 * tasks, shutdown drain, {@code pollSet.clear()}/{@code closeAllStreams()},
 * and {@code unbind()} bind-resource release), the bind/stop/unbind thread
 * accesses the same state sequentially on a single thread. There is no
 * concurrent access, so the mutation entry points perform no locking of their
 * own; the lookup map is a ConcurrentHashMap purely as a defensive measure.
 */
public class QuicPollSet {

    private static final Log log = LogFactory.getLog(QuicPollSet.class);
    private static final StringManager sm = StringManager.getManager(QuicPollSet.class);

    private static final int INITIAL_CAPACITY = 64;

    private static final long STRIDE = QuicPoll.stride();
    private static final QuicPlatformSupport.Abi ABI =
            QuicPlatformSupport.get().abi();

    /**
     * Debug-only confinement check applied to the mutating entry points
     * ({@link #add(QuicPollItem)}, {@link #remove(long)} and
     * {@link #clear()}). The endpoint supplies its assertNativeAccess()
     * checker; every constructor requires a non-null checker, so the class is
     * not usable without one.
     */
    private final Consumer<String> confinementCheck;

    /**
     * Arena holding the current native poll array. Replaced (and the
     * previous arena closed) whenever the array is resized, including on
     * growth and on the shrink path.
     */
    private Arena arrayArena;

    /**
     * Native array of SSL_POLL_ITEM structs.
     */
    private MemorySegment nativeArray;

    /**
     * Current allocated capacity of the native array.
     */
    private int capacity;

    /**
     * Current number of active items. Active items always occupy slots
     * 0 to count-1.
     */
    private int count;

    /**
     * Set by {@link #close()}. Every entry point that touches the native array
     * fails fast after this point instead of relying on the caller contract:
     * an arena access after close would throw an unspecified
     * {@code IllegalStateException}, or worse, use freed native memory if the
     * arena memory were reused.
     */
    private volatile boolean closed;

    /**
     * Set when the membership or order of the poll set changed since the last
     * {@link #consumeChanged()} call. The poll loop uses this one-shot flag to
     * force an engine tick and an {@code SSL_poll()} pass, because a slot
     * added by a handler after the previous poll may already be readable and
     * the normal tick-skip shortcut would not otherwise test it.
     */
    private boolean changed;

    /**
     * Map from SSL pointer address to QuicPollItem for O(1) lookup.
     */
    private final ConcurrentHashMap<Long, QuicPollItem> items = new ConcurrentHashMap<>();

    /**
     * Optional callback invoked with the stale item evicted when a different
     * item is registered for the same SSL address. The owning endpoint uses it
     * to remove the item from its own stream-item/linger bookkeeping, which is
     * otherwise left retaining a disposed item. Poll-thread only; may be
     * {@code null} for standalone/test sets.
     */
    private volatile Consumer<QuicPollItem> evictedItemListener;

    /**
     * Optional predicate that reports whether an existing item still belongs
     * to a live object. When a different item is added for the same SSL
     * address, a live existing item is retained and the new item is rejected
     * instead of evicting the healthy registration. Poll-thread only; may be
     * {@code null} for standalone/test sets.
     */
    private volatile Predicate<QuicPollItem> liveItemTest;

    /**
     * Active items by slot. While the set has count members,
     * slots[0..count-1] are the current members; the remaining slots are
     * unused.
     */
    private QuicPollItem[] slots;

    /**
     * Items selected for the current poll pass. This is a compact subset of
     * the set and is rewritten into the beginning of the native array before
     * each {@code SSL_poll()} call. Owned by the poll thread while the loop
     * runs; after the poll thread has joined/stopped the stop/lifecycle thread
     * accesses it sequentially during clear()/resize(), never concurrently.
     */
    private QuicPollItem[] pollItems;

    /**
     * Number of items selected for the current poll pass.
     */
    private int pollCount;

    /**
     * Arena for the result_count value passed to SSL_poll.
     */
    private final Arena resultCountArena;

    /**
     * Segment that holds the result_count value for SSL_poll.
     */
    private final MemorySegment resultCountSegment;


    /**
     * Creates the poll set with a confinement check applied to the membership
     * mutators {@link #add(QuicPollItem)}, {@link #remove(long)} and
     * {@link #clear()} under {@code -ea}. The endpoint supplies its
     * {@code assertNativeAccess()} checker; poll-subset mutators such as
     * {@link #beginPoll()} and {@link #addPollItem(QuicPollItem)} are
     * poll-thread-only by caller contract and do not invoke the checker.
     *
     * @param confinementCheck The confinement check, called with the
     *                         operation name
     */
    public QuicPollSet(Consumer<String> confinementCheck) {
        this.confinementCheck = java.util.Objects.requireNonNull(
                confinementCheck, "confinementCheck");
        this.capacity = INITIAL_CAPACITY;
        this.count = 0;
        Arena arrayArenaLocal = Arena.ofShared();
        Arena resultCountArenaLocal = null;
        MemorySegment nativeArrayLocal = null;
        MemorySegment resultCountSegmentLocal = null;
        try {
            nativeArrayLocal = arrayArenaLocal.allocate(STRIDE * capacity);
            slots = new QuicPollItem[capacity];
            pollItems = new QuicPollItem[capacity];
            resultCountArenaLocal = Arena.ofShared();
            resultCountSegmentLocal = resultCountArenaLocal.allocate(ABI.sizeT());
        } catch (RuntimeException | Error e) {
            // An allocation failure after the shared arenas were created must
            // not leak the native memory they own. Close every arena that was
            // successfully created before rethrowing.
            closeQuietly(resultCountArenaLocal);
            closeQuietly(arrayArenaLocal);
            throw e;
        }
        this.arrayArena = arrayArenaLocal;
        this.nativeArray = nativeArrayLocal;
        this.resultCountArena = resultCountArenaLocal;
        this.resultCountSegment = resultCountSegmentLocal;
    }


    /**
     * Sets the callback invoked with a stale item when it is evicted by a
     * duplicate-address add. The callback is invoked only on the poll thread;
     * this setter is called once during bind(), before the poll thread starts.
     *
     * @param evictedItemListener The callback, or {@code null}
     */
    void setEvictedItemListener(Consumer<QuicPollItem> evictedItemListener) {
        this.evictedItemListener = evictedItemListener;
    }


    /**
     * Sets the test used to decide whether a duplicate-address add should
     * keep an existing live item instead of evicting it. The test is invoked
     * only on the poll thread; this setter is called once during bind(),
     * before the poll thread starts.
     *
     * @param liveItemTest The test, or {@code null}
     */
    void setLiveItemTest(Predicate<QuicPollItem> liveItemTest) {
        this.liveItemTest = liveItemTest;
    }


    /**
     * Returns a stable, non-native-address identifier for a poll item for
     * diagnostics. Connection items use the opaque connection identifier,
     * stream items use the stream ID, a null application data value means the
     * listener ("listener"), and any other item falls back to the identity
     * hash of its SSL segment.
     *
     * @param item The poll item
     *
     * @return The opaque item identifier
     */
    private static String pollItemId(QuicPollItem item) {
        Object data = item.getAppData();
        if (data instanceof QuicConnectionWrapper conn) {
            return conn.getConnectionId();
        }
        if (data instanceof QuicStreamWrapper stream) {
            return Long.toHexString(stream.getStreamId());
        }
        if (data == null) {
            return "listener";
        }
        return Integer.toHexString(System.identityHashCode(item.getSsl()));
    }


    /**
     * Closes an arena while constructing or resizing, ignoring a close
     * failure: the original allocation error is the one that must propagate.
     *
     * @param arena The arena to close (may be {@code null})
     */
    private static void closeQuietly(Arena arena) {
        if (arena != null) {
            try {
                arena.close();
            } catch (Throwable t) {
                ExceptionUtils.handleThrowable(t);
                // Ignore - the allocation failure is the reportable error
            }
        }
    }


    /**
     * Adds a poll item to the set.
     * <p>
     * A different item already registered for the same {@code SSL*} address
     * is handled by {@link #handleDuplicateAdd(QuicPollItem, QuicPollItem)}.
     * If the existing item belongs to a live object, the existing registration
     * is retained and the new item is disposed: two live SSL objects cannot
     * share an address, so the duplicate is an erroneous registration and
     * evicting the healthy item would stop polling a live object. If the
     * existing item is stale (its SSL was released or its wrapper is gone),
     * the stale item is evicted and the new item is disposed. Callers must not
     * continue registering wrappers/streams around an item that was not
     * accepted: such objects would exist in the Java bookkeeping but never be
     * polled.
     *
     * @param item The poll item to add
     *
     * @return {@code true} if the item is now in the set (including the same
     *         item already being present), {@code false} if the item was
     *         disposed or another item already owns its SSL address
     */
    public boolean add(QuicPollItem item) {
        confinementCheck.accept("QuicPollSet.add");
        checkOpen();
        if (item == null || item.isDisposed()) {
            return false;
        }
        long key = item.getSsl().address();
        QuicPollItem previous = items.get(key);
        if (previous != null) {
            return handleDuplicateAdd(item, previous);
        }
        if (count == capacity) {
            grow();
        }
        // Publish the item only after capacity growth succeeded, so an
        // allocation failure cannot leave the map referencing an item that
        // was never placed in the slots/native array.
        previous = items.putIfAbsent(key, item);
        if (previous != null) {
            return handleDuplicateAdd(item, previous);
        }
        slots[count] = item;
        item.setSlot(count);
        count++;
        changed = true;
        return true;
    }


    /**
     * Handles an address that is already tracked in the set. Re-adding the
     * same item marks the set changed so the next poll pass observes a
     * want-events update made just before the call.
     * <p>
     * A different item for the same {@code SSL*} address is handled in two
     * ways. If the existing item belongs to a live object (the live-item test
     * reports it as live), the existing registration is retained and only the
     * new item is disposed: two live SSL objects cannot share an address, so
     * the duplicate is an erroneous registration and evicting the healthy item
     * would stop polling a live object. If the existing item is stale (its SSL
     * was released or its wrapper is gone), the stale item is evicted, the
     * eviction listener is notified, and the new item is disposed; the caller
     * must abort or clean up the new object rather than continue with an
     * unregistered item.
     *
     * @param item     The item being added
     * @param previous The item already tracked for the same SSL address
     *
     * @return {@code true} if {@code item} is the already-tracked item,
     *         {@code false} if the new item was disposed, either because a
     *         live item already owns the address or because the stale item was
     *         evicted
     */
    private boolean handleDuplicateAdd(QuicPollItem item, QuicPollItem previous) {
        if (previous != item) {
            Predicate<QuicPollItem> liveTest = liveItemTest;
            if (liveTest != null && liveTest.test(previous)) {
                // The address is already owned by a live item. Two live SSL
                // objects cannot share an address, so this is a duplicate
                // registration for the same object (or an endpoint bug), not
                // address reuse. Keep the healthy existing registration and
                // reject the new item; evicting the previous item here would
                // silently stop polling a live connection or stream.
                log.warn(sm.getString("quicPollSet.duplicateAddLive",
                        pollItemId(item)));
                item.dispose();
                return false;
            }
            log.warn(sm.getString("quicPollSet.duplicateAdd",
                    pollItemId(item)));
            item.dispose();
            Consumer<QuicPollItem> listener = evictedItemListener;
            if (listener != null) {
                try {
                    listener.accept(previous);
                } catch (Throwable t) {
                    ExceptionUtils.handleThrowable(t);
                    log.warn(sm.getString("quicPollSet.evictedItemListenerError"), t);
                }
            }
            // Evict the stale item so it cannot keep polling an SSL address
            // that the new (rejected) registration attempted to use.
            remove(item.getSsl().address());
            return false;
        }
        changed = true;
        return true;
    }


    /**
     * Removes a poll item by SSL pointer address. The item owns no native
     * memory; {@link QuicPollItem#dispose()} is still called as the lifecycle
     * hook.
     *
     * @param sslAddr The SSL pointer address
     *
     * @return The removed item, or {@code null} if not found
     */
    public QuicPollItem remove(long sslAddr) {
        confinementCheck.accept("QuicPollSet.remove");
        checkOpen();
        QuicPollItem removed = items.remove(sslAddr);
        if (removed == null) {
            return null;
        }
        int slot = removed.getSlot();
        count--;
        if (slot < count) {
            QuicPollItem last = slots[count];
            slots[slot] = last;
            last.setSlot(slot);
        }
        slots[count] = null;
        removed.dispose();
        changed = true;
        if (capacity > INITIAL_CAPACITY && count <= capacity / 4) {
            shrink();
        }
        return removed;
    }


    /**
     * Returns the poll item for the given SSL pointer address.
     *
     * @param sslAddr The SSL pointer address
     *
     * @return The poll item, or {@code null} if not found
     */
    public QuicPollItem get(long sslAddr) {
        return items.get(sslAddr);
    }


    /**
     * Returns the active item in the given slot. Valid for indices 0 to
     * {@link #size()} - 1.
     *
     * @param index The slot index
     *
     * @return The item in that slot
     */
    public QuicPollItem itemAt(int index) {
        if (index < 0 || index >= count) {
            // Fail loudly: the slots array is capacity-sized and may hold
            // trailing null slots, so an out-of-range (e.g. off-by-one) index
            // would otherwise return null rather than signal the bug.
            throw new IndexOutOfBoundsException(
                    "Index " + index + " out of bounds for poll set size " + count);
        }
        return slots[index];
    }


    /**
     * Starts a new poll-subset pass. Clears the previous subset's membership
     * flags; the caller then selects items with {@link #addPollItem} and
     * writes the subset with {@link #writePollItems()}.
     */
    public void beginPoll() {
        for (int i = 0; i < pollCount; i++) {
            pollItems[i].setPollActive(false);
            // Drop the reference as well as the flag. A shrinking subset must
            // not keep removed/freed wrappers and their read buffers reachable
            // through the unused tail of the array.
            pollItems[i] = null;
        }
        pollCount = 0;
    }


    /**
     * Adds an item to the current poll subset. Duplicate additions are
     * ignored. The item must be a member of this set.
     *
     * @param item The item to poll
     */
    public void addPollItem(QuicPollItem item) {
        checkOpen();
        if (item == null || item.isDisposed() || item.isPollActive()) {
            return;
        }
        if (items.get(item.getSsl().address()) != item) {
            // The doc requires a member. Enforcing it also keeps pollCount
            // bounded by the membership capacity, so writePollItems() cannot
            // address beyond the native array.
            throw new IllegalArgumentException(
                    "Poll item is not a member of this set");
        }
        if (pollCount == pollItems.length) {
            // Unreachable defensive guard: pollCount <= count <= capacity <=
            // pollItems.length always holds, and if every member were already
            // selected each addPollItem() call would return early at the
            // isPollActive() check above. Kept as belt-and-braces for a
            // future invariant change; the grow below preserves the subset.
            // Preserve the subset that was already selected.
            QuicPollItem[] newPollItems =
                    new QuicPollItem[Math.max(pollItems.length * 2, pollCount + 1)];
            System.arraycopy(pollItems, 0, newPollItems, 0, pollCount);
            pollItems = newPollItems;
        }
        pollItems[pollCount] = item;
        pollCount++;
        item.setPollActive(true);
    }


    /**
     * Returns the number of items in the current poll subset.
     *
     * @return The poll subset size
     */
    public int getPollCount() {
        return pollCount;
    }


    /**
     * Returns an item in the current poll subset.
     *
     * @param index The poll-subset index
     * @return The item
     */
    public QuicPollItem pollItemAt(int index) {
        if (index < 0 || index >= pollCount) {
            throw new IndexOutOfBoundsException(
                    "Index " + index + " out of bounds for poll subset size " + pollCount);
        }
        return pollItems[index];
    }


    /**
     * Copies the current poll subset's structs into the beginning of the
     * native array. Every selected item is written because its slot in the
     * native array no longer matches its membership slot.
     */
    public void writePollItems() {
        checkOpen();
        for (int i = 0; i < pollCount; i++) {
            QuicPollItem item = pollItems[i];
            item.resetRevents();
            item.writeTo(nativeArray, (long) i * STRIDE);
        }
    }


    /**
     * Syncs revents for the current poll subset from the beginning of the
     * native array after {@code SSL_poll()} returns.
     */
    public void syncPollRevents() {
        checkOpen();
        long reventsOffset = QuicPoll.getReventsOffset();
        for (int i = 0; i < pollCount; i++) {
            long revents = nativeArray.get(ValueLayout.JAVA_LONG,
                    (long) i * STRIDE + reventsOffset);
            pollItems[i].setRevents(revents);
        }
    }


    /**
     * Returns the number of active poll items.
     *
     * @return The item count
     */
    public int size() {
        return count;
    }


    /**
     * Returns and clears the one-shot “membership/order changed” flag. The
     * poll loop calls this before deciding whether it may skip a tick and
     * {@code SSL_poll()} iteration.
     *
     * @return {@code true} if the set changed since the previous call
     */
    public boolean consumeChanged() {
        boolean result = changed;
        changed = false;
        return result;
    }


    /**
     * Returns the native array segment for passing to {@code SSL_poll()}.
     *
     * @return The native array
     */
    public MemorySegment getNativeArray() {
        checkOpen();
        return nativeArray;
    }


    /**
     * Returns the result count segment for {@code SSL_poll()}.
     *
     * @return The result count segment
     */
    public MemorySegment getResultCountSegment() {
        checkOpen();
        return resultCountSegment;
    }


    /**
     * Returns the number of items that had events after the last poll.
     *
     * @return The result count
     */
    public long getResultCount() {
        checkOpen();
        return ABI.getSizeT(resultCountSegment, 0);
    }


    /**
     * Resets the result count before the next poll.
     */
    public void resetResultCount() {
        checkOpen();
        ABI.setSizeT(resultCountSegment, 0, 0L);
    }


    /**
     * Removes all items from the poll set, clearing their Java state and the
     * lookup map.
     */
    public void clear() {
        confinementCheck.accept("QuicPollSet.clear");
        checkOpen();
        for (int i = 0; i < pollCount; i++) {
            pollItems[i].setPollActive(false);
            // Release the references so a stopped endpoint does not retain
            // wrappers, streams and read buffers through the poll subset array.
            pollItems[i] = null;
        }
        pollCount = 0;
        for (int i = 0; i < count; i++) {
            slots[i].dispose();
            slots[i] = null;
        }
        count = 0;
        items.clear();
        changed = true;
    }


    /**
     * Releases the native resources held by this poll set (the native array
     * and the result_count segment). Call after the last SSL_poll() and
     * after {@link #clear()}. Idempotent. Every entry point that touches the
     * native array or mutates membership fails fast after close; the
     * read-only accessors ({@link #get(long)}, {@link #size()},
     * {@link #itemAt(int)}, {@link #getPollCount()}, {@link #pollItemAt(int)})
     * and {@link #beginPoll()} operate on the (already cleared) Java-side
     * state and do not check {@code closed}.
     */
    public void close() {
        if (closed) {
            return;
        }
        closed = true;
        nativeArray = null;
        try {
            arrayArena.close();
        } catch (Throwable t) {
            ExceptionUtils.handleThrowable(t);
            if (log.isDebugEnabled()) {
                log.debug(sm.getString("quicPollSet.closeArenaError", "native array"), t);
            }
        }
        try {
            resultCountArena.close();
        } catch (Throwable t) {
            ExceptionUtils.handleThrowable(t);
            if (log.isDebugEnabled()) {
                log.debug(sm.getString("quicPollSet.closeArenaError", "result_count"), t);
            }
        }
    }


    /**
     * Rejects access after {@link #close()}.
     */
    private void checkOpen() {
        if (closed) {
            throw new IllegalStateException(sm.getString("quicPollSet.closed"));
        }
    }


    /**
     * Doubles the array capacity.
     */
    private void grow() {
        int newCapacity = capacity > Integer.MAX_VALUE / 2
                ? Integer.MAX_VALUE : capacity * 2;
        if (newCapacity > capacity) {
            resize(newCapacity);
        }
    }


    /**
     * Halves the array capacity, not below the initial capacity.
     */
    private void shrink() {
        int newCapacity = Math.max(INITIAL_CAPACITY, capacity / 2);
        if (newCapacity < capacity) {
            resize(newCapacity);
        }
    }


    /**
     * Replaces the native and Java arrays with new arrays of the given
     * capacity. The new native array starts zeroed; writePollItems() writes
     * every selected item into it at the start of the next poll pass, so no
     * per-item re-copy marker is needed. The previous array's arena is closed
     * once the new state is in place; a failed allocation leaves the old
     * generation untouched.
     */
    private void resize(int newCapacity) {
        Arena oldArena = arrayArena;
        Arena newArena = Arena.ofShared();
        MemorySegment newArray;
        QuicPollItem[] newSlots;
        QuicPollItem[] newPollItems;
        int allocItems = Math.max(newCapacity, pollCount);
        try {
            newArray = newArena.allocate(STRIDE * allocItems);
            newSlots = new QuicPollItem[newCapacity];
            // A shrink during event handling can happen while the current
            // poll subset still references more items than the new capacity.
            newPollItems = new QuicPollItem[allocItems];
        } catch (Throwable t) {
            // Do not leave the new arena open or replace the current array
            // when the allocation failed; keep the old generation intact.
            try {
                newArena.close();
            } catch (Throwable closeFailure) {
                ExceptionUtils.handleThrowable(closeFailure);
                // Ignore - the original allocation failure is more useful.
            }
            throw t;
        }
        arrayArena = newArena;
        nativeArray = newArray;
        capacity = newCapacity;
        System.arraycopy(slots, 0, newSlots, 0, count);
        System.arraycopy(pollItems, 0, newPollItems, 0, pollCount);
        slots = newSlots;
        pollItems = newPollItems;
        try {
            oldArena.close();
        } catch (Throwable t) {
            ExceptionUtils.handleThrowable(t);
            if (log.isDebugEnabled()) {
                log.debug(sm.getString("quicPollSet.resizeArenaCloseError",
                        "old native array"), t);
            }
        }
    }
}
