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
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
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
 * a quarter of its capacity. Add is amortized O(1): capacity doubles on
 * growth. The native array, slots array and poll-subset array are reallocated
 * together whenever capacity changes (the subset is sized
 * {@code max(newCapacity, pollCount)} so a shrink during event dispatch cannot
 * lose subset entries).
 * <p>
 * The native array is kept on a dedicated {@link Arena} per generation:
 * when the set is resized (growth or shrink) the array is allocated on a fresh
 * arena and the previous arena is closed, or retained for a later close retry
 * if closing it fails.
 * An item owns no native struct of its own: the poll loop's compact subset is
 * materialised into this array by {@link #writePollItems()} at the start of
 * every poll pass.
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
 * accesses the same state sequentially on a single thread. The endpoint
 * confinement contract remains necessary for mutation and native polling;
 * the shared native-poll monitor serializes subset mutation, item disposal,
 * close/resize and the native poll section, and the lookup map is a
 * ConcurrentHashMap purely as a defensive measure.
 */
public class QuicPollSet {

    private static final Log log = LogFactory.getLog(QuicPollSet.class);
    private static final StringManager sm = StringManager.getManager(QuicPollSet.class);

    private static final int INITIAL_CAPACITY = 64;

    private static final long STRIDE = QuicPoll.stride();
    private static final QuicPlatformSupport.Abi ABI =
            QuicPlatformSupport.get().abi();

    /**
     * Confinement callback applied unconditionally to membership mutators and
     * entry points that materialise or access native poll state. The endpoint
     * supplies its assertNativeAccess() checker, which now rejects invalid
     * callers explicitly in production as well as with {@code -ea}; a custom
     * callback may enforce its own policy. Every constructor requires a
     * non-null callback. The endpoint remains responsible for enforcing its
     * lifecycle policy in production.
     */
    private final Consumer<String> confinementCheck;

    /**
     * Monitor shared with the endpoint's native {@code SSL_poll()} section and
     * all poll items. It serialises membership/subset mutation, arena close and
     * item disposal against native polling.
     */
    private final Object nativePollLock;

    /**
     * Arena holding the current native poll array. Replaced whenever the array
     * is resized, including on growth and on the shrink path. The previous
     * arena is closed, or retained for retry if that close fails.
     */
    private Arena arrayArena;

    /**
     * Whether the current native array arena has been closed successfully.
     * Access is serialized by {@link #close()} and {@link #resize(int)}.
     */
    private boolean arrayArenaClosed;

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
     * Optional callback invoked with the stale item before it is evicted when
     * a different item is registered for the same SSL address. The owning
     * endpoint uses it to remove the item from its own stream-item/linger
     * bookkeeping, which is otherwise left retaining a disposed item. Poll-thread
     * only; may be {@code null} for standalone/test sets.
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
     * Highest populated poll-subset index plus one. Entries at or beyond this
     * index are null, allowing beginPoll()/clear() to release every retained
     * reference without scanning the entire capacity-sized array.
     */
    private int pollItemsHighWater;

    /**
     * Arena for the result_count value passed to SSL_poll.
     */
    private final Arena resultCountArena;

    /**
     * Whether the result-count arena has been closed successfully.
     */
    private boolean resultCountArenaClosed;

    /**
     * Older native array arenas whose close failed during a resize. They are
     * retained only so a later close can retry; successful closes remove them.
     */
    private final List<Arena> retiredArenas = new ArrayList<>();

    /**
     * Segment that holds the result_count value for SSL_poll.
     */
    private final MemorySegment resultCountSegment;


    /**
     * Creates the poll set with a confinement callback applied unconditionally
     * to the membership mutators and the poll-subset/native-access entry
     * points. The endpoint supplies its {@code assertNativeAccess()} checker,
     * which enforces confinement explicitly in production; the poll set itself
     * always invokes the callback. Production confinement remains an endpoint
     * lifecycle responsibility.
     *
     * @param confinementCheck The confinement check, called with the
     *                         operation name
     */
    public QuicPollSet(Consumer<String> confinementCheck) {
        this(confinementCheck, QuicPoll.getDefaultNativePollLock());
    }


    /**
     * Creates a poll set sharing an endpoint-specific native-poll monitor.
     *
     * @param confinementCheck The confinement check, called with the
     *                         operation name
     * @param nativePollLock   Monitor shared with the endpoint and poll items
     */
    QuicPollSet(Consumer<String> confinementCheck, Object nativePollLock) {
        this.confinementCheck = java.util.Objects.requireNonNull(
                confinementCheck, "confinementCheck");
        this.nativePollLock = java.util.Objects.requireNonNull(
                nativePollLock, "nativePollLock");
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
        if (arena != null && arena.scope().isAlive()) {
            try {
                arena.close();
            } catch (Throwable t) {
                if (arena.scope().isAlive() || t instanceof VirtualMachineError) {
                    ExceptionUtils.handleThrowable(t);
                }
                // Ignore - the allocation failure is the reportable error, and
                // an already-closed arena needs no further cleanup.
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
     *
     * @throws IllegalArgumentException if the item and set do not share the
     *         native-poll monitor
     */
    public boolean add(QuicPollItem item) {
        confinementCheck.accept("QuicPollSet.add");
        synchronized (nativePollLock) {
            checkOpen();
            if (item == null) {
                return false;
            }
            if (item.getNativePollLock() != nativePollLock) {
                // A disposal and an SSL_poll() must use the same monitor. A
                // mismatched item could otherwise dispose without waiting for
                // this set's in-flight native poll.
                throw new IllegalArgumentException(
                        "Poll item and poll set must share the native-poll monitor");
            }
            if (item.isDisposed()) {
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
     * was released or its wrapper is gone), the new item is disposed and the
     * eviction listener is notified while the stale item is still tracked; the
     * stale item is then evicted. The caller must abort or clean up the new
     * object rather than continue with an unregistered item.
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
     * memory; its Java revents are cleared and {@link QuicPollItem#dispose()}
     * is called as the lifecycle hook.
     *
     * @param sslAddr The SSL pointer address
     *
     * @return The removed item, or {@code null} if not found
     */
    public QuicPollItem remove(long sslAddr) {
        confinementCheck.accept("QuicPollSet.remove");
        synchronized (nativePollLock) {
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
            removed.resetRevents();
            removed.dispose();
            changed = true;
            if (capacity > INITIAL_CAPACITY && count <= capacity / 4) {
                shrink();
            }
            return removed;
        }
    }


    /**
     * Returns the poll item for the given SSL pointer address.
     *
     * @param sslAddr The SSL pointer address
     *
     * @return The poll item, or {@code null} if not found
     */
    public QuicPollItem get(long sslAddr) {
        // The concurrent map is deliberately lock-free for liveness checks
        // made by workers while the poll thread is in native SSL_poll().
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
     * flags and Java revents; the caller then selects items with
     * {@link #addPollItem} and writes the subset with {@link #writePollItems()}.
     */
    public void beginPoll() {
        confinementCheck.accept("QuicPollSet.beginPoll");
        synchronized (nativePollLock) {
            int highWater = Math.max(pollCount, pollItemsHighWater);
            for (int i = 0; i < highWater; i++) {
                QuicPollItem item = pollItems[i];
                if (item != null) {
                    item.setPollActive(false);
                    item.resetRevents();
                    // Drop the reference as well as the flag. A shrinking subset
                    // must not keep removed/freed wrappers and their read buffers
                    // reachable through the unused tail of the array.
                    pollItems[i] = null;
                }
            }
            pollCount = 0;
            pollItemsHighWater = 0;
            trimHighWaterArrays();
        }
    }


    /**
     * Adds an item to the current poll subset. Duplicate additions are
     * ignored. The item must be a member of this set.
     *
     * @param item The item to poll
     */
    public void addPollItem(QuicPollItem item) {
        confinementCheck.accept("QuicPollSet.addPollItem");
        synchronized (nativePollLock) {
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
            if (pollCount >= pollItems.length) {
                // Unreachable under the current invariant: pollCount <= count <=
                // capacity <= pollItems.length, and an already-selected item returns
                // above. Fail rather than growing only the Java array, which would
                // leave the native array too small for writePollItems().
                throw new IllegalStateException(
                        "Poll subset exceeds native array capacity");
            }
            pollItems[pollCount] = item;
            pollCount++;
            pollItemsHighWater = pollCount;
            item.setPollActive(true);
        }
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
     * native array no longer matches its membership slot. Items disposed while
     * the subset is being built are dropped rather than written, and the
     * remaining items are compacted so a disposal race cannot leave a stale
     * entry to fail the next poll pass.
     */
    public void writePollItems() {
        confinementCheck.accept("QuicPollSet.writePollItems");
        synchronized (nativePollLock) {
            checkOpen();
            checkPollSubsetCapacity();
            int oldCount = pollCount;
            int out = 0;
            for (int i = 0; i < oldCount; i++) {
                QuicPollItem item = pollItems[i];
                if (item == null) {
                    continue;
                }
                if (item.isDisposed()) {
                    item.setPollActive(false);
                    item.resetRevents();
                    continue;
                }
                item.resetRevents();
                try {
                    item.writeTo(nativeArray, (long) out * STRIDE);
                } catch (IllegalStateException e) {
                    if (!item.isDisposed()) {
                        throw e;
                    }
                    // dispose() won the race with writeTo(). Do not let that
                    // lifecycle transition turn into a poll-loop failure.
                    item.setPollActive(false);
                    item.resetRevents();
                    continue;
                }
                pollItems[out++] = item;
            }
            for (int i = out; i < oldCount; i++) {
                pollItems[i] = null;
            }
            pollCount = out;
            pollItemsHighWater = out;
        }
    }


    /**
     * Syncs revents for the current poll subset from the beginning of the
     * native array after {@code SSL_poll()} returns.
     */
    public void syncPollRevents() {
        confinementCheck.accept("QuicPollSet.syncPollRevents");
        synchronized (nativePollLock) {
            checkOpen();
            checkPollSubsetCapacity();
            long reventsOffset = QuicPoll.getReventsOffset();
            for (int i = 0; i < pollCount; i++) {
                long revents = nativeArray.get(ValueLayout.JAVA_LONG,
                        (long) i * STRIDE + reventsOffset);
                pollItems[i].setRevents(revents);
            }
        }
    }


    /**
     * Verifies that the compact subset fits in both its Java array and the
     * native array before either is accessed.
     */
    private void checkPollSubsetCapacity() {
        if (pollCount > pollItems.length ||
                (long) pollCount * STRIDE > nativeArray.byteSize()) {
            throw new IllegalStateException(
                    "Poll subset exceeds native array capacity");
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
        confinementCheck.accept("QuicPollSet.getNativeArray");
        synchronized (nativePollLock) {
            checkOpen();
            return nativeArray;
        }
    }


    /**
     * Returns the result count segment for {@code SSL_poll()}.
     *
     * @return The result count segment
     */
    public MemorySegment getResultCountSegment() {
        confinementCheck.accept("QuicPollSet.getResultCountSegment");
        synchronized (nativePollLock) {
            checkOpen();
            return resultCountSegment;
        }
    }


    /**
     * Returns the number of items that had events after the last poll.
     *
     * @return The result count
     */
    public long getResultCount() {
        confinementCheck.accept("QuicPollSet.getResultCount");
        synchronized (nativePollLock) {
            checkOpen();
            return ABI.getSizeT(resultCountSegment, 0);
        }
    }


    /**
     * Resets the result count before the next poll.
     */
    public void resetResultCount() {
        confinementCheck.accept("QuicPollSet.resetResultCount");
        synchronized (nativePollLock) {
            checkOpen();
            ABI.setSizeT(resultCountSegment, 0, 0L);
        }
    }


    /**
     * Removes all items from the poll set, clearing their Java state and the
     * lookup map.
     */
    public void clear() {
        confinementCheck.accept("QuicPollSet.clear");
        synchronized (nativePollLock) {
            checkOpen();
            int highWater = Math.max(pollCount, pollItemsHighWater);
            for (int i = 0; i < highWater; i++) {
                QuicPollItem item = pollItems[i];
                if (item != null) {
                    item.setPollActive(false);
                    item.resetRevents();
                    // Release the references so a stopped endpoint does not retain
                    // wrappers, streams and read buffers through the poll subset
                    // array, including any unused high-water tail entries.
                    pollItems[i] = null;
                }
            }
            pollCount = 0;
            pollItemsHighWater = 0;
            for (int i = 0; i < count; i++) {
                slots[i].resetRevents();
                slots[i].dispose();
                slots[i] = null;
            }
            count = 0;
            items.clear();
            changed = true;
            trimHighWaterArrays();
        }
    }


    /**
     * Releases the native resources held by this poll set (the native array
     * and the result_count segment). Call after the last SSL_poll() and
     * after {@link #clear()}. Idempotent and serialized with respect to other
     * close calls. A failed arena close is retained for retry by a later call;
     * every entry point that touches the native array or mutates membership
     * fails fast after close. The confinement callback is also applied to
     * close(), so an invalid off-thread cleanup is rejected before it waits for
     * the native-poll monitor. The read-only Java-side accessors,
     * {@link #beginPoll()}, {@link #consumeChanged()} and the callback setters
     * operate on the (already cleared) Java-side state and do not check
     * {@code closed}.
     */
    public void close() {
        confinementCheck.accept("QuicPollSet.close");
        synchronized (nativePollLock) {
            if (isResourceCleanupComplete()) {
                return;
            }
            closed = true;
            nativeArray = null;
            List<Throwable> failures = new ArrayList<>();
            if (!arrayArenaClosed && closeArena(arrayArena, "native array",
                    failures)) {
                arrayArenaClosed = true;
            }
            if (!resultCountArenaClosed && closeArena(resultCountArena,
                    "result_count", failures)) {
                resultCountArenaClosed = true;
            }
            Iterator<Arena> iterator = retiredArenas.iterator();
            while (iterator.hasNext()) {
                Arena arena = iterator.next();
                if (closeArena(arena, "retired native array", failures)) {
                    iterator.remove();
                }
            }
            // Preserve the package's fatal-error policy only after every arena
            // has had a chance to close. A later VM error must not be hidden by an
            // earlier ordinary close failure. Ordinary failures remain retryable
            // through the per-arena state above.
            for (Throwable t : failures) {
                ExceptionUtils.handleThrowable(t);
            }
        }
    }


    /**
     * Closes one arena, treating an arena that is already closed as successfully
     * released. A real close failure is recorded and left for a later retry.
     *
     * @param arena      The arena to close
     * @param description Resource description used in diagnostics
     * @param failures   Accumulated close failures
     * @return {@code true} if the arena is no longer alive
     */
    private boolean closeArena(Arena arena, String description,
            List<Throwable> failures) {
        if (!arena.scope().isAlive()) {
            return true;
        }
        try {
            arena.close();
            if (!arena.scope().isAlive()) {
                return true;
            }
            IllegalStateException failure = new IllegalStateException(
                    "Arena remained alive after close: " + description);
            failures.add(failure);
            if (log.isDebugEnabled()) {
                log.debug(sm.getString("quicPollSet.closeArenaError",
                        description), failure);
            }
            return false;
        } catch (Throwable t) {
            // Arena.close() throws IllegalStateException when it was already
            // closed by another owner. Liveness, rather than that exception,
            // determines whether the resource actually needs another retry.
            if (!arena.scope().isAlive()) {
                if (t instanceof VirtualMachineError) {
                    failures.add(t);
                }
                return true;
            }
            failures.add(t);
            if (log.isDebugEnabled()) {
                log.debug(sm.getString("quicPollSet.closeArenaError",
                        description), t);
            }
            return false;
        }
    }


    /**
     * Returns whether close() has prevented further native use.
     *
     * @return {@code true} after the first close attempt
     */
    public boolean isClosed() {
        return closed;
    }


    /**
     * Reports whether every native arena owned by this set has actually been
     * closed. This is deliberately separate from {@link #isClosed()}: a failed
     * close still marks the set closed to new users, but its owner must retain
     * it and call {@link #close()} again.
     *
     * @return {@code true} when native cleanup is complete
     */
    public boolean isResourceCleanupComplete() {
        synchronized (nativePollLock) {
            if (!arrayArenaClosed && !arrayArena.scope().isAlive()) {
                arrayArenaClosed = true;
            } else if (arrayArenaClosed && arrayArena.scope().isAlive()) {
                arrayArenaClosed = false;
            }
            if (!resultCountArenaClosed && !resultCountArena.scope().isAlive()) {
                resultCountArenaClosed = true;
            } else if (resultCountArenaClosed &&
                    resultCountArena.scope().isAlive()) {
                resultCountArenaClosed = false;
            }
            Iterator<Arena> iterator = retiredArenas.iterator();
            while (iterator.hasNext()) {
                if (!iterator.next().scope().isAlive()) {
                    iterator.remove();
                }
            }
            return closed && arrayArenaClosed && resultCountArenaClosed &&
                    retiredArenas.isEmpty();
        }
    }


    /**
     * Drops high-water subset/native capacity once the current subset has been
     * cleared. A resize during event dispatch must retain the old subset, but
     * after beginPoll()/clear() there is no such reason to keep it.
     */
    private void trimHighWaterArrays() {
        synchronized (nativePollLock) {
            if (!closed && pollItems.length > capacity) {
                resize(capacity);
            }
        }
    }


    /**
     * Rejects access after {@link #close()}.
     */
    private void checkOpen() {
        if (closed || nativeArray == null ||
                !nativeArray.scope().isAlive() ||
                !resultCountSegment.scope().isAlive() ||
                !nativeArray.isAccessibleBy(Thread.currentThread()) ||
                !resultCountSegment.isAccessibleBy(Thread.currentThread())) {
            closed = true;
            nativeArray = null;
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
     * once the new state is in place, or retained for a later retry if closing
     * it fails; a failed allocation leaves the old generation untouched.
     */
    private void resize(int newCapacity) {
        synchronized (nativePollLock) {
            checkOpen();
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
                closeQuietly(newArena);
                throw t;
            }
            arrayArena = newArena;
            arrayArenaClosed = false;
            nativeArray = newArray;
            capacity = newCapacity;
            System.arraycopy(slots, 0, newSlots, 0, count);
            System.arraycopy(pollItems, 0, newPollItems, 0, pollCount);
            slots = newSlots;
            pollItems = newPollItems;
            pollItemsHighWater = pollCount;
            List<Throwable> closeFailures = new ArrayList<>();
            if (!closeArena(oldArena, "old native array", closeFailures)) {
                // closeArena() also covers the unusual case where close()
                // returns normally but the scope is still alive. Retain every
                // genuinely live old generation for a later close() retry.
                retiredArenas.add(oldArena);
            }
            for (Throwable t : closeFailures) {
                ExceptionUtils.handleThrowable(t);
            }
        }
    }
}
