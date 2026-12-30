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

import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.util.function.Consumer;

import org.apache.tomcat.util.ExceptionUtils;


/**
 * Per-item state wrapper for one entry in the endpoint's {@code SSL_poll()}
 * set. It represents one listener, connection or stream and holds that
 * item's want/revents bookkeeping; its {@code writeTo()} method materialises
 * the corresponding {@code SSL_POLL_ITEM} struct into the poll set's shared
 * native array (the item does not own a native struct itself).
 * <p>
 * The protocol constants, the native struct layout math and the
 * {@code SSL_poll()} driver are the binding-level building blocks and live in
 * {@link QuicPoll}; this class holds only per-item state.
 */
class QuicPollItem {

    // SSL_as_poll_descriptor is an inline function; we construct the BIO_POLL_DESCRIPTOR directly
    // rather than calling the C inline.

    // ------------------------------------------ Instance fields

    /*
     * Deliberately no native SSL_POLL_ITEM allocation per item. A busy HTTP/3
     * connection can create one request stream per request, so an Arena plus a
     * native segment per stream made every accepted stream pay a SharedSession
     * acquire and native allocation (and a matching release on close) just to
     * describe one struct. The poll set has a contiguous native array already;
     * writePollItems() writes the struct for each selected item directly into
     * its compact-subset slot. Fields are normally owned by the QUIC poll
     * thread while the loop runs; after the poll loop has been joined/stopped,
     * the stop thread and lifecycle cleanup paths (pollSet.clear(),
     * closeAllStreams(), drained poll tasks and the shutdown drain) may access
     * them sequentially on a single thread. The other fields retain that
     * confinement contract; {@link #dispose()} and {@link #writeTo()} share
     * the endpoint's native-poll monitor and use a consistent lock order to
     * serialize lifecycle/materialization with native polling, and
     * {@link #disposed} is volatile because lifecycle threads can set/observe
     * it across the stop/worker boundary.
     */

    /**
     * The SSL* pointer associated with this poll item.
     */
    private final MemorySegment ssl;

    /**
     * Monitor shared with the owning poll set and native {@code SSL_poll()}
     * call. Disposal and native-struct materialisation use this monitor before
     * their item monitor, so disposal cannot overlap an in-flight native poll.
     */
    private final Object nativePollLock;

    /**
     * Optional production confinement check for item lifecycle and native
     * materialisation entry points. The compatibility constructor uses a
     * no-op; endpoint-created items supply the endpoint's explicit checker.
     */
    private final Consumer<String> confinementCheck;

    /**
     * Membership slot recorded while this item is in the set. It is no longer
     * an index into the native array: the poll loop materialises its compact
     * subset into the array through {@link QuicPollSet#writePollItems()},
     * which rewrites every selected slot's struct (including revents) each
     * pass. Maintained by {@link QuicPollSet} for membership bookkeeping.
     */
    private int slot;

    /**
     * Whether this item has been permanently retired - after leaving the poll
     * set, losing a duplicate-address add, or never having entered the poll
     * set (refused or un-promoted streams, failed bootstrap). Only a lifecycle
     * marker: the native struct is written on every poll pass while the item
     * is selected, so no pending-write state is needed.
     */
    private volatile boolean disposed;

    /**
     * Events we want to monitor. Normally read and written on the endpoint's
     * poll thread: workers reach it through a submitted poll task (see
     * {@code QuicOpenSSLSocketWrapper.resumeInterest()}). After the poll thread
     * is joined/stopped, the single stop thread may also read/write it through
     * drained poll tasks and the shutdown drain (flushServerUniStreamWrite()).
     * Those accesses are serialized and never concurrent with the poll thread.
     * Callers perform their get/modify/set sequences under that confinement;
     * setWantEvents() itself only assigns the supplied mask and therefore does
     * not need synchronisation or a volatile field.
     */
    private long wantEvents;

    /**
     * Events copied from the native SSL_POLL_ITEM by
     * {@link QuicPollSet#syncPollRevents()} after {@code SSL_poll()} returns.
     * The Java copy is reset when the item leaves the current poll subset;
     * {@code writeTo()} zeroes the native copy before the next poll.
     */
    private long revents;

    /**
     * Whether this item is part of the current poll subset. Managed by
     * {@link QuicPollSet#beginPoll()} /
     * {@link QuicPollSet#addPollItem(QuicPollItem)} on the poll thread and
     * reset by {@link QuicPollSet#clear()} during stop cleanup after the poll
     * thread has stopped.
     */
    private boolean pollActive;

    /**
     * Number of poll passes for which this stream item should remain in the
     * subset after its last event. A newly registered or connection-touched
     * stream can produce buffered read data on the next pass even though the
     * parent connection is no longer reported ready; the linger bounds that
     * follow-up without keeping quiescent streams polled forever.
     */
    private int pollLinger;

    /**
     * Application data associated with this poll item.
     */
    private final Object appData;

    /**
     * Notifier invoked on every interest mask change by
     * {@link #setWantEvents(long)}. The endpoint uses it to force the next
     * poll pass even when no packet, hop or timer would otherwise wake the
     * loop; the forced poll-pass wake is one-shot (consumed by the poll
     * loop). Must not be {@code null}. Non-VM notifier failures are contained;
     * {@link VirtualMachineError} instances propagate.
     */
    private final Runnable interestChangeNotifier;


    /**
     * Creates a poll item with a notifier invoked whenever its interest mask
     * changes. Non-VM notifier failures are contained so they cannot corrupt
     * the item's updated interest state; VM errors still propagate.
     *
     * @param ssl                   The SSL* pointer
     * @param events                The initial events mask
     * @param data                  Application data
     * @param interestChangeNotifier Notifier for interest changes; required
     *                              and must not be {@code null}
     *
     * @throws IllegalArgumentException if {@code ssl} is not a non-NULL native
     *         segment
     */
    QuicPollItem(MemorySegment ssl, long events, Object data,
            Runnable interestChangeNotifier) {
        this(ssl, events, data, interestChangeNotifier,
                QuicPoll.getDefaultNativePollLock(), operation -> {
                    // Compatibility constructor: no endpoint checker.
                });
    }


    /**
     * Creates a poll item with endpoint-owned native-poll coordination.
     *
     * @param ssl                   The SSL* pointer
     * @param events                The initial events mask
     * @param data                  Application data
     * @param interestChangeNotifier Notifier for interest changes
     * @param nativePollLock        Monitor shared with the poll set and
     *                              {@code SSL_poll()}
     * @param confinementCheck      Explicit production confinement checker
     */
    QuicPollItem(MemorySegment ssl, long events, Object data,
            Runnable interestChangeNotifier, Object nativePollLock,
            Consumer<String> confinementCheck) {
        this.ssl = java.util.Objects.requireNonNull(ssl, "ssl");
        if (!ssl.isNative() || ssl.address() == 0L) {
            throw new IllegalArgumentException(
                    "ssl must be a non-NULL native segment");
        }
        this.nativePollLock = java.util.Objects.requireNonNull(
                nativePollLock, "nativePollLock");
        this.confinementCheck = java.util.Objects.requireNonNull(
                confinementCheck, "confinementCheck");
        this.wantEvents = events;
        this.revents = 0;
        this.appData = data;
        this.interestChangeNotifier = java.util.Objects.requireNonNull(
                interestChangeNotifier, "interestChangeNotifier");
    }

    /**
     * Marks this item as permanently retired. This method does not remove an
     * existing member from its poll set or clear its Java revents; the owning
     * poll set must remove it from membership and the current subset. Further
     * adds are rejected, and {@link #writeTo(MemorySegment, long)} rejects an
     * item that is already disposed when it is called. Called by
     * the poll set's remove()/clear() paths and by the endpoint for items that
     * never entered the poll set (refused or un-promoted streams, failed
     * bootstrap) or whose SSL address was reused. Safe to call more than once.
     * Disposal and native-struct materialisation are serialized with
     * {@link #writeTo(MemorySegment, long)} and with the native
     * {@code SSL_poll()} section through the shared native-poll monitor. Every
     * call, including an already-disposed call, takes that monitor so disposal
     * is a barrier against an already in-flight native poll.
     */
    void dispose() {
        synchronized (nativePollLock) {
            synchronized (this) {
                if (disposed) {
                    // Still take the native-poll monitor before returning so
                    // repeated disposal remains a barrier to an in-flight poll.
                    return;
                }
                confinementCheck.accept("QuicPollItem.dispose");
                disposed = true;
            }
        }
    }


    /**
     * Returns whether this item has been permanently retired (disposed).
     *
     * @return {@code true} if {@link #dispose()} has been called
     */
    boolean isDisposed() {
        return disposed;
    }


    /**
     * Writes this item's SSL_POLL_ITEM struct into the poll set's native
     * array at the given byte offset, zeroing revents. Called by
     * {@link QuicPollSet#writePollItems()} for every selected item.
     *
     * @param array  The poll set's native array
     * @param offset Byte offset of this item's slot in the array
     *
     * @throws IllegalArgumentException if {@code array} is {@code null}
     * @throws IllegalStateException if this item has been disposed, the native
     *         array's arena has been closed, or the array is not accessible by
     *         the calling thread
     */
    void writeTo(MemorySegment array, long offset) {
        confinementCheck.accept("QuicPollItem.writeTo");
        synchronized (nativePollLock) {
            synchronized (this) {
                if (disposed) {
                    throw new IllegalStateException(
                            "Cannot write a disposed poll item");
                }
                if (array == null) {
                    throw new IllegalArgumentException(
                            "Cannot write to a null native array");
                }
                if (!array.scope().isAlive()) {
                    throw new IllegalStateException(
                            "Cannot write to a closed native arena");
                }
                if (!array.isAccessibleBy(Thread.currentThread())) {
                    throw new IllegalStateException(
                            "Native array is not accessible by this thread");
                }
                array.set(ValueLayout.JAVA_INT,
                        offset + QuicPoll.DESC_TYPE_OFFSET,
                        QuicPoll.BIO_POLL_DESCRIPTOR_TYPE_SSL);
                array.set(ValueLayout.ADDRESS,
                        offset + QuicPoll.DESC_VALUE_OFFSET, ssl);
                array.set(ValueLayout.JAVA_LONG,
                        offset + QuicPoll.EVENTS_OFFSET, wantEvents);
                array.set(ValueLayout.JAVA_LONG,
                        offset + QuicPoll.REVENTS_OFFSET, 0L);
            }
        }
    }


    /**
     * Updates the events to monitor. The next poll pass writes the new mask
     * into the native array through {@link QuicPollSet#writePollItems()}.
     * A call that does not change the mask is a no-op and does not run the
     * interest-change notifier: the interest is already armed, so forcing an
     * extra poll pass would add work without changing what is polled. Non-VM
     * notifier failures are contained after the new mask has been stored; a
     * failed wake is best-effort and the next bounded poll observes the mask.
     * {@link VirtualMachineError} instances propagate.
     *
     * @param events The new event mask
     */
    void setWantEvents(long events) {
        if (this.wantEvents == events) {
            return;
        }
        this.wantEvents = events;
        try {
            interestChangeNotifier.run();
        } catch (Throwable t) {
            // The interest update is already visible to the poll loop. A
            // best-effort wake failure must not escape and kill that loop;
            // ExceptionUtils still propagates VirtualMachineError.
            ExceptionUtils.handleThrowable(t);
        }
    }


    /**
     * Returns the membership slot of this item within its poll set.
     * Maintained by {@link QuicPollSet}; this is not a fixed index into the
     * native array (see {@link #writeTo(MemorySegment, long)}).
     *
     * @return The slot index
     */
    int getSlot() {
        return slot;
    }


    /**
     * Sets the membership slot of this item within its poll set.
     *
     * @param slot The slot index
     */
    void setSlot(int slot) {
        this.slot = slot;
    }


    /**
     * Reports whether this item belongs to the current poll subset.
     *
     * @return {@code true} if the item is in the current poll subset
     */
    boolean isPollActive() {
        return pollActive;
    }


    /**
     * Sets whether this item belongs to the current poll subset.
     *
     * @param pollActive The new poll subset state
     */
    void setPollActive(boolean pollActive) {
        this.pollActive = pollActive;
    }


    /**
     * Returns the remaining linger passes for this stream item.
     *
     * @return The linger count; zero for non-lingering items
     */
    int getPollLinger() {
        return pollLinger;
    }


    /**
     * Sets the remaining linger passes for this stream item.
     *
     * @param pollLinger The linger count
     */
    void setPollLinger(int pollLinger) {
        this.pollLinger = pollLinger;
    }


    /**
     * Returns the SSL* pointer for this poll item.
     *
     * @return The SSL* pointer
     */
    MemorySegment getSsl() {
        return ssl;
    }


    /**
     * Returns the monitor shared with the owning poll set and native poll.
     *
     * @return The native-poll monitor
     */
    Object getNativePollLock() {
        return nativePollLock;
    }


    /**
     * Returns the events we want to monitor.
     *
     * @return The want events mask
     */
    long getWantEvents() {
        return wantEvents;
    }


    /**
     * Returns the events from the last poll pass in which this item was
     * selected. The value is cleared when the item leaves the current subset
     * or is removed from/cleared from its poll set.
     *
     * @return The revents mask
     */
    long getRevents() {
        return revents;
    }


    /**
     * Sets the revents field (used by QuicPollSet.syncPollRevents() to copy
     * from the native array after SSL_poll returns). Only the Java field is
     * updated: SSL_poll() initialises the revents of every item passed to it
     * (the compact poll subset) on each call; native-array slots beyond the
     * subset are not touched and are never read back.
     *
     * @param revents The revents value
     */
    void setRevents(long revents) {
        this.revents = revents;
    }


    /**
     * Resets the Java-side revents field before the next SSL_poll call or when
     * an item leaves the current subset. The native array's revents field is
     * not touched here: it is zeroed by {@link #writeTo(MemorySegment, long)}
     * when the item is written into the compact poll subset.
     */
    void resetRevents() {
        this.revents = 0;
    }


    /**
     * Returns the application data associated with this poll item.
     *
     * @return The application data object
     */
    Object getAppData() {
        return appData;
    }


    /**
     * Checks the poll failure flag (SSL_POLL_EVENT_F, OpenSSL 3.5+ / 4.0
     * {@code SSL_poll(3)}): SSL_poll() could not poll this item, returned 0
     * and zeroed the revents of every item after it in the array. Consumers
     * must evict such items or otherwise neutralise the failure; see
     * {@link QuicPoll#SSL_POLL_EVENT_F} for the endpoint's listener
     * exception.
     *
     * @return {@code true} if SSL_POLL_EVENT_F is set
     */
    boolean hasPollFailure() {
        return (revents & QuicPoll.SSL_POLL_EVENT_F) != 0;
    }


    /**
     * Checks the error events that form OpenSSL's {@code SSL_POLL_EVENT_E}
     * macro: listener error, connection close, stream read error and stream
     * write error. Connection-closed ({@code SSL_POLL_EVENT_ECD}) is reported
     * separately by {@link #hasConnectionClose()} and poll failure
     * ({@code SSL_POLL_EVENT_F}) by {@link #hasPollFailure()}; the mask here
     * intentionally mirrors OpenSSL's {@code SSL_POLL_EVENT_E} macro
     * ({@code EL | EC | ER | EW}, verified against openssl-master
     * {@code doc/man3/SSL_poll.pod:57}) and excludes ECD, which is reported
     * separately through {@link #hasConnectionClose()}. Used only for trace
     * formatting.
     *
     * @return {@code true} if an {@code SSL_POLL_EVENT_E} error event is set
     */
    boolean hasError() {
        return (revents & QuicPoll.SSL_POLL_EVENT_E) != 0;
    }


    /**
     * Checks if an incoming connection event occurred.
     *
     * @return {@code true} if SSL_POLL_EVENT_IC is set
     */
    boolean hasIncomingConnection() {
        return (revents & QuicPoll.SSL_POLL_EVENT_IC) != 0;
    }


    /**
     * Checks if an incoming stream event occurred.
     *
     * @return {@code true} if SSL_POLL_EVENT_ISB or SSL_POLL_EVENT_ISU is set
     */
    boolean hasIncomingStream() {
        return (revents & QuicPoll.SSL_POLL_EVENT_IS) != 0;
    }


    /**
     * Checks if an outgoing stream event occurred.
     *
     * @return {@code true} if SSL_POLL_EVENT_OSB or SSL_POLL_EVENT_OSU is set
     */
    boolean hasOutgoingStream() {
        return (revents & QuicPoll.SSL_POLL_EVENT_OS) != 0;
    }


    /**
     * Checks if the stream is readable.
     *
     * @return {@code true} if SSL_POLL_EVENT_R is set
     */
    boolean isReadable() {
        return (revents & QuicPoll.SSL_POLL_EVENT_R) != 0;
    }


    /**
     * Checks if the stream is writable.
     *
     * @return {@code true} if SSL_POLL_EVENT_W is set
     */
    boolean isWritable() {
        return (revents & QuicPoll.SSL_POLL_EVENT_W) != 0;
    }


    /**
     * Checks if a connection close event occurred.
     *
     * @return {@code true} if SSL_POLL_EVENT_EC or SSL_POLL_EVENT_ECD is set
     */
    boolean hasConnectionClose() {
        return (revents & (QuicPoll.SSL_POLL_EVENT_EC | QuicPoll.SSL_POLL_EVENT_ECD)) != 0;
    }



}
