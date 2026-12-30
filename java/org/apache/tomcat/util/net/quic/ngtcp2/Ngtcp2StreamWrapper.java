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
package org.apache.tomcat.util.net.quic.ngtcp2;

import java.nio.ByteBuffer;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.atomic.AtomicBoolean;

import org.apache.tomcat.util.net.quic.QuicStream;

/**
 * Wraps a QUIC stream on a ngtcp2 connection and implements the transport
 * view {@link QuicStream} the application protocol layer operates on.
 * <p>
 * Unlike the OpenSSL transport, ngtcp2 streams have no native handle: a
 * stream is identified by its QUIC stream ID and its native state lives
 * inside the parent {@code ngtcp2_conn}. There is therefore no per-stream
 * native lifetime, no stream Cleaner, and no stream-free ordering
 * constraint - "freeing" a stream here is wrapper bookkeeping.
 * {@link #setFreed()} only marks this wrapper's freed flag; the endpoint
 * removes the wrapper from its connection maps (and calls
 * {@link #setDeregistered()}) separately. The binding-side receive state is
 * discarded by {@code ngtcp2_conn_discard_stream()}; a StreamState with
 * pending sends is reclaimed by {@code Ngtcp2Bindings.tryReclaim()} once
 * those complete. The parent connection does
 * have a native handle and a Cleaner (see
 * {@code Ngtcp2ConnectionWrapper.State}); that lifetime is owned by the
 * connection, not by any stream wrapper.
 * <p>
 * The read buffer follows the put-mode protocol shared with the OpenSSL
 * transport: buffered bytes occupy {@code [0..position)} with
 * {@code limit == capacity}.
 */
public class Ngtcp2StreamWrapper implements QuicStream {

    /**
     * Read direction flag (parity with the OpenSSL transport's types).
     */
    public static final int TYPE_READ = 1;
    /**
     * Write direction flag (parity with the OpenSSL transport's types).
     */
    public static final int TYPE_WRITE = 2;
    /**
     * Bidirectional direction flag, combining read and write.
     */
    public static final int TYPE_BIDI = TYPE_READ | TYPE_WRITE;

    /**
     * The QUIC stream identifier.
     */
    private final long streamId;

    /**
     * Stream direction, derived from the QUIC stream ID bits (RFC 9000
     * Section 2.1): bit 0 is the initiator, bit 1 the direction.
     */
    private final int streamType;

    /**
     * The parent connection.
     */
    private final Ngtcp2ConnectionWrapper connection;

    /**
     * The socket wrapper the endpoint publishes for this stream, kept as a
     * back-pointer so the re-arm sweeps (which already hold the stream) reach
     * it directly instead of paying the endpoint's two-level
     * connection-address / stream-ID map lookup. Written once when the
     * wrapper is created, cleared when the stream deregisters. Readers in the
     * re-arm sweeps gate on the deregistered/freed flags first; the
     * stream-close paths deliberately capture the pointer before clearing it;
     * the remaining readers null-check and only perform idempotent signals -
     * so a window left open by a concurrent clear can only ever cost a
     * redundant no-op signal.
     */
    private volatile Ngtcp2SocketWrapper socketWrapper;

    /**
     * Read buffer for data received from the stream (put-mode protocol).
     * Replaced when a client unidirectional stream's buffer grows or shrinks;
     * the field is volatile so readers on other threads see the current
     * buffer instance.
     */
    private volatile ByteBuffer readBuffer;

    /**
     * Write buffer for pending data to send on the stream.
     */
    private volatile ByteBuffer writeBuffer;

    /**
     * Claim-retry tasks waiting for the processing flag to free. Registered
     * by {@link Ngtcp2Endpoint}'s scheduleStreamDispatch when a dispatch
     * claim fails; drained and re-run by the dispatch that releases the
     * claim, so a blocked event is re-run on release instead of resubmitting
     * itself at mailbox-drain rate (which never terminates the drain and
     * starves the poll loop). Teardown paths drain the queue but deliberately
     * discard the waiters (the connection is going away), so a waiter is not
     * guaranteed to run after a teardown drain. Registration and the claim
     * attempt, and the flag clear and the drain, are each ordered
     * before/after their respective volatile touches, so a release either
     * lands on a free claim (the retry wins it) or observes the parked
     * waiter and re-runs it.
     */
    private final ConcurrentLinkedQueue<Runnable> claimWaiters =
            new ConcurrentLinkedQueue<>();

    /**
     * Current read state of the stream.
     */
    private volatile ReadState readState;

    /**
     * Whether the peer's FIN has been observed (every data read with the
     * fin flag, and the terminal state for reads that follow).
     */
    private volatile boolean finReceived;

    /**
     * Whether this stream is currently being processed by an executor
     * thread. Used to prevent concurrent R/W dispatches in the same poll
     * iteration. The stop path's {@code discardQueuedDispatches()} clears it
     * for dispatch tasks that were discarded unrun (their {@code QueuedDispatch}
     * claim is exclusive against the task's own claim, so no live holder is
     * clobbered), and teardown drains the claim-waiter queue. Teardown's
     * terminal dispatches do acquire the flag, through
     * {@code scheduleStreamDispatch()}'s CAS; the exclusive
     * {@code QueuedDispatch} claim keeps that acquisition safe against a live
     * handler (the claim serialises task start against the stop path, not the
     * per-stream flag alone).
     */
    private final AtomicBoolean processing = new AtomicBoolean(false);

    /**
     * Whether this stream has been concluded (FIN sent, or a reset substituted
     * when the FIN could not be sent within the write timeout).
     */
    private volatile boolean concluded;

    /**
     * Whether this wrapper was created for a late readable edge on a stream
     * whose request already completed and whose endpoint wrapper was
     * discarded.
     */
    private volatile boolean lateDuplicate;

    /**
     * Whether this bidirectional stream contributed one slot to the protocol
     * manager's active-stream count. Late duplicates and other wrappers that
     * never incremented the count must not decrement it when they close.
     */
    private final AtomicBoolean countedActiveStream = new AtomicBoolean();

    /**
     * Whether {@code QuicConnectionManager.serverUniStreamCreated()} has been
     * called for this server-initiated unidirectional stream. The notification
     * is delayed until the native stream is open and any initialization data
     * has been accepted, so the protocol does not treat a blocked stream as
     * ready. Poll thread only, but volatile for parity with the quiche wrapper
     * so a future off-thread read cannot observe a stale value.
     */
    private volatile boolean serverUniCreationNotified;

    /**
     * Whether the endpoint has removed this stream from its bookkeeping.
     * Set by the endpoint's stream close paths; the connection wrapper's
     * {@code closeAllStreams()} may also set it from the start/stop threads
     * (or a handler worker completing a deferred free) after the poll loop
     * has stopped, hence the volatile field.
     */
    private volatile boolean deregistered;

    /**
     * Whether the stream's transport state is gone (connection torn down or
     * stream explicitly closed). Operations against a freed stream are
     * undefined; racing paths check this first and fail fast.
     */
    private volatile boolean freed;

    /**
     * Write interest flag, latched by {@link #setWriteInterestIfAbsent()}
     * and consulted by the writable sweep to decide which buffered writes to
     * retry. The latch and the connection's write re-arm index are two
     * separate atomics: a worker can CAS the latch after the sweep already
     * observed and cleared it, so transiently unbalanced index entries are
     * possible (the deregistered race cleanup removes all index units rather
     * than exactly one). The writable sweep and {@code closeAllStreams()}
     * self-heal such entries.
     */
    private final AtomicBoolean writeInterest = new AtomicBoolean(false);

    /**
     * Read interest flag, latched by the async read path when a read could
     * not consume all available data. The readable sweep uses it to deliver
     * another OPEN_READ without waiting for a new network edge.
     */
    private final AtomicBoolean readInterest = new AtomicBoolean(false);

    /**
     * Creates a new stream wrapper.
     *
     * @param streamId   The QUIC stream ID
     * @param connection The parent connection
     * @param buffer     The read buffer
     */
    public Ngtcp2StreamWrapper(long streamId, Ngtcp2ConnectionWrapper connection,
            ByteBuffer buffer) {
        this.streamId = streamId;
        this.connection = connection;
        this.streamType = deriveType(streamId);
        this.readBuffer = buffer;
        this.writeBuffer = null;
        this.readState = ReadState.OK;
    }


    /*
     * RFC 9000 Section 2.1 stream ID bits as seen by a server: bit 0 is the
     * initiator (0: client-initiated, 1: server-initiated), bit 1 is the
     * direction (0: bidirectional, 1: unidirectional).
     */
    private static int deriveType(long id) {
        boolean clientInitiated = (id & 0x01) == 0;
        boolean unidirectional = (id & 0x02) != 0;
        if (unidirectional) {
            // Client-initiated uni: readable. Server-initiated uni: writable.
            return clientInitiated ? TYPE_READ : TYPE_WRITE;
        }
        return TYPE_BIDI;
    }


    /**
     * Returns the QUIC stream identifier.
     *
     * @return The stream ID
     */
    @Override
    public long getStreamId() {
        return streamId;
    }


    /**
     * Returns the stream direction flags.
     *
     * @return One of {@link #TYPE_READ}, {@link #TYPE_WRITE},
     *         {@link #TYPE_BIDI}
     */
    public int getStreamType() {
        return streamType;
    }


    /**
     * Returns the parent connection.
     *
     * @return The parent connection wrapper
     */
    @Override
    public Ngtcp2ConnectionWrapper getConnection() {
        return connection;
    }


    /**
     * Returns the socket wrapper the endpoint publishes for this stream.
     *
     * @return the socket wrapper, or {@code null} if none was ever created
     *         (client-initiated and server-initiated unidirectional streams
     *         never get a socket wrapper by design) or the stream has
     *         deregistered (the back-pointer is cleared by
     *         {@code setDeregistered})
     */
    public Ngtcp2SocketWrapper getSocketWrapper() {
        return socketWrapper;
    }


    /**
     * Sets the socket wrapper back-pointer. Called once by the endpoint when
     * it creates the wrapper for this stream.
     *
     * @param wrapper The socket wrapper created for this stream
     */
    void setSocketWrapper(Ngtcp2SocketWrapper wrapper) {
        this.socketWrapper = wrapper;
    }


    /**
     * Returns the read buffer.
     *
     * @return The read ByteBuffer
     */
    public ByteBuffer getReadBuffer() {
        return readBuffer;
    }


    /**
     * Discards any Java-side prefetched read bytes. Used when the read side
     * is locally aborted so later reads and probes see an empty buffer.
     */
    void clearReadBuffer() {
        readBuffer = ByteBuffer.allocate(0);
    }


    /**
     * Grows the read buffer to the given capacity, retaining the bytes
     * currently buffered (put mode). Called on the poll thread only, before
     * the buffered bytes are handed to the protocol manager.
     *
     * @param newCapacity The new capacity; ignored when not larger than the
     *                    current capacity (the method is a no-op then)
     */
    public void growReadBuffer(int newCapacity) {
        ByteBuffer current = readBuffer;
        if (current == null || newCapacity <= current.capacity()) {
            return;
        }
        ByteBuffer grown = ByteBuffer.allocate(newCapacity);
        current.flip();
        grown.put(current);
        readBuffer = grown;
    }


    /**
     * Shrinks an empty read buffer to the given capacity. Used after an
     * unknown client unidirectional stream has been identified as discarded
     * and consumed all buffered bytes.
     *
     * @param newCapacity The new capacity; ignored when the buffer is null,
     *                    not empty, or already no larger than this value
     */
    public void shrinkReadBuffer(int newCapacity) {
        ByteBuffer current = readBuffer;
        if (current == null || current.position() != 0 ||
                current.limit() != current.capacity() ||
                current.capacity() <= newCapacity) {
            return;
        }
        readBuffer = ByteBuffer.allocate(newCapacity);
    }


    /**
     * Whether the stream's pre-read buffer currently holds bytes. The buffer
     * contents are confined to the poll thread (mutated directly by endpoint
     * poll-thread drains and by wrapper reads run through {@code onPollThread}
     * hops); the read lock guards the wrapper's separate socket buffer, not
     * this pre-read buffer. The probe is called from the poll-thread re-arm
     * sweeps, from worker-thread read waits, and from the wrapper's
     * buffered-read probe used by HTTP/3. The position read is a racy but
     * indivisible hint with no
     * happens-before guarantee; correctness does not depend on it: parked
     * waiters are covered by the poll thread's level-trigger re-arm sweeps and
     * signalling, and cross-thread probes that gate on {@code ReadState.FINISHED}
     * inherit visibility of all prior buffer writes through the volatile state
     * read.
     *
     * @return {@code true} if buffered bytes are waiting for a reader
     */
    public boolean hasBufferedReadData() {
        return readBuffer != null && readBuffer.position() > 0;
    }


    /**
     * Returns the current read state.
     *
     * @return The read state
     */
    @Override
    public ReadState getReadState() {
        return readState;
    }


    /**
     * Sets the current read state.
     *
     * @param state The read state
     */
    public void setReadState(ReadState state) {
        this.readState = state;
    }


    /**
     * Whether the peer's FIN has been observed on this stream.
     *
     * @return {@code true} if the FIN was seen
     */
    public boolean isFinReceived() {
        return finReceived;
    }


    /**
     * Records that the peer's FIN was observed, transitioning the read state.
     * A terminal reset state is never downgraded to FINISHED: ngtcp2 reports
     * a reset stream as finished once the one-shot reset error has been
     * consumed, and losing the reset would turn an aborted body into a clean
     * end of stream.
     */
    public void setFinReceived() {
        ReadState state = this.readState;
        if (state == ReadState.RESET_REMOTE ||
                state == ReadState.RESET_LOCAL ||
                state == ReadState.CONN_CLOSED) {
            // A terminal reset/close state must not be masked by a later FIN
            // observation: do not latch the FIN in that case either.
            return;
        }
        this.finReceived = true;
        this.readState = ReadState.FINISHED;
    }


    /**
     * Atomically compares and sets the processing flag: updates it from
     * {@code expect} to {@code update} when the current value is
     * {@code expect}. Callers conventionally claim the flag with
     * {@code (false, true)}; a {@code (true, false)} release must be paired
     * with a wake of parked claim waiters (see {@code scheduleStreamDispatch}
     * and {@code wakeClaimWaiters}), because neither this method nor
     * {@link #clearProcessing()} wakes them itself.
     *
     * @param expect The value expected for the flag
     * @param update The new value for the flag
     *
     * @return {@code true} if the flag was successfully updated
     */
    public boolean compareAndSetProcessing(boolean expect, boolean update) {
        return processing.compareAndSet(expect, update);
    }


    /**
     * Clears the processing flag.
     */
    public void clearProcessing() {
        processing.set(false);
    }


    /**
     * Registers a claim-retry task to be re-run when the processing claim
     * is released. Callers add the waiter before attempting the claim, so
     * a release that races the attempt cannot miss it.
     *
     * @param waiter The retry task (endpoint-side scheduleStreamDispatch)
     */
    public void addClaimWaiter(Runnable waiter) {
        claimWaiters.add(waiter);
    }


    /**
     * Removes a claim-retry task that no longer needs a wake (the claim was
     * won, the stream went away, or the task handed the event over).
     *
     * @param waiter The task to remove
     */
    public void removeClaimWaiter(Runnable waiter) {
        claimWaiters.remove(waiter);
    }


    /**
     * Takes one pending claim-retry task, or {@code null} when none is
     * waiting. The releaser polls until empty and re-submits each waiter to
     * the poll thread; teardown paths poll until empty and drop the waiters,
     * balancing their active-handler references.
     *
     * @return The next waiter, or {@code null}
     */
    public Runnable pollClaimWaiter() {
        return claimWaiters.poll();
    }


    /**
     * Checks whether this stream is currently being processed by an executor
     * thread.
     *
     * @return {@code true} if a worker is running the handler for this stream
     */
    public boolean isProcessing() {
        return processing.get();
    }


    /**
     * Checks if this stream has been concluded.
     *
     * @return {@code true} once the stream was concluded, either by sending a
     *         FIN or by substituting a stream reset when the FIN could not be
     *         sent within the write timeout
     */
    public boolean isConcluded() {
        return concluded;
    }


    /**
     * Marks this stream as concluded.
     */
    public void setConcluded() {
        this.concluded = true;
    }


    /**
     * Marks this stream wrapper as a late duplicate for an already completed
     * request. The processor must close it without treating the missing
     * request head as a new empty request.
     */
    public void setLateDuplicate() {
        this.lateDuplicate = true;
    }


    /**
     * Whether this stream wrapper is a late duplicate for an already
     * completed request.
     *
     * @return {@code true} if this is a late duplicate edge
     */
    @Override
    public boolean isLateDuplicate() {
        return lateDuplicate;
    }


    /**
     * Records that this bidirectional stream was counted in the protocol
     * manager's active-stream limit. Called on the poll thread when the
     * stream is first promoted.
     */
    void setCountedActiveStream() {
        countedActiveStream.set(true);
    }


    /**
     * Clears the counted flag, reporting whether this stream was counted.
     * The close paths use the return value to decrement the manager count
     * exactly once (late duplicates were never counted).
     *
     * @return {@code true} if this stream had contributed a count slot
     */
    boolean clearCountedActiveStream() {
        return countedActiveStream.getAndSet(false);
    }


    /**
     * Sets the write buffer for pending data.
     *
     * @param buffer The write buffer
     */
    public void setWriteBuffer(ByteBuffer buffer) {
        this.writeBuffer = buffer;
    }


    /**
     * Returns the current write buffer.
     *
     * @return The write buffer, or {@code null} if none
     */
    @Override
    public ByteBuffer getWriteBuffer() {
        return writeBuffer;
    }


    /**
     * Whether the protocol manager has been notified that this server-
     * initiated unidirectional stream is created and ready for use.
     *
     * @return {@code true} once the creation notification was sent
     */
    boolean isServerUniCreationNotified() {
        return serverUniCreationNotified;
    }


    /**
     * Records that the protocol manager was notified that this server-
     * initiated unidirectional stream is created and ready for use.
     */
    void setServerUniCreationNotified() {
        serverUniCreationNotified = true;
    }


    /**
     * Marks the stream as freed (transport state gone). Idempotent.
     */
    public void setFreed() {
        this.freed = true;
    }


    /**
     * Checks if the stream has been freed.
     *
     * @return {@code true} if the stream's transport state is gone
     */
    @Override
    public boolean isFreed() {
        return freed;
    }


    /**
     * Marks this stream as deregistered from the endpoint.
     * <p>
     * The method has three load-bearing side effects beyond the flag: it
     * clears the {@code socketWrapper} back-pointer, releases an abandoned
     * write-interest latch ({@code connection.releaseWriteRearm(this)}), and
     * removes a read-interest re-arm entry. The connection's re-arm index
     * balance depends on the latter two.
     */
    public void setDeregistered() {
        this.deregistered = true;
        // Drop the socket wrapper back-pointer to break the wrapper/stream
        // cycle once the endpoint no longer owns the stream. Some close paths
        // and connection teardown remove the stream from the endpoint's maps
        // after invoking this method, but they capture the pointer locally
        // first and re-arm sweeps gate on the deregistered/freed flags before
        // reading it, so the transient map entry cannot dereference a cleared
        // back-pointer.
        this.socketWrapper = null;
        // Release a write-interest latch abandoned by the close so the
        // connection's write re-arm index (re-arm sweep work set) stays
        // balanced; the CAS makes this race-free against the notify path
        // that normally clears the latch (exactly one of them sees the
        // true→false transition and releases the re-arm registration).
        if (connection != null) {
            if (clearWriteInterest()) {
                connection.releaseWriteRearm(this);
            }
            if (clearReadInterest()) {
                connection.removeReadInterestRearm(this);
            }
        }
    }


    /**
     * Checks if this stream has been deregistered from the endpoint.
     *
     * @return {@code true} if this stream has been deregistered
     */
    public boolean isDeregistered() {
        return deregistered;
    }


    /**
     * Sets the read interest flag if it was not set.
     *
     * @return {@code true} if this call made the false→true transition
     */
    public boolean setReadInterestIfAbsent() {
        return readInterest.compareAndSet(false, true);
    }


    /**
     * Clears the read interest flag.
     *
     * @return {@code true} if this call made the true→false transition
     */
    public boolean clearReadInterest() {
        return readInterest.compareAndSet(true, false);
    }


    /**
     * Returns whether a read-interest latch is set.
     *
     * @return {@code true} if the async read path is waiting for readiness
     */
    public boolean hasReadInterest() {
        return readInterest.get();
    }


    /**
     * Sets the write interest flag if it was not set.
     *
     * @return {@code true} if this call made the false→true transition
     *         (the caller then owns the matching write re-arm registration on
     *         the parent connection)
     */
    public boolean setWriteInterestIfAbsent() {
        return writeInterest.compareAndSet(false, true);
    }


    /**
     * Clears the write interest flag.
     *
     * @return {@code true} if this call made the true→false transition
     *         (the caller then owns the matching write re-arm release on the
     *         parent connection)
     */
    public boolean clearWriteInterest() {
        return writeInterest.compareAndSet(true, false);
    }


    /**
     * Returns the write interest flag.
     *
     * @return {@code true} if a consumer registered write interest
     */
    public boolean hasWriteInterest() {
        return writeInterest.get();
    }


    @Override
    public String toString() {
        return "QuicStream[id=" + streamId + ",type=" + streamType +
                ",readState=" + readState + "]";
    }
}
