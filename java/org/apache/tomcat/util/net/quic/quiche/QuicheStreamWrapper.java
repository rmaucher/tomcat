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
package org.apache.tomcat.util.net.quic.quiche;

import java.nio.ByteBuffer;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.atomic.AtomicBoolean;

import org.apache.tomcat.util.net.quic.QuicStream;

/**
 * Wraps a QUIC stream on a quiche connection and implements the transport
 * view {@link QuicStream} the application protocol layer operates on.
 * <p>
 * Unlike the OpenSSL transport, quiche streams have no native handle: a
 * stream is identified by its QUIC stream ID and its native state lives
 * inside the parent {@code quiche_conn}. There is therefore no per-stream
 * native lifetime, no stream Cleaner, and no stream-free ordering
 * constraint - "freeing" a stream here is pure bookkeeping: {@link #setFreed()}
 * only marks this wrapper's flags; the endpoint removes the wrapper from the
 * connection maps (and calls {@code setDeregistered()}) separately. The parent
 * connection does
 * have a native handle and a Cleaner (see
 * {@code QuicheConnectionWrapper.State}); that lifetime is owned by the
 * connection, not by any stream wrapper.
 * <p>
 * The read buffer follows the put-mode protocol shared with the OpenSSL
 * transport: buffered bytes occupy {@code [0..position)} with
 * {@code limit == capacity}.
 */
public class QuicheStreamWrapper implements QuicStream {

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
    private final QuicheConnectionWrapper connection;

    /**
     * The socket wrapper the endpoint publishes for this stream, kept as a
     * back-pointer so the re-arm sweeps (which already hold the stream) reach
     * it directly instead of paying the endpoint's two-level
     * connection-address / stream-ID map lookup. Written once when the
     * wrapper is created, cleared when the stream deregisters. Re-arm sweeps
     * gate on the deregistered/freed flags before reading it and close paths
     * capture the pointer before clearing; the remaining readers null-check and
     * perform only idempotent signals or readiness hints, so a window left open
     * by a concurrent clear can only ever cost a redundant no-op signal.
     */
    private volatile QuicheSocketWrapper socketWrapper;

    /**
     * The read buffer. Grows on demand for identified client unidirectional
     * streams (see growReadBuffer()). All mutations are confined to the QUIC
     * poll thread; {@link #hasBufferedReadData()} may read its position from
     * worker threads as a racy-but-harmless hint (see that method's javadoc).
     */
    private volatile ByteBuffer readBuffer;

    /**
     * Write buffer for pending data to send on the stream.
     */
    private volatile ByteBuffer writeBuffer;

    /**
     * Claim-retry tasks waiting for the processing flag to free. Registered by
     * {@link QuicheEndpoint}'s scheduleStreamDispatch when a dispatch claim
     * fails; drained and re-submitted by the dispatch that releases the claim,
     * so a blocked event is re-run on release instead of resubmitting itself
     * at mailbox-drain rate (which never terminates the drain and starves the
     * poll loop). Teardown paths poll until empty and drop the waiters,
     * balancing their active-handler references, so a waiter is not guaranteed
     * to run after a teardown drain. Registration and the claim attempt, and
     * the flag clear and the drain, are each ordered before/after their
     * respective volatile touches, so a release either lands on a free claim
     * (the retry wins it) or observes the parked waiter and re-runs it.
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
     * Whether this stream has locally buffered data or a terminal read state
     * that a parked reader or an async read listener can consume without a
     * new native network edge. The endpoint's prefetch path moves quiche data
     * into {@link #readBuffer} and can consume the native readable edge in
     * the process; the read re-arm sweeps must be able to observe that the
     * bytes are already available locally. This is the cross-thread readiness
     * hint for that state; the buffer contents themselves remain confined to
     * the QUIC poll thread and the application read lock.
     */
    private volatile boolean readPending;

    /**
     * Used to serialize read/write event dispatches for this stream: at most
     * one dispatch runs at a time; events arriving while the claim is held are
     * parked as claim waiters or replayed by the readiness sweeps. The claim is
     * held for the whole handler run.
     */
    private final AtomicBoolean processing = new AtomicBoolean(false);

    /**
     * Whether this stream has been concluded: a FIN was enqueued/accepted, or
     * conclusion was attempted when the stream was already terminal or the
     * owning connection had been freed/closed and no FIN could be sent.
     */
    private volatile boolean concluded;

    /**
     * Whether this server-initiated unidirectional stream's creation has been
     * reported to the protocol manager. Set only once its stream-type/init
     * bytes have been accepted by quiche, so the protocol is not told that a
     * control/QPACK stream exists before SETTINGS/stream-type data is on the
     * wire.
     */
    private volatile boolean serverUniCreationNotified;

    /**
     * Whether the endpoint has removed this stream from its bookkeeping.
     * Set by the endpoint's stream close paths; closeAllStreams() may also set
     * it from the stop thread (or a worker completing a deferred free) after
     * the poll loop has stopped, hence the volatile field.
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
     * retry. CAS-based so the latch transition itself is exclusive. Note that
     * the latch and the connection's write re-arm index are two separate
     * atomics: a worker can CAS the latch after the sweep already observed and
     * cleared it, so transiently unbalanced index entries are possible. The
     * re-arm sweep self-heals such entries (see rearmWriteWaiters()).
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
     * @param connection The parent connection; production callers pass a
     *                   non-null connection, while defensive/test construction
     *                   with {@code null} is tolerated (interest-release
     *                   notifications in {@link #setDeregistered()} are then
     *                   skipped)
     * @param buffer     The read buffer
     */
    public QuicheStreamWrapper(long streamId, QuicheConnectionWrapper connection,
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
    public QuicheConnectionWrapper getConnection() {
        return connection;
    }


    /**
     * Returns the socket wrapper the endpoint publishes for this stream.
     *
     * @return the socket wrapper, or {@code null} if none was created
     *         (client-initiated and server-initiated unidirectional streams
     *         never get one by design, and a rejected stream may have none) or
     *         the stream has deregistered
     */
    public QuicheSocketWrapper getSocketWrapper() {
        return socketWrapper;
    }


    /**
     * Sets the socket wrapper back-pointer. Called once by the endpoint when
     * it creates the wrapper for this stream.
     *
     * @param wrapper The socket wrapper created for this stream
     */
    void setSocketWrapper(QuicheSocketWrapper wrapper) {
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
    void growReadBuffer(int newCapacity) {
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
     *                    not an empty put-mode buffer, or already no larger
     *                    than this value
     */
    void shrinkReadBuffer(int newCapacity) {
        ByteBuffer current = readBuffer;
        if (current == null || newCapacity <= 0 ||
                current.position() != 0 ||
                current.limit() != current.capacity() ||
                current.capacity() <= newCapacity) {
            return;
        }
        readBuffer = ByteBuffer.allocate(newCapacity);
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
     * Sets the current read state. Any state other than {@link ReadState#OK}
     * also latches the volatile {@code readPending} readiness hint so parked
     * readers and re-arm sweeps observe the terminal condition even after the
     * native readable edge is gone.
     *
     * @param state The read state
     */
    public void setReadState(ReadState state) {
        this.readState = state;
        if (state != ReadState.OK) {
            this.readPending = true;
        }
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
     * Records that the peer's FIN was observed, transitioning the read state
     * to {@link ReadState#FINISHED} and latching the volatile {@code readPending}
     * readiness hint so parked readers and re-arm sweeps observe the terminal
     * condition. A terminal reset/close state is never downgraded to FINISHED:
     * quiche reports a reset stream as finished once the one-shot reset error
     * has been consumed, and losing the reset would turn an aborted body into a
     * clean end of stream.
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
        this.readPending = true;
        this.readState = ReadState.FINISHED;
    }


    /**
     * Records that local data is waiting for a reader. Called after the
     * endpoint's prefetch path has written stream bytes into the read buffer.
     * Terminal read-state transitions and stream teardown ({@link #setReadState},
     * {@link #setFinReceived}, {@link #setFreed}, {@link #setDeregistered})
     * latch the same readiness hint directly.
     */
    public void setReadPending() {
        this.readPending = true;
    }


    /**
     * Clears the local-read readiness hint after the pre-read buffer has been
     * fully consumed and the stream is still in the {@code OK} read state.
     * A FIN or terminal reset/close state keeps the hint set so a parked
     * reader observes EOF/error instead of waiting for a later native edge.
     */
    public void clearReadPendingIfEmpty() {
        // Only clear the hint when the pre-read buffer really is empty; a
        // caller that skipped the precondition would otherwise make a parked
        // reader miss locally buffered data.
        ByteBuffer preReadBuf = getReadBuffer();
        if ((preReadBuf == null || preReadBuf.position() == 0) &&
                !finReceived && readState == ReadState.OK) {
            readPending = false;
        }
    }


    /**
     * Whether local data or a terminal read state is waiting for a reader.
     *
     * @return {@code true} if a read can consume buffered data or observe a
     *         terminal read state without a new native readable edge
     */
    public boolean hasReadPending() {
        return readPending;
    }


    /**
     * Whether the stream's pre-read buffer currently holds bytes. The buffer
     * contents are confined to the QUIC poll thread (mutated by the endpoint's
     * poll-thread drains and by wrapper reads run through {@code onPollThread}
     * hops). The probe is used by poll-thread re-arm sweeps and from worker
     * threads via the blocking-read await chains and the wrapper's
     * buffered-read probe used by the HTTP/3 clean-FIN check; the position read
     * there is a racy but harmless hint.
     *
     * @return {@code true} if buffered bytes are waiting for a reader
     */
    public boolean hasBufferedReadData() {
        return readBuffer != null && readBuffer.position() > 0;
    }


    /**
     * Atomically compares and sets the processing flag: updates it from
     * {@code expect} to {@code update} when the current value is
     * {@code expect}. Callers conventionally claim the flag with
     * {@code (false, true)}; a {@code (true, false)} release or a call to
     * {@link #clearProcessing()} must be paired with a claim-waiter wake/drain,
     * because neither method wakes parked waiters itself.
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
     * Clears the processing flag. Does not wake parked claim waiters; callers
     * releasing the claim must pair this with a claim-waiter wake/drain (or a
     * teardown drain that balances their references).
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
     * balancing their references.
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
     * Checks if this stream has been concluded: a FIN was enqueued/accepted,
     * or conclusion was attempted when the stream was already terminal or the
     * owning connection had been freed/closed and no FIN could be sent.
     *
     * @return {@code true} if the stream is concluded best-effort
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
     * Whether this server-initiated unidirectional stream's creation has been
     * reported to the protocol manager.
     *
     * @return {@code true} if the manager has been notified
     */
    public boolean isServerUniCreationNotified() {
        return serverUniCreationNotified;
    }


    /**
     * Records that this server-initiated unidirectional stream's creation has
     * been reported to the protocol manager.
     */
    public void setServerUniCreationNotified() {
        this.serverUniCreationNotified = true;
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
     * Marks the stream as freed (transport state gone) and latches the volatile
     * {@code readPending} readiness hint so a parked reader observes the
     * terminal state even if the native readable edge was already consumed.
     * Idempotent.
     */
    public void setFreed() {
        this.freed = true;
        // A reader/listener waiting on this stream must observe the terminal
        // state even if the native readable edge has already been consumed.
        this.readPending = true;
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
     * Marks this stream as deregistered from the endpoint. Idempotent. In
     * addition to setting the flag, this latches the volatile {@code readPending}
     * readiness hint, clears the {@code socketWrapper} back-pointer to break the
     * wrapper/stream cycle, and releases any still-latched read/write interest
     * registrations on the parent connection (skipped if the wrapper was
     * constructed with a {@code null} connection). Callers that may race with
     * read/write notifications rely on the atomic interest-latch transition so
     * exactly one side releases the connection's re-arm registration.
     */
    public void setDeregistered() {
        this.deregistered = true;
        // A deregistered stream can still be observed by a parked reader as
        // a terminal condition; make the readiness hint visible before the
        // back-pointer is cleared.
        this.readPending = true;
        // Drop the socket wrapper back-pointer to break the wrapper/stream
        // cycle once the endpoint no longer owns the stream. Several close
        // paths invoke this while the stream is still in the connection maps
        // (and server-uni tombstones may remain until teardown), but those
        // paths capture the wrapper before invoking this method and re-arm
        // sweeps gate on the deregistered/freed flags before reading it.
        this.socketWrapper = null;
        // Release a write-interest latch abandoned by the close so the
        // connection's write re-arm index (re-arm sweep work set) stays
        // balanced; the CAS makes this race-free against the notify path
        // that normally clears the latch (exactly one of them sees the
        // true→false transition and releases the re-arm registration).
        QuicheConnectionWrapper conn = this.connection;
        if (conn != null) {
            if (clearWriteInterest()) {
                conn.releaseWriteRearm(this);
            }
            if (clearReadInterest()) {
                conn.removeReadInterestRearm(this);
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


    @Override
    public String toString() {
        return "QuicStream[id=" + streamId + ",type=" + streamType +
                ",readState=" + readState + "]";
    }
}
