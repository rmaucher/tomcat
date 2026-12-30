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
import java.lang.ref.Cleaner;
import java.nio.ByteBuffer;
import java.util.Objects;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

import org.apache.juli.logging.Log;
import org.apache.juli.logging.LogFactory;
import org.apache.tomcat.util.net.quic.QuicStream;
import org.apache.tomcat.util.openssl.openssl_h;
import org.apache.tomcat.util.res.StringManager;

/**
 * Wraps a QUIC stream (an {@code SSL *} representing a bidirectional or
 * unidirectional stream on a QUIC connection).
 * <p>
 * Each stream is associated with a parent {@link QuicConnectionWrapper}
 * (except for defensive wrappers constructed without one); normally it also
 * has its own {@link QuicPollItem} for event-driven I/O;
 * a stream that is rejected before registration (for example at the
 * concurrent-stream limit) has no poll item and is freed without being polled.
 */
public class QuicStreamWrapper implements QuicStream {

    private static final Log log = LogFactory.getLog(QuicStreamWrapper.class);
    private static final StringManager sm =
            StringManager.getManager(QuicOpenSSLEndpoint.class);
    private static final Cleaner cleaner = Cleaner.create();

    /**
     * The native SSL* pointer for this stream.
     */
    private final MemorySegment ssl;

    /**
     * The unique QUIC stream identifier.
     */
    private final long streamId;

    /**
     * Stream direction: {@link QuicPoll#SSL_STREAM_TYPE_READ},
     * {@link QuicPoll#SSL_STREAM_TYPE_WRITE}, or
     * {@link QuicPoll#SSL_STREAM_TYPE_BIDI}.
     */
    private final int streamType;

    /**
     * The parent connection.
     */
    private final QuicConnectionWrapper connection;

    /**
     * Poll item for this stream.
     */
    private QuicPollItem pollItem;

    /**
     * The stream's transport read buffer. Bidirectional request streams start
     * with {@code null} and allocate the configured buffer lazily on the first
     * actual read, so an attacker cannot open many empty request streams and
     * force one full read buffer per stream. Client-initiated (readable)
     * unidirectional streams still get their small initial buffer
     * (unknown-type reassembly) at construction; server-initiated write-only
     * unidirectional streams get an already-empty buffer (see
     * {@link #readBufferCapacity}).
     */
    private volatile ByteBuffer readBuffer;

    /**
     * Capacity to use when {@link #readBuffer} is lazily allocated. Zero for
     * wrappers whose read buffer is an already-empty buffer (rejected or
     * write-only streams).
     */
    private final int readBufferCapacity;

    /**
     * Write buffer for pending data to send on the stream. Not volatile: it is
     * written and read on the poll thread. There is no executor-worker
     * publication path for it in this transport: server-initiated
     * unidirectional streams get no socket wrapper/handler, and the only
     * other thread that can touch it (the stop thread) is serialized by the
     * poll-thread join. See the QuicStream.getWriteBuffer() contract.
     */
    private ByteBuffer writeBuffer;

    /**
     * Absolute monotonic time (System.nanoTime()) after which the deferred
     * stream SSL free must not be postponed for unacknowledged send bytes.
     * Zero until the deferred drain first claims the stream (see
     * QuicNativeMailbox.drainPendingStreamDrains): queueing a stream for a
     * deferred drain does NOT arm it, so a handler's own execution time is
     * never counted against the bound. Atomic so repeated claims/re-queues
     * cannot extend the deadline: the first CAS wins and later ones leave the
     * original bound in place.
     */
    private final AtomicLong streamDrainDeadlineNanos = new AtomicLong();

    /**
     * Current read state of the stream.
     */
    private volatile ReadState readState;

    /**
     * Stream ownership claim: set for the duration of a dispatch, a teardown
     * free, or a native-release attempt; inline native frees and dispatches
     * claim it atomically to serialize against each other. The Cleaner's
     * {@link DeferredStreamFree} deliberately does not claim it (see its
     * javadoc). The closed-mailbox inline free in
     * {@code QuicNativeMailbox.queueStreamDrain} DOES claim it atomically,
     * through {@link #freeSslIfIdle()} (see that method's javadoc).
     */
    private final AtomicBoolean processing = new AtomicBoolean(false);

    /**
     * Claim-retry tasks parked while another thread owns the processing flag.
     * {@code scheduleStreamDispatch()} registers its task here before
     * attempting the claim; the dispatch that releases the claim (or a close
     * path that clears it) drains and re-submits them. Re-submitting into the
     * mailbox drain from the retry task itself would make that drain loop
     * never terminate and starve the poll thread.
     * <p>
     * Not every claim release goes through a dispatcher: {@link #freeSslIfIdle()}
     * (and the mailbox's deferred drain) clear the claim without draining this
     * queue. For those paths the safety argument is not "no waiter can be
     * parked" - the deferred drain runs on a live poll thread, where a waiter
     * can be parked - but that a released claim is always observable by the
     * waiter: every stream the deferred drain can claim was deregistered before
     * it was queued (all QuicNativeMailbox.queueStreamDrain call sites, used by
     * QuicOpenSSLEndpoint, deregister first), and a waiter that loses the CAS re-checks
     * isFreed()/isDeregistered()/wrapper.isClosed() before deciding to stay
     * parked, so it releases its active-handler reference instead of waiting
     * for a wake that never comes. For the freeSslIfIdle() shutdown and
     * never-dispatched paths the poll thread is gone or was never involved, so
     * no waiter can be re-run at all. A caller on a running endpoint that
     * releases a claim on a stream that is still live and tracked MUST drain
     * and wake the waiters itself (as
     * {@code QuicConnectionWrapper.closeAllStreams()} and the endpoint's
     * claim-release paths do); otherwise each parked waiter holds a connection
     * active-handler reference that is never released.
     */
    private final ConcurrentLinkedQueue<Runnable> claimWaiters =
            new ConcurrentLinkedQueue<>();


    /**
     * Registers a claim-retry task to be re-run when the processing flag is
     * released. Callers add the waiter before attempting the claim so a
     * release racing the attempt cannot miss it.
     *
     * @param waiter The retry task
     */
    void addClaimWaiter(Runnable waiter) {
        claimWaiters.add(waiter);
    }


    /**
     * Removes a claim-retry task that no longer needs a wake.
     *
     * @param waiter The task to remove
     */
    void removeClaimWaiter(Runnable waiter) {
        claimWaiters.remove(waiter);
    }


    /**
     * Takes one pending claim-retry task, or {@code null} when none is
     * waiting.
     *
     * @return The next parked task, or {@code null}
     */
    Runnable pollClaimWaiter() {
        return claimWaiters.poll();
    }


    /**
     * Atomically compares and sets the processing flag: updates it from
     * {@code expect} to {@code update} when the current value is
     * {@code expect}. Callers conventionally claim the flag with
     * {@code (false, true)}; a {@code (true, false)} release must be paired
     * with a claim-waiter wake (see {@link #claimWaiters}), because neither
     * this method nor {@link #clearProcessing()} wakes parked waiters.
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
     * Whether a handler (or a teardown/drain path) currently owns the
     * stream's processing claim.
     *
     * @return {@code true} if the processing flag is set
     */
    public boolean isProcessing() {
        return processing.get();
    }


    /**
     * Clears the processing flag.
     */
    public void clearProcessing() {
        processing.set(false);
    }

    /**
     * Whether this stream has been concluded (FIN sent).
     */
    private volatile boolean concluded;

    /**
     * One-shot ownership/attempt flag for freeing the native SSL object. Set
     * to {@code true} before {@code SSL_free()} is invoked; a failed
     * {@code SSL_free()} leaves it {@code true} even though the native object
     * may still be alive, and records the failure on the owning connection's
     * sticky {@code streamFreeFailed} flag. Callers must therefore consult that
     * connection failure flag (not {@link #isFreed()} alone) before assuming
     * native resources were released.
     * <p>
     * An {@link AtomicBoolean} shared with the Cleaner's {@link State} so the
     * State can check/set the flag WITHOUT holding a strong reference to this
     * wrapper. Holding the wrapper strongly from the (static) Cleaner would
     * keep every stream (and its connection) alive forever.
     */
    private final AtomicBoolean freed = new AtomicBoolean(false);

    /**
     * Whether the endpoint has removed this stream from its bookkeeping
     * (stream map, poll set and wrapper map). Normally set on the poll thread
     * by {@code QuicOpenSSLEndpoint.deregisterStream()} and close/reject paths,
     * but also set by {@code stopInternal()} on the stop thread after
     * poll-thread join and by {@code QuicConnectionWrapper.closeAllStreams()}
     * (poll thread, stop/start thread after poll stop, or the last completing
     * worker), which is why it is volatile. A worker thread that is still
     * processing the stream when deregistration happens defers the SSL free
     * until it stops touching the native object.
     */
    private volatile boolean deregistered;

    /**
     * Whether this is the primary server-initiated unidirectional stream
     * (protocol index 0; for HTTP/3 the server control stream). The endpoint
     * writes its protocol data (SETTINGS, stream retirement notifications)
     * on this stream.
     */
    private volatile boolean primaryUniStream;

    /**
     * The protocol-assigned index of a server-initiated unidirectional stream
     * (for HTTP/3: 0 control, 1 QPACK encoder, 2 QPACK decoder), or -1 for
     * every other stream. Unlike the QUIC stream ID, this index is assigned by
     * {@code QuicConnectionManager.nextServerUniStream()} and must be used for
     * protocol notifications because the two are not guaranteed to be in
     * the same order.
     */
    private volatile int serverUniIndex = -1;


    /**
     * Creates a new stream wrapper.
     *
     * @param ssl        The SSL* pointer for the stream
     * @param streamId   The QUIC stream ID
     * @param streamType The stream type (read, write, bidi)
     * @param connection The parent connection
     * @param buffer     The read buffer, or {@code null} to allocate it lazily
     * @param readBufferCapacity Capacity for a lazily allocated read buffer
     */
    public QuicStreamWrapper(MemorySegment ssl, long streamId, int streamType,
            QuicConnectionWrapper connection, ByteBuffer buffer,
            int readBufferCapacity) {
        this.ssl = ssl;
        this.streamId = streamId;
        this.streamType = streamType;
        this.connection = connection;
        this.readBuffer = buffer;
        this.readBufferCapacity = readBufferCapacity;
        this.writeBuffer = null;
        this.readState = ReadState.OK;
        this.concluded = false;
        this.primaryUniStream = false;

        // Pass the shared freed flag (NOT 'this' / the connection) so the
        // Cleaner does not keep this wrapper (or its connection) strongly
        // reachable. The endpoint's cleaner-stream-free queue lets the
        // Cleaner defer the free decision to the poll thread (serialized
        // with connection teardown) instead of calling SSL_free on the GC
        // thread, where it can race the teardown sequence and double-free
        // the stream.
        QuicOpenSSLEndpoint endpoint =
                (connection != null) ? connection.getEndpoint() : null;
        AtomicBoolean connectionStreamFreeFailed =
                (connection != null) ? connection.getStreamFreeFailedFlag() : null;
        State state = new State(ssl, this.freed, connectionStreamFreeFailed,
                (endpoint != null) ? endpoint.getCleanerStreamFrees() : null);
        cleaner.register(this, state);
    }


    /**
     * Returns the native SSL* pointer for this stream.
     *
     * @return The SSL* pointer
     */
    public MemorySegment getSsl() {
        return ssl;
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
     * Returns the stream type.
     *
     * @return The stream type constant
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
    public QuicConnectionWrapper getConnection() {
        return connection;
    }


    /**
     * Returns the absolute deadline after which a deferred stream-SSL free
     * must no longer wait for the peer to acknowledge the stream's send
     * buffer, or {@code 0} while the deferred drain has not yet claimed this
     * stream.
     *
     * @return The drain deadline in {@link System#nanoTime()} terms
     */
    long getStreamDrainDeadlineNanos() {
        return streamDrainDeadlineNanos.get();
    }


    /**
     * Sets the deferred-drain deadline if none has been set yet. Called by the
     * deferred drain when it first claims the stream (which may be long after
     * the enqueue, and always after the owning handler has released the
     * claim), so the bound starts at claim release and cannot be extended by
     * later re-queues. The atomic compare-and-set keeps the first deadline
     * armed (first CAS wins), so concurrent/repeated claims cannot overwrite
     * or extend it; it does not compare deadline magnitudes.
     *
     * @param deadline The absolute {@link System#nanoTime()} deadline
     */
    void setStreamDrainDeadlineIfUnsetNanos(long deadline) {
        streamDrainDeadlineNanos.compareAndSet(0L, deadline);
    }


    /**
     * Returns the poll item for this stream.
     *
     * @return The poll item
     */
    public QuicPollItem getPollItem() {
        return pollItem;
    }


    /**
     * Sets the poll item for this stream.
     *
     * @param pollItem The poll item
     */
    public void setPollItem(QuicPollItem pollItem) {
        this.pollItem = pollItem;
    }


    /**
     * Returns the read buffer, allocating the configured buffer on first use
     * when this is a lazily buffered bidirectional stream.
     *
     * @return The read ByteBuffer
     */
    public ByteBuffer getReadBuffer() {
        ByteBuffer current = readBuffer;
        if (current != null) {
            return current;
        }
        synchronized (this) {
            current = readBuffer;
            if (current == null) {
                current = ByteBuffer.allocate(readBufferCapacity);
                readBuffer = current;
            }
            return current;
        }
    }


    /**
     * Returns the read buffer if it has already been allocated, without
     * triggering lazy allocation.
     *
     * @return The read buffer, or {@code null} when it has not been allocated
     */
    public ByteBuffer peekReadBuffer() {
        return readBuffer;
    }


    /**
     * Grows the read buffer, preserving buffered put-mode bytes. Used by
     * client unidirectional streams that started with a small buffer while
     * their type was unknown: identified control/QPACK streams need the full
     * configured re-assembly window. Must be called on the poll thread when no
     * caller holds the old buffer for further use.
     *
     * @param capacity The requested capacity; ignored when {@code <= 0}.
     *                 Allocates a buffer of the requested capacity when the
     *                 read buffer has not been allocated yet, otherwise ignored
     *                 when not larger than the current capacity
     */
    public void growReadBuffer(int capacity) {
        if (capacity <= 0) {
            return;
        }
        ByteBuffer current = readBuffer;
        if (current == null) {
            readBuffer = ByteBuffer.allocate(capacity);
            return;
        }
        if (capacity <= current.capacity()) {
            return;
        }
        ByteBuffer grown = ByteBuffer.allocate(capacity);
        transferPutMode(current, grown);
        readBuffer = grown;
    }


    /**
     * Shrinks the read buffer while it is empty. Used after a client
     * unidirectional stream is identified as an unknown type whose data is
     * discarded, so open unknown streams do not retain the full configured
     * re-assembly buffer each. Must be called on the poll thread when the
     * buffer holds no unconsumed bytes.
     *
     * @param capacity The requested capacity; ignored when {@code <= 0}, when
     *                 the read buffer is {@code null}, or when not smaller
     *                 than the current capacity. The caller must pass an empty
     *                 freshly-compacted put-mode buffer (position 0, limit ==
     *                 capacity); a flipped full read-mode buffer has the same
     *                 position/limit values and cannot be distinguished here, so
     *                 callers must not shrink while unconsumed bytes exist.
     *
     * @throws IllegalStateException if the read buffer is not an empty
     *         put-mode buffer ({@code position != 0} or {@code limit !=
     *         capacity})
     */
    public void shrinkReadBuffer(int capacity) {
        ByteBuffer current = readBuffer;
        if (current == null || capacity <= 0 ||
                capacity >= current.capacity()) {
            return;
        }
        if (current.position() != 0 || current.limit() != current.capacity()) {
            // Defensive check for an obviously non-empty/read-mode buffer;
            // ByteBuffer has no queryable mode flag, so callers must guarantee
            // a freshly compacted empty put-mode buffer.
            throw new IllegalStateException(
                    "shrinkReadBuffer requires an empty put-mode buffer: "
                            + "position=" + current.position() +
                            ", limit=" + current.limit() +
                            ", capacity=" + current.capacity());
        }
        readBuffer = ByteBuffer.allocate(capacity);
    }


    /**
     * Moves buffered bytes from a put-mode source buffer into a destination
     * buffer, restoring the source's put-mode protocol
     * ({@code [0, position)} occupied, limit == capacity) on the way out.
     * This is the single implementation of the pre-read hand-over used by
     * {@code prefetchStreamData()}, {@code fillReadBufferDirect()} and
     * {@code growReadBuffer()}; the copy restores the source's put-mode
     * invariant on both success and failure.
     * <p>
     * The copy is bound to the destination's remaining space; bytes that do
     * not fit stay buffered at the head of the source, ready for the next
     * hand-over.
     *
     * @param src The put-mode source buffer. On return it is in put mode
     *            again, holding any undelivered remainder at the head
     * @param dst The destination buffer, expected in write mode; delivered
     *            bytes are appended through its position/limit
     *
     * @return The number of bytes transferred
     */
    static int transferPutMode(ByteBuffer src, ByteBuffer dst) {
        int available = src.position();
        if (available == 0) {
            return 0;
        }
        int toCopy = Math.min(available, dst.remaining());
        if (toCopy == 0) {
            // Destination full: the old duplicated bodies ran the flip/put/
            // compact round-trip here, which is a state-preserving no-op.
            return 0;
        }
        src.flip();
        src.limit(toCopy);
        try {
            dst.put(src);
        } finally {
            // Restore the documented put-mode invariant even if the
            // destination rejected the copy (for example a read-only or
            // concurrently modified buffer). Leaving the source flipped would
            // make the next read treat the retained bytes as empty and
            // overwrite them with fresh native data.
            src.limit(available);
            src.compact();
        }
        return toCopy;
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
     * Sets the current read state. Called by the endpoint with the state
     * mapped from the native stream state.
     *
     * @param state The read state
     *
     * @throws NullPointerException if {@code state} is {@code null}
     */
    public void setReadState(ReadState state) {
        this.readState = Objects.requireNonNull(state, "state");
    }


    /**
     * Maps a native stream state (an {@code SSL_STREAM_STATE_*} value
     * reported by the OpenSSL QUIC API) to the transport-neutral
     * {@link QuicStream.ReadState}.
     *
     * @param state The native stream read state constant
     *
     * @return The mapped read state, or {@code null} for
     *         {@code SSL_STREAM_STATE_NONE}/unknown values (a failed state
     *         query or a non-stream object); callers must not overwrite a
     *         cached terminal state with that result
     */
    static ReadState mapNativeState(int state) {
        return switch (state) {
            // WRONG_DIR means "not readable in this direction"; it cannot be
            // reported for a read-eligible stream (R events are only delivered
            // for read-capable streams), so it maps to the neutral OK state.
            case QuicPoll.SSL_STREAM_STATE_OK, QuicPoll.SSL_STREAM_STATE_WRONG_DIR -> ReadState.OK;
            case QuicPoll.SSL_STREAM_STATE_FINISHED -> ReadState.FINISHED;
            case QuicPoll.SSL_STREAM_STATE_RESET_LOCAL -> ReadState.RESET_LOCAL;
            case QuicPoll.SSL_STREAM_STATE_RESET_REMOTE -> ReadState.RESET_REMOTE;
            case QuicPoll.SSL_STREAM_STATE_CONN_CLOSED -> ReadState.CONN_CLOSED;
            default -> null;
        };
    }


    /**
     * Checks if this stream has been concluded.
     *
     * @return {@code true} if FIN was sent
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
     * Checks whether the stream type permits reading (a capability check based
     * on the stream direction, not current event readiness).
     *
     * @return {@code true} if the stream supports reading
     */
    public boolean isReadable() {
        return (streamType & QuicPoll.SSL_STREAM_TYPE_READ) != 0;
    }


    /**
     * Checks whether the stream type permits writing (a capability check based
     * on the stream direction, not current event readiness).
     *
     * @return {@code true} if the stream supports writing
     */
    public boolean isWritable() {
        return (streamType & QuicPoll.SSL_STREAM_TYPE_WRITE) != 0;
    }


    /**
     * Checks whether the one-shot native SSL free has been claimed. Native
     * operations against a freed SSL object are undefined; code paths that may
     * race with connection teardown must check this first and fail fast. This
     * flag remains {@code true} if {@code SSL_free()} threw, leaving the native
     * SSL possibly alive; callers must also check the owning connection's
     * sticky stream-free failure flag before assuming resources are released.
     *
     * @return true if the stream's native SSL free was claimed
     */
    @Override
    public boolean isFreed() {
        return freed.get();
    }

    /**
     * Marks this stream as deregistered from the endpoint.
     */
    public void setDeregistered() {
        this.deregistered = true;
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
     * Frees the native stream SSL object exactly once, atomically. The
     * instance method is called by {@code freeSslIfIdle()} and by the
     * mailbox's {@code drainPendingStreamDrains()}; {@code closeStream()} and
     * {@code closeStreamByHandler()} reach it indirectly through
     * {@code queueStreamDrain()}. The Cleaner's {@link DeferredStreamFree} and
     * {@code freeSslIfIdle()} both route through the shared static
     * {@code freeSslOnce(MemorySegment, AtomicBoolean, AtomicBoolean)} guard,
     * so {@code SSL_free} still runs at most once even if explicit cleanup and
     * the Cleaner race. A stream SSL holds a reference on the owning
     * connection, so it must be freed before the connection SSL (per
     * SSL_new_stream(3)); {@code SSL_free} on the connection does not free its
     * streams. A throwing {@code SSL_free()} leaves the freed flag set and
     * records the failure on the owning connection's sticky
     * {@code streamFreeFailed} flag; the native object may still be alive and
     * the connection must be retained accordingly.
     */
    public void freeSslOnce() {
        freeSslOnce(ssl, freed,
                connection == null ? null : connection.getStreamFreeFailedFlag());
    }


    /**
     * Shared single-free guard used by the explicit free path and the
     * Cleaner's {@link DeferredStreamFree}, so both copies cannot drift on the
     * freed CAS or the connection stream-free-failure flag.
     *
     * @param ssl                       The stream SSL
     * @param freed                     Shared freed flag
     * @param connectionStreamFreeFailed Shared connection failure flag, or
     *                                  {@code null} when there is no connection
     */
    static void freeSslOnce(MemorySegment ssl, AtomicBoolean freed,
            AtomicBoolean connectionStreamFreeFailed) {
        if (freed.getAndSet(true)) {
            return;
        }
        try {
            openssl_h.SSL_free(ssl);
        } catch (Throwable t) {
            if (connectionStreamFreeFailed != null) {
                // A failed SSL_free may have left the native stream object
                // alive. Keep the connection SSL retained/leaked rather than
                // freeing it while a stream may still reference it.
                connectionStreamFreeFailed.set(true);
            }
            throw t;
        }
    }

    /**
     * The single primitive for freeing a stream SSL from a teardown path. It
     * atomically claims the processing flag; if this call wins it frees the
     * native SSL (via {@link #freeSslOnce()}, the same once-guard shared with
     * the Cleaner) and releases the claim, otherwise it frees nothing. Every
     * connection/stream teardown sequence that frees a stream SSL "claim →
     * free → release" inline must go through here: the claim was historically
     * written as a plain {@code isProcessing()} read in one copy, which raced a
     * worker's {@code compareAndSetProcessing} claim and freed the SSL under a
     * running handler (a fixed use-after-free). Keeping the claim atomic in one
     * place stops that divergence from recurring.
     * <p>
     * A throw from the free propagates to the caller after the claim is
     * released, so a teardown loop may choose to skip freeing the owning
     * connection (per {@code SSL_new_stream(3)} the connection must not be
     * freed while a stream SSL may still be alive).
     * <p>
     * This method clears the claim without draining {@link #claimWaiters}.
     * It is only valid where no claim-retry waiter can be parked: a shutdown
     * after the poll thread has stopped, a never-dispatched wrapper, or the
     * mailbox-closed fallback. A caller on a running endpoint must drain and
     * wake the waiters itself first; otherwise a parked waiter's
     * active-handler reference is never released and the owning connection is
     * retained.
     *
     * @return {@code true} if this call acquired the processing claim and the
     *         one-shot free was claimed/settled (by this call or by an earlier
     *         free path); {@code false} if the processing claim is held, either
     *         by an executor worker or transiently by another teardown path (a
     *         concurrent {@code freeSslIfIdle()} call, or the mailbox drain's
     *         CAS). In the concurrent-teardown case the stream may in fact
     *         already be freed by the other caller, so a caller must treat
     *         {@code false} conservatively (retain or defer) rather than as a
     *         guarantee that a worker will complete this free. If an earlier
     *         {@code SSL_free()} failed, {@code freed} remains {@code true}
     *         even though the native object may still be alive; callers must
     *         consult the connection's sticky stream-free failure flag, not
     *         this return value. The owning connection may still carry a sticky
     *         stream-free failure from a different stream; callers retain the
     *         connection based on that flag, not on this return value. A free
     *         failure raised by this call is thrown, not reported as
     *         {@code false}.
     */
    public boolean freeSslIfIdle() {
        if (!compareAndSetProcessing(false, true)) {
            return false;
        }
        try {
            freeSslOnce();
        } finally {
            clearProcessing();
        }
        return isFreed();
    }

    /**
     * Sets whether this is the primary server-initiated unidirectional
     * stream (protocol index 0, e.g. the HTTP/3 control stream).
     *
     * @param primaryUniStream {@code true} if this is the primary server
     *            unidirectional stream
     */
    public void setPrimaryUniStream(boolean primaryUniStream) {
        this.primaryUniStream = primaryUniStream;
    }

    /**
     * Checks if this is the primary server-initiated unidirectional stream
     * (protocol index 0, e.g. the HTTP/3 control stream).
     *
     * @return {@code true} if this is the primary server unidirectional
     *         stream
     */
    public boolean isPrimaryUniStream() {
        return primaryUniStream;
    }


    /**
     * Returns the protocol-assigned index of this server-initiated
     * unidirectional stream.
     *
     * @return The protocol index, or {@code -1} for a non-server-unidirectional
     *         stream
     */
    int getServerUniIndex() {
        return serverUniIndex;
    }


    /**
     * Records the protocol-assigned index of this server-initiated
     * unidirectional stream.
     *
     * @param serverUniIndex The protocol index
     */
    void setServerUniIndex(int serverUniIndex) {
        this.serverUniIndex = serverUniIndex;
    }


    /**
     * Returns the SSL pointer address for use as a map key.
     *
     * @return The SSL pointer address
     */
    public long getSslAddress() {
        return ssl.address();
    }


    @Override
    public String toString() {
        return "QuicStream[id=" + streamId + ",type=" + streamType +
                ",readState=" + readState + "]";
    }


    /**
     * A deferred native free request for a stream whose wrapper became
     * phantom-reachable before any close path freed it. The free decision is
     * made on the endpoint's poll thread, or on the single permitted cleanup
     * thread after the poll loop has stopped/joined (where the stream teardown
     * sequence {@code setClosed()} → {@code closeAllStreams()} →
     * {@code SSL_free(conn)} also runs), so it can no longer interleave with
     * connection teardown and double-free the stream. Reaching the request
     * means the wrapper was
     * phantom-reachable: no worker task can be using the stream, so no
     * processing claim is needed for the free to be safe. Carries only the
     * shared flags (never the wrapper or connection) so nothing keeps the
     * wrapper reachable.
     */
    static final class DeferredStreamFree {

        private final MemorySegment ssl;
        private final AtomicBoolean freed;
        private final AtomicBoolean connectionStreamFreeFailed;

        DeferredStreamFree(MemorySegment ssl, AtomicBoolean freed,
                AtomicBoolean connectionStreamFreeFailed) {
            this.ssl = ssl;
            this.freed = freed;
            this.connectionStreamFreeFailed = connectionStreamFreeFailed;
        }

        void run() {
            // Shared single-free guard: CASes with every other free path
            // (closeStream, closeAllStreams, finishStreamDispatch,
            // stopInternal), and the free is NOT skipped when the owning
            // connection is closing: per SSL_new_stream(3) every stream SSL
            // (which holds a reference on the connection) must be freed
            // before the connection SSL, and closeAllStreams() deliberately
            // skips streams whose handler is still running - so a closing
            // connection can still be waiting on this free.
            freeSslOnce(ssl, freed, connectionStreamFreeFailed);
        }
    }


    /**
     * State object for Cleaner-based native resource cleanup.
     */
    private static class State implements Runnable {
        private final MemorySegment ssl;
        // Shared freed flag (NOT the wrapper) so this State does not keep the
        // QuicStreamWrapper strongly reachable from the static Cleaner.
        private final AtomicBoolean freed;
        // Shared connection stream-free-failure flag (NOT the wrapper or
        // connection) so a deferred free failure can retain the connection.
        private final AtomicBoolean connectionStreamFreeFailed;
        // The endpoint's poll-thread queue for deferred stream frees (NOT the
        // endpoint) so the free decision is serialized with connection teardown
        // on the poll thread or the single permitted cleanup thread after the
        // poll loop has stopped. May be null if no endpoint was available.
        private final ConcurrentLinkedQueue<DeferredStreamFree> cleanerStreamFrees;

        State(MemorySegment ssl, AtomicBoolean freed,
                AtomicBoolean connectionStreamFreeFailed,
                ConcurrentLinkedQueue<DeferredStreamFree> cleanerStreamFrees) {
            this.ssl = ssl;
            this.freed = freed;
            this.connectionStreamFreeFailed = connectionStreamFreeFailed;
            this.cleanerStreamFrees = cleanerStreamFrees;
        }

        @Override
        public void run() {
            // Never call SSL_free on the GC thread: hand the request to the
            // endpoint's deferred-free queue, where it is drained by the poll
            // thread while the loop is alive, or by the single permitted
            // cleanup thread after the loop has stopped. The queue is only
            // null for a wrapper constructed without a connection/endpoint;
            // such a wrapper has no drain thread to defer to, so leave the
            // native stream SSL allocated (and log it) rather than violating
            // OpenSSL's single-threaded QUIC object contract. The endpoint
            // never constructs a wrapper without wiring the connection first,
            // so the fallback is defensive, not a live path.
            //
            // No wake-descriptor kick here on purpose: a kick would need the
            // State to hold the endpoint (or its wakeup), defeating the
            // minimal-reachability design of this class. The queued free is
            // drained by the next deferred-queue drain on the poll thread, or
            // after the loop has stopped by the permitted cleanup thread;
            // enqueued during an in-progress wait, it waits out at most that
            // wait - bounded by the loop's idle-rate timeout, or pollTimeoutMs
            // while the endpoint is busy (see
            // QuicNativeMailbox.hasDeferredStreamFrees).
            if (freed.get()) {
                // The explicit free paths already released the native SSL;
                // skip a no-op request that would otherwise accumulate in
                // the deferred-free queue after the endpoint has stopped.
                return;
            }
            if (cleanerStreamFrees != null) {
                cleanerStreamFrees.add(new DeferredStreamFree(ssl, freed,
                        connectionStreamFreeFailed));
            } else {
                // Never call SSL_free on the Cleaner thread: leaving the
                // native stream allocated is safer than touching OpenSSL
                // outside the poll-thread confinement. This fallback is
                // defensive only (endpoint streams always carry a connection
                // with an endpoint queue), so log it instead of leaking
                // silently.
                log.warn(sm.getString("quicEndpoint.cleanerFreeSkipped"));
            }
        }
    }
}
