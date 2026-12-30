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

import java.io.EOFException;
import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.util.concurrent.Callable;
import java.util.concurrent.ConcurrentLinkedDeque;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.locks.ReentrantLock;

import org.apache.juli.logging.Log;
import org.apache.juli.logging.LogFactory;
import org.apache.tomcat.util.ExceptionUtils;
import org.apache.tomcat.util.net.ApplicationBufferHandler;
import org.apache.tomcat.util.net.SSLSupport;
import org.apache.tomcat.util.net.SendfileDataBase;
import org.apache.tomcat.util.net.SendfileState;
import org.apache.tomcat.util.net.SocketBufferHandler;
import org.apache.tomcat.util.net.SocketWrapperBase;
import org.apache.tomcat.util.net.WriteBuffer;
import org.apache.tomcat.util.net.quic.QuicSocketWrapper;
import org.apache.tomcat.util.net.quic.QuicStream;
import org.apache.tomcat.util.res.StringManager;

/**
 * Socket wrapper for a QUIC stream on the quiche transport. Wraps a
 * {@link QuicheStreamWrapper} to provide the {@link SocketWrapperBase}
 * behaviour expected by {@code AbstractProtocol} and the generic QUIC view
 * declared by {@link QuicSocketWrapper}, which this class extends.
 * <p>
 * This is the quiche port of
 * {@code org.apache.tomcat.util.net.quic.openssl.QuicOpenSSLSocketWrapper}:
 * the same read/write buffering, wake-up and interest semantics, with the
 * native calls expressed through the quiche stream API on the parent
 * connection ({@code quiche_conn_stream_recv/send/shutdown}) instead of the
 * OpenSSL per-stream {@code SSL} objects.
 */
public class QuicheSocketWrapper extends QuicSocketWrapper
        implements WriteBuffer.Sink {

    private static final Log log = LogFactory.getLog(QuicheSocketWrapper.class);
    private static final StringManager sm = StringManager.getManager(QuicheSocketWrapper.class);

    /**
     * writeChunk() result: the stream is in a terminal state (reset,
     * finished or connection closed).
     */
    private static final int WRITE_TERMINAL = -2;

    /**
     * Maximum size of the staging buffer used by a direct-path read. A single
     * native read returns up to the staging capacity of bytes from quiche's
     * coalesced stream receive buffer (which may span several STREAM frames).
     * Sizing the staging buffer to the caller's whole remaining space (up to
     * the HTTP/3 processor's 64 KiB input buffer) would only increase the
     * transient per-read heap allocation; reads report partial results, so
     * a bounded staging buffer is correct and the caller loops to drain the
     * stream.
     */
    private static final int DIRECT_READ_STAGING_LIMIT = 16 * 1024;

    /**
     * The endpoint that owns this wrapper.
     */
    private final QuicheEndpoint endpoint;

    /**
     * Lazily created SSL support. Not synchronized: calls are serialised per
     * stream by the dispatch claim today, but if that serialisation ever
     * weakens, concurrent first calls can each construct a QuicheSSLSupport (one
     * discarded). The object is stateless and the field is volatile for safe
     * publication of whichever instance wins.
     */
    private volatile QuicheSSLSupport sslSupport;

    /**
     * Whether a write-side reset has succeeded or its outcome is uncertain.
     * Once set, new writes and write-interest registrations fail closed.
     */
    private volatile boolean writeReset;

    /**
     * Whether a reset hop is currently in flight. Unlike {@link #writeReset},
     * this does not suppress registrations: a reset that is definitively
     * rejected must leave any concurrent write interest intact for retry.
     */
    private volatile boolean resetInProgress;

    /**
     * Serializes every operation that touches the shared write staging
     * buffer ({@code socketBufferHandler} and
     * {@code nonBlockingWriteBuffer}). This is the QUIC equivalent of the
     * write lock in HTTP/2's {@code Stream.StreamOutputBuffer}.
     * <p>
     * The lock is held across blocking poll-thread hops. During a shutdown,
     * a poll-thread inline dispatch (executor == null) can call close() while
     * the owning worker waits for such a hop. To avoid stalling the entire
     * transport, {@link #doClose()} uses {@code tryLock()} on the poll thread
     * and skips cleanup when a worker owns the lock; teardown owns the stream.
     */
    private final ReentrantLock writeLock = new ReentrantLock();

    /**
     * Serializes socket read-buffer access with {@link #doClose()}. The read
     * paths use {@link SocketBufferHandler} methods (including the inherited
     * {@code populateReadBuffer()}), so the field must not be cleared while a
     * read is in progress; {@link #doClose()} takes this lock immediately
     * before clearing it. Keeping this separate from {@link #writeLock} avoids
     * blocking a reader behind a long blocking write.
     */
    private final ReentrantLock readLock = new ReentrantLock();

    /*
     * Bytes accepted by read hops into their staging buffers are published
     * here in read mode. The poll task publishes each buffer before completing
     * its hop, including when the calling thread has already abandoned that
     * hop; the concurrent deque makes that publication safe without taking
     * readLock on the poll thread. Readers drain it under readLock, while
     * readiness probes can observe the queue without blocking.
     */
    private final ConcurrentLinkedDeque<ByteBuffer> pendingReadBytes =
            new ConcurrentLinkedDeque<>();

    /**
     * Creates a new socket wrapper for a QUIC stream.
     *
     * @param stream   The underlying QUIC stream
     * @param endpoint The owning QUIC endpoint
     */
    public QuicheSocketWrapper(QuicheStreamWrapper stream, QuicheEndpoint endpoint) {
        super(stream, endpoint);
        this.endpoint = endpoint;
        // The write staging buffer only feeds doWrite(), which forwards to the
        // quiche transmit queue; matching the configured application write
        // buffer avoids a per-request 64 KiB allocation for the common small
        // response. This trades a higher poll-thread hand-off frequency on
        // large responses (one hop per staging-buffer fill) for the smaller
        // per-stream allocation; the OpenSSL transport makes the opposite
        // trade-off with a 64 KiB floor.
        this.socketBufferHandler = new SocketBufferHandler(
                endpoint.getSocketProperties().getAppReadBufSize(),
                Math.max(8192, endpoint.getSocketProperties().getAppWriteBufSize()),
                false);
        QuicheConnectionWrapper conn = stream.getConnection();
        if (conn != null) {
            // Display-side copies: IPv4 peers on a dual-stack wildcard bind
            // arrive with v4-mapped IPv6 addresses; present the dotted IPv4
            // form the java.net transports present (the connection keeps the
            // mapped form for the native sockaddr paths).
            this.remoteAddress = QuicheBindings.unmapIpv4Mapped(conn.getRemoteAddress());
            this.localAddress = QuicheBindings.unmapIpv4Mapped(conn.getLocalAddress());
            if (this.localAddress != null && this.localAddress.getPort() == 0) {
                // IP_PKTINFO/IPV6_PKTINFO carries no port, so the connection's
                // local address parsed from the datagram has port 0. Restore
                // the listener port for request/access-log reporting.
                int localPort = endpoint.getLocalPort();
                if (localPort > 0 && this.localAddress.getAddress() != null) {
                    this.localAddress = new InetSocketAddress(
                            this.localAddress.getAddress(), localPort);
                }
            }
            // Deliberately do not copy the connection's negotiated protocol
            // to the stream wrapper (see the OpenSSL endpoint's note):
            // AbstractProtocol would try to resolve it as an upgrade.
        }
    }


    /**
     * {@inheritDoc}
     */
    @Override
    public QuicheStreamWrapper getQuicStream() {
        return getSocket();
    }


    /**
     * {@inheritDoc}
     * <p>
     * Narrows the socket to the concrete stream wrapper type used by this
     * endpoint.
     */
    @Override
    public QuicheStreamWrapper getSocket() {
        return (QuicheStreamWrapper) super.getSocket();
    }


    @Override
    public boolean hasBufferedReadData() {
        if (isClosed()) {
            return false;
        }
        if (readLock.tryLock()) {
            try {
                if (!pendingReadBytes.isEmpty()) {
                    return true;
                }
                SocketBufferHandler handler = socketBufferHandler;
                if (handler != null && !handler.isReadBufferEmpty()) {
                    return true;
                }
                QuicheStreamWrapper stream = getSocket();
                return stream != null && !stream.isFreed() &&
                        !stream.isDeregistered() &&
                        stream.hasBufferedReadData();
            } finally {
                readLock.unlock();
            }
        }
        // Lock busy (worker owns the handler buffer and may itself be waiting
        // for the poll thread): answer only from data observable without
        // blocking.
        if (!pendingReadBytes.isEmpty()) {
            return true;
        }
        SocketBufferHandler handler = socketBufferHandler;
        if (handler != null && !handler.isReadBufferEmpty()) {
            return true;
        }
        QuicheStreamWrapper stream = getSocket();
        return stream != null && !stream.isFreed() && !stream.isDeregistered() &&
                stream.hasBufferedReadData();
    }


    @Override
    public boolean hasDataToWrite() {
        if (writeReset || isClosed() || socketBufferHandler == null) {
            return false;
        }
        return super.hasDataToWrite();
    }


    /**
     * Returns the stream backing this wrapper iff its transport state is
     * safe to touch: the stream is present, not freed, and the parent
     * connection is neither closed nor freed. Callers translate a
     * {@code null} result into their own contract: read paths throw
     * {@code EOFException}, write paths throw {@code IOException}, and the
     * best-effort paths return their own contract: {@code concludeStream()}
     * returns without action, while {@code resetStream()} and
     * {@code shutdownRead()} return {@code false}. {@code processSendfile} does
     * not call this method (it fails closed before any native I/O).
     *
     * @return the live stream, or {@code null} if it must not be touched
     */
    private QuicheStreamWrapper liveStream() {
        QuicheStreamWrapper stream = getSocket();
        if (stream == null || stream.isFreed() || stream.isDeregistered()) {
            return null;
        }
        QuicheConnectionWrapper conn = stream.getConnection();
        if (conn == null || conn.isClosed() || conn.isFreed()) {
            return null;
        }
        return stream;
    }


    /**
     * {@inheritDoc}
     */
    @Override
    public QuicheConnectionWrapper getConnection() {
        QuicheStreamWrapper stream = getSocket();
        return (stream != null) ? stream.getConnection() : null;
    }


    /**
     * Runs a native QUIC operation on the QUIC poll thread. quiche
     * connections are not thread-safe for concurrent access, so every
     * native call of this wrapper executes on the poll thread (or directly on
     * the endpoint's native-caller thread during shutdown after the poll loop
     * has stopped). When the caller is already a native caller the task runs
     * directly; otherwise it is queued and the caller waits for execution,
     * with a bounded grace period before an {@code IOException} is reported.
     *
     * <p>The task must be short and non-blocking: the poll thread is the only
     * thread that drains the queue, so a blocking task would deadlock. Native
     * calls and copies must stay bounded; current tasks perform small fixed
     * sequences of native calls (read recv plus finished probe, write capacity
     * plus send plus closed probe, close stream shutdowns, and peer-certificate
     * DER copy bounded by the certificate limit). {@code concludeStream()} has
     * the largest bounded carve-out: it performs a connection flush up to the
     * send-loop packet budget so the concluding FIN reaches the wire before the
     * loop can process a peer ACK that might collect the stream with the FIN
     * still queued.</p>
     *
     * @param task The native operation to run on the poll thread
     * @return The task's result
     * @throws IOException If the task fails or the poll thread does not
     *                     complete it in time
     */
    private <T> T onPollThread(Callable<T> task) throws IOException {
        // The hop itself and the exception translation live in the endpoint
        // so every caller shares one error contract (endpoint-side callers
        // that prefer the raw Exception surface use callOnPollThread). The
        // connection is named so the woken loop sweeps this connection only
        // rather than the whole fleet.
        return endpoint.callOnPollThreadChecked(getConnection(), task);
    }


    /**
     * Runs a void native QUIC operation on the poll thread, see
     * {@link #onPollThread(Callable)}.
     */
    private void onPollThreadVoid(Runnable task) throws IOException {
        onPollThread(() -> {
            task.run();
            return null;
        });
    }


    /**
     * Drives the QUIC state machine for the parent connection. quiche owns
     * packet I/O in the endpoint's poll loop, so "pumping" is reduced to
     * waking the loop: it performs the socket read, the per-connection
     * recv/timer/send sweep and the stream readiness sweeps that signal
     * parked waiters.
     */
    @Override
    public void pumpConnectionEvents() {
        QuicheConnectionWrapper conn = getConnection();
        if (conn == null) {
            return;
        }
        endpoint.kickPollLoop(conn);
    }


    // ------------------------------------- Blocking I/O wake-up

    /**
     * Whether this wrapper still has outbound data waiting for stream write
     * capacity (the wrapper staging buffer or the non-blocking write buffer).
     *
     * @return {@code true} if a flush would have something to send
     */
    boolean hasBufferedWrites() {
        SocketBufferHandler handler = socketBufferHandler;
        // doClose() clears the handler without taking the write lock for
        // readers; a poll-thread write re-arm can race that store. Read the
        // field once and treat a cleared handler as no buffered writes.
        if (writeReset || handler == null) {
            // Closed or reset stream: nothing can be written any more.
            return false;
        }
        return !handler.isWriteBufferEmpty() ||
                !nonBlockingWriteBuffer.isEmpty();
    }


    /**
     * One wait cycle of a stalled blocking read: wake the poll loop (it
     * performs the socket read, the recv pass and the readable sweep that
     * will signal this waiter), arm read interest, then park until the poll
     * thread signals readiness / a terminal state or the deadline passes.
     *
     * @param deadlineNanos Absolute deadline from {@link System#nanoTime()}
     *
     * @return {@code true} to retry the read, {@code false} to give up.
     *         Interest is armed on the normal retry and deadline paths, so the
     *         poll loop delivers a regular read event when data arrives. If
     *         the endpoint is already stopping, no poll loop remains and the
     *         early return does not arm interest.
     */
    @Override
    public boolean awaitReadableData(long deadlineNanos) {
        if (!endpoint.isEndpointRunning()) {
            // The endpoint is shutting down and no longer signals waiters.
            return false;
        }
        if (isClosed() || liveStream() == null) {
            // A terminal wrapper/stream/connection state may have been
            // signalled before this waiter registered its baseline; let the
            // caller retry so it observes EOF/error instead of parking.
            return true;
        }
        long seq = readWakeups().get();
        Thread self = Thread.currentThread();
        QuicheStreamWrapper stream = rearmStream();
        QuicheConnectionWrapper conn = stream == null ? null : stream.getConnection();
        if (conn != null) {
            conn.addReadRearm(stream);
        }
        readWaiter().set(self);
        try {
            pumpConnectionEvents();
            // Arm the async read-interest latch as well: the contract says a
            // false return still leaves read interest armed so a regular
            // OPEN_READ is delivered when data arrives. awaitWritable() has
            // always done the equivalent.
            registerReadInterest();
            if (isClosed() || liveStream() == null) {
                // Re-check after twice registering the waiter: a teardown that
                // marked the stream/connection terminal before signalling is
                // observable here even though its wake-up preceded our
                // sequence baseline.
                return true;
            }
            QuicheSocketWrapper wrapper = stream == null ? null :
                    stream.getSocketWrapper();
            if (stream != null &&
                    (stream.hasReadPending() ||
                            (wrapper != null && wrapper.hasBufferedReadData()))) {
                // Prefetched bytes or a terminal read state arrived after
                // the failed read but before the waiter could be parked.
                // Return immediately so the caller retries against the
                // local buffer instead of waiting for a native edge that
                // has already been consumed.
                return true;
            }
            if (!endpoint.isEndpointRunning() || System.nanoTime() >= deadlineNanos) {
                return false;
            }
            if (endpoint.isPollThread()) {
                // The poll loop cannot deliver a signal while it is blocked
                // here (inline processing during shutdown): pause briefly so
                // the just-pumped datagrams can be consumed on the retry.
                return pauseBriefly(deadlineNanos);
            }
            return awaitWakeRemaining(readWakeups(), seq, deadlineNanos);
        } finally {
            readWaiter().compareAndSet(self, null);
            if (conn != null) {
                conn.removeReadRearm(stream);
            }
        }
    }


    /**
     * One wait cycle of a stalled blocking write: see
     * {@link #awaitReadableData(long)} for the pattern, with write interest
     * and write events (flow-control updates) instead of read ones.
     *
     * @param deadlineNanos Absolute deadline from {@link System#nanoTime()}
     *
     * @return {@code true} to retry the write, {@code false} to give up
     */
    private boolean awaitWritable(long deadlineNanos) {
        if (!endpoint.isEndpointRunning()) {
            // The endpoint is shutting down and no longer signals waiters.
            return false;
        }
        if (isClosed() || liveStream() == null) {
            // A terminal wrapper/stream/connection state may have been
            // signalled before this waiter registered its baseline; let the
            // caller retry so it observes the terminal write state instead of
            // parking until the timeout.
            return true;
        }
        long seq = writeWakeups().get();
        Thread self = Thread.currentThread();
        QuicheStreamWrapper stream = rearmStream();
        QuicheConnectionWrapper conn = stream == null ? null : stream.getConnection();
        if (conn != null) {
            conn.addWriteRearm(stream);
        }
        writeWaiter().set(self);
        try {
            pumpConnectionEvents();
            registerWriteInterest();
            if (isClosed() || liveStream() == null) {
                return true;
            }
            if (!endpoint.isEndpointRunning() || System.nanoTime() >= deadlineNanos) {
                return false;
            }
            if (endpoint.isPollThread()) {
                return pauseBriefly(deadlineNanos);
            }
            return awaitWakeRemaining(writeWakeups(), seq, deadlineNanos);
        } finally {
            writeWaiter().compareAndSet(self, null);
            if (conn != null) {
                conn.releaseWriteRearm(stream);
            }
        }
    }


    /*
     * The stream for the park-time re-arm index registration (the re-arm
     * sweep work set). This always returns the wrapper's stream: detachment is
     * carried by the freed/deregistered flags, which the re-arm sweeps check.
     */
    private QuicheStreamWrapper rearmStream() {
        return getSocket();
    }


    // ------------------------------------- Read

    @Override
    public boolean isReadyForRead() throws IOException {
        checkNotClosed();
        readLock.lock();
        try {
            checkNotClosed();
            socketBufferHandler.configureReadBufferForRead();
            if (socketBufferHandler.getReadBuffer().remaining() > 0) {
                return true;
            }
            // A terminal read state is ready for the next read to report EOF
            // or the reset/connection-closed error. Reporting false here would
            // make a readiness-driven caller wait for an edge that will never
            // arrive; the OpenSSL wrapper makes the same FINISHED check.
            QuicheStreamWrapper stream = getSocket();
            if (stream != null) {
                QuicStream.ReadState state = stream.getReadState();
                if (state == QuicStream.ReadState.FINISHED ||
                        state == QuicStream.ReadState.RESET_LOCAL ||
                        state == QuicStream.ReadState.RESET_REMOTE ||
                        state == QuicStream.ReadState.CONN_CLOSED) {
                    return true;
                }
            }
            // The probe itself may discover EOF (fillReadBuffer() returns -1
            // and leaves the stream FINISHED). SocketWrapperBase.isReadyForRead()
            // documents that true may be returned at the end of the input
            // because the next read can report EOF immediately; returning false
            // here would delay that read by one more readiness cycle. A zero
            // result is a would-block, not EOF.
            return fillReadBuffer() != 0;
        } finally {
            readLock.unlock();
        }
    }


    @Override
    public int read(boolean block, byte[] b, int off, int len) throws IOException {
        // A zero-length read is a no-op and must not fill or wait on the
        // stream. The ByteBuffer overload has the same early return; without
        // it a blocking zero-length read can consume data into the internal
        // buffer and then wait for/return EOF instead of 0.
        if (len == 0) {
            return 0;
        }
        // SocketWrapperBase contract: a blocking read waits for data. On a
        // would-block, wake the poll loop and retry, bounded. Each native
        // step runs on the poll thread (see onPollThread); the wait below
        // parks on the calling (worker) thread and is released by a
        // poll-thread signal.
        checkNotClosed();
        long deadline = block
                ? System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(blockingReadTimeoutMs())
                : 0L;
        while (true) {
            int nRead;
            readLock.lock();
            try {
                checkNotClosed();
                nRead = populateReadBuffer(b, off, len);
                if (nRead == 0) {
                    nRead = fillReadBuffer();
                    if (nRead > 0) {
                        socketBufferHandler.configureReadBufferForRead();
                        nRead = Math.min(nRead, len);
                        socketBufferHandler.getReadBuffer().get(b, off, nRead);
                    }
                }
            } finally {
                readLock.unlock();
            }
            if (nRead != 0) {
                // Data (>0) or EOF (-1); either way this is the result.
                return nRead;
            }
            if (!block) {
                return 0;
            }
            if (!awaitReadableData(deadline)) {
                // Socket transport contract: a blocking read that runs out
                // of time reports the timeout rather than the would-block
                // marker 0, which callers cannot distinguish from a real
                // no-data result.
                throw new SocketTimeoutException(
                        sm.getString("socketWrapper.quicReadTimeout"));
            }
        }
    }


    @Override
    public int read(boolean block, ByteBuffer to) throws IOException {
        if (!to.hasRemaining()) {
            return 0;
        }
        checkNotClosed();
        long deadline = block
                ? System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(blockingReadTimeoutMs())
                : 0L;
        while (true) {
            int nRead;
            readLock.lock();
            try {
                checkNotClosed();
                nRead = populateReadBuffer(to);
                if (nRead == 0) {
                    int limit = socketBufferHandler.getReadBufferSize();
                    if (to.remaining() >= limit) {
                        // Direct path: bypass the socket read buffer and read
                        // via a fresh per-call staging buffer bounded by
                        // DIRECT_READ_STAGING_LIMIT (16 KiB), then copy the
                        // result into the caller's buffer; the caller loops for
                        // the remainder. Staging avoids touching the caller's
                        // buffer from an abandoned poll task; see the
                        // staging-limit comment at the constant.
                        nRead = fillReadBufferDirectCopy(to);
                    } else {
                        nRead = fillReadBuffer();
                        if (nRead > 0) {
                            nRead = populateReadBuffer(to);
                        }
                    }
                }
            } finally {
                readLock.unlock();
            }
            if (nRead != 0) {
                // Data (>0) or EOF (-1); either way this is the result.
                return nRead;
            }
            if (!block) {
                return 0;
            }
            if (!awaitReadableData(deadline)) {
                // Socket transport contract: see the byte[] read above.
                throw new SocketTimeoutException(
                        sm.getString("socketWrapper.quicReadTimeout"));
            }
        }
    }


    /**
     * Reads data from the QUIC stream into the socket read buffer.
     *
     * @return The number of bytes read, or -1 for EOF
     * @throws IOException If an I/O error occurs
     */
    private int fillReadBuffer() throws IOException {
        socketBufferHandler.configureReadBufferForWrite();
        ByteBuffer handlerBuf = socketBufferHandler.getReadBuffer();
        if (!pendingReadBytes.isEmpty()) {
            return drainPendingReadBytes(handlerBuf);
        }
        int drained;
        // The hop task must never hold the handler buffer. Fill a fresh
        // staging buffer and publish it to pendingReadBytes before completing
        // the hop. If the caller abandons the hop, a late task can still publish
        // its bytes for the next read without touching the handler buffer.
        ByteBuffer staging = ByteBuffer.allocate(
                Math.min(handlerBuf.remaining(), DIRECT_READ_STAGING_LIMIT));
        int nRead = onPollThread(() -> fillReadBufferDirect0AndRetain(staging));
        drained = drainPendingReadBytes(handlerBuf);
        return drained > 0 ? drained : nRead;
    }


    /**
     * Direct read into the caller's destination buffer. The hop task must never
     * hold the caller's buffer: an abandoned hop can still execute on the poll
     * thread and would then mutate a buffer whose owner has already given up,
     * without holding {@code readLock} (the OpenSSL transport fills a staging
     * buffer for the same reason). Fill a fresh staging buffer in the task and
     * copy into the caller's buffer on this thread after the hop returns; if
     * the hop is abandoned after the task accepted bytes, retain them in
     * pendingReadBytes so the next read delivers them.
     *
     * @param to The caller's destination buffer
     *
     * @return The number of bytes read, or -1 for EOF
     *
     * @throws IOException If the hop or the read fails
     */
    private int fillReadBufferDirectCopy(ByteBuffer to) throws IOException {
        if (!pendingReadBytes.isEmpty()) {
            return drainPendingReadBytes(to);
        }
        int drained;
        // Bound the staging allocation: one native read fills at most this
        // staging capacity from quiche's contiguous receive buffer (which may
        // span multiple STREAM frames), not the caller's whole remaining space.
        // As above, the task publishes the staging buffer before completing the
        // hop so an abandoned call cannot lose a late read result.
        ByteBuffer staging = ByteBuffer.allocate(
                Math.min(to.remaining(), DIRECT_READ_STAGING_LIMIT));
        int nRead = onPollThread(() -> fillReadBufferDirect0AndRetain(staging));
        drained = drainPendingReadBytes(to);
        return drained > 0 ? drained : nRead;
    }


    /**
     * Runs the native read and publishes a positive result before the hop
     * completes. The staging buffer is not reused after publication, so a late
     * task can safely hand it to a subsequent reader even if this caller has
     * already abandoned the hop.
     */
    private int fillReadBufferDirect0AndRetain(ByteBuffer staging) throws IOException {
        if (!pendingReadBytes.isEmpty()) {
            // A late task from an earlier hop may have published bytes while
            // this task was queued. Do not read ahead of that retained buffer;
            // the caller will drain it after this hop and retry if necessary.
            return 0;
        }
        int nRead = fillReadBufferDirect0(staging);
        if (nRead > 0) {
            staging.flip();
            pendingReadBytes.addLast(staging);
        }
        return nRead;
    }


    private int drainPendingReadBytes(ByteBuffer destination) {
        int total = 0;
        while (destination.hasRemaining()) {
            ByteBuffer pending = pendingReadBytes.peekFirst();
            if (pending == null) {
                break;
            }
            if (!pending.hasRemaining()) {
                pendingReadBytes.pollFirst();
                continue;
            }
            int toCopy = Math.min(pending.remaining(), destination.remaining());
            ByteBuffer src = pending.duplicate();
            src.limit(src.position() + toCopy);
            destination.put(src);
            pending.position(pending.position() + toCopy);
            total += toCopy;
            if (!pending.hasRemaining()) {
                pendingReadBytes.pollFirst();
            }
        }
        return total;
    }


    private int fillReadBufferDirect0(ByteBuffer buffer) throws IOException {
        QuicheStreamWrapper stream = liveStream();
        if (stream == null) {
            throw new EOFException(sm.getString("socketWrapper.quicStreamClosed"));
        }

        QuicheConnectionWrapper conn = stream.getConnection();

        // Stable per-call terminal-state mapping (same discipline as the
        // OpenSSL wrapper, which re-checks the stream state on every call):
        // once FIN was consumed, quiche removes the completed stream from
        // the connection, so a second native read would no longer report EOF
        // but fail with INVALID_STREAM_STATE. Report the cached state
        // instead, so reads after EOF always return -1 (or the recorded
        // reset/close as EOFException) rather than a spurious IOException.
        // Check the terminal state before serving this stream's own pre-read
        // buffer so a locally aborted read does not deliver post-abort data
        // from that buffer. Wrapper and abandoned-hop buffers are drained by
        // the read entry points before this method is reached.
        QuicStream.ReadState readState = stream.getReadState();
        if (readState == QuicStream.ReadState.RESET_LOCAL ||
                readState == QuicStream.ReadState.RESET_REMOTE ||
                readState == QuicStream.ReadState.CONN_CLOSED) {
            // Check the terminal state before the FIN cache: a FIN that
            // arrived before a later reset must not mask the reset as a
            // clean EOF.
            throw new EOFException(sm.getString("socketWrapper.quicStreamClosed"));
        }

        // Serve pre-read data from the stream's buffer first. The endpoint
        // may have pre-read stream data immediately after discovering the
        // stream so the handler sees the first bytes without another hop.
        // quiche 0.30.1 also preserves a pending FIN or reset until the
        // application consumes it, so the pre-read is an optimisation rather
        // than the only way to observe those terminal states.
        // Read buffer protocol (put mode): buffered bytes occupy
        // [0..position), limit == capacity.
        ByteBuffer preReadBuf = stream.getReadBuffer();
        int available = preReadBuf == null ? 0 : preReadBuf.position();
        if (available > 0) {
            preReadBuf.flip();
            int toCopy = Math.min(available, buffer.remaining());
            // Transfer only what the destination can hold; the limit is
            // restored before compact() so the bytes that did not fit
            // stay buffered for the next read.
            preReadBuf.limit(toCopy);
            buffer.put(preReadBuf);
            preReadBuf.limit(available);
            preReadBuf.compact();
            if (preReadBuf.position() == 0) {
                stream.clearReadPendingIfEmpty();
            }
            return toCopy;
        }
        // No locally prefetched bytes: the readiness hint can be cleared if
        // the stream is still in the OK state (a FIN/reset/close keeps it).
        stream.clearReadPendingIfEmpty();
        if (stream.isFinReceived()) {
            return -1;
        }

        int remaining = buffer.remaining();
        if (remaining == 0) {
            return 0;
        }

        try (Arena localArena = Arena.ofConfined()) {
            MemorySegment nativeBuf = localArena.allocate(remaining);
            MemorySegment finPtr = localArena.allocate(ValueLayout.JAVA_BOOLEAN);
            finPtr.set(ValueLayout.JAVA_BOOLEAN, 0, false);
            MemorySegment errPtr = localArena.allocate(ValueLayout.JAVA_LONG);
            errPtr.set(ValueLayout.JAVA_LONG, 0, 0L);

            long rc = QuicheBindings.quiche_conn_stream_recv(conn.getConn(),
                    stream.getStreamId(), nativeBuf, remaining, finPtr, errPtr);

            if (rc >= 0) {
                int actualLen = (int) Math.min(rc, remaining);
                boolean fin = finPtr.get(ValueLayout.JAVA_BOOLEAN, 0);
                if (fin) {
                    stream.setFinReceived();
                }
                if (actualLen == 0) {
                    // FIN with no payload: terminal for reads.
                    return fin ? -1 : 0;
                }
                // Single native -> heap copy.
                buffer.put(nativeBuf.asSlice(0, actualLen).asByteBuffer());
                return actualLen;
            }
            if (rc == QuicheBindings.QUICHE_ERR_DONE) {
                // No buffered data. If the FIN was already observed (or the
                // stream is finished in quiche), this is EOF.
                if (stream.isFinReceived() ||
                        QuicheBindings.quiche_conn_stream_finished(conn.getConn(),
                                stream.getStreamId())) {
                    stream.setFinReceived();
                    return -1;
                }
                return 0;
            }
            if (rc == QuicheBindings.QUICHE_ERR_STREAM_RESET) {
                stream.setReadState(QuicStream.ReadState.RESET_REMOTE);
                throw new EOFException(sm.getString("socketWrapper.quicStreamClosed"));
            }
            if (rc == QuicheBindings.QUICHE_ERR_STREAM_STOPPED) {
                // quiche 0.30.1's do_stream_recv still does not surface this
                // code, but the C API documents it for reads after a local
                // STOP_SENDING. Treat it as the terminal local read state so
                // a future quiche release cannot fall through to a generic
                // I/O error.
                stream.setReadState(QuicStream.ReadState.RESET_LOCAL);
                throw new EOFException(sm.getString("socketWrapper.quicStreamClosed"));
            }
            if (rc == QuicheBindings.QUICHE_ERR_INVALID_STREAM_STATE) {
                // The stream is gone from the connection's map: normally a
                // completed stream collected after its FIN byte was
                // consumed. Report the stable EOF (or a benign no-data if no
                // terminal state can be confirmed) rather than a hard read
                // failure.
                if (stream.isConcluded() ||
                        QuicheBindings.quiche_conn_stream_finished(conn.getConn(),
                                stream.getStreamId())) {
                    stream.setFinReceived();
                    return -1;
                }
                return 0;
            }
            if (QuicheBindings.quiche_conn_is_closed(conn.getConn()) ||
                    conn.isClosed() || conn.isFreed()) {
                stream.setReadState(QuicStream.ReadState.CONN_CLOSED);
                throw new EOFException(sm.getString("socketWrapper.quicStreamClosed"));
            }
            throw new IOException(sm.getString("socketWrapper.quicReadFailed"));
        }
    }


    @Override
    public void setAppReadBufHandler(ApplicationBufferHandler handler) {
        // No-op: QUIC stream I/O is managed by quiche_conn_stream_recv/send
    }


    // ------------------------------------- Write

    /**
     * Concludes this QUIC stream by sending a FIN (stream-level close) as an
     * empty write with the fin flag set.
     */
    @Override
    public void concludeStream() throws IOException {
        // Serialize the FIN conclusion with concurrent wrapper writes: the
        // native conclusion hop must not interleave with a write hop on the
        // same stream (same discipline as resetStream). Check liveness only
        // after taking the lock; the private hop checks it again on the poll
        // thread before touching native state.
        writeLock.lock();
        try {
            if (writeReset) {
                return;
            }
            QuicheStreamWrapper stream = liveStream();
            if (stream == null) {
                return;
            }
            concludeStream(stream);
            stream.setConcluded();
        } finally {
            writeLock.unlock();
        }
    }


    /**
     * Checks if this stream has been concluded.
     *
     * @return {@code true} if this stream has been concluded
     */
    @Override
    public boolean isStreamConcluded() {
        QuicheStreamWrapper stream = getSocket();
        return (stream != null) && stream.isConcluded();
    }


    /**
     * Resets this QUIC stream with the given error code. Per RFC 9000
     * Section 2.4, the transport sends a {@code RESET_STREAM} frame via
     * {@code quiche_conn_stream_shutdown(WRITE, code)}. The native work runs
     * on the poll thread via
     * {@link QuicheEndpoint#resetStream(QuicheStreamWrapper, long)}.
     *
     * @param errorCode The error code (HTTP/3 stream error or connection
     *                  error)
     * @return {@code true} if the reset took effect
     * @throws IOException If an I/O error occurs
     */
    @Override
    public boolean resetStream(long errorCode) throws IOException {
        // Serialize the reset with concurrent wrapper writes and check
        // liveness after taking the lock. The endpoint re-checks the stream on
        // the poll thread because the hop may be queued before a close.
        writeLock.lock();
        try {
            if (writeReset || resetInProgress) {
                signalWriteWaiter();
                return false;
            }
            QuicheStreamWrapper stream = liveStream();
            if (stream == null) {
                return false;
            }
            resetInProgress = true;
            try {
                Boolean done = onPollThread(
                        () -> endpoint.resetStream(stream, errorCode));
                boolean resetDone = done != null && done;
                if (resetDone) {
                    // A reset stream cannot accept more data. Set the terminal
                    // flag before cleaning up so registrations racing the hop
                    // are either retained for a rejected reset or released here.
                    writeReset = true;
                    clearWriteInterestAndRearm(stream, stream.getConnection());
                    signalWriteWaiter();
                }
                return resetDone;
            } catch (Throwable t) {
                if (!isShutdownRejection(t)) {
                    // The task may still complete after a timeout, interrupt or
                    // binding failure. Fail closed and wake the writer; a definite
                    // rejection does not execute the task and leaves interest intact.
                    writeReset = true;
                    clearWriteInterestAndRearm(stream, stream.getConnection());
                }
                signalWriteWaiter();
                if (t instanceof IOException ioe) {
                    throw ioe;
                }
                if (t instanceof RuntimeException re) {
                    throw re;
                }
                if (t instanceof Error err) {
                    throw err;
                }
                throw new IOException(t);
            } finally {
                resetInProgress = false;
            }
        } finally {
            writeLock.unlock();
        }
    }


    /**
     * Aborts the read side of this QUIC stream with the given application
     * error code by sending a {@code STOP_SENDING} frame via
     * {@code quiche_conn_stream_shutdown(READ, code)}. The native work runs
     * on the poll thread through
     * {@link QuicheEndpoint#shutdownRead(QuicheStreamWrapper, long)}. The
     * write side and any queued response bytes are unaffected.
     *
     * @param errorCode The application protocol error code
     *
     * @return {@code true} if the read shutdown took effect
     *
     * @throws IOException If an I/O error occurs
     */
    @Override
    public boolean shutdownRead(long errorCode) throws IOException {
        writeLock.lock();
        boolean doneValue;
        try {
            // Re-check after taking the write lock; a close may have won
            // between the caller and this operation.
            QuicheStreamWrapper stream = liveStream();
            if (stream == null) {
                return false;
            }
            Boolean done = onPollThread(
                    () -> endpoint.shutdownRead(stream, errorCode));
            doneValue = done != null && done;
        } finally {
            writeLock.unlock();
        }
        if (doneValue) {
            // Drop Java-side retained bytes so post-abort reads, probes and
            // hasBufferedReadData() are terminal/empty instead of serving
            // prefetched data or waiting for a native edge that never comes.
            // Clear both the pending hop bytes and the wrapper read buffer:
            // populateReadBuffer() serves the wrapper buffer before any
            // terminal-state check, so leaving it populated would let stale
            // bytes be returned after the read side was aborted.
            readLock.lock();
            try {
                pendingReadBytes.clear();
                if (socketBufferHandler != null) {
                    socketBufferHandler.configureReadBufferForWrite();
                    socketBufferHandler.getReadBuffer().clear();
                }
            } finally {
                readLock.unlock();
            }
            signalReadWaiter();
        }
        return doneValue;
    }


    @Override
    protected void writeBlocking(byte[] buf, int off, int len) throws IOException {
        writeLock.lock();
        try {
            checkNotClosed();
            super.writeBlocking(buf, off, len);
        } finally {
            writeLock.unlock();
        }
    }


    @Override
    protected void writeBlocking(ByteBuffer from) throws IOException {
        writeLock.lock();
        try {
            checkNotClosed();
            super.writeBlocking(from);
        } finally {
            writeLock.unlock();
        }
    }


    @Override
    protected void writeNonBlocking(byte[] buf, int off, int len) throws IOException {
        writeLock.lock();
        try {
            checkNotClosed();
            super.writeNonBlocking(buf, off, len);
        } finally {
            writeLock.unlock();
        }
    }


    @Override
    protected void writeNonBlocking(ByteBuffer from) throws IOException {
        writeLock.lock();
        try {
            checkNotClosed();
            super.writeNonBlocking(from);
        } finally {
            writeLock.unlock();
        }
    }


    @Override
    protected void flushBlocking() throws IOException {
        writeLock.lock();
        try {
            checkNotClosed();
            super.flushBlocking();
        } finally {
            writeLock.unlock();
        }
    }


    @Override
    protected boolean flushNonBlocking() throws IOException {
        if (!writeLock.tryLock()) {
            // An application write is in progress on another thread and is
            // actively draining the staging buffers itself. This
            // opportunistic flush never blocks: report data left to keep the
            // caller's write interest armed.
            return true;
        }
        try {
            return flushNonBlockingLocked();
        } finally {
            writeLock.unlock();
        }
    }


    /**
     * Best-effort flush of this wrapper's staging buffers during endpoint
     * shutdown, after the poll loop has stopped and the stop thread is the
     * sole native caller. Unlike {@link #flushNonBlocking()}, this must not
     * block: a handler that still owns the write lock is skipped and is
     * allowed to finish its own write.
     */
    void flushForShutdown() {
        if (isClosed()) {
            return;
        }
        if (!writeLock.tryLock()) {
            return;
        }
        try {
            flushNonBlockingLocked();
        } catch (IOException e) {
            if (log.isDebugEnabled()) {
                log.debug("Shutdown flush failed for QUIC stream", e);
            }
        } finally {
            writeLock.unlock();
        }
    }


    private boolean flushNonBlockingLocked() throws IOException {
        if (socketBufferHandler == null) {
            // doClose() released the buffers; do not touch them.
            return false;
        }
        if (writeReset || resetInProgress) {
            // The reset has made, or may make, the write side terminal.
            return false;
        }
        boolean dataLeft = !socketBufferHandler.isWriteBufferEmpty();
        if (dataLeft) {
            doWrite(false);
            dataLeft = !socketBufferHandler.isWriteBufferEmpty();
        }
        if (!dataLeft && !nonBlockingWriteBuffer.isEmpty()) {
            // This resolves to the public WriteBuffer.Sink overload (this
            // class implements WriteBuffer.Sink); the package-private
            // SocketWrapperBase overload is not accessible outside
            // org.apache.tomcat.util.net. ByteBufferHolder.flip() is
            // idempotent, so a partially drained holder resumes correctly.
            dataLeft = nonBlockingWriteBuffer.write(this, false);
            if (!dataLeft && !socketBufferHandler.isWriteBufferEmpty()) {
                doWrite(false);
                dataLeft = !socketBufferHandler.isWriteBufferEmpty();
            }
        }
        return dataLeft;
    }


    /**
     * Writes data to the QUIC stream. Stream conclusion (the FIN) is not a
     * write concern here: it is performed by {@link #concludeStream()} only,
     * after the application is done writing.
     *
     * @param block    Whether to block
     * @param buffer   The data buffer
     * @throws IOException If an I/O error occurs
     */
    @Override
    protected void doWrite(boolean block, ByteBuffer buffer) throws IOException {
        if (writeReset || resetInProgress) {
            throw new IOException(sm.getString("socketWrapper.quicStreamClosed"));
        }
        QuicheStreamWrapper stream = liveStream();
        if (stream == null) {
            throw new IOException(sm.getString("socketWrapper.quicStreamClosed"));
        }

        if (log.isDebugEnabled()) {
            log.debug("doWrite: streamId=" + stream.getStreamId() + " len=" + buffer.remaining()
                    + " block=" + block);
        }

        // Bounded deadline for blocking writes. A blocking write must either
        // write the entire buffer or throw (SocketWrapperBase contract), so
        // on would-block (flow control / full send buffer) we wait for the
        // poll thread to signal a write event (or a terminal state) and
        // retry until the data is sent or the deadline passes.
        long deadline = block
                ? System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(blockingWriteTimeoutMs())
                : 0L;

        // Copy the remaining bytes once per doWrite() call into an immutable
        // snapshot: every retry sends a slice of this snapshot instead of the
        // caller's live staging buffer. An abandoned hop can still be executing
        // on the poll thread after the caller gives up (the future is cancelled,
        // the task is not interrupted), and the caller may then reuse or mutate
        // its buffer, so the task must read stable bytes.
        ByteBuffer snapshot = null;
        int snapshotBase = 0;
        while (buffer.hasRemaining()) {
            // Anchor progress to the position at the start of this iteration:
            // writeChunk() consumes all remaining bytes, but quiche may accept
            // only a prefix of them.
            int iterPos = buffer.position();
            if (snapshot == null) {
                snapshotBase = iterPos;
                snapshot = ByteBuffer.allocate(buffer.remaining());
                snapshot.put(buffer.duplicate());
                snapshot.flip();
            }
            ByteBuffer chunk = snapshot.duplicate();
            chunk.position(iterPos - snapshotBase);

            AtomicInteger acceptedProgress = new AtomicInteger(0);
            int written;
            try {
                written = writeChunk(chunk, acceptedProgress);
            } catch (IOException ioe) {
                // A timed-out or interrupted hop may have completed after the
                // caller cancelled its future and accepted a prefix on the
                // wire. Advance by that accepted prefix so a later flush does
                // not resend it; zero progress rewinds as before.
                buffer.position(iterPos + acceptedProgress.get());
                throw new IOException(sm.getString("socketWrapper.quicWriteError"), ioe);
            }

            if (written == WRITE_TERMINAL) {
                buffer.position(iterPos);
                throw new IOException(sm.getString("socketWrapper.quicStreamClosed"));
            }
            if (written >= 0) {
                buffer.position(iterPos + written);
                if (!buffer.hasRemaining()) {
                    // Full write; the queued data is flushed to the wire by
                    // the poll loop's send pass.
                    return;
                }
                if (!block) {
                    // Non-blocking: re-arm write interest so the poll loop
                    // retries the remainder; the rest stays in the buffer.
                    registerWriteInterest();
                    return;
                }
                // Blocking: wait for the next write opportunity, then loop to
                // write the remainder. A failed wait (deadline expired or
                // interrupted) ends the write, as in every other wait site:
                // an un-honoured interrupt must not buy extra native write
                // attempts.
                if (!awaitWritable(deadline)) {
                    registerWriteInterest();
                    // Socket transport contract: see the blocking reads.
                    throw new SocketTimeoutException(
                            sm.getString("socketWrapper.quicWriteTimeout"));
                }
                continue;
            }

            // Would-block (no progress). Restore the position to the start of
            // this iteration so the remainder stays in the buffer.
            buffer.position(iterPos);
            if (!block) {
                // Non-blocking: re-arm write interest and return with data
                // still pending in the buffer.
                registerWriteInterest();
                return;
            }
            // Blocking: wake the poll loop (which runs the send/recv sweep
            // that recovers flow-control credit), arm write interest and park
            // until the poll thread signals a write event or a terminal
            // stream state, bounded.
            if (!awaitWritable(deadline)) {
                registerWriteInterest();
                // Socket transport contract: a blocking write that runs out of
                // time reports the timeout, matching the blocking reads.
                throw new SocketTimeoutException(
                        sm.getString("socketWrapper.quicWriteTimeout"));
            }
            // Loop and retry the write.
        }
    }


    /**
     * Writes the accepted prefix of the owned, immutable snapshot to the
     * stream on the poll thread via quiche_conn_stream_send(). The caller
     * advances its live buffer by the returned count.
     *
     * @param snapshot         The immutable snapshot slice to send from
     * @param acceptedProgress Holder updated with the accepted prefix before
     *                         the poll task returns, so a caller whose hop
     *                         timed out can advance past bytes already sent
     *
     * @return the number of bytes written, {@code -1} if the write would
     *         block, or {@link #WRITE_TERMINAL} if the stream/connection is
     *         in a terminal write state
     * @throws IOException if the native write fails unexpectedly
     */
    private int writeChunk(ByteBuffer snapshot, AtomicInteger acceptedProgress)
            throws IOException {
        return onPollThread(() -> {
            // Re-check liveness on the poll thread: the caller's liveStream()
            // check may have happened before its hop was queued, and the
            // connection may have been closed/freed in the meantime. Handing
            // a freed quiche_conn pointer to the native calls below would be
            // a use-after-free.
            QuicheStreamWrapper live = liveStream();
            if (live == null) {
                // Report the closed-stream error surface rather than wrapping
                // an EOFException as a generic write error (matching ngtcp2).
                return WRITE_TERMINAL;
            }
            QuicheConnectionWrapper conn = live.getConnection();
            MemorySegment connPtr = conn.getConn();
            long capacity = QuicheBindings.quiche_conn_stream_capacity(connPtr,
                    live.getStreamId());
            if (capacity < 0) {
                // This wrapper is for an existing bidirectional request
                // stream; a negative capacity cannot be a lazy local-stream
                // creation case (that only applies to the server-uni
                // writeToStream path). It means StreamStopped,
                // InvalidStreamState or another terminal stream/connection
                // error.
                return WRITE_TERMINAL;
            }
            if (capacity == 0) {
                return -1;
            }
            // Copy only the accepted prefix into the native staging buffer.
            // Copying the entire remaining buffer here made repeated
            // flow-control retries of a large write O(n^2) in heap copying.
            int toSend = (int) Math.min(capacity, snapshot.remaining());
            try (Arena localArena = Arena.ofConfined()) {
                MemorySegment dataSeg = localArena.allocate(toSend);
                ByteBuffer source = snapshot.duplicate();
                source.limit(source.position() + toSend);
                dataSeg.asByteBuffer().put(source);
                MemorySegment errPtr = localArena.allocate(ValueLayout.JAVA_LONG);
                errPtr.set(ValueLayout.JAVA_LONG, 0, 0L);
                long written = QuicheBindings.quiche_conn_stream_send(connPtr,
                        live.getStreamId(), dataSeg, toSend, false, errPtr);
                if (written > 0) {
                    acceptedProgress.set((int) written);
                    return (int) written;
                }
                if (written == 0) {
                    // quiche accepted nothing (it can report usable capacity
                    // yet still take zero). Treat as would-block: a zero
                    // return makes doWrite advance its position by nothing
                    // and busy-spin without waiting.
                    return -1;
                }
                if (written == QuicheBindings.QUICHE_ERR_FLOW_CONTROL ||
                        written == QuicheBindings.QUICHE_ERR_DONE) {
                    return -1;
                }
                if (written == QuicheBindings.QUICHE_ERR_STREAM_RESET ||
                        written == QuicheBindings.QUICHE_ERR_STREAM_STOPPED ||
                        written == QuicheBindings.QUICHE_ERR_INVALID_STREAM_STATE ||
                        written == QuicheBindings.QUICHE_ERR_FINAL_SIZE) {
                    return WRITE_TERMINAL;
                }
                if (QuicheBindings.quiche_conn_is_closed(connPtr) ||
                        conn.isClosed() || conn.isFreed()) {
                    return WRITE_TERMINAL;
                }
                return -1;
            }
        });
    }


    /**
     * Concludes a QUIC stream with a zero-length FIN. quiche 0.30.1 tracks
     * FIN acknowledgement separately from the stream data acknowledgement, so
     * an empty FIN is queued, retransmitted while unacknowledged, and the
     * stream is not collected until the peer acknowledges it. The FIN does not
     * need to ride on the final data bytes.
     */
    private void concludeStream(QuicheStreamWrapper stream) throws IOException {
        onPollThread(() -> {
            QuicheConnectionWrapper conn = stream.getConnection();
            // Defense-in-depth for a task queued during late stop or racing a
            // close: the stream's connection is final and cannot be replaced,
            // but the stream may have been freed/deregistered and the
            // connection closed/freed before this hop runs. Never hand a
            // freed/closed connection pointer to quiche.
            if (conn == null || conn.isClosed() || conn.isFreed() ||
                    stream.isFreed() || stream.isDeregistered()) {
                return null;
            }
            long rc;
            long errCode;
            try (Arena localArena = Arena.ofConfined()) {
                // Zero-length send with fin=true. Pass a one-byte allocation
                // so the buffer pointer is never NULL.
                MemorySegment buf = localArena.allocate(1);
                MemorySegment errPtr = localArena.allocate(ValueLayout.JAVA_LONG);
                errPtr.set(ValueLayout.JAVA_LONG, 0, 0L);
                rc = QuicheBindings.quiche_conn_stream_send(conn.getConn(),
                        stream.getStreamId(), buf, 0, true, errPtr);
                errCode = errPtr.get(ValueLayout.JAVA_LONG, 0);
            }
            if (rc < 0 && !isTerminalConcludeError((int) rc)) {
                // A negative return means the FIN was not enqueued (for
                // example QUICHE_ERR_DONE when the connection cannot make
                // progress). Marking the stream concluded anyway would
                // suppress the RESET_STREAM fallback in closeStreamByHandler,
                // so surface the failure as an IOException: this is the
                // OpenSSL contract Http3Processor relies on (a failed
                // conclusion resets the stream). Known-terminal errors (the
                // stream is already final/reset/stopped) keep the previous
                // best-effort behaviour: the FIN is irrelevant there and
                // marking the stream concluded is semantically correct.
                if (log.isDebugEnabled()) {
                    log.debug("concludeStream: stream_send(fin) rc=" + rc +
                            " err=" + errCode + " on stream " +
                            stream.getStreamId());
                }
                throw new IOException(sm.getString(
                        "socketWrapper.quicConcludeFailed",
                        Long.valueOf(stream.getStreamId()),
                        Long.valueOf(rc), Long.valueOf(errCode)));
            }
            endpoint.flushConnectionOnce(conn);
            return null;
        });
    }


    /**
     * Whether a negative {@code quiche_conn_stream_send(fin)} return code means
     * the stream is already terminal (final size known, reset or stopped), so
     * the FIN cannot be delivered but the stream state makes marking it
     * concluded correct.
     *
     * @param rc the negative quiche return code
     * @return {@code true} for a known-terminal code
     */
    private static boolean isTerminalConcludeError(int rc) {
        return rc == QuicheBindings.QUICHE_ERR_FINAL_SIZE ||
                rc == QuicheBindings.QUICHE_ERR_INVALID_STREAM_STATE ||
                rc == QuicheBindings.QUICHE_ERR_STREAM_RESET ||
                rc == QuicheBindings.QUICHE_ERR_STREAM_STOPPED;
    }


    // ------------------------------------- Interest registration

    @Override
    public void registerReadInterest() {
        QuicheStreamWrapper stream = getSocket();
        if (stream != null && stream.setReadInterestIfAbsent()) {
            // Latch async read interest so the readable sweep can deliver
            // another OPEN_READ when the stream still has buffered data but
            // no new network edge arrives (a large frame whose payload is
            // drained in bounded chunks is the common case). Kick the loop
            // once for the false->true transition so a stream that is already
            // readable level-wise is serviced without waiting for new traffic.
            QuicheConnectionWrapper conn = stream.getConnection();
            if (conn == null) {
                // Defensive/test construction may have no parent connection.
                // Do not leave an interest latch that can never be serviced.
                stream.clearReadInterest();
                return;
            }
            conn.addReadInterestRearm(stream);
            // If a close (setDeregistered() clears the latch and releases the
            // entry) races this add, a stale entry with the latch cleared can
            // remain; the next rearmReadWaiters sweep removes entries whose
            // stream no longer has read interest, so no immediate self-heal
            // is needed here (unlike registerWriteInterest(), which removes
            // its own entry explicitly).
            QuicheEndpoint ep = conn.getEndpoint();
            if (ep != null) {
                ep.kickPollLoop(conn);
            }
        }
    }


    @Override
    public void registerWriteInterest() {
        if (writeReset) {
            return;
        }
        QuicheStreamWrapper stream = getSocket();
        if (stream != null && stream.setWriteInterestIfAbsent()) {
            // The false→true transition: latch first, then register the
            // stream in the connection's write re-arm index. The writable
            // sweep walks the index rather than the latch, so a not-yet-indexed
            // stream is skipped until the next level-triggered pass; the
            // post-add reset/close check below closes those races.
            QuicheConnectionWrapper conn = stream.getConnection();
            if (conn == null) {
                // Defensive/test construction may have no parent connection.
                // Do not leave an interest latch that can never be serviced.
                stream.clearWriteInterest();
                return;
            }
            conn.addWriteRearm(stream);
            if (writeReset || stream.isDeregistered() || stream.isFreed()) {
                // A reset or close raced this registration. Release our own
                // unit after the add and remove only an inactive entry; a
                // concurrent new registration must not be discarded blanketly.
                clearWriteInterestAndRearm(stream, conn);
            } else {
                // Kick once for the false->true transition so an
                // already-writable stream is serviced without waiting for
                // new network input or a timer.
                QuicheEndpoint ep = conn.getEndpoint();
                if (ep != null) {
                    ep.kickPollLoop(conn);
                }
            }
        }
    }


    private void clearWriteInterestAndRearm(QuicheStreamWrapper stream,
            QuicheConnectionWrapper conn) {
        if (stream.clearWriteInterest() && conn != null) {
            conn.releaseWriteRearm(stream);
        }
        if (conn != null) {
            conn.removeWriteRearmIfInactive(stream, this);
        }
    }


    // ------------------------------------- Sendfile (not supported for QUIC)

    @Override
    public SendfileDataBase createSendfileData(String filename, long pos, long length) {
        return new QuicSendfileData(filename, pos, length);
    }


    @Override
    public SendfileState processSendfile(SendfileDataBase sendfileData) {
        // Fail closed by design. The HTTP/3 connector disables sendfile
        // (AbstractHttp3Protocol's endpoint constructor calls setUseSendfile(false))
        // because responses must be framed as DATA frames by the processor;
        // a raw-byte emulation would write the file bytes onto the stream
        // with no DATA-frame framing, so enabling sendfile for a H3 wrapper
        // without adding framing here would corrupt the response body. The
        // guard is code, not just a comment: if reachability ever opens,
        // this reports an error instead of corrupting data, until the path
        // gains proper framing.
        if (log.isDebugEnabled()) {
            log.debug(sm.getString("socketWrapper.quicSendfileUnsupported"));
        }
        return SendfileState.ERROR;
    }


    /**
     * Sendfile data for QUIC streams. There is no emulation: processSendfile()
     * fails closed with SendfileState.ERROR (HTTP/3 has no sendfile path).
     */
    private static class QuicSendfileData extends SendfileDataBase {

        QuicSendfileData(String filename, long pos, long length) {
            super(filename, pos, length);
        }
    }


    // ------------------------------------- SSL

    @Override
    public void doClientAuth(SSLSupport sslSupport) throws IOException {
        // QUIC does not support renegotiation
        throw new IOException(sm.getString("socketWrapper.quicNoRenegotiation"));
    }


    @Override
    public SSLSupport getSslSupport() {
        if (sslSupport == null) {
            sslSupport = new QuicheSSLSupport(this);
        }
        return sslSupport;
    }


    // ------------------------------------- Close

    @Override
    protected void doClose() {
        // Serialise against asynchronous writers that may still be draining
        // the staging buffers. Without the lock, a writer that passed
        // checkNotClosed() can race the socketBufferHandler=null release
        // below and dereference the cleared field.
        //
        // The poll thread must never block on these I/O locks: a worker can
        // hold writeLock/readLock across a blocking hop (for example a read or
        // write) that needs this same poll thread, so blocking here would stall
        // the entire transport until the hop's 30 s timeout. On the poll thread
        // the locks are taken with tryLock() and cleanup is skipped when a
        // worker still owns one; this path only runs for inline dispatches
        // during shutdown (no executor), where the stop path's connection
        // teardown owns the stream and will free/deregister it.
        boolean pollThread = endpoint.isPollThread();
        if (pollThread) {
            if (!writeLock.tryLock()) {
                return;
            }
        } else {
            writeLock.lock();
        }
        try {
            try {
                QuicheStreamWrapper stream = getSocket();
                if (stream != null && !stream.isFreed() &&
                        !stream.isDeregistered()) {
                    // Remove the stream from the endpoint's bookkeeping. This
                    // must run on the poll thread: the poll loop must not be
                    // mid-sweep over the stream's state when it is removed.
                    // A stream already retired by teardown/connection close
                    // must not re-enter the address-keyed wrapper map: after
                    // the native connection has been freed its address can be
                    // reused by a new connection.
                    if (!pollThread) {
                        onPollThreadVoid(() -> endpoint.closeStreamByHandler(stream));
                    } else {
                        endpoint.closeStreamByHandler(stream);
                    }
                }
            } catch (Throwable t) {
                Throwable fatal = endpoint.recordFatalBindingFailure("doClose", t);
                if (fatal != null) {
                    // A generated-binding failure means the native bindings
                    // are broken; fail the generation instead of pretending
                    // the close succeeded.
                    throw (Error) fatal;
                }
                ExceptionUtils.handleThrowable(t);
                if (isInterrupted(t)) {
                    // The calling request handler was interrupted - by the
                    // executor shutdown at endpoint stop - while this close
                    // hopped to the poll thread. Expected shutdown noise, not a
                    // transport failure: stopInternal() frees (or retains) the
                    // whole connection regardless, so no native state is left
                    // behind by the skipped stream removal.
                    if (log.isDebugEnabled()) {
                        log.debug(sm.getString("socketWrapper.quicCloseInterrupted"), t);
                    }
                } else if (isShutdownRejection(t)) {
                    // The endpoint poll thread/mailbox has stopped: the stop
                    // path owns the stream cleanup, so this is expected noise.
                    if (log.isDebugEnabled()) {
                        log.debug(sm.getString("socketWrapper.quicCloseRejected"), t);
                    }
                } else {
                    // A close failure leaves native state behind; surface it
                    // unconditionally rather than hiding it behind a debug
                    // guard.
                    log.error(sm.getString("socketWrapper.quicCloseError"), t);
                }
            } finally {
                // Release point of the documented post-close contract: read
                // paths guard on the null handler, write paths never touch it.
                // Take the read lock so a read already using the handler
                // finishes before the field is cleared; a later read observes
                // null and reports the closed stream instead of an NPE.
                boolean readLocked = pollThread ? readLock.tryLock()
                        : lockedReadLock();
                if (readLocked) {
                    try {
                        socketBufferHandler = null;
                        pendingReadBytes.clear();
                    } finally {
                        readLock.unlock();
                    }
                }
                // Poll thread: a worker held the read lock across a hop that
                // needs this thread; keep the handler instead of stalling the
                // transport (reads still see the closed stream via the closed
                // flag/stream state). Teardown owns the wrapper by then.
                // Bytes staged in nonBlockingWriteBuffer by non-blocking
                // writes are released when this wrapper becomes unreachable
                // (WriteBuffer.clear() is package-private in
                // org.apache.tomcat.util.net and not accessible here). No
                // functional path reads them after close: hasBufferedWrites()
                // short-circuits on the null handler and the shutdown flush
                // skips closed wrappers.
            }
        } finally {
            writeLock.unlock();
        }
    }


    /**
     * Takes {@link #readLock} blocking and reports success. Split out only so
     * the poll-thread branch above can use {@code tryLock} while the worker
     * branch keeps the previous blocking behaviour.
     *
     * @return always {@code true}
     */
    private boolean lockedReadLock() {
        readLock.lock();
        return true;
    }


    /**
     * Whether the failure surface wraps a thread interruption (the hop's
     * {@link InterruptedException} translated into an {@link IOException},
     * flag already restored by {@code callOnPollThreadChecked}).
     *
     * @param t The failure to inspect
     *
     * @return {@code true} if an {@link InterruptedException} appears in
     *         the cause chain
     */
    private static boolean isInterrupted(Throwable t) {
        for (Throwable c = t; c != null; c = c.getCause()) {
            if (c instanceof InterruptedException) {
                return true;
            }
        }
        return false;
    }


    /**
     * Whether the failure surface wraps a {@link RejectedExecutionException},
     * i.e. the endpoint poll thread/mailbox has already stopped and the close
     * hop was intentionally refused during shutdown.
     *
     * @param t The failure to inspect
     *
     * @return {@code true} if a rejection appears in the cause chain
     */
    private static boolean isShutdownRejection(Throwable t) {
        for (Throwable c = t; c != null; c = c.getCause()) {
            if (c instanceof RejectedExecutionException) {
                return true;
            }
        }
        return false;
    }


    // ------------------------------------- WriteBuffer.Sink

    @Override
    public boolean writeFromBuffer(ByteBuffer buffer, boolean block) throws IOException {
        doWrite(block, buffer);
        return buffer.hasRemaining();
    }


    // ------------------------------------- NIO2 vectored I/O

    @Override
    protected <A> OperationState<A> newOperationState(boolean read, ByteBuffer[] buffers, int offset, int length,
            BlockingMode block, long timeout, TimeUnit unit, A attachment, CompletionCheck check,
            java.nio.channels.CompletionHandler<Long, ? super A> handler, Semaphore semaphore,
            VectoredIOCompletionHandler<A> completion) {
        return new QuicOperationState<>(read, buffers, offset, length, block, timeout, unit,
                attachment, check, handler, semaphore, completion);
    }


    @Override
    public boolean needSemaphores() {
        // The semaphores are created when this returns true, keeping direct
        // vectored-I/O calls well formed so they can fail cleanly below.
        return true;
    }


    /**
     * The quiche endpoint does not resume a vectored operation after it would
     * block: stream readiness is delivered to the HTTP handler and there is no
     * poller hook that calls {@code OperationState.process()}. Do not
     * advertise the capability to code that chooses an async-I/O path.
     *
     * @return {@code false} always
     */
    @Override
    public boolean hasAsyncIO() {
        return false;
    }


    /**
     * Failing operation state for the unsupported QUIC vectored-I/O surface.
     *
     * @param <A> The attachment type
     */
    private class QuicOperationState<A> extends OperationState<A> {

        @Override
        protected boolean isInline() {
            return true;
        }


        private QuicOperationState(boolean read, ByteBuffer[] buffers, int offset, int length,
                BlockingMode block, long timeout, TimeUnit unit, A attachment, CompletionCheck check,
                java.nio.channels.CompletionHandler<Long, ? super A> handler, Semaphore semaphore,
                VectoredIOCompletionHandler<A> completion) {
            super(read, buffers, offset, length, block, timeout, unit, attachment, check, handler, semaphore,
                    completion);
        }


        @Override
        public void run() {
            // The quiche endpoint does not resume vectored operations after a
            // would-block (see hasAsyncIO()). Fail the operation explicitly
            // instead of leaving it PENDING forever and holding its semaphore.
            completion.failed(new UnsupportedOperationException(
                    sm.getString("socketWrapper.quicAsyncIOUnsupported")), this);
        }
    }


    // ------------------------------------- SSL Support

    /**
     * SSLSupport implementation for QUIC streams on the quiche transport.
     * The quiche C API exposes no negotiated cipher suite and no legacy TLS
     * session identifier (its {@code quiche_conn_session()} returns a
     * serialized TLS session ticket, not a legacy session ID, and is
     * intentionally not bound), and only a leaf peer certificate (not the
     * Java-style peer chain), so those report "unavailable" ({@code null}),
     * matching what {@code QuicOpenSSLSocketWrapper}'s support does for its
     * unknowns. QUIC always runs over TLS 1.3 (RFC 9001 Section 4.2).
     * <p>
     * The peer certificate chain is resolved once per connection and cached on
     * the connection wrapper, except for transient failures: the poll thread
     * only calls quiche and copies the
     * borrowed DER (leaf only in quiche 0.30.1), the X.509 parse runs on the
     * calling request thread, and later requests reuse the cache. An empty
     * array means "the peer sent no certificate" (matching the OpenSSL/ngtcp2
     * transports) and is cached as resolved. {@code null} means the chain is
     * unavailable: a closed/freed connection at hop time is not cached so a
     * later call may retry; a parse failure is likewise not cached; a
     * certificate larger than the 65,535-byte ceiling is an authoritative
     * unavailable result that is cached and logged once per connection. The
     * ceiling matches quiche's QUIC CRYPTO stream limit (64 KiB), so an
     * over-limit certificate cannot complete the handshake anyway; the check is
     * a defensive allocation bound.
     */
    private static class QuicheSSLSupport implements SSLSupport {
        private final QuicheSocketWrapper wrapper;

        /**
         * Upper bound on the peer certificate DER copied from the native
         * connection. This matches quiche 0.30.1's QUIC CRYPTO stream limit
         * ({@code MAX_CRYPTO_STREAM_OFFSET = 1 << 16}): quiche refuses
         * handshake data at offsets &gt;= 64 KiB with {@code FINAL_SIZE}, so a
         * peer certificate larger than this can never complete the handshake
         * through this transport (BoringSSL's own
         * {@code SSL_MAX_CERT_LIST_DEFAULT} is 100 KiB, but the crypto-stream
         * limit binds first). The ceiling is therefore both the transport's
         * effective limit and a defensive allocation bound; exceeding it can
         * only come from a broken binding and is logged once per connection.
         */
        private static final long MAX_PEER_CERT_BYTES = 65535;

        private QuicheSSLSupport(QuicheSocketWrapper wrapper) {
            this.wrapper = wrapper;
        }

        @Override
        public String getCipherSuite() throws IOException {
            return null;
        }

        @Override
        public java.security.cert.X509Certificate[] getPeerCertificateChain()
                throws IOException {
            QuicheConnectionWrapper conn = wrapper.getConnection();
            if (conn != null && conn.isPeerCertsResolved()) {
                return conn.getCachedPeerCerts();
            }
            // The poll thread only validates liveness, calls quiche and copies
            // the borrowed DER: X.509 parsing is CPU work and must not stall
            // the poll loop. The copy is bounded by MAX_PEER_CERT_BYTES.
            PeerCertResult result;
            try {
                result = wrapper.onPollThread(() -> {
                    QuicheConnectionWrapper c = wrapper.getConnection();
                    if (c == null || c.isClosed() || c.isFreed()) {
                        return PeerCertResult.UNAVAILABLE;
                    }
                    try (Arena localArena = Arena.ofConfined()) {
                        MemorySegment out = localArena.allocate(ValueLayout.ADDRESS);
                        MemorySegment outLen = localArena.allocate(ValueLayout.JAVA_LONG);
                        out.set(ValueLayout.ADDRESS, 0, MemorySegment.NULL);
                        outLen.set(ValueLayout.JAVA_LONG, 0, 0L);
                        QuicheBindings.quiche_conn_peer_cert(c.getConn(), out,
                                outLen);
                        MemorySegment der = out.get(ValueLayout.ADDRESS, 0);
                        long length = outLen.get(ValueLayout.JAVA_LONG, 0);
                        if (der.equals(MemorySegment.NULL) || length <= 0) {
                            return PeerCertResult.NONE;
                        }
                        if (length > MAX_PEER_CERT_BYTES) {
                            return PeerCertResult.TOO_LARGE;
                        }
                        byte[] bytes = der.reinterpret(length, localArena, null)
                                .toArray(ValueLayout.JAVA_BYTE);
                        return new PeerCertResult(bytes, false, false);
                    }
                });
            } catch (IOException e) {
                // A failed poll hop makes this attribute temporarily
                // unavailable. Return null so other TLS attributes can still
                // be populated; fatal binding Errors are not caught here.
                return null;
            }
            if (result.unavailable) {
                // Connection closed/freed before the hop read: unavailable is
                // not "the peer sent no certificate"; do not cache it and
                // return null (matching the sibling transports).
                return null;
            }
            java.security.cert.X509Certificate[] chain;
            boolean publish = true;
            boolean tooLarge = result.tooLarge;
            if (tooLarge) {
                // Authoritative unavailable result; logged below only by the
                // caller that actually publishes the resolved cache entry.
                chain = null;
            } else if (result.der == null) {
                // Match the OpenSSL/ngtcp2 transports: an empty array means
                // "the peer sent no certificate" (the request attribute is
                // populated with it), while null means "unavailable".
                chain = new java.security.cert.X509Certificate[0];
            } else {
                try {
                    java.security.cert.CertificateFactory cf =
                            java.security.cert.CertificateFactory
                                    .getInstance("X.509");
                    chain = new java.security.cert.X509Certificate[] {
                            (java.security.cert.X509Certificate) cf
                                    .generateCertificate(
                                            new java.io.ByteArrayInputStream(
                                                    result.der)) };
                } catch (java.security.cert.CertificateException
                        | RuntimeException e) {
                    log.warn(sm.getString(
                            "quicheEndpoint.peerCertParseError"), e);
                    chain = null;
                    // A parse failure is not an authoritative "no certificate"
                    // result: leave the cache unresolved so a later call retries.
                    publish = false;
                }
            }
            if (conn != null) {
                if (publish) {
                    boolean published = conn.cachePeerCertsIfUnresolved(chain);
                    if (tooLarge && published) {
                        log.warn(sm.getString("quicheEndpoint.peerCertTooLarge",
                                Long.valueOf(MAX_PEER_CERT_BYTES)));
                    }
                }
                if (conn.isPeerCertsResolved()) {
                    return conn.getCachedPeerCerts();
                }
            }
            return chain;
        }

        /**
         * Result of the poll-thread peer-certificate read: the copied DER
         * bytes, or a marker for "no certificate" / "over the ceiling" /
         * "connection unavailable" (closed/freed connection; not cached, so a
         * later call may retry). The X.509 parse runs outside the poll thread.
         */
        private static final class PeerCertResult {
            private static final PeerCertResult NONE =
                    new PeerCertResult(null, false, false);
            private static final PeerCertResult TOO_LARGE =
                    new PeerCertResult(null, true, false);
            private static final PeerCertResult UNAVAILABLE =
                    new PeerCertResult(null, false, true);

            private final byte[] der;
            private final boolean tooLarge;
            private final boolean unavailable;

            private PeerCertResult(byte[] der, boolean tooLarge,
                    boolean unavailable) {
                this.der = der;
                this.tooLarge = tooLarge;
                this.unavailable = unavailable;
            }
        }

        @Override
        public String getSessionId() throws IOException {
            return null;
        }

        @Override
        public String getProtocol() throws IOException {
            // QUIC runs on TLS 1.3 exclusively (RFC 9001 Section 4.2).
            return "TLSv1.3";
        }

        @Override
        public String getRequestedProtocols() throws IOException {
            // Deliberate deviation from the interface contract:
            // SSLSupport.getRequestedProtocols() is documented as "the list
            // of SSL/TLS protocol versions requested by the client", but
            // QUIC runs on TLS 1.3 exclusively (see getProtocol above) and
            // quiche exposes no requested-version list - only the ALPN
            // result. Return the negotiated protocol (e.g. "h3"), matching
            // what the OpenSSL transport's QuicOpenSSLSocketWrapper does.
            QuicheStreamWrapper stream = wrapper.getQuicStream();
            if (stream != null) {
                QuicheConnectionWrapper conn = stream.getConnection();
                if (conn != null) {
                    return conn.getNegotiatedProtocol();
                }
            }
            return null;
        }

        @Override
        public String getRequestedCiphers() throws IOException {
            return null;
        }

        @Override
        public Integer getKeySize() throws IOException {
            return null;
        }
    }
}
