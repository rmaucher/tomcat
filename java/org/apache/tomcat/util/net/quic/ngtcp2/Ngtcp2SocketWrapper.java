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

import java.io.EOFException;
import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.util.concurrent.Callable;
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
import org.apache.tomcat.util.openssl.openssl_h;
import org.apache.tomcat.util.res.StringManager;

/**
 * Socket wrapper for a QUIC stream on the ngtcp2 transport. Wraps a
 * {@link Ngtcp2StreamWrapper} to provide the {@link SocketWrapperBase}
 * behaviour expected by {@code AbstractProtocol} and the generic QUIC view
 * declared by {@link QuicSocketWrapper}, which this class extends.
 * <p>
 * This is modelled on
 * {@code org.apache.tomcat.util.net.quic.quiche.QuicheSocketWrapper}, not the
 * OpenSSL wrapper: it uses the same {@code hasBufferedWrites} contract, with
 * the native calls expressed through the ngtcp2 stream API on the parent
 * connection
 * ({@code ngtcp2_conn_stream_recv/send/shutdown}) instead of the OpenSSL
 * transport's per-stream {@code SSL} objects. The held-back FIN tail is an
 * optional frame-efficiency
 * optimization; normal HTTP/3 response flushes release it without the FIN.
 * ngtcp2 retains an unacknowledged zero-length FIN and retransmits it on loss.
 */
public class Ngtcp2SocketWrapper extends QuicSocketWrapper
        implements WriteBuffer.Sink {

    private static final Log log = LogFactory.getLog(Ngtcp2SocketWrapper.class);
    private static final StringManager sm = StringManager.getManager(Ngtcp2SocketWrapper.class);

    /**
     * writeBytes() result: the stream is in a terminal state (reset,
     * finished or connection closed).
     */
    private static final int WRITE_TERMINAL = -2;

    /**
     * Maximum size of the staging buffer used by a direct-path read. A single
     * native read returns up to the staging capacity of bytes from the
     * stream's receive buffer (bounded by the transport's prefetch/flow-control
     * window, not by a single STREAM frame), so sizing the staging buffer to
     * the caller's whole remaining space (up to the HTTP/3 processor's 64 KiB
     * input buffer) would inflate the transient per-read allocation by up to
     * 4x. Read requests report partial results, so a bounded staging buffer
     * is functionally correct.
     */
    private static final int DIRECT_READ_STAGING_LIMIT = 16 * 1024;

    /**
     * The endpoint that owns this wrapper.
     */
    private final Ngtcp2Endpoint endpoint;

    /**
     * SSL session support for this stream.
     */
    private volatile Ngtcp2SSLSupport sslSupport;

    /**
     * Serializes every operation that touches the shared write staging
     * buffer ({@code socketBufferHandler} and
     * {@code nonBlockingWriteBuffer}). This is the QUIC equivalent of the
     * write lock in HTTP/2's {@code Stream.StreamOutputBuffer}.
     */
    private final ReentrantLock writeLock = new ReentrantLock();

    /**
     * Set when a write hop fails with an uncertain outcome or the stream is
     * reset. No later write or FIN task may retry bytes whose acceptance is
     * unknown; teardown/reset is queued behind the running poll task instead.
     */
    private volatile boolean writeFailed;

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
     * Bytes accepted by an abandoned read hop into its staging buffer after
     * the poll task already completed are retained here (read mode) so the
     * next read delivers them instead of losing prefetched/native bytes.
     * Guarded by readLock.
     */
    private volatile ByteBuffer pendingReadBytes;

    /**
     * Number of trailing bytes of stream output held back so the stream FIN
     * can ride on a data-bearing frame instead of a separate zero-length one.
     * This is a frame-efficiency choice: ngtcp2 tracks FIN delivery with
     * {@code NGTCP2_STRM_FLAG_FIN_ACKED}, retains an unacknowledged zero-length
     * FIN and retransmits it on loss. Releasing the tail without FIN is
     * therefore not a reliability bug. Attaching the FIN to the final data
     * keeps the common response to one concluding frame.
     */
    private static final int FIN_TAIL_SIZE = 128;

    /**
     * The held-back trailing bytes ({@code null} when nothing is held), and
     * how much of them has already been forwarded to ngtcp2. Guarded by
     * {@code writeLock}: every mutation sits inside a write-path wrapper
     * method or inside the reset path that takes the same lock.
     */
    private volatile byte[] finTail;
    private int finTailPos;


    /**
     * Creates a new socket wrapper for a QUIC stream.
     *
     * @param stream   The underlying QUIC stream
     * @param endpoint The owning QUIC endpoint
     */
    public Ngtcp2SocketWrapper(Ngtcp2StreamWrapper stream, Ngtcp2Endpoint endpoint) {
        super(stream, endpoint);
        this.endpoint = endpoint;
        // The write staging buffer only feeds doWrite(), which forwards to
        // the ngtcp2 transmit queue; a per-request 64 KiB buffer was pure
        // allocation churn for the common small response (HTTP/3 streams are
        // created per request). Match the configured application write
        // buffer instead, with an 8 KiB floor (a smaller configured value
        // does not get its configured size); large responses simply take
        // more staging rounds.
        this.socketBufferHandler = new SocketBufferHandler(
                endpoint.getSocketProperties().getAppReadBufSize(),
                Math.max(8192, endpoint.getSocketProperties().getAppWriteBufSize()),
                false);
        Ngtcp2ConnectionWrapper conn = stream.getConnection();
        if (conn != null) {
            // Display-side copies: IPv4 peers on a dual-stack wildcard bind
            // arrive with v4-mapped IPv6 addresses; present the dotted IPv4
            // form the java.net transports present (the connection keeps the
            // mapped form for the native sockaddr paths).
            this.remoteAddress = Ngtcp2Bindings.unmapIpv4Mapped(conn.getRemoteAddress());
            this.localAddress = Ngtcp2Bindings.unmapIpv4Mapped(conn.getLocalAddress());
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
    public Ngtcp2StreamWrapper getQuicStream() {
        return getSocket();
    }


    /**
     * {@inheritDoc}
     * <p>
     * Narrows the socket to the concrete stream wrapper type used by this
     * endpoint.
     */
    @Override
    public Ngtcp2StreamWrapper getSocket() {
        return (Ngtcp2StreamWrapper) super.getSocket();
    }


    @Override
    public boolean hasBufferedReadData() {
        if (isClosed() || isReadTerminal()) {
            return false;
        }
        if (super.hasBufferedReadData()) {
            return true;
        }
        if (pendingReadBytes != null) {
            return true;
        }
        // The stream's prefetch buffer is a second, wrapper-owned read buffer
        // that the endpoint fills on the poll thread; bytes left there are
        // served by the next read from this wrapper and must count for the
        // HTTP/3 clean-FIN probe, as they do for the OpenSSL transport.
        Ngtcp2StreamWrapper stream = getSocket();
        return stream != null && !stream.isFreed() && !stream.isDeregistered() &&
                stream.hasBufferedReadData();
    }


    /**
     * Returns the stream backing this wrapper iff its transport state is
     * safe to touch: the stream is present, not freed, not deregistered, and
     * the parent connection is neither closed nor freed. Callers translate a
     * {@code null} result into their own contract: read paths throw
     * {@code EOFException}, write paths throw {@code IOException}, and
     * best-effort paths ({@code concludeStream}, {@code resetStream},
     * {@code shutdownRead}) return silently. {@code processSendfile} never
     * calls this method and fails closed independently.
     *
     * @return the live stream, or {@code null} if it must not be touched
     */
    private Ngtcp2StreamWrapper liveStream() {
        Ngtcp2StreamWrapper stream = getSocket();
        if (stream == null || stream.isFreed() || stream.isDeregistered()) {
            return null;
        }
        Ngtcp2ConnectionWrapper conn = stream.getConnection();
        if (conn == null || conn.isClosed() || conn.isFreed()) {
            return null;
        }
        return stream;
    }


    /**
     * Whether the next read must report a terminal condition instead of
     * serving bytes retained before that condition. FINISHED is deliberately
     * not terminal here: buffered bytes may still be drained before EOF.
     *
     * @return {@code true} if reads and buffered-data probes are terminal
     */
    private boolean isReadTerminal() {
        Ngtcp2StreamWrapper stream = liveStream();
        if (stream == null) {
            return true;
        }
        QuicStream.ReadState state = stream.getReadState();
        return state == QuicStream.ReadState.RESET_LOCAL ||
                state == QuicStream.ReadState.RESET_REMOTE ||
                state == QuicStream.ReadState.CONN_CLOSED;
    }


    /**
     * Rejects a read after abort, reset or connection teardown. Callers hold
     * {@code readLock} while invoking this check.
     *
     * @throws EOFException if the read side is terminal
     */
    private void checkReadState() throws EOFException {
        if (isReadTerminal()) {
            clearReadBuffers();
            throw new EOFException(sm.getString("socketWrapper.quicStreamClosed"));
        }
    }


    /**
     * Drops wrapper-owned read bytes. The caller must hold {@code readLock};
     * the stream's separate prefetch buffer is cleared by the endpoint.
     */
    private void clearReadBuffers() {
        pendingReadBytes = null;
        SocketBufferHandler handler = socketBufferHandler;
        if (handler != null) {
            handler.configureReadBufferForWrite();
            handler.getReadBuffer().clear();
        }
    }


    /**
     * Discards staged output during close. The caller holds {@code writeLock}
     * and no active writer can be using these buffers; abandoned native hops
     * use immutable snapshots and therefore cannot be mutated by this cleanup.
     */
    private void discardWriteBuffers() {
        SocketBufferHandler handler = socketBufferHandler;
        if (handler != null) {
            handler.configureWriteBufferForWrite();
            handler.getWriteBuffer().clear();
        }
        try {
            nonBlockingWriteBuffer.write((buffer, block) -> {
                buffer.position(buffer.limit());
                return false;
            }, false);
        } catch (IOException e) {
            // The discard sink does not throw; this is defensive only.
            throw new AssertionError(e);
        }
    }


    /**
     * {@inheritDoc}
     */
    @Override
    public Ngtcp2ConnectionWrapper getConnection() {
        Ngtcp2StreamWrapper stream = getSocket();
        return (stream != null) ? stream.getConnection() : null;
    }


    /**
     * Runs a native QUIC operation on the QUIC poll thread. ngtcp2
     * connections are not thread-safe for concurrent access, so every
     * native call of this wrapper executes on the poll thread: when the
     * caller already is the poll thread the task runs directly, otherwise it
     * is queued and the caller blocks until the poll loop has executed it.
     *
     * <p>The task must be short and non-blocking: the poll thread is the only
     * thread that drains the queue, so a blocking task would deadlock. Native
     * and buffer work must stay bounded; several current tasks perform more
     * than one native call or bounded copy (read/write staging,
     * {@code closeStreamByHandler()}, and peer-certificate DER extraction).
     * The peer-certificate hop iterates the certificate chain and copies DER
     * bytes, bounded by OpenSSL's certificate-list limit and
     * {@link Ngtcp2SSLSupport#MAX_PEER_CERT_BYTES}, while X.509 parsing is deliberately kept on
     * the calling thread. {@code concludeStream()} is the larger bounded
     * carve-out: its task performs a connection flush up to the send-loop
     * packet budget so the concluding FIN reaches the wire before the loop can
     * process a peer ACK that might collect the stream with the FIN still
     * queued.</p>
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
        try {
            return endpoint.callOnPollThreadChecked(getConnection(), task);
        } catch (Error e) {
            // Route hop Errors through the fatal-binding policy so a broken
            // native OpenSSL/ngtcp2 FFM binding fails the generation closed.
            endpoint.recordFatalBindingFailure("native hop", e);
            throw e;
        }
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
     * Drives the QUIC state machine for the parent connection. ngtcp2 owns
     * packet I/O in the endpoint's poll loop, so "pumping" is reduced to
     * waking the loop: it performs the socket read, the per-connection
     * recv/timer/send sweep and the stream readiness sweeps that signal
     * parked waiters.
     */
    @Override
    public void pumpConnectionEvents() {
        Ngtcp2ConnectionWrapper conn = getConnection();
        if (conn == null) {
            return;
        }
        endpoint.kickPollLoop(conn);
    }


    // ------------------------------------- Blocking I/O wake-up

    /**
     * Whether this wrapper still has wrapper-owned outbound data waiting for
     * stream write capacity: the wrapper staging buffer, the non-blocking write
     * buffer, or the held-back FIN tail ({@code finTail}). A direct blocking
     * write can bypass the staging buffer and still have bytes in the caller's
     * {@code ByteBuffer}; those bytes are not visible to this probe.
     *
     * @return {@code true} if wrapper-owned outbound data remains
     */
    boolean hasBufferedWrites() {
        SocketBufferHandler handler = socketBufferHandler;
        // This probe reads the handler field without the write lock;
        // doClose()'s clear (taken under writeLock and readLock) can race this
        // unsynchronized load. A cleared handler means the stream is closed:
        // nothing can be written any more, even though nonBlockingWriteBuffer
        // is not cleared by doClose(), so report no buffered writes.
        if (handler == null) {
            return false;
        }
        return finTail != null ||
                !handler.isWriteBufferEmpty() ||
                !nonBlockingWriteBuffer.isEmpty();
    }


    /**
     * {@inheritDoc}
     * <p>
     * Also reports a held-back FIN tail ({@code finTail}), which the base
     * implementation cannot see: up to {@code FIN_TAIL_SIZE} bytes may be
     * waiting in the wrapper's tail stash while the base probe reports "no
     * pending writes".
     */
    @Override
    public boolean hasDataToWrite() {
        if (isClosed() || socketBufferHandler == null) {
            return false;
        }
        return super.hasDataToWrite() || finTail != null;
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
     *         Interest is armed on the retry path; the endpoint-stopping
     *         early return exits without arming anything (the base contract
     *         documents the same exception).
     */
    @Override
    public boolean awaitReadableData(long deadlineNanos) {
        if (!endpoint.isEndpointRunning()) {
            // The endpoint is shutting down and no longer signals waiters.
            return false;
        }
        // A prefetch can race the failed read above: it may move data (and a
        // terminal read state) into the wrapper before the caller registers
        // its waiter and reads the wakeup sequence. Consume that local state
        // first instead of parking for a native edge that has already been
        // consumed. A dead stream/connection is also retried locally so the
        // caller observes EOF/error instead of parking.
        if (liveStream() == null || hasLocalReadReady()) {
            return true;
        }
        long seq = readWakeups().get();
        Thread self = Thread.currentThread();
        Ngtcp2StreamWrapper stream = rearmStream();
        Ngtcp2ConnectionWrapper conn = stream == null ? null : stream.getConnection();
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
            if (liveStream() == null || hasLocalReadReady()) {
                // Prefetched bytes, a terminal read state, or a terminal
                // stream/connection state arrived between the failed read
                // and the waiter registration.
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
        Ngtcp2StreamWrapper stream = rearmStream();
        Ngtcp2ConnectionWrapper conn = stream == null ? null : stream.getConnection();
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
     * sweep work set). The wrapped socket is never replaced for QUIC wrappers;
     * the null checks in the sibling accessors are defensive, and a stream
     * that has been detached is handled by the re-arm bookkeeping rather than
     * by a null return here.
     */
    private Ngtcp2StreamWrapper rearmStream() {
        return getSocket();
    }


    /**
     * Whether a read can make progress without waiting for a new native
     * readable edge: bytes are already in the stream's prefetch buffer or the
     * wrapper's read buffer, or the stream has moved to a terminal read state
     * (the prefetch may have consumed the FIN/reset edge together with the
     * data). The wrapper buffer probe uses {@code tryLock} because the poll
     * thread calls this while an application reader may own the read lock;
     * such a reader will drain the buffer itself, and blocking here could
     * deadlock a poll-thread hop.
     *
     * @return {@code true} if a read can make progress immediately
     */
    boolean hasLocalReadReady() {
        if (isClosed()) {
            return true;
        }
        if (pendingReadBytes != null) {
            return true;
        }
        Ngtcp2StreamWrapper stream = getSocket();
        if (stream == null) {
            return false;
        }
        if (stream.isFreed() || stream.isDeregistered()) {
            // The next read attempt reports the closed stream/EOF.
            return true;
        }
        if (stream.getReadState() != QuicStream.ReadState.OK) {
            // FINISHED/RESET_*/CONN_CLOSED: the next read reports EOF/error.
            return true;
        }
        if (stream.hasBufferedReadData()) {
            return true;
        }
        if (!readLock.tryLock()) {
            return false;
        }
        try {
            SocketBufferHandler handler = socketBufferHandler;
            return handler != null && !handler.isReadBufferEmpty();
        } finally {
            readLock.unlock();
        }
    }


    // ------------------------------------- Read

    @Override
    public boolean isReadyForRead() throws IOException {
        checkNotClosed();
        readLock.lock();
        try {
            checkNotClosed();
            if (isReadTerminal()) {
                // Readiness lets the next read report the terminal condition;
                // no pre-abort bytes may be served from either read buffer.
                clearReadBuffers();
                return true;
            }
            socketBufferHandler.configureReadBufferForRead();
            if (socketBufferHandler.getReadBuffer().remaining() > 0) {
                return true;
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
                checkReadState();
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
                checkReadState();
                nRead = populateReadBuffer(to);
                if (nRead == 0) {
                    int limit = socketBufferHandler.getReadBufferSize();
                    if (to.remaining() >= limit) {
                        // Direct path: read straight from the QUIC stream into
                        // the caller's buffer, bounded per call by
                        // DIRECT_READ_STAGING_LIMIT. Reads may report partial
                        // results; the retry loop only continues on
                        // would-block, and the caller loops for any remainder.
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
        checkReadState();
        socketBufferHandler.configureReadBufferForWrite();
        ByteBuffer handlerBuf = socketBufferHandler.getReadBuffer();
        if (pendingReadBytes != null) {
            return drainPendingReadBytes(handlerBuf);
        }
        // The hop task must never hold the handler buffer (see
        // fillReadBufferDirectCopy): fill a fresh staging buffer in the task
        // and copy into the handler buffer on this thread after the hop
        // returns. If the hop is abandoned after the poll task has accepted
        // bytes, those bytes are retained in pendingReadBytes rather than
        // lost with the staging buffer.
        ByteBuffer staging = ByteBuffer.allocate(
                Math.min(handlerBuf.remaining(), DIRECT_READ_STAGING_LIMIT));
        AtomicInteger completedRead = new AtomicInteger(DIRECT_READ_NOT_RUN);
        int nRead;
        try {
            nRead = onPollThread(() -> {
                int r = fillReadBufferDirect0(staging);
                completedRead.set(r);
                return r;
            });
        } catch (IOException ioe) {
            retainAbandonedHopBytes(staging, completedRead);
            throw ioe;
        }
        if (nRead > 0) {
            staging.flip();
            handlerBuf.put(staging);
        }
        return nRead;
    }


    /**
     * Direct read into the caller's destination buffer. The hop task must
     * never hold the caller's buffer: an abandoned hop can still execute to
     * completion on the poll thread (the future is cancelled, the task is
     * not), and would then mutate a buffer whose owner has already given up,
     * without holding {@code readLock}. The write path defends against the
     * same hazard with an immutable snapshot, and the OpenSSL transport fills
     * a staging buffer instead of the caller's buffer. Fill a fresh staging
     * buffer in the task and copy into the caller's buffer on this thread
     * after the hop returns; if the hop is abandoned after the task accepted
     * bytes, retain them in pendingReadBytes so the next read delivers them.
     *
     * @param to The caller's destination buffer
     *
     * @return The number of bytes read, or -1 for EOF
     *
     * @throws IOException If the hop fails or the read fails
     */
    private int fillReadBufferDirectCopy(ByteBuffer to) throws IOException {
        checkReadState();
        if (pendingReadBytes != null) {
            return drainPendingReadBytes(to);
        }
        // Bound the staging allocation: one native read returns at most a
        // prefetch-buffer or STREAM-frame chunk, not the caller's whole
        // remaining space (see DIRECT_READ_STAGING_LIMIT).
        ByteBuffer staging = ByteBuffer.allocate(
                Math.min(to.remaining(), DIRECT_READ_STAGING_LIMIT));
        AtomicInteger completedRead = new AtomicInteger(DIRECT_READ_NOT_RUN);
        int nRead;
        try {
            nRead = onPollThread(() -> {
                int r = fillReadBufferDirect0(staging);
                completedRead.set(r);
                return r;
            });
        } catch (IOException ioe) {
            retainAbandonedHopBytes(staging, completedRead);
            throw ioe;
        }
        if (nRead > 0) {
            staging.flip();
            to.put(staging);
        }
        return nRead;
    }


    private static final int DIRECT_READ_NOT_RUN = -2;


    private void retainAbandonedHopBytes(ByteBuffer staging,
            AtomicInteger completedRead) {
        if (isClosed() || isReadTerminal()) {
            // A late hop must not resurrect bytes after abort or close.
            return;
        }
        if (completedRead.get() > 0 && staging.position() > 0 &&
                pendingReadBytes == null) {
            staging.flip();
            pendingReadBytes = staging;
        }
    }


    private int drainPendingReadBytes(ByteBuffer destination) throws EOFException {
        checkReadState();
        ByteBuffer pending = pendingReadBytes;
        if (pending == null || !pending.hasRemaining()) {
            pendingReadBytes = null;
            return 0;
        }
        int toCopy = Math.min(pending.remaining(), destination.remaining());
        if (toCopy == 0) {
            return 0;
        }
        ByteBuffer src = pending.duplicate();
        src.limit(src.position() + toCopy);
        destination.put(src);
        pending.position(pending.position() + toCopy);
        if (!pending.hasRemaining()) {
            pendingReadBytes = null;
        }
        return toCopy;
    }


    private int fillReadBufferDirect0(ByteBuffer buffer) throws IOException {
        Ngtcp2StreamWrapper stream = liveStream();
        if (stream == null) {
            throw new EOFException(sm.getString("socketWrapper.quicStreamClosed"));
        }

        Ngtcp2ConnectionWrapper conn = stream.getConnection();

        // Stable per-call terminal-state mapping: once FIN was consumed,
        // ngtcp2 may remove the completed stream from the connection. The
        // binding facade would then return DONE (mapped through
        // ngtcp2_conn_stream_finished() to EOF) rather than report a new read
        // result, so rely on the cached FIN/read state instead of a repeated
        // native read on a collected stream. The INVALID_STREAM_STATE branch
        // below remains defensive for possible future binding behavior. Check
        // the terminal state before serving the stream's pre-read bytes or
        // attempting a new native read. The wrapper's own read buffer and
        // pendingReadBytes are drained by the readLock callers before this
        // method is reached.
        QuicStream.ReadState readState = stream.getReadState();
        if (readState == QuicStream.ReadState.RESET_LOCAL ||
                readState == QuicStream.ReadState.RESET_REMOTE ||
                readState == QuicStream.ReadState.CONN_CLOSED) {
            // Check the terminal state before the FIN cache: a FIN that
            // arrived before a later RESET_STREAM must not mask the reset
            // as a clean EOF. The caller clears wrapper-owned buffers under
            // readLock; this poll-thread task must not mutate those buffers.
            throw new EOFException(sm.getString("socketWrapper.quicStreamClosed"));
        }

        // Serve pre-read data from the stream's buffer first. The endpoint
        // may have pre-read stream data immediately after discovering the
        // stream to prevent later state changes from hiding the FIN.
        // Read buffer protocol (put mode): buffered bytes occupy
        // [0..position), limit == capacity.
        ByteBuffer preReadBuf = stream.getReadBuffer();
        if (preReadBuf != null) {
            int available = preReadBuf.position();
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
                return toCopy;
            }
        }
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

            long rc = Ngtcp2Bindings.ngtcp2_conn_stream_recv(conn.getConn(),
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
            if (rc == Ngtcp2Bindings.NGTCP2_ERR_DONE) {
                // No buffered data. If the FIN was already observed (or the
                // stream is finished in ngtcp2), this is EOF.
                if (stream.isFinReceived() ||
                        Ngtcp2Bindings.ngtcp2_conn_stream_finished(conn.getConn(),
                                stream.getStreamId())) {
                    stream.setFinReceived();
                    return -1;
                }
                return 0;
            }
            if (rc == Ngtcp2Bindings.NGTCP2_ERR_STREAM_RESET) {
                stream.setReadState(QuicStream.ReadState.RESET_REMOTE);
                throw new EOFException(sm.getString("socketWrapper.quicStreamClosed"));
            }
            if (rc == Ngtcp2Bindings.NGTCP2_ERR_CALLBACK_FAILURE) {
                // A failing Java upcall (the receive callback) is a fatal
                // binding failure for the whole QUIC generation, exactly as in
                // the write path; a per-request IOException would leave the
                // generation running with a broken binding.
                Throwable fatal = endpoint.recordFatalBindingFailure("stream recv",
                        new Ngtcp2Endpoint.BindingFailureError("ngtcp2_conn_stream_recv binding failure"));
                if (fatal != null) {
                    throw (Error) fatal;
                }
                throw new IOException(sm.getString(
                        "socketWrapper.quicBindingFailure", "stream recv"));
            }
            // No NGTCP2_ERR_STREAM_STOPPED branch: ngtcp2's read path
            // (do_stream_recv / recv_buf.emit_or_discard) can only surface
            // Done, data, or StreamReset - StreamStopped belongs to the send
            // direction (stream_send/capacity/shutdown), and a locally-sent
            // STOP_SENDING does not reset our read side anyway.
            if (rc == Ngtcp2Bindings.NGTCP2_ERR_INVALID_STREAM_STATE) {
                // The stream is gone from the connection's map: normally a
                // completed stream collected after its FIN byte was
                // consumed. Report the stable EOF (or a benign no-data if no
                // terminal state can be confirmed) rather than a hard read
                // failure.
                if (stream.isConcluded() ||
                        Ngtcp2Bindings.ngtcp2_conn_stream_finished(conn.getConn(),
                                stream.getStreamId())) {
                    stream.setFinReceived();
                    return -1;
                }
                return 0;
            }
            if (Ngtcp2Bindings.ngtcp2_conn_is_closed(conn.getConn()) ||
                    conn.isClosed() || conn.isFreed()) {
                stream.setReadState(QuicStream.ReadState.CONN_CLOSED);
                throw new EOFException(sm.getString("socketWrapper.quicStreamClosed"));
            }
            throw new IOException(sm.getString("socketWrapper.quicReadFailed"));
        }
    }


    @Override
    public void setAppReadBufHandler(ApplicationBufferHandler handler) {
        // No-op: QUIC stream I/O is managed by ngtcp2_conn_stream_recv/send
    }


    // ------------------------------------- Write

    /**
     * Concludes this QUIC stream by sending its held-back tail (if any) with
     * the fin flag set, falling back to an empty fin-write when no tail is
     * held. If the tail cannot be delivered within the write timeout the
     * stream is reset instead.
     */
    @Override
    public void concludeStream() throws IOException {
        Ngtcp2StreamWrapper stream = liveStream();
        if (stream == null) {
            return;
        }
        // The tail is written under the write lock, so take it here too: the
        // tail mutations in concludeStream(stream) must not race a concurrent
        // write (same discipline as resetStream). A conclusion triggered from
        // within a write path just re-enters the lock.
        writeLock.lock();
        try {
            // The stream may have been retired while this caller waited for
            // the write lock. Do not send a FIN on a stale stream ID.
            if (liveStream() == null) {
                return;
            }
            concludeStream(stream);
            // setConcluded() records that the write side is finalised even
            // when the held tail could not be drained and the stream was reset
            // instead (the reset signals the truncation to the client). It
            // does not mean "a clean FIN was sent".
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
        Ngtcp2StreamWrapper stream = getSocket();
        return (stream != null) && stream.isConcluded();
    }


    /**
     * Resets this QUIC stream with the given error code. Per RFC 9000
     * Section 2.4, the transport sends a {@code RESET_STREAM} frame via
     * {@code ngtcp2_conn_stream_shutdown(WRITE, code)}. The native work runs
     * on the poll thread via
     * {@link Ngtcp2Endpoint#resetStream(Ngtcp2StreamWrapper, long)}.
     *
     * @param errorCode The error code (HTTP/3 stream error or connection
     *                  error)
     * @return {@code true} if the reset took effect
     * @throws IOException If an I/O error occurs
     */
    @Override
    public boolean resetStream(long errorCode) throws IOException {
        Ngtcp2StreamWrapper stream = liveStream();
        if (stream == null) {
            return false;
        }
        // The tail is written under the write lock, so take it here too:
        // the mutation must not race a concurrent write, and a reset
        // triggered from within a write (concludeStream's give-up) just
        // re-enters the lock.
        writeLock.lock();
        try {
            // Re-check after waiting for the lock: a concurrent close may
            // already have deregistered and freed this stream.
            if (liveStream() == null) {
                return false;
            }
            Boolean done = onPollThread(() -> endpoint.resetStream(stream, errorCode));
            boolean resetDone = done != null && done;
            if (resetDone) {
                // The stream is going away: the held-back tail goes with it.
                // Also make the terminal state visible to subsequent writes,
                // which may otherwise be staged before the native reset is
                // observed by the binding.
                writeFailed = true;
                finTail = null;
                finTailPos = 0;
                // A reset stream cannot accept more data. Drop both the async
                // latch and every write re-arm unit (including a parked
                // writer's), otherwise the writable sweep can turn this
                // intentional reset into a spurious terminal ERROR dispatch.
                stream.clearWriteInterest();
                Ngtcp2ConnectionWrapper conn = stream.getConnection();
                if (conn != null) {
                    conn.removeWriteRearm(stream);
                }
                signalWriteWaiter();
            }
            return resetDone;
        } finally {
            writeLock.unlock();
        }
    }


    /**
     * Aborts the read side of this QUIC stream with the given application
     * error code by sending a {@code STOP_SENDING} frame via
     * {@code ngtcp2_conn_stream_shutdown(READ, code)}. The native work runs
     * on the poll thread through
     * {@link Ngtcp2Endpoint#shutdownRead(Ngtcp2StreamWrapper, long)}. The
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
        Ngtcp2StreamWrapper stream = liveStream();
        if (stream == null) {
            return false;
        }
        writeLock.lock();
        boolean doneValue;
        try {
            // As with reset/conclude, a close may have retired the stream
            // while this caller waited for the write lock.
            if (liveStream() == null) {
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
            readLock.lock();
            try {
                clearReadBuffers();
            } finally {
                readLock.unlock();
            }
            signalReadWaiter();
        }
        return doneValue;
    }


    /**
     * Rejects a new write after an uncertain native write failure.
     *
     * @throws IOException if the write side is terminally failed
     */
    private void checkWriteFailed() throws IOException {
        if (writeFailed) {
            throw new IOException(sm.getString("socketWrapper.quicStreamClosed"));
        }
    }


    /**
     * Rejects new output after failure, conclusion, reset or teardown. This
     * check runs before the base class can stage bytes in either write buffer.
     *
     * @throws IOException if the write side cannot accept more data
     */
    private void checkWriteState() throws IOException {
        checkWriteFailed();
        Ngtcp2StreamWrapper stream = liveStream();
        if (stream == null || stream.isConcluded()) {
            throw new IOException(sm.getString("socketWrapper.quicStreamClosed"));
        }
    }


    @Override
    protected void writeBlocking(byte[] buf, int off, int len) throws IOException {
        writeLock.lock();
        try {
            checkNotClosed();
            checkWriteState();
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
            checkWriteState();
            // With no staged output, forward the caller's buffer straight to
            // the ngtcp2 send queue instead of copying it through the socket
            // write buffer. HTTP/3 HEADERS frames and small bodies are the
            // common blocking writes and this avoids allocating/filling the
            // per-request staging buffer. Pending non-blocking output still
            // goes through the base implementation to preserve ordering.
            if (nonBlockingWriteBuffer.isEmpty() &&
                    socketBufferHandler.isWriteBufferEmpty()) {
                doWrite(true, from);
            } else {
                super.writeBlocking(from);
            }
        } finally {
            writeLock.unlock();
        }
    }


    @Override
    protected void writeNonBlocking(byte[] buf, int off, int len) throws IOException {
        writeLock.lock();
        try {
            checkNotClosed();
            checkWriteState();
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
            checkWriteState();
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
            checkWriteFailed();
            super.flushBlocking();
            // super.flushBlocking() may just have created a new held-back
            // tail from the bytes it drained. Release it here as well: the
            // SocketWrapperBase contract requires a blocking flush to empty
            // the buffers, and a first flush would otherwise leave the final
            // <=128 bytes in finTail until the next write or conclusion.
            Ngtcp2StreamWrapper stream = liveStream();
            if (stream == null) {
                finTail = null;
                finTailPos = 0;
                return;
            }
            long deadline = System.nanoTime() +
                    TimeUnit.MILLISECONDS.toNanos(blockingWriteTimeoutMs());
            releaseFinTail(stream, true, deadline);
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
        if (writeFailed) {
            Ngtcp2StreamWrapper stream = getSocket();
            if (stream != null) {
                stream.clearWriteInterest();
                Ngtcp2ConnectionWrapper conn = stream.getConnection();
                if (conn != null) {
                    conn.removeWriteRearm(stream);
                }
            }
            finTail = null;
            finTailPos = 0;
            // Do not report an empty flush while staged bytes remain: the
            // caller must observe the terminal failure instead of dropping
            // queued output as though it had been written.
            throw new IOException(sm.getString("socketWrapper.quicStreamClosed"));
        }
        if (socketBufferHandler == null) {
            // Closed (see the doClose() contract): nothing to stage into or
            // drain, and no data is left for the caller to care about.
            return false;
        }
        boolean dataLeft = !socketBufferHandler.isWriteBufferEmpty();
        if (dataLeft) {
            doWrite(false);
            dataLeft = !socketBufferHandler.isWriteBufferEmpty();
        }
        if (!dataLeft && !nonBlockingWriteBuffer.isEmpty()) {
            dataLeft = nonBlockingWriteBuffer.write(this, false);
            if (!dataLeft && !socketBufferHandler.isWriteBufferEmpty()) {
                doWrite(false);
                dataLeft = !socketBufferHandler.isWriteBufferEmpty();
            }
        }
        if (!dataLeft && finTail != null) {
            // A non-blocking flush must actually flush the held-back tail
            // instead of reporting "nothing left" while the last <=128 bytes
            // are still in Java. A blocking flush reaches the same state
            // through doWrite(true); a streaming/asynchronous response that
            // relies on flush would otherwise stall until the next write or
            // the conclusion.
            Ngtcp2StreamWrapper stream = liveStream();
            if (stream == null) {
                finTail = null;
                finTailPos = 0;
            } else {
                dataLeft = !releaseFinTail(stream, false, 0L);
            }
        }
        return dataLeft;
    }


    /**
     * Writes data to the QUIC stream. Stream conclusion (the FIN) is not a
     * write concern here: it is performed by {@link #concludeStream()} only,
     * which releases the held-back tail with the FIN flag set once the
     * application is done writing (the tail stash below is that tail).
     *
     * @param block    Whether to block
     * @param buffer   The data buffer
     * @throws IOException If an I/O error occurs
     */
    @Override
    protected void doWrite(boolean block, ByteBuffer buffer) throws IOException {
        if (writeFailed) {
            throw new IOException(sm.getString("socketWrapper.quicStreamClosed"));
        }
        Ngtcp2StreamWrapper stream = liveStream();
        if (stream == null) {
            throw new IOException(sm.getString("socketWrapper.quicStreamClosed"));
        }
        if (stream.isConcluded() && buffer.hasRemaining()) {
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

        // Stream order requires previously held-back tail bytes to go out
        // before any new data. A non-blocking write that cannot forward them
        // right now leaves the caller's buffer untouched and re-arms write
        // interest.
        if (finTail != null && !releaseFinTail(stream, block, deadline)) {
            registerWriteInterest();
            return;
        }

        // Hold the final bytes of this write back from ngtcp2: they are
        // forwarded at conclude time with the FIN flag set, so the FIN rides
        // on a data-bearing frame (see FIN_TAIL_SIZE). The loop below only
        // sees the truncated buffer; the caller's view is restored on every
        // exit path.
        int startPos = buffer.position();
        int endLimit = buffer.limit();
        int total = endLimit - startPos;
        byte[] newTail = null;
        // Copied once per doWrite() call, not once per retry iteration: every
        // retry within this call sends a slice of this immutable snapshot,
        // avoiding O(n^2) heap copying inside the loop. A non-blocking flush
        // retry re-enters doWrite() on a later poll sweep and copies the
        // remaining buffer again; HTTP/3's bounded frame/handler staging sizes
        // cap that per-frame work. An abandoned hop still reads stable bytes
        // from this snapshot.
        byte[] snapshot = null;
        if (total > 0 && !stream.isConcluded()) {
            int keep = Math.min(FIN_TAIL_SIZE, total);
            ByteBuffer view = buffer.duplicate();
            view.limit(endLimit);
            view.position(endLimit - keep);
            newTail = new byte[keep];
            view.get(newTail);
            buffer.limit(endLimit - keep);
        }

        try {
            while (true) {
                int remaining = buffer.remaining();
                if (remaining == 0) {
                    // Entire (truncated) buffer written: the held tail now
                    // covers the stream's final bytes, and from the caller's
                    // point of view the whole buffer was consumed.
                    if (newTail != null) {
                        finTail = newTail;
                        finTailPos = 0;
                    }
                    buffer.limit(endLimit);
                    buffer.position(startPos + total);
                    return;
                }

                // Anchor progress to the position at the start of this
                // iteration: the snapshot slice covers all remaining bytes,
                // but ngtcp2 may accept only a prefix of them.
                int iterPos = buffer.position();

                if (snapshot == null) {
                    snapshot = new byte[remaining];
                    ByteBuffer view = buffer.duplicate();
                    view.get(snapshot);
                }
                int written;
                try {
                    written = writeBytes(stream, snapshot,
                            iterPos - startPos, remaining, false);
                } catch (IOException ioe) {
                    // The hop may have accepted a prefix before timing out or
                    // being interrupted. Never retry those bytes; fail the
                    // write side and let the queued reset finish teardown.
                    markWriteFailed(stream);
                    buffer.position(iterPos);
                    throw new IOException(sm.getString("socketWrapper.quicWriteError"), ioe);
                }

                if (written >= 0) {
                    buffer.position(iterPos + written);
                    if (buffer.remaining() == 0) {
                        // Full write; the tail stash and conclusion are
                        // handled at the top of the loop next iteration. The
                        // queued data is flushed to the wire by the poll
                        // loop's send pass.
                        continue;
                    }
                    if (!block) {
                        // Non-blocking: re-arm write interest so the poll loop
                        // retries the remainder; the rest stays in the buffer.
                        registerWriteInterest();
                        return;
                    }
                    // Blocking: wait for the next write opportunity, then loop
                    // to write the remainder. A failed wait (deadline expired
                    // or interrupted) ends the write, as in every other wait
                    // site: an un-honoured interrupt must not buy extra
                    // native write attempts.
                    if (!awaitWritable(deadline)) {
                        registerWriteInterest();
                        // Socket transport contract: see the blocking reads.
                        throw new SocketTimeoutException(
                                sm.getString("socketWrapper.quicWriteTimeout"));
                    }
                    continue;
                }

                if (written == WRITE_TERMINAL) {
                    finTail = null;
                    finTailPos = 0;
                    buffer.position(iterPos);
                    throw new IOException(sm.getString("socketWrapper.quicStreamClosed"));
                }

                // Would-block (no progress). Restore the position to the start
                // of this iteration so the remainder stays in the buffer.
                buffer.position(iterPos);
                if (!block) {
                    // Non-blocking: re-arm write interest and return with data
                    // still pending in the buffer.
                    registerWriteInterest();
                    return;
                }
                // Blocking: wake the poll loop (which runs the send/recv sweep
                // that recovers flow-control credit), arm write interest and
                // park until the poll thread signals a write event or a
                // terminal stream state, bounded.
                if (!awaitWritable(deadline)) {
                    registerWriteInterest();
                    // Socket transport contract: a blocking write that runs
                    // out of time reports the timeout, matching the blocking
                    // reads.
                    throw new SocketTimeoutException(
                            sm.getString("socketWrapper.quicWriteTimeout"));
                }
                // Loop and retry the write.
            }
        } finally {
            buffer.limit(endLimit);
        }
    }


    /**
     * Forwards held-back tail bytes to ngtcp2 without the FIN flag (they are
     * no longer the stream's final bytes once new data follows).
     *
     * @return {@code true} if the tail was fully forwarded (or vanished),
     *         {@code false} if a non-blocking write would block
     * @throws IOException If the stream is in a terminal write state, the
     *         native write fails, or a blocking write times out
     */
    private boolean releaseFinTail(Ngtcp2StreamWrapper stream, boolean block, long deadline)
            throws IOException {
        if (writeFailed) {
            throw new IOException(sm.getString("socketWrapper.quicStreamClosed"));
        }
        while (finTail != null) {
            int written = writeBytes(stream, finTail, finTailPos,
                    finTail.length - finTailPos, false);
            if (written == WRITE_TERMINAL) {
                finTail = null;
                finTailPos = 0;
                throw new IOException(sm.getString("socketWrapper.quicStreamClosed"));
            }
            if (written < 0) {
                if (!block) {
                    // The held FIN tail could not be forwarded because of
                    // peer flow control: arm write interest so the poll sweep
                    // retries the tail once credit returns, instead of leaving
                    // it stranded after a non-blocking flush.
                    registerWriteInterest();
                    return false;
                }
                if (!awaitWritable(deadline)) {
                    // Socket transport contract: see the blocking reads.
                    throw new SocketTimeoutException(
                            sm.getString("socketWrapper.quicWriteTimeout"));
                }
                continue;
            }
            finTailPos += written;
            if (finTailPos >= finTail.length) {
                finTail = null;
                finTailPos = 0;
            }
        }
        return true;
    }


    /**
     * Marks the write side terminally failed and queues reset behind any
     * already-running native write. The flag is checked by every later write
     * and FIN task, so a caller cannot retry an uncertain accepted prefix.
     */
    private synchronized void markWriteFailed(Ngtcp2StreamWrapper stream) {
        if (writeFailed) {
            return;
        }
        writeFailed = true;
        // The held-back tail can never be completed after an uncertain write
        // outcome. Other staging buffers are deliberately retained until
        // close; all new writes and flushes now fail instead of accepting or
        // silently discarding more output.
        finTail = null;
        finTailPos = 0;
        Ngtcp2ConnectionWrapper conn = stream != null ? stream.getConnection() :
                getConnection();
        if (stream != null) {
            stream.clearWriteInterest();
            if (conn != null) {
                conn.removeWriteRearm(stream);
            }
        }
        signalWriteWaiter();
        if (stream != null && conn != null && endpoint != null) {
            endpoint.submitPollTask(() -> {
                if (!stream.isFreed() && !stream.isDeregistered()) {
                    endpoint.resetStream(stream,
                            endpoint.getDefaultStreamErrorCode());
                }
            });
            endpoint.kickPollLoop(conn);
        }
    }


    /**
     * Marks a terminal native write result and returns the wrapper's terminal
     * sentinel. No reset is queued here: a clean FIN/collection and an uncertain
     * write failure have different teardown semantics.
     */
    private int terminalWrite(Ngtcp2StreamWrapper stream) {
        writeFailed = true;
        finTail = null;
        finTailPos = 0;
        if (stream != null) {
            stream.clearWriteInterest();
            Ngtcp2ConnectionWrapper conn = stream.getConnection();
            if (conn != null) {
                conn.removeWriteRearm(stream);
            }
        }
        signalWriteWaiter();
        return WRITE_TERMINAL;
    }


    /**
     * Writes a slice of the given bytes to the stream on the poll thread via
     * ngtcp2_conn_stream_send().
     *
     * @return the number of bytes written, {@code -1} if the write would
     *         block, or {@link #WRITE_TERMINAL} if the stream/connection is
     *         in a terminal write state
     * @throws IOException if the native write fails unexpectedly
     */
    private int writeBytes(Ngtcp2StreamWrapper stream, byte[] data, int off, int len,
            boolean fin) throws IOException {
        byte[] payload = fin ? java.util.Arrays.copyOfRange(data, off, off + len) : data;
        int payloadLen = fin ? payload.length : len;
        try {
            return onPollThread(() -> {
                if (writeFailed) {
                    return terminalWrite(stream);
                }
                // Re-check liveness on the poll thread: the caller's liveStream()
                // check may have happened before this hop was queued, and the
                // connection/stream may have been closed or freed in the meantime.
                // Never hand a freed connection pointer to the native calls below.
                Ngtcp2StreamWrapper live = liveStream();
                if (live == null) {
                    return terminalWrite(stream);
                }
                Ngtcp2ConnectionWrapper conn = live.getConnection();
                if (conn == null) {
                    return terminalWrite(stream);
                }
                MemorySegment connPtr = conn.getConn();
                long capacity = Ngtcp2Bindings.ngtcp2_conn_stream_capacity(connPtr,
                        live.getStreamId());
                if (Ngtcp2Bindings.isTerminalWriteCapacity(capacity)) {
                    // Any negative ngtcp2_conn_stream_capacity comes from the
                    // binding facade's terminal state (local reset/closed,
                    // including peer STOP_SENDING mirrored on ngtcp2 1.26 by the
                    // recv_stop_sending callback or set after a native
                    // STREAM_SHUT_WR, or a collected stream; on ngtcp2 1.16 peer
                    // STOP_SENDING is only observed after a native send attempt
                    // reports STREAM_SHUT_WR), and a future ngtcp2 could add
                    // others to the negative range. It means the stream can never
                    // accept the write: terminal write state. (A per-code list
                    // would only pin the reachable subset; here the whole negative
                    // range shares one outcome. The twin server-uni path,
                    // Ngtcp2ConnectionWrapper.writeToStream(), applies the same
                    // whole-negative-range rule - when a ngtcp2 update adds a
                    // capacity error, revisit both together.)
                    return terminalWrite(stream);
                }
                if (Ngtcp2Bindings.isWriteBlockedCapacity(capacity)) {
                    return -1;
                }
                int toSend = (int) Math.min(capacity, payloadLen);
                // Send the FIN only when the whole remaining tail fits. When
                // peer credit is positive but smaller than the tail, forward a
                // prefix without FIN instead of waiting for the full tail: that
                // makes progress and avoids a write-wait/notify busy-spin while
                // the final chunk (which does carry FIN) becomes affordable.
                boolean sendFin = fin && capacity >= payloadLen;
                long written = Ngtcp2Bindings.ngtcp2_conn_stream_send(connPtr,
                        live.getStreamId(), payload, fin ? 0 : off, toSend,
                        sendFin);
                if (written > 0) {
                    return (int) written;
                }
                if (written == Ngtcp2Bindings.NGTCP2_ERR_CALLBACK_FAILURE) {
                    Throwable fatal = endpoint.recordFatalBindingFailure("stream send",
                            new Ngtcp2Endpoint.BindingFailureError("ngtcp2_conn_stream_send binding failure"));
                    if (fatal != null) {
                        throw (Error) fatal;
                    }
                    throw new IOException(sm.getString(
                            "socketWrapper.quicBindingFailure", "stream send"));
                }
                if (written == 0) {
                    // ngtcp2 accepted nothing (it can report usable capacity
                    // yet still take zero). Treat as would-block: a zero
                    // return makes the callers - doWrite, concludeStream and
                    // releaseFinTail - advance their positions by nothing
                    // and busy-spin without waiting.
                    return -1;
                }
                if (Ngtcp2Bindings.isTerminalStreamWriteError(written)) {
                    return terminalWrite(stream);
                }
                if (Ngtcp2Bindings.ngtcp2_conn_is_closed(connPtr) ||
                        conn.isClosed() || conn.isFreed()) {
                    return terminalWrite(stream);
                }
                return -1;
            });
        } catch (IOException ioe) {
            markWriteFailed(stream);
            throw ioe;
        }
    }


    /**
     * Concludes a QUIC stream by sending its final bytes (the held-back tail,
     * if any) with the fin flag set, falling back to an empty fin-send when
     * the stream produced no held tail. The FIN rides on a data-bearing frame
     * whenever possible. ngtcp2 retains an unacknowledged zero-length FIN and
     * retransmits it on loss; a stream is collected only after all send data
     * and the FIN have been acknowledged.
     */
    private void concludeStream(Ngtcp2StreamWrapper stream) throws IOException {
        if (writeFailed) {
            throw new IOException(sm.getString("socketWrapper.quicStreamClosed"));
        }
        long deadline = System.nanoTime() +
                TimeUnit.MILLISECONDS.toNanos(blockingWriteTimeoutMs());
        boolean finSent = false;
        while (finTail != null) {
            int written = writeBytes(stream, finTail, finTailPos,
                    finTail.length - finTailPos, true);
            if (written == WRITE_TERMINAL) {
                // Stream/connection is gone: nothing to conclude.
                finTail = null;
                finTailPos = 0;
                return;
            }
            if (written < 0) {
                if (!awaitWritable(deadline)) {
                    // The held tail never drained. Dropping it would hand
                    // the client a body that is short by the undelivered
                    // bytes with the stream left looking complete, so
                    // surface the failure instead: reset the stream (the
                    // transport delivers the reset to the client) and drop
                    // the tail.
                    log.warn(sm.getString("socketWrapper.concludeIncomplete",
                            Long.valueOf(stream.getStreamId()),
                            Integer.valueOf(finTail.length - finTailPos),
                            Integer.valueOf(finTail.length)));
                    finTail = null;
                    finTailPos = 0;
                    resetStream(endpoint.getDefaultStreamErrorCode());
                    return;
                }
                continue;
            }
            finTailPos += written;
            if (finTailPos >= finTail.length) {
                finTail = null;
                finTailPos = 0;
                finSent = true;
            }
        }
        boolean sent = finSent;
        try {
            onPollThread(() -> {
                if (writeFailed) {
                    throw new IOException(sm.getString("socketWrapper.quicStreamClosed"));
                }
                // Re-check the complete liveness contract on the poll thread.
                // A queued conclusion may run after the stream was retired or
                // its connection was closed; never act on that stale stream ID.
                Ngtcp2StreamWrapper live = liveStream();
                if (live == null) {
                    return null;
                }
                Ngtcp2ConnectionWrapper conn = live.getConnection();
                if (conn == null || conn.isClosed() || conn.isFreed()) {
                    return null;
                }
                if (!sent) {
                    long rc = Ngtcp2Bindings.ngtcp2_conn_stream_send(conn.getConn(),
                            live.getStreamId(), null, 0, 0, true);
                    if (rc < 0 && log.isDebugEnabled()) {
                        log.debug("concludeStream: stream_send(fin) rc=" + rc +
                                " on stream " + live.getStreamId());
                    }
                }
                endpoint.flushConnectionOnce(conn);
                return null;
            });
        } catch (IOException ioe) {
            markWriteFailed(stream);
            throw ioe;
        }
    }


    // ------------------------------------- Interest registration

    @Override
    public void registerReadInterest() {
        Ngtcp2StreamWrapper stream = getSocket();
        if (stream == null) {
            return;
        }
        Ngtcp2ConnectionWrapper conn = stream.getConnection();
        if (conn == null || !stream.setReadInterestIfAbsent()) {
            return;
        }
        // Latch async read interest so the readable sweep can deliver
        // another OPEN_READ when the stream still has buffered data but
        // no new network edge arrives (a large frame whose payload is
        // drained in bounded chunks is the common case). Kick the loop
        // once for the false->true transition so a stream that is
        // already readable level-wise is serviced without waiting for
        // new traffic.
        conn.addReadInterestRearm(stream);
        // If a close (setDeregistered() clears the latch and releases the
        // entry) races this add, a stale entry with the latch cleared can
        // remain; the next readable sweep removes entries whose stream no
        // longer has read interest, so no immediate self-heal is needed
        // here (unlike registerWriteInterest(), which removes its own
        // entry explicitly).
        Ngtcp2Endpoint ep = conn.getEndpoint();
        if (ep != null) {
            ep.kickPollLoop(conn);
        }
    }


    @Override
    public boolean hasAsyncIO() {
        // HTTP/3 never initiates vectored I/O on QUIC streams, and like the
        // sibling transports the operation state rejects the surface
        // explicitly. Do not advertise the capability.
        return false;
    }


    @Override
    public void registerWriteInterest() {
        if (writeFailed) {
            return;
        }
        Ngtcp2StreamWrapper stream = getSocket();
        if (stream == null) {
            return;
        }
        Ngtcp2ConnectionWrapper conn = stream.getConnection();
        if (conn == null || !stream.setWriteInterestIfAbsent()) {
            return;
        }
        // The false→true transition: register the stream in the
        // connection's write re-arm index (re-arm sweep work set) before
        // the latch becomes observable to the writable sweep.
        conn.addWriteRearm(stream);
        if (stream.isDeregistered() || stream.isFreed()) {
            // A close raced this registration (setDeregistered() clears
            // the latch and releases once, but it may have done so before
            // our add). Release our own unit after the add so the entry
            // cannot survive on a stream that is no longer in the map.
            conn.removeWriteRearm(stream);
            stream.clearWriteInterest();
        } else {
            // Kick once for the false->true transition so an
            // already-writable stream is serviced without waiting for
            // new network input or a timer.
            Ngtcp2Endpoint ep = conn.getEndpoint();
            if (ep != null) {
                ep.kickPollLoop(conn);
            }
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
     * Placeholder sendfile-data carrier for QUIC streams. Sendfile is not
     * supported on QUIC streams: the HTTP/3 connector disables it and
     * {@link #processSendfile(SendfileDataBase)} reports
     * {@code SendfileState.ERROR} until framed emulation exists.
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
        // Unsynchronised check-then-act on the volatile field: two threads can
        // each construct a support instance on the first TLS-attribute access
        // of a multi-stream connection, and one instance is discarded. The
        // produced object only holds this wrapper reference (no mutable
        // state), so the race is benign; the check avoids a per-dispatch
        // allocation on the (single-threaded) common path.
        if (sslSupport == null) {
            sslSupport = new Ngtcp2SSLSupport(this);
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
        // hold writeLock/readLock across a blocking hop (for example a reset
        // or a read) that needs this same poll thread, so blocking here would
        // stall the entire transport until the hop's 30 s timeout. On the poll
        // thread the locks are taken with tryLock() and the cleanup is skipped
        // when a worker still owns one; this path only runs for inline
        // dispatches during shutdown (no executor), where the stop path's
        // connection teardown owns the stream and will free/deregister it.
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
                Ngtcp2StreamWrapper stream = getSocket();
                if (stream != null && !stream.isFreed() &&
                        !stream.isDeregistered()) {
                    // Remove the stream from the endpoint's bookkeeping. This
                    // must run on the poll thread: the poll loop must not be
                    // mid-sweep over the stream's state when it is removed.
                    // A stream already retired by teardown/connection close
                    // must not re-enter the address-keyed wrapper map.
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
                finTail = null;
                finTailPos = 0;
                discardWriteBuffers();
                boolean readLocked = pollThread ? readLock.tryLock()
                        : lockedReadLock();
                if (readLocked) {
                    try {
                        clearReadBuffers();
                        socketBufferHandler = null;
                    } finally {
                        readLock.unlock();
                    }
                }
                // Poll thread: a worker held the read lock across a hop that
                // needs this thread; keep the handler instead of stalling the
                // transport (reads still see the closed stream via the closed
                // flag/stream state). Teardown owns the wrapper by then.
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
     * Failing operation state for the unsupported QUIC vectored-I/O surface.
     * The ngtcp2 endpoint does not resume vectored operations after a
     * would-block (see hasAsyncIO()), so the operation fails explicitly
     * instead of leaving it PENDING forever and holding its semaphore.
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
            completion.failed(new UnsupportedOperationException(
                    sm.getString("socketWrapper.quicAsyncIOUnsupported")), this);
        }
    }


    // ------------------------------------- SSL Support

    /**
     * SSLSupport implementation for QUIC streams on the ngtcp2 transport.
     * The negotiated cipher suite and TLS session ID are read from the
     * connection's OpenSSL {@code SSL} object (on the poll thread). The peer
     * certificate chain reflects the certificates the client presented when
     * client-certificate authentication was requested; it is empty when no
     * client certificate was requested or presented. QUIC always runs over
     * TLS 1.3 (RFC 9001 Section 4.2).
     */
    private static class Ngtcp2SSLSupport implements SSLSupport {
        private final Ngtcp2SocketWrapper wrapper;

        private Ngtcp2SSLSupport(Ngtcp2SocketWrapper wrapper) {
            this.wrapper = wrapper;
        }


        /**
         * Applies {@code onPollThread()}'s fatal-Error policy to the getters'
         * diagnostic catch blocks: a binding {@code AssertionError} means the
         * native binding is broken and must not be downgraded to an empty
         * attribute that the caller may survive.
         *
         * @param t The caught failure
         */
        private static void rethrowIfError(Throwable t) {
            ExceptionUtils.handleThrowable(t);
            if (t instanceof Error e) {
                throw e;
            }
        }


        private MemorySegment ssl() {
            Ngtcp2StreamWrapper stream = wrapper.getQuicStream();
            if (stream == null) {
                return MemorySegment.NULL;
            }
            Ngtcp2ConnectionWrapper conn = stream.getConnection();
            if (conn == null || conn.isClosed() || conn.isFreed()) {
                return MemorySegment.NULL;
            }
            return conn.getSsl();
        }

        /*
         * SSL access is confined to the endpoint's poll thread (the same
         * contract as the rest of the native connection state), so the native
         * SSL accessors (cipher suite, peer-certificate DER extraction and
         * session ID) hop there instead of touching OpenSSL on the worker
         * thread servicing the request.
         */
        @Override
        public String getCipherSuite() throws IOException {
            Ngtcp2ConnectionWrapper conn = wrapper.getConnection();
            if (conn != null) {
                String cached = conn.getCachedCipherSuite();
                if (cached != null) {
                    return cached;
                }
            }
            try {
                return wrapper.onPollThread(() -> {
                    MemorySegment ssl = ssl();
                    if (ssl.equals(MemorySegment.NULL)) {
                        return null;
                    }
                    MemorySegment cipher = openssl_h.SSL_get_current_cipher(ssl);
                    if (cipher.equals(MemorySegment.NULL)) {
                        return null;
                    }
                    MemorySegment name = openssl_h.SSL_CIPHER_get_name(cipher);
                    String result = name.equals(MemorySegment.NULL) ? null :
                            name.reinterpret(128).getString(0);
                    if (result != null && conn != null) {
                        conn.setCachedCipherSuite(result);
                    }
                    return result;
                });
            } catch (Throwable t) {
                rethrowIfError(t);
                if (log.isDebugEnabled()) {
                    log.debug("Failed to read the QUIC cipher suite", t);
                }
                return null;
            }
        }

        /**
         * Defensive allocation bound for one peer certificate DER copied from
         * the native connection. OpenSSL's certificate-list handshake limit
         * ({@code SSL_MAX_CERT_LIST_DEFAULT}, 100 KiB) binds first in
         * practice, so a larger value can only come from a broken binding;
         * exceeding it is logged and the certificate is omitted from the
         * returned chain.
         */
        private static final int MAX_PEER_CERT_BYTES = 102400;

        @Override
        public java.security.cert.X509Certificate[] getPeerCertificateChain()
                throws IOException {
            Ngtcp2ConnectionWrapper conn = wrapper.getConnection();
            if (conn != null && conn.isPeerCertsResolved()) {
                return conn.getCachedPeerCerts();
            }
            // The poll thread only validates liveness, calls OpenSSL and
            // copies the borrowed DER: X.509 parsing is JCA-provider CPU work
            // and must not run on the shared poll loop (same split as the
            // OpenSSL and quiche transports). The DER copies are bounded by
            // MAX_PEER_CERT_BYTES.
            java.util.List<byte[]> derChain;
            try {
                derChain = wrapper.onPollThread(() -> {
                    MemorySegment ssl = ssl();
                    if (ssl.equals(MemorySegment.NULL)) {
                        return null;
                    }
                    MemorySegment chain = openssl_h.SSL_get_peer_cert_chain(ssl);
                    int count = chain.equals(MemorySegment.NULL)
                            ? 0 : openssl_h.OPENSSL_sk_num(chain);
                    java.util.List<byte[]> der = new java.util.ArrayList<>(count + 1);
                    try (Arena localArena = Arena.ofConfined()) {
                        if (!chain.equals(MemorySegment.NULL)) {
                            for (int i = 0; i < count; i++) {
                                MemorySegment x509 = openssl_h.OPENSSL_sk_value(chain, i);
                                if (x509.equals(MemorySegment.NULL)) {
                                    log.warn(sm.getString(
                                            "socketWrapper.quicPeerCertSkipped", "NULL"));
                                    continue;
                                }
                                boolean[] tooLarge = new boolean[1];
                                byte[] derBytes = certificateDer(localArena, x509,
                                        tooLarge);
                                if (derBytes == null) {
                                    if (tooLarge[0]) {
                                        log.warn(sm.getString(
                                                "socketWrapper.quicPeerCertTooLarge",
                                                Integer.valueOf(MAX_PEER_CERT_BYTES)));
                                    } else {
                                        log.warn(sm.getString(
                                                "socketWrapper.quicPeerCertSkipped",
                                                "i2d_X509"));
                                    }
                                    continue;
                                }
                                der.add(derBytes);
                            }
                        }
                        // As for the OpenSSL wrapper: on the server side
                        // SSL_get_peer_cert_chain() may not carry the peer's
                        // leaf, so add SSL_get0_peer_certificate() when it is
                        // not already present. The leaf is borrowed (no free)
                        // and is de-duplicated against the chain by its raw
                        // DER encoding, which is already available here.
                        MemorySegment leaf = openssl_h.SSL_get0_peer_certificate(ssl);
                        if (!leaf.equals(MemorySegment.NULL)) {
                            boolean[] leafTooLarge = new boolean[1];
                            byte[] leafDer = certificateDer(localArena, leaf,
                                    leafTooLarge);
                            if (leafDer == null && leafTooLarge[0]) {
                                log.warn(sm.getString(
                                        "socketWrapper.quicPeerCertTooLarge",
                                        Integer.valueOf(MAX_PEER_CERT_BYTES)));
                            }
                            if (leafDer != null) {
                                boolean present = false;
                                for (byte[] derBytes : der) {
                                    if (java.util.Arrays.equals(leafDer, derBytes)) {
                                        present = true;
                                        break;
                                    }
                                }
                                if (!present) {
                                    der.add(0, leafDer);
                                }
                            }
                        }
                    }
                    return der;
                });
            } catch (Throwable t) {
                rethrowIfError(t);
                if (log.isDebugEnabled()) {
                    log.debug("Failed to read the QUIC peer certificate chain", t);
                }
                // A hop/extraction failure is not an authoritative chain. Leave
                // the connection's cache unresolved so a later call can retry.
                return null;
            }
            java.security.cert.X509Certificate[] result;
            if (derChain == null) {
                result = null;
            } else {
                // Parse on the calling thread: X.509 parsing is JCA-provider
                // CPU work and must not run on the shared poll loop.
                try {
                    java.security.cert.CertificateFactory cf =
                            java.security.cert.CertificateFactory.getInstance("X.509");
                    result = new java.security.cert.X509Certificate[derChain.size()];
                    for (int i = 0; i < derChain.size(); i++) {
                        result[i] = (java.security.cert.X509Certificate) cf
                                .generateCertificate(
                                        new java.io.ByteArrayInputStream(derChain.get(i)));
                    }
                } catch (Throwable t) {
                    ExceptionUtils.handleThrowable(t);
                    if (t instanceof Error e) {
                        throw e;
                    }
                    if (log.isDebugEnabled()) {
                        log.debug("Failed to parse the QUIC peer certificate chain", t);
                    }
                    result = null;
                }
            }
            if (conn != null) {
                // Publish only an authoritative chain atomically with
                // first-writer-wins semantics; unavailable/parse-failure
                // nulls leave the cache unresolved for a later retry.
                conn.cachePeerCertsIfUnresolved(result);
                if (conn.isPeerCertsResolved()) {
                    return conn.getCachedPeerCerts();
                }
            }
            return result;
        }


        /**
         * Serializes one native X.509 certificate to DER into a Java byte
         * array. The buffer allocated by {@code i2d_X509} is freed here. The
         * length is checked against {@link #MAX_PEER_CERT_BYTES} before the
         * Java copy is allocated, so the defensive ceiling bounds the copy.
         *
         * @param localArena The confined arena for the out-pointer
         * @param x509       The native certificate
         * @param tooLarge   One-element out flag set when the native DER length
         *                   exceeds the defensive ceiling
         *
         * @return The DER bytes, or {@code null} when {@code i2d_X509} failed
         *         or the certificate exceeded the ceiling
         */
        private static byte[] certificateDer(Arena localArena, MemorySegment x509,
                boolean[] tooLarge) {
            MemorySegment outPointer = localArena.allocate(ValueLayout.ADDRESS);
            outPointer.set(ValueLayout.ADDRESS, 0, MemorySegment.NULL);
            int length = openssl_h.i2d_X509(x509, outPointer);
            MemorySegment buffer = outPointer.get(ValueLayout.ADDRESS, 0);
            if (length <= 0 || buffer.equals(MemorySegment.NULL)) {
                // Clear the error-queue entry left by the failed i2d_X509 so it
                // cannot be misattributed in a later diagnostic dump (matches
                // the OpenSSL transport). A positive length with a NULL out
                // buffer is a broken-binding failure too: never reinterpret it.
                try {
                    openssl_h.ERR_clear_error();
                } catch (Throwable t) {
                    // Diagnostics only; never mask the certificate failure.
                }
                if (!buffer.equals(MemorySegment.NULL)) {
                    openssl_h.CRYPTO_free(buffer, MemorySegment.NULL, 0);
                }
                return null;
            }
            if (length > MAX_PEER_CERT_BYTES) {
                if (!buffer.equals(MemorySegment.NULL)) {
                    openssl_h.CRYPTO_free(buffer, MemorySegment.NULL, 0);
                }
                tooLarge[0] = true;
                return null;
            }
            try {
                return buffer.reinterpret(length, localArena, null)
                        .toArray(ValueLayout.JAVA_BYTE);
            } finally {
                openssl_h.CRYPTO_free(buffer, MemorySegment.NULL, 0);
            }
        }

        @Override
        public String getSessionId() throws IOException {
            Ngtcp2ConnectionWrapper conn = wrapper.getConnection();
            if (conn != null) {
                String cached = conn.getCachedSessionId();
                if (cached != null) {
                    return cached;
                }
            }
            try {
                return wrapper.onPollThread(() -> {
                    MemorySegment ssl = ssl();
                    if (ssl.equals(MemorySegment.NULL)) {
                        return null;
                    }
                    MemorySegment session = openssl_h.SSL_get_session(ssl);
                    if (session.equals(MemorySegment.NULL)) {
                        return null;
                    }
                    try (Arena arena = Arena.ofConfined()) {
                        MemorySegment len = arena.allocate(ValueLayout.JAVA_INT);
                        len.set(ValueLayout.JAVA_INT, 0, 0);
                        MemorySegment id = openssl_h.SSL_SESSION_get_id(session, len);
                        if (id.equals(MemorySegment.NULL)) {
                            // No session ID is available; do not cache an empty
                            // value as though the session had a zero-length ID.
                            return null;
                        }
                        int n = len.get(ValueLayout.JAVA_INT, 0);
                        if (n < 0) {
                            return null;
                        }
                        String result;
                        if (n == 0) {
                            result = "";
                        } else {
                            byte[] bytes = id.reinterpret(n).toArray(ValueLayout.JAVA_BYTE);
                            StringBuilder sb = new StringBuilder(n * 2);
                            for (byte b : bytes) {
                                sb.append(String.format("%02X", Byte.valueOf(b)));
                            }
                            result = sb.toString();
                        }
                        if (conn != null) {
                            conn.setCachedSessionId(result);
                        }
                        return result;
                    }
                });
            } catch (Throwable t) {
                rethrowIfError(t);
                if (log.isDebugEnabled()) {
                    log.debug("Failed to read the QUIC session id", t);
                }
                return null;
            }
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
            // ngtcp2 exposes no requested-version list - only the ALPN
            // result. Return the negotiated protocol (e.g. "h3"), matching
            // what the OpenSSL transport's QuicOpenSSLSocketWrapper does.
            Ngtcp2StreamWrapper stream = wrapper.getQuicStream();
            if (stream != null) {
                Ngtcp2ConnectionWrapper conn = stream.getConnection();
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
