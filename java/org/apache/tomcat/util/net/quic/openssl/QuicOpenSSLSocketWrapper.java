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

import java.io.EOFException;
import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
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
 * Socket wrapper for a QUIC stream on the OpenSSL transport. Wraps a
 * {@link QuicStreamWrapper} to provide the {@link SocketWrapperBase}
 * behaviour expected by {@code AbstractProtocol} and the generic QUIC view
 * declared by {@link QuicSocketWrapper}, which this class extends.
 * <p>
 * Each bidirectional (request) QUIC stream is wrapped in an instance of this
 * class and passed to the Coyote processor via
 * {@code AbstractEndpoint.processSocket()}; server-initiated unidirectional
 * streams are driven directly by the endpoint without a
 * {@code SocketWrapperBase} wrapper. The wrapper delegates I/O operations to
 * the underlying OpenSSL QUIC SSL* object.
 */
public class QuicOpenSSLSocketWrapper extends QuicSocketWrapper
        implements WriteBuffer.Sink {

    private static final Log log = LogFactory.getLog(QuicOpenSSLSocketWrapper.class);
    private static final StringManager sm = StringManager.getManager(QuicOpenSSLSocketWrapper.class);

    /**
     * The endpoint that owns this wrapper.
     */
    private final QuicOpenSSLEndpoint endpoint;

    /**
     * Lazily created SSL support. Not synchronized: calls are serialised per
     * stream by the dispatch claim today, but if that serialisation ever
     * weakens, concurrent first calls can each construct a QuicSSLSupport (one
     * discarded). The object is stateless and the field is volatile for safe
     * publication of whichever instance wins.
     */
    private volatile QuicSSLSupport sslSupport;

    /**
     * Serializes every operation that touches the shared write staging buffer
     * ({@code socketBufferHandler} and {@code nonBlockingWriteBuffer}).
     * <p>
     * An asynchronous application may write from a non-container thread (the
     * thread it started after {@code WriteListener.onWritePossible()}), while
     * the endpoint concurrently drains the same buffers from a dispatch thread
     * (the LONG-state flush in {@code QuicOpenSSLEndpoint.runStreamDispatch})
     * or from the async completion path. Neither {@link SocketBufferHandler}
     * nor {@link java.nio.ByteBuffer} is thread-safe, so without this lock
     * concurrent writers corrupt the staged HTTP/3 frame stream (duplicated,
     * skipped or interleaved bytes), which breaks framing on the peer. This is
     * the QUIC equivalent of the write lock in HTTP/2's
     * {@code Stream.StreamOutputBuffer}.
     */
    private final ReentrantLock writeLock = new ReentrantLock();

    /**
     * Set when a write hop fails with an uncertain outcome. Later writes and
     * FIN operations must not retry bytes whose acceptance is unknown.
     */
    private volatile boolean writeFailed;

    /**
     * Serializes every operation that touches the shared read side: the
     * socket read buffer managed by {@code socketBufferHandler} and the
     * stream's own pre-read buffer.
     * <p>
     * An asynchronous application may read from a non-container thread (the
     * thread it started after {@code AsyncContext.start()}) while the
     * endpoint's poll thread prefetches into the same socket read buffer from
     * {@code dispatchStreamEvent()}. The stream's {@code processing} flag does
     * not cover such an application read, and {@code hasReadWaiter()} is only
     * set while the reader is parked in {@code awaitReadableData()}, not while
     * it is copying bytes. Neither {@link SocketBufferHandler} nor
     * {@link java.nio.ByteBuffer} is thread-safe, so without this lock the
     * prefetch can flip, compact or fill the buffer while the application
     * thread reads it, corrupting the request-body framing.
     * <p>
     * The poll thread's prefetch uses {@link #tryAcquireReadLock()} and skips
     * the prefetch when a read is in progress, so the poll loop never blocks
     * on a reader that may itself be waiting for a poll-thread hop.
     */
    private final ReentrantLock readLock = new ReentrantLock();

    /**
     * Monotonic count of bytes accepted by the native stream write path. The
     * write-interest sweep compares snapshots across a non-blocking flush to
     * distinguish a flush that made progress from one that could not write
     * (flow-control/send-buffer stall) while the interest latch stays set.
     */
    private volatile long acceptedBytes;

    /**
     * Latched write interest. The endpoint's poll-loop sweep uses it to
     * re-drive writes even when OpenSSL reports no W event because the native
     * send buffer is full (see
     * {@link QuicOpenSSLEndpoint#addWriteInterest(QuicOpenSSLSocketWrapper)}).
     */
    private final AtomicBoolean writeInterest = new AtomicBoolean(false);

    /**
     * Serializes the write-interest latch and the endpoint sweep entry so a
     * clear cannot remove a registration that raced it. See
     * {@link #clearWriteInterestIfUnlatched()}.
     */
    private final Object writeInterestLock = new Object();

    /**
     * Creates a new socket wrapper for a QUIC stream.
     *
     * @param stream   The underlying QUIC stream
     * @param endpoint The owning QUIC endpoint
     */
    public QuicOpenSSLSocketWrapper(QuicStreamWrapper stream, QuicOpenSSLEndpoint endpoint) {
        super(stream, endpoint);
        this.endpoint = endpoint;
        // The write staging buffer is sized well above the 8 KiB application
        // output buffer chunks: the real send buffer is OpenSSL's QUIC
        // transmit queue, so a larger staging buffer lets many framed chunks
        // accumulate before one poll-thread hop (one SSL_write_ex2) is
        // needed. With the default 8 KiB size every 8 KiB of response data
        // cost a round trip to the poll thread, throttling uploads.
        this.socketBufferHandler = new SocketBufferHandler(
                endpoint.getSocketProperties().getAppReadBufSize(),
                Math.max(65536, endpoint.getSocketProperties().getAppWriteBufSize()),
                false);
        QuicConnectionWrapper conn = stream.getConnection();
        if (conn != null) {
            this.remoteAddress = conn.getRemoteAddress();
            this.localAddress = conn.getLocalAddress();
            // Deliberately do not copy the connection's negotiated protocol
            // to the stream wrapper. HTTP/3 is not an upgrade: AbstractProtocol
            // would try to resolve it via its UpgradeProtocol (ALPN-upgrade)
            // lookup, which AbstractHttp3Protocol does not participate in, and fail
            // the stream. The connection-level negotiated protocol (conn) is
            // still used by the endpoint to gate dispatch.
        }
    }


    /**
     * {@inheritDoc}
     */
    @Override
    public QuicStreamWrapper getQuicStream() {
        return getSocket();
    }


    @Override
    public boolean hasDataToWrite() {
        if (isClosed() || socketBufferHandler == null) {
            return false;
        }
        return super.hasDataToWrite();
    }


    /**
     * {@inheritDoc}
     * <p>
     * Narrows the socket to the concrete stream wrapper type used by this
     * endpoint.
     */
    @Override
    public QuicStreamWrapper getSocket() {
        return (QuicStreamWrapper) super.getSocket();
    }


    /**
     * Returns the stream backing this wrapper iff its native {@code SSL*} is
     * safe to touch from the wrapper-side paths, otherwise {@code null}. The
     * checks are: the stream is present, has not been freed or deregistered,
     * its owning connection has not recorded a failed/partial
     * {@code SSL_free()}, and the stream still holds a non-NULL {@code SSL*}.
     * A freed stream's {@code SSL*} may already be back in the allocator, so
     * touching it is the use-after-free class of bug this guard prevents.
     * <p>
     * This is the wrapper-side entry guard and matches the endpoint-side
     * equivalent {@code QuicOpenSSLEndpoint.isStreamLive()}: a closed, freed
     * or sticky-free-failed connection is rejected as well as a freed or
     * deregistered stream. Callers translate a {@code null} result into their
     * own contract: read paths throw {@code EOFException}, write paths throw
     * {@code IOException}, and best-effort paths ({@code concludeStream},
     * {@code resetStream}) return silently. A transport-level stream that has
     * been freed or deregistered is reported as no live stream.
     *
     * @return the live stream, or {@code null} if its {@code SSL*} must not be
     *         touched
     */
    private QuicStreamWrapper liveStream() {
        QuicStreamWrapper stream = getSocket();
        if (stream == null || stream.isFreed() || stream.isDeregistered()) {
            return null;
        }
        QuicConnectionWrapper conn = stream.getConnection();
        if (conn != null && (conn.isClosed() || conn.isFreed() ||
                conn.hasConnectionFreeFailure())) {
            // The connection is closing/freed, or its SSL_free() failed and may
            // have partially run; the stream SSL must not be driven through a
            // closed or partially freed parent.
            return null;
        }
        MemorySegment ssl = stream.getSsl();
        if (ssl == null || ssl.equals(MemorySegment.NULL)) {
            return null;
        }
        return stream;
    }


    /**
     * {@inheritDoc}
     */
    @Override
    public QuicConnectionWrapper getConnection() {
        QuicStreamWrapper stream = getSocket();
        return (stream != null) ? stream.getConnection() : null;
    }


    /**
     * Runs a native QUIC operation on the QUIC poll thread. OpenSSL QUIC is
     * not thread-safe for concurrent access to a connection, so every native
     * call of this wrapper executes on the poll thread: when the caller
     * already is the poll thread the task runs directly, otherwise it is
     * queued and the caller blocks until the poll loop has executed it
     * (see {@link QuicOpenSSLEndpoint#callOnPollThread}).
     *
     * <p>The task must be short and non-blocking: the poll thread is the only
     * thread that drains the queue, so a blocking task would deadlock. Native
     * calls and copies must stay bounded; several current tasks perform a
     * small fixed sequence of native calls (read/write validation and staging,
     * reset retries, close bookkeeping) and the peer-certificate hop loops over
     * the certificate chain and copies DER bytes, bounded by OpenSSL's
     * certificate-list handshake limit and {@code MAX_PEER_CERT_BYTES}. X.509
     * parsing is deliberately performed on the calling thread.</p>
     *
     * @param task The native operation to run on the poll thread
     * @return The task's result
     * @throws IOException If the task fails or the poll thread does not
     *                     complete it in time
     */
    private <T> T onPollThread(Callable<T> task) throws IOException {
        return onPollThread(task, 0L);
    }


    private <T> T onPollThread(Callable<T> task, long deadlineNanos) throws IOException {
        try {
            return endpoint.callOnPollThread(task, null, deadlineNanos);
        } catch (IOException | Error e) {
            if (e instanceof Error) {
                Throwable fatal = QuicOpenSSLEndpoint.findFatalBindingFailure(e);
                if (fatal != null) {
                    log.error(sm.getString(
                            "quicEndpoint.bindingAssertionFailure",
                            "native hop"), fatal);
                    endpoint.markPollLoopFailed();
                }
            }
            throw e;
        } catch (RejectedExecutionException e) {
            // The mailbox was closed or the poll thread has stopped. A
            // blocking read/write declares IOException, so the shutdown
            // rejection must not escape as an unchecked exception (see
            // pumpConnectionEvents()).
            throw new IOException(sm.getString("socketWrapper.quicPollTaskRejected"), e);
        } catch (RuntimeException e) {
            throw e;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException(e);
        } catch (TimeoutException e) {
            SocketTimeoutException timeout = new SocketTimeoutException(
                    sm.getString("socketWrapper.quicPollTaskTimeout"));
            timeout.initCause(e);
            throw timeout;
        } catch (Exception e) {
            Throwable cause = (e instanceof ExecutionException ec && ec.getCause() != null)
                    ? ec.getCause() : e;
            if (cause instanceof Error err) {
                // A failed native binding call means OpenSSL is broken: fatal,
                // do not downgrade it to an IOException the caller may survive.
                Throwable fatal =
                        QuicOpenSSLEndpoint.findFatalBindingFailure(cause);
                if (fatal != null) {
                    log.error(sm.getString(
                            "quicEndpoint.bindingAssertionFailure",
                            "native hop"), fatal);
                    endpoint.markPollLoopFailed();
                }
                throw err;
            }
            if (cause instanceof IOException ioe) {
                throw ioe;
            }
            if (cause instanceof RejectedExecutionException rejected) {
                // The task was queued but discarded by mailbox close/open.
                throw new IOException(sm.getString("socketWrapper.quicPollTaskRejected"),
                        rejected);
            }
            if (cause instanceof RuntimeException re) {
                throw re;
            }
            throw new IOException(cause);
        }
    }


    /**
     * Runs a void native QUIC operation on the poll thread, see
     * {@link #onPollThread(Callable)}.
     */
    private void onPollThreadVoid(Runnable task) throws IOException {
        onPollThreadVoid(task, 0L);
    }


    private void onPollThreadVoid(Runnable task, long deadlineNanos) throws IOException {
        onPollThread(() -> {
            task.run();
            return null;
        }, deadlineNanos);
    }


    /**
     * Drives the QUIC state machine on the parent connection by calling
     * SSL_handle_events(). Because the endpoint attaches a datagram BIO to the
     * UDP socket FD, this also recvs and processes any newly arrived datagrams,
     * making their stream data available to a subsequent SSL_read_ex.
     *
     * <p>The native call is always executed on the poll thread (see
     * {@link #onPollThread(Callable)}) to avoid racing the poll loop's own
     * SSL_handle_events on the connection.</p>
     */
    @Override
    public void pumpConnectionEvents() {
        pumpConnectionEvents(0L);
    }


    public void pumpConnectionEvents(long deadlineNanos) {
        QuicConnectionWrapper conn = getConnection();
        if (conn == null) {
            return;
        }
        try {
            onPollThreadVoid(() -> {
                // The connection may have been torn down between this check
                // and the poll-thread hop. Re-check its state on the poll
                // thread before dereferencing the native SSL pointer. The
                // sticky free-failure flag must be honoured too: freeSslOnce()
                // resets freed=false on a failed free, so that flag is the
                // only record of a connection whose native object may be
                // partially freed (every other native-liveness gate in the
                // package checks it).
                if (conn.isClosed() || conn.isFreed() ||
                        conn.hasConnectionFreeFailure()) {
                    return;
                }
                endpoint.handleEvents(conn.getSsl(), "stream pump");
            }, deadlineNanos);
        } catch (IOException | RuntimeException e) {
            // Ignore - the poll loop will surface any real errors. A stopped
            // mailbox rejects the hop with RejectedExecutionException, which
            // must not escape into a blocking read/write that declares only
            // IOException; the wait below still observes close/interrupt.
            if (log.isDebugEnabled()) {
                log.debug(sm.getString("socketWrapper.quicPumpIgnored"), e);
            }
        }
    }


    // ------------------------------------- Blocking I/O wake-up

    /**
     * One wait cycle of a stalled blocking read: pump the connection state
     * machine once (processing any datagrams that already arrived), arm read
     * interest so the level-triggered R event will fire for data that
     * arrives after this worker went to sleep, then park until the poll
     * thread signals a read event / terminal state or the deadline passes.
     *
     * @param deadlineNanos Absolute deadline from {@link System#nanoTime()}
     *
     * @return {@code true} to retry the read, {@code false} to give up.
     *         Interest is armed for the normal deadline path, so the poll
     *         loop delivers a regular read event when data does arrive. The
     *         endpoint-stopped early return does not arm interest: the poll
     *         loop is gone and the caller must stop waiting.
     */
    @Override
    public boolean awaitReadableData(long deadlineNanos) {
        // A prefetch can race the failed read above: it may move data (and a
        // terminal read state) into the wrapper before the caller registers its
        // waiter and reads the wakeup sequence. Consume that local state first
        // instead of parking for a native edge that has already been consumed.
        // A closed/dead stream or connection is also retried so the caller
        // observes EOF/error instead of parking until the timeout.
        if (isClosed() || liveStream() == null || hasLocalReadReady()) {
            return true;
        }
        if (!endpoint.isEndpointRunning()) {
            // The endpoint is shutting down and no longer signals waiters.
            return false;
        }
        long seq = readWakeups().get();
        Thread self = Thread.currentThread();
        readWaiter().set(self);
        try {
            pumpConnectionEvents(deadlineNanos);
            registerReadInterest();
            if (isClosed() || liveStream() == null || hasLocalReadReady()) {
                return true;
            }
            if (!endpoint.isEndpointRunning() ||
                    System.nanoTime() >= deadlineNanos) {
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
        }
    }


    /**
     * Whether a read can make progress without waiting for a new native
     * readable edge: bytes are already in the wrapper read buffer or the
     * stream's staging buffer, or the stream has moved to a terminal read
     * state (the prefetch may have consumed the FIN/reset edge together with
     * the data). The buffer probe uses {@code tryLock} because the poll thread
     * may call the wait inline while an application reader owns the lock; such
     * a reader will drain the buffers itself, and blocking here could deadlock
     * a poll-thread hop.
     *
     * @return {@code true} if a read can make progress immediately
     */
    private boolean hasLocalReadReady() {
        QuicStreamWrapper stream = getSocket();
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
        if (!readLock.tryLock()) {
            return false;
        }
        try {
            SocketBufferHandler handler = socketBufferHandler;
            if (handler == null) {
                return false;
            }
            if (!handler.isReadBufferEmpty()) {
                return true;
            }
            // A read hop may have left bytes in the stream-owned staging
            // buffer after the caller's wait timed out. The next read serves
            // those bytes before attempting another native read. Do not force
            // the lazily allocated buffer to exist just to probe it.
            ByteBuffer staged = stream.peekReadBuffer();
            return staged != null && staged.position() > 0;
        } finally {
            readLock.unlock();
        }
    }


    /**
     * One wait cycle of a stalled blocking write: see
     * {@link #awaitReadableData(long)} for the pattern, with write interest
     * and write events (flow-control updates) instead of read ones.
     *
     * @param deadlineNanos Absolute deadline from {@link System#nanoTime()}
     *
     * @return {@code true} to retry the write, {@code false} to give up.
     *         Interest is armed on the normal retry and deadline paths, so the
     *         poll loop delivers a write event when capacity arrives. The
     *         endpoint-stopped early return does not arm interest: no poll
     *         loop remains and the caller must stop waiting.
     */
    private boolean awaitWritable(long deadlineNanos) {
        if (!endpoint.isEndpointRunning()) {
            // The endpoint is shutting down and no longer signals waiters.
            return false;
        }
        if (isClosed() || writeFailed || liveStream() == null ||
                isStreamConcluded()) {
            // A terminal wrapper/stream/connection state may have been
            // signalled before this waiter registered its baseline; let the
            // caller retry so it observes the terminal write state instead of
            // parking until the timeout.
            return true;
        }
        long seq = writeWakeups().get();
        Thread self = Thread.currentThread();
        writeWaiter().set(self);
        try {
            pumpConnectionEvents(deadlineNanos);
            registerWriteInterest();
            if (isClosed() || writeFailed || liveStream() == null ||
                    isStreamConcluded()) {
                return true;
            }
            if (!endpoint.isEndpointRunning() ||
                    System.nanoTime() >= deadlineNanos) {
                return false;
            }
            if (endpoint.isPollThread()) {
                // The poll loop cannot deliver a signal while it is blocked
                // here (inline processing during shutdown): pause briefly so
                // the just-pumped flow-control updates can take effect on the
                // retry.
                return pauseBriefly(deadlineNanos);
            }
            return awaitWakeRemaining(writeWakeups(), seq, deadlineNanos);
        } finally {
            writeWaiter().compareAndSet(self, null);
        }
    }


    // ------------------------------------- Read

    /**
     * Attempts to acquire the read-side lock for the endpoint's poll-thread
     * prefetch without blocking.
     * <p>
     * The poll thread must never wait for an application reader: the reader
     * may itself be blocked in an {@code onPollThread()} hop that only the
     * poll thread can service, so a blocking acquisition would deadlock the
     * endpoint. A failed acquisition means a read is in progress and the
     * prefetch is simply skipped; the handler's reads still drain the stream
     * through the normal poll-thread hop.
     *
     * @return {@code true} if the lock was acquired and must be released with
     *         {@link #releaseReadLock()}
     */
    boolean tryAcquireReadLock() {
        return readLock.tryLock();
    }


    /**
     * Releases the read-side lock acquired by {@link #tryAcquireReadLock()}.
     */
    void releaseReadLock() {
        readLock.unlock();
    }


    @Override
    public boolean isReadyForRead() throws IOException {
        checkNotClosed();
        // Serialize the probe with application reads, the poll-thread
        // prefetch and doClose(): the closed state and the handler field are
        // both checked under the read lock.
        readLock.lock();
        try {
            checkNotClosed();
            SocketBufferHandler handler = socketBufferHandler;
            if (handler == null) {
                throw new EOFException(sm.getString("socketWrapper.quicStreamClosed"));
            }
            handler.configureReadBufferForRead();
            if (handler.getReadBuffer().remaining() > 0) {
                return true;
            }
            // Once the transport has observed FIN, a subsequent read can report
            // EOF immediately whether or not a pre-read buffer still holds
            // bytes. Report ready in both cases without issuing a native read:
            // for a FINISHED stream that read can only return zero and costs a
            // poll-thread hop. This probe is consumed by the async-reader
            // readiness check.
            QuicStream stream = getQuicStream();
            if (stream instanceof QuicStreamWrapper quicStream) {
                QuicStream.ReadState state = quicStream.getReadState();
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
            return fillReadBuffer(handler, 0L) != 0;
        } finally {
            readLock.unlock();
        }
    }


    @Override
    public boolean hasBufferedReadData() {
        if (isClosed()) {
            return false;
        }
        // Must not block: the probe may be called from the poll thread (or a
        // worker) while another thread holds readLock and may itself be waiting
        // for a poll-thread hop; blocking here would deadlock the endpoint.
        // When the lock is busy, answer from the data observable without it:
        // the wrapper's read buffer and the stream's staged pre-read buffer
        // (a racy hint; the caller re-probes after the next read edge).
        if (!readLock.tryLock()) {
            SocketBufferHandler handler = socketBufferHandler;
            if (handler != null && !handler.isReadBufferEmpty()) {
                return true;
            }
            // The stream's staged pre-read buffer holds bytes the next read
            // from this wrapper will serve, so the base-class contract requires
            // it to be included in the probe. Omitting it could answer false
            // while trailing request bytes are still staged, letting the
            // clean-FIN probe conclude the request stream early. peekReadBuffer()
            // reads a volatile field, so the answer stays non-blocking and
            // racy like the handler peek above.
            QuicStreamWrapper stream = getSocket();
            if (stream != null && !stream.isFreed() && !stream.isDeregistered()) {
                ByteBuffer staged = stream.peekReadBuffer();
                return staged != null && staged.position() > 0;
            }
            return false;
        }
        try {
            SocketBufferHandler handler = socketBufferHandler;
            if (handler == null) {
                return false;
            }
            if (!handler.isReadBufferEmpty()) {
                return true;
            }
            // The stream's pre-read buffer is a second, wrapper-owned read
            // buffer, lazily allocated on the first actual read (BIDI request
            // streams are not pre-filled on accept). A previous wrapper read
            // hop can leave bytes there when the caller's destination is
            // smaller than the staged window; those bytes are served by the
            // next read from this wrapper, so they count as buffered data for
            // the probe's contract. The buffer can also be inspected by
            // prefetch during transfer and is mutated by fillReadBufferDirect()
            // under readLock, so inspecting it here is serialized with that.
            QuicStreamWrapper stream = getSocket();
            if (stream != null && !stream.isFreed() && !stream.isDeregistered()) {
                // This is a probe, not a read: do not force the lazily
                // allocated bidirectional read buffer to exist merely to
                // inspect it.
                ByteBuffer staged = stream.peekReadBuffer();
                return staged != null && staged.position() > 0;
            }
            return false;
        } finally {
            readLock.unlock();
        }
    }


    @Override
    public int read(boolean block, byte[] b, int off, int len) throws IOException {
        return read(block, b, off, len, 0L);
    }


    @Override
    public int read(boolean block, byte[] b, int off, int len,
            long deadlineNanos) throws IOException {
        try {
            return readInternal(block, b, off, len, deadlineNanos);
        } catch (SocketTimeoutException e) {
            if (!block) {
                return 0;
            }
            throw e;
        }
    }


    private int readInternal(boolean block, byte[] b, int off, int len,
            long deadlineNanos) throws IOException {
        if (len == 0) {
            // The ByteBuffer overload already treats an empty destination as a
            // no-op. The byte-array overload must do the same before it can
            // fill the internal buffer or wait for data/EOF: a zero-length read
            // of a blocking stream would otherwise block (and consume data
            // into the socket read buffer) instead of returning 0 immediately.
            return 0;
        }
        checkNotClosed();
        SocketBufferHandler handler = socketBufferHandler;
        if (handler == null) {
            throw new EOFException(sm.getString("socketWrapper.quicStreamClosed"));
        }
        // SocketWrapperBase contract: a blocking read waits for data and
        // reports a timed-out wait as a SocketTimeoutException (the socket
        // transports all do); the would-block marker 0 stays reserved for
        // non-blocking reads, which callers cannot otherwise distinguish from
        // a timeout. On a would-block (e.g. flow-control window exhausted)
        // pump the QUIC state machine and retry, bounded - mirroring
        // doWrite(). Each native step runs on the poll thread (see
        // onPollThread); the wait below parks on the calling (worker) thread
        // and is released by a poll-thread signal, so a stalled stream neither
        // occupies the poll loop nor polls it at a fixed interval.
        long deadline = deadlineNanos != 0 ? deadlineNanos : block
                ? System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(blockingReadTimeoutMs())
                : 0L;
        while (true) {
            int nRead;
            // Hold the read-side lock while touching the socket read buffer
            // (populate/fill/consume). The poll thread's prefetch acquires the
            // same lock with tryLock() and skips its work while this read owns
            // it. Release it before parking in awaitReadableData() so the
            // poll thread can never wait on a reader it has to signal.
            readLock.lock();
            try {
                checkNotClosed();
                nRead = populateReadBuffer(handler, b, off, len);
                if (nRead == 0) {
                    nRead = fillReadBuffer(handler, deadline);
                    if (nRead > 0) {
                        handler.configureReadBufferForRead();
                        nRead = Math.min(nRead, len);
                        handler.getReadBuffer().get(b, off, nRead);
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
                // Socket transport contract: a blocking read that runs out of
                // time reports the timeout rather than the would-block marker
                // 0, which callers cannot distinguish from a real no-data
                // result.
                throw new SocketTimeoutException(
                        sm.getString("socketWrapper.quicReadTimeout"));
            }
        }
    }


    @Override
    public int read(boolean block, ByteBuffer to) throws IOException {
        return read(block, to, 0L);
    }


    @Override
    public int read(boolean block, ByteBuffer to, long deadlineNanos) throws IOException {
        try {
            return readInternal(block, to, deadlineNanos);
        } catch (SocketTimeoutException e) {
            if (!block) {
                return 0;
            }
            throw e;
        }
    }


    private int readInternal(boolean block, ByteBuffer to,
            long deadlineNanos) throws IOException {
        if (!to.hasRemaining()) {
            return 0;
        }
        checkNotClosed();
        SocketBufferHandler handler = socketBufferHandler;
        if (handler == null) {
            throw new EOFException(sm.getString("socketWrapper.quicStreamClosed"));
        }
        long deadline = deadlineNanos != 0 ? deadlineNanos : block
                ? System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(blockingReadTimeoutMs())
                : 0L;
        while (true) {
            int nRead;
            // See the byte[] overload: the read-side lock covers every
            // socket/stream read-buffer access and is released before the
            // blocking wait.
            readLock.lock();
            try {
                checkNotClosed();
                nRead = populateReadBuffer(handler, to);
                if (nRead == 0) {
                    int limit = handler.getReadBufferSize();
                    if (to.remaining() >= limit) {
                        // Direct path: bypass the SocketBufferHandler read
                        // buffer (default 8 KiB) and copy from the stream-owned
                        // staging buffer (default 16 KiB) directly into the
                        // caller buffer, draining a full staging window per
                        // poll-thread hop. The fallback path below is bounded by
                        // the handler read-buffer size and costs a hop per
                        // handler-buffer fill. The native read fills the
                        // stream-owned staging buffer (see fillReadBufferDirect())
                        // so a hop that outlives the caller's timeout never
                        // touches the caller buffer.
                        nRead = fillReadBufferDirect(to, deadline);
                    } else {
                        nRead = fillReadBuffer(handler, deadline);
                        if (nRead > 0) {
                            nRead = populateReadBuffer(handler, to);
                        }
                    }
                }
            } finally {
                readLock.unlock();
            }
            if (nRead != 0) {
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
    private int fillReadBuffer(SocketBufferHandler handler,
            long deadlineNanos) throws IOException {
        handler.configureReadBufferForWrite();
        return fillReadBufferDirect(handler.getReadBuffer(), deadlineNanos);
    }


    private static int populateReadBuffer(SocketBufferHandler handler, byte[] b,
            int off, int len) {
        handler.configureReadBufferForRead();
        ByteBuffer readBuffer = handler.getReadBuffer();
        int remaining = readBuffer.remaining();
        if (remaining > 0) {
            remaining = Math.min(remaining, len);
            readBuffer.get(b, off, remaining);
        }
        return remaining;
    }


    private static int populateReadBuffer(SocketBufferHandler handler,
            ByteBuffer to) {
        handler.configureReadBufferForRead();
        return transfer(handler.getReadBuffer(), to);
    }


    private int fillReadBufferDirect(ByteBuffer buffer,
            long deadlineNanos) throws IOException {
        // The task may outlive the caller's hop timeout or interruption. A
        // task that has already started cannot be stopped by cancelling the
        // future, so it must never hold the caller's buffer. Fill the stream's
        // own (poll-thread-owned) read buffer instead; bytes that arrive after
        // an abandoned wait stay buffered for the next read rather than being
        // copied into a discarded staging buffer.
        QuicStreamWrapper stream = liveStream();
        if (stream == null) {
            throw new EOFException(sm.getString("socketWrapper.quicStreamClosed"));
        }
        // Allocate the stream-owned staging buffer on this worker thread
        // before the native hop. The poll thread only performs the native
        // read and leaves the allocation on the caller's side.
        ByteBuffer staged = stream.getReadBuffer();
        int read = onPollThread(() -> fillStreamReadBuffer(stream), deadlineNanos);
        // Serve buffered bytes even when the hop did not read anything fresh,
        // and before reporting EOF from a FIN that arrived together with the
        // buffered data.
        if (staged != null && staged.position() > 0) {
            return QuicStreamWrapper.transferPutMode(staged, buffer);
        }
        return read;
    }


    private int fillStreamReadBuffer(QuicStreamWrapper stream) throws IOException {
        // Re-fetch and re-check the stream SSL on the poll thread, exactly
        // like the write and fail hops: the stream may have been torn down, or
        // its connection's SSL free may have failed, between the caller's
        // liveStream() check and this hop.
        MemorySegment ssl = requireLiveSsl(stream);
        ByteBuffer readBuf = stream.getReadBuffer();
        if (readBuf == null) {
            throw new EOFException(sm.getString("socketWrapper.quicStreamClosed"));
        }
        if (readBuf.position() > 0 || readBuf.remaining() == 0) {
            // Existing buffered bytes (left by a previous wrapper read hop) are
            // handed to the caller first.
            return 0;
        }
        // Share the endpoint's native read/error kernel. It sets the stream's
        // read state (including FINISHED for SSL_ERROR_ZERO_RETURN), throws
        // IOException for hard native read failures, and returns 0 on a
        // retryable would-block. This method itself returns 0 when existing
        // buffered bytes must be served first or the read buffer is full,
        // returns -1 for FINISHED, and throws EOFException for
        // RESET_LOCAL/RESET_REMOTE/CONN_CLOSED; hard native read failures
        // propagate as IOException, not EOFException.
        int read = QuicOpenSSLEndpoint.drainStreamInto(stream, ssl, readBuf);
        if (read > 0) {
            return read;
        }
        QuicStream.ReadState readState = stream.getReadState();
        if (readState == QuicStream.ReadState.FINISHED) {
            return -1;
        }
        if (readState == QuicStream.ReadState.RESET_LOCAL ||
                readState == QuicStream.ReadState.RESET_REMOTE ||
                readState == QuicStream.ReadState.CONN_CLOSED) {
            throw new EOFException(sm.getString("socketWrapper.quicStreamClosed"));
        }
        return 0;
    }


    @Override
    public void setAppReadBufHandler(ApplicationBufferHandler handler) {
        // No-op: QUIC stream I/O is managed by OpenSSL SSL_read_ex/SSL_write_ex
    }


    // ------------------------------------- Write

    /**
     * Concludes this QUIC stream by sending a FIN (stream-level close).
     * Calls SSL_stream_conclude() on the underlying stream SSL object.
     */
    @Override
    public void concludeStream() throws IOException {
        // Serialize the conclusion with every write/staging operation. The
        // FIN must not land between two partial SSL_write_ex2() hops, and a
        // write hop must not run after the terminal FINISHED state. A
        // conclusion triggered from within a write path re-enters the lock.
        writeLock.lock();
        try {
            // The stream may have been retired while this caller waited for
            // the write lock. Do not send a FIN on a stale stream.
            QuicStreamWrapper stream = liveStream();
            if (stream == null) {
                return;
            }
            // Start the timeout only after lock acquisition: a concurrent
            // blocking write may hold the lock while waiting for the poll
            // thread, and that wait must not consume the conclusion budget.
            long deadline = System.nanoTime() +
                    TimeUnit.MILLISECONDS.toNanos(blockingWriteTimeoutMs());
            concludeStream(stream, deadline);
            stream.setConcluded();
        } finally {
            writeLock.unlock();
        }
    }


    @Override
    public boolean isStreamConcluded() {
        QuicStreamWrapper stream = getSocket();
        return (stream != null) && stream.isConcluded();
    }


    /**
     * Resets this QUIC stream with the given error code.
     * Per RFC 9000 Section 2.4, RESET_STREAM sends a transport-level
     * reset with the given QUIC error code. The native work (including the
     * retry loop that drives the state machine until the reset lands) is
     * shared with the endpoint-side resets and runs on the poll thread via
     * {@link QuicOpenSSLEndpoint#resetStream(QuicStreamWrapper, long)}.
     *
     * @param errorCode The error code (HTTP/3 stream error or connection error)
     * @return {@code true} if the reset took effect; {@code false} if the
     *         stream was already gone or the reset never landed after the
     *         retry loop (in which case the stream is later freed in its
     *         current state and OpenSSL emits a spurious error-0 RESET_STREAM
     *         instead of the intended error code - logged as a warning by the
     *         shared implementation)
     * @throws IOException If an I/O error occurs
     */
    @Override
    public boolean resetStream(long errorCode) throws IOException {
        // Serialize the reset with concurrent wrapper writes and check
        // liveness after taking the lock. The endpoint re-checks the stream on
        // the poll thread because the hop may be queued before a close.
        writeLock.lock();
        try {
            QuicStreamWrapper stream = liveStream();
            if (stream == null) {
                return false;
            }
            Boolean done = onPollThread(() -> endpoint.resetStream(stream, errorCode));
            boolean resetDone = done != null && done;
            if (resetDone) {
                // A reset stream cannot accept more data. Make the terminal
                // state visible before cleaning up so registrations racing
                // the hop are released rather than resumed.
                synchronized (writeInterestLock) {
                    writeFailed = true;
                    clearWriteInterest();
                }
                discardWriteBuffers();
                // Signal write waiters so a worker parked in awaitWritable()
                // observes the terminal state instead of waiting out the stall
                // deadline.
                signalWriteWaiter();
            }
            return resetDone;
        } finally {
            writeLock.unlock();
        }
    }


    /**
     * Rejects new output after an uncertain native write failure.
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
        QuicStreamWrapper stream = liveStream();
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
        } finally {
            writeLock.unlock();
        }
    }


    @Override
    protected boolean flushNonBlocking() throws IOException {
        if (!writeLock.tryLock()) {
            /*
             * An application write is in progress on another thread and is
             * actively draining the staging buffers itself (a blocking write
             * either fully drains the buffer or throws, re-arming write
             * interest). Wait for that writer instead of corrupting the shared
             * buffer; a waiting poll thread could deadlock that writer (its
             * native operations are served by the poll loop), so this
             * opportunistic flush never blocks: report data left to keep the
             * caller's write interest armed. The pending flush is picked up by
             * a later dispatch (and, at the latest, by the blocking flush on
             * async completion).
             */
            return true;
        }
        try {
            return flushNonBlockingLocked();
        } finally {
            writeLock.unlock();
        }
    }


    /**
     * Flushes staged write data non-blocking and reports whether the native
     * transport actually accepted any bytes. The write-interest sweep uses
     * this to avoid treating a would-blocking flush as progress (and
     * re-dispatching an OPEN_WRITE handler pass that cannot write anything):
     * only a flush that moves bytes counts as progress.
     *
     * @return {@code true} if the flush drained or partially accepted staged
     *         data, {@code false} if it could not write (including the case
     *         where an application writer owns the lock)
     *
     * @throws IOException If the flush fails
     */
    boolean flushNonBlockingWithProgress() throws IOException {
        if (!writeLock.tryLock()) {
            // An application writer owns the staging buffers and increments
            // acceptedBytes itself while it drains them. Do not compare the
            // counter across a tryLock failure: the concurrent increment would
            // look like progress made by this flush even though it did no work.
            return false;
        }
        try {
            long before = acceptedBytes;
            flushNonBlockingLocked();
            return acceptedBytes != before;
        } finally {
            writeLock.unlock();
        }
    }


    private boolean flushNonBlockingLocked() throws IOException {
        if (socketBufferHandler == null) {
            // Closed (see the doClose() contract): nothing to stage into or
            // drain, and no data is left for the caller to care about.
            return false;
        }
        if (writeFailed) {
            clearWriteInterest();
            // Do not report an empty flush while staged bytes remain. The
            // caller must observe the terminal failure instead of dropping
            // queued output as though it had been written.
            throw new IOException(sm.getString("socketWrapper.quicStreamClosed"));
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
        return dataLeft;
    }


    /**
     * Discards staged output during close or a successful reset. The caller
     * holds {@code writeLock}; abandoned native hops use immutable snapshots
     * and therefore cannot be mutated by this cleanup.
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


    @Override
    protected void doWrite(boolean block, ByteBuffer buffer) throws IOException {
        doWrite(block, buffer, false);
    }


    /**
     * Writes data to the QUIC stream, optionally concluding (FIN-ing) the
     * stream once the whole buffer has been written. The conclusion is a
     * separate {@code SSL_stream_conclude()} step performed after the last
     * byte is accepted - not the atomic {@code SSL_write_ex2} with
     * {@code SSL_WRITE_FLAG_CONCLUDE} variant - so a would-block or partial
     * write can never conclude the stream prematurely. Every in-tree
     * caller writes with {@code conclude == false} and concludes the stream
     * separately via {@link #concludeStream()}.
     *
     * @param block Whether to block
     * @param buffer The data buffer
     * @param conclude Whether to conclude (FIN) the stream after writing
     * @throws IOException If an I/O error occurs
     */
    protected void doWrite(boolean block, ByteBuffer buffer, boolean conclude) throws IOException {
        checkWriteFailed();
        QuicStreamWrapper stream = liveStream();
        if (stream == null || (stream.isConcluded() && buffer.hasRemaining())) {
            throw new IOException(sm.getString("socketWrapper.quicStreamClosed"));
        }

        if (log.isDebugEnabled()) {
            log.debug("doWrite: streamId=" + stream.getStreamId() + " len=" + buffer.remaining()
                    + " conclude=" + conclude + " block=" + block);
        }

        // Bounded deadline for blocking writes. A blocking write must either
        // write the entire buffer or throw (SocketWrapperBase contract), so on
        // would-block (flow control / full send buffer) we wait for the poll
        // thread to signal a write event (or a terminal state) and retry
        // until the data is sent or the deadline passes. Each native step
        // executes on the poll thread (see onPollThread); the wait happens on
        // the calling (worker) thread, so a flow control stall neither
        // occupies the poll loop nor hammers it at a fixed interval.
        long deadline = block
                ? System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(blockingWriteTimeoutMs())
                : 0L;
        // Copied once per doWrite() call, not once per retry iteration: every
        // retry within this call sends a slice of this immutable snapshot,
        // avoiding O(n^2) heap copying inside the loop. A non-blocking flush
        // retry re-enters doWrite() on a later poll sweep and copies the
        // remaining buffer again; HTTP/3's bounded frame/handler staging sizes
        // cap that per-frame work. An abandoned hop still reads stable bytes
        // from this snapshot.
        ByteBuffer snapshot = null;
        int snapshotBase = 0;
        while (true) {
            int remaining = buffer.remaining();
            if (remaining == 0) {
                // Entire buffer written; conclude the stream if requested.
                // Reserved extension hook: the only in-tree caller passes
                // conclude=false, so this branch is unreachable in-tree; keep
                // it in sync with the public concludeStream().
                if (conclude) {
                    concludeStream(stream, deadline);
                    stream.setConcluded();
                }
                return;
            }

            // Anchor progress to the position at the start of this iteration.
            // The snapshot slice covers all remaining bytes, but OpenSSL may
            // accept only a prefix of them; the rewind on would-block/error
            // must preserve the progress accumulated by earlier iterations, so
            // the anchor is re-captured every time round the loop rather than
            // being fixed at the buffer's original position.
            int startPos = buffer.position();

            // Write without the conclude flag; the stream is concluded
            // separately once the whole buffer has been sent, so a partial
            // write never concludes the stream prematurely.
            if (snapshot == null) {
                snapshotBase = startPos;
                snapshot = ByteBuffer.allocate(remaining);
                snapshot.put(buffer.duplicate());
                snapshot.flip();
            }
            ByteBuffer chunk = snapshot.duplicate();
            chunk.position(startPos - snapshotBase);
            int written;
            try {
                written = writeChunk(stream, chunk, deadline);
            } catch (SocketTimeoutException e) {
                markWriteFailed(stream);
                throw e;
            } catch (IOException ioe) {
                markWriteFailed(stream);
                buffer.position(startPos);
                throw new IOException(sm.getString("socketWrapper.quicWriteError"), ioe);
            }

            if (written >= 0) {
                buffer.position(startPos + written);
                acceptedBytes += written;
                if (buffer.remaining() == 0) {
                    // Full write; conclude is handled at the top of the loop
                    // next iteration. No pump needed: the queued data is
                    // flushed to the wire by the poll loop's SSL_poll.
                    continue;
                }
                if (!block) {
                    // Non-blocking: re-arm write interest so the poll loop
                    // retries the remainder; the rest stays in the buffer.
                    // No pump in the hop: the loop ticks right after the
                    // hop lands (the mailbox kick wakes it), which drives
                    // the state machine at least once per hop, and the
                    // in-hop pump would scale with the whole connection
                    // fleet.
                    registerWriteInterest();
                    return;
                }
                // Blocking: wait for the next write opportunity (the poll
                // thread signals a write event after a flow-control update)
                // instead of retrying at a fixed interval, then loop to write
                // the remainder. A timed-out (or interrupted) wait ends the
                // write immediately - the deadline must not be discovered one
                // extra native-write hop late by the would-block branch
                // below.
                if (!awaitWritable(deadline)) {
                    // Socket transport contract: see the blocking reads.
                    throw new SocketTimeoutException(
                            sm.getString("socketWrapper.quicWriteTimeout"));
                }
                continue;
            }

            // Would-block (no progress). Nothing was written this iteration;
            // restore the position to the start of this iteration so the
            // remainder stays in the buffer. Bytes accepted by earlier
            // iterations are already past the anchor and must not be re-sent.
            buffer.position(startPos);
            // Check write state for a terminal error. A stream that died
            // mid-loop (the state lookup throws EOFException) surfaces as a
            // bare EOFException here, unlike the IOException used for the
            // quicStreamClosed path; both are IOException subclasses and the
            // HTTP/3 processor catches IOException generically.
            if (QuicPoll.isTerminalWriteState(getStreamWriteState(stream, deadline))) {
                throw new IOException(sm.getString("socketWrapper.quicStreamClosed"));
            }
            if (!block) {
                // Non-blocking: re-arm write interest and return with data
                // still pending in the buffer.
                registerWriteInterest();
                return;
            }
            // Blocking: pump the QUIC state machine (sends buffered packets,
            // processes incoming WINDOW_UPDATE/ACKs), arm write interest and
            // park until the poll thread signals a write event (flow-control
            // update) or a terminal stream state, bounded. Write interest is
            // armed by awaitWritable on the normal retry/deadline paths; the
            // endpoint-stopped early return does not arm it because no poll
            // loop remains.
            if (!awaitWritable(deadline)) {
                // Socket transport contract: a blocking write that runs out of
                // time reports the timeout, matching the blocking reads.
                throw new SocketTimeoutException(
                        sm.getString("socketWrapper.quicWriteTimeout"));
            }
            // Loop and retry the write.
        }
    }


    /**
     * Writes the accepted prefix of the owned snapshot to the stream on the
     * poll thread via SSL_write_ex2. The caller advances its buffer by the
     * returned count.
     * <p>
     * Hop failure does not guarantee that the native write did not run: a
     * timed-out or interrupted hop may still complete {@code SSL_write_ex2()}
     * after the caller has rewound its buffer. Callers must therefore not
     * retry the same bytes after an {@code IOException} from this method (or
     * from {@link #doWrite(boolean, ByteBuffer, boolean)}); treat the stream
     * as failed and reset it instead. The snapshot protects the buffer
     * contents of an abandoned task, but cannot un-write bytes the task
     * already handed to OpenSSL.
     *
     * @return the number of bytes written, or -1 if the write would block
     * @throws IOException if the native write fails
     */
    private int writeChunk(QuicStreamWrapper stream, ByteBuffer snapshot,
            long deadlineNanos) throws IOException {
        try {
            return onPollThread(() -> {
                if (writeFailed) {
                    throw new IOException(sm.getString("socketWrapper.quicStreamClosed"));
                }
                // The snapshot is owned by the caller and immutable for the duration
                // of the write, so a task that outlives the caller's hop timeout may
                // still read it safely: after a timeout the caller is free to reuse or
                // mutate its own buffer, but not this snapshot. Only this hop's
                // duplicate advances; the caller publishes progress from the returned
                // byte count only when the hop succeeds.
                // Re-fetch and re-check the SSL on the poll thread: the stream may have
                // been torn down between the caller's liveStream() check and this hop.
                MemorySegment ssl = requireLiveSsl(stream);
                try (Arena localArena = Arena.ofConfined()) {
                    int written = QuicOpenSSLEndpoint.writeStreamData(ssl, snapshot, localArena);
                    if (written < 0) {
                        throwIfHardWriteError(ssl);
                    }
                    return written;
                }
            }, deadlineNanos);
        } catch (IOException ioe) {
            markWriteFailed(stream);
            throw ioe;
        }
    }


    /**
     * Re-fetches a stream's SSL on the poll thread, rejecting a stream that
     * was freed or deregistered while a native hop was queued.
     *
     * @param stream The stream to check
     *
     * @return The live SSL pointer
     *
     * @throws IOException If the stream is no longer safe to touch
     */
    private MemorySegment requireLiveSsl(QuicStreamWrapper stream) throws IOException {
        if (stream == null || stream.isFreed() || stream.isDeregistered()) {
            throw new EOFException(sm.getString("socketWrapper.quicStreamClosed"));
        }
        QuicConnectionWrapper conn = stream.getConnection();
        if (conn != null && (conn.isClosed() || conn.isFreed() ||
                conn.hasConnectionFreeFailure())) {
            // The connection is closing/freed, or its SSL_free() failed and may
            // have partially run; do not touch a stream SSL that references it.
            throw new EOFException(sm.getString("socketWrapper.quicStreamClosed"));
        }
        MemorySegment ssl = stream.getSsl();
        if (ssl == null || ssl.equals(MemorySegment.NULL)) {
            throw new EOFException(sm.getString("socketWrapper.quicStreamClosed"));
        }
        return ssl;
    }


    /**
     * Distinguishes a hard native write error from the two would-block
     * results. {@code writeStreamData()} returns -1 for any failed
     * {@code SSL_write_ex2()}; only {@code SSL_ERROR_WANT_READ/WRITE} mean the
     * caller should retry. A hard error that is not reflected in the stream
     * write state must be reported instead of being retried until the blocking
     * timeout (or re-armed forever in non-blocking mode). Must run on the poll
     * thread immediately after the failed write, before any other native call
     * consumes the error queue.
     *
     * @param ssl The stream SSL that just failed to accept data
     *
     * @throws IOException If the failure is a hard write error
     */
    private void throwIfHardWriteError(MemorySegment ssl) throws IOException {
        int sslError = QuicBindings.SSL_get_error(ssl, 0);
        if (sslError == QuicBindings.SSL_ERROR_WANT_READ ||
                sslError == QuicBindings.SSL_ERROR_WANT_WRITE) {
            return;
        }
        if (QuicPoll.isTerminalWriteState(
                QuicBindings.SSL_get_stream_write_state(ssl))) {
            // The caller detects the terminal state and reports the closed
            // stream; a reset/closed stream is not a hard write failure.
            // OpenSSL raised SSL_R_STREAM_FINISHED/RESET/RECV_ONLY for this
            // write, so drain the handled error before returning; otherwise it
            // can fill the per-thread ERR ring and obscure a later failure.
            QuicDiagnostics.clearErrorQueue();
            return;
        }
        throw new IOException(sm.getString("socketWrapper.quicWriteNativeError",
                Integer.valueOf(sslError), QuicDiagnostics.dumpErrorQueue()));
    }


    /**
     * Queries the stream write state on the poll thread.
     */
    private int getStreamWriteState(QuicStreamWrapper stream,
            long deadlineNanos) throws IOException {
        if (writeFailed) {
            throw new IOException(sm.getString("socketWrapper.quicStreamClosed"));
        }
        return onPollThread(() -> {
            if (writeFailed) {
                throw new IOException(sm.getString("socketWrapper.quicStreamClosed"));
            }
            return QuicBindings.SSL_get_stream_write_state(requireLiveSsl(stream));
        }, deadlineNanos);
    }


    /**
     * Concludes a QUIC stream by calling SSL_stream_conclude().
     * <p>
     * No engine pump is run in the hop. The stream's send queue serialises
     * its buffered data and the FIN inside OpenSSL, so no tick can send the
     * FIN ahead of the data, and the endpoint's poll loop always ticks at
     * least once right after this hop lands (the mailbox kick wakes the
     * wait and every drained hop sets the tick reason) - the loop's once-
     * per-iteration engine tick flushes data and FIN together. The
     * full-engine pump calls that this method used to make (one tick per hop)
     * are redundant under the single-tick loop, and their cost scaled with the
     * whole connection fleet, so they were removed; this is what keeps the
     * per-response worker-hop cost constant in the fleet size.
     * <p>
     * The error queue is per-thread, so a failure is rendered inside the
     * poll-thread task before the exception is propagated to the worker.
     *
     * @throws IOException If SSL_stream_conclude() failed; the message
     *                     contains the OpenSSL error-queue contents captured
     *                     on the poll thread
     */
    private void concludeStream(QuicStreamWrapper stream,
            long deadlineNanos) throws IOException {
        if (writeFailed) {
            throw new IOException(sm.getString("socketWrapper.quicStreamClosed"));
        }
        try {
            onPollThread(() -> {
                if (writeFailed) {
                    throw new IOException(sm.getString("socketWrapper.quicStreamClosed"));
                }
                int rc = QuicBindings.SSL_stream_conclude(
                        requireLiveSsl(stream), 0L);
                if (rc != 1) {
                    throw new IOException(sm.getString(
                            "socketWrapper.quicConcludeFailed",
                            QuicDiagnostics.dumpErrorQueue()));
                }
                return Boolean.TRUE;
            }, deadlineNanos);
        } catch (IOException ioe) {
            markWriteFailed(stream);
            throw ioe;
        }
    }


    /**
     * Marks the write side terminally failed and queues reset behind any
     * already-running native write. Later write and FIN tasks recheck the
     * flag, so an uncertain accepted prefix is never retried.
     */
    private void markWriteFailed(QuicStreamWrapper stream) {
        synchronized (writeInterestLock) {
            if (writeFailed) {
                return;
            }
            writeFailed = true;
            if (endpoint != null) {
                clearWriteInterest();
            } else {
                writeInterest.set(false);
            }
        }
        signalWriteWaiter();
        if (stream != null && stream.getConnection() != null && endpoint != null) {
            endpoint.submitPollTask(() -> {
                if (!stream.isFreed() && !stream.isDeregistered()) {
                    endpoint.resetStream(stream,
                            endpoint.getDefaultStreamErrorCode());
                }
            });
        }
    }


    // ------------------------------------- Interest registration

    @Override
    public void registerReadInterest() {
        // Reference: pe_resume_read adds R to want_events
        resumeInterest(QuicPoll.SSL_POLL_EVENT_R);
    }


    @Override
    public void registerWriteInterest() {
        // Keep the terminal-state check, latch and sweep entry in one critical
        // section. markWriteFailed() uses the same lock, so a concurrent
        // failure cannot be overwritten by this registration.
        boolean registered;
        synchronized (writeInterestLock) {
            if (writeFailed || isClosed() || liveStream() == null ||
                    isStreamConcluded()) {
                clearWriteInterest();
                return;
            }
            registered = endpoint.addWriteInterest(this);
            writeInterest.set(registered);
            if (registered && !endpoint.isEndpointRunning()) {
                // Stop may have cleared the sweep set after the add. Do not
                // leave a latch without a poll loop to service it.
                clearWriteInterest();
                registered = false;
            }
        }
        if (registered) {
            // Reference: pe_resume_write adds W to want_events. The poll-task
            // re-checks the latch and terminal state before setting the bit.
            resumeInterest(QuicPoll.SSL_POLL_EVENT_W);
        }
    }


    /**
     * Clears the latched write interest and releases the endpoint's sweep
     * entry. Called by close/deregistration paths and by terminal write-state
     * transitions (write failure, successful reset and a flush observing a
     * failed write). The lock serializes the clear with registration so the
     * latch and endpoint set are updated together.
     */
    void clearWriteInterest() {
        synchronized (writeInterestLock) {
            writeInterest.set(false);
            endpoint.removeWriteInterest(this);
            disarmWriteInterest();
        }
    }


    /**
     * Removes a stale sweep entry only if no registration has set the latch
     * since the caller observed it clear. This closes the race where a
     * registration sets the latch and adds the wrapper between the caller's
     * check and the removal: the conditional clear then leaves the new
     * registration intact.
     *
     * @return {@code true} if the entry was removed, {@code false} if a
     *         concurrent registration made it live again
     */
    boolean clearWriteInterestIfUnlatched() {
        synchronized (writeInterestLock) {
            if (writeInterest.get()) {
                return false;
            }
            clearWriteInterest();
            return true;
        }
    }


    /**
     * Invalidates the latch during endpoint stop without taking
     * {@code writeInterestLock}. The registration lock prevents a concurrent
     * add from surviving the stop-time set clear; registration also re-checks
     * the running flag before publishing its latch.
     */
    void invalidateWriteInterest() {
        writeInterest.set(false);
    }


    /**
     * Disarms the native W bit after the application latch is cleared. The
     * queued task re-checks the latch so a newer registration is not disarmed
     * by an older clear.
     */
    private void disarmWriteInterest() {
        QuicStreamWrapper stream = getSocket();
        if (stream == null || stream.isFreed() || stream.isDeregistered()) {
            return;
        }
        if (endpoint.isPollThread()) {
            QuicPollItem item = getPollItem();
            if (item != null) {
                item.setWantEvents(item.getWantEvents() & ~QuicPoll.SSL_POLL_EVENT_W);
            }
            return;
        }
        endpoint.submitPollTask(() -> {
            synchronized (writeInterestLock) {
                if (writeInterest.get()) {
                    return;
                }
                QuicStreamWrapper currentStream = getSocket();
                if (currentStream == null || currentStream.isFreed() ||
                        currentStream.isDeregistered()) {
                    return;
                }
                QuicPollItem item = getPollItem();
                if (item != null) {
                    item.setWantEvents(item.getWantEvents() & ~QuicPoll.SSL_POLL_EVENT_W);
                }
            }
        });
    }


    /**
     * Whether write interest is latched.
     *
     * @return {@code true} if the endpoint's sweep must keep checking this
     *         wrapper
     */
    boolean hasWriteInterest() {
        return writeInterest.get();
    }


    /**
     * Whether an application write currently holds the staging-buffer lock.
     *
     * @return {@code true} if the endpoint's sweep must not dispatch a second
     *         writer
     */
    boolean isWriteLocked() {
        return writeLock.isLocked();
    }


    /*
     * Adds an event to the stream's want_events. The want_events
     * read-modify-write must be atomic with the poll thread's R/W strip in
     * dispatchStreamEvent, so it runs on the poll thread when called from a
     * worker. Fire-and-forget: the worker never waits for this, so a stopped
     * poll thread cannot deadlock it.
     */
    private void resumeInterest(long event) {
        if (endpoint.isPollThread()) {
            synchronized (writeInterestLock) {
                if (canResumeInterest(event)) {
                    QuicPollItem item = getPollItem();
                    if (item != null) {
                        item.setWantEvents(item.getWantEvents() | event);
                    }
                }
            }
            return;
        }
        endpoint.submitPollTask(() -> {
            synchronized (writeInterestLock) {
                if (!canResumeInterest(event)) {
                    return;
                }
                // Re-fetch the item: the stream may have been deregistered and
                // its native address reused while this task was queued.
                QuicPollItem item = getPollItem();
                if (item != null) {
                    item.setWantEvents(item.getWantEvents() | event);
                }
            }
        });
    }


    /**
     * Checks the state immediately before changing a poll interest bit. Write
     * interest additionally requires a live application latch; a clear or a
     * terminal write failure may have won after the registration returned.
     *
     * @param event The event being armed
     *
     * @return {@code true} if the event may be armed
     */
    private boolean canResumeInterest(long event) {
        if (!endpoint.isEndpointRunning() || isClosed()) {
            return false;
        }
        QuicStreamWrapper stream = liveStream();
        if (stream == null) {
            return false;
        }
        if (event == QuicPoll.SSL_POLL_EVENT_W) {
            return !writeFailed && hasWriteInterest() && !stream.isConcluded();
        }
        return true;
    }


    /**
     * Returns the stream's poll item, which carries both read and write
     * interest (a single SSL_POLL_ITEM per stream, with R and W bits).
     */
    private QuicPollItem getPollItem() {
        QuicStreamWrapper stream = getSocket();
        return (stream != null) ? stream.getPollItem() : null;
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
        // the emulation below writes raw bytes straight onto the stream with
        // no DATA-frame framing, so enabling sendfile for a H3 wrapper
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
     * Sendfile data holder for QUIC streams. QUIC has no kernel-level
     * zero-copy sendfile, and this transport does not implement a read+write
     * emulation: {@link #processSendfile(SendfileDataBase)} fails closed with
     * {@link SendfileState#ERROR} because writing raw bytes here would bypass
     * the HTTP/3 DATA-frame framing performed by the processor. The HTTP/3
     * connector disables sendfile for that reason.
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
            sslSupport = new QuicSSLSupport(this);
        }
        return sslSupport;
    }


    // ------------------------------------- Close

    /**
     * Closes the stream and releases the socket buffer handler. Contract
     * afterwards (the base class keeps the handler as a plain volatile field,
     * so releasing it here is deliberate, not a dangling half-state): read and
     * write entry points report the closed stream through
     * {@link #checkNotClosed()}, while native read/write helpers also use
     * {@link #liveStream()}. Interest/query paths tolerate the null handler as
     * the base class does. A dispatch racing this close therefore sees
     * "stream closed", never an NPE.
     */
    @Override
    protected void doClose() {
        // Serialise against asynchronous writers that may still be draining
        // the staging buffers. The poll thread must never block on these I/O
        // locks: a worker can hold one across a native hop that only this poll
        // thread can service. On the poll thread, skip cleanup rather than
        // deadlocking that worker; the endpoint teardown owns the stream.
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
                QuicStreamWrapper stream = getSocket();
                if (stream != null) {
                    // Remove the stream from the poll set and connection
                    // bookkeeping and free its SSL via the endpoint. This must
                    // run on the poll thread: the poll item must be removed and
                    // the SSL freed between SSL_poll() calls, never while the
                    // poll thread is inside SSL_poll().
                    if (!pollThread) {
                        onPollThreadVoid(() -> endpoint.closeStreamByHandler(stream));
                    } else {
                        endpoint.closeStreamByHandler(stream);
                    }
                }
            } catch (Throwable t) {
                Throwable fatal = QuicOpenSSLEndpoint.findFatalBindingFailure(t);
                if (fatal != null) {
                    // A generated-binding failure means the native bindings are
                    // broken; swallow only non-fatal close noise below. The
                    // package's fatal-binding policy is to fail the generation and
                    // propagate the Error rather than pretend the close succeeded.
                    log.error(sm.getString(
                            "quicEndpoint.bindingAssertionFailure",
                            "doClose"), fatal);
                    endpoint.markPollLoopFailed();
                    throw (Error) fatal;
                }
                ExceptionUtils.handleThrowable(t);
                if (isInterrupted(t)) {
                    // The calling request handler was interrupted - by the
                    // executor shutdown at endpoint stop - while this close
                    // hopped to the poll thread. Expected shutdown noise, not a
                    // transport failure.
                    if (log.isDebugEnabled()) {
                        log.debug(sm.getString("socketWrapper.quicCloseInterrupted"), t);
                    }
                } else if (isShutdownRejection(t)) {
                    // The endpoint poll thread has already stopped and the mailbox
                    // rejects new hops. The stop path owns the stream cleanup;
                    // this is expected shutdown noise, not a close failure.
                    if (log.isDebugEnabled()) {
                        log.debug(sm.getString("socketWrapper.quicCloseRejected"), t);
                    }
                } else {
                    // A close failure leaves native state behind; surface it
                    // unconditionally rather than hiding it behind a debug guard.
                    log.error(sm.getString("socketWrapper.quicCloseError"), t);
                }
            } finally {
                // Release point of the documented post-close contract (above).
                // No writer can use the staging buffers while writeLock is held.
                discardWriteBuffers();
                // Take the read lock so a read already using the handler finishes
                // before the field is cleared. The poll thread uses tryLock() for
                // the same deadlock-avoidance reason as writeLock above.
                boolean readLocked;
                if (pollThread) {
                    readLocked = readLock.tryLock();
                } else {
                    readLock.lock();
                    readLocked = true;
                }
                if (readLocked) {
                    try {
                        SocketBufferHandler handler = socketBufferHandler;
                        if (handler != null) {
                            handler.configureReadBufferForWrite();
                            handler.getReadBuffer().clear();
                        }
                        socketBufferHandler = null;
                    } finally {
                        readLock.unlock();
                    }
                }
                // If a worker held readLock across a hop, leave the handler in
                // place rather than stalling the poll thread. Closed-state and
                // liveness checks prevent subsequent reads from using it.
            }
        } finally {
            writeLock.unlock();
        }
    }


    /**
     * Whether the failure surface wraps a thread interruption (the hop's
     * {@link InterruptedException} translated into an {@link IOException},
     * with the interrupt flag already restored).
     *
     * @param t The failure to inspect
     *
     * @return {@code true} if an {@link InterruptedException} appears in the
     *         cause chain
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
     * The OpenSSL QUIC endpoint does not resume a vectored operation after it
     * would block: stream readiness is delivered to the HTTP handler and there
     * is no poller hook that calls {@code OperationState.process()}. Do not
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
            // The OpenSSL endpoint does not resume vectored operations after a
            // would-block (see hasAsyncIO()). Fail the operation explicitly
            // instead of leaving it PENDING forever and holding its semaphore.
            completion.failed(new UnsupportedOperationException(
                    sm.getString("socketWrapper.quicAsyncIOUnsupported")), this);
        }
    }


    // ------------------------------------- SSL Support

    /**
     * SSLSupport implementation for QUIC streams.
     */
    private static class QuicSSLSupport implements SSLSupport {
        private final QuicOpenSSLSocketWrapper wrapper;

        /**
         * Defensive per-certificate DER copy ceiling using the same numeric
         * value as OpenSSL's default whole-chain certificate-list handshake
         * limit (100 KiB). OpenSSL's native chain limit normally bounds the
         * total size first; this ceiling applies to each individual
         * certificate's DER copy, and a larger per-certificate length can only
         * come from a broken binding or a trusted configuration that raised the
         * native handshake limit.
         */
        private static final int MAX_PEER_CERT_BYTES = 102400;


        private QuicSSLSupport(QuicOpenSSLSocketWrapper wrapper) {
            this.wrapper = wrapper;
        }


        /**
         * Applies {@code onPollThread()}'s fatal-Error policy to the getters'
         * diagnostic catch blocks: a binding {@code AssertionError} means
         * OpenSSL is broken and must not be downgraded to an empty attribute
         * the caller may survive.
         *
         * @param t The caught failure
         */
        private static void rethrowIfError(Throwable t) {
            ExceptionUtils.handleThrowable(t);
            if (t instanceof Error e) {
                throw e;
            }
        }


        /**
         * The underlying stream.
         */
        private QuicStreamWrapper stream() {
            return wrapper.getQuicStream();
        }


        /**
         * The connection whose cache holds the connection-level SSL values.
         * Cipher suite, session id and peer certificates are per-connection,
         * so they are cached on the connection wrapper and shared by every
         * stream wrapper of the connection rather than resolved per stream.
         */
        private QuicConnectionWrapper connection() {
            QuicStreamWrapper s = stream();
            return s == null ? null : s.getConnection();
        }


        /**
         * Returns the connection SSL only while the connection is live. Used by
         * the connection-level metadata getters so they all apply the same
         * closed/freed/sticky-failure policy.
         *
         * @param c The connection (may be {@code null})
         *
         * @return The live SSL, or {@code null}
         */
        private static MemorySegment liveConnectionSsl(QuicConnectionWrapper c) {
            if (c == null || c.isClosed() || c.isFreed() ||
                    c.hasConnectionFreeFailure()) {
                return null;
            }
            MemorySegment ssl = c.getSsl();
            return ssl.equals(MemorySegment.NULL) ? null : ssl;
        }


        @Override
        public String getCipherSuite() throws IOException {
            QuicConnectionWrapper conn = connection();
            if (conn != null) {
                String cached = conn.getCachedCipherSuite();
                if (cached != null) {
                    return cached;
                }
            }
            try {
                return wrapper.onPollThread(() -> {
                    // The cipher suite is negotiated on the connection's
                    // SSL; OpenSSL QUIC allocates a separate SSL per
                    // stream and those stream SSL objects carry no cipher
                    // or session, so the connection-level handle must be
                    // used here.
                    QuicConnectionWrapper c = connection();
                    MemorySegment ssl = liveConnectionSsl(c);
                    if (ssl == null) {
                        return null;
                    }
                    MemorySegment cipher = openssl_h.SSL_get_current_cipher(ssl);
                    if (cipher.equals(MemorySegment.NULL)) {
                        return null;
                    }
                    String name = openssl_h.SSL_CIPHER_get_name(cipher).getString(0);
                    c.setCachedCipherSuite(name);
                    return name;
                });
            } catch (IOException ioe) {
                return null;
            } catch (Throwable t) {
                rethrowIfError(t);
                if (log.isDebugEnabled()) {
                    log.debug("Failed to read the QUIC cipher suite", t);
                }
                return null;
            }
        }


        @Override
        public java.security.cert.X509Certificate[] getPeerCertificateChain() throws IOException {
            QuicConnectionWrapper conn = connection();
            if (conn != null && conn.isPeerCertsResolved()) {
                return conn.getCachedPeerCerts();
            }
            java.util.List<byte[]> derChain;
            try {
                derChain = wrapper.onPollThread(() -> {
                    try {
                        // The peer certificate chain belongs to the
                        // connection's SSL, not the per-stream SSL
                        // (see getCipherSuite()).
                        QuicConnectionWrapper c = connection();
                        MemorySegment ssl = liveConnectionSsl(c);
                        if (ssl == null) {
                            return null;
                        }
                        MemorySegment chain = openssl_h.SSL_get_peer_cert_chain(ssl);
                        int count = chain.equals(MemorySegment.NULL)
                                ? 0 : openssl_h.OPENSSL_sk_num(chain);
                        // OPENSSL_sk_value can return NULL and i2d_X509 can
                        // fail; collecting the resolved DER encodings into a
                        // list (rather than a fixed-count array) keeps the
                        // returned chain free of null holes that would NPE
                        // callers iterating it. A missing or empty chain
                        // (typical when the peer sends only its leaf) still
                        // falls through to the leaf handling below. The DER
                        // bytes are parsed on the worker thread after the hop:
                        // X.509 parsing is JCA-provider CPU work and must not
                        // run on the shared poll loop.
                        java.util.List<byte[]> der =
                                new java.util.ArrayList<>(count + 1);
                        try (Arena localArena = Arena.ofConfined()) {
                            if (!chain.equals(MemorySegment.NULL)) {
                                for (int i = 0; i < count; i++) {
                                    MemorySegment x509 = openssl_h.OPENSSL_sk_value(chain, i);
                                    if (x509.equals(MemorySegment.NULL)) {
                                        log.warn(sm.getString(
                                                "socketWrapper.quicPeerCertSkipped", "NULL"));
                                        continue;
                                    }
                                    // i2d_X509 serializes to DER; out pointer receives buffer address
                                    MemorySegment outPtr = localArena.allocate(ValueLayout.ADDRESS);
                                    outPtr.set(ValueLayout.ADDRESS, 0, MemorySegment.NULL);
                                    int derLen = openssl_h.i2d_X509(x509, outPtr);
                                    MemorySegment derBuf =
                                            outPtr.get(ValueLayout.ADDRESS, 0);
                                    if (derLen <= 0 || derBuf.equals(MemorySegment.NULL)) {
                                        if (!derBuf.equals(MemorySegment.NULL)) {
                                            openssl_h.CRYPTO_free(derBuf,
                                                    MemorySegment.NULL, 0);
                                        }
                                        log.warn(sm.getString(
                                                "socketWrapper.quicPeerCertSkipped", "i2d_X509"));
                                        // Handled native failure: keep the
                                        // error queue clean for a later accept
                                        // diagnostic.
                                        QuicDiagnostics.clearErrorQueue();
                                        continue;
                                    }
                                    if (derLen > MAX_PEER_CERT_BYTES) {
                                        openssl_h.CRYPTO_free(derBuf,
                                                MemorySegment.NULL, 0);
                                        log.warn(sm.getString(
                                                "socketWrapper.quicPeerCertTooLarge",
                                                Integer.valueOf(MAX_PEER_CERT_BYTES)));
                                        continue;
                                    }
                                    try {
                                        byte[] derBytes = new byte[derLen];
                                        derBuf.reinterpret(derLen).asByteBuffer().get(derBytes);
                                        der.add(derBytes);
                                    } finally {
                                        // Free the DER buffer allocated by i2d_X509
                                        openssl_h.CRYPTO_free(derBuf, MemorySegment.NULL, 0);
                                    }
                                }
                            }
                            // The endpoint is always the TLS server, and
                            // SSL_get_peer_cert_chain() may not carry the
                            // peer's leaf on the server side (mirrors the
                            // socket OpenSSLEngine.getPeerCertificates()
                            // handling; see SSL_get_peer_cert_chain(3)).
                            // SSL_get0_peer_certificate borrows the leaf -
                            // no free needed - and the instance need not be
                            // the stack's first element even when equal, so
                            // compare by encoding.
                            MemorySegment leaf = openssl_h.SSL_get0_peer_certificate(ssl);
                            if (!leaf.equals(MemorySegment.NULL)) {
                                MemorySegment leafOutPtr = localArena.allocate(ValueLayout.ADDRESS);
                                leafOutPtr.set(ValueLayout.ADDRESS, 0, MemorySegment.NULL);
                                int leafLen = openssl_h.i2d_X509(leaf, leafOutPtr);
                                MemorySegment leafBuf =
                                        leafOutPtr.get(ValueLayout.ADDRESS, 0);
                                if (leafLen <= 0 ||
                                        leafBuf.equals(MemorySegment.NULL)) {
                                    if (!leafBuf.equals(MemorySegment.NULL)) {
                                        openssl_h.CRYPTO_free(leafBuf,
                                                MemorySegment.NULL, 0);
                                    }
                                    // Handled native failure: do not leave the
                                    // error queue dirty for a later accept
                                    // diagnostic.
                                    QuicDiagnostics.clearErrorQueue();
                                } else if (leafLen > MAX_PEER_CERT_BYTES) {
                                    openssl_h.CRYPTO_free(leafBuf,
                                            MemorySegment.NULL, 0);
                                    log.warn(sm.getString(
                                            "socketWrapper.quicPeerCertTooLarge",
                                            Integer.valueOf(MAX_PEER_CERT_BYTES)));
                                } else {
                                    try {
                                        byte[] leafDer = new byte[leafLen];
                                        leafBuf.reinterpret(leafLen).asByteBuffer().get(leafDer);
                                        // i2d_X509 produces the DER encoding, so the
                                        // leaf can be de-duplicated against the chain
                                        // by comparing the raw encodings here.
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
                                    } finally {
                                        openssl_h.CRYPTO_free(leafBuf, MemorySegment.NULL, 0);
                                    }
                                }
                            }
                        }
                        return der;
                    } catch (Throwable t) {
                        rethrowIfError(t);
                        if (log.isDebugEnabled()) {
                            log.debug("Failed to read the QUIC peer certificate chain", t);
                        }
                        return null;
                    }
                });
            } catch (Throwable t) {
                rethrowIfError(t);
                if (log.isDebugEnabled()) {
                    log.debug("Failed to hop the QUIC peer certificate read to the poll thread", t);
                }
                // A hop timeout/rejection discards the result and may occur
                // before or after the native read starts. Do not mark the
                // connection's peer-certificate cache resolved, so a later call
                // can retry; the abandoned hop's result is discarded.
                return null;
            }
            java.security.cert.X509Certificate[] result;
            if (derChain == null) {
                result = null;
            } else {
                // Parse on the worker thread: X.509 parsing is JCA-provider CPU
                // work and must not run on the shared poll loop.
                try {
                    java.security.cert.CertificateFactory cf =
                            java.security.cert.CertificateFactory.getInstance("X.509");
                    result = new java.security.cert.X509Certificate[derChain.size()];
                    for (int i = 0; i < derChain.size(); i++) {
                        result[i] = (java.security.cert.X509Certificate) cf.generateCertificate(
                                new java.io.ByteArrayInputStream(derChain.get(i)));
                    }
                } catch (Throwable t) {
                    rethrowIfError(t);
                    if (log.isDebugEnabled()) {
                        log.debug("Failed to parse the QUIC peer certificate chain", t);
                    }
                    result = null;
                }
            }
            if (conn != null) {
                // Publish a valid chain atomically; a null failure/parse
                // result must not overwrite a valid chain or mark the cache
                // resolved. If another concurrent resolver already published
                // the chain, return that authoritative value.
                if (result != null) {
                    conn.cachePeerCertsIfUnresolved(result);
                }
                if (conn.isPeerCertsResolved()) {
                    return conn.getCachedPeerCerts();
                }
            }
            return result;
        }


        @Override
        public String getSessionId() throws IOException {
            QuicConnectionWrapper conn = connection();
            if (conn != null) {
                String cached = conn.getCachedSessionId();
                if (cached != null) {
                    return cached;
                }
            }
            try {
                return wrapper.onPollThread(() -> {
                    // The session is held by the connection's SSL, not the
                    // per-stream SSL (see getCipherSuite()).
                    QuicConnectionWrapper c = connection();
                    MemorySegment ssl = liveConnectionSsl(c);
                    if (ssl == null) {
                        return null;
                    }
                    MemorySegment session = openssl_h.SSL_get_session(ssl);
                    if (session.equals(MemorySegment.NULL)) {
                        return null;
                    }
                    try (Arena localArena = Arena.ofConfined()) {
                        MemorySegment lenPtr = localArena.allocate(ValueLayout.JAVA_INT);
                        lenPtr.set(ValueLayout.JAVA_INT, 0, 0);
                        MemorySegment id = openssl_h.SSL_SESSION_get_id(session, lenPtr);
                        if (id.equals(MemorySegment.NULL)) {
                            return null;
                        }
                        int len = lenPtr.get(ValueLayout.JAVA_INT, 0);
                        if (len == 0) {
                            c.setCachedSessionId("");
                            return "";
                        }
                        byte[] sessionIdBytes = new byte[len];
                        id.reinterpret(len).asByteBuffer().get(sessionIdBytes);
                        String sessionId = bytesToHex(sessionIdBytes);
                        c.setCachedSessionId(sessionId);
                        return sessionId;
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
            // QUICv1 runs TLS 1.3 exclusively (RFC 9001 Section 4.2), and the
            // sibling transports return the constant directly. Avoid a
            // poll-thread hop per request and never report the rejected "QUIC"
            // placeholder on closed/failed connections.
            return "TLSv1.3";
        }


        @Override
        public String getRequestedProtocols() throws IOException {
            // Deliberate deviation from the interface contract ("the list of
            // SSL/TLS protocol versions requested by the client"): QUIC hides
            // the TLS handshake from the application, so the protocol the
            // client actually requested at the level that matters here is the
            // ALPN one (e.g. "h3") - return the negotiated ALPN identifier,
            // matching what the quiche transport's QuicheSocketWrapper does.
            QuicConnectionWrapper conn = connection();
            if (conn != null) {
                return conn.getNegotiatedProtocol();
            }
            return null;
        }


        /**
         * {@inheritDoc}
         * <p>
         * Deliberately unavailable: QUIC hides the TLS ClientHello cipher list
         * from the application protocol, so there is no meaningful requested
         * cipher list to report here.
         *
         * @return {@code null} always
         */
        @Override
        public String getRequestedCiphers() throws IOException {
            return null;
        }


        /**
         * {@inheritDoc}
         * <p>
         * Not exposed by the current OpenSSL bindings.
         *
         * @return {@code null} always
         */
        @Override
        public Integer getKeySize() throws IOException {
            // Key size not available in current OpenSSL bindings
            return null;
        }


        private static final java.util.HexFormat HEX = java.util.HexFormat.of();

        private static String bytesToHex(byte[] bytes) {
            return HEX.formatHex(bytes);
        }
    }
}
