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
import java.util.List;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;
import java.util.function.LongConsumer;

import org.apache.juli.logging.Log;
import org.apache.juli.logging.LogFactory;
import org.apache.tomcat.util.ExceptionUtils;
import org.apache.tomcat.util.res.StringManager;

/**
 * OpenSSL endpoint specialization of the shared poll-task mailbox
 * ({@code org.apache.tomcat.util.net.quic.QuicNativeMailbox}), adding three
 * work queues that cross the endpoint's poll-thread confinement boundary
 * beside the base poll-task queue:
 * <ul>
 * <li>{@code pendingStreamDrains}: streams whose native SSL free must wait for
 * their OpenSSL stream write buffer to drain (all bytes acknowledged by the
 * peer); freeing the SSL earlier discards the buffered response bytes. The
 * wait is bounded by {@link #STREAM_DRAIN_TIMEOUT_MS}: a peer that withholds
 * stream-level ACKs can no longer retain the queue, the wrappers and their
 * buffers indefinitely.</li>
 * <li>{@code cleanerStreamFrees}: stream frees requested by the
 * {@link QuicStreamWrapper} Cleaner running on the GC thread; the free
 * decision is deferred to the poll thread so it is serialized with
 * connection teardown.</li>
 * <li>{@code cleanerConnectionFrees}: connection frees requested by the
 * {@link QuicConnectionWrapper} Cleaner running on the GC thread; the free
 * decision is deferred to the poll thread for the same reason (OpenSSL's
 * QUIC objects are single-threaded by default and the poll thread drives
 * the shared engine).</li>
 * </ul>
 * The extra drains perform native work and must run on the poll thread, or -
 * once the poll loop has stopped - on a single thread at a time accepted by
 * the endpoint's native-access policy (the stop thread, or the last handler's
 * worker during retained-connection reclaim); the confinement check inherited
 * from the base is applied to each so a future mis-threading is caught under
 * {@code -ea}. The lifecycle drains in {@link #close()} and {@link #open()}
 * additionally run under the endpoint's retained-cleanup lock so they cannot
 * overlap a late worker's retained-connection reclaim, which performs native
 * work on the same engine.
 * <p>
 * The closed-mailbox fallback in {@link #queueStreamDrain} is the exception to
 * the "native drains run on the poll thread or the stop thread" rule: when the
 * mailbox is closed it may free a stream SSL inline from a worker. It takes the
 * stream's processing claim (via {@link QuicStreamWrapper#freeSslIfIdle()}) so
 * it cannot race another claim holder or teardown path using the stream (the
 * once-CAS freed flag still serializes it with the Cleaner and the other free
 * paths), and it takes the endpoint's native-access lock so the free cannot
 * overlap a post-stop native section (the lifecycle drains or a late handler's
 * retained-connection reclaim) driving the same OpenSSL QUIC engine.
 * <p>
 * This class owns all three queues. {@code QuicOpenSSLEndpoint} exposes
 * one-line delegating wrappers for the two Cleaner drains so those call sites
 * document the required ordering (streams before connections); those wrappers
 * add no state and must stay that way.
 */
class QuicNativeMailbox extends org.apache.tomcat.util.net.quic.QuicNativeMailbox {

    private static final Log log = LogFactory.getLog(QuicNativeMailbox.class);
    // quicEndpoint.* mailbox messages live in this package's string bundle;
    // sharing the endpoint's StringManager keeps their wording consistent with
    // the rest of the OpenSSL QUIC transport.
    private static final StringManager sm =
            StringManager.getManager(QuicOpenSSLEndpoint.class);

    /**
     * Maximum time a stream SSL is retained waiting for the peer to
     * acknowledge its native send buffer. A peer can keep a connection alive
     * with transport-level traffic while withholding stream-level ACKs;
     * without this bound the deferred queue, the stream wrappers (which hold
     * their connection), the Java read buffers and the native send buffers
     * would accumulate indefinitely.
     */
    static final long STREAM_DRAIN_TIMEOUT_MS = 5000;

    /**
     * Upper bound on the nesting of stalled-stream handler invocations. The
     * handler fails the owning connection synchronously, which re-enters
     * {@link #drainPendingStreamDrains(QuicConnectionWrapper, boolean)} and
     * can stall on streams of other connections, recursing one level per
     * distinct stalled connection. Beyond this bound the failure is deferred
     * to the next poll-loop iteration when the mailbox is open and the
     * submission succeeds; on a closed mailbox it is dropped and logged,
     * leaving the connection to stop cleanup. A task accepted during the
     * stop window before the mailbox is closed is also logged when the close
     * discards it. See
     * {@link #invokeStalledDrainHandler(QuicStreamWrapper)}.
     */
    private static final int MAX_STALL_DRAIN_CASCADE = 8;

    /**
     * Streams whose native write buffer still holds bytes the peer has not
     * acknowledged. Their SSL must stay alive until the buffer drains,
     * otherwise the buffered response bytes are discarded instead of being
     * delivered. The poll thread re-checks them (see
     * {@link #drainPendingStreamDrains(QuicConnectionWrapper, boolean)}),
     * which frees the stream SSL directly once the buffer has drained or
     * fails the owning connection when the bounded acknowledgement wait
     * expires.
     */
    private final ConcurrentLinkedQueue<QuicStreamWrapper> pendingStreamDrains =
            new ConcurrentLinkedQueue<>();

    /**
     * Invoked after a deferred stream SSL was freed because its send buffer
     * was still unacknowledged when the drain deadline expired. The handler
     * runs on the poll thread, or on the stop/start thread when the post-stop
     * drain runs there after the poll loop has stopped. The endpoint fails the
     * owning connection, because the stream data could no longer be delivered
     * and the stream must not be left dangling on a connection that retains
     * its native send state.
     */
    private final Consumer<QuicStreamWrapper> stalledDrainHandler;

    /**
     * Current nesting depth of {@link #invokeStalledDrainHandler(
     * QuicStreamWrapper)} calls, used to bound the re-entrant stall cascade.
     * Drains are single-threaded (see the class-level threading rule), so a
     * plain field is sufficient; the re-entrant drain that increments it runs
     * on the same thread.
     */
    private int stallDrainCascadeDepth;

    /**
     * Receives a fatal native-binding failure detected during a deferred
     * free/drain or the closed-mailbox inline free. The endpoint marks the
     * generation failed; after notifying it the drain rethrows the fatal error
     * so the poll/stop thread does not continue driving broken bindings. May be
     * {@code null} for tests.
     */
    private final Consumer<Throwable> fatalFailureHandler;

    private final ConcurrentLinkedQueue<QuicStreamWrapper.DeferredStreamFree>
            cleanerStreamFrees = new ConcurrentLinkedQueue<>();

    private final ConcurrentLinkedQueue<QuicConnectionWrapper.DeferredConnectionFree>
            cleanerConnectionFrees = new ConcurrentLinkedQueue<>();

    /**
     * Ensures the warning about an unavailable native stream write-buffer
     * statistic is logged at most once per mailbox. The statistic is optional
     * in the OpenSSL value table and is the only way to decide whether a
     * deferred stream SSL still has unacknowledged response bytes.
     */
    private final AtomicBoolean writeBufStatUnavailableWarned =
            new AtomicBoolean(false);

    /**
     * Receives the native address of a connection SSL actually freed by a
     * deferred Cleaner request, so the endpoint can drop the connection's
     * captured client-auth policy. Not invoked when the free was skipped or
     * failed; those paths retain the native object and its policy.
     */
    private final LongConsumer connectionFreedHandler;

    /**
     * Serializes the lifecycle drains performed by {@link #close()} and
     * {@link #open()} against the endpoint's other native sections that may
     * run after the poll loop has stopped (a late worker reclaiming a retained
     * connection, bind cleanup). Both drains perform native work on the shared
     * OpenSSL QUIC engine, so they must not overlap those sections.
     */
    private final Object nativeAccessLock;


    /**
     * Creates the mailbox.
     *
     * @param confinementCheck applied at the start of every drain (this
     *                         class's and the base's) with the operation
     *                         name; asserts the poll-thread (or
     *                         stopped-poll-thread) confinement invariant
     * @param stalledDrainHandler invoked on the poll thread after a stalled
     *                         stream SSL was freed at its drain deadline;
     *                         required, must not be {@code null}
     * @param taskFailureHandler handles a poll-task failure; may be
     *                         {@code null} for the base log-and-continue policy
     * @param fatalFailureHandler receives fatal native-binding failures from
     *                         the deferred drains and closed-mailbox inline
     *                         free; may be {@code null}
     * @param connectionFreedHandler receives the address of a connection SSL
     *                         freed by a deferred Cleaner request; required,
     *                         must not be {@code null}
     * @param nativeAccessLock the endpoint's native-access lock, used to
     *                         serialize the lifecycle drains with its other
     *                         post-poll-thread native sections; required, must
     *                         not be {@code null}
     *
     * @throws NullPointerException if {@code confinementCheck},
     *         {@code stalledDrainHandler}, {@code connectionFreedHandler} or
     *         {@code nativeAccessLock} is {@code null}
     */
    QuicNativeMailbox(Consumer<String> confinementCheck,
            Consumer<QuicStreamWrapper> stalledDrainHandler,
            Consumer<Throwable> taskFailureHandler,
            Consumer<Throwable> fatalFailureHandler,
            LongConsumer connectionFreedHandler,
            Object nativeAccessLock) {
        super(confinementCheck, taskFailureHandler);
        this.stalledDrainHandler = java.util.Objects.requireNonNull(
                stalledDrainHandler, "stalledDrainHandler");
        this.fatalFailureHandler = fatalFailureHandler;
        this.connectionFreedHandler = java.util.Objects.requireNonNull(
                connectionFreedHandler, "connectionFreedHandler");
        this.nativeAccessLock = java.util.Objects.requireNonNull(
                nativeAccessLock, "nativeAccessLock");
    }


    /**
     * Closes the mailbox and drains the transport-specific deferred-free
     * queues. A late worker or Cleaner request can be enqueued after the
     * endpoint stop's explicit drain pass but before the mailbox close; leaving
     * it here would keep its wrapper and native SSL reachable across a
     * destroy/unbind or until the next start. The poll thread is stopped when
     * the endpoint closes the mailbox, and the drain runs under the endpoint's
     * retained-cleanup lock, so it is serialized with a late handler's
     * retained-connection reclaim. A late worker that finishes after the close
     * frees its stream inline under the same lock (see
     * {@link #queueStreamDrain(QuicStreamWrapper)}), so it cannot overlap this
     * drain either.
     */
    @Override
    public void close() {
        Throwable primary = null;
        try {
            super.close();
        } catch (Throwable t) {
            primary = t;
            throw t;
        } finally {
            // The deferred queues must not stay stranded if super.close()
            // rethrows a fatal discard failure, so drain them regardless. If
            // super.close() succeeded, a drain failure is propagated (fatal
            // binding Errors fail closed; runtime/assertion failures abort the
            // stop thread instead of being swallowed). If super.close() failed,
            // merge the drain failure with the primary using the Error/VM
            // priority implemented by mergeDrainFailures() and propagate the
            // merged failure; a drain Error can therefore be promoted.
            Throwable drainFailure = null;
            try {
                // Serialize the drain with the endpoint's other native sections
                // that may run after the poll loop has stopped (a late handler
                // reclaiming a retained connection, bind cleanup). super.close()
                // has already released submitLock, so taking nativeAccessLock
                // here preserves the submitLock -> nativeAccessLock order used
                // by the discard listeners. That order cannot be inverted by a
                // post-stop submission from inside a nativeAccessLock section
                // (for example the stalled-drain cascade deferral queued by a
                // reclaim drain): the mailbox's volatile closed fast path
                // rejects submitPollTask()/addDeferredWhileOpen() without
                // taking submitLock once the mailbox is closed.
                synchronized (nativeAccessLock) {
                    drainDeferredQueues();
                }
            } catch (Throwable t) {
                drainFailure = t;
            }
            if (drainFailure != null) {
                if (primary != null) {
                    Throwable merged = mergeDrainFailures(primary, drainFailure);
                    if (merged instanceof Error error) {
                        throw error;
                    }
                    if (merged instanceof RuntimeException runtime) {
                        throw runtime;
                    }
                    throw new RuntimeException(merged);
                } else {
                    ExceptionUtils.handleThrowable(drainFailure);
                    Throwable fatal = QuicOpenSSLEndpoint.findFatalBindingFailure(
                            drainFailure);
                    if (fatal != null) {
                        throw (Error) fatal;
                    }
                    if (drainFailure instanceof RuntimeException re) {
                        throw re;
                    }
                    if (drainFailure instanceof Error er) {
                        throw er;
                    }
                    throw new RuntimeException(drainFailure);
                }
            }
        }
    }


    /**
     * Drains deferred work left by the previous generation before re-opening
     * the mailbox for a new start. The endpoint runs a further drain after
     * open() returns (before the new poll loop starts); this drain closes the
     * window in which a late Cleaner request was enqueued before the reopen,
     * and late worker enqueues are rejected while the mailbox is closed.
     * The drain runs under the endpoint's native-access lock.
     */
    @Override
    public void open() {
        // Serialize the pre-reopen drain with the endpoint's other native
        // sections, then release the lock before super.open(): the discard
        // listeners invoked by super.open() take nativeAccessLock themselves,
        // so holding it across super.open() would invert the lock order.
        synchronized (nativeAccessLock) {
            drainDeferredQueues();
        }
        super.open();
    }


    private void drainDeferredQueues() {
        Throwable failure = null;
        try {
            drainPendingStreamDrains(null, true);
        } catch (Throwable t) {
            failure = t;
        }
        try {
            drainCleanerStreamFrees();
        } catch (Throwable t) {
            failure = mergeDrainFailures(failure, t);
        }
        try {
            drainCleanerConnectionFrees();
        } catch (Throwable t) {
            failure = mergeDrainFailures(failure, t);
        }
        if (failure != null) {
            if (failure instanceof Error e) {
                throw e;
            }
            if (failure instanceof RuntimeException re) {
                throw re;
            }
            throw new RuntimeException(failure);
        }
    }


    private static Throwable mergeDrainFailures(Throwable first,
            Throwable next) {
        if (first == null) {
            return next;
        }
        if (next == null || first == next) {
            return first;
        }
        Throwable selected = first;
        Throwable suppressed = next;
        if (next instanceof VirtualMachineError &&
                !(next instanceof StackOverflowError) &&
                (!(first instanceof VirtualMachineError) ||
                        first instanceof StackOverflowError)) {
            selected = next;
            suppressed = first;
        } else if (!(first instanceof Error) && next instanceof Error) {
            selected = next;
            suppressed = first;
        } else if (first instanceof StackOverflowError &&
                next instanceof VirtualMachineError) {
            selected = next;
            suppressed = first;
        }
        if (selected != suppressed) {
            selected.addSuppressed(suppressed);
        }
        return selected;
    }


    /**
     * Accumulates failures while a drain is completing its queued cleanup.
     * Reporting and logging are allowed to fail without abandoning the queue;
     * the selected failure is propagated after the drain has finished.
     */
    private static final class DrainFailure {

        private Throwable failure;

        void add(Throwable t) {
            if (t != null) {
                failure = mergeDrainFailures(failure, t);
            }
        }

        Throwable get() {
            return failure;
        }
    }


    private static void throwDrainFailure(Throwable failure) {
        if (failure instanceof Error error) {
            throw error;
        }
        if (failure instanceof RuntimeException runtime) {
            throw runtime;
        }
        if (failure != null) {
            throw new RuntimeException(failure);
        }
    }


    /**
     * Reports a possible fatal binding failure to the endpoint before a drain
     * rethrows it. The endpoint handler marks the generation failed and must
     * not throw. Accidental handler and logging failures are recorded in
     * {@code failure}; in particular, they do not abort the remaining queued
     * frees. The caller propagates the recorded failure after cleanup.
     *
     * @param t       The caught failure
     * @param failure The drain failure accumulator
     *
     * @return The fatal binding failure, or {@code null}
     */
    private Throwable reportFatalFailure(Throwable t, DrainFailure failure) {
        Throwable fatal;
        try {
            fatal = QuicOpenSSLEndpoint.findFatalBindingFailure(t);
        } catch (Throwable reportingFailure) {
            failure.add(reportingFailure);
            return null;
        }
        if (fatal != null && fatalFailureHandler != null) {
            try {
                fatalFailureHandler.accept(fatal);
            } catch (Throwable handlerFailure) {
                try {
                    ExceptionUtils.handleThrowable(handlerFailure);
                } catch (Throwable vmFailure) {
                    failure.add(vmFailure);
                }
                try {
                    log.warn(sm.getString(
                            "quicEndpoint.deferredFreeHandlerError"),
                            handlerFailure);
                } catch (Throwable loggingFailure) {
                    failure.add(loggingFailure);
                }
            }
        }
        return fatal;
    }


    /**
     * Reports whether any deferred stream or connection SSL free is queued
     * (from a close path or from either Cleaner).
     * <p>
     * The poll loop treats a non-empty queue as pending work, so a free that
     * is already queued when an iteration computes its wait is not delayed by
     * the loop's idle-rate wakeup wait ({@code IDLE_POLL_TIMEOUT_MS}); a
     * queued free keeps the loop on the busy cadence via {@code isIdle()} and
     * {@code reactiveWake}. Enqueues made by poll-thread
     * close paths are seen before the next wait. Enqueues made by executor
     * workers ({@code finishStreamDispatch}, {@code closeStreamByHandler}, the
     * async processor and the claim-waiter drop path) and Cleaner enqueues do
     * not kick the wake descriptor, so a free queued while a wait is already in
     * progress waits out at most that wait - bounded by the loop's idle-rate
     * timeout, or {@code pollTimeoutMs} while the endpoint is busy - before the
     * next iteration drains it. This is bounded latency, not a lost free.
     *
     * @return {@code true} if at least one deferred free is queued
     */
    boolean hasDeferredStreamFrees() {
        return !pendingStreamDrains.isEmpty()
                || !cleanerStreamFrees.isEmpty()
                || !cleanerConnectionFrees.isEmpty();
    }


    /**
     * Defers freeing a stream's native SSL until its write buffer has
     * drained. OpenSSL's stream write buffer can still hold bytes accepted
     * from the application after the handler has finished; freeing the stream
     * SSL at close time discards those bytes. The poll thread checks the
     * native {@code SSL_get_stream_write_buf_used()} counter and frees the
     * stream once the peer has acknowledged everything it accepted, when the
     * connection is going away (when delivery can no longer be guaranteed
     * anyway), or at the bounded drain deadline when unacknowledged bytes
     * remain: the deadline path deliberately discards those bytes, frees the
     * stream SSL and invokes the stalled-drain handler to fail the owning
     * connection.
     *
     * <p>
     * If the mailbox is already closed (the endpoint stopped and the poll
     * thread is gone), the stream is not queued: no drain can run until the
     * mailbox is reopened, so the entry would pin the wrapper and its buffers
     * in a dead queue. The poll thread is gone in that state, so the stream
     * SSL is freed inline by this method instead of being left to a rejected
     * enqueue: a stream that was already deregistered before the enqueue is
     * invisible to the rejected-free fallback's reclaim, and freeing it
     * inline keeps it ahead of the connection SSL per
     * {@code SSL_new_stream(3)}. The once-CAS freed flag makes this safe
     * against any other free path, and the mailbox-closed free takes the
     * processing claim (via {@link QuicStreamWrapper#freeSslIfIdle()}) so it
     * cannot race a worker or another teardown path using the stream; if the
     * claim is held, the owning path queues the free again when it releases
     * the claim. Callers must still own the stream's teardown and hold its
     * active-handler reference to keep the connection SSL ordering intact.
     * If that inline free throws, the failure is reported to the fatal-failure
     * handler and the owning connection is marked with the sticky stream-free
     * failure. The failure is then rethrown after that accounting, with any
     * reporting or logging failures merged. No retry is queued on the closed
     * mailbox: the native free may already have claimed the once-guard.
     *
     * @param stream The stream whose free is deferred until its write buffer
     *               drains
     * @return {@code true} if the stream was queued for a deferred drain;
     *         {@code false} if it was not queued because the mailbox was closed
     *         or its generation changed during submission. For a closed
     *         mailbox, the stream SSL is freed inline unless the processing
     *         claim is held; in the latter case the free is deferred to the
     *         claim owner (the owning path queues the free again when it
     *         releases the claim). A generation-mismatch rejection uses the
     *         same fallback conservatively.
     */
    boolean queueStreamDrain(QuicStreamWrapper stream) {
        if (!addDeferredWhileOpen(() -> {
            // Do not arm the bounded drain clock here: a plain
            // isProcessing() read followed by a set-if-unset CAS is a
            // check-then-act race (a worker can claim the stream between the
            // two, arming the deadline while a handler still owns the stream;
            // the first-wins deadline then persists when the handler
            // finishes). The drain arms the deadline itself, atomically, at
            // its first unclaimed claim (drainPendingStreamDrains), so the
            // bounded wait starts at claim release and never includes the
            // handler's own execution time. Enqueueing while the claim is
            // held is harmless: the drain parks the stream and arms the
            // deadline when it can act on it.
            pendingStreamDrains.add(stream);
        })) {
            DrainFailure failure = new DrainFailure();
            try {
                if (log.isDebugEnabled()) {
                    log.debug("Skipping deferred stream drain for stream " +
                            Long.toHexString(stream.getStreamId()) +
                            " because the QUIC mailbox is closed or its generation " +
                            "changed");
                }
            } catch (Throwable loggingFailure) {
                // A diagnostic failure must not prevent the inline cleanup.
                failure.add(loggingFailure);
            }
            // A closed mailbox is the normal reason for rejection; a generation
            // mismatch can also reject a submission parked across close()/open().
            // Endpoint lifecycle guards prevent that case for active workers.
            // The rejected-free fallback cannot reclaim a stream that was
            // deregistered before this enqueue, so free it here, before any
            // connection SSL free, per SSL_new_stream(3). Take the processing
            // claim first (freeSslIfIdle): a worker or another teardown path
            // may still be using the stream, and a claim-less free would be a
            // use-after-free. If the claim is held, the owning path queues the
            // free again when it releases the claim; every teardown funnels
            // through this method. The free also runs under the endpoint's
            // native-access lock: a post-stop section (the lifecycle drain or
            // a retained-connection reclaim) can be driving the shared engine
            // concurrently, and native work on that engine must not overlap.
            boolean freed;
            try {
                synchronized (nativeAccessLock) {
                    try {
                        freed = stream.freeSslIfIdle();
                    } catch (Throwable t) {
                        // Set the sticky flag before releasing nativeAccessLock.
                        // Otherwise another cleanup thread could free the
                        // connection between the failed stream free and this
                        // accounting update.
                        try {
                            QuicConnectionWrapper conn = stream.getConnection();
                            if (conn != null) {
                                conn.markStreamFreeFailed();
                            }
                        } catch (Throwable accountingFailure) {
                            failure.add(accountingFailure);
                        }
                        throw t;
                    }
                }
            } catch (Throwable t) {
                // Preserve the inline free failure while doing the additional
                // fatal reporting. The sticky accounting above was completed
                // while still holding nativeAccessLock.
                failure.add(t);
                Throwable fatal = reportFatalFailure(t, failure);
                if (fatal != null) {
                    failure.add(fatal);
                }
                try {
                    log.warn(sm.getString("quicEndpoint.streamSslFreeError",
                            Long.toHexString(stream.getStreamId())), t);
                } catch (Throwable loggingFailure) {
                    failure.add(loggingFailure);
                }
                throwDrainFailure(failure.get());
                return false;
            }
            if (!freed) {
                try {
                    if (log.isDebugEnabled()) {
                        log.debug("Deferring stream free for stream " +
                                Long.toHexString(stream.getStreamId()) +
                                " because its processing claim is held");
                    }
                } catch (Throwable loggingFailure) {
                    failure.add(loggingFailure);
                }
            }
            throwDrainFailure(failure.get());
            return false;
        }
        return true;
    }


    /**
     * Lazily allocated native scratch shared by the statistic queries in one
     * drain pass. Allocation is deliberately inside {@link #get()} so a native
     * allocation failure is handled by the owning stream's existing catch.
     */
    private static final class DrainValueScratch implements AutoCloseable {
        private Arena arena;
        private MemorySegment value;

        MemorySegment get() {
            if (value == null) {
                Arena created = Arena.ofConfined();
                try {
                    value = created.allocate(ValueLayout.JAVA_LONG);
                    arena = created;
                } catch (RuntimeException | Error t) {
                    try {
                        created.close();
                    } catch (RuntimeException | Error closeFailure) {
                        if (closeFailure != t) {
                            t.addSuppressed(closeFailure);
                        }
                    }
                    throw t;
                }
            }
            return value;
        }

        @Override
        public void close() {
            if (arena != null) {
                Arena toClose = arena;
                arena = null;
                value = null;
                toClose.close();
            }
        }
    }


    /**
     * Re-checks the streams queued by {@link #queueStreamDrain()} and frees
     * the stream SSL directly once its native write buffer has drained, when
     * the connection is being torn down, or at the bounded drain deadline
     * (discarding remaining unacknowledged bytes and invoking the stalled-drain
     * handler to fail the owning connection). The direct free has no second
     * deferral hop: for the normal drain and connection-teardown paths callers
     * must invoke this after the engine has flushed any pending stream output -
     * the poll loop's {@code SSL_handle_events()} tick at the normal poll-loop
     * point, or a batch {@code SSL_handle_events()} tick on a stopped poll
     * loop - because freeing the SSL before the engine sends the queued stream
     * output discards it. That flush ordering does not apply to the
     * deadline-expiry discard or forced frees. Must run on the poll thread, or
     * on a single permitted thread once the poll loop has stopped (see the
     * class-level threading rule).
     *
     * @param forceFreeConn If non-{@code null}, streams belonging to this
     *                      connection are freed regardless of their write
     *                      buffer state (the connection is being torn down).
     *                      Streams whose owning connection is {@code null},
     *                      closing, closed or freed are also force-freed
     *                      independently of this parameter. A stream still owned
     *                      by a handler is always kept until that handler
     *                      releases it, whatever the force flag; a stream whose
     *                      processing claim cannot be acquired is always parked
     *                      regardless of either force flag.
     * @param forceAll      {@code true} to free every queued stream except
     *                      those still owned by a handler (endpoint stop)
     */
    void drainPendingStreamDrains(QuicConnectionWrapper forceFreeConn,
            boolean forceAll) {
        confinementCheck.accept("drainPendingStreamDrains");
        if (pendingStreamDrains.isEmpty()) {
            return;
        }
        try (DrainValueScratch scratch = new DrainValueScratch()) {
            drainPendingStreamDrainsInternal(forceFreeConn, forceAll, scratch);
        }
    }


    private void drainPendingStreamDrainsInternal(
            QuicConnectionWrapper forceFreeConn, boolean forceAll,
            DrainValueScratch scratch) {
        List<QuicStreamWrapper> waiting = new ArrayList<>();
        QuicStreamWrapper stream;
        while ((stream = pendingStreamDrains.poll()) != null) {
            if (stream.isFreed()) {
                continue;
            }
            // Atomically claim the stream before inspecting its write buffer
            // or freeing its SSL. A plain isProcessing() read leaves a window
            // in which a dispatch worker claims the stream between the check
            // and the free, turning the deferred free into a use-after-free.
            if (!stream.compareAndSetProcessing(false, true)) {
                // A handler still owns the stream: do not free its SSL
                // regardless of force flags. The worker's
                // finishStreamDispatch() queues the free once the handler has
                // released the claim.
                waiting.add(stream);
                continue;
            }
            boolean keep = false;
            QuicConnectionWrapper conn = null;
            try {
                // The stream is now unclaimed: this is the first point at which
                // the drain can act on it. If the enqueue happened while a
                // handler still owned the stream, no deadline was armed then;
                // arm it now so the bounded drain wait starts at claim release
                // and does not include the handler's own execution time (a
                // handler can legitimately run longer than
                // STREAM_DRAIN_TIMEOUT_MS and must not stall-fail a healthy
                // connection when it finishes).
                long drainDeadline;
                try {
                    drainDeadline = Math.addExact(System.nanoTime(),
                            TimeUnit.MILLISECONDS.toNanos(STREAM_DRAIN_TIMEOUT_MS));
                } catch (ArithmeticException e) {
                    // Overflow on the bounded drain deadline: an already-expired
                    // deadline keeps the bounded-wait guarantee unconditional
                    // instead of saturating for ~292 years.
                    drainDeadline = System.nanoTime();
                }
                stream.setStreamDrainDeadlineIfUnsetNanos(drainDeadline);
                conn = stream.getConnection();
                boolean force = forceAll ||
                        (forceFreeConn != null && forceFreeConn == conn) ||
                        conn == null || conn.isClosing() || conn.isClosed() ||
                        conn.isFreed();
                // A receive-only stream has no send buffer. Querying the write
                // buffer statistic for it is rejected by OpenSSL with
                // SSL_R_STREAM_RECV_ONLY (the binding returns -1), which must
                // not be treated as "bytes may still be unacknowledged": a
                // finite FIN/reset on a client unidirectional stream would
                // otherwise be retained until the drain deadline and fail the
                // whole connection. Such a stream therefore has nothing to
                // drain and can be freed immediately.
                long used = force || !stream.isWritable() ? 0L
                        : QuicBindings.SSL_get_stream_write_buf_used(
                                stream.getSsl(), scratch.get());
                if (used != 0L) {
                    long deadline = stream.getStreamDrainDeadlineNanos();
                    if (!force && deadline != 0L &&
                            System.nanoTime() >= deadline) {
                        // The peer did not acknowledge the stream's send
                        // buffer within the bounded wait. Keeping the SSL any
                        // longer lets a peer that withholds ACKs while sending
                        // other traffic accumulate native send buffers and
                        // Java read buffers indefinitely. Discard the
                        // remaining stream data, free the stream SSL (before
                        // any connection teardown, per SSL_new_stream(3)) and
                        // fail the owning connection through the endpoint
                        // handler.
                        //
                        // Make the streams parked earlier in this pass visible
                        // to the re-entrant teardown that the handler triggers.
                        // Those streams were polled out of the shared queue and
                        // are only held in the local waiting list, so the
                        // re-entrant drains (which only see the shared queue)
                        // would otherwise free the connection SSL while these
                        // stream SSLs are still alive.
                        if (!waiting.isEmpty()) {
                            pendingStreamDrains.addAll(waiting);
                            waiting.clear();
                        }
                        stream.freeSslOnce();
                        if (stream.isFreed()) {
                            invokeStalledDrainHandler(stream);
                        }
                    } else {
                        // A positive value means unacknowledged bytes remain. A
                        // negative value means the query could not be answered
                        // (for example because the linked OpenSSL does not
                        // expose SSL_VALUE_STREAM_WRITE_BUF_USED), so the safe
                        // default is to keep the SSL rather than discard
                        // buffered response bytes. The binding clears the
                        // handled error-queue entry for the rejected query. The
                        // connection teardown paths force the free once delivery
                        // can no longer be guaranteed, and the drain deadline
                        // bounds even this "statistic unavailable" case.
                        keep = true;
                        if (used < 0L && writeBufStatUnavailableWarned.compareAndSet(
                                false, true)) {
                            log.warn(sm.getString(
                                    "quicEndpoint.streamWriteBufStatUnavailable",
                                    Long.toHexString(stream.getStreamId())));
                        }
                    }
                } else {
                    stream.freeSslOnce();
                }
            } catch (Throwable t) {
                DrainFailure failure = new DrainFailure();
                boolean freed = false;
                try {
                    freed = stream.isFreed();
                } catch (Throwable freedFailure) {
                    failure.add(freedFailure);
                }
                if (!freed) {
                    // A failure before freeSslOnce() (for example a failed
                    // write-buffer statistic query) leaves the native stream
                    // alive. Retain the connection and put the stream back so
                    // a later drain can retry it; a free that already claimed
                    // the once-guard is not retried.
                    if (conn == null) {
                        try {
                            conn = stream.getConnection();
                        } catch (Throwable connectionFailure) {
                            failure.add(connectionFailure);
                        }
                    }
                    if (conn != null) {
                        try {
                            conn.markStreamFreeFailed();
                        } catch (Throwable accountingFailure) {
                            failure.add(accountingFailure);
                        }
                    }
                }
                // Keep a pre-free failure in the local waiting list rather
                // than putting it straight back into the queue being polled.
                // Otherwise a persistent query failure would be polled again
                // forever in this same invocation. The list is requeued at the
                // end of the pass, or immediately before a failure is thrown.
                if (!freed) {
                    waiting.add(stream);
                }
                // The current stream is either in waiting or its free was
                // already claimed; do not add it to waiting a second time.
                keep = false;
                try {
                    Throwable fatal = reportFatalFailure(t, failure);
                    if (t instanceof VirtualMachineError &&
                            !(t instanceof StackOverflowError)) {
                        failure.add(t);
                    }
                    if (fatal != null) {
                        failure.add(fatal);
                    }
                    try {
                        log.warn(sm.getString("quicEndpoint.streamFreeDrainError",
                                Long.toHexString(stream.getStreamId())), t);
                    } catch (Throwable loggingFailure) {
                        failure.add(loggingFailure);
                    }
                } catch (Throwable reportingFailure) {
                    // The reporting helpers normally contain their own
                    // failures. If one escapes, retain it and still restore
                    // every stream before propagating anything.
                    failure.add(reportingFailure);
                }
                if (failure.get() != null) {
                    if (!waiting.isEmpty()) {
                        pendingStreamDrains.addAll(waiting);
                        waiting.clear();
                    }
                    throwDrainFailure(failure.get());
                }
            } finally {
                stream.clearProcessing();
            }
            if (keep) {
                waiting.add(stream);
            }
        }
        // Re-queue the streams that were kept (unacknowledged write buffer or
        // claim held elsewhere). A stream may be enqueued more than once (for
        // example closeStreamByHandler() and finishStreamDispatch() both queue
        // it); that is harmless: each pass skips a freed stream and the
        // deadline is armed only once (set-if-unset), so duplicates cost one
        // extra claim/statistic cycle, not an extra timeout.
        pendingStreamDrains.addAll(waiting);
    }


    /**
     * Invokes the stalled-stream handler with bounded nesting. The endpoint
     * handler fails the owning connection synchronously, which re-enters
     * {@link #drainPendingStreamDrains(QuicConnectionWrapper, boolean)} through
     * the connection teardown. That re-entrant drain only force-frees the dying
     * connection's own streams; streams belonging to other stalled connections
     * hit the stall branch again and re-invoke the handler, recursing one level
     * per distinct stalled connection. The nesting depth is driven by the peer
     * (a client can hold many connections and withhold stream-level ACKs), so
     * without a bound a determined peer could drive the poll thread into a
     * {@link StackOverflowError}, which escapes the poll loop's Exception-only
     * catch and fails the whole endpoint. Past {@link #MAX_STALL_DRAIN_CASCADE}
     * the failure is handed to the next poll-loop iteration instead of
     * recursing on the current thread when the mailbox is open and the
     * submission succeeds; when the mailbox is closed the handler is dropped
     * and logged, and stop cleanup owns the connection. A task accepted while
     * the poll loop is being stopped (before the mailbox is closed) implements
     * {@link org.apache.tomcat.util.net.quic.QuicNativeMailbox.DiscardListener}
     * so its later discard by {@code mailbox.close()} logs the same warning.
     *
     * @param stream the stalled stream whose SSL was just freed
     */
    private void invokeStalledDrainHandler(QuicStreamWrapper stream) {
        if (stallDrainCascadeDepth < MAX_STALL_DRAIN_CASCADE) {
            stallDrainCascadeDepth++;
            try {
                stalledDrainHandler.accept(stream);
            } finally {
                stallDrainCascadeDepth--;
            }
            return;
        }
        // Too deep: defer the handler to the next poll-loop iteration so the
        // remaining failures are processed iteratively rather than recursively.
        if (!submitPollTask(new DeferredStalledDrainHandler(stream))) {
            // The mailbox is closed (stop/unbind path). submitPollTask()
            // cannot defer, and invoking the handler here would reintroduce
            // the unbounded cascade on the stop thread. The endpoint's stop
            // cleanup owns the connection and will free its SSL.
            logStalledDrainCascadeClosed(stream);
        }
    }


    private void logStalledDrainCascadeClosed(QuicStreamWrapper stream) {
        log.warn(sm.getString("quicEndpoint.streamDrainCascadeClosed",
                Long.toHexString(stream.getStreamId())));
    }


    /*
     * Deferred stalled-drain handler that reports a stop-window discard through
     * the same warning as a rejected closed-mailbox submission.
     */
    private final class DeferredStalledDrainHandler implements Runnable,
            org.apache.tomcat.util.net.quic.QuicNativeMailbox.DiscardListener {

        private final QuicStreamWrapper stream;

        private DeferredStalledDrainHandler(QuicStreamWrapper stream) {
            this.stream = stream;
        }

        @Override
        public void run() {
            stalledDrainHandler.accept(stream);
        }

        @Override
        public void onDiscard() {
            logStalledDrainCascadeClosed(stream);
        }
    }


    /**
     * Drains the Cleaner's deferred stream SSL free requests. Each request's
     * free is guarded by the shared {@code freed} CAS, so it is a no-op for
     * streams already freed by any of the explicit close paths. The free is
     * NOT skipped when the owning connection is closing: per SSL_new_stream(3)
     * the stream SSL must be freed before the connection SSL, and
     * closeAllStreams() deliberately skips streams whose handler is still
     * running, so a closing connection can still be waiting on this free (see
     * QuicStreamWrapper.DeferredStreamFree).
     */
    void drainCleanerStreamFrees() {
        confinementCheck.accept("drainCleanerStreamFrees");
        DrainFailure failure = new DrainFailure();
        QuicStreamWrapper.DeferredStreamFree request;
        while ((request = cleanerStreamFrees.poll()) != null) {
            try {
                request.run();
            } catch (Throwable t) {
                Throwable fatal = reportFatalFailure(t, failure);
                if (t instanceof VirtualMachineError &&
                        !(t instanceof StackOverflowError)) {
                    failure.add(t);
                }
                if (fatal != null) {
                    failure.add(fatal);
                }
                try {
                    log.warn(sm.getString("quicEndpoint.streamFreeCleanerError"), t);
                } catch (Throwable loggingFailure) {
                    failure.add(loggingFailure);
                }
            }
        }
        // Drain every queued stream free before propagating, including when
        // fatal reporting or logging itself fails. Otherwise a fatal free could
        // leave later stream SSLs queued while connection SSLs are freed.
        throwDrainFailure(failure.get());
    }


    /**
     * Drains the Cleaner's deferred connection SSL free requests. Each
     * request's free is guarded by the shared {@code freed} CAS, so it is a
     * no-op for connections already freed by any of the teardown paths.
     * Every stream SSL of a connection must be freed before the connection
     * SSL (per SSL_new_stream(3)), so callers run this after
     * {@link #drainPendingStreamDrains(QuicConnectionWrapper, boolean)} and
     * {@link #drainCleanerStreamFrees()}.
     */
    void drainCleanerConnectionFrees() {
        confinementCheck.accept("drainCleanerConnectionFrees");
        DrainFailure failure = new DrainFailure();
        QuicConnectionWrapper.DeferredConnectionFree request;
        while ((request = cleanerConnectionFrees.poll()) != null) {
            try {
                if (request.run()) {
                    connectionFreedHandler.accept(request.getSslAddress());
                }
            } catch (Throwable t) {
                Throwable fatal = reportFatalFailure(t, failure);
                if (t instanceof VirtualMachineError &&
                        !(t instanceof StackOverflowError)) {
                    failure.add(t);
                }
                if (fatal != null) {
                    failure.add(fatal);
                }
                try {
                    log.warn(sm.getString(
                            "quicEndpoint.connectionFreeCleanerError"), t);
                } catch (Throwable loggingFailure) {
                    failure.add(loggingFailure);
                }
            }
        }
        // Finish the queue before propagating a failure, including when fatal
        // reporting or logging itself fails; otherwise later requests are
        // stranded while the lifecycle drain moves on to other cleanup.
        throwDrainFailure(failure.get());
    }


    /**
     * Returns the queue the {@link QuicStreamWrapper} Cleaner uses to request
     * a stream SSL free on the poll thread.
     *
     * @return The cleaner stream free queue
     */
    ConcurrentLinkedQueue<QuicStreamWrapper.DeferredStreamFree>
            getCleanerStreamFrees() {
        return cleanerStreamFrees;
    }


    /**
     * Returns the queue the {@link QuicConnectionWrapper} Cleaner uses to
     * request a connection SSL free on the poll thread.
     *
     * @return The cleaner connection free queue
     */
    ConcurrentLinkedQueue<QuicConnectionWrapper.DeferredConnectionFree>
            getCleanerConnectionFrees() {
        return cleanerConnectionFrees;
    }
}
