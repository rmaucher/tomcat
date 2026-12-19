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

import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemoryLayout.PathElement;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;

import org.apache.juli.logging.Log;
import org.apache.juli.logging.LogFactory;
import org.apache.tomcat.util.ExceptionUtils;
import org.apache.tomcat.util.res.StringManager;

/**
 * The quiche endpoint poll loop's blocking wait primitive.
 * <p>
 * quiche has no blocking poll entry point of its own: the loop must wait
 * until the UDP socket has a datagram, a worker thread queues native work on
 * the endpoint mailbox, or the earliest quiche timer expires. This class
 * performs that wait with a single {@code poll(2)} over {UDP socket fd,
 * eventfd counter}, with the timer expiry supplied as the poll timeout. Any
 * thread can make the poll loop run immediately by calling {@link #kick()},
 * which is what the mailbox does for every queued poll task.
 * <p>
 * This is a deliberate duplicate of the
 * {@code org.apache.tomcat.util.net.quic.openssl.QuicWakeup} primitive.
 * That primitive cannot be shared: it lives in the libssl-gated openssl
 * package behind the platform-selector/availability machinery and takes a
 * {@code QuicPlatformSupport.SocketHandle} rather than a raw fd, so importing
 * it would drag that package's gating into the quiche transport. This class
 * keeps the same public surface, but its libc downcalls are served by
 * {@link QuicheBindings} so a machine running only the quiche endpoint never
 * needs libssl.
 * <p>
 * {@link #kick()} may be called from any thread. {@link #await(long)} and
 * {@link #consumeWake()} are called only from the poll thread. {@link #close()}
 * is not called from the poll thread or {@code stopInternal()}; it runs only
 * from unbind/re-bind (via {@code releaseBindResources()}) and bind-failure
 * cleanup, after the poll loop has stopped or was never started for the
 * generation.
 */
final class QuicWakeup {

    private static final Log log = LogFactory.getLog(QuicWakeup.class);
    private static final StringManager sm =
            StringManager.getManager(QuicheEndpoint.class);

    // poll(2) constants (Linux ABI values)
    private static final short POLLIN = 0x0001;
    private static final short POLLERR = 0x0008;
    private static final short POLLHUP = 0x0010;
    private static final short POLLNVAL = 0x0020;
    private static final int EINTR = 4;

    /** The kick eventfd counter became readable. */
    static final int EVENT_WAKE = 1;
    /** The UDP socket became readable (a QUIC packet may be pending). */
    static final int EVENT_SOCK = 2;

    // struct pollfd { int fd; short events; short revents; }
    private static final MemoryLayout POLLFD_LAYOUT = MemoryLayout.structLayout(
            ValueLayout.JAVA_INT.withName("fd"),
            ValueLayout.JAVA_SHORT.withName("events"),
            ValueLayout.JAVA_SHORT.withName("revents")).withName("pollfd");
    private static final long POLLFD_SIZE = POLLFD_LAYOUT.byteSize();
    private static final long EVENTS_OFFSET =
            POLLFD_LAYOUT.byteOffset(PathElement.groupElement("events"));
    private static final long REVENTS_OFFSET =
            POLLFD_LAYOUT.byteOffset(PathElement.groupElement("revents"));

    /**
     * Index of the UDP socket entry in the native pollfd array.
     */
    private static final int SLOT_SOCK = 0;
    /**
     * Index of the wake eventfd entry in the native pollfd array.
     */
    private static final int SLOT_WAKE = 1;

    private final Arena arena;
    private final int wakeFd;
    private final MemorySegment pollfds;
    /**
     * Shared 8-byte scratch holding the constant value written by
     * {@link #kick()} to the eventfd counter. The value itself carries no
     * meaning: eventfd wakes on any non-zero write. Concurrent kicks are
     * serialized by this object's monitor. The segment is never read back by
     * the poll thread: {@link #consumeWake()} reads into its own
     * {@link #wakeScratch} segment, so a kick landing concurrently with a
     * consume can never alter the value being written (the OpenSSL delegate
     * uses the same dedicated-scratch pattern).
     */
    private final MemorySegment counter;

    /**
     * Dedicated 8-byte read destination for {@link #consumeWake()} (the
     * accumulated eventfd counter; the value is discarded). Keeping it
     * separate from {@link #counter} removes the cross-thread data race
     * between a concurrent {@link #kick()} write and the consume read.
     */
    private final MemorySegment wakeScratch;

    /**
     * Set by {@link #close()} so a racing {@link #kick()} (whose caller read
     * the mailbox waker reference before it was nulled) becomes a no-op
     * instead of touching the released arena. The volatile read is only the
     * fast path of {@link #kick()}; the authoritative check runs under the
     * instance monitor that {@link #close()} also holds while it releases the
     * eventfd, closing the check-then-write window against fd-number reuse.
     */
    private volatile boolean closed;

    /**
     * Whether the close(2) attempt has run for the eventfd. A failed close is
     * deliberately not retried (see {@link #close()}): retrying could close a
     * descriptor number the kernel already reused. No current caller closes
     * an instance twice (the endpoint nulls the wakeup field before closing).
     */
    private boolean fdReleased;


    /**
     * Creates the wake primitive for the given UDP socket.
     *
     * @param socketFd The endpoint's UDP socket file descriptor
     *
     * @throws IOException If the eventfd cannot be created
     *
     * @throws RuntimeException If an unchecked failure occurs while creating
     *         the eventfd or allocating the native scratch memory; partially
     *         created resources are released before the exception propagates
     *         unwrapped
     * @throws Error If a binding failure ({@code AssertionError},
     *         {@code LinkageError}) or allocation failure occurs; partially
     *         created resources are released before the error propagates
     *         unwrapped
     */
    QuicWakeup(int socketFd) throws IOException {
        this.arena = Arena.ofShared();
        int fd;
        try {
            fd = QuicheBindings.eventfd(0,
                    QuicheBindings.EFD_NONBLOCK | QuicheBindings.EFD_CLOEXEC);
        } catch (RuntimeException | Error e) {
            // The shared arena was created before the first native call; a
            // binding failure must release it or it leaks on every failed
            // bind attempt.
            arena.close();
            throw e;
        }
        if (fd < 0) {
            // Capture errno before arena.close(), whose native close path can
            // overwrite errno (mirrors the ngtcp2/OpenSSL twins).
            int errno = QuicheBindings.errno();
            arena.close();
            throw new IOException(sm.getString(
                    "quicheEndpoint.wakeupCreateErrnoError",
                    Integer.valueOf(errno)));
        }
        this.wakeFd = fd;
        try {
            this.pollfds = arena.allocate(POLLFD_LAYOUT, 2);
            pollfds.set(ValueLayout.JAVA_INT, SLOT_SOCK * POLLFD_SIZE, socketFd);
            pollfds.set(ValueLayout.JAVA_SHORT,
                    SLOT_SOCK * POLLFD_SIZE + EVENTS_OFFSET, POLLIN);
            pollfds.set(ValueLayout.JAVA_INT, SLOT_WAKE * POLLFD_SIZE, wakeFd);
            pollfds.set(ValueLayout.JAVA_SHORT,
                    SLOT_WAKE * POLLFD_SIZE + EVENTS_OFFSET, POLLIN);
            this.counter = arena.allocate(ValueLayout.JAVA_LONG);
            counter.set(ValueLayout.JAVA_LONG, 0, 1L);
            this.wakeScratch = arena.allocate(ValueLayout.JAVA_LONG);
            wakeScratch.set(ValueLayout.JAVA_LONG, 0, 0L);
        } catch (RuntimeException | Error e) {
            // The wakeup object was never published, so the bind cleanup
            // cannot close the eventfd or the shared arena. Release both
            // before reporting the allocation failure.
            try {
                QuicheBindings.close(fd);
            } catch (Throwable t) {
                ExceptionUtils.handleThrowable(t);
                if (log.isDebugEnabled()) {
                    log.debug(sm.getString("quicheEndpoint.wakeupCloseError"), t);
                }
            }
            try {
                arena.close();
            } catch (Throwable t) {
                ExceptionUtils.handleThrowable(t);
                if (log.isDebugEnabled()) {
                    log.debug(sm.getString("quicheEndpoint.wakeupCloseError"), t);
                }
            }
            throw e;
        }
    }


    /**
     * Signals the poll loop that mailbox work has been queued. Safe to call
     * from any thread, including racing {@link #close()}: the flag check and
     * the write are performed under the monitor close() also takes, so a kick
     * can never issue its {@code write(2)} after the eventfd descriptor has
     * been released (fd numbers are reused, so writing a stale one could land
     * 8 bytes on an unrelated file). The downcall itself stays guarded
     * because the {@code counter} segment belongs to the shared arena that
     * close() releases - touching it after close makes the FFM layer throw on
     * the <em>caller</em> thread, e.g. an executor worker inside
     * {@code submitPollTask}.
     * <p>
     * The {@code write(2)} result is deliberately ignored: the mailbox has
     * already queued the task before the kick, so a failed kick only delays it
     * until the next bounded poll wait (in [0, WAIT_CAP_MS], see
     * QuicheEndpoint.computeWait()) - it is not lost work.
     */
    void kick() {
        // Fast path: stay out of the monitor once the loop has stopped.
        if (closed) {
            return;
        }
        synchronized (this) {
            // Re-check: close() may have run between the fast-path read and
            // taking the monitor.
            if (closed) {
                return;
            }
            try {
                QuicheBindings.write(wakeFd, counter, Long.BYTES);
            } catch (Throwable t) {
                // Defensive: the fd should be open while the monitor is held.
                // A lost kick only delays already-queued work to the next
                // bounded poll wait (the mailbox is the source of truth), so
                // do not propagate the failure to the caller.
                ExceptionUtils.handleThrowable(t);
                if (log.isDebugEnabled()) {
                    log.debug(sm.getString("quicheEndpoint.wakeupKickFailed"), t);
                }
            }
        }
    }


    /**
     * Waits for the UDP socket to become readable, for a {@link #kick()}, or
     * for the timeout to expire. Retries transparently on {@code EINTR}
     * (signal delivery; a Java thread interrupt does not interrupt
     * {@code poll(2)} on Linux - use {@link #kick()} for that) with the
     * remaining time.
     *
     * @param timeoutMs Maximum time to wait; {@code 0} returns immediately.
     *        A negative value requests a wait without a deadline (served by
     *        the {@code -1} timeout of {@code poll(2)}); that form is a
     *        supported part of this primitive's contract but is currently
     *        unexercised - the only caller computes its wait in
     *        {@code [0, WAIT_CAP_MS]} and never passes a negative value
     *        (keep its {@code computeWait()} bounds in mind before relying
     *        on the infinite form, whose code path is not covered by the
     *        current callers)
     *
     * @return A bitmask of {@link #EVENT_WAKE} and {@link #EVENT_SOCK};
     *         {@code 0} means the wait timed out, a negative value means the
     *         wait failed (the caller should treat the iteration as
     *         no-progress and back off, so a persistent failure does not
     *         spin the CPU). The only in-tree caller currently consumes just
     *         the sign (negative means back off); the mask is kept so a future
     *         caller can distinguish a wake kick from socket readiness.
     */
    int await(long timeoutMs) {
        // The wake primitive is released only after the poll loop has stopped,
        // but guard the native segments anyway: a violated close-after-loop
        // contract must fail the wait (-1) instead of touching memory from a
        // released arena (the OpenSSL twin has the same guard).
        if (closed) {
            return -1;
        }
        // A very large finite timeout must not overflow the nanosecond
        // deadline: saturate instead, as the OpenSSL original does.
        long deadline = 0;
        if (timeoutMs >= 0) {
            long timeoutNanos;
            try {
                timeoutNanos = Math.multiplyExact(timeoutMs, 1_000_000L);
            } catch (ArithmeticException e) {
                timeoutNanos = Long.MAX_VALUE;
            }
            try {
                deadline = Math.addExact(System.nanoTime(), timeoutNanos);
            } catch (ArithmeticException e) {
                deadline = Long.MAX_VALUE;
            }
        }
        boolean firstIteration = true;
        while (true) {
            long remainingMs = 0;
            boolean finite = timeoutMs >= 0;
            if (finite) {
                if (deadline == Long.MAX_VALUE) {
                    remainingMs = Integer.MAX_VALUE;
                } else {
                    remainingMs = (deadline - System.nanoTime() + 999_999) / 1_000_000;
                }
                if (remainingMs > Integer.MAX_VALUE) {
                    remainingMs = Integer.MAX_VALUE;
                } else if (remainingMs < 0) {
                    if (firstIteration) {
                        // The initial call must still run poll(2) once so
                        // already-pending events are not missed when the
                        // thread was descheduled past the deadline (parity
                        // with the ngtcp2 twin).
                        remainingMs = 0;
                    } else {
                        // Deadline already gone (a deschedule between the
                        // EINTR deadline check and this recomputation can
                        // overshoot it). A negative value passed to poll()
                        // would mean infinite wait; report the timeout.
                        return 0;
                    }
                }
            }
            firstIteration = false;
            int rc = QuicheBindings.poll(pollfds, 2, finite ? (int) remainingMs : -1);
            if (rc < 0) {
                // errno_location() returns an unbounded zero-length segment
                // (ADDRESS without a target layout); read through the helper
                // that reinterprets it.
                int err = QuicheBindings.errno();
                if (err == EINTR) {
                    if (!finite) {
                        continue;
                    }
                    if (System.nanoTime() - deadline >= 0) {
                        return 0;
                    }
                    continue;
                }
                if (log.isDebugEnabled()) {
                    log.debug(sm.getString("quicheEndpoint.wakeupPollError",
                            Integer.valueOf(err)));
                }
                return -1;
            }
            if (rc == 0 && finite &&
                    (deadline == Long.MAX_VALUE ||
                            System.nanoTime() - deadline < 0)) {
                // poll(2) only accepts an int millisecond timeout, so a larger
                // finite timeout is clamped to Integer.MAX_VALUE per call.
                // Continue polling until the original deadline.
                continue;
            }
            int events = 0;
            if (ready(SLOT_WAKE)) {
                events |= EVENT_WAKE;
            }
            if (ready(SLOT_SOCK)) {
                events |= EVENT_SOCK;
            }
            if (events == 0 && (invalid(SLOT_WAKE) || invalid(SLOT_SOCK))) {
                // POLLNVAL: a descriptor is not (or no longer) open, so it
                // can never deliver a real event. Reporting it as ready
                // would keep the loop spinning at full rate on a phantom
                // wake; surface it as a wait failure so the caller backs
                // off instead. Only do so when no other descriptor is ready:
                // an invalid wake fd must not mask a socket that has a
                // datagram queued (and vice versa).
                if (log.isDebugEnabled()) {
                    log.debug(sm.getString("quicheEndpoint.wakeupPollFdInvalid",
                            invalid(SLOT_WAKE) ? "wake" : "socket"));
                }
                return -1;
            }
            return events;
        }
    }


    /**
     * Drains the eventfd counter. Called by the poll loop at the top of every
     * iteration, BEFORE the mailbox is drained, so a kick queued while the
     * drain runs still leaves the counter set and the next
     * {@link #await(long)} returns immediately.
     */
    void consumeWake() {
        if (closed) {
            // Released wake primitive: nothing can be legitimately pending.
            return;
        }
        try {
            QuicheBindings.read(wakeFd, wakeScratch, Long.BYTES);
        } catch (Throwable t) {
            // Never let a failed read mask a binding failure: the endpoint's
            // fatal-binding classifier walks the cause chain for the
            // AssertionError that QuicheBindings.read() wraps a broken
            // downcall in. The read destination is a dedicated scratch
            // segment, so no state needs restoring here.
            ExceptionUtils.handleThrowable(t);
            throw new AssertionError("should not reach here", t);
        }
        // The read drained the accumulated eventfd counter into the dedicated
        // scratch segment; the constant one written by kick() is untouched, so
        // batches of kicks correctly add one each to the kernel counter.
    }


    /**
     * Releases the eventfd and the native scratch memory. Must be called
     * only once the poll loop has stopped.
     */
    synchronized void close() {
        // Serialize with kick(): holding the monitor across the flag set and
        // the fd close means no kick can be mid-write when the descriptor is
        // released (a kick waiting for the monitor re-checks the flag and
        // returns). No segment acquisition is outstanding (the arena is
        // created and fully allocated in the constructor and never acquired
        // from), so closing the shared arena drops its reference count to zero
        // and frees immediately rather than blocking here.
        if (closed && fdReleased) {
            return;
        }
        if (!closed) {
            closed = true;
            try {
                arena.close();
            } catch (Throwable t) {
                ExceptionUtils.handleThrowable(t);
                if (log.isDebugEnabled()) {
                    log.debug(sm.getString("quicheEndpoint.wakeupCloseError"), t);
                }
            }
        }
        if (!fdReleased) {
            // A failed close(2) is deliberately not retried: Linux may
            // already have released the descriptor when close reports failure
            // (EINTR), and a retry could close an unrelated descriptor
            // number the kernel reused. Mark the descriptor released and
            // log; the bounded one-descriptor leak in this effectively
            // impossible case is preferable to closing a reused descriptor.
            fdReleased = true;
            try {
                if (QuicheBindings.close(wakeFd) != 0) {
                    // Capture errno before any other native call can overwrite
                    // it (the ngtcp2 twin does the same), so fd exhaustion or
                    // EINTR is diagnosable.
                    int errno = QuicheBindings.errno();
                    log.warn(sm.getString(
                            "quicheEndpoint.wakeupFdCloseError",
                            Integer.valueOf(errno)));
                }
            } catch (Throwable t) {
                ExceptionUtils.handleThrowable(t);
                log.warn(sm.getString("quicheEndpoint.wakeupCloseError"), t);
            }
        }
    }


    /*
     * POLLNVAL: the fd is not open. Never delivers a usable event - the
     * caller surfaces it as a wait failure (see await()).
     */
    private boolean invalid(int slot) {
        short revents = pollfds.get(ValueLayout.JAVA_SHORT,
                slot * POLLFD_SIZE + REVENTS_OFFSET);
        return (revents & POLLNVAL) != 0;
    }


    /*
     * Ready for a read pass. POLLERR/POLLHUP are treated as readable on
     * purpose to match the ngtcp2 twin and the OpenSSL delegate's documented
     * intentional divergence, where the poll loop consumes the event and
     * continues. consumeWake() ignores the eventfd read return value, and the
     * socket receive passes treat negative recv results without data, so
     * neither read surfaces the error to the poll loop; persistent error
     * events are reported as ready on every poll and therefore are not bounded
     * by the endpoint's wait timeout or its events &lt; 0 backoff path.
     * POLLNVAL is still surfaced as a wait failure by await() when no
     * descriptor is ready.
     */
    private boolean ready(int slot) {
        short revents = pollfds.get(ValueLayout.JAVA_SHORT,
                slot * POLLFD_SIZE + REVENTS_OFFSET);
        if ((revents & (POLLERR | POLLHUP)) != 0) {
            return true;
        }
        return (revents & POLLIN) != 0;
    }
}
