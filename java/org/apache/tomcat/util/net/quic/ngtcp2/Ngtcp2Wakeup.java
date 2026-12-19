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
 * The ngtcp2 endpoint poll loop's blocking wait primitive.
 * <p>
 * ngtcp2 has no blocking poll entry point of its own: the loop must wait
 * until the UDP socket has a datagram, a worker thread queues native work on
 * the endpoint mailbox, or the earliest ngtcp2 timer expires. This class
 * performs that wait with a single {@code poll(2)} over {UDP socket fd,
 * eventfd counter}, with the timer expiry supplied as the poll timeout. Any
 * thread can make the poll loop run immediately by calling {@link #kick()},
 * which is what the mailbox does for every queued poll task.
 * <p>
 * This is a deliberate duplicate of the
 * {@code org.apache.tomcat.util.net.quic.openssl.QuicWakeup} primitive
 * (the OpenSSL original cannot be shared: it lives in an FFM-gated transport
 * package whose platform support binds libc through its own handles, but
 * importing that class would drag the libssl-gated OpenSSL package and its
 * availability probe into the ngtcp2 transport). It keeps the same public
 * surface, but its libc downcalls are served by {@link Ngtcp2Bindings}. (The ngtcp2 transport
 * itself still uses OpenSSL for TLS via {@code ngtcp2_crypto_ossl}; this class
 * just avoids a dependency on the OpenSSL binding's libc handles.)
 * <p>
 * {@link #kick()} may be called from any thread. {@link #await(long)} and
 * {@link #consumeWake()} are called only from the poll thread. {@link #close()}
 * is not called from the poll thread or stopInternal(); it runs only from
 * unbind/re-bind (via releaseBindResources()) and bind-failure cleanup, after
 * the poll loop has stopped or was never started for the generation.
 */
final class Ngtcp2Wakeup {

    private static final Log log = LogFactory.getLog(Ngtcp2Wakeup.class);
    private static final StringManager sm =
            StringManager.getManager(Ngtcp2Endpoint.class);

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
    private static final long REVENTS_OFFSET =
            POLLFD_LAYOUT.byteOffset(PathElement.groupElement("revents"));
    /** The byte offset of the pollfd {@code events} field. */
    private static final long EVENTS_OFFSET =
            POLLFD_LAYOUT.byteOffset(PathElement.groupElement("events"));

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
     * Shared 8-byte scratch holding the constant value written to the eventfd
     * counter by {@link #kick()} (always 1; eventfd wakes on any non-zero
     * write). Concurrent kicks are serialized by this object's monitor. The
     * kernel never writes this segment: {@link #consumeWake()} drains into the
     * dedicated {@link #wakeScratch} segment, so a racing kick can never feed
     * the drained aggregate back into the kernel counter (the hazard both
     * sibling wakeups avoid).
     */
    private final MemorySegment counter;

    /**
     * Dedicated 8-byte read destination for {@link #consumeWake()}. Reading
     * the drained eventfd count into the segment kick() writes from would let
     * a racing kick feed the aggregate back into the kernel counter
     * (compounding inflation); both sibling wakeups use a dedicated scratch
     * for this reason. Poll-thread-only.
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
     * deliberately not retried (see close()): retrying could close a
     * descriptor number the kernel already reused. Guarded by this instance's
     * monitor together with {@link #closed}.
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
    Ngtcp2Wakeup(int socketFd) throws IOException {
        this.arena = Arena.ofShared();
        int fd;
        try {
            fd = Ngtcp2Bindings.eventfd(0,
                    Ngtcp2Bindings.EFD_NONBLOCK | Ngtcp2Bindings.EFD_CLOEXEC);
        } catch (RuntimeException | Error e) {
            // The shared arena was created before the first native call; a
            // binding failure must release it or it leaks on every failed
            // bind attempt.
            arena.close();
            throw e;
        }
        if (fd < 0) {
            // Capture errno before anything else can overwrite it (the
            // arena close below runs native code); the errno-augmented
            // message mirrors the quiche and OpenSSL wakeup twins and makes
            // fd-exhaustion diagnosis possible.
            int errno = Ngtcp2Bindings.errno();
            arena.close();
            throw new IOException(sm.getString(
                    "ngtcp2Endpoint.wakeupCreateErrnoError",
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
        } catch (RuntimeException | Error e) {
            // The wakeup object was never published, so the bind cleanup
            // cannot close the eventfd or the shared arena. Release both
            // before reporting the allocation failure.
            try {
                Ngtcp2Bindings.close(fd);
            } catch (Throwable t) {
                ExceptionUtils.handleThrowable(t);
                if (log.isDebugEnabled()) {
                    log.debug(sm.getString("ngtcp2Endpoint.wakeupCloseError"), t);
                }
            }
            try {
                arena.close();
            } catch (Throwable t) {
                ExceptionUtils.handleThrowable(t);
                if (log.isDebugEnabled()) {
                    log.debug(sm.getString("ngtcp2Endpoint.wakeupCloseError"), t);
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
                long written = Ngtcp2Bindings.write(wakeFd, counter,
                        Long.BYTES);
                if (written < 0) {
                    int err = Ngtcp2Bindings.errno();
                    if (log.isDebugEnabled()) {
                        log.debug(sm.getString(
                                "ngtcp2Endpoint.wakeupKickFailed") +
                                " (write errno=" + err + ")");
                    }
                }
            } catch (Throwable t) {
                // Defensive: the fd should be open while the monitor is held.
                // The kick is deliberately not retried: an eventfd write never
                // blocks or returns EINTR, and any other failure means the
                // wake primitive is unusable. A lost kick only delays queued
                // work to the next bounded poll wait, so retrying would add
                // complexity for no correctness gain. A negative syscall result
                // (errno set) is inspected above and diagnosed at debug.
                ExceptionUtils.handleThrowable(t);
                if (log.isDebugEnabled()) {
                    log.debug(sm.getString("ngtcp2Endpoint.wakeupKickFailed"), t);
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
     *         spin the CPU).
     */
    int await(long timeoutMs) {
        // Best-effort late detection only: the wake primitive is released only
        // after the poll loop has stopped, and this volatile check converts a
        // wait on an already-closed primitive into -1 without touching a
        // released arena. It does not protect against a concurrent close(); a
        // close-after-poll-loop contract violation remains prohibited (the
        // quiche and OpenSSL twins have the same guard).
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
                    // Deadline already gone. Only an EINTR retry may
                    // legitimately come back with an expired deadline; the
                    // initial call (including the timeout-0 non-blocking check)
                    // must still run poll(2) once so already-pending events are
                    // not missed when the thread was descheduled for more than
                    // the rounding window.
                    if (firstIteration) {
                        remainingMs = 0;
                    } else {
                        return 0;
                    }
                }
            }
            firstIteration = false;
            int rc = Ngtcp2Bindings.poll(pollfds, 2, finite ? (int) remainingMs : -1);
            if (rc < 0) {
                // errno_location() returns an unbounded zero-length segment
                // (ADDRESS without a target layout); read through the helper
                // that reinterprets it.
                int err = Ngtcp2Bindings.errno();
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
                    log.debug(sm.getString("ngtcp2Endpoint.wakeupPollError",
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
                    log.debug(sm.getString("ngtcp2Endpoint.wakeupPollFdInvalid",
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
            // Best-effort late detection of an already-closed primitive. This
            // does not protect against a concurrent close(); the
            // close-after-poll-loop contract remains required.
            return;
        }
        try {
            // Drain into the dedicated scratch: the kernel never touches the
            // segment kick() writes from, so a racing kick cannot feed the
            // drained aggregate back into the kernel counter.
            Ngtcp2Bindings.read(wakeFd, wakeScratch, Long.BYTES);
        } catch (Throwable t) {
            ExceptionUtils.handleThrowable(t);
            throw new AssertionError("should not reach here", t);
        }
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
        // Stop kicks first. A failed close(2) is deliberately not retried:
        // Linux may already have released the descriptor when close reports
        // failure (EINTR), and a retry could then close an unrelated
        // descriptor number the kernel reused. Mark the descriptor released
        // and log; the bounded one-descriptor leak in this effectively
        // impossible case is preferable to closing a reused descriptor.
        closed = true;
        if (!fdReleased) {
            fdReleased = true;
            int closeFailure = 0;
            try {
                if (Ngtcp2Bindings.close(wakeFd) != 0) {
                    closeFailure = Ngtcp2Bindings.errno();
                }
            } catch (Throwable t) {
                ExceptionUtils.handleThrowable(t);
                log.warn(sm.getString("ngtcp2Endpoint.wakeupCloseError"), t);
            }
            if (closeFailure != 0) {
                log.warn(sm.getString("ngtcp2Endpoint.wakeupFdCloseError",
                        Integer.valueOf(closeFailure)));
            }
        }
        try {
            arena.close();
        } catch (Throwable t) {
            ExceptionUtils.handleThrowable(t);
            if (log.isDebugEnabled()) {
                log.debug(sm.getString("ngtcp2Endpoint.wakeupCloseError"), t);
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
     * purpose to match the quiche twin and the OpenSSL delegate's documented
     * intentional divergence, where the poll loop consumes the event and
     * continues. consumeWake() ignores the eventfd read return value, and the
     * socket receive pass returns without data on a negative recvmsg result,
     * so neither read surfaces the error to the poll loop; persistent error
     * events behave like ready events and rely on the endpoint's bounded wait
     * and other handling rather than the events &lt; 0 backoff path. POLLNVAL
     * is still surfaced as a wait failure by await() when no descriptor is
     * ready.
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
