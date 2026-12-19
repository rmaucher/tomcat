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

import java.io.IOException;

import org.apache.juli.logging.Log;
import org.apache.juli.logging.LogFactory;
import org.apache.tomcat.util.ExceptionUtils;
import org.apache.tomcat.util.res.StringManager;


/**
 * The endpoint poll loop's blocking wait primitive.
 * <p>
 * {@code SSL_poll()} has no external wake hook, so the poll loop waits on the
 * UDP socket and a platform wake object together, then drives
 * {@code SSL_poll()} in non-blocking mode. This class preserves the endpoint's
 * existing {@code kick()}/{@code await()}/{@code consumeWake()}/{@code close()}
 * surface; the platform implementation owns the native wake primitive,
 * {@code poll} call and error handling.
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
            StringManager.getManager(QuicOpenSSLEndpoint.class);

    /** The kick wake object became readable. */
    static final int EVENT_WAKE = QuicPlatformSupport.Wakeup.EVENT_WAKE;
    /** The UDP socket became readable (a QUIC packet may be pending). */
    static final int EVENT_SOCK = QuicPlatformSupport.Wakeup.EVENT_SOCK;

    private final QuicPlatformSupport.Wakeup delegate;

    /**
     * Set before the delegate is released as a best-effort late-detection
     * flag: an {@link #await(long)} or {@link #consumeWake()} that observes it
     * avoids touching a descriptor the kernel may already have reused. It does
     * not serialize against a concurrent {@link #close()}; concurrent close is
     * prohibited by the stopped-poll-loop-before-close lifecycle contract.
     */
    private volatile boolean closed;


    /**
     * Creates the wake primitive for the given UDP socket.
     *
     * @param socket The endpoint's UDP socket handle
     *
     * @throws IOException If the platform wake object cannot be created;
     *         platform-internal unchecked failures (for example a missing libc
     *         symbol) propagate unwrapped. The missing-symbol case is
     *         unreachable in production because construction runs behind the
     *         QUIC platform availability gate; allocation failure and a custom
     *         {@code platformClass} can still throw unchecked. For non-fatal
     *         bind failures {@code AbstractEndpoint.bindWithCleanup()} invokes
     *         {@code unbind()}; fatal {@code VirtualMachineError}s are rethrown
     *         by {@code ExceptionUtils.handleThrowable()} before {@code unbind()},
     *         so bind cleanup is not attempted on that path.
     */
    QuicWakeup(QuicPlatformSupport.SocketHandle socket) throws IOException {
        try {
            delegate = QuicPlatformSupport.get().createWakeup(socket);
        } catch (QuicPlatformSupport.QuicPlatformException e) {
            throw new IOException(sm.getString("quicEndpoint.wakeupCreateError"), e);
        }
    }


    /**
     * Signals the poll loop that mailbox work has been queued. Safe to call
     * from any thread, including after {@link #close()}: the platform wake
     * implementation makes the closed check and the kick atomic against close.
     */
    void kick() {
        if (closed) {
            // The mailbox tolerates a lost kick; do not touch the released
            // wake primitive.
            return;
        }
        try {
            delegate.kick();
        } catch (Throwable t) {
            // Non-fatal wake failures are contained here (the mailbox tolerates
            // a lost kick); fatal VirtualMachineErrors propagate via
            // ExceptionUtils.handleThrowable() as documented by
            // QuicNativeMailbox.submitPollTask().
            ExceptionUtils.handleThrowable(t);
            if (log.isDebugEnabled()) {
                log.debug(sm.getString("quicEndpoint.wakeupKickFailed"), t);
            }
        }
    }


    /**
     * Waits for the UDP socket to become readable, for a {@link #kick()}, or
     * for the timeout to expire.
     *
     * @param timeoutMs Maximum time to wait; {@code 0} returns immediately and
     *                  a negative value waits without a deadline
     *
     * @return A bitmask of {@link #EVENT_WAKE} and {@link #EVENT_SOCK};
     *         {@code 0} means the wait timed out, a negative value means the
     *         wait failed. The OpenSSL transport deliberately reports
     *         POLLERR/POLLHUP/POLLNVAL as a failure only when nothing readable
     *         was reported (the endpoint treats the negative result as a
     *         backoff), while the ngtcp2 and quiche twins treat
     *         POLLERR/POLLHUP as readable and report POLLNVAL as a wait
     *         failure only when no other descriptor is ready (see the
     *         divergence comment in
     *         {@code QuicLinuxPlatformSupport.LinuxWakeup.await()}). The
     *         behaviour lives in that delegate; this class contains no
     *         poll-event logic.
     */
    int await(long timeoutMs) {
        if (closed) {
            // Best-effort late detection of an already-closed primitive: report
            // a wait failure without touching the released delegate. This does
            // not protect against a concurrent close(), nor does this method
            // hold a monitor across poll(2) (which would block kick()/close()
            // for the wait duration); the lifecycle contract requires close
            // only after the poll loop has stopped.
            return -1;
        }
        return delegate.await(timeoutMs);
    }


    /**
     * Drains the wake object. Called by the poll loop at the top of every
     * iteration, before the mailbox is drained, so a kick queued while the
     * drain runs still leaves the wake object set and the next
     * {@link #await(long)} returns immediately.
     */
    void consumeWake() {
        if (closed) {
            // Best-effort late detection; concurrent close() remains prohibited
            // by the stopped-poll-loop-before-close lifecycle contract.
            return;
        }
        delegate.consume();
    }


    /**
     * Releases the platform wake object and its native scratch memory. Must be
     * called only once the poll loop has stopped.
     * <p>
     * Stops kicks immediately and forwards to the delegate. The delegate is
     * idempotent once the eventfd has been released. A failed
     * {@code close(2)} is logged, not retried: the descriptor may already
     * have been released and a retry could close a reused fd.
     */
    void close() {
        closed = true;
        delegate.close();
    }
}
