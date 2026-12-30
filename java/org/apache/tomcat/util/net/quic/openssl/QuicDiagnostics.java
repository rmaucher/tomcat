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

import org.apache.tomcat.util.ExceptionUtils;
import org.apache.tomcat.util.openssl.openssl_h;

/**
 * Low-level diagnostics for the OpenSSL QUIC bindings, kept out of the
 * endpoint so the poll loop and teardown paths are not interleaved with error
 * queue formatting. The helpers here are self-contained: they touch only the
 * OpenSSL error queue, never endpoint state. Payload dumps are deliberately
 * absent: transports log what happened (event, size), not the bytes, so
 * request data cannot leak into the log.
 * <p>
 * Both helpers act on the calling thread's error queue (OpenSSL keeps it per
 * thread), so a dump taken on a thread other than the one that hit the failure
 * renders that other thread's queue, usually {@code "<empty>"}.
 * {@link #dumpErrorQueue()} pops entries as a side effect, so capture or
 * inspect any code that is still needed (for example with
 * {@code ERR_peek_error()}) BEFORE calling it. The dump consumes at most the
 * bounded number of entries and clears any unread entries only when that drain
 * did not complete. {@link #clearErrorQueue()} is for failure paths that only
 * want to discard a handled error; it also empties the queue and is not a way
 * to preserve it.
 */
final class QuicDiagnostics {

    /**
     * Upper bound on how many OpenSSL error-queue entries a single dump reads,
     * so a pathological queue cannot grow the dump without limit.
     */
    private static final int MAX_ERROR_QUEUE_ENTRIES = 16;

    private QuicDiagnostics() {
    }

    /**
     * Swallows ordinary diagnostic failures while preserving fatal failures.
     * {@link StackOverflowError} is treated as recoverable, as in
     * {@link ExceptionUtils#handleThrowable(Throwable)}; all other
     * {@link Error} instances propagate so the caller's fail-closed handling is
     * not bypassed.
     *
     * @param t The caught diagnostic failure
     */
    private static void swallowDiagnosticFailure(Throwable t) {
        ExceptionUtils.handleThrowable(t);
        if (t instanceof Error && !(t instanceof StackOverflowError)) {
            throw (Error) t;
        }
    }


    /**
     * Renders up to {@link #MAX_ERROR_QUEUE_ENTRIES} OpenSSL error-queue entries
     * as a single string. Ordinary diagnostic failures are swallowed, so the
     * result may contain only the entries read before a failure. If the bounded
     * drain did not complete, any unread entries are cleared; a completed drain
     * needs no redundant final {@code ERR_clear_error()} call. This is used on
     * failure paths where a throw from diagnostics would mask the real error.
     * {@code StackOverflowError} is swallowed as recoverable; all other
     * {@code Error} instances propagate.
     *
     * @return The rendered entries, or {@code "<empty>"} when no entry could be
     *         rendered
     */
    static String dumpErrorQueue() {
        StringBuilder sb = new StringBuilder();
        boolean drained = false;
        try (Arena localArena = Arena.ofConfined()) {
            // One reusable buffer for the per-entry reason strings. Arena
            // allocation is zero-initialized and ERR_error_string_n()
            // NUL-terminates each successful result; getString() reads only
            // through the first NUL.
            MemorySegment buf = localArena.allocate(256);
            for (int i = 0; i < MAX_ERROR_QUEUE_ENTRIES; i++) {
                long code;
                try {
                    // ERR_get_error() takes AND removes the OLDEST queued
                    // code. Peeking with ERR_peek_last_error() while removing
                    // with ERR_get_error() logged the newest code once per
                    // queued entry, losing all earlier (often root-cause)
                    // errors.
                    code = QuicBindings.ERR_get_error();
                } catch (Throwable t) {
                    swallowDiagnosticFailure(t);
                    break;
                }
                if (code == 0) {
                    drained = true;
                    break;
                }
                try {
                    QuicBindings.ERR_error_string_n(code, buf, buf.byteSize());
                    sb.append(buf.getString(0)).append(' ');
                } catch (Throwable t) {
                    swallowDiagnosticFailure(t);
                    sb.append("0x").append(Long.toHexString(code)).append(' ');
                }
            }
        } catch (Throwable t) {
            // Ordinary diagnostic failures are ignored; non-recoverable errors propagate
            swallowDiagnosticFailure(t);
        }
        if (!drained) {
            // The bounded loop stopped early or could not read the queue.
            // Clear only in that case; a normal drain already removed every
            // entry and does not need another native call.
            try {
                openssl_h.ERR_clear_error();
            } catch (Throwable t) {
                // Ordinary diagnostic failures are ignored; non-recoverable errors propagate
                swallowDiagnosticFailure(t);
            }
        }
        String out = sb.toString().trim();
        return out.isEmpty() ? "<empty>" : out;
    }


    /**
     * Empties the calling thread's OpenSSL error queue without formatting it.
     * Used on rate-limited failure paths where {@link #dumpErrorQueue()} is not
     * called, so handled entries from repeated failures do not accumulate in
     * the fixed-size ERR ring or remain to be misattributed to a later
     * operation. Any older queued entries are also discarded, so callers that
     * need a code must capture or dump it before calling this method. Ordinary
     * diagnostic failures are swallowed; {@code StackOverflowError} is swallowed
     * as recoverable, while all other {@code Error} instances propagate.
     */
    static void clearErrorQueue() {
        try {
            openssl_h.ERR_clear_error();
        } catch (Throwable t) {
            // Ordinary diagnostic failures are ignored; non-recoverable errors propagate
            swallowDiagnosticFailure(t);
        }
    }
}
