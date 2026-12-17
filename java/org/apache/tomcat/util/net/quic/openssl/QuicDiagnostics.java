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
 * {@link #dumpErrorQueue()} pops and clears the queue as a side effect, so
 * capture or inspect any code that is still needed (for example with
 * {@code ERR_peek_error()}) BEFORE calling it. {@link #clearErrorQueue()} is
 * for failure paths that only want to discard a handled error; it also empties
 * the queue and is not a way to preserve it.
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
     * Swallows ordinary diagnostic failures while preserving fatal failures:
     * {@link VirtualMachineError}s and generated-binding {@link Error}s must
     * propagate so the caller's fail-closed handling is not bypassed.
     *
     * @param t The caught diagnostic failure
     */
    private static void swallowDiagnosticFailure(Throwable t) {
        ExceptionUtils.handleThrowable(t);
        if (t instanceof Error e) {
            throw e;
        }
    }


    /**
     * Returns the OpenSSL error queue contents as a single string, then clears
     * the queue. Ordinary diagnostic failures are swallowed (it is used on
     * failure paths where a throw from diagnostics would mask the real error);
     * fatal {@code VirtualMachineError}s and generated-binding {@code Error}s
     * propagate.
     *
     * @return The rendered error queue, or {@code "<empty>"} when the queue is
     *         empty or could not be read
     */
    static String dumpErrorQueue() {
        StringBuilder sb = new StringBuilder();
        try (Arena localArena = Arena.ofConfined()) {
            // One reusable, zero-initialized buffer for the per-entry reason
            // strings; ERR_error_string_n() overwrites it each iteration.
            MemorySegment buf = localArena.allocate(256);
            buf.fill((byte) 0);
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
                    break;
                }
                try {
                    QuicBindings.ERR_error_string_n(code, buf, 256L);
                    sb.append(buf.getString(0)).append(' ');
                } catch (Throwable t) {
                    swallowDiagnosticFailure(t);
                    sb.append("0x").append(Long.toHexString(code)).append(' ');
                }
            }
        } catch (Throwable t) {
            // Ordinary diagnostic failures are ignored; fatal errors propagate
            swallowDiagnosticFailure(t);
        }
        try {
            openssl_h.ERR_clear_error();
        } catch (Throwable t) {
            // Ordinary diagnostic failures are ignored; fatal errors propagate
            swallowDiagnosticFailure(t);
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
     * need a code must capture or dump it before calling this method.
     * Ordinary diagnostic failures are swallowed; fatal {@code VirtualMachineError}s
     * and generated-binding {@code Error}s propagate.
     */
    static void clearErrorQueue() {
        try {
            openssl_h.ERR_clear_error();
        } catch (Throwable t) {
            // Ordinary diagnostic failures are ignored; fatal errors propagate
            swallowDiagnosticFailure(t);
        }
    }
}
