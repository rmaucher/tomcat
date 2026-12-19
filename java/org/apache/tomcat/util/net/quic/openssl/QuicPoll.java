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

import org.apache.tomcat.util.ExceptionUtils;



/**
 * The OpenSSL QUIC polling building blocks: the {@code SSL_POLL_EVENT_*},
 * {@code SSL_STREAM_*} and {@code SSL_ACCEPT_STREAM_*} protocol constants, the
 * static {@code SSL_poll()} driver, the per-thread confined native scratch
 * lifecycle (with its paired {@code releaseThreadScratch()} contract) and the
 * write-state predicates ({@code isWriteStateClosed} /
 * {@code isTerminalWriteState}). The native {@code SSL_POLL_ITEM} /
 * {@code BIO_POLL_DESCRIPTOR} struct layouts themselves are defined by the
 * platform implementation ({@link QuicLinuxPlatformSupport}) and exposed to
 * this driver as offsets/stride through {@link QuicPlatformSupport.Abi}.
 * <p>
 * These are protocol/binding-level building blocks (they sit alongside
 * {@link QuicBindings}, which owns the downcall handles). They are kept out of
 * {@link QuicPollItem}, which is the per-item state wrapper. The C layout of the
 * structs the driver operates on is:
 * <pre>
 * typedef struct bio_poll_descriptor_st {
 *     uint32_t type;           // offset 0, 4 bytes
 *     union {                  // offset 8 (padded), 8 bytes
 *         int fd;
 *         void *custom;
 *         SSL *ssl;
 *         uintptr_t custom_ui; // present in OpenSSL 3.5/master bio.h
 *     } value;
 * } BIO_POLL_DESCRIPTOR;       // total 16 bytes
 *
 * typedef struct ssl_poll_item_st {
 *     BIO_POLL_DESCRIPTOR desc;  // offset 0, 16 bytes
 *     uint64_t events;           // offset 16, 8 bytes
 *     uint64_t revents;          // offset 24, 8 bytes
 * } SSL_POLL_ITEM;               // total 32 bytes
 * </pre>
 * <p>
 * The native layouts and the {@code struct timeval} used by the poll loop come
 * from {@link QuicPlatformSupport.Abi}. The endpoint/availability gate rejects
 * an unavailable platform or unsupported ABI before {@code SSL_poll()} can be
 * invoked, rather than silently passing a mismatched struct.
 */
public final class QuicPoll {

    private QuicPoll() {
        // Utility class - constants, layout, the SSL_poll() driver, the
        // per-thread native scratch lifecycle and the write-state predicates.
    }

    /**
     * Largest positive timeout accepted by
     * {@link #poll(MemorySegment, int, long, long, MemorySegment)}. Larger
     * values are treated as an infinite wait. OpenSSL's {@code OSSL_TIME} is an
     * unsigned 64-bit tick count since the epoch ({@code gettimeofday()} wall
     * clock on non-Windows, ~584-year range), and {@code ossl_time_add()}
     * saturates overflowing deadlines to infinity; the 4e12 ms ceiling
     * ({@code 4e18 ns}) is a conservative finite bound well below overflow for
     * both the unsigned OpenSSL arithmetic and Java's signed {@code long}
     * representation.
     */
    private static final long MAX_TIMEOUT_MS = 4_000_000_000_000L;

    /**
     * BIO_POLL_DESCRIPTOR type value for an SSL object.
     */
    public static final int BIO_POLL_DESCRIPTOR_TYPE_SSL = 2;

    /*
     * SSL_POLL_EVENT constants - values of the SSL_POLL_EVENT_* macros in
     * OpenSSL's ssl.h (not exposed by the generated openssl_h bindings).
     */
    /**
     * Failure: {@code SSL_poll()} failed to poll the item. {@code SSL_poll()}
     * sets it on the failing item and returns 0; items after the first failing
     * item are not processed and therefore report no events ({@code SSL_poll(3)}
     * still initialises all revents before returning). Consumers must evict
     * such items or otherwise neutralise the failure so the flag cannot starve
     * the rest of the poll set. QuicOpenSSLEndpoint evicts failing stream and
     * connection items; it deliberately retains a failing listener item and
     * engages its backoff, because dropping the listener would break the whole
     * endpoint.
     */
    public static final long SSL_POLL_EVENT_F = 1L << 0;
    /**
     * Listener error.
     */
    public static final long SSL_POLL_EVENT_EL = 1L << 1;
    /**
     * Connection close.
     */
    public static final long SSL_POLL_EVENT_EC = 1L << 2;
    /**
     * Connection closed and drained (OpenSSL's "Exception on Conn Drained":
     * the channel has reached the terminated state).
     */
    public static final long SSL_POLL_EVENT_ECD = 1L << 3;
    /**
     * Stream read error.
     */
    public static final long SSL_POLL_EVENT_ER = 1L << 4;
    /**
     * Stream write error.
     */
    public static final long SSL_POLL_EVENT_EW = 1L << 5;
    /**
     * Readable.
     */
    public static final long SSL_POLL_EVENT_R = 1L << 6;
    /**
     * Writable.
     */
    public static final long SSL_POLL_EVENT_W = 1L << 7;
    /**
     * Incoming connection.
     */
    public static final long SSL_POLL_EVENT_IC = 1L << 8;
    /**
     * Incoming bidirectional stream.
     */
    public static final long SSL_POLL_EVENT_ISB = 1L << 9;
    /**
     * Incoming unidirectional stream.
     */
    public static final long SSL_POLL_EVENT_ISU = 1L << 10;
    /**
     * Outgoing bidirectional stream.
     */
    public static final long SSL_POLL_EVENT_OSB = 1L << 11;
    /**
     * Outgoing unidirectional stream.
     */
    public static final long SSL_POLL_EVENT_OSU = 1L << 12;

    /**
     * Flag corresponding to OpenSSL's {@code SSL_POLL_FLAG_NO_HANDLE_EVENTS}.
     * In non-blocking mode {@code SSL_poll()} does not drive the QUIC engine
     * itself (no tick); if a blocking call actually blocks, OpenSSL may still
     * tick despite this flag. The endpoint uses timeout 0 (non-blocking) and
     * ticks explicitly with {@code SSL_handle_events()} so one tick per loop
     * iteration services the whole shared engine instead of one full-engine
     * tick per poll item.
     */
    public static final long SSL_POLL_FLAG_NO_HANDLE_EVENTS = 1L << 0;
    /**
     * Composite mask for read-ready or stream read error.
     */
    public static final long SSL_POLL_EVENT_RE = SSL_POLL_EVENT_R | SSL_POLL_EVENT_ER;
    /**
     * Composite mask for write-ready or stream write error.
     */
    public static final long SSL_POLL_EVENT_WE = SSL_POLL_EVENT_W | SSL_POLL_EVENT_EW;
    /**
     * Composite mask for an incoming bidirectional or unidirectional stream.
     */
    public static final long SSL_POLL_EVENT_IS = SSL_POLL_EVENT_ISB | SSL_POLL_EVENT_ISU;
    /**
     * Composite mask for an outgoing bidirectional or unidirectional stream.
     */
    public static final long SSL_POLL_EVENT_OS = SSL_POLL_EVENT_OSB | SSL_POLL_EVENT_OSU;
    /**
     * Composite mask for listener, connection and stream errors. The separate
     * {@link #SSL_POLL_EVENT_ECD} connection-drained event is intentionally
     * excluded and handled separately. This matches OpenSSL's
     * {@code SSL_POLL_EVENT_E} macro ({@code EL | EC | ER | EW}), verified
     * against openssl-master {@code doc/man3/SSL_poll.pod:57} and
     * {@code include/openssl/ssl.h.in}; the macro intentionally excludes ECD.
     */
    public static final long SSL_POLL_EVENT_E =
            SSL_POLL_EVENT_EL | SSL_POLL_EVENT_EC | SSL_POLL_EVENT_ER | SSL_POLL_EVENT_EW;

    /*
     * SSL_STREAM constants.
     */
    /**
     * Read stream type.
     */
    public static final int SSL_STREAM_TYPE_READ = 1;
    /**
     * Write stream type.
     */
    public static final int SSL_STREAM_TYPE_WRITE = 2;
    /**
     * Bidirectional stream type.
     */
    public static final int SSL_STREAM_TYPE_BIDI = 3;
    /**
     * Unidirectional stream flag.
     */
    public static final long SSL_STREAM_FLAG_UNI = 1L << 0;

    /*
     * SSL_accept_stream() flags (different from SSL_new_stream() flags).
     * OpenSSL ssl.h: SSL_ACCEPT_STREAM_UNI=2, SSL_ACCEPT_STREAM_BIDI=4.
     */
    /**
     * {@code SSL_accept_stream()} flag for accepting unidirectional streams
     * only (OpenSSL 3.6+). An OpenSSL 3.5 library defines only
     * {@code SSL_ACCEPT_STREAM_NO_BLOCK}; it ignores the unknown directional
     * bits and can return a stream of either direction. Call sites must
     * therefore route per-stream handling by the observed
     * {@code SSL_get_stream_type()}, not by the flag they passed.
     */
    public static final long SSL_ACCEPT_STREAM_UNI = 2L;
    /**
     * {@code SSL_accept_stream()} flag for accepting bidirectional streams
     * only (OpenSSL 3.6+).
     */
    public static final long SSL_ACCEPT_STREAM_BIDI = 4L;

    /*
     * SSL_STREAM_STATE_* values from ssl.h. SSL_STREAM_STATE_NONE (0) is
     * returned for non-stream/non-QUIC objects or when the state query fails;
     * it is not one of the values handled by the write-state predicates, so
     * callers must query only live stream SSL objects and treat unexpected
     * NONE as a programming/error condition.
     */
    /**
     * Stream state is OK.
     */
    public static final int SSL_STREAM_STATE_OK = 1;
    /**
     * Stream state is wrong for the requested direction.
     */
    public static final int SSL_STREAM_STATE_WRONG_DIR = 2;
    /**
     * Stream state is finished (the FIN has been sent or received).
     */
    public static final int SSL_STREAM_STATE_FINISHED = 3;
    /**
     * Stream was reset locally.
     */
    public static final int SSL_STREAM_STATE_RESET_LOCAL = 4;
    /**
     * Stream was reset by the peer.
     */
    public static final int SSL_STREAM_STATE_RESET_REMOTE = 5;
    /**
     * The connection the stream belongs to is closed.
     */
    public static final int SSL_STREAM_STATE_CONN_CLOSED = 6;

    /**
     * Whether a stream write state means the write side is closed beyond any
     * recovery: reset (either direction) or the connection went away. A stream
     * in one of these states can never accept further bytes and never becomes
     * writable again.
     *
     * @param writeState A {@code SSL_get_stream_write_state()} value
     *
     * @return {@code true} for RESET_LOCAL, RESET_REMOTE or CONN_CLOSED
     */
    public static boolean isWriteStateClosed(int writeState) {
        return writeState == SSL_STREAM_STATE_RESET_LOCAL ||
                writeState == SSL_STREAM_STATE_RESET_REMOTE ||
                writeState == SSL_STREAM_STATE_CONN_CLOSED ||
                writeState == SSL_STREAM_STATE_WRONG_DIR;
    }

    /**
     * Whether a stream write state is terminal for a write attempt: closed
     * (see {@link #isWriteStateClosed(int)}) or already FINISHED, which also
     * can never accept new bytes. Callers that treat a FINISHED stream
     * differently (for instance a retry that must not report a merely
     * concluded stream as failed) use {@link #isWriteStateClosed(int)}
     * instead.
     *
     * @param writeState A {@code SSL_get_stream_write_state()} value
     *
     * @return {@code true} for FINISHED plus the closed states
     */
    public static boolean isTerminalWriteState(int writeState) {
        return writeState == SSL_STREAM_STATE_FINISHED ||
                isWriteStateClosed(writeState);
    }

    private static final QuicPlatformSupport.Abi ABI =
            QuicPlatformSupport.get().abi();

    static final long DESC_TYPE_OFFSET = ABI.descTypeOffset();
    static final long DESC_VALUE_OFFSET = ABI.descValueOffset();
    static final long EVENTS_OFFSET = ABI.eventsOffset();
    static final long REVENTS_OFFSET = ABI.reventsOffset();

    static final long STRIDE = ABI.sslPollItemStride();

    /**
     * Invokes {@code SSL_poll()} on the given array of poll items.
     *
     * @param nativeArray The native array of SSL_POLL_ITEM structs
     * @param count       The number of items
     * @param timeoutMs   Timeout in milliseconds (0 = non-blocking, any
     *                    negative value = infinite). Values above
     *                    {@link #MAX_TIMEOUT_MS} are also treated as infinite:
     *                    OpenSSL's unsigned 64-bit nanosecond {@code OSSL_TIME}
     *                    saturates rather than wrapping, but the ceiling keeps
     *                    the timeout safely finite in both unsigned and signed
     *                    64-bit arithmetic.
     * @param flags       {@code SSL_POLL_*} flags, 0 or
     *                    {@link #SSL_POLL_FLAG_NO_HANDLE_EVENTS}
     * @param resultCount Output parameter for number of items with events
     *
     * @throws IllegalArgumentException if {@code count < 0}, {@code nativeArray}
     *         is null/NULL while {@code count > 0}, {@code nativeArray} is
     *         smaller than {@code count * STRIDE}, or {@code resultCount} is
     *         null/NULL or smaller than 8 bytes
     *
     * @implNote A non-negative timeout uses the calling thread's confined
     *           scratch arena (timeval); callers that terminate the thread
     *           must invoke the public {@link #releaseThreadScratch()} (or keep
     *           the thread long-lived and release it at loop shutdown).
     *
     * @return Per {@code SSL_poll(3)} (added in OpenSSL 3.3; blocking mode
     *         and EL/IC events require OpenSSL 3.5+): return 1 with
     *         {@code resultCount == 0} means timeout; return 1 with
     *         {@code resultCount != 0} means events are available; return 0
     *         with {@code resultCount != 0} means at least one item has
     *         {@link #SSL_POLL_EVENT_F} (poll failure); return 0 with
     *         {@code resultCount == 0} indicates a basic usage error. There
     *         is no documented -1 return.
     */
    public static int poll(MemorySegment nativeArray, int count, long timeoutMs,
            long flags, MemorySegment resultCount) {
        // A negative count is sign-extended into SSL_poll()'s size_t
        // num_items, making the native readout loop walk far beyond the
        // array; a NULL array with a positive count is dereferenced natively.
        // The only production caller always passes a valid count and array,
        // but validate the public entry point so a future caller cannot turn
        // a mistake into a native out-of-bounds read.
        if (count < 0) {
            throw new IllegalArgumentException(
                    "count must be >= 0: " + count);
        }
        if (nativeArray == null) {
            if (count > 0) {
                throw new IllegalArgumentException(
                        "nativeArray must not be NULL when count > 0");
            }
            // Native SSL_poll() never dereferences items when num_items == 0;
            // Java null is not a valid FFM MemorySegment carrier, so normalize
            // it to the native NULL pointer for the zero-item case.
            nativeArray = MemorySegment.NULL;
        }
        if (count > 0 && nativeArray.equals(MemorySegment.NULL)) {
            throw new IllegalArgumentException(
                    "nativeArray must not be NULL when count > 0");
        }
        if (count > 0 && nativeArray.byteSize() < (long) count * STRIDE) {
            // SSL_poll() writes count structs through the pointer; a segment
            // shorter than count * stride would let the native side run past
            // the Java-owned allocation.
            throw new IllegalArgumentException(
                    "nativeArray holds " + nativeArray.byteSize() +
                            " bytes, less than " + count + " * " + STRIDE);
        }
        if (resultCount == null || resultCount.equals(MemorySegment.NULL) ||
                resultCount.byteSize() < Long.BYTES) {
            throw new IllegalArgumentException(
                    "resultCount must be a non-NULL, 8-byte segment");
        }
        MemorySegment timeoutPtr;
        if (timeoutMs < 0 || timeoutMs > MAX_TIMEOUT_MS) {
            // Infinite timeout. Positive values above the conservative ceiling
            // are treated as infinite; see MAX_TIMEOUT_MS for the unsigned
            // OSSL_TIME ticks-since-epoch saturation semantics. The current
            // sole caller passes 0, which takes the native immediate-readout
            // path.
            timeoutPtr = MemorySegment.NULL;
        } else {
            // The poll loop calls this once per iteration; keep the confined
            // arena and timeval on the calling thread instead of allocating
            // them on every tick. SSL_poll() copies the timeval before it
            // returns, so reuse is safe.
            PollScratch scratch = getPollScratch();
            long secs = timeoutMs / 1000;
            long usecs = (timeoutMs % 1000) * 1000;
            ABI.writeTimeval(scratch.timeval, secs, usecs);
            timeoutPtr = scratch.timeval;
        }
        return QuicBindings.SSL_poll(
                nativeArray,
                (long) count,
                STRIDE,
                timeoutPtr,
                flags,
                resultCount);
    }

    /**
     * Per-thread reusable native scratch for the timeval argument of
     * {@code SSL_poll()} and the stream write-buffer statistic. Confined to
     * the thread that created it; for the timeval this is the poll thread,
     * while the write-buffer-stat scratch can additionally be created on the
     * stop/start and post-stop worker paths.
     */
    private static final ThreadLocal<PollScratch> POLL_SCRATCH = new ThreadLocal<>();

    private static final class PollScratch {
        private final Arena arena;
        private final MemorySegment timeval;
        final MemorySegment value;

        private PollScratch() {
            Arena created = Arena.ofConfined();
            try {
                timeval = created.allocate(ABI.timeval());
                value = created.allocate(ValueLayout.JAVA_LONG);
            } catch (RuntimeException | Error e) {
                // The arena was already created; close it so a failed second
                // allocation does not leak confined memory.
                created.close();
                throw e;
            }
            arena = created;
        }
    }


    /**
     * Returns the calling thread's reusable 8-byte native scratch, used for
     * single {@code uint64_t} out-parameters such as the
     * {@code SSL_get_value_uint()} value buffer of the stream write-buffer
     * statistics. Reusing it avoids allocating a confined arena on every call
     * from the per-stream drain loop. The segment is confined to the calling
     * thread. A thread that uses it without calling
     * {@link #releaseThreadScratch()} keeps its confined arena allocated for
     * the lifetime of the process: confined-arena memory is reclaimed only by
     * {@code close()}, never by garbage collection or thread termination.
     *
     * @return The calling thread's 8-byte scratch segment
     */
    static MemorySegment getValueScratch() {
        return getPollScratch().value;
    }


    /**
     * Returns the calling thread's scratch, creating it on first use.
     *
     * @return The calling thread's scratch
     */
    private static PollScratch getPollScratch() {
        PollScratch scratch = POLL_SCRATCH.get();
        if (scratch == null) {
            scratch = new PollScratch();
            POLL_SCRATCH.set(scratch);
        }
        return scratch;
    }


    /**
     * Releases the calling thread's reusable {@code SSL_poll()} timeval
     * scratch and removes its ThreadLocal entry. Must be called from the
     * thread that owns the confined arena, at the end of the poll-loop or
     * off-poll drain lifetime: otherwise the thread's arena stays allocated
     * for the remainder of the process lifetime, because confined-arena
     * memory is never reclaimed by garbage collection.
     */
    public static void releaseThreadScratch() {
        PollScratch scratch = POLL_SCRATCH.get();
        if (scratch == null) {
            return;
        }
        POLL_SCRATCH.remove();
        try {
            scratch.arena.close();
        } catch (Throwable t) {
            // Best-effort cleanup at thread exit; the arena is confined to
            // this thread and is not used after this call. VM errors are
            // still propagated, matching the package's cleanup convention.
            ExceptionUtils.handleThrowable(t);
        }
    }


    /**
     * Returns the aligned stride for an array of SSL_POLL_ITEM structs.
     *
     * @return The stride in bytes
     */
    public static long stride() {
        return STRIDE;
    }


    /**
     * Returns the byte offset of the revents field within the SSL_POLL_ITEM struct.
     * Used by {@link QuicPollSet} to sync revents from the native array.
     *
     * @return The revents field offset
     */
    public static long getReventsOffset() {
        return REVENTS_OFFSET;
    }
}
