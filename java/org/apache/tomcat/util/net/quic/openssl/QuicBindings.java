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
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.util.LinkedHashSet;
import java.util.Set;

import org.apache.juli.logging.Log;
import org.apache.juli.logging.LogFactory;
import org.apache.tomcat.util.ExceptionUtils;
import org.apache.tomcat.util.openssl.openssl_h;
import org.apache.tomcat.util.res.StringManager;


/**
 * FFM bindings for OpenSSL QUIC functions.
 * <p>
 * This class provides downcall handles for the QUIC-specific OpenSSL functions
 * needed by {@code QuicOpenSSLEndpoint}. Operating-system-specific socket and
 * wake-up access (including libc errno/strerror) is owned by
 * {@link QuicPlatformSupport}; the OpenSSL error queue ({@code ERR_*}) and the
 * {@code BIO_ADDR_*} peer-address accessors are bound here. The endpoint is
 * available only when both the platform implementation and these OpenSSL
 * symbols are usable. All bindings follow the same pattern as the existing
 * bindings in {@code openssl_h}. Some symbols also exist in the generated
 * {@code openssl_h} bindings; the local handles are retained as compatibility
 * copies (some are ABI-sensitive) and must stay consistent with the generated
 * definitions when either side is regenerated.
 * <p>
 * The list below is a non-exhaustive overview of the main groups of functions
 * bound here; the individual fields are the authoritative list. OpenSSL manages
 * QUIC I/O internally, so the bindings cover the endpoint's native surface plus
 * compatibility definitions retained for callers/tests. The required symbols
 * are probed by the {@code QUIC_AVAILABLE} check; optional extension symbols
 * (currently {@code SSL_get_quic_ready_channels()}) are bound through
 * {@code createOptionalHandle()} and deliberately do not gate availability:
 * <ul>
 * <li>{@code OSSL_QUIC_server_method()}</li>
 * <li>{@code SSL_new_listener()}, {@code SSL_listen()}, {@code SSL_accept_connection()}</li>
 * <li>{@code SSL_new_stream()}, {@code SSL_accept_stream()},
 *     {@code SSL_get_accept_stream_queue_len()}</li>
 * <li>{@code SSL_read_ex()}, {@code SSL_write_ex2()} (the endpoint's write
 *     path), {@code SSL_get_error()}</li>
 * <li>{@code SSL_poll()}, {@code SSL_handle_events()},
 *     {@code SSL_get_event_timeout()} (the poll loop's wait cap),
 *     {@code SSL_shutdown_ex()}</li>
 * <li>{@code SSL_set_blocking_mode()}, {@code SSL_set_fd()} (OpenSSL creates and
 *     manages the datagram BIO internally),
 *     {@code SSL_set_default_stream_mode()}, {@code SSL_set_incoming_stream_policy()}</li>
 * <li>{@code SSL_get_stream_id()}, {@code SSL_get_stream_type()},
 *     {@code SSL_stream_conclude()}, {@code SSL_stream_reset()},
 *     {@code SSL_get_stream_read_state()}, {@code SSL_get_stream_write_state()}</li>
 * <li>{@code SSL_get_value_uint()}, {@code SSL_set_value_uint()}
 *     (including the stream write buffer statistics
 *     {@code SSL_VALUE_STREAM_WRITE_BUF_SIZE / _USED / _AVAIL}),
 *     {@code SSL_get_peer_addr()} (with the {@code BIO_ADDR_family()} /
 *     {@code BIO_ADDR_rawaddress()} / {@code BIO_ADDR_rawport()} accessors)</li>
 * <li>{@code SSL_get_servername()}, {@code SSL_get0_alpn_selected()},
 *     {@code SSL_is_init_finished()}, {@code SSL_CTX_set_num_tickets()},
 *     {@code SSL_use_certificate()}, {@code SSL_use_PrivateKey()}</li>
 * <li>{@code SSL_ctrl()}, {@code SSL_CTX_callback_ctrl()}
 *     (used for the SNI callback and chain certificate management, which are
 *     macros in OpenSSL 4.0)</li>
 * <li>C libc helpers are intentionally not bound here; socket and wake-up
 *     operations (including libc errno/strerror) are owned by
 *     {@link QuicPlatformSupport}, while the OpenSSL error queue and
 *     {@code BIO_ADDR_*} accessors are bound in this class</li>
 * </ul>
 */
public class QuicBindings {

    private static final Log log = LogFactory.getLog(QuicBindings.class);
    private static final StringManager sm =
            StringManager.getManager(QuicBindings.class);

    private QuicBindings() {
        // Utility class - should not be instantiated
    }

    // -------------------------------------------------- QUIC availability check

    /**
     * Checks if QUIC support is available in the linked OpenSSL library.
     * The answer is computed (at the end of this class's static
     * initialisation, below) from the symbol failures recorded while the
     * downcall handles were being created: every required symbol declared in
     * this class is probed by the very call that binds it, so the availability
     * check and this class's required-symbol set cannot drift apart. Optional
     * extension symbols bound by {@code createOptionalHandle()} are excluded
     * from this verdict and must be checked individually. A partially-complete
     * library is rejected at startup instead of leaving individual required
     * handles null and degrading specific features silently.
     * <p>
     * This verdict covers only the symbols bound by this class. The endpoint
     * also calls symbols from the generated {@code openssl_h} bindings (for
     * example {@code SSL_get0_alpn_selected}, {@code SSL_get_current_cipher},
     * {@code SSL_get_session}, {@code SSL_get_version},
     * {@code SSL_CTX_set_ciphersuites}, {@code i2d_X509} and
     * {@code CRYPTO_free}) and the direct {@code SSL_CTX_set_alpn_select_cb}
     * lookup. Those are resolved separately and can still fail on first use
     * even when {@code QUIC_AVAILABLE} is true; they are not part of this
     * probe.
     * <p>
     * {@code QUIC_AVAILABLE} is also {@code false} when the selected
     * {@link QuicPlatformSupport} implementation is unavailable or its ABI is
     * unsupported, even when every OpenSSL symbol binds.
     * <p>
     * If the generated {@code openssl_h} bindings cannot initialise at all
     * (for example when {@code libssl} cannot be loaded), this class's static
     * initialisation can fail before this field is assigned. Callers that need
     * a non-throwing capability probe must use
     * {@link QuicOpenSSLEndpoint#isAvailable()} (or guard the access with a
     * {@code LinkageError} catch); reading this field directly may throw
     * {@code ExceptionInInitializerError}/{@code NoClassDefFoundError}.
     */
    public static final boolean QUIC_AVAILABLE;

    /**
     * Required OpenSSL symbols that were not found in the linked library
     * during static initialisation, populated by {@code createHandle()}.
     * Symbols that were found but could not be bound are recorded separately
     * in {@link #FAILED_OPENSSL_BINDINGS}. Empty means every required symbol
     * was resolved. Optional symbols bound by {@code createOptionalHandle()}
     * are not recorded here.
     */
    private static final Set<String> MISSING_OPENSSL_SYMBOLS = new LinkedHashSet<>();

    /**
     * Required OpenSSL symbols that were found in the linked library but whose
     * downcall descriptor could not be bound. Kept separate from
     * {@link #MISSING_OPENSSL_SYMBOLS} so a binding/layout error is not
     * reported as a missing library symbol.
     */
    private static final Set<String> FAILED_OPENSSL_BINDINGS = new LinkedHashSet<>();

    /**
     * The ABI used for the OpenSSL downcall descriptors. On Linux LP64 this is
     * the same C {@code long}/{@code size_t} width as the generated bindings.
     */
    private static final QuicPlatformSupport.Abi ABI =
            QuicPlatformSupport.get().abi();

    // -------------------------------------------------- QUIC Server Method

    /**
     * {@code const SSL_METHOD *OSSL_QUIC_server_method()}
     */
    public static final MethodHandle OSSL_QUIC_server_method$handle =
            createHandle("OSSL_QUIC_server_method",
                    FunctionDescriptor.of(openssl_h.C_POINTER));

    /**
     * {@code const SSL_METHOD *OSSL_QUIC_server_method()}
     *
     * @return The QUIC server method to configure the server context with
     */
    public static MemorySegment OSSL_QUIC_server_method() {
        try {
            return (MemorySegment) OSSL_QUIC_server_method$handle.invokeExact();
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    // -------------------------------------------------- Listener

    /**
     * {@code SSL *SSL_new_listener(SSL_CTX *ctx, uint64_t flags)}
     */
    public static final MethodHandle SSL_new_listener$handle =
            createHandle("SSL_new_listener",
                    FunctionDescriptor.of(openssl_h.C_POINTER, openssl_h.C_POINTER, ValueLayout.JAVA_LONG));

    /**
     * {@code SSL *SSL_new_listener(SSL_CTX *ctx, uint64_t flags)}
     *
     * @param ctx   The SSL context configured for QUIC
     * @param flags OpenSSL {@code SSL_LISTENER_FLAG_*} values. The endpoint
     *              passes {@code 0}, which keeps OpenSSL's default address
     *              validation enabled; {@code SSL_LISTENER_FLAG_NO_VALIDATE}
     *              (OpenSSL 3.5+) would disable it
     * @return The new listener object, or {@code NULL} on failure
     */
    public static MemorySegment SSL_new_listener(MemorySegment ctx, long flags) {
        try {
            return (MemorySegment) SSL_new_listener$handle.invokeExact(ctx, flags);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code int SSL_listen(SSL *ssl)}
     */
    public static final MethodHandle SSL_listen$handle =
            createHandle("SSL_listen",
                    FunctionDescriptor.of(openssl_h.C_INT, openssl_h.C_POINTER));

    /**
     * {@code int SSL_listen(SSL *ssl)}
     *
     * @param ssl The listener SSL object
     * @return One on success or zero on failure
     */
    public static int SSL_listen(MemorySegment ssl) {
        try {
            return (int) SSL_listen$handle.invokeExact(ssl);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    // -------------------------------------------------- Connection

    /**
     * {@code SSL *SSL_accept_connection(SSL *listener, uint64_t flags)}
     */
    public static final MethodHandle SSL_accept_connection$handle =
            createHandle("SSL_accept_connection",
                    FunctionDescriptor.of(openssl_h.C_POINTER, openssl_h.C_POINTER, ValueLayout.JAVA_LONG));

    /**
     * {@code SSL *SSL_accept_connection(SSL *listener, uint64_t flags)}
     *
     * @param listener The listener SSL object
     * @param flags    OpenSSL {@code SSL_ACCEPT_CONNECTION_*} values; the
     *                 endpoint passes {@code 0}. OpenSSL 3.5+ defines
     *                 {@code SSL_ACCEPT_CONNECTION_NO_BLOCK} for the non-blocking
     *                 accept case
     * @return The SSL object for the incoming connection, or {@code NULL} if none is pending
     */
    public static MemorySegment SSL_accept_connection(MemorySegment listener, long flags) {
        try {
            return (MemorySegment) SSL_accept_connection$handle.invokeExact(listener, flags);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    // -------------------------------------------------- Streams

    /**
     * {@code SSL *SSL_new_stream(SSL *conn, uint64_t flags)}
     */
    public static final MethodHandle SSL_new_stream$handle =
            createHandle("SSL_new_stream",
                    FunctionDescriptor.of(openssl_h.C_POINTER, openssl_h.C_POINTER, ValueLayout.JAVA_LONG));

    /**
     * {@code SSL *SSL_new_stream(SSL *conn, uint64_t flags)}
     *
     * @param conn  The SSL object for the QUIC connection
     * @param flags The stream type flags (bidirectional or unidirectional)
     * @return The SSL object for the new stream, or {@code NULL} on failure
     */
    public static MemorySegment SSL_new_stream(MemorySegment conn, long flags) {
        try {
            return (MemorySegment) SSL_new_stream$handle.invokeExact(conn, flags);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code SSL *SSL_accept_stream(SSL *conn, uint64_t flags)}
     */
    public static final MethodHandle SSL_accept_stream$handle =
            createHandle("SSL_accept_stream",
                    FunctionDescriptor.of(openssl_h.C_POINTER, openssl_h.C_POINTER, ValueLayout.JAVA_LONG));

    /**
     * {@code SSL *SSL_accept_stream(SSL *conn, uint64_t flags)}
     *
     * @param conn  The SSL object for the QUIC connection
     * @param flags Accepted stream-type filter (OpenSSL {@code
     *              SSL_ACCEPT_STREAM_*}): {@link QuicPoll#SSL_ACCEPT_STREAM_UNI}
     *              accepts only unidirectional streams, {@link
     *              QuicPoll#SSL_ACCEPT_STREAM_BIDI} only bidirectional ones,
     *              {@code 0} accepts whichever is pending next. ({@code
     *              SSL_ACCEPT_STREAM_NO_BLOCK} is not used here.) The
     *              directional flags were added in OpenSSL 3.6: an OpenSSL 3.5
     *              library ignores the unknown directional bits and can return
     *              a stream of either direction; callers must route by the
     *              observed {@code SSL_get_stream_type()} (which this package
     *              does).
     * @return The SSL object for the accepted stream, or {@code NULL} if none is pending
     */
    public static MemorySegment SSL_accept_stream(MemorySegment conn, long flags) {
        try {
            return (MemorySegment) SSL_accept_stream$handle.invokeExact(conn, flags);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code size_t SSL_get_accept_stream_queue_len(SSL *s)}
     * Returns the number of peer-initiated streams currently waiting in the
     * connection's accept queue. Used by the transport stream-limit
     * reconciliation so it only defers when the queue is actually non-empty.
     */
    public static final MethodHandle SSL_get_accept_stream_queue_len$handle =
            createHandle("SSL_get_accept_stream_queue_len",
                    FunctionDescriptor.of(ABI.sizeT(), openssl_h.C_POINTER));

    /**
     * {@code size_t SSL_get_accept_stream_queue_len(SSL *s)}
     *
     * @param ssl The QUIC connection SSL object
     * @return The number of streams queued for acceptance
     */
    public static long SSL_get_accept_stream_queue_len(MemorySegment ssl) {
        try {
            return (long) SSL_get_accept_stream_queue_len$handle.invokeExact(ssl);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code uint64_t SSL_get_stream_id(SSL *s)}
     */
    public static final MethodHandle SSL_get_stream_id$handle =
            createHandle("SSL_get_stream_id",
                    FunctionDescriptor.of(ValueLayout.JAVA_LONG, openssl_h.C_POINTER));

    /**
     * {@code uint64_t SSL_get_stream_id(SSL *s)}
     *
     * @param s The stream SSL object
     * @return The stream identifier
     */
    public static long SSL_get_stream_id(MemorySegment s) {
        try {
            return (long) SSL_get_stream_id$handle.invokeExact(s);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code int SSL_get_stream_type(SSL *s)}
     */
    public static final MethodHandle SSL_get_stream_type$handle =
            createHandle("SSL_get_stream_type",
                    FunctionDescriptor.of(openssl_h.C_INT, openssl_h.C_POINTER));

    /**
     * {@code int SSL_get_stream_type(SSL *s)}
     *
     * @param s The stream SSL object
     * @return The stream type constant
     */
    public static int SSL_get_stream_type(MemorySegment s) {
        try {
            return (int) SSL_get_stream_type$handle.invokeExact(s);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code int SSL_get_stream_read_state(SSL *ssl)}
     */
    public static final MethodHandle SSL_get_stream_read_state$handle =
            createHandle("SSL_get_stream_read_state",
                    FunctionDescriptor.of(openssl_h.C_INT, openssl_h.C_POINTER));

    /**
     * {@code int SSL_get_stream_read_state(SSL *ssl)}
     *
     * @param ssl The stream SSL object
     * @return The read state of the stream
     */
    public static int SSL_get_stream_read_state(MemorySegment ssl) {
        try {
            return (int) SSL_get_stream_read_state$handle.invokeExact(ssl);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code int SSL_get_stream_write_state(SSL *ssl)}
     */
    public static final MethodHandle SSL_get_stream_write_state$handle =
            createHandle("SSL_get_stream_write_state",
                    FunctionDescriptor.of(openssl_h.C_INT, openssl_h.C_POINTER));

    /**
     * {@code int SSL_get_stream_write_state(SSL *ssl)}
     *
     * @param ssl The stream SSL object
     * @return The write state of the stream
     */
    public static int SSL_get_stream_write_state(MemorySegment ssl) {
        try {
            return (int) SSL_get_stream_write_state$handle.invokeExact(ssl);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code int SSL_stream_conclude(SSL *ssl, uint64_t flags)}
     */
    public static final MethodHandle SSL_stream_conclude$handle =
            createHandle("SSL_stream_conclude",
                    FunctionDescriptor.of(openssl_h.C_INT, openssl_h.C_POINTER, ValueLayout.JAVA_LONG));

    /**
     * {@code int SSL_stream_conclude(SSL *ssl, uint64_t flags)}
     *
     * @param ssl   The stream SSL object
     * @param flags Reserved for future use; must be {@code 0}
     * @return One on success or zero on failure
     */
    public static int SSL_stream_conclude(MemorySegment ssl, long flags) {
        try {
            return (int) SSL_stream_conclude$handle.invokeExact(ssl, flags);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code int SSL_stream_reset(SSL *ssl, const SSL_STREAM_RESET_ARGS *args,
     * size_t args_len)}
     * Resets a QUIC stream with an error code.
     * The args parameter is the SSL_STREAM_RESET_ARGS structure: an 8-byte
     * native-endian {@code uint64_t} application error code, with
     * {@code args_len = 8}.
     */
    public static final MethodHandle SSL_stream_reset$handle =
            createHandle("SSL_stream_reset",
                    FunctionDescriptor.of(openssl_h.C_INT, openssl_h.C_POINTER,
                            openssl_h.C_POINTER, ABI.sizeT()));

    /**
     * {@code int SSL_stream_reset(SSL *ssl, const SSL_STREAM_RESET_ARGS *args,
     * size_t args_len)}
     *
     * @param ssl     The stream SSL object
     * @param args    Pointer to the reset arguments structure, or {@code NULL}
     * @param argsLen The size of the structure referenced by {@code args}
     * @return One on success or zero on failure
     */
    public static int SSL_stream_reset(MemorySegment ssl, MemorySegment args, long argsLen) {
        try {
            return (int) SSL_stream_reset$handle.invokeExact(ssl, args, argsLen);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code int SSL_set_incoming_stream_policy(SSL *s, int policy, uint64_t aec)}
     * Sets the policy for incoming streams.
     * Policy values: 0 = AUTO (default), 1 = ACCEPT, 2 = REJECT
     * The aec (additional error code) parameter is used when policy is REJECT.
     */
    public static final MethodHandle SSL_set_incoming_stream_policy$handle =
            createHandle("SSL_set_incoming_stream_policy",
                    FunctionDescriptor.of(openssl_h.C_INT, openssl_h.C_POINTER, openssl_h.C_INT, ValueLayout.JAVA_LONG));

    /**
     * {@code int SSL_set_incoming_stream_policy(SSL *s, int policy, uint64_t aec)}
     *
     * @param s      The connection SSL object
     * @param policy The policy to apply to peer-initiated streams
     * @param aec    The application error code to close the connection with if a stream is rejected
     * @return One on success or zero on failure
     */
    public static int SSL_set_incoming_stream_policy(MemorySegment s, int policy, long aec) {
        try {
            return (int) SSL_set_incoming_stream_policy$handle.invokeExact(s, policy, aec);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    // Incoming stream policy constants
    /** Incoming stream policy: accept every incoming stream. */
    public static final int SSL_INCOMING_STREAM_POLICY_ACCEPT = 1;

    /**
     * {@code int SSL_handle_events(SSL *s)}
     * Advances QUIC timer/network/state-machine processing. OpenSSL's
     * {@code SSL_poll()} handles events internally unless
     * {@code SSL_POLL_FLAG_NO_HANDLE_EVENTS} is supplied; call this explicitly
     * when polling uses that flag or when a separate flush tick is needed.
     * Returns 1 on success, 0 on error.
     */
    public static final MethodHandle SSL_handle_events$handle =
            createHandle("SSL_handle_events",
                    FunctionDescriptor.of(openssl_h.C_INT, openssl_h.C_POINTER));

    /**
     * {@code int SSL_handle_events(SSL *s)}
     *
     * @param s The SSL object to process
     * @return One on success or zero on failure
     */
    public static int SSL_handle_events(MemorySegment s) {
        try {
            return (int) SSL_handle_events$handle.invokeExact(s);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    // -------------------------------------------------- I/O

    /**
     * {@code int SSL_read_ex(SSL *s, void *buf, size_t num, size_t *readbytes)}
     */
    public static final MethodHandle SSL_read_ex$handle =
            createHandle("SSL_read_ex",
                    FunctionDescriptor.of(openssl_h.C_INT, openssl_h.C_POINTER,
                            openssl_h.C_POINTER, ABI.sizeT(), openssl_h.C_POINTER));

    /**
     * {@code int SSL_read_ex(SSL *s, void *buf, size_t num, size_t *readbytes)}
     *
     * @param s         The stream SSL object
     * @param buf       The buffer that receives the data
     * @param num       The maximum number of bytes to read
     * @param readbytes Out parameter receiving the number of bytes read
     * @return One on success or zero if no data was read or on failure
     */
    public static int SSL_read_ex(MemorySegment s, MemorySegment buf, long num,
            MemorySegment readbytes) {
        try {
            return (int) SSL_read_ex$handle.invokeExact(s, buf, num, readbytes);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code int SSL_write_ex2(SSL *s, const void *buf, size_t num, uint64_t flags, size_t *written)}
     * Extended write with flags support. This endpoint writes with {@code flags = 0}
     * and concludes via the separate {@code SSL_stream_conclude()} step (see
     * QuicOpenSSLSocketWrapper.doWrite); the atomic SSL_WRITE_FLAG_CONCLUDE
     * variant is deliberately unused.
     */
    public static final MethodHandle SSL_write_ex2$handle =
            createHandle("SSL_write_ex2",
                    FunctionDescriptor.of(openssl_h.C_INT, openssl_h.C_POINTER,
                            openssl_h.C_POINTER, ABI.sizeT(), ValueLayout.JAVA_LONG, openssl_h.C_POINTER));

    /**
     * {@code int SSL_write_ex2(SSL *s, const void *buf, size_t num, uint64_t
     * flags, size_t *written)}
     *
     * @param s       The stream SSL object
     * @param buf     The buffer containing the data to write
     * @param num     The number of bytes to write
     * @param flags   The write flags: the {@code SSL_WRITE_FLAG_*} values
     *                (none are used by this package; {@code 0} for a plain
     *                write)
     * @param written Out parameter receiving the number of bytes written
     * @return One on success or zero on failure
     */
    public static int SSL_write_ex2(MemorySegment s, MemorySegment buf, long num, long flags,
            MemorySegment written) {
        try {
            return (int) SSL_write_ex2$handle.invokeExact(s, buf, num, flags, written);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code int SSL_get_error(const SSL *s, int ret_code)}
     */
    public static final MethodHandle SSL_get_error$handle =
            createHandle("SSL_get_error",
                    FunctionDescriptor.of(openssl_h.C_INT, openssl_h.C_POINTER,
                            openssl_h.C_INT));

    /**
     * {@code int SSL_get_error(const SSL *s, int ret_code)}
     *
     * @param s       The SSL object the failed operation was performed on
     * @param retCode The return value of the failed operation
     * @return The error code for the most recent operation
     */
    public static int SSL_get_error(MemorySegment s, int retCode) {
        try {
            return (int) SSL_get_error$handle.invokeExact(s, retCode);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code SSL_ERROR_WANT_READ}: the operation did not complete; the caller
     * must await read readiness and retry.
     */
    public static final int SSL_ERROR_WANT_READ = 2;

    /**
     * {@code SSL_ERROR_WANT_WRITE}: the operation did not complete; the caller
     * must await write readiness and retry.
     */
    public static final int SSL_ERROR_WANT_WRITE = 3;

    /**
     * {@code SSL_ERROR_ZERO_RETURN}: the peer cleanly finished the stream and
     * no more bytes are available (the QUIC equivalent of EOF).
     */
    public static final int SSL_ERROR_ZERO_RETURN = 6;

    /**
     * {@code int SSL_shutdown_ex(SSL *ssl, uint64_t flags, const SSL_SHUTDOWN_EX_ARGS *args, size_t args_len)}
     * Extended shutdown with flags for rapid drain, no stream flush, etc.
     */
    public static final MethodHandle SSL_shutdown_ex$handle =
            createHandle("SSL_shutdown_ex",
                    FunctionDescriptor.of(openssl_h.C_INT, openssl_h.C_POINTER,
                            ValueLayout.JAVA_LONG, openssl_h.C_POINTER, ABI.sizeT()));

    /**
     * {@code int SSL_shutdown_ex(SSL *ssl, uint64_t flags, const
     * SSL_SHUTDOWN_EX_ARGS *args, size_t args_len)}
     *
     * @param ssl     The SSL object to shut down
     * @param flags   The shutdown flags
     * @param args    Pointer to the shutdown arguments structure, or {@code NULL}
     * @param argsLen The size of the structure referenced by {@code args}
     * @return Zero while the shutdown is still in progress (rapid shutdown
     *         generally returns zero even on success), one once the shutdown is
     *         complete, and a negative value on failure; failure details are
     *         also available through the error queue
     */
    public static int SSL_shutdown_ex(MemorySegment ssl, long flags, MemorySegment args,
            long argsLen) {
        try {
            return (int) SSL_shutdown_ex$handle.invokeExact(ssl, flags, args, argsLen);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code int SSL_get_value_uint(SSL *s, uint32_t class_, uint32_t id, uint64_t *v)}
     * Gets a QUIC value (e.g., available streams, idle timeout). The
     * uint32_t parameters are marshalled as same-width 32-bit C ints (FFM
     * performs no sign extension), which is correct for the defined
     * identifiers (all below 2^31).
     */
    public static final MethodHandle SSL_get_value_uint$handle =
            createHandle("SSL_get_value_uint",
                    FunctionDescriptor.of(openssl_h.C_INT, openssl_h.C_POINTER,
                            openssl_h.C_INT, openssl_h.C_INT, openssl_h.C_POINTER));

    /**
     * {@code int SSL_get_value_uint(SSL *s, uint32_t class_, uint32_t id, uint64_t *v)}
     *
     * @param s          The SSL object
     * @param valueClass The object class to read the value from
     * @param id         The identifier of the value to read
     * @param v          Out parameter receiving the value
     * @return One on success or zero on failure
     */
    public static int SSL_get_value_uint(MemorySegment s, int valueClass, int id,
            MemorySegment v) {
        try {
            return (int) SSL_get_value_uint$handle.invokeExact(s, valueClass, id, v);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code int SSL_set_value_uint(SSL *s, uint32_t class_, uint32_t id, uint64_t v)}
     * Sets a QUIC value (e.g., idle timeout). Not every SSL_VALUE_* is
     * settable: some (for example the stream write buffer size) are read-only
     * and the native call rejects them.
     * uint32_t parameters are marshalled as same-width 32-bit C ints (FFM
     * performs no sign extension), which is correct for the defined
     * identifiers (all below 2^31).
     */
    public static final MethodHandle SSL_set_value_uint$handle =
            createHandle("SSL_set_value_uint",
                    FunctionDescriptor.of(openssl_h.C_INT,
                            openssl_h.C_POINTER,
                            openssl_h.C_INT,
                            openssl_h.C_INT,
                            ValueLayout.JAVA_LONG));

    /**
     * {@code int SSL_set_value_uint(SSL *s, uint32_t class_, uint32_t id, uint64_t v)}
     *
     * @param s          The SSL object
     * @param valueClass The object class to write the value to
     * @param id         The identifier of the value to write
     * @param v          The value to set
     * @return One on success or zero on failure
     */
    public static int SSL_set_value_uint(MemorySegment s, int valueClass, int id, long v) {
        try {
            return (int) SSL_set_value_uint$handle.invokeExact(s, valueClass, id, v);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * Reads one of the stream write buffer statistics. These are plain
     * generic {@code SSL_VALUE_*} values, so this is the
     * {@code SSL_get_stream_write_buf_*()} macro family from {@code ssl.h}
     * (the macros expand to {@code SSL_get_generic_value_uint()}).
     *
     * @param ssl The stream SSL object
     * @param id  One of {@link #SSL_VALUE_STREAM_WRITE_BUF_SIZE},
     *            {@link #SSL_VALUE_STREAM_WRITE_BUF_USED} or
     *            {@link #SSL_VALUE_STREAM_WRITE_BUF_AVAIL}
     * @return The statistic, or {@code -1} if the library rejected the query
     *         (for example because the SSL object is not a QUIC stream or has
     *         no send buffer). The handled failure deliberately clears the
     *         entire calling thread's OpenSSL error queue, including entries
     *         that predate this call, so the rejection entry is not mistaken
     *         for a later failure. Callers must capture any earlier diagnostic
     *         before invoking this method.
     * <p>
     * The output segment belongs to a confined arena scoped to this call. The
     * arena is closed on every exit, so callers do not need to manage scratch
     * or release thread-local native memory.
     */
    public static long SSL_get_stream_write_buf_stat(MemorySegment ssl, int id) {
        try (Arena localArena = Arena.ofConfined()) {
            return SSL_get_stream_write_buf_stat(ssl, id,
                    localArena.allocate(ValueLayout.JAVA_LONG));
        }
    }


    /**
     * Reads a stream write-buffer statistic into caller-owned scratch. The
     * caller retains ownership of the segment and its arena, and must not use
     * the segment concurrently.
     *
     * @param ssl The stream SSL object
     * @param id One of the {@code SSL_VALUE_STREAM_WRITE_BUF_*} identifiers
     * @param value An eight-byte output segment
     * @return The statistic, or {@code -1} if the query was rejected
     */
    static long SSL_get_stream_write_buf_stat(MemorySegment ssl, int id,
            MemorySegment value) {
        value.set(ValueLayout.JAVA_LONG, 0, 0L);
        if (SSL_get_value_uint(ssl, SSL_VALUE_CLASS_GENERIC, id, value) != 1) {
            // SSL_get_value_uint() raises SSL_R_STREAM_RECV_ONLY /
            // SSL_R_NO_STREAM when the statistic is unavailable. Callers
            // treat the negative result as a handled condition (keep the
            // stream and warn at most once), so clear the whole per-thread
            // ERR queue here: otherwise the handled failure entry can overwrite
            // an older entry in the fixed-size ERR ring or be misattributed in
            // a later diagnostic dump. Callers needing an earlier diagnostic
            // must capture it before calling this method.
            QuicDiagnostics.clearErrorQueue();
            return -1L;
        }
        return value.get(ValueLayout.JAVA_LONG, 0);
    }

    /**
     * Reads the used-byte statistic into caller-owned scratch.
     *
     * @param ssl The stream SSL object
     * @param value An eight-byte output segment
     * @return The used byte count, or {@code -1} if unavailable
     */
    static long SSL_get_stream_write_buf_used(MemorySegment ssl,
            MemorySegment value) {
        return SSL_get_stream_write_buf_stat(ssl, SSL_VALUE_STREAM_WRITE_BUF_USED,
                value);
    }


    /**
     * {@code SSL_get_stream_write_buf_used(ssl, &value)}: the number of
     * bytes in the stream's native write buffer that the peer has not yet
     * acknowledged.
     *
     * @param ssl The stream SSL object
     * @return The used byte count, or {@code -1} if unavailable
     */
    public static long SSL_get_stream_write_buf_used(MemorySegment ssl) {
        return SSL_get_stream_write_buf_stat(ssl, SSL_VALUE_STREAM_WRITE_BUF_USED);
    }

    // SSL_shutdown_ex flags
    /**
     * {@code SSL_shutdown_ex()} flag: close immediately without waiting
     * for the peer to acknowledge the close.
     */
    public static final long SSL_SHUTDOWN_FLAG_RAPID = 1L << 0;
    /**
     * {@code SSL_shutdown_ex()} flag: skip waiting for stream send buffers to
     * drain before entering connection close.
     */
    public static final long SSL_SHUTDOWN_FLAG_NO_STREAM_FLUSH = 1L << 1;
    /**
     * {@code SSL_shutdown_ex()} flag: do not block; return instead of
     * waiting for the close to complete.
     */
    public static final long SSL_SHUTDOWN_FLAG_NO_BLOCK = 1L << 2;

    // SSL value class IDs (uint32_t in C, hence int)
    /**
     * Value class for generic (non-feature) {@code SSL_*_value_uint()}
     * values.
     */
    public static final int SSL_VALUE_CLASS_GENERIC = 0;
    /** Value class for QUIC features requested by the local endpoint. */
    public static final int SSL_VALUE_CLASS_FEATURE_REQUEST = 1;

    // SSL value IDs
    // The *_AVAIL stream values are read-only: they must be queried with
    // SSL_get_value_uint() and SSL_VALUE_CLASS_GENERIC (the BIDI/UNI
    // _REMOTE_AVAIL pair is the stream-count flow-control credit left to the
    // peer, i.e. the initial_max_streams_bidi/uni the local endpoint
    // advertised, less the streams the peer has already opened).
    // SSL_set_value_uint() supports the idle timeout, event-handling mode,
    // max-pending-connections and several window/ACK values, but it has no
    // case for the *_AVAIL stream credit IDs, so the transport cannot be
    // instructed to advertise a configured concurrency limit.
    /** Value ID: bidirectional-stream credit advertised to the peer. */
    public static final int SSL_VALUE_QUIC_STREAM_BIDI_REMOTE_AVAIL = 2;
    /** Value ID: unidirectional-stream creation credit available locally. */
    public static final int SSL_VALUE_QUIC_STREAM_UNI_LOCAL_AVAIL = 3;
    /** Value ID: unidirectional-stream credit advertised to the peer. */
    public static final int SSL_VALUE_QUIC_STREAM_UNI_REMOTE_AVAIL = 4;
    /** QUIC idle timeout in milliseconds; settable on a connection or listener object. */
    public static final int SSL_VALUE_QUIC_IDLE_TIMEOUT = 5;
    /**
     * Maximum number of connections the listener may hold in its pending
     * (handshaking) queue. Listener-level, generic value class (settable).
     */
    public static final int SSL_VALUE_QUIC_MAX_PENDING_CONNS = 16;
    /** Value ID: event handling mode for the object (settable). */
    public static final int SSL_VALUE_EVENT_HANDLING_MODE = 6;
    /**
     * Stream-level write buffer statistics (read-only): the size of the
     * buffer allocated to hold written data until the peer acknowledges it.
     */
    public static final int SSL_VALUE_STREAM_WRITE_BUF_SIZE = 7;
    /**
     * Stream-level write buffer statistics (read-only): the number of bytes
     * currently consumed in the write buffer which have yet to be
     * acknowledged by the peer.
     */
    public static final int SSL_VALUE_STREAM_WRITE_BUF_USED = 8;
    /**
     * Stream-level write buffer statistics (read-only): the number of bytes
     * available in the write buffer which have yet to be consumed by a
     * successful {@code SSL_write_ex2()} call.
     */
    public static final int SSL_VALUE_STREAM_WRITE_BUF_AVAIL = 9;
    /** Event handling mode: inherit the mode of the parent object. */
    public static final int SSL_VALUE_EVENT_HANDLING_MODE_INHERIT = 0;
    /**
     * Event handling mode (the OpenSSL default, reached through the inherit
     * default): every API call on the object drives event handling
     * implicitly - for a QUIC object that means ticking the whole shared
     * engine reactor (one walk of every channel of the engine) per call.
     */
    public static final int SSL_VALUE_EVENT_HANDLING_MODE_IMPLICIT = 1;
    /**
     * Event handling mode: API calls do not drive event handling; only the
     * explicit {@code SSL_handle_events()} (and {@code SSL_poll()} without
     * {@code SSL_POLL_FLAG_NO_HANDLE_EVENTS}) tick the engine.
     */
    public static final int SSL_VALUE_EVENT_HANDLING_MODE_EXPLICIT = 2;

    /**
     * {@code SSL_OP_ALLOW_NO_DHE_KEX} (SSL_OP_BIT(10) in openssl/ssl.h). Not
     * yet in the jextract-generated openssl_h, and not currently listed in
     * res/openssl/openssl-tomcat.conf, so this local copy remains until the
     * regeneration configuration includes the symbol.
     */
    public static final long SSL_OP_ALLOW_NO_DHE_KEX = 1L << 10;

    /**
     * {@code int SSL_get_peer_addr(SSL *ssl, BIO_ADDR *peer_addr)}
     * Gets the peer address of a QUIC connection.
     */
    public static final MethodHandle SSL_get_peer_addr$handle =
            createHandle("SSL_get_peer_addr",
                    FunctionDescriptor.of(openssl_h.C_INT, openssl_h.C_POINTER, openssl_h.C_POINTER));

    /**
     * {@code int SSL_get_peer_addr(SSL *ssl, BIO_ADDR *peer_addr)}
     *
     * @param ssl      The connection SSL object
     * @param peerAddr Out structure receiving the address of the peer
     * @return One on success or zero on failure
     */
    public static int SSL_get_peer_addr(MemorySegment ssl, MemorySegment peerAddr) {
        try {
            return (int) SSL_get_peer_addr$handle.invokeExact(ssl, peerAddr);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code BIO_ADDR *BIO_ADDR_new(void)}
     * Allocates an opaque BIO_ADDR on the OpenSSL heap. Use the allocator
     * rather than a caller-sized byte buffer so the transport does not depend
     * on the private union layout/size of BIO_ADDR.
     */
    public static final MethodHandle BIO_ADDR_new$handle =
            createHandle("BIO_ADDR_new",
                    FunctionDescriptor.of(openssl_h.C_POINTER));

    /**
     * {@code BIO_ADDR *BIO_ADDR_new(void)}
     *
     * @return The new BIO_ADDR, or {@code NULL} on failure
     */
    public static MemorySegment BIO_ADDR_new() {
        try {
            return (MemorySegment) BIO_ADDR_new$handle.invokeExact();
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code void BIO_ADDR_free(BIO_ADDR *ap)}
     */
    public static final MethodHandle BIO_ADDR_free$handle =
            createHandle("BIO_ADDR_free",
                    FunctionDescriptor.ofVoid(openssl_h.C_POINTER));

    /**
     * {@code void BIO_ADDR_free(BIO_ADDR *ap)}
     *
     * @param ap The BIO_ADDR to free
     */
    public static void BIO_ADDR_free(MemorySegment ap) {
        try {
            BIO_ADDR_free$handle.invokeExact(ap);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code int BIO_ADDR_family(const BIO_ADDR *ap)}
     * Returns the address family of a BIO_ADDR using its documented accessor
     * (BIO_ADDR is an opaque union of sockaddr structs; the raw layout must
     * not be parsed directly).
     */
    public static final MethodHandle BIO_ADDR_family$handle =
            createHandle("BIO_ADDR_family",
                    FunctionDescriptor.of(openssl_h.C_INT, openssl_h.C_POINTER));

    /**
     * {@code int BIO_ADDR_family(const BIO_ADDR *ap)}
     *
     * @param ap The BIO_ADDR structure to query
     * @return The address family constant of the address
     */
    public static int BIO_ADDR_family(MemorySegment ap) {
        try {
            return (int) BIO_ADDR_family$handle.invokeExact(ap);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code int BIO_ADDR_rawaddress(const BIO_ADDR *ap, void *p, size_t *l)}
     * Copies the raw 4 (IPv4) / 16 (IPv6) address bytes of a BIO_ADDR into
     * {@code p} and writes the copied length into {@code l}.
     */
    public static final MethodHandle BIO_ADDR_rawaddress$handle =
            createHandle("BIO_ADDR_rawaddress",
                    FunctionDescriptor.of(openssl_h.C_INT, openssl_h.C_POINTER,
                            openssl_h.C_POINTER, openssl_h.C_POINTER));

    /**
     * {@code int BIO_ADDR_rawaddress(const BIO_ADDR *ap, void *p, size_t *l)}
     *
     * @param ap The BIO_ADDR structure to query
     * @param p  Buffer receiving the raw address, or {@code NULL} to query the length only
     * @param l  Out parameter receiving the length of the address
     * @return One on success or zero on failure
     */
    public static int BIO_ADDR_rawaddress(MemorySegment ap, MemorySegment p, MemorySegment l) {
        try {
            return (int) BIO_ADDR_rawaddress$handle.invokeExact(ap, p, l);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code unsigned short BIO_ADDR_rawport(const BIO_ADDR *ap)}
     * Returns the raw port of a BIO_ADDR as stored in the socket structure
     * (network byte order in memory), delivered in the low 16 bits: on a
     * little-endian host the returned 16-bit value is the byte-swapped port,
     * on a big-endian host it is the port itself (the caller must mask and,
     * on little-endian only, byteswap it).
     */
    public static final MethodHandle BIO_ADDR_rawport$handle =
            createHandle("BIO_ADDR_rawport",
                    FunctionDescriptor.of(openssl_h.C_SHORT, openssl_h.C_POINTER));

    /**
     * {@code unsigned short BIO_ADDR_rawport(const BIO_ADDR *ap)}
     *
     * @param ap The BIO_ADDR structure to query
     * @return The raw port as stored in the socket structure (network byte
     *         order in memory), delivered in the low 16 bits of the result
     *         (the caller must mask it and byteswap only on little-endian
     *         hosts)
     */
    public static int BIO_ADDR_rawport(MemorySegment ap) {
        try {
            return ((short) BIO_ADDR_rawport$handle.invokeExact(ap)) & 0xFFFF;
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code int SSL_set_default_stream_mode(SSL *s, uint32_t mode)}
     * Sets the default stream mode for a QUIC connection.
     * Mode values: 0=NONE (stream-aware), 1=AUTO_BIDI, 2=AUTO_UNI
     * For HTTP/3, mode must be NONE to disable legacy single-stream mode.
     */
    public static final MethodHandle SSL_set_default_stream_mode$handle =
            createHandle("SSL_set_default_stream_mode",
                    FunctionDescriptor.of(openssl_h.C_INT, openssl_h.C_POINTER, openssl_h.C_INT));

    /**
     * {@code int SSL_set_default_stream_mode(SSL *s, uint32_t mode)}
     *
     * @param s    The connection SSL object
     * @param mode The default stream mode to apply
     * @return One on success or zero on failure
     */
    public static int SSL_set_default_stream_mode(MemorySegment s, int mode) {
        try {
            return (int) SSL_set_default_stream_mode$handle.invokeExact(s, mode);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * Default stream mode per OpenSSL ssl.h: stream-aware application
     * (required for HTTP/3). The auto-create modes (AUTO_BIDI/AUTO_UNI)
     * bind the SSL object to a single stream and are not used here.
     */
    public static final int SSL_DEFAULT_STREAM_MODE_NONE = 0;

    // -------------------------------------------------- Socket

    /**
     * {@code int SSL_set_blocking_mode(SSL *s, int blocking)}
     */
    public static final MethodHandle SSL_set_blocking_mode$handle =
            createHandle("SSL_set_blocking_mode",
                    FunctionDescriptor.of(openssl_h.C_INT, openssl_h.C_POINTER, openssl_h.C_INT));

    /**
     * {@code int SSL_set_blocking_mode(SSL *s, int blocking)}
     *
     * @param s        The SSL object
     * @param blocking {@code 1} to enable blocking mode, {@code 0} to disable it
     * @return One on success or zero on failure
     */
    public static int SSL_set_blocking_mode(MemorySegment s, int blocking) {
        try {
            return (int) SSL_set_blocking_mode$handle.invokeExact(s, blocking);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code int SSL_set_fd(SSL *s, int fd)}
     */
    public static final MethodHandle SSL_set_fd$handle =
            createHandle("SSL_set_fd",
                    FunctionDescriptor.of(openssl_h.C_INT, openssl_h.C_POINTER, openssl_h.C_INT));

    /**
     * {@code int SSL_set_fd(SSL *s, int fd)}
     *
     * @param s  The listener or connection SSL object (must not be a QUIC
     *           stream SSL object)
     * @param fd The file descriptor of the datagram socket backing the
     *           listener/connection
     * @return One on success or zero on failure
     */
    public static int SSL_set_fd(MemorySegment s, int fd) {
        try {
            return (int) SSL_set_fd$handle.invokeExact(s, fd);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    // -------------------------------------------------- SNI / certificate selection

    /**
     * {@code TLSEXT_NAMETYPE_host_name}: the type of SNI entry that identifies
     * a host name (RFC 6066).
     */
    public static final int TLSEXT_NAMETYPE_HOST_NAME = 0;

    /**
     * Return values for the SNI (server name) callback. Values per OpenSSL 4.0
     * tls1.h.
     */
    public static final int SSL_TLSEXT_ERR_OK = 0;
    /** SNI callback result: continue the handshake but send a warning alert. */
    public static final int SSL_TLSEXT_ERR_ALERT_WARNING = 1;
    /** SNI callback result: send a fatal alert and abort the handshake. */
    public static final int SSL_TLSEXT_ERR_ALERT_FATAL = 2;
    /** SNI callback result: no acknowledgement of the server name. */
    public static final int SSL_TLSEXT_ERR_NOACK = 3;

    /**
     * TLS alert description used when configured certificate material cannot
     * be applied to a connection. Value per OpenSSL 4.0 tls1.h.
     */
    public static final int SSL_AD_INTERNAL_ERROR = 80;

    /**
     * TLS alert description used when a connection changes its SNI host name
     * across ClientHello callbacks. Value per OpenSSL 4.0 tls1.h.
     */
    public static final int SSL_AD_UNRECOGNIZED_NAME = 112;

    /**
     * {@code SSL_VERIFY_NONE}: do not request (or verify) a peer certificate.
     */
    public static final int SSL_VERIFY_NONE = 0x00;

    /**
     * {@code SSL_VERIFY_PEER}: request a peer certificate and verify it.
     */
    public static final int SSL_VERIFY_PEER = 0x01;

    /**
     * {@code SSL_VERIFY_FAIL_IF_NO_PEER_CERT}: require a peer certificate;
     * the handshake fails when the peer sends none.
     */
    public static final int SSL_VERIFY_FAIL_IF_NO_PEER_CERT = 0x02;

    /**
     * {@code SSL_CTRL_SET_VERIFY_CERT_STORE}: the {@code SSL_ctrl()} command
     * used by the {@code SSL_set0_verify_cert_store()} /
     * {@code SSL_set1_verify_cert_store()} macros. With {@code larg = 1} the
     * store reference count is incremented for the SSL object.
     */
    public static final int SSL_CTRL_SET_VERIFY_CERT_STORE = 106;

    /** {@code X509_FILETYPE_PEM} from OpenSSL's {@code x509.h}. */
    public static final int X509_FILETYPE_PEM = 1;

    /** {@code X509_L_FILE_LOAD} from OpenSSL's {@code x509_vfy.h}. */
    public static final int X509_L_FILE_LOAD = 1;

    /** {@code X509_L_ADD_DIR} from OpenSSL's {@code x509_vfy.h}. */
    public static final int X509_L_ADD_DIR = 2;

    /** {@code X509_V_FLAG_USE_DELTAS} from OpenSSL's {@code x509_vfy.h}. */
    public static final int X509_V_FLAG_USE_DELTAS = 0x2000;

    /**
     * {@code void SSL_set_verify_depth(SSL *s, int depth)}
     */
    public static final MethodHandle SSL_set_verify_depth$handle =
            createHandle("SSL_set_verify_depth",
                    FunctionDescriptor.ofVoid(openssl_h.C_POINTER, openssl_h.C_INT));

    /**
     * {@code void SSL_set_verify_depth(SSL *s, int depth)}
     *
     * @param ssl   The SSL object
     * @param depth The maximum verification chain depth
     */
    public static void SSL_set_verify_depth(MemorySegment ssl, int depth) {
        try {
            SSL_set_verify_depth$handle.invokeExact(ssl, depth);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code X509_STORE *X509_STORE_new(void)}
     */
    public static final MethodHandle X509_STORE_new$handle =
            createHandle("X509_STORE_new", FunctionDescriptor.of(openssl_h.C_POINTER));

    /**
     * {@code X509_STORE *X509_STORE_new(void)}
     *
     * @return The new X509_STORE, or {@code NULL} on failure
     */
    public static MemorySegment X509_STORE_new() {
        try {
            return (MemorySegment) X509_STORE_new$handle.invokeExact();
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code void X509_STORE_free(X509_STORE *xs)}
     */
    public static final MethodHandle X509_STORE_free$handle =
            createHandle("X509_STORE_free",
                    FunctionDescriptor.ofVoid(openssl_h.C_POINTER));

    /**
     * {@code void X509_STORE_free(X509_STORE *xs)}
     *
     * @param store The X509_STORE to free
     */
    public static void X509_STORE_free(MemorySegment store) {
        try {
            X509_STORE_free$handle.invokeExact(store);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code int X509_STORE_load_locations(X509_STORE *xs, const char *file,
     *                                     const char *path)}
     */
    public static final MethodHandle X509_STORE_load_locations$handle =
            createHandle("X509_STORE_load_locations",
                    FunctionDescriptor.of(openssl_h.C_INT, openssl_h.C_POINTER,
                            openssl_h.C_POINTER, openssl_h.C_POINTER));

    /**
     * {@code int X509_STORE_load_locations(X509_STORE *xs, const char *file,
     *                                     const char *path)}
     *
     * @param store The X509_STORE receiving the trust anchors
     * @param file  The CA file, or {@code NULL}
     * @param path  The CA directory, or {@code NULL}
     * @return One on success or zero on failure
     */
    public static int X509_STORE_load_locations(MemorySegment store,
            MemorySegment file, MemorySegment path) {
        try {
            return (int) X509_STORE_load_locations$handle.invokeExact(store,
                    file, path);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code int X509_STORE_set_default_paths(X509_STORE *xs)}
     */
    public static final MethodHandle X509_STORE_set_default_paths$handle =
            createHandle("X509_STORE_set_default_paths",
                    FunctionDescriptor.of(openssl_h.C_INT, openssl_h.C_POINTER));

    /**
     * {@code int X509_STORE_set_default_paths(X509_STORE *xs)}
     *
     * @param store The X509_STORE receiving the default trust anchors
     * @return One if the lookup setup succeeded (missing or unreadable
     *         default CA locations are ignored and the error queue is
     *         cleared); zero only if adding a lookup failed
     */
    public static int X509_STORE_set_default_paths(MemorySegment store) {
        try {
            return (int) X509_STORE_set_default_paths$handle.invokeExact(store);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code int X509_LOOKUP_ctrl(X509_LOOKUP *ctx, int cmd, const char *argc,
     *                            long argl, char **ret)}
     * Implements the OpenSSL 4.0 macros {@code X509_LOOKUP_load_file()} and
     * {@code X509_LOOKUP_add_dir()}.
     */
    public static final MethodHandle X509_LOOKUP_ctrl$handle =
            createHandle("X509_LOOKUP_ctrl",
                    FunctionDescriptor.of(openssl_h.C_INT, openssl_h.C_POINTER,
                            openssl_h.C_INT, openssl_h.C_POINTER, ABI.cLong(),
                            openssl_h.C_POINTER));

    /**
     * {@code int X509_LOOKUP_ctrl(X509_LOOKUP *ctx, int cmd, const char *argc,
     *                            long argl, char **ret)}
     *
     * @param lookup The X509_LOOKUP to control
     * @param cmd    The control command ({@link #X509_L_FILE_LOAD} or
     *               {@link #X509_L_ADD_DIR})
     * @param argc   The file or directory name
     * @param argl   The file type ({@link #X509_FILETYPE_PEM})
     * @param ret    The optional return pointer
     * @return One on success or zero on failure
     */
    public static int X509_LOOKUP_ctrl(MemorySegment lookup, int cmd,
            MemorySegment argc, long argl, MemorySegment ret) {
        try {
            return (int) X509_LOOKUP_ctrl$handle.invokeExact(lookup, cmd,
                    argc, argl, ret);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code void SSL_set_client_CA_list(SSL *s,
     *                                   STACK_OF(X509_NAME) *name_list)}
     * Takes ownership of the supplied stack.
     */
    public static final MethodHandle SSL_set_client_CA_list$handle =
            createHandle("SSL_set_client_CA_list",
                    FunctionDescriptor.ofVoid(openssl_h.C_POINTER,
                            openssl_h.C_POINTER));

    /**
     * {@code void SSL_set_client_CA_list(SSL *s,
     *                                   STACK_OF(X509_NAME) *name_list)}
     *
     * @param ssl   The SSL object
     * @param names The CA name stack, which the SSL object takes ownership of
     */
    public static void SSL_set_client_CA_list(MemorySegment ssl,
            MemorySegment names) {
        try {
            SSL_set_client_CA_list$handle.invokeExact(ssl, names);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code int SSL_add_dir_cert_subjects_to_stack(STACK_OF(X509_NAME) *stack,
     *                                              const char *dir)}
     */
    public static final MethodHandle SSL_add_dir_cert_subjects_to_stack$handle =
            createHandle("SSL_add_dir_cert_subjects_to_stack",
                    FunctionDescriptor.of(openssl_h.C_INT, openssl_h.C_POINTER,
                            openssl_h.C_POINTER));

    /**
     * {@code int SSL_add_dir_cert_subjects_to_stack(STACK_OF(X509_NAME) *stack,
     *                                              const char *dir)}
     *
     * @param stack The CA name stack to extend
     * @param dir   The directory of CA certificates
     * @return One on success or zero on failure
     */
    public static int SSL_add_dir_cert_subjects_to_stack(MemorySegment stack,
            MemorySegment dir) {
        try {
            return (int) SSL_add_dir_cert_subjects_to_stack$handle.invokeExact(
                    stack, dir);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code const X509_NAME *X509_get_subject_name(const X509 *a)}
     */
    public static final MethodHandle X509_get_subject_name$handle =
            createHandle("X509_get_subject_name",
                    FunctionDescriptor.of(openssl_h.C_POINTER, openssl_h.C_POINTER));

    /**
     * {@code const X509_NAME *X509_get_subject_name(const X509 *a)}
     *
     * @param certificate The X509 certificate
     * @return The borrowed subject name
     */
    public static MemorySegment X509_get_subject_name(MemorySegment certificate) {
        try {
            return (MemorySegment) X509_get_subject_name$handle.invokeExact(
                    certificate);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code X509_NAME *X509_NAME_dup(const X509_NAME *x)}
     */
    public static final MethodHandle X509_NAME_dup$handle =
            createHandle("X509_NAME_dup",
                    FunctionDescriptor.of(openssl_h.C_POINTER, openssl_h.C_POINTER));

    /**
     * {@code X509_NAME *X509_NAME_dup(const X509_NAME *x)}
     *
     * @param name The name to duplicate
     * @return The duplicate, or {@code NULL} on failure
     */
    public static MemorySegment X509_NAME_dup(MemorySegment name) {
        try {
            return (MemorySegment) X509_NAME_dup$handle.invokeExact(name);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code void X509_NAME_free(X509_NAME *a)}
     */
    public static final MethodHandle X509_NAME_free$handle =
            createHandle("X509_NAME_free",
                    FunctionDescriptor.ofVoid(openssl_h.C_POINTER));

    /**
     * {@code void X509_NAME_free(X509_NAME *a)}
     *
     * @param name The name to free
     */
    public static void X509_NAME_free(MemorySegment name) {
        try {
            X509_NAME_free$handle.invokeExact(name);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code OPENSSL_STACK *OPENSSL_sk_new_null(void)}
     */
    public static final MethodHandle OPENSSL_sk_new_null$handle =
            createHandle("OPENSSL_sk_new_null",
                    FunctionDescriptor.of(openssl_h.C_POINTER));

    /**
     * {@code OPENSSL_STACK *OPENSSL_sk_new_null(void)}
     *
     * @return The new empty stack, or {@code NULL} on failure
     */
    public static MemorySegment OPENSSL_sk_new_null() {
        try {
            return (MemorySegment) OPENSSL_sk_new_null$handle.invokeExact();
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code int OPENSSL_sk_push(OPENSSL_STACK *sk, const void *ptr)}
     */
    public static final MethodHandle OPENSSL_sk_push$handle =
            createHandle("OPENSSL_sk_push",
                    FunctionDescriptor.of(openssl_h.C_INT, openssl_h.C_POINTER,
                            openssl_h.C_POINTER));

    /**
     * {@code int OPENSSL_sk_push(OPENSSL_STACK *sk, const void *ptr)}
     * <p>
     * Verified against OpenSSL's {@code crypto/stack/stack.c}:
     * {@code OPENSSL_sk_insert()} returns {@code st->num} (the post-push
     * element count) on success and {@code 0} on failure.
     *
     * @param stack The stack
     * @param value The value to push
     * @return The number of elements after the push ({@code >= 1}) on
     *         success, or {@code 0} on failure, including when the stack is
     *         {@code NULL}
     */
    public static int OPENSSL_sk_push(MemorySegment stack, MemorySegment value) {
        try {
            return (int) OPENSSL_sk_push$handle.invokeExact(stack, value);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code void OPENSSL_sk_free(OPENSSL_STACK *sk)}
     */
    public static final MethodHandle OPENSSL_sk_free$handle =
            createHandle("OPENSSL_sk_free",
                    FunctionDescriptor.ofVoid(openssl_h.C_POINTER));

    /**
     * {@code void OPENSSL_sk_free(OPENSSL_STACK *sk)}
     *
     * @param stack The stack to free (its elements are not freed)
     */
    public static void OPENSSL_sk_free(MemorySegment stack) {
        try {
            OPENSSL_sk_free$handle.invokeExact(stack);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    // SSL_CTRL command codes for SSL_CTX_ctrl()/SSL_ctrl()/SSL_CTX_callback_ctrl().
    // Values per OpenSSL 4.0 ssl.h. In OpenSSL 4.0 the
    // SSL_CTX_set_tlsext_servername_callback()/SSL_CTX_add1_chain_cert()/
    // SSL_add1_chain_cert() APIs are macros over these ctrl commands.
    /** {@code SSL_ctrl()} command: add an {@code SSL_MODE} bit. */
    public static final int SSL_CTRL_MODE = 33;
    /** {@code SSL_CTX_callback_ctrl()} command: set the SNI callback. */
    public static final int SSL_CTRL_SET_TLSEXT_SERVERNAME_CB = 53;
    /**
     * {@code SSL_set0_chain}/{@code SSL_clear_chain_certs} macro command.
     * With {@code larg = 0} and {@code parg = NULL} it frees the chain of
     * the SSL's current key entry ({@code ssl_cert_set0_chain}); with
     * {@code parg} a stack it replaces the chain with that stack. (The
     * context-level extra-chain list is not managed by this endpoint; the
     * {@code SSL_CTX_clear_extra_chain_certs} command it would need has no
     * {@code ssl3_ctrl} case at SSL level anyway - an {@code SSL_ctrl} call
     * with it returns 0 having done nothing.)
     */
    public static final int SSL_CTRL_CHAIN = 88;
    /**
     * Append-only: {@code SSL_add1_chain_cert(ssl, x)} macro command
     * (with {@code larg = 1}); pushes onto the current key entry's chain.
     */
    public static final int SSL_CTRL_CHAIN_CERT = 89;
    /** {@code SSL_CTX_ctrl()} command: set the minimum protocol version. */
    public static final int SSL_CTRL_SET_MIN_PROTO_VERSION = 123;
    /** {@code SSL_CTX_ctrl()} command: set the maximum protocol version. */
    public static final int SSL_CTRL_SET_MAX_PROTO_VERSION = 124;

    /**
     * {@code SSL_MODE} bit applied via {@code SSL_CTX_ctrl(SSL_CTRL_MODE)}.
     * The QUIC endpoint sets {@code SSL_MODE_ENABLE_PARTIAL_WRITE} on its SSL
     * context so stream writes are partial-accepting writers: without the
     * mode, {@code SSL_write_ex()} on a QUIC stream is an all-or-nothing
     * writer that arms an internal retry state demanding the very same
     * buffer address and length on the next call, which every fresh-buffer
     * staging write path in this package would violate once a peer's stream
     * credit accepts only a prefix.
     */
    public static final int SSL_MODE_ENABLE_PARTIAL_WRITE = 0x00000001;

    /**
     * {@code SSL_MODE} bit applied via {@code SSL_CTX_ctrl(SSL_CTRL_MODE)}.
     * The QUIC endpoint sets {@code SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER}
     * together with {@code SSL_MODE_ENABLE_PARTIAL_WRITE}. The retry-state
     * rationale is narrower than it sounds: with partial writes enabled the
     * all-or-nothing retry path is not used at all, and even on the
     * all-or-nothing path OpenSSL requires the retried length to equal the
     * original full length regardless of this mode. The mode is kept set for
     * parity with the TLS stack and as defence in depth, not as the
     * mechanism that makes fresh-buffer retries work.
     */
    public static final int SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER = 0x00000002;

    /**
     * {@code int SSL_is_init_finished(const SSL *s)}
     * Returns one once the handshake has completed, zero while it is still in
     * progress. The QUIC bootstrap uses it to distinguish "ALPN not available
     * yet" from "handshake complete without an ALPN extension".
     */
    public static final MethodHandle SSL_is_init_finished$handle =
            createHandle("SSL_is_init_finished",
                    FunctionDescriptor.of(openssl_h.C_INT, openssl_h.C_POINTER));

    /**
     * {@code int SSL_is_init_finished(const SSL *s)}
     *
     * @param s The SSL object
     * @return One if the handshake has completed, zero otherwise
     */
    public static int SSL_is_init_finished(MemorySegment s) {
        try {
            return (int) SSL_is_init_finished$handle.invokeExact(s);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code const char *SSL_get_servername(const SSL *s, int type)}
     * Returns the server name of the given type (e.g. the SNI host name) sent
     * by the peer, or NULL if no such server name was sent.
     */
    public static final MethodHandle SSL_get_servername$handle =
            createHandle("SSL_get_servername",
                    FunctionDescriptor.of(openssl_h.C_POINTER, openssl_h.C_POINTER,
                            openssl_h.C_INT));

    /**
     * {@code const char *SSL_get_servername(const SSL *s, int type)}
     *
     * @param s    The SSL object
     * @param type The type of name to retrieve
     * @return The server name, or {@code NULL} if none was indicated. The
     *         returned segment borrows native memory owned by the SSL object
     *         (NUL-terminated); read it before the SSL object is freed and do
     *         not retain the segment.
     */
    public static MemorySegment SSL_get_servername(MemorySegment s, int type) {
        try {
            return (MemorySegment) SSL_get_servername$handle.invokeExact(s, type);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code void SSL_get0_alpn_selected(const SSL *ssl, const unsigned char
     * **data, unsigned int *len)}
     * Returns a pointer to the protocol negotiated by ALPN (or NPN) along
     * with its length. The memory is owned by the SSL object; it is valid
     * until the SSL object is freed. {@code *data} is set to NULL when no
     * protocol was negotiated.
     * <p>
     * Delegates to the generated {@link openssl_h} binding instead of
     * declaring a second, independent handle for the same C signature.
     *
     * @param ssl  The SSL object
     * @param data Out parameter receiving the selected protocol bytes
     * @param len  Out parameter receiving the length of the selected protocol
     */
    public static void SSL_get0_alpn_selected(MemorySegment ssl, MemorySegment data,
            MemorySegment len) {
        openssl_h.SSL_get0_alpn_selected(ssl, data, len);
    }

    /**
     * {@code int SSL_use_certificate(SSL *ssl, X509 *x)}
     * Sets the certificate to be used by this specific SSL object, overriding
     * the SSL_CTX default for this connection only. Takes a reference on the
     * certificate.
     */
    public static final MethodHandle SSL_use_certificate$handle =
            createHandle("SSL_use_certificate",
                    FunctionDescriptor.of(openssl_h.C_INT, openssl_h.C_POINTER,
                            openssl_h.C_POINTER));

    /**
     * {@code int SSL_use_certificate(SSL *ssl, X509 *x)}
     *
     * @param ssl The SSL object
     * @param x   The certificate to use
     * @return One on success or zero on failure
     */
    public static int SSL_use_certificate(MemorySegment ssl, MemorySegment x) {
        try {
            return (int) SSL_use_certificate$handle.invokeExact(ssl, x);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code int SSL_use_PrivateKey(SSL *ssl, EVP_PKEY *key)}
     * Sets the private key to be used by this specific SSL object, overriding
     * the SSL_CTX default for this connection only. Takes a reference on the
     * key.
     */
    public static final MethodHandle SSL_use_PrivateKey$handle =
            createHandle("SSL_use_PrivateKey",
                    FunctionDescriptor.of(openssl_h.C_INT, openssl_h.C_POINTER,
                            openssl_h.C_POINTER));

    /**
     * {@code int SSL_use_PrivateKey(SSL *ssl, EVP_PKEY *key)}
     *
     * @param ssl The SSL object
     * @param key The private key to use
     * @return One on success or zero on failure
     */
    public static int SSL_use_PrivateKey(MemorySegment ssl, MemorySegment key) {
        try {
            return (int) SSL_use_PrivateKey$handle.invokeExact(ssl, key);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code void SSL_certs_clear(SSL *ssl)}
     * Clears all certificate, private key, chain, and serverinfo slots from
     * the specific SSL object.
     */
    public static final MethodHandle SSL_certs_clear$handle =
            createHandle("SSL_certs_clear",
                    FunctionDescriptor.ofVoid(openssl_h.C_POINTER));

    /**
     * {@code void SSL_certs_clear(SSL *ssl)}
     *
     * @param ssl The SSL object whose certificate slots are cleared
     */
    public static void SSL_certs_clear(MemorySegment ssl) {
        try {
            SSL_certs_clear$handle.invokeExact(ssl);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code long SSL_ctrl(SSL *ssl, int cmd, long larg, void *parg)}
     * Implements, amongst others, the OpenSSL 4.0 macros
     * {@code SSL_add1_chain_cert(ssl, x)} (cmd = {@link #SSL_CTRL_CHAIN_CERT},
     * larg = 1) and {@code SSL_clear_chain_certs(ssl)} (cmd =
     * {@link #SSL_CTRL_CHAIN}, larg = 0, parg = NULL). Note that
     * {@code SSL_clear_extra_chain_certs(ssl)} is an {@code SSL_CTX}-only
     * command in OpenSSL 4.x macros: an {@code SSL_ctrl} call with the
     * extra-chain-clear command returns 0 without any effect.
     */
    public static final MethodHandle SSL_ctrl$handle =
            createHandle("SSL_ctrl",
                    FunctionDescriptor.of(ABI.cLong(), openssl_h.C_POINTER,
                            openssl_h.C_INT, ABI.cLong(), openssl_h.C_POINTER));

    /**
     * {@code long SSL_ctrl(SSL *ssl, int cmd, long larg, void *parg)}
     *
     * @param ssl  The SSL object
     * @param cmd  The control command
     * @param larg The long argument of the control command
     * @param parg The pointer argument of the control command
     * @return The result of the control command
     */
    public static long SSL_ctrl(MemorySegment ssl, int cmd, long larg, MemorySegment parg) {
        try {
            return (long) SSL_ctrl$handle.invokeExact(ssl, cmd, larg, parg);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code long SSL_CTX_callback_ctrl(SSL_CTX *ctx, int cmd, void (*fp)(void))}
     * With cmd = {@link #SSL_CTRL_SET_TLSEXT_SERVERNAME_CB} this implements the
     * OpenSSL 4.0 macro {@code SSL_CTX_set_tlsext_servername_callback(ctx, cb)}
     * where the callback has the signature
     * {@code int callback(SSL *s, int *al, void *arg)}.
     */
    public static final MethodHandle SSL_CTX_callback_ctrl$handle =
            createHandle("SSL_CTX_callback_ctrl",
                    FunctionDescriptor.of(ABI.cLong(), openssl_h.C_POINTER,
                            openssl_h.C_INT, openssl_h.C_POINTER));

    /**
     * {@code long SSL_CTX_callback_ctrl(SSL_CTX *ctx, int cmd, void (*fp)(void))}
     *
     * @param ctx The SSL context
     * @param cmd The control command
     * @param fp  The callback function to install
     * @return The result of the control command
     */
    public static long SSL_CTX_callback_ctrl(MemorySegment ctx, int cmd, MemorySegment fp) {
        try {
            return (long) SSL_CTX_callback_ctrl$handle.invokeExact(ctx, cmd, fp);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    // -------------------------------------------------- Poll

    /**
     * {@code size_t SSL_get_quic_ready_channels(SSL *listener, SSL **channels,
     *                                           size_t max_channels)}
     * <p>
     * This is forward-compatibility scaffolding for an optional listener
     * extension: upstream OpenSSL does not ship this symbol, but the project
     * ships {@code openssl-quic-poll-ready-channels.patch}, which adds it as
     * an OpenSSL 4.0 API (documented in {@code SSL_get_quic_ready_channels.pod}
     * and {@code SSL_poll.pod}). It is bound through
     * {@link #createOptionalHandle(String, FunctionDescriptor)} without being
     * included in {@link #QUIC_AVAILABLE}'s required-symbol set, so a stock
     * OpenSSL takes the previous all-items poll path while a patched library
     * enables the endpoint's ready-channel path.
     */
    public static final MethodHandle SSL_get_quic_ready_channels$handle =
            createOptionalHandle("SSL_get_quic_ready_channels",
                    FunctionDescriptor.of(ABI.sizeT(), openssl_h.C_POINTER,
                            openssl_h.C_POINTER, ABI.sizeT()));

    /**
     * Returns whether the optional ready-channel API is available.
     *
     * @return {@code true} if {@code SSL_get_quic_ready_channels()} is bound
     */
    public static boolean hasQuicReadyChannelsApi() {
        return SSL_get_quic_ready_channels$handle != null;
    }

    /**
     * {@code size_t SSL_get_quic_ready_channels(SSL *listener, SSL **channels,
     *                                           size_t max_channels)}
     *
     * @param listener     The QUIC listener SSL object
     * @param channels     The native array receiving ready connection SSL
     *                     pointers (writable when {@code maxChannels > 0}), or
     *                     {@code NULL} (including Java {@code null}) to query
     *                     the queued count
     * @param maxChannels  The array capacity, or zero to query the count
     * @return The number of channels written, or the queued count when
     *         querying; zero when the API is unavailable or on error
     *
     * @throws IllegalArgumentException if {@code maxChannels} is negative, or
     *         a non-NULL array is not a native segment, is read-only when it
     *         will be written, or is too small for {@code maxChannels}
     */
    public static long SSL_get_quic_ready_channels(MemorySegment listener,
            MemorySegment channels, long maxChannels) {
        MethodHandle handle = SSL_get_quic_ready_channels$handle;
        if (maxChannels < 0) {
            throw new IllegalArgumentException(
                    "maxChannels must be >= 0: " + maxChannels);
        }
        if (channels == null) {
            channels = MemorySegment.NULL;
        }
        if (!channels.equals(MemorySegment.NULL)) {
            if (!channels.isNative() ||
                    (maxChannels > 0 && channels.isReadOnly())) {
                throw new IllegalArgumentException(
                        "channels must be native and writable when writing");
            }
            if (maxChannels > 0) {
                long addressSize = ValueLayout.ADDRESS.byteSize();
                // Division avoids overflowing maxChannels * addressSize.
                if (maxChannels > channels.byteSize() / addressSize) {
                    throw new IllegalArgumentException(
                            "channels segment too small for maxChannels");
                }
            }
        }
        if (handle == null) {
            return 0;
        }
        try {
            return (long) handle.invokeExact(listener, channels, maxChannels);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code int SSL_poll(SSL_POLL_ITEM *items, size_t num_items, size_t stride,
     *                     const struct timeval *timeout, uint64_t flags, size_t *result_count)}
     */
    public static final MethodHandle SSL_poll$handle =
            createHandle("SSL_poll",
                    FunctionDescriptor.of(openssl_h.C_INT, openssl_h.C_POINTER,
                            ABI.sizeT(), ABI.sizeT(), openssl_h.C_POINTER,
                            ValueLayout.JAVA_LONG, openssl_h.C_POINTER));

    /**
     * {@code int SSL_poll(SSL_POLL_ITEM *items, size_t num_items, size_t stride,
     * const struct timeval *timeout, uint64_t flags, size_t *result_count)}
     *
     * @param items       The array of poll items to wait on
     * @param numItems    The number of items in the array
     * @param stride      The size of each item in the array
     * @param timeout     The maximum wait as a {@code struct timeval}:
     *                    {@code NULL} blocks indefinitely until a resource is
     *                    ready; a pointer to a zero-valued {@code timeval}
     *                    selects non-blocking mode (return immediately with
     *                    the readiness information); a non-zero value blocks
     *                    for at most that interval
     * @param flags       The poll behaviour flags
     * @param resultCount Out parameter receiving the number of ready items
     * @return One on success or zero on failure
     */
    public static int SSL_poll(MemorySegment items, long numItems, long stride,
            MemorySegment timeout, long flags, MemorySegment resultCount) {
        try {
            return (int) SSL_poll$handle.invokeExact(items, numItems, stride,
                    timeout, flags, resultCount);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code int SSL_get_event_timeout(SSL *s, struct timeval *tv, int *is_infinite)}
     * Reports when QUIC internal processing next wants to run for this
     * object: the endpoint caps its poll wait by the earliest deadline so
     * timer-driven work (retransmission, close_notify) is not delayed by
     * the poll-loop cadence when {@code SSL_poll()} runs in non-blocking
     * mode.
     */
    public static final MethodHandle SSL_get_event_timeout$handle =
            createHandle("SSL_get_event_timeout",
                    FunctionDescriptor.of(openssl_h.C_INT, openssl_h.C_POINTER,
                            openssl_h.C_POINTER, openssl_h.C_POINTER));

    /**
     * {@code int SSL_get_event_timeout(SSL *s, struct timeval *tv, int *is_infinite)}
     *
     * @param ssl   The SSL object
     * @param tv    Out structure receiving the next event deadline
     * @param isInf Out flag reporting whether the deadline is unbounded
     * @return One on success or zero on failure
     */
    public static int SSL_get_event_timeout(MemorySegment ssl, MemorySegment tv,
            MemorySegment isInf) {
        try {
            return (int) SSL_get_event_timeout$handle.invokeExact(ssl, tv, isInf);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    // -------------------------------------------------- ABI-sensitive OpenSSL helpers

    /**
     * {@code long SSL_CTX_ctrl(SSL_CTX *ctx, int cmd, long larg, void *parg)}
     */
    public static final MethodHandle SSL_CTX_ctrl$handle =
            createHandle("SSL_CTX_ctrl",
                    FunctionDescriptor.of(ABI.cLong(), openssl_h.C_POINTER,
                            openssl_h.C_INT, ABI.cLong(), openssl_h.C_POINTER));

    /**
     * {@code long SSL_CTX_ctrl(SSL_CTX *ctx, int cmd, long larg, void *parg)}
     *
     * @param ctx  The SSL context
     * @param cmd  The control command
     * @param larg The long argument of the control command
     * @param parg The pointer argument of the control command
     * @return The result of the control command
     */
    public static long SSL_CTX_ctrl(MemorySegment ctx, int cmd, long larg,
            MemorySegment parg) {
        try {
            return (long) SSL_CTX_ctrl$handle.invokeExact(ctx, cmd, larg, parg);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * Sets the minimum protocol version via {@code SSL_CTX_ctrl()}.
     *
     * @param ctx     The SSL context
     * @param version The minimum protocol version
     * @return Positive on success
     */
    public static long SSL_CTX_set_min_proto_version(MemorySegment ctx, long version) {
        return SSL_CTX_ctrl(ctx, SSL_CTRL_SET_MIN_PROTO_VERSION, version,
                MemorySegment.NULL);
    }

    /**
     * Sets the maximum protocol version via {@code SSL_CTX_ctrl()}.
     *
     * @param ctx     The SSL context
     * @param version The maximum protocol version
     * @return Positive on success
     */
    public static long SSL_CTX_set_max_proto_version(MemorySegment ctx, long version) {
        return SSL_CTX_ctrl(ctx, SSL_CTRL_SET_MAX_PROTO_VERSION, version,
                MemorySegment.NULL);
    }

    /**
     * {@code int SSL_CTX_set_num_tickets(SSL_CTX *ctx, size_t num_tickets)}
     * Sets how many TLS 1.3 session tickets the context issues after a full
     * handshake.
     */
    public static final MethodHandle SSL_CTX_set_num_tickets$handle =
            createHandle("SSL_CTX_set_num_tickets",
                    FunctionDescriptor.of(openssl_h.C_INT, openssl_h.C_POINTER,
                            ABI.sizeT()));

    /**
     * {@code int SSL_CTX_set_num_tickets(SSL_CTX *ctx, size_t num_tickets)}
     *
     * @param ctx        The SSL context
     * @param numTickets Number of tickets to issue (zero disables tickets)
     * @return One on success or zero on failure
     */
    public static int SSL_CTX_set_num_tickets(MemorySegment ctx, long numTickets) {
        try {
            return (int) SSL_CTX_set_num_tickets$handle.invokeExact(ctx, numTickets);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code unsigned long ERR_get_error(void)}
     */
    public static final MethodHandle ERR_get_error$handle =
            createHandle("ERR_get_error", FunctionDescriptor.of(ABI.cLong()));

    /**
     * {@code unsigned long ERR_get_error(void)}
     *
     * @return The oldest queued OpenSSL error code, or zero
     */
    public static long ERR_get_error() {
        try {
            return (long) ERR_get_error$handle.invokeExact();
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code unsigned long ERR_peek_error(void)}
     */
    public static final MethodHandle ERR_peek_error$handle =
            createHandle("ERR_peek_error", FunctionDescriptor.of(ABI.cLong()));

    /**
     * {@code unsigned long ERR_peek_error(void)}
     *
     * @return The oldest queued OpenSSL error code without removing it, or
     *         zero when the queue is empty
     */
    public static long ERR_peek_error() {
        try {
            return (long) ERR_peek_error$handle.invokeExact();
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /** {@code ERR_LIB_SSL} from OpenSSL's {@code err.h}. */
    private static final int ERR_LIB_SSL = 20;
    /** {@code SSL_R_STREAM_COUNT_LIMITED} from OpenSSL's {@code sslerr.h}. */
    private static final int SSL_R_STREAM_COUNT_LIMITED = 411;


    /**
     * Reports whether an OpenSSL error code is
     * {@code SSL_R_STREAM_COUNT_LIMITED} from {@code ERR_LIB_SSL}. This is the
     * expected, non-fatal result of a non-blocking {@code SSL_new_stream()}
     * call when the peer has not granted stream credit. It allows the
     * endpoint to distinguish that ordinary "not ready yet" result from a
     * genuine {@code NULL} failure, including on libraries where the
     * {@code SSL_VALUE_QUIC_STREAM_UNI_LOCAL_AVAIL} query is unavailable.
     *
     * @param errorCode The code returned by {@code ERR_peek_error()} or
     *                  {@code ERR_get_error()}
     *
     * @return {@code true} if the code is {@code SSL_R_STREAM_COUNT_LIMITED}
     */
    public static boolean isStreamCountLimitedError(long errorCode) {
        // ERR_GET_LIB()/ERR_GET_REASON() are inline in OpenSSL's err.h:
        // lib is bits 23..30, reason is the low 23 bits.
        int lib = (int) ((errorCode >> 23) & 0xFF);
        int reason = (int) (errorCode & 0x7FFFFF);
        return lib == ERR_LIB_SSL && reason == SSL_R_STREAM_COUNT_LIMITED;
    }


    /**
     * {@code void ERR_error_string_n(unsigned long e, char *buf, size_t len)}
     */
    public static final MethodHandle ERR_error_string_n$handle =
            createHandle("ERR_error_string_n",
                    FunctionDescriptor.ofVoid(ABI.cLong(), openssl_h.C_POINTER,
                            ABI.sizeT()));

    /**
     * {@code void ERR_error_string_n(unsigned long e, char *buf, size_t len)}
     *
     * @param code The OpenSSL error code
     * @param buf  The buffer receiving the description
     * @param len  The buffer length
     */
    public static void ERR_error_string_n(long code, MemorySegment buf, long len) {
        try {
            ERR_error_string_n$handle.invokeExact(code, buf, len);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    // -------------------------------------------------- Helpers

    private static MethodHandle createHandle(String symbol, FunctionDescriptor desc) {
        try {
            MemorySegment addr = openssl_h.SYMBOL_LOOKUP.find(symbol).orElse(null);
            if (addr == null) {
                // The bind attempt itself is the availability probe: record the
                // failure so QUIC_AVAILABLE turns false at the end of static
                // initialisation (see the field's javadoc).
                MISSING_OPENSSL_SYMBOLS.add(symbol);
                return null;
            }
            return Linker.nativeLinker().downcallHandle(addr, desc);
        } catch (Throwable e) {
            // Fatal VM errors (for example OOM) must not be misreported as a
            // binding failure.
            ExceptionUtils.handleThrowable(e);
            // Either the symbol lookup itself failed (for example a linkage
            // error from the generated bindings) or the symbol exists and its
            // descriptor/layout is wrong. Keep this distinct from a missing
            // symbol in the startup diagnostic.
            FAILED_OPENSSL_BINDINGS.add(symbol + " (" + e + ")");
            return null;
        }
    }

    /**
     * Binds an optional OpenSSL symbol. A missing symbol does not fail
     * {@link #QUIC_AVAILABLE}; callers must check the returned handle before
     * use and degrade to their compatibility path.
     *
     * @param symbol The symbol name
     * @param desc   The downcall descriptor
     * @return The method handle, or {@code null} if the symbol is unavailable
     */
    private static MethodHandle createOptionalHandle(String symbol,
            FunctionDescriptor desc) {
        try {
            MemorySegment addr = openssl_h.SYMBOL_LOOKUP.find(symbol)
                    .orElseThrow(() -> new UnsatisfiedLinkError("unresolved QUIC symbol: " + symbol));
            return Linker.nativeLinker().downcallHandle(addr, desc);
        } catch (Throwable e) {
            ExceptionUtils.handleThrowable(e);
            if (log.isDebugEnabled()) {
                log.debug(sm.getString("quicBindings.optionalSymbolMissing",
                        symbol), e);
            }
            return null;
        }
    }

    // Runs after every handle field above (static initialisers execute in
    // textual order): every symbol this class binds has now been probed by
    // its own createHandle() call, so the availability verdict is simply
    // "nothing failed to bind". Consumers must not read
    // QUIC_AVAILABLE from a static context earlier in this class - there is
    // none, the handle initialisers deliberately bind unconditionally.
    static {
        QuicPlatformSupport platform = QuicPlatformSupport.get();
        boolean platformSupported = platform.isAvailable() &&
                platform.abi().isSupported();
        QUIC_AVAILABLE = MISSING_OPENSSL_SYMBOLS.isEmpty() &&
                FAILED_OPENSSL_BINDINGS.isEmpty() && platformSupported;
        if (!platformSupported) {
            String reason = platform.unavailableReason();
            if (reason == null) {
                if (ValueLayout.ADDRESS.byteSize() != Long.BYTES) {
                    reason = sm.getString("quicPlatform.unsupportedAbi",
                            String.valueOf(
                                    ValueLayout.ADDRESS.byteSize() * 8));
                } else {
                    reason = "OpenSSL QUIC platform ABI is not supported by " +
                            "this platform implementation";
                }
            }
            log.warn(reason);
        }
        if (!MISSING_OPENSSL_SYMBOLS.isEmpty()) {
            log.warn(sm.getString("quicEndpoint.quicBindingsMissingSymbols",
                    String.join(", ", MISSING_OPENSSL_SYMBOLS)));
        }
        if (!FAILED_OPENSSL_BINDINGS.isEmpty()) {
            log.warn(sm.getString("quicEndpoint.quicBindingsBindingFailed",
                    String.join(", ", FAILED_OPENSSL_BINDINGS)));
        }
    }
}
