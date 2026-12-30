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

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemoryLayout.PathElement;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Set;

import org.apache.juli.logging.Log;
import org.apache.juli.logging.LogFactory;
import org.apache.tomcat.util.res.StringManager;

/**
 * FFM bindings for the Cloudflare quiche QUIC library (the {@code quiche} C
 * API, quiche built with the {@code ffi} cargo feature) plus the libc
 * datagram-socket helpers the quiche endpoint needs.
 * <p>
 * All bindings are handwritten downcall handles, mirroring the pattern of
 * {@code org.apache.tomcat.util.net.quic.openssl.QuicBindings}. Signatures are pinned
 * against {@code quiche/include/quiche.h} and the struct layouts below are
 * Linux LP64. Those layouts were validated against quiche 0.30.1 - the C FFI
 * structs are not ABI-stable across quiche releases - so the static
 * initializer gates the loaded library to the 0.30 series at version 0.30.1
 * or later at runtime (see {@link #QUICHE_ABI_SERIES} and
 * {@link #QUICHE_MIN_VERSION}): a library outside that compatibility window
 * is reported as unavailable with a logged error instead of being used with
 * mismatched struct layouts (which would corrupt memory silently).
 * <p>
 * This class is entirely self-contained: it requires only {@code libquiche}
 * (which bundles its own TLS stack) and libc, never libssl.
 * <p>
 * The {@code quiche_send_info.at} pacing hint is not inspected or scheduled by
 * the endpoint's {@code sendLoop()}; packets are sent when they are produced
 * rather than at the recorded pacing time.
 */
public final class QuicheBindings {

    private QuicheBindings() {
        // Utility class - should not be instantiated
    }

    private static final Log log = LogFactory.getLog(QuicheBindings.class);

    private static final StringManager sm = StringManager.getManager(QuicheBindings.class);

    // -------------------------------------------------- Availability check

    /**
     * The quiche version series whose C FFI struct layouts (in particular
     * {@code quiche_recv_info} and {@code quiche_send_info}) the descriptors
     * in this class were validated against. Re-validate the layouts against
     * {@code quiche/include/quiche.h}, then bump both this series constant and
     * {@link #QUICHE_MIN_VERSION} to adopt a newer quiche series; the gate
     * checks both.
     */
    private static final String QUICHE_ABI_SERIES = "0.30";

    /**
     * The minimum quiche version supported within {@link #QUICHE_ABI_SERIES}.
     * 0.30.1 is required because the endpoint relies on its stream FIN,
     * reset, STOP_SENDING and empty-FIN fixes, and binds the
     * {@code quiche_config_set_max_outstanding_sent_packets()} symbol present
     * in 0.30.1 (verified in the pinned 0.30.1 header and {@code ffi.rs};
     * whether 0.30.0 already had it was not verified, but the gate requires
     * at least 0.30.1 regardless). The struct layouts did not change in
     * 0.30.1, so the series constant above still describes the validated ABI.
     * Keep the two constants in the same series; the version gate checks each
     * explicitly.
     */
    private static final String QUICHE_MIN_VERSION = "0.30.1";

    /**
     * Whether quiche (with the {@code ffi} feature symbols) could be loaded
     * and every required symbol this class resolves is present. A quiche build
     * without the ffi feature exposes no C symbols at all and is rejected here,
     * exactly like the OpenSSL probe rejects a libssl without QUIC APIs.
     * The optional {@code recvmmsg} symbol is deliberately excluded: it has a
     * plain-{@code recvmsg} fallback and is gated by {@link #RECV_MMSG}.
     * Computed by the static initialiser after all handle fields above have
     * been created, from the symbol failures recorded while those downcall
     * handles were bound: every required symbol this class binds is probed by
     * the very call that binds it, so the availability check and the
     * bound-symbol set can never drift apart. Later capability probes do not
     * change this verdict.
     */
    private static final boolean SYMBOLS_AVAILABLE;

    /**
     * Required symbols whose lookup or downcall binding failed during static
     * initialisation, populated by {@code createHandle()} and
     * {@code createLibcHandle()}. Empty means every required symbol this class
     * binds is present in the loaded library; optional symbols are excluded.
     */
    private static final Set<String> MISSING_SYMBOLS = new LinkedHashSet<>();

    /**
     * Whether the loaded library's {@code quiche_version()} matched the
     * {@link #QUICHE_ABI_SERIES} / {@link #QUICHE_MIN_VERSION} gate.
     * Assigned by the version static initialiser; combined with
     * {@code SYMBOLS_AVAILABLE} by the later availability static initialiser.
     */
    private static final boolean ABI_COMPATIBLE;

    /**
     * Whether the quiche transport is usable: every required symbol this class
     * resolves is present (optional {@code recvmmsg} excluded), the loaded
     * library passed the ABI version gate (see {@link #QUICHE_ABI_SERIES} and
     * {@link #QUICHE_MIN_VERSION}), the platform is Linux, the JVM is LP64 and
     * the architecture uses the asm-generic/x86 UAPI values.
     */
    static final boolean QUICHE_AVAILABLE;

    /**
     * Linux architectures whose UAPI uses the asm-generic/x86 values for
     * {@code O_NONBLOCK}/{@code O_CLOEXEC}, {@code SOL_SOCKET}/{@code SO_*},
     * and errno. MIPS, Alpha and PA-RISC override these values, so the
     * transport is disabled there.
     */
    private static final Set<String> SUPPORTED_ARCHITECTURES = Set.of(
            "amd64", "x86_64", "aarch64", "arm64", "riscv64",
            "ppc64le", "ppc64");

    /**
     * The {@code quiche_version()} string, or {@code null} if unavailable.
     * Logged at bind time.
     */
    static final String QUICHE_VERSION;

    static final SymbolLookup QUICHE_LOOKUP;

    static {
        SymbolLookup lookup;
        try {
            System.loadLibrary("quiche");
            lookup = Linker.nativeLinker().defaultLookup().or(
                    SymbolLookup.loaderLookup());
        } catch (LinkageError | RuntimeException e) {
            lookup = null;
        }
        QUICHE_LOOKUP = lookup;
        // The symbol availability verdict is not computed here: it needs
        // every handle bound (the handle initialisers follow), and the
        // version string needs quiche_version$handle. Both are resolved by
        // the static initialisers below.
    }

    // -------------------------------------------------- quiche constants

    /** The current QUIC wire version ({@code QUICHE_PROTOCOL_VERSION}). */
    static final int QUICHE_PROTOCOL_VERSION = 0x00000001;

    /** The maximum length of a connection ID. */
    static final int QUICHE_MAX_CONN_ID_LEN = 20;

    /** Maximum connection-ID length representable by the QUIC wire format. */
    private static final int MAX_WIRE_CID_LEN = 255;

    // Error codes (quiche_error), negative range -1..-23. Values per
    // quiche.h (the full enum; only the codes the transport branches on
    // are referenced elsewhere).
    static final int QUICHE_ERR_DONE = -1;
    static final int QUICHE_ERR_BUFFER_TOO_SHORT = -2;
    static final int QUICHE_ERR_UNKNOWN_VERSION = -3;
    static final int QUICHE_ERR_INVALID_FRAME = -4;
    static final int QUICHE_ERR_INVALID_PACKET = -5;
    static final int QUICHE_ERR_INVALID_STATE = -6;
    static final int QUICHE_ERR_INVALID_STREAM_STATE = -7;
    static final int QUICHE_ERR_INVALID_TRANSPORT_PARAM = -8;
    static final int QUICHE_ERR_CRYPTO_FAIL = -9;
    static final int QUICHE_ERR_TLS_FAIL = -10;
    static final int QUICHE_ERR_FLOW_CONTROL = -11;
    static final int QUICHE_ERR_STREAM_LIMIT = -12;
    static final int QUICHE_ERR_FINAL_SIZE = -13;
    static final int QUICHE_ERR_CONGESTION_CONTROL = -14;
    static final int QUICHE_ERR_STREAM_STOPPED = -15;
    static final int QUICHE_ERR_STREAM_RESET = -16;
    static final int QUICHE_ERR_ID_LIMIT = -17;
    static final int QUICHE_ERR_OUT_OF_IDENTIFIERS = -18;
    static final int QUICHE_ERR_KEY_UPDATE = -19;
    static final int QUICHE_ERR_CRYPTO_BUFFER_EXCEEDED = -20;
    static final int QUICHE_ERR_INVALID_ACK_RANGE = -21;
    static final int QUICHE_ERR_OPTIMISTIC_ACK_DETECTED = -22;
    static final int QUICHE_ERR_INVALID_DCID_INITIALIZATION = -23;

    // quiche_header_info() packet-type values (quiche_ffi Type mapping in
    // quiche/src/ffi.rs: Initial=1, Retry=2, Handshake=3, ZeroRTT=4, Short=5,
    // VersionNegotiation=6). Only the types the demultiplexer inspects are
    // bound; these values are the quiche_header_info() output contract, not an
    // enum declared in quiche.h.
    static final int QUICHE_PACKET_TYPE_INITIAL = 1;
    static final int QUICHE_PACKET_TYPE_SHORT = 5;

    /** {@code QUICHE_SHUTDOWN_READ} (STOP_SENDING + drop the read side). */
    static final int QUICHE_SHUTDOWN_READ = 0;
    /** {@code QUICHE_SHUTDOWN_WRITE} (RESET_STREAM + drop the write side). */
    static final int QUICHE_SHUTDOWN_WRITE = 1;

    /**
     * QUIC transport error code CONNECTION_REFUSED (RFC 9000 Section 5.2.2
     * server refusal; Section 20.1 transport error code table), used for
     * server-side connection rejection before the handshake is established
     * (where an application error code cannot be carried).
     */
    static final long QUICHE_TRANSPORT_CONNECTION_REFUSED = 0x02;

    // -------------------------------------------------- Version

    /**
     * {@code const char *quiche_version(void)}
     */
    static final MethodHandle quiche_version$handle =
            createHandle("quiche_version", FunctionDescriptor.of(ValueLayout.ADDRESS));

    /**
     * {@code const char *quiche_version(void)}
     */
    static MemorySegment quiche_version() {
        try {
            return canonicalPointer((MemorySegment) quiche_version$handle.invokeExact());
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * Whether the given {@code quiche_version()} string is inside the
     * supported compatibility window: the major/minor series declared by
     * {@link #QUICHE_ABI_SERIES}, the same series and at least the patch
     * level declared by {@link #QUICHE_MIN_VERSION}. Patch suffixes such as
     * {@code "-rc1"} are accepted; the leading numeric portion is compared.
     *
     * @param version The version string; may be {@code null}
     *
     * @return {@code true} if the version is 0.30.1 or a later 0.30.x patch
     */
    static boolean isVersionCompatible(String version) {
        int[] actual = parseVersion(version);
        int[] series = parseSeries(QUICHE_ABI_SERIES);
        int[] required = parseVersion(QUICHE_MIN_VERSION);
        return actual != null && series != null && required != null &&
                actual[0] == series[0] &&
                actual[1] == series[1] &&
                actual[0] == required[0] &&
                actual[1] == required[1] &&
                actual[2] >= required[2];
    }


    /**
     * Parses the leading numeric major and minor components of a quiche
     * series string such as {@code "0.30"}.
     *
     * @param series The series string; may be {@code null}
     *
     * @return The two components, or {@code null} if the leading components
     *         are not numeric
     */
    private static int[] parseSeries(String series) {
        if (series == null) {
            return null;
        }
        String[] parts = series.split("\\.");
        if (parts.length < 2) {
            return null;
        }
        int major = leadingInt(parts[0]);
        int minor = leadingInt(parts[1]);
        if (major < 0 || minor < 0) {
            return null;
        }
        return new int[] { major, minor };
    }


    /**
     * Parses the leading numeric major, minor and patch components of a
     * dotted version string.
     *
     * @param version The version string; may be {@code null}
     *
     * @return The three components, or {@code null} if fewer than three
     *         numeric components are present
     */
    private static int[] parseVersion(String version) {
        if (version == null) {
            return null;
        }
        String[] parts = version.split("\\.");
        if (parts.length < 3) {
            return null;
        }
        int major = leadingInt(parts[0]);
        int minor = leadingInt(parts[1]);
        int patch = leadingInt(parts[2]);
        if (major < 0 || minor < 0 || patch < 0) {
            return null;
        }
        return new int[] { major, minor, patch };
    }


    private static int leadingInt(String value) {
        int end = 0;
        while (end < value.length() && Character.isDigit(value.charAt(end))) {
            end++;
        }
        if (end == 0) {
            return -1;
        }
        try {
            return Integer.parseInt(value.substring(0, end));
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    static {
        String version = null;
        if (quiche_version$handle != null) {
            try {
                // A NULL return comes back as the address-zero segment; reading
                // it would fault the JVM (an uncatchable SIGSEGV, so the catch
                // below would not help), so skip it and fail closed instead.
                MemorySegment p = quiche_version();
                if (!isNull(p)) {
                    version = readCString(p, 64);
                }
            } catch (Throwable t) {
                // Fail closed: an unreadable version cannot be confirmed
                // ABI-compatible.
                version = null;
            }
        }
        QUICHE_VERSION = version;
        boolean abiCompatible = isVersionCompatible(version);
        if (quiche_version$handle != null && !abiCompatible) {
            log.error(sm.getString("quicheBindings.abiMismatch",
                    String.valueOf(version), QUICHE_ABI_SERIES,
                    QUICHE_MIN_VERSION));
        }
        ABI_COMPATIBLE = abiCompatible;
    }

    // -------------------------------------------------- Config

    /**
     * {@code quiche_config *quiche_config_new(uint32_t version)}
     */
    static final MethodHandle quiche_config_new$handle =
            createHandle("quiche_config_new", FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.JAVA_INT));

    /**
     * {@code quiche_config *quiche_config_new(uint32_t version)}
     */
    static MemorySegment quiche_config_new(int version) {
        try {
            return canonicalPointer(
                    (MemorySegment) quiche_config_new$handle.invokeExact(version));
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code void quiche_config_free(quiche_config *config)}
     */
    static final MethodHandle quiche_config_free$handle =
            createHandle("quiche_config_free", FunctionDescriptor.ofVoid(ValueLayout.ADDRESS));

    /**
     * {@code void quiche_config_free(quiche_config *config)}
     */
    static void quiche_config_free(MemorySegment config) {
        if (config == null) {
            config = MemorySegment.NULL;
        }
        try {
            quiche_config_free$handle.invokeExact(config);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code int quiche_config_load_cert_chain_from_pem_file(quiche_config
     * *config, const char *path)}
     */
    static final MethodHandle quiche_config_load_cert_chain_from_pem_file$handle =
            createHandle("quiche_config_load_cert_chain_from_pem_file",
                    FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS));

    /**
     * {@code int quiche_config_load_cert_chain_from_pem_file(quiche_config
     * *config, const char *path)}
     */
    static int quiche_config_load_cert_chain_from_pem_file(MemorySegment config,
            MemorySegment path) {
        checkNonNullPointer(config, "config");
        checkCString(path, "path");
        try {
            return (int) quiche_config_load_cert_chain_from_pem_file$handle.invokeExact(config, path);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code int quiche_config_load_priv_key_from_pem_file(quiche_config
     * *config, const char *path)}
     */
    static final MethodHandle quiche_config_load_priv_key_from_pem_file$handle =
            createHandle("quiche_config_load_priv_key_from_pem_file",
                    FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS));

    /**
     * {@code int quiche_config_load_priv_key_from_pem_file(quiche_config
     * *config, const char *path)}
     */
    static int quiche_config_load_priv_key_from_pem_file(MemorySegment config,
            MemorySegment path) {
        checkNonNullPointer(config, "config");
        checkCString(path, "path");
        try {
            return (int) quiche_config_load_priv_key_from_pem_file$handle.invokeExact(config, path);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code int quiche_config_load_verify_locations_from_file(quiche_config
     * *config, const char *path)}
     */
    static final MethodHandle quiche_config_load_verify_locations_from_file$handle =
            createHandle("quiche_config_load_verify_locations_from_file",
                    FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS));

    /**
     * {@code int quiche_config_load_verify_locations_from_file(quiche_config
     * *config, const char *path)}
     */
    static int quiche_config_load_verify_locations_from_file(
            MemorySegment config, MemorySegment path) {
        checkNonNullPointer(config, "config");
        checkCString(path, "path");
        try {
            return (int) quiche_config_load_verify_locations_from_file$handle
                    .invokeExact(config, path);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code int quiche_config_load_verify_locations_from_directory(
     * quiche_config *config, const char *path)}
     */
    static final MethodHandle quiche_config_load_verify_locations_from_directory$handle =
            createHandle("quiche_config_load_verify_locations_from_directory",
                    FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS));

    /**
     * {@code int quiche_config_load_verify_locations_from_directory(
     * quiche_config *config, const char *path)}
     */
    static int quiche_config_load_verify_locations_from_directory(
            MemorySegment config, MemorySegment path) {
        checkNonNullPointer(config, "config");
        checkCString(path, "path");
        try {
            return (int) quiche_config_load_verify_locations_from_directory$handle
                    .invokeExact(config, path);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code void quiche_config_verify_peer(quiche_config *config, bool v)}
     */
    static final MethodHandle quiche_config_verify_peer$handle =
            createHandle("quiche_config_verify_peer",
                    FunctionDescriptor.ofVoid(ValueLayout.ADDRESS, ValueLayout.JAVA_BOOLEAN));

    /**
     * {@code void quiche_config_verify_peer(quiche_config *config, bool v)}
     * On a server config, {@code true} requests a client certificate and
     * verifies it when one is presented; a client that presents no
     * certificate is still allowed (the quiche/BoringSSL
     * {@code SSL_VERIFY_PEER} semantics).
     */
    static void quiche_config_verify_peer(MemorySegment config, boolean verify) {
        checkNonNullPointer(config, "config");
        try {
            quiche_config_verify_peer$handle.invokeExact(config, verify);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code int quiche_config_set_application_protos(quiche_config *config,
     * const uint8_t *protos, size_t protos_len)}
     */
    static final MethodHandle quiche_config_set_application_protos$handle =
            createHandle("quiche_config_set_application_protos",
                    FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.JAVA_LONG));

    /**
     * {@code int quiche_config_set_application_protos(quiche_config *config,
     * const uint8_t *protos, size_t protos_len)}
     */
    static int quiche_config_set_application_protos(MemorySegment config,
            MemorySegment protos, long protosLen) {
        checkNonNullPointer(config, "config");
        checkBuffer(protos, protosLen, "protos");
        try {
            return (int) quiche_config_set_application_protos$handle.invokeExact(config,
                    protos, protosLen);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code void quiche_config_set_max_idle_timeout(quiche_config *config,
     * uint64_t v)}
     */
    static final MethodHandle quiche_config_set_max_idle_timeout$handle =
            createHandle("quiche_config_set_max_idle_timeout",
                    FunctionDescriptor.ofVoid(ValueLayout.ADDRESS, ValueLayout.JAVA_LONG));

    /**
     * {@code void quiche_config_set_max_idle_timeout(quiche_config *config,
     * uint64_t v)}
     */
    static void quiche_config_set_max_idle_timeout(MemorySegment config, long v) {
        checkNonNullPointer(config, "config");
        checkNonNegative(v, "maxIdleTimeout");
        try {
            quiche_config_set_max_idle_timeout$handle.invokeExact(config, v);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code void quiche_config_set_max_outstanding_sent_packets(
     * quiche_config *config, size_t max_packets)}
     * <p>
     * Bounds the sent-packet records kept for loss detection. A value of
     * {@code 0} disables the bound; quiche's default is 22,000 packets. If the
     * connection tracks more than the configured number, quiche closes it with
     * a {@code PROTOCOL_VIOLATION} transport error.
     */
    static final MethodHandle quiche_config_set_max_outstanding_sent_packets$handle =
            createHandle("quiche_config_set_max_outstanding_sent_packets",
                    FunctionDescriptor.ofVoid(ValueLayout.ADDRESS, ValueLayout.JAVA_LONG));

    /**
     * {@code void quiche_config_set_max_outstanding_sent_packets(
     * quiche_config *config, size_t max_packets)}
     */
    static void quiche_config_set_max_outstanding_sent_packets(MemorySegment config,
            long maxPackets) {
        checkNonNullPointer(config, "config");
        checkNonNegative(maxPackets, "maxPackets");
        try {
            quiche_config_set_max_outstanding_sent_packets$handle.invokeExact(config,
                    maxPackets);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    // The per-packet UDP payload sizes are deliberately left at quiche's
    // config defaults: no quiche_config_set_max_recv/send_udp_payload_size
    // binding is kept here because nothing calls them. The effective send
    // cap comes from the SEND_BUFFER_SIZE clamp in the endpoint's sendLoop
    // (which also keeps the quiche_send BUFFER_TOO_SHORT path unreachable),
    // read back per connection via quiche_conn_max_send_udp_payload_size.

    /**
     * {@code void quiche_config_set_initial_max_data(quiche_config *config,
     * uint64_t v)}
     */
    static final MethodHandle quiche_config_set_initial_max_data$handle =
            createHandle("quiche_config_set_initial_max_data",
                    FunctionDescriptor.ofVoid(ValueLayout.ADDRESS, ValueLayout.JAVA_LONG));

    /**
     * {@code void quiche_config_set_initial_max_data(quiche_config *config,
     * uint64_t v)}
     */
    static void quiche_config_set_initial_max_data(MemorySegment config, long v) {
        checkNonNullPointer(config, "config");
        checkNonNegative(v, "initialMaxData");
        try {
            quiche_config_set_initial_max_data$handle.invokeExact(config, v);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code void quiche_config_set_initial_max_stream_data_bidi_local
     * (quiche_config *config, uint64_t v)}
     */
    static final MethodHandle quiche_config_set_initial_max_stream_data_bidi_local$handle =
            createHandle("quiche_config_set_initial_max_stream_data_bidi_local",
                    FunctionDescriptor.ofVoid(ValueLayout.ADDRESS, ValueLayout.JAVA_LONG));

    /**
     * {@code void quiche_config_set_initial_max_stream_data_bidi_local
     * (quiche_config *config, uint64_t v)}
     */
    static void quiche_config_set_initial_max_stream_data_bidi_local(
            MemorySegment config, long v) {
        checkNonNullPointer(config, "config");
        checkNonNegative(v, "initialMaxStreamDataBidiLocal");
        try {
            quiche_config_set_initial_max_stream_data_bidi_local$handle.invokeExact(config, v);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code void quiche_config_set_initial_max_stream_data_bidi_remote
     * (quiche_config *config, uint64_t v)}
     */
    static final MethodHandle quiche_config_set_initial_max_stream_data_bidi_remote$handle =
            createHandle("quiche_config_set_initial_max_stream_data_bidi_remote",
                    FunctionDescriptor.ofVoid(ValueLayout.ADDRESS, ValueLayout.JAVA_LONG));

    /**
     * {@code void quiche_config_set_initial_max_stream_data_bidi_remote
     * (quiche_config *config, uint64_t v)}
     */
    static void quiche_config_set_initial_max_stream_data_bidi_remote(
            MemorySegment config, long v) {
        checkNonNullPointer(config, "config");
        checkNonNegative(v, "initialMaxStreamDataBidiRemote");
        try {
            quiche_config_set_initial_max_stream_data_bidi_remote$handle.invokeExact(config, v);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code void quiche_config_set_initial_max_stream_data_uni(quiche_config
     * *config, uint64_t v)}
     */
    static final MethodHandle quiche_config_set_initial_max_stream_data_uni$handle =
            createHandle("quiche_config_set_initial_max_stream_data_uni",
                    FunctionDescriptor.ofVoid(ValueLayout.ADDRESS, ValueLayout.JAVA_LONG));

    /**
     * {@code void quiche_config_set_initial_max_stream_data_uni(quiche_config
     * *config, uint64_t v)}
     */
    static void quiche_config_set_initial_max_stream_data_uni(MemorySegment config,
            long v) {
        checkNonNullPointer(config, "config");
        checkNonNegative(v, "initialMaxStreamDataUni");
        try {
            quiche_config_set_initial_max_stream_data_uni$handle.invokeExact(config, v);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code void quiche_config_set_initial_max_streams_bidi(quiche_config
     * *config, uint64_t v)}
     */
    static final MethodHandle quiche_config_set_initial_max_streams_bidi$handle =
            createHandle("quiche_config_set_initial_max_streams_bidi",
                    FunctionDescriptor.ofVoid(ValueLayout.ADDRESS, ValueLayout.JAVA_LONG));

    /**
     * {@code void quiche_config_set_initial_max_streams_bidi(quiche_config
     * *config, uint64_t v)}
     */
    static void quiche_config_set_initial_max_streams_bidi(MemorySegment config, long v) {
        checkNonNullPointer(config, "config");
        checkNonNegative(v, "initialMaxStreamsBidi");
        try {
            quiche_config_set_initial_max_streams_bidi$handle.invokeExact(config, v);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code void quiche_config_set_initial_max_streams_uni(quiche_config
     * *config, uint64_t v)}
     */
    static final MethodHandle quiche_config_set_initial_max_streams_uni$handle =
            createHandle("quiche_config_set_initial_max_streams_uni",
                    FunctionDescriptor.ofVoid(ValueLayout.ADDRESS, ValueLayout.JAVA_LONG));

    /**
     * {@code void quiche_config_set_initial_max_streams_uni(quiche_config
     * *config, uint64_t v)}
     */
    static void quiche_config_set_initial_max_streams_uni(MemorySegment config, long v) {
        checkNonNullPointer(config, "config");
        checkNonNegative(v, "initialMaxStreamsUni");
        try {
            quiche_config_set_initial_max_streams_uni$handle.invokeExact(config, v);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    // -------------------------------------------------- Demux / version negotiation

    /**
     * Validates a native out-parameter segment: the native side dereferences
     * the pointer unconditionally, so it must be a non-null FFM segment with at
     * least {@code minBytes} bytes. A caller regression would otherwise be a
     * native NULL/short write (a crash or silent memory corruption). Matches
     * the defensive checks of {@code quiche_conn_new_scid}.
     *
     * @param segment  the out-parameter segment
     * @param minBytes the minimum size the native write requires
     * @param name     the parameter name for the diagnostic
     * @throws IllegalArgumentException if the segment is null/NULL or too small
     */
    private static void checkOutParam(MemorySegment segment, long minBytes,
            String name) {
        requireSegment(segment, minBytes, name);
    }


    /**
     * Returns whether a segment is Java {@code null} or has a native address of
     * zero. Checking the address directly keeps the test independent of the
     * segment's span and of FFM implementation equality details.
     *
     * @param segment The segment, possibly {@code null}
     *
     * @return {@code true} if the segment must not be dereferenced
     */
    private static boolean isNull(MemorySegment segment) {
        return segment == null || segment.address() == 0;
    }


    /**
     * Canonicalizes a pointer returned by a downcall to the standard NULL
     * segment. This keeps pointer results consistent for callers and avoids
     * propagating implementation-specific span representations.
     *
     * @param pointer The returned pointer
     *
     * @return {@code MemorySegment.NULL} for a null address, otherwise the
     *         original segment
     */
    private static MemorySegment canonicalPointer(MemorySegment pointer) {
        return isNull(pointer) ? MemorySegment.NULL : pointer;
    }


    /**
     * Validates that a Java segment is non-null, non-NULL and at least
     * {@code minBytes} long.
     *
     * @param segment  The segment
     * @param minBytes The minimum byte size
     * @param name     The parameter name for the diagnostic
     * @throws IllegalArgumentException If the segment is null/NULL or too small
     */
    private static void requireSegment(MemorySegment segment, long minBytes,
            String name) {
        if (isNull(segment) ||
                segment.byteSize() < minBytes) {
            throw new IllegalArgumentException(name +
                    " must be a non-null segment of at least " + minBytes +
                    " byte(s)");
        }
    }


    /**
     * Validates the leading msghdr fields of a raw recvmsg/sendmsg call:
     * non-negative lengths and non-NULL pointers whenever a name, iovec array
     * or control buffer is referenced. Each iovec is checked as well: a
     * negative length or a NULL base with a positive length must not reach the
     * kernel, where it would become an out-of-bounds native access.
     *
     * @param msg  The msghdr segment
     * @param name The parameter name for diagnostics
     * @throws IllegalArgumentException If the segment is too small or a
     *                                  referenced length/pointer is invalid
     */
    private static void validateMsghdr(MemorySegment msg, String name) {
        requireSegment(msg, MSGHDR_LAYOUT.byteSize(), name);
        long iovlen = msg.get(ValueLayout.JAVA_LONG, MSGHDR_IOVLEN);
        if (iovlen < 0 || iovlen > GSO_MAX_BATCH) {
            throw new IllegalArgumentException(name + " msg_iovlen " +
                    iovlen + " is outside the binding's 0.." + GSO_MAX_BATCH +
                    " iovec capacity");
        }
        if (iovlen > 0) {
            long iovBytes = iovlen * IOVEC_LAYOUT.byteSize();
            MemorySegment iov = msg.get(ValueLayout.ADDRESS, MSGHDR_IOV);
            checkPointerCapacity(iov, iovBytes, name + ".msg_iov");
            if (iov.byteSize() == 0) {
                // ADDRESS fields read from a struct are native pointers and
                // therefore have no Java span. Give the iovec array a bounded
                // view so its entries can be validated before the syscall.
                iov = iov.reinterpret(iovBytes);
            }
            for (long i = 0; i < iovlen; i++) {
                long offset = i * IOVEC_LAYOUT.byteSize();
                long len = iov.get(ValueLayout.JAVA_LONG,
                        offset + IOVEC_LEN);
                if (len < 0) {
                    throw new IllegalArgumentException(name + ".msg_iov[" + i +
                            "].iov_len must be non-negative: " + len);
                }
                if (len > 0) {
                    checkPointerCapacity(iov.get(ValueLayout.ADDRESS,
                            offset + IOVEC_BASE), len,
                            name + ".msg_iov[" + i + "].iov_base");
                }
            }
        }
        long controllen = msg.get(ValueLayout.JAVA_LONG, MSGHDR_CONTROLLEN);
        if (controllen < 0 || controllen > CMSG_SPACE) {
            throw new IllegalArgumentException(name + " msg_controllen " +
                    controllen + " is outside the binding's control-buffer capacity");
        }
        if (controllen > 0) {
            checkPointerCapacity(msg.get(ValueLayout.ADDRESS, MSGHDR_CONTROL),
                    controllen, name + ".msg_control");
        }
        int namelen = msg.get(ValueLayout.JAVA_INT, MSGHDR_NAMELEN);
        if (namelen < 0 || namelen > SOCKADDR_STORAGE_SIZE) {
            throw new IllegalArgumentException(name + " msg_namelen " +
                    namelen + " is outside the sockaddr storage capacity");
        }
        if (namelen > 0) {
            checkPointerCapacity(msg.get(ValueLayout.ADDRESS, MSGHDR_NAME),
                    namelen, name + ".msg_name");
        }
    }


    /**
     * Validates a native pointer and, when the FFM segment retains a Java
     * span, the capacity needed by the native operation. Downcall-produced
     * pointers have a zero Java span; their allocation is the caller's native
     * contract and cannot be measured here.
     *
     * @param pointer  The native pointer
     * @param required Required byte capacity
     * @param name     The parameter name for the diagnostic
     */
    private static void checkPointerCapacity(MemorySegment pointer, long required,
            String name) {
        checkNonNullPointer(pointer, name);
        if (pointer.byteSize() > 0 && required > pointer.byteSize()) {
            throw new IllegalArgumentException(name + " requires " + required +
                    " bytes but the segment holds " + pointer.byteSize());
        }
    }


    /**
     * Validates that an opaque native pointer is non-null and non-NULL. Its
     * byte size is not checked because a pointer returned by a native downcall
     * carries no Java span.
     *
     * @param pointer The native pointer
     * @param name    The parameter name for the diagnostic
     * @throws IllegalArgumentException If the pointer is null/NULL
     */
    private static void checkNonNullPointer(MemorySegment pointer, String name) {
        if (isNull(pointer)) {
            throw new IllegalArgumentException(name + " must be non-NULL");
        }
    }


    /**
     * Validates a Java signed value that is passed to a native unsigned
     * parameter. A negative value would otherwise be sign-extended into a very
     * large native value instead of being rejected by the binding.
     *
     * @param value The value to validate
     * @param name  The parameter name for the diagnostic
     * @throws IllegalArgumentException If the value is negative
     */
    private static void checkNonNegative(long value, String name) {
        if (value < 0) {
            throw new IllegalArgumentException(name + " must be non-negative: " +
                    value);
        }
    }


    /**
     * Validates a pointer/length pair against the Java segment's byte size.
     *
     * @param segment The buffer segment
     * @param length  The native length that will be passed alongside it
     * @param name    The parameter name for the diagnostic
     * @throws IllegalArgumentException If the segment is null/NULL or the
     *                                  length is negative or beyond the segment
     */
    private static void checkBuffer(MemorySegment segment, long length,
            String name) {
        if (isNull(segment)) {
            throw new IllegalArgumentException(name + " must be non-NULL");
        }
        if (length < 0 || length > segment.byteSize()) {
            throw new IllegalArgumentException(name + " length " + length +
                    " is outside the buffer size " + segment.byteSize());
        }
    }


    /**
     * Validates a C string supplied to a native API. The segment must contain
     * exactly one NUL terminator, as the final byte; an embedded NUL could make
     * Java and native code operate on different pathnames.
     *
     * @param value The string segment
     * @param name  The parameter name for the diagnostic
     *
     * @throws IllegalArgumentException If the segment is null, empty, or does
     *                                  not have exactly one trailing NUL
     */
    private static void checkCString(MemorySegment value, String name) {
        checkNonNullPointer(value, name);
        long size = value.byteSize();
        if (size == 0) {
            throw new IllegalArgumentException(name +
                    " must be a non-empty NUL-terminated string");
        }
        for (long i = 0; i < size; i++) {
            if (value.get(ValueLayout.JAVA_BYTE, i) == 0) {
                if (i != size - 1) {
                    throw new IllegalArgumentException(name +
                            " contains an embedded NUL");
                }
                validateUtf8(value, name);
                return;
            }
        }
        throw new IllegalArgumentException(name +
                " is not NUL-terminated within its segment");
    }


    private static void validateUtf8(MemorySegment value, String name) {
        try {
            StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(value.asByteBuffer());
        } catch (CharacterCodingException e) {
            throw new IllegalArgumentException(name + " is not valid UTF-8", e);
        }
    }


    /**
     * Reads a native C string without allowing the scan to pass {@code maxBytes}.
     * Native downcall results have no Java span, so the bounded reinterpretation
     * is only a read bound; callers must still provide a valid native string.
     *
     * @param pointer  The native string pointer
     * @param maxBytes Maximum number of bytes to inspect, including the NUL
     *
     * @return The string, or {@code null} for a NULL pointer or an unterminated
     *         string within the bound
     */
    private static String readCString(MemorySegment pointer, long maxBytes) {
        if (isNull(pointer) || maxBytes <= 0) {
            return null;
        }
        MemorySegment bounded = pointer.reinterpret(maxBytes);
        for (long i = 0; i < maxBytes; i++) {
            if (bounded.get(ValueLayout.JAVA_BYTE, i) == 0) {
                return bounded.getString(0);
            }
        }
        return null;
    }


    /**
     * Validates the seed capacity stored in a header-info length slot against
     * the corresponding output buffer.
     *
     * @param outBuf The header output buffer
     * @param capSeg The checked 8-byte capacity segment
     * @param name   The parameter name for the diagnostic
     * @throws IllegalArgumentException If the output buffer is null/NULL or the
     *                                  seeded capacity is negative or beyond it
     */
    private static void checkHeaderOutputBuffer(MemorySegment outBuf,
            MemorySegment capSeg, String name) {
        if (isNull(outBuf)) {
            throw new IllegalArgumentException(
                    name + " must be a non-NULL buffer");
        }
        long cap = capSeg.get(ValueLayout.JAVA_LONG, 0);
        if (cap < 0 || cap > outBuf.byteSize()) {
            throw new IllegalArgumentException(name + " capacity " + cap +
                    " is outside the output buffer size " +
                    outBuf.byteSize());
        }
    }

    /**
     * {@code int quiche_header_info(const uint8_t *buf, size_t buf_len, size_t
     * dcil, uint32_t *version, uint8_t *type, uint8_t *scid, size_t *scid_len,
     * uint8_t *dcid, size_t *dcid_len, uint8_t *token, size_t *token_len)}
     */
    static final MethodHandle quiche_header_info$handle =
            createHandle("quiche_header_info",
                    FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG,
                            ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.ADDRESS,
                            ValueLayout.ADDRESS, ValueLayout.ADDRESS));

    /**
     * {@code int quiche_header_info(const uint8_t *buf, size_t buf_len, size_t
     * dcil, uint32_t *version, uint8_t *type, uint8_t *scid, size_t *scid_len,
     * uint8_t *dcid, size_t *dcid_len, uint8_t *token, size_t *token_len)}
     * <p>
     * The {@code scid_len}/{@code dcid_len}/{@code token_len} parameters are
     * in/out capacity values: callers must seed each with the byte size of the
     * corresponding output buffer. Native returns -1 with the field unwritten
     * when a packet's field exceeds the seeded capacity, and a seeded capacity
     * larger than the buffer itself would permit a native out-of-bounds write
     * (the seeded capacity is used to build the destination slice before the
     * actual field length is copied). Because native writes the version/type
     * and earlier fields before checking a later field's capacity, a return of
     * {@code -1} can leave those earlier output fields already written.
     */
    static int quiche_header_info(MemorySegment buf, long bufLen, long dcil,
            MemorySegment version, MemorySegment type, MemorySegment scid,
            MemorySegment scidLen, MemorySegment dcid, MemorySegment dcidLen,
            MemorySegment token, MemorySegment tokenLen) {
        checkOutParam(version, 4, "version");
        checkOutParam(type, 1, "type");
        checkOutParam(scidLen, 8, "scidLen");
        checkOutParam(dcidLen, 8, "dcidLen");
        checkOutParam(tokenLen, 8, "tokenLen");
        checkBuffer(buf, bufLen, "buf");
        if (dcil < 0 || dcil > bufLen || dcil > MAX_WIRE_CID_LEN) {
            throw new IllegalArgumentException("dcil " + dcil +
                    " is outside the packet buffer or wire CID range");
        }
        checkHeaderOutputBuffer(scid, scidLen, "scid");
        checkHeaderOutputBuffer(dcid, dcidLen, "dcid");
        checkHeaderOutputBuffer(token, tokenLen, "token");
        try {
            return (int) quiche_header_info$handle.invokeExact(buf, bufLen, dcil,
                    version, type, scid, scidLen, dcid, dcidLen, token, tokenLen);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code bool quiche_version_is_supported(uint32_t version)}
     */
    static final MethodHandle quiche_version_is_supported$handle =
            createHandle("quiche_version_is_supported",
                    FunctionDescriptor.of(ValueLayout.JAVA_BOOLEAN, ValueLayout.JAVA_INT));

    /**
     * {@code bool quiche_version_is_supported(uint32_t version)}
     */
    static boolean quiche_version_is_supported(int version) {
        try {
            return (boolean) quiche_version_is_supported$handle.invokeExact(version);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code ssize_t quiche_negotiate_version(const uint8_t *scid, size_t
     * scid_len, const uint8_t *dcid, size_t dcid_len, uint8_t *out, size_t
     * out_len)}
     */
    static final MethodHandle quiche_negotiate_version$handle =
            createHandle("quiche_negotiate_version",
                    FunctionDescriptor.of(ValueLayout.JAVA_LONG, ValueLayout.ADDRESS, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS,
                            ValueLayout.JAVA_LONG, ValueLayout.ADDRESS, ValueLayout.JAVA_LONG));

    /**
     * {@code ssize_t quiche_negotiate_version(const uint8_t *scid, size_t
     * scid_len, const uint8_t *dcid, size_t dcid_len, uint8_t *out, size_t
     * out_len)}
     */
    static long quiche_negotiate_version(MemorySegment scid, long scidLen,
            MemorySegment dcid, long dcidLen, MemorySegment out, long outLen) {
        checkBuffer(scid, scidLen, "scid");
        checkBuffer(dcid, dcidLen, "dcid");
        checkBuffer(out, outLen, "out");
        if (scidLen > MAX_WIRE_CID_LEN || dcidLen > MAX_WIRE_CID_LEN) {
            throw new IllegalArgumentException(
                    "Connection IDs must fit the one-byte wire length");
        }
        try {
            return (long) quiche_negotiate_version$handle.invokeExact(scid, scidLen,
                    dcid, dcidLen, out, outLen);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    // -------------------------------------------------- Connection lifecycle

    /**
     * {@code quiche_conn *quiche_accept(const uint8_t *scid, size_t scid_len,
     * const uint8_t *odcid, size_t odcid_len, const struct sockaddr *local,
     * socklen_t local_len, const struct sockaddr *peer, socklen_t peer_len,
     * quiche_config *config)}
     */
    static final MethodHandle quiche_accept$handle =
            createHandle("quiche_accept",
                    FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
                            ValueLayout.ADDRESS, ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_INT, ValueLayout.ADDRESS));

    /**
     * {@code quiche_conn *quiche_accept(const uint8_t *scid, size_t scid_len,
     * const uint8_t *odcid, size_t odcid_len, const struct sockaddr *local,
     * socklen_t local_len, const struct sockaddr *peer, socklen_t peer_len,
     * quiche_config *config)}
     */
    static MemorySegment quiche_accept(MemorySegment scid, long scidLen,
            MemorySegment odcid, long odcidLen, MemorySegment local, int localLen,
            MemorySegment peer, int peerLen, MemorySegment config) {
        checkBuffer(scid, scidLen, "scid");
        if (scidLen > QUICHE_MAX_CONN_ID_LEN) {
            throw new IllegalArgumentException(
                    "scid must not exceed " + QUICHE_MAX_CONN_ID_LEN + " bytes");
        }
        if (odcid == null) {
            odcid = MemorySegment.NULL;
        }
        if (isNull(odcid)) {
            if (odcidLen != 0) {
                throw new IllegalArgumentException(
                        "odcid is NULL but odcidLen is " + odcidLen);
            }
        } else {
            checkBuffer(odcid, odcidLen, "odcid");
            if (odcidLen > QUICHE_MAX_CONN_ID_LEN) {
                throw new IllegalArgumentException(
                        "odcid must not exceed " + QUICHE_MAX_CONN_ID_LEN +
                        " bytes");
            }
        }
        requireSockaddrContract(local, localLen);
        requireSockaddrContract(peer, peerLen);
        checkNonNullPointer(config, "config");
        try {
            return canonicalPointer((MemorySegment) quiche_accept$handle.invokeExact(
                    scid, scidLen, odcid, odcidLen, local, localLen, peer, peerLen,
                    config));
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code void quiche_conn_free(quiche_conn *conn)}
     */
    static final MethodHandle quiche_conn_free$handle =
            createHandle("quiche_conn_free", FunctionDescriptor.ofVoid(ValueLayout.ADDRESS));

    /**
     * {@code void quiche_conn_free(quiche_conn *conn)}
     */
    static void quiche_conn_free(MemorySegment conn) {
        if (conn == null) {
            conn = MemorySegment.NULL;
        }
        try {
            quiche_conn_free$handle.invokeExact(conn);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code ssize_t quiche_conn_recv(quiche_conn *conn, uint8_t *buf, size_t
     * buf_len, const quiche_recv_info *info)}
     */
    static final MethodHandle quiche_conn_recv$handle =
            createHandle("quiche_conn_recv",
                    FunctionDescriptor.of(ValueLayout.JAVA_LONG, ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS));

    /**
     * {@code ssize_t quiche_conn_recv(quiche_conn *conn, uint8_t *buf, size_t
     * buf_len, const quiche_recv_info *info)}
     */
    static long quiche_conn_recv(MemorySegment conn, MemorySegment buf, long bufLen,
            MemorySegment info) {
        checkNonNullPointer(conn, "conn");
        checkBuffer(buf, bufLen, "buf");
        checkOutParam(info, RECV_INFO_SIZE, "info");
        validateRecvInfoSockaddr(info, RECV_INFO_FROM, RECV_INFO_FROM_LEN, "from");
        validateRecvInfoSockaddr(info, RECV_INFO_TO, RECV_INFO_TO_LEN, "to");
        try {
            return (long) quiche_conn_recv$handle.invokeExact(conn, buf, bufLen, info);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code ssize_t quiche_conn_send(quiche_conn *conn, uint8_t *out, size_t
     * out_len, quiche_send_info *out_info)}
     */
    static final MethodHandle quiche_conn_send$handle =
            createHandle("quiche_conn_send",
                    FunctionDescriptor.of(ValueLayout.JAVA_LONG, ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS));

    /**
     * {@code ssize_t quiche_conn_send(quiche_conn *conn, uint8_t *out, size_t
     * out_len, quiche_send_info *out_info)}
     */
    static long quiche_conn_send(MemorySegment conn, MemorySegment out, long outLen,
            MemorySegment outInfo) {
        checkNonNullPointer(conn, "conn");
        checkBuffer(out, outLen, "out");
        checkOutParam(outInfo, SEND_INFO_SIZE, "outInfo");
        try {
            return (long) quiche_conn_send$handle.invokeExact(conn, out, outLen, outInfo);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code size_t quiche_conn_max_send_udp_payload_size(const quiche_conn
     * *conn)}
     */
    static final MethodHandle quiche_conn_max_send_udp_payload_size$handle =
            createHandle("quiche_conn_max_send_udp_payload_size",
                    FunctionDescriptor.of(ValueLayout.JAVA_LONG, ValueLayout.ADDRESS));

    /**
     * {@code size_t quiche_conn_max_send_udp_payload_size(const quiche_conn
     * *conn)}
     */
    static long quiche_conn_max_send_udp_payload_size(MemorySegment conn) {
        checkNonNullPointer(conn, "conn");
        try {
            return (long) quiche_conn_max_send_udp_payload_size$handle.invokeExact(conn);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    // -------------------------------------------------- Connection state

    /**
     * {@code bool quiche_conn_is_established(const quiche_conn *conn)}
     */
    static final MethodHandle quiche_conn_is_established$handle =
            createHandle("quiche_conn_is_established",
                    FunctionDescriptor.of(ValueLayout.JAVA_BOOLEAN, ValueLayout.ADDRESS));

    /**
     * {@code bool quiche_conn_is_established(const quiche_conn *conn)}
     */
    static boolean quiche_conn_is_established(MemorySegment conn) {
        checkNonNullPointer(conn, "conn");
        try {
            return (boolean) quiche_conn_is_established$handle.invokeExact(conn);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code bool quiche_conn_is_closed(const quiche_conn *conn)}
     */
    static final MethodHandle quiche_conn_is_closed$handle =
            createHandle("quiche_conn_is_closed",
                    FunctionDescriptor.of(ValueLayout.JAVA_BOOLEAN, ValueLayout.ADDRESS));

    /**
     * {@code bool quiche_conn_is_closed(const quiche_conn *conn)}
     */
    static boolean quiche_conn_is_closed(MemorySegment conn) {
        checkNonNullPointer(conn, "conn");
        try {
            return (boolean) quiche_conn_is_closed$handle.invokeExact(conn);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code bool quiche_conn_is_draining(const quiche_conn *conn)}
     */
    static final MethodHandle quiche_conn_is_draining$handle =
            createHandle("quiche_conn_is_draining",
                    FunctionDescriptor.of(ValueLayout.JAVA_BOOLEAN, ValueLayout.ADDRESS));

    /**
     * {@code bool quiche_conn_is_draining(const quiche_conn *conn)}
     */
    static boolean quiche_conn_is_draining(MemorySegment conn) {
        checkNonNullPointer(conn, "conn");
        try {
            return (boolean) quiche_conn_is_draining$handle.invokeExact(conn);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code uint64_t quiche_conn_timeout_as_millis(const quiche_conn *conn)}
     * <p>
     * quiche returns {@code u64::MAX} - which arrives as {@code -1}
     * through the signed JAVA_LONG read - when the connection has no
     * timer armed. The negative value is that sentinel, not an error: a
     * timer-less connection has no deadline to honour, so it must not be
     * folded into a wait minimum.
     */
    static final MethodHandle quiche_conn_timeout_as_millis$handle =
            createHandle("quiche_conn_timeout_as_millis",
                    FunctionDescriptor.of(ValueLayout.JAVA_LONG, ValueLayout.ADDRESS));

    /**
     * {@code uint64_t quiche_conn_timeout_as_millis(const quiche_conn *conn)}
     * <p>
     * A negative result is the {@code u64::MAX} sentinel for a disarmed
     * timer, not an error.
     */
    static long quiche_conn_timeout_as_millis(MemorySegment conn) {
        checkNonNullPointer(conn, "conn");
        try {
            return (long) quiche_conn_timeout_as_millis$handle.invokeExact(conn);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code void quiche_conn_on_timeout(quiche_conn *conn)}
     */
    static final MethodHandle quiche_conn_on_timeout$handle =
            createHandle("quiche_conn_on_timeout", FunctionDescriptor.ofVoid(ValueLayout.ADDRESS));

    /**
     * {@code void quiche_conn_on_timeout(quiche_conn *conn)}
     */
    static void quiche_conn_on_timeout(MemorySegment conn) {
        checkNonNullPointer(conn, "conn");
        try {
            quiche_conn_on_timeout$handle.invokeExact(conn);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code int quiche_conn_close(quiche_conn *conn, bool app, uint64_t err,
     * const uint8_t *reason, size_t reason_len)}
     */
    static final MethodHandle quiche_conn_close$handle =
            createHandle("quiche_conn_close",
                    FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_BOOLEAN, ValueLayout.JAVA_LONG,
                            ValueLayout.ADDRESS, ValueLayout.JAVA_LONG));

    /**
     * {@code int quiche_conn_close(quiche_conn *conn, bool app, uint64_t err,
     * const uint8_t *reason, size_t reason_len)}
     */
    static int quiche_conn_close(MemorySegment conn, boolean app, long err,
            MemorySegment reason, long reasonLen) {
        checkNonNullPointer(conn, "conn");
        if (reason == null) {
            reason = MemorySegment.NULL;
        }
        if (isNull(reason)) {
            if (reasonLen != 0) {
                throw new IllegalArgumentException(
                        "NULL reason requires reasonLen == 0, got " + reasonLen);
            }
        } else {
            checkBuffer(reason, reasonLen, "reason");
        }
        try {
            return (int) quiche_conn_close$handle.invokeExact(conn, app, err, reason,
                    reasonLen);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code bool quiche_conn_peer_error(const quiche_conn *conn, bool
     * *is_app, uint64_t *error_code, const uint8_t **reason, size_t
     * *reason_len)}
     */
    static final MethodHandle quiche_conn_peer_error$handle =
            createHandle("quiche_conn_peer_error",
                    FunctionDescriptor.of(ValueLayout.JAVA_BOOLEAN, ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.ADDRESS,
                            ValueLayout.ADDRESS, ValueLayout.ADDRESS));

    /**
     * {@code bool quiche_conn_peer_error(const quiche_conn *conn, bool
     * *is_app, uint64_t *error_code, const uint8_t **reason, size_t
     * *reason_len)}
     */
    static boolean quiche_conn_peer_error(MemorySegment conn, MemorySegment isApp,
            MemorySegment errorCode, MemorySegment reason, MemorySegment reasonLen) {
        checkNonNullPointer(conn, "conn");
        checkOutParam(isApp, 1, "isApp");
        checkOutParam(errorCode, 8, "errorCode");
        checkOutParam(reason, 8, "reason");
        checkOutParam(reasonLen, 8, "reasonLen");
        try {
            return (boolean) quiche_conn_peer_error$handle.invokeExact(conn, isApp,
                    errorCode, reason, reasonLen);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code bool quiche_conn_local_error(const quiche_conn *conn, bool
     * *is_app, uint64_t *error_code, const uint8_t **reason, size_t
     * *reason_len)}
     */
    static final MethodHandle quiche_conn_local_error$handle =
            createHandle("quiche_conn_local_error",
                    FunctionDescriptor.of(ValueLayout.JAVA_BOOLEAN, ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.ADDRESS,
                            ValueLayout.ADDRESS, ValueLayout.ADDRESS));

    /**
     * {@code bool quiche_conn_local_error(const quiche_conn *conn, bool
     * *is_app, uint64_t *error_code, const uint8_t **reason, size_t
     * *reason_len)}
     */
    static boolean quiche_conn_local_error(MemorySegment conn, MemorySegment isApp,
            MemorySegment errorCode, MemorySegment reason, MemorySegment reasonLen) {
        checkNonNullPointer(conn, "conn");
        checkOutParam(isApp, 1, "isApp");
        checkOutParam(errorCode, 8, "errorCode");
        checkOutParam(reason, 8, "reason");
        checkOutParam(reasonLen, 8, "reasonLen");
        try {
            return (boolean) quiche_conn_local_error$handle.invokeExact(conn, isApp,
                    errorCode, reason, reasonLen);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code void quiche_conn_application_proto(const quiche_conn *conn, const
     * uint8_t **out, size_t *out_len)}
     */
    static final MethodHandle quiche_conn_application_proto$handle =
            createHandle("quiche_conn_application_proto",
                    FunctionDescriptor.ofVoid(ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.ADDRESS));

    /**
     * {@code void quiche_conn_application_proto(const quiche_conn *conn, const
     * uint8_t **out, size_t *out_len)}
     */
    static void quiche_conn_application_proto(MemorySegment conn, MemorySegment out,
            MemorySegment outLen) {
        checkNonNullPointer(conn, "conn");
        checkOutParam(out, 8, "out");
        checkOutParam(outLen, 8, "outLen");
        try {
            quiche_conn_application_proto$handle.invokeExact(conn, out, outLen);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code void quiche_conn_server_name(const quiche_conn *conn, const
     * uint8_t **out, size_t *out_len)}
     */
    static final MethodHandle quiche_conn_server_name$handle =
            createHandle("quiche_conn_server_name",
                    FunctionDescriptor.ofVoid(ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.ADDRESS));

    /**
     * {@code void quiche_conn_server_name(const quiche_conn *conn, const
     * uint8_t **out, size_t *out_len)}
     */
    static void quiche_conn_server_name(MemorySegment conn, MemorySegment out,
            MemorySegment outLen) {
        checkNonNullPointer(conn, "conn");
        checkOutParam(out, 8, "out");
        checkOutParam(outLen, 8, "outLen");
        try {
            quiche_conn_server_name$handle.invokeExact(conn, out, outLen);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code void quiche_conn_peer_cert(const quiche_conn *conn, const
     * uint8_t **out, size_t *out_len)}
     * Returns the peer's leaf certificate (if any) as a borrowed DER buffer.
     * The quiche 0.30.1 API exposes only the leaf, not the full chain. When no
     * peer certificate exists the out pointer is left untouched and the length
     * is set to 0 (this is not an error); callers should still initialise both
     * before the call.
     */
    static final MethodHandle quiche_conn_peer_cert$handle =
            createHandle("quiche_conn_peer_cert",
                    FunctionDescriptor.ofVoid(ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.ADDRESS));

    /**
     * {@code void quiche_conn_peer_cert(const quiche_conn *conn, const
     * uint8_t **out, size_t *out_len)}
     */
    static void quiche_conn_peer_cert(MemorySegment conn, MemorySegment out,
            MemorySegment outLen) {
        checkNonNullPointer(conn, "conn");
        checkOutParam(out, 8, "out");
        checkOutParam(outLen, 8, "outLen");
        try {
            quiche_conn_peer_cert$handle.invokeExact(conn, out, outLen);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code int quiche_conn_new_scid(quiche_conn *conn, const uint8_t *scid,
     * size_t scid_len, const uint8_t *reset_token, bool retire_if_needed,
     * uint64_t *scid_seq)}
     */
    static final MethodHandle quiche_conn_new_scid$handle =
            createHandle("quiche_conn_new_scid",
                    FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS,
                            ValueLayout.ADDRESS, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS,
                            ValueLayout.JAVA_BOOLEAN, ValueLayout.ADDRESS));

    /**
     * {@code int quiche_conn_new_scid(quiche_conn *conn, const uint8_t *scid,
     * size_t scid_len, const uint8_t *reset_token, bool retire_if_needed,
     * uint64_t *scid_seq)}
     * <p>
     * quiche reads exactly 16 bytes from {@code resetToken} (the C API exposes
     * no length parameter), so it must point to a buffer of at least 16 bytes
     * and never be {@code NULL}; a shorter buffer is an out-of-bounds native
     * read. {@code scidLen} must be positive and {@code scid} must be non-NULL
     * with at least {@code scidLen} bytes. {@code scidSeqOut} must be a non-NULL
     * buffer of at least 8 bytes for quiche's {@code uint64_t} result.
     */
    static int quiche_conn_new_scid(MemorySegment conn, MemorySegment scid,
            long scidLen, MemorySegment resetToken, boolean retireIfNeeded,
            MemorySegment scidSeqOut) {
        checkNonNullPointer(conn, "conn");
        if (isNull(resetToken) ||
                resetToken.byteSize() < 16) {
            throw new IllegalArgumentException(
                    "resetToken must be a non-NULL buffer of at least 16 bytes");
        }
        // quiche reads scid_len bytes from scid (slice::from_raw_parts), so a
        // shorter buffer would be an out-of-bounds native read.
        if (isNull(scid) || scidLen <= 0 ||
                scidLen > QUICHE_MAX_CONN_ID_LEN || scid.byteSize() < scidLen) {
            throw new IllegalArgumentException("scid must be a non-NULL buffer " +
                    "containing 1.." + QUICHE_MAX_CONN_ID_LEN + " bytes");
        }
        // quiche writes a uint64_t through scidSeqOut without a length; a
        // shorter or NULL buffer is an out-of-bounds native write. Validate the
        // write target like the two read inputs above.
        if (isNull(scidSeqOut) ||
                scidSeqOut.byteSize() < 8) {
            throw new IllegalArgumentException(
                    "scidSeqOut must be a non-NULL 8-byte buffer");
        }
        try {
            return (int) quiche_conn_new_scid$handle.invokeExact(conn, scid, scidLen,
                    resetToken, retireIfNeeded, scidSeqOut);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code size_t quiche_conn_retired_scids(const quiche_conn *conn)}
     */
    static final MethodHandle quiche_conn_retired_scids$handle =
            createHandle("quiche_conn_retired_scids",
                    FunctionDescriptor.of(ValueLayout.JAVA_LONG, ValueLayout.ADDRESS));

    /**
     * {@code size_t quiche_conn_retired_scids(const quiche_conn *conn)}
     */
    static long quiche_conn_retired_scids(MemorySegment conn) {
        checkNonNullPointer(conn, "conn");
        try {
            return (long) quiche_conn_retired_scids$handle.invokeExact(conn);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code quiche_connection_id_iter *quiche_conn_retired_scid_iter(
     * quiche_conn *conn)}
     */
    static final MethodHandle quiche_conn_retired_scid_iter$handle =
            createHandle("quiche_conn_retired_scid_iter",
                    FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.ADDRESS));

    /**
     * {@code quiche_connection_id_iter *quiche_conn_retired_scid_iter(
     * quiche_conn *conn)}
     */
    static MemorySegment quiche_conn_retired_scid_iter(MemorySegment conn) {
        checkNonNullPointer(conn, "conn");
        try {
            return canonicalPointer(
                    (MemorySegment) quiche_conn_retired_scid_iter$handle.invokeExact(conn));
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code bool quiche_connection_id_iter_next(quiche_connection_id_iter
     * *iter, const uint8_t **out, size_t *out_len)}
     */
    static final MethodHandle quiche_connection_id_iter_next$handle =
            createHandle("quiche_connection_id_iter_next",
                    FunctionDescriptor.of(ValueLayout.JAVA_BOOLEAN, ValueLayout.ADDRESS,
                            ValueLayout.ADDRESS, ValueLayout.ADDRESS));

    /**
     * {@code bool quiche_connection_id_iter_next(quiche_connection_id_iter
     * *iter, const uint8_t **out, size_t *out_len)}
     */
    static boolean quiche_connection_id_iter_next(MemorySegment iter,
            MemorySegment out, MemorySegment outLen) {
        checkNonNullPointer(iter, "iter");
        checkOutParam(out, 8, "out");
        checkOutParam(outLen, 8, "outLen");
        try {
            return (boolean) quiche_connection_id_iter_next$handle.invokeExact(iter,
                    out, outLen);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code void quiche_connection_id_iter_free(
     * quiche_connection_id_iter *iter)}
     */
    static final MethodHandle quiche_connection_id_iter_free$handle =
            createHandle("quiche_connection_id_iter_free",
                    FunctionDescriptor.ofVoid(ValueLayout.ADDRESS));

    /**
     * {@code void quiche_connection_id_iter_free(
     * quiche_connection_id_iter *iter)}
     */
    static void quiche_connection_id_iter_free(MemorySegment iter) {
        if (iter == null) {
            iter = MemorySegment.NULL;
        }
        try {
            quiche_connection_id_iter_free$handle.invokeExact(iter);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    // -------------------------------------------------- Stream I/O

    /**
     * {@code ssize_t quiche_conn_stream_recv(quiche_conn *conn, uint64_t
     * stream_id, uint8_t *out, size_t buf_len, bool *fin, uint64_t
     * *out_error_code)}
     */
    static final MethodHandle quiche_conn_stream_recv$handle =
            createHandle("quiche_conn_stream_recv",
                    FunctionDescriptor.of(ValueLayout.JAVA_LONG, ValueLayout.ADDRESS, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS,
                            ValueLayout.JAVA_LONG, ValueLayout.ADDRESS, ValueLayout.ADDRESS));

    /**
     * {@code ssize_t quiche_conn_stream_recv(quiche_conn *conn, uint64_t
     * stream_id, uint8_t *out, size_t buf_len, bool *fin, uint64_t
     * *out_error_code)}
     */
    static long quiche_conn_stream_recv(MemorySegment conn, long streamId,
            MemorySegment out, long bufLen, MemorySegment fin, MemorySegment errorCode) {
        checkNonNullPointer(conn, "conn");
        checkBuffer(out, bufLen, "out");
        checkOutParam(fin, 1, "fin");
        checkOutParam(errorCode, 8, "errorCode");
        try {
            return (long) quiche_conn_stream_recv$handle.invokeExact(conn, streamId,
                    out, bufLen, fin, errorCode);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code ssize_t quiche_conn_stream_send(quiche_conn *conn, uint64_t
     * stream_id, const uint8_t *buf, size_t buf_len, bool fin, uint64_t
     * *out_error_code)}
     */
    static final MethodHandle quiche_conn_stream_send$handle =
            createHandle("quiche_conn_stream_send",
                    FunctionDescriptor.of(ValueLayout.JAVA_LONG, ValueLayout.ADDRESS, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS,
                            ValueLayout.JAVA_LONG, ValueLayout.JAVA_BOOLEAN, ValueLayout.ADDRESS));

    /**
     * {@code ssize_t quiche_conn_stream_send(quiche_conn *conn, uint64_t
     * stream_id, const uint8_t *buf, size_t buf_len, bool fin, uint64_t
     * *out_error_code)}
     * <p>
     * A NULL buffer is accepted only with {@code bufLen == 0}; a non-NULL
     * buffer must cover the complete {@code bufLen}.
     */
    static long quiche_conn_stream_send(MemorySegment conn, long streamId,
            MemorySegment buf, long bufLen, boolean fin, MemorySegment errorCode) {
        checkNonNullPointer(conn, "conn");
        if (buf == null) {
            buf = MemorySegment.NULL;
        }
        if (isNull(buf)) {
            if (bufLen != 0) {
                throw new IllegalArgumentException(
                        "buf is NULL but bufLen is " + bufLen);
            }
            buf = MemorySegment.NULL;
        } else {
            checkBuffer(buf, bufLen, "buf");
        }
        checkOutParam(errorCode, 8, "errorCode");
        try {
            return (long) quiche_conn_stream_send$handle.invokeExact(conn, streamId,
                    buf, bufLen, fin, errorCode);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code int quiche_conn_stream_shutdown(quiche_conn *conn, uint64_t
     * stream_id, enum quiche_shutdown direction, uint64_t err)}
     */
    static final MethodHandle quiche_conn_stream_shutdown$handle =
            createHandle("quiche_conn_stream_shutdown",
                    FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT,
                            ValueLayout.JAVA_LONG));

    /**
     * {@code int quiche_conn_stream_shutdown(quiche_conn *conn, uint64_t
     * stream_id, enum quiche_shutdown direction, uint64_t err)}
     */
    static int quiche_conn_stream_shutdown(MemorySegment conn, long streamId,
            int direction, long err) {
        checkNonNullPointer(conn, "conn");
        if (direction != QUICHE_SHUTDOWN_READ &&
                direction != QUICHE_SHUTDOWN_WRITE) {
            throw new IllegalArgumentException(
                    "direction must be QUICHE_SHUTDOWN_READ or QUICHE_SHUTDOWN_WRITE: " +
                    direction);
        }
        try {
            return (int) quiche_conn_stream_shutdown$handle.invokeExact(conn, streamId,
                    direction, err);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code ssize_t quiche_conn_stream_capacity(quiche_conn *conn, uint64_t
     * stream_id)}
     */
    static final MethodHandle quiche_conn_stream_capacity$handle =
            createHandle("quiche_conn_stream_capacity",
                    FunctionDescriptor.of(ValueLayout.JAVA_LONG, ValueLayout.ADDRESS, ValueLayout.JAVA_LONG));

    /**
     * {@code ssize_t quiche_conn_stream_capacity(quiche_conn *conn, uint64_t
     * stream_id)}
     */
    static long quiche_conn_stream_capacity(MemorySegment conn, long streamId) {
        checkNonNullPointer(conn, "conn");
        try {
            return (long) quiche_conn_stream_capacity$handle.invokeExact(conn, streamId);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code bool quiche_conn_stream_readable(const quiche_conn *conn,
     * uint64_t stream_id)}
     */
    static final MethodHandle quiche_conn_stream_readable$handle =
            createHandle("quiche_conn_stream_readable",
                    FunctionDescriptor.of(ValueLayout.JAVA_BOOLEAN, ValueLayout.ADDRESS, ValueLayout.JAVA_LONG));

    /**
     * {@code bool quiche_conn_stream_readable(const quiche_conn *conn,
     * uint64_t stream_id)}
     */
    static boolean quiche_conn_stream_readable(MemorySegment conn, long streamId) {
        checkNonNullPointer(conn, "conn");
        try {
            return (boolean) quiche_conn_stream_readable$handle.invokeExact(conn, streamId);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code int64_t quiche_conn_stream_readable_next(quiche_conn *conn)}
     */
    static final MethodHandle quiche_conn_stream_readable_next$handle =
            createHandle("quiche_conn_stream_readable_next",
                    FunctionDescriptor.of(ValueLayout.JAVA_LONG, ValueLayout.ADDRESS));

    /**
     * {@code int64_t quiche_conn_stream_readable_next(quiche_conn *conn)}
     */
    static long quiche_conn_stream_readable_next(MemorySegment conn) {
        checkNonNullPointer(conn, "conn");
        try {
            return (long) quiche_conn_stream_readable_next$handle.invokeExact(conn);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code int64_t quiche_conn_stream_writable_next(quiche_conn *conn)}
     */
    static final MethodHandle quiche_conn_stream_writable_next$handle =
            createHandle("quiche_conn_stream_writable_next",
                    FunctionDescriptor.of(ValueLayout.JAVA_LONG, ValueLayout.ADDRESS));

    /**
     * {@code int64_t quiche_conn_stream_writable_next(quiche_conn *conn)}
     */
    static long quiche_conn_stream_writable_next(MemorySegment conn) {
        checkNonNullPointer(conn, "conn");
        try {
            return (long) quiche_conn_stream_writable_next$handle.invokeExact(conn);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code bool quiche_conn_stream_finished(const quiche_conn *conn,
     * uint64_t stream_id)}
     */
    static final MethodHandle quiche_conn_stream_finished$handle =
            createHandle("quiche_conn_stream_finished",
                    FunctionDescriptor.of(ValueLayout.JAVA_BOOLEAN, ValueLayout.ADDRESS, ValueLayout.JAVA_LONG));

    /**
     * {@code bool quiche_conn_stream_finished(const quiche_conn *conn,
     * uint64_t stream_id)}
     */
    static boolean quiche_conn_stream_finished(MemorySegment conn, long streamId) {
        checkNonNullPointer(conn, "conn");
        try {
            return (boolean) quiche_conn_stream_finished$handle.invokeExact(conn, streamId);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    // -------------------------------------------------- Struct layouts

    /**
     * {@code quiche_recv_info}: {@code { sockaddr* from; socklen_t from_len;
     * sockaddr* to; socklen_t to_len; }}. Linux LP64: 32 bytes with 8-byte
     * alignment padding after each socklen_t.
     */
    static final MemoryLayout RECV_INFO_LAYOUT = MemoryLayout.structLayout(
            addressLayout(ValueLayout.ADDRESS.byteSize()).withName("from"),
            ValueLayout.JAVA_INT.withName("from_len"),
            MemoryLayout.paddingLayout(4),
            addressLayout(ValueLayout.ADDRESS.byteSize()).withName("to"),
            ValueLayout.JAVA_INT.withName("to_len"),
            MemoryLayout.paddingLayout(4)).withName("quiche_recv_info");

    static final long RECV_INFO_SIZE = RECV_INFO_LAYOUT.byteSize();

    static final long RECV_INFO_FROM = RECV_INFO_LAYOUT.byteOffset(PathElement.groupElement("from"));
    static final long RECV_INFO_FROM_LEN = RECV_INFO_LAYOUT.byteOffset(PathElement.groupElement("from_len"));
    static final long RECV_INFO_TO = RECV_INFO_LAYOUT.byteOffset(PathElement.groupElement("to"));
    static final long RECV_INFO_TO_LEN = RECV_INFO_LAYOUT.byteOffset(PathElement.groupElement("to_len"));

    /**
     * {@code quiche_send_info}: {@code { struct sockaddr_storage from(128);
     * socklen_t from_len; struct sockaddr_storage to(128); socklen_t to_len;
     * struct timespec at; }}. Linux LP64: 288 bytes (from at 0, from_len at
     * 128, to at 136, to_len at 264, at at 272).
     */
    static final MemoryLayout SEND_INFO_LAYOUT = MemoryLayout.structLayout(
            MemoryLayout.sequenceLayout(128, ValueLayout.JAVA_BYTE).withName("from"),
            ValueLayout.JAVA_INT.withName("from_len"),
            MemoryLayout.paddingLayout(4),
            MemoryLayout.sequenceLayout(128, ValueLayout.JAVA_BYTE).withName("to"),
            ValueLayout.JAVA_INT.withName("to_len"),
            MemoryLayout.paddingLayout(4),
            MemoryLayout.structLayout(ValueLayout.JAVA_LONG.withName("tv_sec"),
                    ValueLayout.JAVA_LONG.withName("tv_nsec")).withName("at")).withName("quiche_send_info");

    static final long SEND_INFO_SIZE = SEND_INFO_LAYOUT.byteSize();

    static final long SEND_INFO_FROM = SEND_INFO_LAYOUT.byteOffset(PathElement.groupElement("from"));
    static final long SEND_INFO_FROM_LEN = SEND_INFO_LAYOUT.byteOffset(PathElement.groupElement("from_len"));
    static final long SEND_INFO_TO = SEND_INFO_LAYOUT.byteOffset(PathElement.groupElement("to"));
    static final long SEND_INFO_TO_LEN = SEND_INFO_LAYOUT.byteOffset(PathElement.groupElement("to_len"));

    /** Size of {@code struct sockaddr_storage} (Linux). */
    static final int SOCKADDR_STORAGE_SIZE = 128;

    /**
     * {@code struct msghdr} (Linux LP64, 56 bytes).
     */
    static final MemoryLayout MSGHDR_LAYOUT =
            msghdrLayout(ValueLayout.ADDRESS.byteSize());


    private static MemoryLayout msghdrLayout(long addressSize) {
        MemoryLayout address = addressLayout(addressSize);
        return MemoryLayout.structLayout(
                address.withName("msg_name"),
                ValueLayout.JAVA_INT.withName("msg_namelen"),
                MemoryLayout.paddingLayout(4),
                address.withName("msg_iov"),
                ValueLayout.JAVA_LONG.withName("msg_iovlen"),
                address.withName("msg_control"),
                ValueLayout.JAVA_LONG.withName("msg_controllen"),
                ValueLayout.JAVA_INT.withName("msg_flags"),
                MemoryLayout.paddingLayout(4)).withName("msghdr");
    }

    static final long MSGHDR_NAME = MSGHDR_LAYOUT.byteOffset(PathElement.groupElement("msg_name"));
    static final long MSGHDR_NAMELEN = MSGHDR_LAYOUT.byteOffset(PathElement.groupElement("msg_namelen"));
    static final long MSGHDR_IOV = MSGHDR_LAYOUT.byteOffset(PathElement.groupElement("msg_iov"));
    static final long MSGHDR_IOVLEN = MSGHDR_LAYOUT.byteOffset(PathElement.groupElement("msg_iovlen"));
    static final long MSGHDR_CONTROL = MSGHDR_LAYOUT.byteOffset(PathElement.groupElement("msg_control"));
    static final long MSGHDR_CONTROLLEN = MSGHDR_LAYOUT.byteOffset(PathElement.groupElement("msg_controllen"));
    static final long MSGHDR_FLAGS = MSGHDR_LAYOUT.byteOffset(PathElement.groupElement("msg_flags"));

    /**
     * {@code struct mmsghdr} (Linux LP64): a {@code struct msghdr} followed
     * by an {@code unsigned int msg_len}, into which {@code recvmmsg} stores
     * the received byte count of the slot's message, and four bytes of padding
     * to satisfy 8-byte alignment and give the slot a 64-byte stride. A slot's
     * message is the same content a single
     * {@code recvmsg} would deliver, GRO coalescing included, so the
     * {@code MSGHDR_*} offsets apply unchanged to a slot's leading bytes.
     */
    static final long MMSGHDR_MSGLEN = MSGHDR_LAYOUT.byteSize();
    static final long MMSGHDR_SIZE = MMSGHDR_MSGLEN + 8;

    /**
     * {@code struct iovec} (Linux LP64, 16 bytes).
     */
    static final MemoryLayout IOVEC_LAYOUT =
            iovecLayout(ValueLayout.ADDRESS.byteSize());


    private static MemoryLayout iovecLayout(long addressSize) {
        return MemoryLayout.structLayout(
                addressLayout(addressSize).withName("iov_base"),
                ValueLayout.JAVA_LONG.withName("iov_len")).withName("iovec");
    }


    /**
     * Returns the real address layout on LP64 and an inert, equally sized
     * byte sequence elsewhere. The latter keeps the LP64 offset calculations
     * valid during class initialization; the availability gate prevents any
     * native use of these layouts on a non-LP64 JVM.
     */
    private static MemoryLayout addressLayout(long addressSize) {
        return addressSize == 8 ? ValueLayout.ADDRESS :
                MemoryLayout.sequenceLayout(8, ValueLayout.JAVA_BYTE);
    }

    static final long IOVEC_BASE = IOVEC_LAYOUT.byteOffset(PathElement.groupElement("iov_base"));
    static final long IOVEC_LEN = IOVEC_LAYOUT.byteOffset(PathElement.groupElement("iov_len"));

    /**
     * {@code struct cmsghdr} (Linux LP64: 8-byte len, then level and type,
     * payload at offset 16).
     */
    static final long CMSG_HEADER_SIZE = 16;
    static final long CMSG_DATA_OFFSET = 16;

    // Scratch block layout used by the datagram helpers below.
    static final long SCRATCH_MSGHDR = 0;
    static final long SCRATCH_IOV = MSGHDR_LAYOUT.byteSize();
    // Control-buffer capacity: sized for the control messages one receive
    // can carry with the socket options this endpoint enables
    // (IP_RECVPKTINFO/IPV6_RECVPKTINFO - one pktinfo cmsg per datagram,
    // even for v4 traffic on the dual-stack socket - plus the UDP_GRO
    // segment-size cmsg that rides the coalesced reads once that option is
    // enabled). The send side needs the same room for its PKTINFO +
    // UDP_SEGMENT cmsg pair. Enabling any further receive-side socket
    // option (DSTOPTS, ...) can put another control message into the same
    // receive, which this buffer would silently truncate: enlarge it (and
    // SCRATCH_SIZE) together with such an option.
    static final long CMSG_SPACE = 96;
    static final long SCRATCH_CMSG = SCRATCH_IOV + IOVEC_LAYOUT.byteSize();
    static final long SCRATCH_SIZE = SCRATCH_CMSG + CMSG_SPACE;

    /**
     * Largest number of packets the send loop batches into one segmented
     * {@code sendmsg} (one iovec per packet).
     */
    static final int GSO_MAX_BATCH = 8;

    /**
     * Batch scratch layout for {@link #sendSegmentedDatagram}: msghdr, then
     * the iovec array (GSO_MAX_BATCH entries), then the control buffer.
     */
    static final long BATCH_IOVS = MSGHDR_LAYOUT.byteSize();
    static final long BATCH_CMSG =
            BATCH_IOVS + GSO_MAX_BATCH * IOVEC_LAYOUT.byteSize();
    static final long BATCH_SCRATCH_SIZE = BATCH_CMSG + CMSG_SPACE;

    static {
        // Explicit (assertion-independent) guard tying the derived scratch and
        // batch offsets to the pinned Linux LP64 layouts. A mismatch here would
        // corrupt native recvmsg/sendmsg structures. On non-LP64 JVMs the
        // layouts are inert offset calculations and the platform gate below
        // disables the transport without aborting class initialization.
        if (ValueLayout.ADDRESS.byteSize() == 8 &&
                (MSGHDR_LAYOUT.byteSize() != 56 ||
                        IOVEC_LAYOUT.byteSize() != 16 ||
                        CMSG_HEADER_SIZE != 16 || CMSG_DATA_OFFSET != 16 ||
                        CMSG_SPACE != 96 ||
                        MMSGHDR_MSGLEN != MSGHDR_LAYOUT.byteSize() ||
                        MMSGHDR_SIZE != 64 ||
                        SCRATCH_IOV != MSGHDR_LAYOUT.byteSize() ||
                        SCRATCH_CMSG != SCRATCH_IOV +
                                IOVEC_LAYOUT.byteSize() ||
                        SCRATCH_SIZE != SCRATCH_CMSG + CMSG_SPACE ||
                        BATCH_IOVS != MSGHDR_LAYOUT.byteSize() ||
                        BATCH_CMSG != BATCH_IOVS +
                                GSO_MAX_BATCH * IOVEC_LAYOUT.byteSize() ||
                        BATCH_SCRATCH_SIZE != BATCH_CMSG + CMSG_SPACE ||
                        RECV_INFO_SIZE != 32 || SEND_INFO_SIZE != 288)) {
            throw new AssertionError(
                    "quiche Linux LP64 scratch/layout invariant failed");
        }
    }

    /**
     * Returns the byte size a control message with the given payload
     * occupies in a control buffer (CMSG_SPACE, 8-byte aligned).
     *
     * @param dataLen The payload size
     *
     * @return The total space required, including alignment padding
     */
    static long cmsgSpace(long dataLen) {
        if (dataLen < 0 || dataLen > Long.MAX_VALUE - CMSG_HEADER_SIZE - 7) {
            throw new IllegalArgumentException("Invalid control-message payload length: " +
                    dataLen);
        }
        return (CMSG_HEADER_SIZE + dataLen + 7) & ~7L;
    }

    // -------------------------------------------------- Socket constants

    static final int AF_INET = 2;
    static final int AF_INET6 = 10;
    static final int SOCK_DGRAM = 2;
    static final int SOCK_NONBLOCK = 0x800;
    // Linux SOCK_CLOEXEC == O_CLOEXEC. Every UDP socket is created with it so
    // a child process cannot inherit the listener (and keep the port bound).
    static final int SOCK_CLOEXEC = 0x80000;

    static final int MSG_DONTWAIT = 0x40;
    // MSG_CTRUNC: control data was truncated; MSG_TRUNC: datagram data was
    // longer than the supplied receive buffer.
    static final int MSG_CTRUNC = 0x08;
    static final int MSG_TRUNC = 0x20;

    static final int SOL_SOCKET = 1;
    // Linux values SO_RCVBUF=8, SO_SNDBUF=7. BSD/macOS/FreeBSD use
    // SO_RCVBUF=0x1002 and SO_SNDBUF=0x1001 (the transport is Linux-only).
    static final int SO_RCVBUF = 8;
    static final int SO_SNDBUF = 7;

    static final int IPPROTO_IP = 0;
    static final int IP_PKTINFO = 8;

    static final int IPPROTO_IPV6 = 41;
    static final int IPV6_RECVPKTINFO = 49;
    static final int IPV6_PKTINFO = 50;
    // Linux value. BSD/Darwin use 33, FreeBSD 27.
    static final int IPV6_V6ONLY = 26;

    // UDP socket options (SOL_UDP, <linux/udp.h>): UDP_SEGMENT (since 4.18)
    // turns one sendmsg into a GSO batch the kernel splits on the wire into
    // equal-size datagrams (last may be short); UDP_GRO (since 5.0) opts the
    // receive socket into taking GRO-coalesced runs as one read with a
    // segment-size cmsg telling the reader how to split them back up.
    static final int SOL_UDP = 17;
    static final int UDP_SEGMENT = 103;
    static final int UDP_GRO = 104;

    static final int EPERM = 1;
    static final int EINTR = 4;
    static final int EAGAIN = 11;
    static final int EAFNOSUPPORT = 97;
    static final int EADDRNOTAVAIL = 99;

    // eventfd flags: EFD_NONBLOCK == O_NONBLOCK == SOCK_NONBLOCK on Linux
    // (0x800 = 04000; eventfd(2) defines EFD_NONBLOCK as O_NONBLOCK),
    // EFD_CLOEXEC == O_CLOEXEC. The literals pin the ABI values, not the
    // header macros.
    static final int EFD_NONBLOCK = 0x800;
    static final int EFD_CLOEXEC = 02000000;

    // -------------------------------------------------- libc helpers

    /**
     * {@code int socket(int domain, int type, int protocol)}
     */
    static final MethodHandle socket$handle = createLibcHandle("socket",
            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT));

    /**
     * {@code int socket(int domain, int type, int protocol)}
     */
    static int socket(int domain, int type, int protocol) {
        try {
            return (int) socket$handle.invokeExact(domain, type, protocol);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code int bind(int sockfd, const struct sockaddr *addr, socklen_t len)}
     */
    static final MethodHandle bind$handle = createLibcHandle("bind",
            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_INT));

    /**
     * {@code int bind(int sockfd, const struct sockaddr *addr, socklen_t len)}
     */
    static int bind(int sockfd, MemorySegment addr, int len) {
        checkBuffer(addr, len, "addr");
        try {
            return (int) bind$handle.invokeExact(sockfd, addr, len);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code int getsockname(int sockfd, struct sockaddr *addr, socklen_t
     * *addrlen)}
     */
    static final MethodHandle getsockname$handle = createLibcHandle("getsockname",
            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS));

    /**
     * {@code int getsockname(int sockfd, struct sockaddr *addr, socklen_t
     * *addrlen)}
     */
    static int getsockname(int sockfd, MemorySegment addr, MemorySegment addrlen) {
        if (isNull(addr)) {
            throw new IllegalArgumentException("addr must be non-NULL");
        }
        requireSegment(addrlen, 4, "addrlen");
        int length = addrlen.get(ValueLayout.JAVA_INT, 0);
        if (length < 0 || length > addr.byteSize()) {
            throw new IllegalArgumentException("addrlen " + length +
                    " is outside the sockaddr buffer size " +
                    addr.byteSize());
        }
        try {
            return (int) getsockname$handle.invokeExact(sockfd, addr, addrlen);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code int setsockopt(int sockfd, int level, int optname, const void
     * *optval, socklen_t optlen)}
     */
    static final MethodHandle setsockopt$handle = createLibcHandle("setsockopt",
            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.ADDRESS,
                    ValueLayout.JAVA_INT));

    /**
     * {@code int setsockopt(int sockfd, int level, int optname, const void
     * *optval, socklen_t optlen)}
     */
    static int setsockopt(int sockfd, int level, int optname, MemorySegment optval,
            int optlen) {
        checkBuffer(optval, optlen, "optval");
        try {
            return (int) setsockopt$handle.invokeExact(sockfd, level, optname, optval, optlen);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code int close(int fd)}
     */
    static final MethodHandle close$handle = createLibcHandle("close",
            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT));

    /**
     * {@code int close(int fd)}
     */
    static int close(int fd) {
        try {
            return (int) close$handle.invokeExact(fd);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code int *__errno_location(void)}
     */
    static final MethodHandle errno_location$handle =
            createLibcHandle("__errno_location", FunctionDescriptor.of(ValueLayout.ADDRESS));

    /**
     * {@code int *__errno_location(void)}
     */
    static MemorySegment errno_location() {
        try {
            return canonicalPointer(
                    (MemorySegment) errno_location$handle.invokeExact());
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * Reads the current thread's {@code errno}.
     *
     * @return The errno value
     */
    static int errno() {
        MemorySegment pointer = errno_location();
        checkNonNullPointer(pointer, "errno location");
        return pointer.reinterpret(4).get(ValueLayout.JAVA_INT, 0);
    }

    /**
     * {@code char *strerror(int errnum)}
     */
    static final MethodHandle strerror$handle = createLibcHandle("strerror",
            FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.JAVA_INT));

    /**
     * {@code char *strerror(int errnum)}
     */
    static String strerror(int errnum) {
        try {
            MemorySegment s = (MemorySegment) strerror$handle.invokeExact(errnum);
            return readCString(s, 4096);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code int poll(struct pollfd *fds, nfds_t nfds, int timeout)}
     */
    static final MethodHandle poll$handle = createLibcHandle("poll",
            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT));

    /**
     * {@code int poll(struct pollfd *fds, nfds_t nfds, int timeout)}
     */
    static int poll(MemorySegment fds, long nfds, int timeout) {
        if (nfds < 0) {
            throw new IllegalArgumentException(
                    "nfds must be non-negative: " + nfds);
        }
        if (isNull(fds)) {
            throw new IllegalArgumentException("fds must be non-NULL");
        }
        if (nfds > fds.byteSize() / 8L) {
            throw new IllegalArgumentException("nfds " + nfds +
                    " exceeds the " + (fds.byteSize() / 8L) +
                    " descriptors that fit in fds (" + fds.byteSize() +
                    " bytes)");
        }
        try {
            return (int) poll$handle.invokeExact(fds, nfds, timeout);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code int eventfd(unsigned int initval, int flags)}
     */
    static final MethodHandle eventfd$handle = createLibcHandle("eventfd",
            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT));

    /**
     * {@code int eventfd(unsigned int initval, int flags)}
     */
    static int eventfd(int initval, int flags) {
        try {
            return (int) eventfd$handle.invokeExact(initval, flags);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code ssize_t read(int fd, void *buf, size_t count)}
     */
    static final MethodHandle read$handle = createLibcHandle("read",
            FunctionDescriptor.of(ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_LONG));

    /**
     * {@code ssize_t read(int fd, void *buf, size_t count)}
     */
    static long read(int fd, MemorySegment buf, long count) {
        checkBuffer(buf, count, "buf");
        try {
            return (long) read$handle.invokeExact(fd, buf, count);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code ssize_t write(int fd, const void *buf, size_t count)}
     */
    static final MethodHandle write$handle = createLibcHandle("write",
            FunctionDescriptor.of(ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_LONG));

    /**
     * {@code ssize_t write(int fd, const void *buf, size_t count)}
     */
    static long write(int fd, MemorySegment buf, long count) {
        checkBuffer(buf, count, "buf");
        try {
            return (long) write$handle.invokeExact(fd, buf, count);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code ssize_t recvmsg(int sockfd, struct msghdr *msg, int flags)}
     */
    static final MethodHandle recvmsg$handle = createLibcHandle("recvmsg",
            FunctionDescriptor.of(ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_INT));

    /**
     * {@code ssize_t recvmsg(int sockfd, struct msghdr *msg, int flags)}
     */
    static long recvmsg(int sockfd, MemorySegment msg, int flags) {
        validateMsghdr(msg, "msg");
        try {
            return (long) recvmsg$handle.invokeExact(sockfd, msg, flags);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code ssize_t sendmsg(int sockfd, const struct msghdr *msg, int flags)}
     */
    static final MethodHandle sendmsg$handle = createLibcHandle("sendmsg",
            FunctionDescriptor.of(ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_INT));

    /**
     * {@code ssize_t sendmsg(int sockfd, const struct msghdr *msg, int flags)}
     */
    static long sendmsg(int sockfd, MemorySegment msg, int flags) {
        validateMsghdr(msg, "msg");
        try {
            return (long) sendmsg$handle.invokeExact(sockfd, msg, flags);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    /**
     * {@code int recvmmsg(int sockfd, struct mmsghdr *msgvec, unsigned int
     * vlen, int flags, struct timespec *timeout)}
     */
    static final MethodHandle recvmmsg$handle = createLibcHandle("recvmmsg",
            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT,
                    ValueLayout.ADDRESS, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT,
                    ValueLayout.ADDRESS), false);

    /**
     * True when {@code recvmmsg} linked (it is missing from some libcs);
     * the poll loop then receives with plain {@code recvmsg} instead.
     */
    static final boolean RECV_MMSG = recvmmsg$handle != null;

    /**
     * Receives up to {@code vlen} messages into consecutive {@code mmsghdr}
     * slots in one syscall. The timeout is {@code NULL}: on a
     * non-blocking socket the call takes what is queued (at least one
     * message, or {@code EAGAIN} when nothing is).
     *
     * @return Message count (0 to {@code vlen}), or -1 with errno set
     */
    static int recvmmsg(int sockfd, MemorySegment msgvec, int vlen, int flags) {
        if (vlen < 0) {
            throw new IllegalArgumentException(
                    "vlen must be non-negative: " + vlen);
        }
        requireSegment(msgvec, (long) vlen * MMSGHDR_SIZE, "msgvec");
        for (int i = 0; i < vlen; i++) {
            MemorySegment hdr = msgvec.asSlice((long) i * MMSGHDR_SIZE,
                    MSGHDR_LAYOUT.byteSize());
            validateMsghdr(hdr, "msgvec[" + i + "]");
        }
        try {
            return (int) recvmmsg$handle.invokeExact(sockfd, msgvec, vlen, flags,
                    MemorySegment.NULL);
        } catch (Throwable t) {
            throw new AssertionError("should not reach here", t);
        }
    }

    // -------------------------------------------------- Datagram helpers
    //
    // The scratch segment passed to the helpers must hold SCRATCH_SIZE
    // bytes (msghdr + iovec + control buffer). The from/to storage segments
    // must hold SOCKADDR_STORAGE_SIZE bytes each.

    /**
     * Receives one datagram, capturing the peer address and (via the
     * {@code IP_PKTINFO} / {@code IPV6_RECVPKTINFO} control message) the
     * local address it arrived on.
     *
     * @param fd        The UDP socket
     * @param buf       The receive buffer
     * @param bufLen    The receive buffer size
     * @param scratch   Poll-thread-confined scratch block (SCRATCH_SIZE bytes);
     *                  may come from a shared arena and must only be accessed
     *                  under the endpoint's native-access confinement rules
     * @param from      Storage for the peer sockaddr (128 bytes)
     * @param to        Storage for the local sockaddr written from the PKTINFO
     *                  cmsg (128 bytes; at most 28 written)
     * @param toLenOut  An int-sized segment receiving the written local
     *                  sockaddr length (0 when no cmsg was present)
     * @param groSegOut  {@code groSegOut[0]} receives the {@code UDP_GRO}
     *                  segment size of a coalesced read (0 when the read
     *                  carries no GRO cmsg, which - on a socket with the
     *                  option enabled - means one ordinary datagram)
     *
     * @return The number of bytes received, or {@code -1} with errno set
     *         (the caller checks EAGAIN/EINTR)
     */
    static long recvDatagram(int fd, MemorySegment buf, int bufLen,
            MemorySegment scratch, MemorySegment from, MemorySegment to,
            MemorySegment toLenOut, int[] groSegOut) {
        // A negative length would be sign-extended into the unsigned iovec
        // length (the kernel would write far past the caller's buffer), and a
        // length beyond the segment is equally unsafe.
        checkBuffer(buf, bufLen, "buf");
        requireSegment(scratch, SCRATCH_SIZE, "scratch");
        requireSegment(from, SOCKADDR_STORAGE_SIZE, "from");
        requireSegment(to, SOCKADDR_STORAGE_SIZE, "to");
        requireSegment(toLenOut, 4, "toLenOut");
        if (groSegOut == null || groSegOut.length < 1) {
            throw new IllegalArgumentException(
                    "groSegOut must be a non-null int array of at least 1 element");
        }
        MemorySegment msg = scratch.asSlice(SCRATCH_MSGHDR, MSGHDR_LAYOUT.byteSize());
        MemorySegment iov = scratch.asSlice(SCRATCH_IOV, IOVEC_LAYOUT.byteSize());
        MemorySegment cbuf = scratch.asSlice(SCRATCH_CMSG, CMSG_SPACE);

        groSegOut[0] = 0;

        iov.set(ValueLayout.ADDRESS, IOVEC_BASE, buf);
        iov.set(ValueLayout.JAVA_LONG, IOVEC_LEN, bufLen);

        toLenOut.set(ValueLayout.JAVA_INT, 0, 0);

        msg.set(ValueLayout.ADDRESS, MSGHDR_NAME, from);
        msg.set(ValueLayout.JAVA_INT, MSGHDR_NAMELEN, SOCKADDR_STORAGE_SIZE);
        msg.set(ValueLayout.ADDRESS, MSGHDR_IOV, iov);
        msg.set(ValueLayout.JAVA_LONG, MSGHDR_IOVLEN, 1);
        msg.set(ValueLayout.ADDRESS, MSGHDR_CONTROL, cbuf);
        msg.set(ValueLayout.JAVA_LONG, MSGHDR_CONTROLLEN, CMSG_SPACE);
        msg.set(ValueLayout.JAVA_INT, MSGHDR_FLAGS, 0);

        long n = recvmsg(fd, msg, MSG_DONTWAIT);
        if (n < 0) {
            return n;
        }

        checkReceiveFlags(msg, "recvmsg");
        long controllen = Math.min(msg.get(ValueLayout.JAVA_LONG, MSGHDR_CONTROLLEN), CMSG_SPACE);
        parseRecvCmsgs(cbuf, controllen, to, toLenOut, groSegOut);
        return n;
    }


    /**
     * Logs receive truncation flags in a {@code struct msghdr} (or the leading
     * header of a {@code struct mmsghdr} slot) at debug level. It does not
     * return or report the flags to the caller; endpoint callers rely on their
     * separate length clamps. A truncated control buffer can hide the local
     * address/GRO segment size; truncated data means the datagram was larger
     * than the receive buffer.
     *
     * @param msg       The msghdr/mmsghdr slot
     * @param operation The receive call name for the diagnostic
     */
    static void checkReceiveFlags(MemorySegment msg, String operation) {
        requireSegment(msg, MSGHDR_LAYOUT.byteSize(), "msg");
        int flags = msg.get(ValueLayout.JAVA_INT, MSGHDR_FLAGS);
        if ((flags & (MSG_CTRUNC | MSG_TRUNC)) != 0) {
            if (log.isDebugEnabled()) {
                log.debug(sm.getString("quicheBindings.receiveFlags",
                        Integer.toHexString(flags), operation));
            }
        }
    }

    /**
     * Parses the control buffer of one received datagram, taking it apart
     * exactly as {@link #recvDatagram} does: the {@code IP_PKTINFO} /
     * {@code IPV6_PKTINFO} entry is converted into a local sockaddr written
     * to {@code to} (its length reported through {@code toLenOut}), and a
     * {@code UDP_GRO} entry's segment size is stored in
     * {@code groSegOut[0]}. Shared with the {@code recvmmsg} batch path,
     * which reads one control buffer per slot.
     *
     * @param cbuf        The control buffer
     * @param controllen  Bytes of control data present (already clamped to
     *                    the buffer size)
     * @param to        Storage for the local sockaddr (128 bytes)
     * @param toLenOut  An int-sized segment receiving the written length
     *                  (0 when no packet-info cmsg was present)
     * @param groSegOut  {@code groSegOut[0]} receives the {@code UDP_GRO}
     *                  segment size, or 0; zeroed by this call
     */
    static void parseRecvCmsgs(MemorySegment cbuf, long controllen,
            MemorySegment to, MemorySegment toLenOut, int[] groSegOut) {
        if (isNull(cbuf)) {
            throw new IllegalArgumentException("cbuf must be non-NULL");
        }
        if (controllen < 0 || controllen > cbuf.byteSize()) {
            throw new IllegalArgumentException("controllen " + controllen +
                    " is outside the control buffer size " + cbuf.byteSize());
        }
        requireSegment(to, 28, "to");
        requireSegment(toLenOut, 4, "toLenOut");
        if (groSegOut == null || groSegOut.length < 1) {
            throw new IllegalArgumentException(
                    "groSegOut must be a non-null int array of at least 1 element");
        }
        groSegOut[0] = 0;
        toLenOut.set(ValueLayout.JAVA_INT, 0, 0);
        long off = 0;
        while (off <= controllen && controllen - off >= CMSG_HEADER_SIZE) {
            long cmsgLen = cbuf.get(ValueLayout.JAVA_LONG, off);
            // Validate against the remaining space without adding: cmsgLen is
            // signed kernel data, and 'off + cmsgLen' can wrap negative for a
            // huge value, defeating a '> controllen' check. The loop condition
            // guarantees off <= controllen, so the subtraction is safe.
            if (cmsgLen < CMSG_HEADER_SIZE || cmsgLen > controllen - off) {
                break;
            }
            int level = cbuf.get(ValueLayout.JAVA_INT, off + 8);
            int type = cbuf.get(ValueLayout.JAVA_INT, off + 12);
            if (level == IPPROTO_IP && type == IP_PKTINFO
                    && cmsgLen >= CMSG_HEADER_SIZE + 12) {
                // in_pktinfo: { uint ifindex; in_addr spec_dst; in_addr addr; }
                // Write a sockaddr_in for the local address (spec_dst).
                to.set(ValueLayout.JAVA_SHORT, 0, (short) AF_INET);
                to.set(ValueLayout.JAVA_SHORT, 2, (short) 0);
                MemorySegment.copy(cbuf, off + CMSG_DATA_OFFSET + 4, to, 4, 4);
                // sin_zero (bytes 8-15) is reserved; a reused buffer must not
                // leak a previous sockaddr's tail into the produced value.
                to.set(ValueLayout.JAVA_LONG, 8, 0L);
                toLenOut.set(ValueLayout.JAVA_INT, 0, 16);
            } else if (level == IPPROTO_IPV6 && type == IPV6_PKTINFO
                    && cmsgLen >= CMSG_HEADER_SIZE + 20) {
                // in6_pktinfo: { in6_addr addr; uint ifindex; }
                to.set(ValueLayout.JAVA_SHORT, 0, (short) AF_INET6);
                to.set(ValueLayout.JAVA_SHORT, 2, (short) 0);
                // sin6_flowinfo is part of SocketAddrV6 equality/hash and
                // quiche's path lookup; a reused buffer must not leak a
                // stale value here.
                to.set(ValueLayout.JAVA_INT, 4, 0);
                MemorySegment.copy(cbuf, off + CMSG_DATA_OFFSET, to, 8, 16);
                // Preserve the arrival interface as sin6_scope_id: quiche
                // round-trips the sockaddr into send_info, and the send-side
                // PKTINFO cmsg recovers the ifindex from here (link-local
                // sources cannot be pinned without it).
                to.set(ValueLayout.JAVA_INT, 24,
                        cbuf.get(ValueLayout.JAVA_INT, off + CMSG_DATA_OFFSET + 16));
                toLenOut.set(ValueLayout.JAVA_INT, 0, 28);
            } else if (level == SOL_UDP && type == UDP_GRO) {
                // Coalesced GRO read: every segment but the last has this
                // exact size; the read cannot be split without it. Linux
                // writes the kernel gso_size as a 32-bit int (the 16-bit
                // fallback below is unreachable on current Linux kernels but
                // retained for alternate providers). Reading the native width
                // (rather than assuming the low half of an int) also works on
                // big-endian LP64.
                if (cmsgLen >= CMSG_HEADER_SIZE + 4) {
                    groSegOut[0] = cbuf.get(ValueLayout.JAVA_INT,
                            off + CMSG_DATA_OFFSET);
                } else if (cmsgLen >= CMSG_HEADER_SIZE + 2) {
                    groSegOut[0] = cbuf.get(ValueLayout.JAVA_SHORT,
                            off + CMSG_DATA_OFFSET) & 0xFFFF;
                }
            }
            if (cmsgLen > Long.MAX_VALUE - 7) {
                break;
            }
            long aligned = (cmsgLen + 7) & ~7L;
            if (aligned > controllen - off) {
                break;
            }
            off += aligned;
        }
    }

    /**
     * Sends one datagram to {@code to}, optionally pinning the source
     * address via an {@code IP_PKTINFO} / {@code IPV6_PKTINFO} control
     * message when {@code from} is non-null.
     *
     * @param fd      The UDP socket
     * @param buf     The datagram bytes
     * @param bufLen  The number of bytes to send
     * @param to      Destination sockaddr
     * @param toLen   Destination sockaddr length
     * @param from    Source sockaddr storage (at least 16 bytes for IPv4 or
     *                28 bytes for IPv6), or {@code null} / NULL to let the
     *                kernel choose
     * @param scratch Poll-thread-confined scratch block (SCRATCH_SIZE bytes);
     *                may come from a shared arena and must only be accessed
     *                under the endpoint's native-access confinement rules
     *
     * @return The number of bytes sent, or {@code -1} with errno set
     */
    static long sendDatagram(int fd, MemorySegment buf, int bufLen,
            MemorySegment to, int toLen, MemorySegment from, MemorySegment scratch) {
        // A negative length would be sign-extended into the unsigned iovec
        // length (a huge native read), and a length beyond the segment would
        // read past the caller's buffer.
        checkBuffer(buf, bufLen, "buf");
        requireSegment(scratch, SCRATCH_SIZE, "scratch");
        requireSendSockaddr(to, toLen, "to");
        if (!isNull(from)) {
            requirePktinfoSockaddr(from);
        }
        MemorySegment msg = scratch.asSlice(SCRATCH_MSGHDR, MSGHDR_LAYOUT.byteSize());
        MemorySegment iov = scratch.asSlice(SCRATCH_IOV, IOVEC_LAYOUT.byteSize());
        MemorySegment cbuf = scratch.asSlice(SCRATCH_CMSG, CMSG_SPACE);

        iov.set(ValueLayout.ADDRESS, IOVEC_BASE, buf);
        iov.set(ValueLayout.JAVA_LONG, IOVEC_LEN, bufLen);

        msg.fill((byte) 0);
        msg.set(ValueLayout.ADDRESS, MSGHDR_NAME, to);
        msg.set(ValueLayout.JAVA_INT, MSGHDR_NAMELEN, toLen);
        msg.set(ValueLayout.ADDRESS, MSGHDR_IOV, iov);
        msg.set(ValueLayout.JAVA_LONG, MSGHDR_IOVLEN, 1);
        msg.set(ValueLayout.ADDRESS, MSGHDR_CONTROL, MemorySegment.NULL);
        msg.set(ValueLayout.JAVA_LONG, MSGHDR_CONTROLLEN, 0);
        msg.set(ValueLayout.JAVA_INT, MSGHDR_FLAGS, 0);

        if (!isNull(from)) {
            long ctl = writePktinfoCmsg(cbuf, 0, from);
            if (ctl > 0) {
                msg.set(ValueLayout.ADDRESS, MSGHDR_CONTROL, cbuf);
                msg.set(ValueLayout.JAVA_LONG, MSGHDR_CONTROLLEN, ctl);
            }
        }
        return sendmsg(fd, msg, 0);
    }


    /**
     * Validates the storage needed by {@link #writePktinfoCmsg}. IPv4 needs
     * the 16-byte {@code sockaddr_in}, IPv6 needs the 28-byte
     * {@code sockaddr_in6}; an unknown family is left for the writer to ignore.
     */
    private static void requirePktinfoSockaddr(MemorySegment from) {
        requireSegment(from, 2, "from");
        short family = from.get(ValueLayout.JAVA_SHORT, 0);
        if (family == AF_INET) {
            requireSegment(from, 16, "from");
        } else if (family == AF_INET6) {
            requireSegment(from, 28, "from");
        }
    }


    /**
     * Writes an {@code IP_PKTINFO} / {@code IPV6_PKTINFO} control message for
     * {@code from} at offset {@code off} of the control buffer (family picked
     * from the sockaddr).
     *
     * @param cbuf The control buffer
     * @param off  Offset at which to write the cmsg
     * @param from Source sockaddr
     *
     * @return The space consumed (CMSG_SPACE-aligned), or {@code 0} if the
     *         sockaddr family carries no pktinfo
     */
    private static long writePktinfoCmsg(MemorySegment cbuf, long off, MemorySegment from) {
        short family = from.get(ValueLayout.JAVA_SHORT, 0);
        if (family == AF_INET) {
            // in_pktinfo: ifindex=0, spec_dst=from address, addr=0
            cbuf.set(ValueLayout.JAVA_LONG, off, CMSG_HEADER_SIZE + 12);
            cbuf.set(ValueLayout.JAVA_INT, off + 8, IPPROTO_IP);
            cbuf.set(ValueLayout.JAVA_INT, off + 12, IP_PKTINFO);
            cbuf.set(ValueLayout.JAVA_INT, off + CMSG_DATA_OFFSET, 0);
            MemorySegment.copy(from, 4, cbuf, off + CMSG_DATA_OFFSET + 4, 4);
            cbuf.set(ValueLayout.JAVA_INT, off + CMSG_DATA_OFFSET + 8, 0);
            return cmsgSpace(12);
        }
        if (family == AF_INET6) {
            // in6_pktinfo: addr=from address, ifindex=from sin6_scope_id
            // (the egress interface; required to pin a link-local source,
            // harmless 0 for global addresses).
            cbuf.set(ValueLayout.JAVA_LONG, off, CMSG_HEADER_SIZE + 20);
            cbuf.set(ValueLayout.JAVA_INT, off + 8, IPPROTO_IPV6);
            cbuf.set(ValueLayout.JAVA_INT, off + 12, IPV6_PKTINFO);
            MemorySegment.copy(from, 8, cbuf, off + CMSG_DATA_OFFSET, 16);
            cbuf.set(ValueLayout.JAVA_INT, off + CMSG_DATA_OFFSET + 16,
                    from.get(ValueLayout.JAVA_INT, 24));
            return cmsgSpace(20);
        }
        return 0;
    }


    /**
     * Sends one segmented (UDP GSO) datagram: {@code count} packets stored at
     * fixed {@code stride}-byte slots starting at {@code base}, submitted as
     * a single {@code sendmsg} carrying an iovec per packet and a
     * {@code UDP_SEGMENT} cmsg. The kernel splits it on the wire into
     * equal-size {@code segSize} datagrams (the last may be short), so all
     * but the final packet must be exactly {@code segSize} bytes and the
     * destination (and optional pinned source) is shared by the whole batch.
     * A batch is also atomic: if the socket buffer cannot take all of it the
     * send fails whole with EAGAIN and nothing went out.
     *
     * @param fd       The UDP socket
     * @param base     Staging region holding the packets at slot offsets
     * @param lens     Per-packet lengths (first {@code count} entries)
     * @param count    Packets in the batch (at most GSO_MAX_BATCH)
     * @param stride   Slot stride within the staging region
     * @param segSize  The shared segment size (packet 0's length)
     * @param to       Destination sockaddr
     * @param toLen    Destination sockaddr length
     * @param from     Source sockaddr storage to pin (at least 16 bytes for
     *                 IPv4 or 28 bytes for IPv6), or {@code null}
     * @param scratch  Poll-thread-confined batch scratch block
     *                 (BATCH_SCRATCH_SIZE bytes); may come from a shared arena
     *                 and must only be accessed under the endpoint's
     *                 native-access confinement rules
     *
     * @return The number of bytes sent, or {@code -1} with errno set
     */
    static long sendSegmentedDatagram(int fd, MemorySegment base, int[] lens,
            int count, int stride, int segSize, MemorySegment to, int toLen,
            MemorySegment from, MemorySegment scratch) {
        if (isNull(base)) {
            throw new IllegalArgumentException("base must be non-NULL");
        }
        requireSegment(scratch, BATCH_SCRATCH_SIZE, "scratch");
        requireSendSockaddr(to, toLen, "to");
        if (!isNull(from)) {
            requirePktinfoSockaddr(from);
        }
        // Defend the documented batch preconditions: an over-large count would
        // write iovecs past the batch scratch, and a zero count would issue a
        // degenerate zero-length segmented sendmsg.
        if (count < 1 || count > GSO_MAX_BATCH) {
            throw new IllegalArgumentException(
                    "count must be 1.." + GSO_MAX_BATCH + ": " + count);
        }
        // UDP_SEGMENT takes a 16-bit segment size; an out-of-range value
        // would be silently truncated by the (short) cast.
        if (segSize < 1 || segSize > 65535) {
            throw new IllegalArgumentException(
                    "segSize must be 1..65535: " + segSize);
        }
        if (lens == null || lens.length < count) {
            throw new IllegalArgumentException(
                    "lens must hold at least count entries: " + count);
        }
        if (stride <= 0) {
            throw new IllegalArgumentException(
                    "stride must be positive: " + stride);
        }
        long baseSize = base.byteSize();
        MemorySegment msg = scratch.asSlice(0, MSGHDR_LAYOUT.byteSize());
        MemorySegment iovs = scratch.asSlice(BATCH_IOVS,
                (long) GSO_MAX_BATCH * IOVEC_LAYOUT.byteSize());
        MemorySegment cbuf = scratch.asSlice(BATCH_CMSG, CMSG_SPACE);

        for (int i = 0; i < count; i++) {
            long slot = (long) i * stride;
            int len = lens[i];
            // The kernel dereferences len bytes from each iov_base, so the
            // packet must fit inside the staging region; otherwise a caller
            // regression becomes a native over-read on the wire.
            if (len < 0 || slot > baseSize || len > baseSize - slot) {
                throw new IllegalArgumentException("packet " + i +
                        " length " + len + " does not fit the staging region");
            }
            if (len > segSize) {
                throw new IllegalArgumentException("packet " + i +
                        " length " + len + " exceeds segSize " + segSize);
            }
            // A segmented batch is only valid when every packet except the
            // final one is exactly segSize bytes: the kernel splits the whole
            // iovec chain at segSize boundaries regardless of iovec
            // boundaries, so a middle packet of a different length would put
            // wire datagrams that do not correspond to the packets the caller
            // generated. segSize is packet 0's length by definition; the last
            // packet may be shorter.
            if ((i == 0 || i < count - 1) && len != segSize) {
                throw new IllegalArgumentException("packet " + i +
                        " length " + len + " must be exactly segSize " +
                        segSize + " for a segmented batch");
            }
            iovs.set(ValueLayout.ADDRESS, i * IOVEC_LAYOUT.byteSize() + IOVEC_BASE,
                    base.asSlice(slot, len));
            iovs.set(ValueLayout.JAVA_LONG, i * IOVEC_LAYOUT.byteSize() + IOVEC_LEN,
                    len);
        }

        msg.fill((byte) 0);
        msg.set(ValueLayout.ADDRESS, MSGHDR_NAME, to);
        msg.set(ValueLayout.JAVA_INT, MSGHDR_NAMELEN, toLen);
        msg.set(ValueLayout.ADDRESS, MSGHDR_IOV, iovs);
        msg.set(ValueLayout.JAVA_LONG, MSGHDR_IOVLEN, count);

        long ctl = 0;
        if (!isNull(from)) {
            ctl += writePktinfoCmsg(cbuf, ctl, from);
        }
        // UDP_SEGMENT cmsg: the kernel wants the segment size as a __u16 in
        // the cmsg payload (the setsockopt form is the int one - different
        // shapes, same option).
        cbuf.set(ValueLayout.JAVA_LONG, ctl, CMSG_HEADER_SIZE + 2);
        cbuf.set(ValueLayout.JAVA_INT, ctl + 8, SOL_UDP);
        cbuf.set(ValueLayout.JAVA_INT, ctl + 12, UDP_SEGMENT);
        cbuf.set(ValueLayout.JAVA_SHORT, ctl + CMSG_DATA_OFFSET, (short) segSize);
        ctl += cmsgSpace(2);
        msg.set(ValueLayout.ADDRESS, MSGHDR_CONTROL, cbuf);
        msg.set(ValueLayout.JAVA_LONG, MSGHDR_CONTROLLEN, ctl);

        return sendmsg(fd, msg, 0);
    }

    // -------------------------------------------------- Address conversion

    /**
     * Writes a Java address into a sockaddr storage as {@code sockaddr_in}
     * or {@code sockaddr_in6} (port in network byte order).
     *
     * @param sa    The storage (at least 28 bytes)
     * @param addr  The address to write
     *
     * @return The written sockaddr length (16 or 28)
     */
    static int fillSockaddr(MemorySegment sa, InetSocketAddress addr) {
        requireSegment(sa, 28, "sa");
        if (addr == null) {
            throw new IllegalArgumentException("addr must be non-null");
        }
        InetAddress a = addr.getAddress();
        if (a == null) {
            throw new IllegalArgumentException(
                    "Unresolved socket address: " + addr);
        }
        int port = addr.getPort();
        if (a instanceof Inet4Address) {
            sa.set(ValueLayout.JAVA_SHORT, 0, (short) AF_INET);
            sa.set(ValueLayout.JAVA_BYTE, 2, (byte) ((port >> 8) & 0xFF));
            sa.set(ValueLayout.JAVA_BYTE, 3, (byte) (port & 0xFF));
            byte[] bytes = a.getAddress();
            for (int i = 0; i < 4; i++) {
                sa.set(ValueLayout.JAVA_BYTE, 4 + i, bytes[i]);
            }
            // Zero sin_zero (bytes 8..15) so a reused buffer cannot carry a
            // previous sockaddr's tail (parseRecvCmsgs does the same).
            sa.set(ValueLayout.JAVA_LONG, 8, 0L);
            return 16;
        }
        sa.set(ValueLayout.JAVA_SHORT, 0, (short) AF_INET6);
        sa.set(ValueLayout.JAVA_BYTE, 2, (byte) ((port >> 8) & 0xFF));
        sa.set(ValueLayout.JAVA_BYTE, 3, (byte) (port & 0xFF));
        sa.set(ValueLayout.JAVA_INT, 4, 0); // flowinfo
        byte[] bytes = a.getAddress();
        for (int i = 0; i < 16; i++) {
            sa.set(ValueLayout.JAVA_BYTE, 8 + i, bytes[i]);
        }
        // sin6_scope_id: the interface index of a scoped address (link-local
        // peers/sources and bind addresses carry %zone on the Inet6Address;
        // dropping it would make the kernel unable to route the sockaddr).
        int scopeId = (a instanceof Inet6Address) ? ((Inet6Address) a).getScopeId() : 0;
        sa.set(ValueLayout.JAVA_INT, 24, scopeId);
        return 28;
    }

    /**
     * Reads a {@code sockaddr_in} / {@code sockaddr_in6} into a Java
     * address.
     *
     * @param sa  The sockaddr
     * @param len The sockaddr length
     *
     * @return The address, or {@code null} if the sockaddr is null/NULL, the
     *         segment or length is below the 4-byte family/port prefix, the
     *         segment is shorter than the advertised length, the family is
     *         unknown, or the length is below the family's exact minimum
     *         (16 bytes for AF_INET, 28 for AF_INET6)
     */
    static InetSocketAddress readSockaddr(MemorySegment sa, int len) {
        if (isNull(sa) || len < 4 ||
                sa.byteSize() < 4 || sa.byteSize() < len) {
            // Both sockaddr_in family/port fields and sockaddr_in6 require at
            // least the 4-byte family/port prefix; shorter values cannot be
            // parsed safely. The segment must also contain the advertised
            // length so a malformed length cannot make the reads out of bounds.
            return null;
        }
        short family = sa.get(ValueLayout.JAVA_SHORT, 0);
        int port = ((sa.get(ValueLayout.JAVA_BYTE, 2) & 0xFF) << 8) |
                (sa.get(ValueLayout.JAVA_BYTE, 3) & 0xFF);
        if (family == AF_INET && len >= 16) {
            byte[] bytes = new byte[4];
            for (int i = 0; i < 4; i++) {
                bytes[i] = sa.get(ValueLayout.JAVA_BYTE, 4 + i);
            }
            try {
                return new InetSocketAddress(InetAddress.getByAddress(bytes), port);
            } catch (IllegalArgumentException | UnknownHostException e) {
                return null;
            }
        }
        if (family == AF_INET6 && len >= 28) {
            byte[] bytes = new byte[16];
            for (int i = 0; i < 16; i++) {
                bytes[i] = sa.get(ValueLayout.JAVA_BYTE, 8 + i);
            }
            int scopeId = sa.get(ValueLayout.JAVA_INT, 24);
            try {
                InetAddress addr = (scopeId != 0)
                        ? Inet6Address.getByAddress(null, bytes, scopeId)
                        : InetAddress.getByAddress(bytes);
                return new InetSocketAddress(addr, port);
            } catch (UnknownHostException e) {
                // Scoped name lookup needs the interface to still exist; if it
                // vanished since recv, degrade to the scope-less address
                // (the behaviour before scope support).
                if (scopeId == 0) {
                    return null;
                }
                try {
                    return new InetSocketAddress(InetAddress.getByAddress(bytes), port);
                } catch (IllegalArgumentException | UnknownHostException e2) {
                    return null;
                }
            } catch (IllegalArgumentException e) {
                return null;
            }
        }
        return null;
    }

    /**
     * Converts an IPv4-mapped IPv6 address ({@code ::ffff/96}, RFC 4291
     * Section 2.5.5.2) to the plain IPv4 address it
     * carries. A dual-stack wildcard bind delivers IPv4 datagrams with
     * v4-mapped sockaddrs; the java.net transports report the IPv4 form of
     * such peers, so the display paths (getRemoteAddr()/getLocalAddr(),
     * access logs, valves) unmap through this helper. Native sockaddr
     * consumers must keep the original value: the family has to match the
     * bound socket for sendmsg/recvmsg purposes.
     *
     * @param a The address to unmap, may be {@code null}
     *
     * @return the IPv4 address a v4-mapped IPv6 address carries, otherwise
     *         {@code a} unchanged
     */
    static InetSocketAddress unmapIpv4Mapped(InetSocketAddress a) {
        return org.apache.tomcat.util.net.quic.QuicEndpoint.unmapIpv4Mapped(a);
    }


    /**
     * Reads the sockaddr length implied by the family stored in the storage.
     *
     * @param sa The sockaddr
     *
     * @return 16 (IPv4), 28 (IPv6) or 0 (null, too short or unknown)
     */
    static int sockaddrLength(MemorySegment sa) {
        if (isNull(sa) || sa.byteSize() < 2) {
            return 0;
        }
        short family = sa.get(ValueLayout.JAVA_SHORT, 0);
        if (family == AF_INET && sa.byteSize() >= 16) {
            return 16;
        }
        if (family == AF_INET6 && sa.byteSize() >= 28) {
            return 28;
        }
        return 0;
    }

    /**
     * Validates a sockaddr/length pair destined for a {@code sendmsg}
     * destination: the address must be non-null, {@code 0 <= len <=
     * sa.byteSize()} and {@code len <= SOCKADDR_STORAGE_SIZE}. Kernel sockaddr
     * family/exact-length validation is not performed here.
     *
     * @param sa   The sockaddr buffer
     * @param len  The length to pass with it
     * @param name The field name used in diagnostics
     *
     * @throws IllegalArgumentException If the buffer is NULL or the length is
     *         out of bounds
     */
    private static void requireSendSockaddr(MemorySegment sa, int len,
            String name) {
        if (isNull(sa)) {
            throw new IllegalArgumentException(
                    name + " sockaddr must be non-NULL");
        }
        if (len < 0 || len > sa.byteSize()) {
            throw new IllegalArgumentException(name + " sockaddr length " +
                    len + " is outside the sockaddr buffer size " +
                    sa.byteSize());
        }
        if (len > SOCKADDR_STORAGE_SIZE) {
            throw new IllegalArgumentException(name + " sockaddr length " +
                    len + " exceeds sockaddr_storage size " +
                    SOCKADDR_STORAGE_SIZE);
        }
    }


    /**
     * Enforces the sockaddr contract of every quiche entry point that takes
     * one: quiche's {@code std_addr_from_c} asserts the exact per-family
     * length (16 for {@code sockaddr_in}, 28 for {@code sockaddr_in6}) and
     * reaches {@code unimplemented!()} for any other family (quiche 0.30.1
     * src/ffi.rs) - a violation never returns from the native call, it
     * panics and aborts the JVM from the poll thread. Direct sockaddr
     * parameters and the sockaddr/length pairs embedded in
     * {@code quiche_recv_info} are checked here before the native call, so a
     * future producer regression (a partial length, a foreign family, a length
     * that no longer matches the stored family) surfaces as an ordinary
     * catchable Java exception instead of a dead process. For {@code recv_info},
     * the native pointer is reinterpreted for the stored length first. The
     * expected length is re-derived from the stored family here - deliberately
     * not via {@link #sockaddrLength(MemorySegment)} - so a regression in that
     * helper cannot certify its own mistake.
     *
     * @param sa  The sockaddr about to be passed to quiche
     * @param len The length about to be passed alongside it
     *
     * @throws IllegalArgumentException If the pair would violate the quiche
     *         contract (a NULL address, a foreign family, or a length that
     *         does not match the stored family)
     */
    static void requireSockaddrContract(MemorySegment sa, int len) {
        int expected;
        if (isNull(sa)) {
            // No bound quiche entry point tolerates a NULL sockaddr:
            // quiche_accept and quiche_conn_recv convert both addresses with
            // the non-optional std_addr_from_c, which dereferences the stored
            // family unconditionally. The NULL-tolerant variant exists only
            // for quiche_conn_send_on_path, which this class does not bind, so
            // NULL+0 would be a native NULL dereference (SIGSEGV) rather than
            // "no address".
            throw new IllegalArgumentException(
                    "NULL sockaddr is not accepted by any bound quiche entry point");
        }
        if (sa.byteSize() < 2) {
            throw new IllegalArgumentException(
                    "sockaddr segment must hold at least the 2-byte family: " +
                            sa.byteSize());
        }
        short family = sa.get(ValueLayout.JAVA_SHORT, 0);
        if (family == AF_INET) {
            expected = 16;
        } else if (family == AF_INET6) {
            expected = 28;
        } else {
            throw new IllegalArgumentException(
                    "Address family " + family + " would abort the JVM in quiche's std_addr_from_c");
        }
        if (sa.byteSize() < expected) {
            throw new IllegalArgumentException(
                    "sockaddr segment size " + sa.byteSize() +
                    " is smaller than the " + expected + " bytes required for family " +
                    family);
        }
        if (len != expected) {
            throw new IllegalArgumentException("sockaddr length " + len +
                    " does not match the exact length " + expected +
                    " quiche asserts for its stored family");
        }
    }


    /**
     * Validates one sockaddr/length pair stored in a {@code quiche_recv_info}.
     * The pointer read from the struct has no Java span, so it is reinterpreted
     * for the stored length before applying the same contract used by the
     * direct sockaddr parameters.
     */
    private static void validateRecvInfoSockaddr(MemorySegment info,
            long pointerOffset, long lengthOffset, String name) {
        int len = info.get(ValueLayout.JAVA_INT, lengthOffset);
        MemorySegment sa = info.get(ValueLayout.ADDRESS, pointerOffset);
        if (isNull(sa)) {
            throw new IllegalArgumentException(name + " sockaddr must be non-NULL");
        }
        if (len != 16 && len != 28) {
            throw new IllegalArgumentException(name +
                    " sockaddr length must be 16 or 28: " + len);
        }
        requireSockaddrContract(sa.reinterpret(len), len);
    }

    // -------------------------------------------------- Helpers

    private static MethodHandle createHandle(String symbol, FunctionDescriptor desc) {
        try {
            MemorySegment addr = QUICHE_LOOKUP.find(symbol)
                    .orElseThrow(() -> new UnsatisfiedLinkError(
                            "unresolved quiche symbol: " + symbol));
            return Linker.nativeLinker().downcallHandle(addr, desc);
        } catch (LinkageError | RuntimeException e) {
            // The bind attempt itself is the availability probe: record the
            // failure so SYMBOLS_AVAILABLE turns false when the availability
            // static initialiser runs after all handles have been bound (see
            // the field's javadoc). A failed library load surfaces here too
            // (QUICHE_LOOKUP is null). VM errors are not converted into a
            // missing-symbol verdict.
            MISSING_SYMBOLS.add(symbol);
            return null;
        }
    }

    /**
     * Creates a downcall handle for a required libc symbol.
     */
    private static MethodHandle createLibcHandle(String symbol, FunctionDescriptor desc) {
        return createLibcHandle(symbol, desc, true);
    }


    /**
     * Creates a downcall handle for a libc symbol.
     *
     * @param required Whether a missing symbol makes the transport
     *                 unavailable; optional symbols have a Java fallback
     */
    private static MethodHandle createLibcHandle(String symbol, FunctionDescriptor desc,
            boolean required) {
        try {
            // The default lookup covers the platform libraries (libc).
            MemorySegment addr = Linker.nativeLinker().defaultLookup().find(symbol)
                    .or(() -> QUICHE_LOOKUP.find(symbol))
                    .orElseThrow(() -> new UnsatisfiedLinkError(
                            "unresolved libc symbol: " + symbol));
            return Linker.nativeLinker().downcallHandle(addr, desc);
        } catch (LinkageError | RuntimeException e) {
            // See createHandle(): the bind attempt is the availability probe.
            if (required) {
                MISSING_SYMBOLS.add(symbol);
            }
            return null;
        }
    }

    // Runs after every handle field above (static initialisers execute in
    // textual order): every symbol this class binds has now been probed by
    // its own createHandle()/createLibcHandle() call, so the availability
    // verdict is simply "nothing failed to bind", gated by the ABI check.
    static {
        SYMBOLS_AVAILABLE = MISSING_SYMBOLS.isEmpty();
        // The fixed LP64 layouts, socket constants and libc downcalls below
        // are Linux-specific. Without this gate a non-Linux installation with
        // a loadable libquiche would report the transport available and then
        // use mismatched native structures/constants. On a non-LP64 JVM the
        // layouts are inert and QUICHE_AVAILABLE is false, so no native call
        // can use them.
        boolean linux = System.getProperty("os.name", "").startsWith("Linux");
        boolean lp64 = ValueLayout.ADDRESS.byteSize() == 8;
        String arch = System.getProperty("os.arch", "")
                .toLowerCase(Locale.ENGLISH);
        boolean supportedArch = SUPPORTED_ARCHITECTURES.contains(arch);
        QUICHE_AVAILABLE = SYMBOLS_AVAILABLE && ABI_COMPATIBLE && linux &&
                lp64 && supportedArch;
        if (!SYMBOLS_AVAILABLE) {
            log.warn(sm.getString("quicheBindings.missingSymbols",
                    String.join(", ", MISSING_SYMBOLS)));
        }
        if (!linux) {
            log.warn(sm.getString("quicheBindings.unsupportedPlatform",
                    System.getProperty("os.name", "unknown")));
        }
        if (!lp64) {
            log.warn(sm.getString("quicheBindings.unsupportedAddressSize",
                    String.valueOf(ValueLayout.ADDRESS.byteSize())));
        }
        if (!supportedArch) {
            log.warn(sm.getString("quicheBindings.unsupportedArch", arch,
                    String.join(", ", SUPPORTED_ARCHITECTURES)));
        }
    }

    /**
     * Scratch allocation helper: allocates a poll-thread-confined scratch block
     * for the datagram helpers. The endpoint may supply a shared arena; access
     * must still be serialized under its native-access confinement rules.
     *
     * @param arena The arena to allocate from
     *
     * @return The scratch block
     */
    static MemorySegment allocateScratch(Arena arena) {
        return arena.allocate(SCRATCH_SIZE);
    }

    // -------------------------------------------------- UDP GSO/GRO probe
    //
    // The endpoint's UDP GSO/GRO support is capability-gated, never assumed:
    // UDP_GSO_SEND says a UDP_SEGMENT sendmsg is accepted AND a plain
    // (option-less) receive socket sees the batch correctly split into
    // per-datagram reads - the behaviour every normal peer relies on.
    // UDP_GRO_RECEIVE says more: this kernel answers a coalesced read on a
    // UDP_GRO-enabled socket WITH the segment-size cmsg, the only signal by
    // which a merged read can be split back into packets. A kernel that
    // coalesces WITHOUT the cmsg (observed for GSO-passthrough reads on
    // loopback) would hand the endpoint batches it cannot take apart, so
    // there the receive option stays off and the kernel's own per-datagram
    // segmentation of incoming GSO batches keeps working.
    //
    // Both verdicts come from one live round trip per socket on loopback,
    // run once at class-init: two ephemeral bound receive sockets, one
    // sender, two 1500-byte segments.

    static final boolean UDP_GSO_SEND;
    static final boolean UDP_GRO_RECEIVE;

    /**
     * Receives one probe datagram with a bounded poll/retry loop so a single
     * non-blocking receive racing the loopback delivery cannot permanently
     * mis-detect UDP GSO/GRO support.
     */
    private static long recvProbeDatagram(Arena arena, int fd,
            MemorySegment rbuf, int len, MemorySegment scratch,
            MemorySegment from, MemorySegment to, MemorySegment toLen,
            int[] segOut) {
        MemorySegment pfd = arena.allocate(8);
        for (int attempt = 0; attempt < 10; attempt++) {
            long r = recvDatagram(fd, rbuf, len, scratch, from, to, toLen,
                    segOut);
            if (r >= 0) {
                return r;
            }
            int err = errno();
            if (err == EINTR) {
                continue;
            }
            if (err != EAGAIN) {
                return r;
            }
            pfd.set(ValueLayout.JAVA_INT, 0, fd);
            pfd.set(ValueLayout.JAVA_SHORT, 4, (short) 1);
            pfd.set(ValueLayout.JAVA_SHORT, 6, (short) 0);
            int p = poll(pfd, 1, 50);
            if (p < 0 && errno() != EINTR) {
                return r;
            }
        }
        return -1;
    }

    static {
        boolean gso = false;
        boolean gro = false;
        // The probe uses the same LP64 msghdr/cmsg layouts as the runtime
        // path; never run it on an unsupported ABI.
        if (QUICHE_AVAILABLE) {
            try (Arena a = Arena.ofConfined()) {
                int plain = -1;
                int groSock = -1;
                int tx = -1;
                try {
                    plain = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
                    groSock = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
                    tx = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
                    if (plain >= 0 && groSock >= 0 && tx >= 0) {
                        MemorySegment saPlain = a.allocate(SOCKADDR_STORAGE_SIZE);
                        MemorySegment saGro = a.allocate(SOCKADDR_STORAGE_SIZE);
                        fillSockaddr(saPlain, new InetSocketAddress("127.0.0.1", 0));
                        fillSockaddr(saGro, new InetSocketAddress("127.0.0.1", 0));
                        if (bind(plain, saPlain, 16) == 0 && bind(groSock, saGro, 16) == 0) {
                            // The ephemeral port arrives back only via
                            // getsockname(): bind(2) takes the sockaddr as an
                            // input and does not write the assigned port back
                            // into it, so reading the port off the bind argument
                            // would see 0 and every send to it EINVALs (exactly
                            // how this probe once mis-verdicted a GSO-capable
                            // host as incapable).
                            MemorySegment namelen = a.allocate(ValueLayout.JAVA_INT);
                            namelen.set(ValueLayout.JAVA_INT, 0, 16);
                            if (getsockname(plain, saPlain, namelen) != 0
                                    || getsockname(groSock, saGro, namelen) != 0) {
                                throw new IllegalStateException("probe getsockname");
                            }
                            MemorySegment data = a.allocate(3000);
                            int[] lens = new int[] { 1500, 1500 };
                            MemorySegment bscratch = a.allocate(BATCH_SCRATCH_SIZE);
                            // GSO send + plain receive: the batch must arrive
                            // split, first read exactly one segment.
                            long s = sendSegmentedDatagram(tx, data, lens, 2, 1500,
                                    1500, saPlain, 16, null, bscratch);
                            MemorySegment rbuf = a.allocate(4096);
                            MemorySegment scratch = allocateScratch(a);
                            MemorySegment from = a.allocate(SOCKADDR_STORAGE_SIZE);
                            MemorySegment to = a.allocate(SOCKADDR_STORAGE_SIZE);
                            MemorySegment toLen = a.allocate(ValueLayout.JAVA_INT);
                            int[] segOut = new int[1];
                            long r = recvProbeDatagram(a, plain, rbuf, 4096,
                                    scratch, from, to, toLen, segOut);
                            gso = s == 3000 && r == 1500;
                            // GSO send + UDP_GRO-enabled receive: a coalesced
                            // read must carry the cmsg. Any other outcome (no
                            // merge, silent merge, set failure) keeps the
                            // receive option off - safe by construction.
                            if (gso) {
                                MemorySegment one = a.allocate(ValueLayout.JAVA_INT);
                                one.set(ValueLayout.JAVA_INT, 0, 1);
                                if (setsockopt(groSock, SOL_UDP, UDP_GRO, one, 4) == 0) {
                                    s = sendSegmentedDatagram(tx, data, lens, 2, 1500,
                                            1500, saGro, 16, null, bscratch);
                                    r = recvProbeDatagram(a, groSock, rbuf,
                                            4096, scratch, from, to, toLen,
                                            segOut);
                                    gro = s == 3000 && r == 3000 && segOut[0] == 1500;
                                }
                            }
                        }
                    }
                } finally {
                    if (plain >= 0) {
                        close(plain);
                    }
                    if (groSock >= 0) {
                        close(groSock);
                    }
                    if (tx >= 0) {
                        close(tx);
                    }
                }
            } catch (Throwable t) {
                // Any probe surprise: both features off, every path behaves as
                // before they existed. Surface Errors at warn and other probe
                // surprises at debug so a binding failure is distinguishable
                // from a kernel that lacks GSO/GRO.
                if (t instanceof Error) {
                    log.warn(sm.getString("quicheBindings.gsoProbeFailed"), t);
                } else if (log.isDebugEnabled()) {
                    log.debug(sm.getString("quicheBindings.gsoProbeFailed"), t);
                }
                gso = false;
                gro = false;
            }
        }
        UDP_GSO_SEND = gso;
        UDP_GRO_RECEIVE = gro;
    }
}
