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
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.LongConsumer;
import java.util.function.Supplier;

import javax.net.ssl.X509TrustManager;

import org.apache.juli.logging.Log;
import org.apache.juli.logging.LogFactory;
import org.apache.tomcat.util.ExceptionUtils;
import org.apache.tomcat.util.net.SSLHostConfig;
import org.apache.tomcat.util.net.openssl.OpenSSLPreSharedKeySelector;
import org.apache.tomcat.util.net.openssl.panama.CertificateLoader;
import org.apache.tomcat.util.net.quic.QuicProtocol;
import org.apache.tomcat.util.openssl.openssl_h;
import org.apache.tomcat.util.openssl.openssl_h_Compatibility;
import org.apache.tomcat.util.res.StringManager;

/**
 * Owns the TLS side of an OpenSSL QUIC endpoint: the native QUIC
 * {@code SSL_CTX}, the ALPN, SNI and TLS 1.3 pre-shared key callbacks
 * installed on it, the current {@link QuicCertConfig}
 * certificate snapshot the SNI callback applies per connection, and the
 * arenas holding the FFM upcall stubs for those callbacks.
 * <p>
 * This collaborator is deliberately decoupled from the endpoint: it is given
 * everything it needs through its constructor (the endpoint name for logging,
 * a supplier for the {@link QuicProtocol} whose ALPN identifiers are
 * negotiated, and a resolver that maps an SNI host name to its
 * {@link SSLHostConfig}) and it owns no thread of its own. The native
 * certificate context is created once during bind and released during
 * unbind; the certificate snapshot is swapped in on the endpoint's poll
 * thread so it is serialized with the SNI callback, or on the calling thread
 * when no poll loop is running (stopped/unbound lifecycle). The same manager
 * is also used by the ngtcp2 transport adapter with a normal
 * {@code TLS_server_method()} context.
 * <p>
 * Server certificates and TLS 1.3 pre-shared keys are supported. On the
 * OpenSSL QUIC method a pre-shared-key handshake always uses the
 * forward-secret PSK-DHE key exchange, because OpenSSL masks
 * {@code SSL_OP_ALLOW_NO_DHE_KEX} for QUIC connection TLS objects; the
 * regular TLS stack used by ngtcp2 can enable the no-DHE mode for a
 * pre-shared-key-only endpoint. Client certificate verification supports all
 * four {@link SSLHostConfig.CertificateVerification} modes through the
 * per-host {@link QuicClientAuthConfig} snapshot: the SNI callback applies the
 * host's verify mode, verification depth, native trust store and client CA
 * names to each connection. Native CA files/directories and Java truststores
 * or custom trust managers are supported. CRLs are loaded into the native
 * store (on the Java trust path they are enforced by a local CRL wrapper after
 * PKIX validation, not by the PKIX parameters) with CRL-only fail-closed
 * semantics;
 * a custom trust manager replaces the PKIX parameters and therefore rejects
 * CRL configuration, and {@code OPTIONAL_NO_CA} ignores CRL settings because
 * it has no verified issuer chain. OCSP is rejected for QUIC and no OCSP
 * request is made during the handshake.
 */
public class QuicCertificateManager {

    private static final Log log =
            LogFactory.getLog(QuicCertificateManager.class);
    // quicEndpoint.* messages live in this package's string bundle; sharing the
    // endpoint's StringManager keeps the wording identical to before the
    // certificate logic was extracted.
    private static final StringManager sm =
            StringManager.getManager(QuicOpenSSLEndpoint.class);

    // A single SSL_CTX serves all virtual hosts and session resumption is
    // deliberately disabled (SSL_OP_NO_TICKET and zero tickets above), so
    // per-host session ID context isolation is not needed. This literal
    // "default" context is only the legacy default session ID context for the
    // external-PSK callback's temporary session (OpenSSL overwrites it for the
    // connection); the native TCP connector instead derives a per-host
    // SHA-256 context, which would matter only if resumption were enabled.
    private static final byte[] SESSION_ID_CONTEXT =
            new byte[] { 'd', 'e', 'f', 'a', 'u', 'l', 't' };

    /**
     * The current set of certificates loaded natively from the configured
     * {@link SSLHostConfig} entries. The SNI callback applies the matching
     * host's certificates to each incoming connection. Replaced atomically
     * when the certificate configuration is reloaded. {@code null} until the
     * first successful build.
     */
    private volatile QuicCertConfig certConfig;

    /**
     * Client-auth policy captured for each in-flight connection at SNI time,
     * keyed by the native {@code SSL*} address. OpenSSL's per-SSL verify
     * callback is invoked later, during the client-certificate flight, which
     * can be a different engine tick from the SNI callback. A certificate
     * reload may replace {@link #certConfig} in that window, so the verify
     * callbacks must use the policy that was actually applied to the
     * connection instead of re-reading the current snapshot. Entries are
     * removed when the connection SSL is freed.
     * <p>
     * Only the small policy view needed by the callbacks is retained. Keeping
     * a complete {@link QuicClientAuthConfig} here would retain the old
     * snapshot's locator strings and native segment objects after a reload,
     * even though its native store and CA-name stack have already been
     * released or duplicated for the connection.
     */
    private final Map<Long, ConnectionClientAuth> connectionClientAuth =
            new ConcurrentHashMap<>();


    /**
     * The callback-visible portion of a client-auth snapshot. In particular,
     * this deliberately does not retain the snapshot itself: a trust manager
     * may need to remain reachable for an in-flight Java verification, but the
     * diagnostic locators and native ownership handles do not.
     */
    private static final class ConnectionClientAuth {

        private final boolean optionalNoCa;
        private final X509TrustManager trustManager;

        private ConnectionClientAuth(QuicClientAuthConfig auth) {
            this.optionalNoCa = auth.optionalNoCa;
            this.trustManager = auth.trustManager;
        }
    }

    /**
     * Serving host key selected at the first SNI callback for each in-flight
     * connection, keyed by the native {@code SSL*} address. TLS 1.3
     * HelloRetryRequest invokes the SNI callback again for the same
     * connection; that callback must stay bound to the original host so a
     * client cannot switch to a weaker virtual host after the first
     * ClientHello while the endpoint keeps routing to the original host.
     * Entries are removed when the connection SSL is freed.
     */
    private final Map<Long, String> connectionHostKey =
            new ConcurrentHashMap<>();

    /**
     * Memoized per-connection verdicts of the Java-trust verify callback.
     * OpenSSL invokes the verify callback multiple times per verification
     * (once per failed check and once per chain depth), which would otherwise
     * re-parse the chain and re-run the trust manager several times per
     * handshake. Cleared together with {@link #connectionClientAuth}.
     */
    private final Map<Long, Boolean> javaTrustVerdicts =
            new ConcurrentHashMap<>();

    /**
     * The {@code SSL_CTX*} for QUIC, created by {@link #initialize}.
     */
    private MemorySegment sslCtx = MemorySegment.NULL;

    /**
     * Arena for the ALPN callback upcall stub. Tracked to prevent GC and
     * freed during {@link #release()}.
     */
    private Arena alpnCallbackArena;

    /**
     * Arena for the SNI (server name) callback upcall stub. Tracked to
     * prevent GC and freed during {@code release()}.
     */
    private Arena sniCallbackArena;

    /**
     * Arena for the TLS 1.3 pre-shared key find-session callback upcall stub.
     * Tracked to prevent GC and freed during {@code release()}.
     */
    private Arena pskCallbackArena;

    /**
     * Arena for the client-certificate verification upcall stubs. Tracked to
     * prevent GC and freed during {@code release()}.
     */
    private Arena verifyCallbackArena;

    /**
     * Upcall stub for the {@code OPTIONAL_NO_CA} verify callback, or
     * {@link MemorySegment#NULL} before {@code initialize()}.
     */
    private MemorySegment optionalNoCaCallback = MemorySegment.NULL;

    /**
     * Upcall stub for the Java trust-manager verify callback, or
     * {@link MemorySegment#NULL} before {@code initialize()}.
     */
    private MemorySegment javaTrustCallback = MemorySegment.NULL;

    /**
     * Upcall stub for the native-store verify pass-through callback, or
     * {@link MemorySegment#NULL} before {@code initialize()}. Installing a
     * callback for this path is required to replace any per-SSL callback left
     * by an earlier SNI invocation: {@code SSL_set_verify(ssl, mode, NULL)}
     * does not clear an existing callback in OpenSSL.
     */
    private MemorySegment nativeVerifyCallback = MemorySegment.NULL;

    private final Supplier<String> nameSupplier;
    private final Supplier<QuicProtocol> protocolSupplier;
    private final Function<String, SSLHostConfig> hostResolver;

    /**
     * Optional callback for a fatal native-binding failure detected inside an
     * FFM upcall. The endpoint uses it to fail the QUIC generation closed;
     * it must not throw across the native boundary. May be {@code null}.
     */
    private volatile Consumer<Throwable> fatalFailureHandler;

    private final MemorySegment sslMethod;

    /**
     * Whether this manager creates an OpenSSL QUIC TLS method context rather
     * than a regular {@code TLS_server_method()} context (the ngtcp2 adapter).
     * OpenSSL masks a QUIC connection TLS object's options with
     * {@code OSSL_QUIC_PERMITTED_OPTIONS_CONN}, which does not include
     * {@code SSL_OP_ALLOW_NO_DHE_KEX}; the no-DHE pre-shared-key mode can
     * therefore only be enabled on the regular TLS stack.
     */
    private boolean quicTlsMethod;

    /**
     * Set once the PSK-only SSL option could not be aligned with the current
     * configuration snapshot, so the (unlikely) failure does not repeat on
     * every reload. Volatile: the SNI/PSK callbacks may run on the poll thread
     * during normal operation and on the stop thread during the shutdown
     * drain.
     */
    private volatile boolean pskOptionWarned;

    /**
     * Set when the native context's {@code SSL_OP_ALLOW_NO_DHE_KEX} option
     * could not be aligned with the current snapshot. This is context-level
     * diagnostic state; the PSK callback checks the actual connection SSL
     * option before deciding whether it is safe to offer a PSK identity.
     */
    private volatile boolean pskOptionMisaligned;

    /**
     * Set once the pre-shared-key-only key-exchange limitation or its
     * forward-secrecy tradeoff was reported, so a certificate reload or
     * context re-initialisation does not repeat it. Volatile for the same
     * poll-thread/stop-thread hand-off as {@link #pskOptionWarned}.
     */
    private volatile boolean pskOnlyNoDheWarned;

    /**
     * Last time the missing-certificate warning was emitted for an SNI host,
     * so a client repeatedly requesting a configured-but-unloadable host
     * cannot flood the log at handshake rate.
     */
    private volatile long lastSniMissingLogMs;
    private static final long SNI_MISSING_LOG_INTERVAL_MS = 60_000;

    /**
     * Last time a certificate-application failure was logged and the number
     * of failures seen so far. A client can repeatedly handshake against a
     * host whose configured material cannot be applied, so these failures are
     * reported at most once per interval with a cumulative count instead of
     * once per entry per handshake.
     */
    private volatile long lastCertApplyFailureLogMs;
    private volatile long certApplyFailureCount;

    /**
     * Last time the SNI-callback certificate-application rejection was logged
     * and the number of rejections seen so far (same rate limit as the
     * per-entry failure above).
     */
    private volatile long lastSniCertApplyFailureLogMs;
    private volatile long sniCertApplyFailureCount;

    /**
     * Last time an invalid SNI host name was rejected and the number seen so
     * far; client-triggered and rate-limited like the other handshake warnings.
     */
    private volatile long lastInvalidSniNameLogMs;
    private volatile long invalidSniNameCount;

    /**
     * Last time an invalid configured ALPN identifier was logged and the
     * number of rejected identifiers seen so far. The identifier list is
     * trusted configuration, but a misconfigured endpoint is probed by every
     * handshake, so the warning is rate-limited instead of emitted per
     * ClientHello.
     */
    private volatile long lastAlpnIdentifierRejectedLogMs;
    private volatile long alpnIdentifierRejectedCount;

    /**
     * Last time an ALPN callback failure was logged and the number of failures
     * seen so far (same rate limit as the other handshake warnings).
     */
    private volatile long lastAlpnSelectErrorLogMs;
    private volatile long alpnSelectErrorCount;

    private static final long CERT_APPLY_FAILURE_LOG_INTERVAL_MS = 60_000;


    /**
     * Creates the certificate manager for an endpoint.
     *
     * @param nameSupplier     Supplies the endpoint name for logging
     * @param protocolSupplier Supplies the application protocol whose ALPN
     *                         identifiers are negotiated; may return
     *                         {@code null} before one is configured
     * @param hostResolver     Optional alias resolver mapping a lower-cased
     *                         SNI host name to its {@link SSLHostConfig}, or
     *                         {@code null}. Host resolution primarily uses the
     *                         immutable certificate snapshot; a resolver
     *                         result is accepted only if that host also exists
     *                         in the snapshot
     */
    public QuicCertificateManager(Supplier<String> nameSupplier,
            Supplier<QuicProtocol> protocolSupplier,
            Function<String, SSLHostConfig> hostResolver) {
        this(nameSupplier, protocolSupplier, hostResolver, null);
    }


    /**
     * Creates a certificate manager using an explicit SSL method.
     *
     * @param nameSupplier     Supplies the endpoint name for logging
     * @param protocolSupplier Supplies the application protocol whose ALPN
     *                         identifiers are negotiated
     * @param hostResolver     Optional alias resolver mapping an SNI host name
     *                         to its host configuration, or {@code null}.
     *                         Results are validated against the certificate
     *                         snapshot
     * @param sslMethod        The SSL method to use, or {@code null} for the
     *                         OpenSSL QUIC server method
     */
    public QuicCertificateManager(Supplier<String> nameSupplier,
            Supplier<QuicProtocol> protocolSupplier,
            Function<String, SSLHostConfig> hostResolver,
            MemorySegment sslMethod) {
        this.nameSupplier = nameSupplier;
        this.protocolSupplier = protocolSupplier;
        this.hostResolver = hostResolver;
        this.sslMethod = sslMethod;
    }


    /**
     * Sets the callback used to report a fatal native-binding failure from an
     * FFM upcall. The handler must not throw; the upcall still has to reject
     * the handshake.
     *
     * @param fatalFailureHandler The fatal-binding handler, or {@code null}
     */
    public void setFatalFailureHandler(Consumer<Throwable> fatalFailureHandler) {
        this.fatalFailureHandler = fatalFailureHandler;
    }


    /**
     * Reports a possible fatal binding failure to the endpoint, if configured.
     * The handler only marks the generation failed; nothing escapes the
     * native callback.
     *
     * @param t The caught failure
     */
    private void reportFatalFailure(Throwable t) {
        Consumer<Throwable> handler = fatalFailureHandler;
        if (handler != null) {
            try {
                handler.accept(t);
            } catch (Throwable handlerFailure) {
                // Must never escape into the native callback, even for VM
                // errors; log best-effort so logging failures also cannot
                // throw across the FFM upcall boundary.
                try {
                    log.warn(sm.getString(
                            "quicEndpoint.fatalFailureHandlerError"),
                            QuicCertConfig.redactThrowable(handlerFailure));
                } catch (Throwable ignored) {
                    // Best effort only.
                }
            }
        }
    }


    /**
     * Installs the initial certificate snapshot and creates the native
     * {@code SSL_CTX} with its ALPN and SNI callbacks. Called once from the
     * endpoint's {@code initialiseSsl()} before the per-host TLS information
     * is populated. A second call while the context is still initialized is
     * rejected (it would otherwise overwrite and leak the live context and its
     * callback arenas); call {@link #release()} first for a restart.
     *
     * @param initialConfig The certificate snapshot built by the endpoint
     *                      before this call
     *
     * @throws IllegalStateException If the manager is already initialized;
     *         ownership of {@code initialConfig} stays with the caller, which
     *         must release it, except when it is the manager's currently
     *         installed {@code certConfig}: then the manager owns it and the
     *         caller must not free it (call {@link #release()})
     * @throws Exception If the context or a callback could not be created; any
     *         partially created native context and callback arenas are
     *         cleaned up, the manager keeps ownership of {@code initialConfig}
     *         (released with {@link #release()}), and a retry of
     *         {@code initialize()} can reuse or replace it safely
     */
    public synchronized void initialize(QuicCertConfig initialConfig)
            throws Exception {
        if (initialConfig == null) {
            throw new IllegalArgumentException("initialConfig must not be null");
        }
        if (sslCtx != null && !sslCtx.equals(MemorySegment.NULL)) {
            // Re-initializing would overwrite (and leak) the live SSL_CTX and
            // its callback arenas while the listener/connections still use the
            // old generation. Release first for a restart.
            throw new IllegalStateException(sm.getString(
                    "quicEndpoint.certificateManagerAlreadyInitialized"));
        }
        // A previous initialize() that failed in SSL_CTX_new() left its
        // initial snapshot owned by this manager (sslCtx is still NULL). A
        // retry must release that snapshot before replacing it; otherwise its
        // native X509/EVP_PKEY objects and arena are lost. release() is still
        // the normal cleanup for a failed bind, this makes a direct retry on
        // the public manager API safe as well.
        QuicCertConfig previousConfig = certConfig;
        certConfig = initialConfig;
        if (previousConfig != null && previousConfig != initialConfig) {
            // Never free the snapshot that is being installed. A caller may
            // retry initialize() with the same QuicCertConfig object it passed
            // before; freeing it here would leave certConfig (and the SNI/PSK
            // callbacks) pointing at freed native X509/EVP_PKEY objects and a
            // closed arena.
            try {
                previousConfig.free();
            } finally {
                CertificateLoader.closeQuietly(previousConfig.arena);
            }
        }
        try {
            createNativeSslContext();
        } catch (Throwable t) {
            // A failure after SSL_CTX_new() leaves a partially initialized
            // context and callback arenas behind. Clean those up without
            // freeing initialConfig (the manager still owns it per this
            // method's contract): sslCtx returns to NULL so a direct retry of
            // initialize() with the same snapshot does not hit the
            // already-initialized guard and the caller does not free a config
            // the manager still references.
            releaseNativeContext();
            ExceptionUtils.handleThrowable(t);
            if (t instanceof Error e) {
                throw e;
            }
            if (t instanceof Exception e) {
                throw e;
            }
            throw new java.io.IOException(t);
        }
    }


    /**
     * Returns the native {@code SSL_CTX} so the endpoint can create its
     * listener from it and read the negotiated ciphers for JMX reporting.
     *
     * @return The native SSL_CTX, or {@link MemorySegment#NULL} before
     *         {@link #initialize} has run
     */
    public synchronized MemorySegment getSslCtx() {
        return sslCtx;
    }


    /**
     * Reports whether the given snapshot is the manager's current (live)
     * certificate configuration. Used by reload callers to distinguish "the
     * manager took ownership and installed the snapshot" from "the caller
     * still owns it" when handling an asynchronous VM error during
     * {@link #swapConfig(QuicCertConfig, String, AtomicBoolean)}: a caller that
     * sees the snapshot installed must not free it even if the ownership flag
     * could not be updated.
     *
     * @param config the snapshot to test (may be {@code null})
     * @return {@code true} if {@code config} is the installed configuration
     */
    public boolean isInstalledConfig(QuicCertConfig config) {
        return config != null && certConfig == config;
    }


    /**
     * Creates the native QUIC {@code SSL_CTX} and installs the ALPN, SNI and
     * pre-shared key callbacks. The context itself holds no certificates;
     * they are applied per connection by the SNI callback from the current
     * {@link QuicCertConfig}.
     *
     * @throws Exception If the context or a callback could not be created
     */
    private void createNativeSslContext() throws Exception {
        MemorySegment method = sslMethod != null ? sslMethod : QuicBindings.OSSL_QUIC_server_method();
        // The ngtcp2 adapter passes TLS_server_method(); the OpenSSL QUIC
        // endpoint uses OSSL_QUIC_server_method() (the default when no
        // explicit method was supplied). Only call the QUIC binding when it
        // was resolved: a library without the QUIC API must still serve the
        // ngtcp2 transport with TLS_server_method().
        if (sslMethod == null) {
            quicTlsMethod = true;
        } else if (QuicBindings.OSSL_QUIC_server_method$handle == null) {
            quicTlsMethod = false;
        } else {
            quicTlsMethod = sslMethod.equals(QuicBindings.OSSL_QUIC_server_method());
        }

        sslCtx = openssl_h.SSL_CTX_new(method);
        if (sslCtx.equals(MemorySegment.NULL)) {
            throw new java.io.IOException(
                    sm.getString("quicEndpoint.contextCreateError"));
        }

        // ngtcp2 uses a normal TLS_server_method context; QUIC mandates TLS
        // 1.3, so constrain the protocol range explicitly. This is harmless
        // for the OpenSSL QUIC method as well. A failure must abort rather
        // than silently allowing a wider protocol range (the shared manager
        // also serves the ngtcp2 TLS_server_method context).
        long minVersionRc = QuicBindings.SSL_CTX_set_min_proto_version(sslCtx,
                openssl_h.TLS1_3_VERSION());
        long maxVersionRc = QuicBindings.SSL_CTX_set_max_proto_version(sslCtx,
                openssl_h.TLS1_3_VERSION());
        if (minVersionRc < 1 || maxVersionRc < 1) {
            throw new java.io.IOException(sm.getString(
                    "quicEndpoint.tlsVersionSetError",
                    Long.valueOf(minVersionRc), Long.valueOf(maxVersionRc)));
        }

        // Session resumption is deliberately disabled. All SNI hosts share
        // this one SSL_CTX, and OpenSSL does not associate a TLS 1.3 session
        // with the SNI of the ClientHello that established it: a ticket from
        // one host could be resumed under another, bypassing that host's
        // pre-shared-key policy. Ticket keys also survive swapConfig(), so a
        // PSK removal would not revoke tickets already held by clients.
        // Without per-host session/ticket isolation there is no safe
        // resumption policy for virtual hosts, so issue no tickets at all.
        if (QuicBindings.SSL_CTX_set_num_tickets(sslCtx, 0) != 1) {
            throw new java.io.IOException(
                    sm.getString("quicEndpoint.sessionTicketPolicyError"));
        }
        openssl_h_Compatibility.SSL_CTX_set_options(sslCtx,
                openssl_h.SSL_OP_NO_TICKET());

        // Enable partial and moving-buffer writes on the TLS context. The
        // standard TLS stack (used by the ngtcp2 transport's
        // TLS_server_method context) copies these modes into each
        // connection; the OpenSSL QUIC endpoint additionally applies them
        // explicitly to accepted QUIC connections, whose default stream
        // mode is not populated from the context in this build.
        // Without SSL_MODE_ENABLE_PARTIAL_WRITE, SSL_write_ex() on a QUIC
        // stream is an all-or-nothing writer: a write that only gets a
        // prefix appended arms an internal retry state that rejects every
        // later call not presenting the exact same buffer address and
        // length (SSL_R_BAD_WRITE_RETRY), permanently wedging the stream's
        // send side - and every write path in this package stages into a
        // fresh buffer per attempt. Without
        // SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER, a write that would-blocks
        // before accepting any byte may only be retried with the exact same
        // address; the retry from a freshly staged remainder buffer would
        // otherwise fail with the same SSL_R_BAD_WRITE_RETRY. With both
        // modes set, a partial acceptance simply returns the accepted count
        // and a would-block retry may re-present the remainder from a new
        // buffer.
        long ctxModeRc = QuicBindings.SSL_CTX_ctrl(sslCtx, QuicBindings.SSL_CTRL_MODE,
                QuicBindings.SSL_MODE_ENABLE_PARTIAL_WRITE |
                        QuicBindings.SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER,
                MemorySegment.NULL);
        long expectedMode = QuicBindings.SSL_MODE_ENABLE_PARTIAL_WRITE |
                QuicBindings.SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER;
        if ((ctxModeRc & expectedMode) != expectedMode) {
            // SSL_CTX_ctrl(SSL_CTRL_MODE) returns the resulting mode mask (it
            // never returns 0 for this control); check that both requested
            // bits are actually set instead of testing a dead ==0 branch.
            throw new java.io.IOException(sm.getString(
                    "quicEndpoint.contextWriteModeSetError",
                    Long.valueOf(ctxModeRc)));
        }

        applyPskOnlyOptions();
        applyCipherSuites(certConfig);

        // Set up ALPN callback for "h3" protocol
        setupAlpnCallback();

        // Note: QUIC datagram support (RFC 9297 / HTTP Datagrams RFC 9221)
        // is requested via SSL_set_value_uint with the
        // SSL_VALUE_CLASS_FEATURE_REQUEST class, not via
        // SSL_CTX_set_options: OpenSSL has no SSL_OP bit for datagrams
        // (bit 30 is SSL_OP_NO_RENEGOTIATION). Datagram support is not
        // implemented here.

        // Set up the SNI (server name) callback used for per-connection
        // certificate selection. The SSL_CTX itself holds no certificates;
        // every connection's certificate is applied by the callback from the
        // current QuicCertConfig.
        setupSniCallback();

        // Set up the verification callbacks used by OPTIONAL_NO_CA, the Java
        // trust-manager path, and the native CA path's pass-through callback.
        // The native CA path still installs the pass-through callback to
        // replace or clear any per-SSL callback left by an earlier SNI
        // invocation, while OpenSSL's built-in store/CRL verification performs
        // the actual checks.
        setupVerifyCallbacks();

        // Set up the TLS 1.3 pre-shared key find-session callback. OpenSSL
        // copies the context's callback to every connection SSL it creates,
        // including the connections a QUIC listener accepts, so one
        // context-level callback covers all connections.
        setupPskCallback();
    }


    /**
     * Aligns the native context's pre-shared-key options with the current
     * configuration snapshot.
     * <p>
     * With no certificate anywhere on the endpoint, a pre-shared key handshake
     * is the only handshake possible and the pre-shared key alone must
     * authenticate the server. On the regular TLS stack (the ngtcp2 adapter)
     * TLS 1.3 can use the (no DHE) key exchange mode for that, which OpenSSL
     * only lets the server select when {@code SSL_OP_ALLOW_NO_DHE_KEX} is set.
     * Without the option a resolved identity still produces a pre-shared key
     * handshake, but in the forward-secret DHE mode. When a host has a
     * certificate, a client whose PSK identity is not resolved falls back to a
     * full certificate-authenticated handshake, whereas a completed PSK
     * handshake never presents the server certificate; therefore the no-DHE
     * option is not enabled on endpoints that have any certificate-authenticated
     * host, and a mixed endpoint whose serving host is PSK-only uses the
     * forward-secret PSK-DHE exchange.
     * <p>
     * OpenSSL QUIC connections cannot use the no-DHE mode: when OpenSSL creates
     * the QUIC connection TLS object it masks the inherited options with
     * {@code OSSL_QUIC_PERMITTED_OPTIONS_CONN}, which does not include
     * {@code SSL_OP_ALLOW_NO_DHE_KEX}; {@code SSL_set_options()} on a QUIC
     * connection applies the same mask and there is no supported way to install
     * the option on the connection TLS object. For the QUIC method this method
     * therefore does not pretend the option is active: PSK-only endpoints keep
     * the forward-secret PSK-DHE exchange, and a client that offers only the
     * {@code psk_ke} key exchange mode cannot complete the handshake (warned
     * once). PSK selection stays enabled because interoperable clients offer
     * {@code psk_dhe_ke}.
     * <p>
     * On the regular TLS stack the option is applied to the context, so it
     * governs SSL objects created from now on. {@link #beginConnection(long)}
     * also aligns each new SSL object before its ClientHello is processed.
     * Existing SSL objects retain their inherited options; the read-only check
     * in {@link #isPskOptionAligned(MemorySegment, QuicCertConfig)} rejects a
     * PSK if an old object's option does not match the current snapshot.
     * Already handshaken connections are unchanged.
     */
    private void applyPskOnlyOptions() {
        if (sslCtx == null || sslCtx.equals(MemorySegment.NULL)) {
            // No context to configure (before initialize, or after release)
            return;
        }
        QuicCertConfig config = certConfig;
        boolean wantOption = config != null && config.pskOnly;
        if (quicTlsMethod) {
            // The option is masked for every QUIC connection TLS object, so
            // installing it on the context would only misreport the no-DHE
            // mode as active. Warn about the real limitation instead and leave
            // PSK selection enabled (normal clients use PSK-DHE).
            if (wantOption && !pskOnlyNoDheWarned) {
                pskOnlyNoDheWarned = true;
                log.warn(sm.getString("quicEndpoint.pskOnlyNoDheUnsupported"));
            }
            pskOptionMisaligned = false;
            return;
        }
        if (wantOption) {
            if (!pskOnlyNoDheWarned) {
                pskOnlyNoDheWarned = true;
                log.warn(sm.getString("quicEndpoint.pskOnlyNoForwardSecrecy"));
            }
            openssl_h_Compatibility.SSL_CTX_set_options(sslCtx,
                    QuicBindings.SSL_OP_ALLOW_NO_DHE_KEX);
        } else {
            openssl_h_Compatibility.SSL_CTX_clear_options(sslCtx,
                    QuicBindings.SSL_OP_ALLOW_NO_DHE_KEX);
        }
        boolean optionSet =
                (openssl_h_Compatibility.SSL_CTX_get_options(sslCtx)
                        & QuicBindings.SSL_OP_ALLOW_NO_DHE_KEX) != 0;
        pskOptionMisaligned = optionSet != wantOption;
        if (pskOptionMisaligned) {
            // Handled non-fatal native failure: drain the error queue entry so
            // it cannot be mistaken for a later accept failure. The PSK
            // callback independently checks the connection SSL option and
            // rejects the identity if that option cannot be shown to be safe.
            QuicDiagnostics.clearErrorQueue();
            if (!pskOptionWarned) {
                pskOptionWarned = true;
                log.warn(sm.getString("quicEndpoint.pskOnlyOptionRejected",
                        Boolean.valueOf(wantOption)));
            }
        }
    }


    /**
     * Aligns {@code SSL_OP_ALLOW_NO_DHE_KEX} on a newly allocated connection
     * SSL object before its ClientHello is processed. Existing SSL objects that
     * predate a reload are checked again by {@link #isPskOptionAligned} and are
     * rejected for PSK if their inherited option cannot be aligned safely.
     * <p>
     * On the QUIC method the option is masked and no-DHE is unsupported, so
     * these methods leave the connection unchanged and rely on that mask;
     * PSK-DHE remains the only supported exchange.
     *
     * @param ssl    The connection SSL object
     * @param config The snapshot whose PSK-only state should be applied
     *
     * @return {@code true} when the connection's actual option state is safe
     *         and aligned with {@code config}
     */
    private boolean alignPskOption(MemorySegment ssl, QuicCertConfig config) {
        if (quicTlsMethod) {
            // OpenSSL masks this option out of every QUIC connection TLS object.
            return true;
        }
        boolean wantOption = config != null && config.pskOnly;
        if (wantOption) {
            openssl_h_Compatibility.SSL_set_options(ssl,
                    QuicBindings.SSL_OP_ALLOW_NO_DHE_KEX);
        } else {
            clearSslOptions(ssl, QuicBindings.SSL_OP_ALLOW_NO_DHE_KEX);
        }
        return isPskOptionAligned(ssl, config);
    }


    /**
     * Reads the option on the connection without changing it. This check is
     * deliberately read-only: changing key-exchange options from the SNI or
     * PSK callback would be too late for OpenSSL's already parsed
     * {@code psk_kex_modes} processing.
     *
     * @param ssl    The connection SSL object
     * @param config The snapshot whose PSK-only state should be applied
     *
     * @return {@code true} when the inherited option is safe and aligned
     */
    private boolean isPskOptionAligned(MemorySegment ssl, QuicCertConfig config) {
        if (quicTlsMethod) {
            return true;
        }
        boolean wantOption = config != null && config.pskOnly;
        boolean optionSet = (openssl_h_Compatibility.SSL_get_options(ssl) &
                QuicBindings.SSL_OP_ALLOW_NO_DHE_KEX) != 0;
        if (optionSet == wantOption) {
            return true;
        }
        QuicDiagnostics.clearErrorQueue();
        if (!pskOptionWarned) {
            pskOptionWarned = true;
            log.warn(sm.getString("quicEndpoint.pskOnlyOptionRejected",
                    Boolean.valueOf(wantOption)));
        }
        return false;
    }


    private static long clearSslOptions(MemorySegment ssl, long option) {
        if (openssl_h_Compatibility.LIBRESSL) {
            // LibreSSL exposes the operation through SSL_ctrl rather than the
            // generated SSL_clear_options binding.
            return openssl_h_Compatibility.SSL_ctrl(ssl,
                    openssl_h_Compatibility.SSL_CTRL_CLEAR_OPTIONS, option,
                    MemorySegment.NULL);
        }
        return SslClearOptionsHolder.clear(ssl, option);
    }


    /** Lazily binds {@code SSL_clear_options()} with its uint64_t ABI. */
    private static final class SslClearOptionsHolder {

        private static final MethodHandle HANDLE = createHandle();

        private static MethodHandle createHandle() {
            MemorySegment address = openssl_h.SYMBOL_LOOKUP.find(
                    "SSL_clear_options").orElseThrow(
                            () -> new UnsatisfiedLinkError("SSL_clear_options"));
            return Linker.nativeLinker().downcallHandle(address,
                    FunctionDescriptor.of(ValueLayout.JAVA_LONG,
                            openssl_h.C_POINTER, ValueLayout.JAVA_LONG));
        }

        private static long clear(MemorySegment ssl, long option) {
            try {
                return (long) HANDLE.invokeExact(ssl, option);
            } catch (RuntimeException | Error e) {
                throw e;
            } catch (Throwable t) {
                throw new AssertionError(t);
            }
        }
    }


    /**
     * Applies the default host's TLS 1.3 cipher suites to the native SSL_CTX.
     * Different per-host cipher policies and explicit named-group restrictions
     * are rejected by {@link QuicCertConfig} before a snapshot is published.
     *
     * @param config The certificate snapshot whose suite list to apply
     */
    private void applyCipherSuites(QuicCertConfig config) {
        if (config == null || config.cipherSuites == null ||
                sslCtx == null || sslCtx.equals(MemorySegment.NULL)) {
            return;
        }
        try (Arena localArena = Arena.ofConfined()) {
            MemorySegment suites = localArena.allocateFrom(config.cipherSuites);
            int rc = openssl_h.SSL_CTX_set_ciphersuites(sslCtx, suites);
            if (rc != 1) {
                // SSL_CTX_set_ciphersuites() leaves the previous (default)
                // TLS 1.3 suite list in place on parse failure. Continuing
                // would silently serve suites the operator did not configure,
                // so fail the configuration like the ngtcp2 transport does.
                String message = sm.getString(
                        "quicEndpoint.cipherSuitesSetError",
                        config.cipherSuites, Integer.valueOf(rc));
                QuicDiagnostics.clearErrorQueue();
                throw new IllegalArgumentException(message);
            }
        }
    }


    /**
     * Swaps in the new certificate configuration and frees the native objects
     * of the previous one. Must only run on the poll thread (or when the poll
     * thread is not running) so it is serialized with the SNI callback.
     * <p>
     * Freeing the previous configuration is safe: every connection that
     * applied its certificates during a handshake holds its own references
     * taken by {@code SSL_use_certificate()}/{@code SSL_use_PrivateKey()} /
     * {@code SSL_add1_chain_cert()}, and no callback can be running
     * concurrently on the poll thread.
     *
     * @param newConfig The configuration to install
     * @param reason    A short description of what triggered the reload
     *
     * @throws IllegalArgumentException If the cipher policy cannot be parsed;
     *         the caller still owns {@code newConfig}
     * @throws IllegalStateException If the manager has already been released;
     *         {@code newConfig} is discarded and freed here, so the caller
     *         must not release it again
     */
    public synchronized void swapConfig(QuicCertConfig newConfig, String reason) {
        swapConfig(newConfig, reason, null);
    }


    /**
     * Swaps in the new certificate configuration and frees the native objects
     * of the previous one, recording whether ownership of {@code newConfig}
     * was transferred to the manager. The ownership flag is reconciled in a
     * {@code finally} block immediately after the {@code certConfig} write and
     * before any cleanup that can throw. If an asynchronous VM error lands
     * between the two writes, the finally block still marks an installed
     * snapshot as owned by the manager; if the write did not happen, the flag
     * remains false and the caller retains ownership. Callers should still
     * check {@link #isInstalledConfig(QuicCertConfig)} when handling an
     * asynchronous failure, but the flag no longer has the unguarded
     * assignment/flag window. This does not make the native SSL_CTX and the
     * Java snapshot one atomic generation; callers must retain the existing
     * poll-thread/lifecycle serialization.
     *
     * @param newConfig           The configuration to install
     * @param reason              A short description of what triggered the
     *                            reload
     * @param ownershipTransferred Set to {@code true} when the snapshot was
     *                            installed as the current configuration, or
     *                            {@code null} when the caller does not need the
     *                            outcome
     *
     * @throws IllegalArgumentException If the cipher policy cannot be parsed;
     *         the caller still owns {@code newConfig}
     * @throws IllegalStateException If the manager has not been initialized or
     *         has already been released; {@code newConfig} is discarded and
     *         freed here, so the caller must not release it again
     */
    public synchronized void swapConfig(QuicCertConfig newConfig, String reason,
            AtomicBoolean ownershipTransferred) {
        if (newConfig == null) {
            throw new IllegalArgumentException("newConfig must not be null");
        }
        if (sslCtx == null || sslCtx.equals(MemorySegment.NULL)) {
            // A swap after release() would replace certConfig with a snapshot
            // that nothing will ever free (the context and arena owner is
            // gone). Discard the new snapshot here so a public-API caller
            // cannot leak it, and reject the operation.
            try {
                newConfig.free();
            } finally {
                CertificateLoader.closeQuietly(newConfig.arena);
            }
            throw new IllegalStateException(sm.getString(
                    "quicEndpoint.certificateManagerReleased"));
        }
        // Validate and apply the new cipher policy before taking ownership of
        // the snapshot. On failure the caller still owns newConfig and the
        // previous snapshot stays active.
        applyCipherSuites(newConfig);
        QuicCertConfig oldConfig = certConfig;
        try {
            certConfig = newConfig;
        } finally {
            // Reconcile the ownership flag even when an asynchronous VM error
            // lands between the volatile write and the flag write. If the
            // write did not happen, certConfig still names the old snapshot
            // and the flag remains false (the caller retains ownership).
            if (certConfig == newConfig && ownershipTransferred != null) {
                ownershipTransferred.set(true);
            }
        }
        if (oldConfig != null && oldConfig != newConfig) {
            // Installing the same snapshot again must not free the live
            // configuration now referenced by certConfig (see initialize()).
            try {
                oldConfig.free();
            } finally {
                CertificateLoader.closeQuietly(oldConfig.arena);
            }
        }
        // The snapshot swap can change the endpoint's pre-shared-key-only
        // state; the context option must follow it for new connections.
        applyPskOnlyOptions();
        if (log.isInfoEnabled()) {
            log.info(sm.getString("quicEndpoint.certificateReloaded",
                    nameSupplier.get(), reason));
        }
    }


    /**
     * Releases the native resources owned by this manager: the SSL_CTX, the
     * current certificate snapshot and the callback arenas. Idempotent
     * and safe to call before {@link #initialize} has run. Every cleanup phase
     * is attempted before the first failure is rethrown. Called from the
     * endpoint's bind-resource cleanup after the poll thread has stopped, so
     * no handshake can be applying certificates concurrently.
     */
    public synchronized void release() {
        connectionClientAuth.clear();
        connectionHostKey.clear();
        javaTrustVerdicts.clear();
        Throwable failure = null;
        try {
            releaseNativeContext();
        } catch (Throwable t) {
            failure = t;
        }
        QuicCertConfig configToFree = certConfig;
        certConfig = null;
        if (configToFree != null) {
            try {
                configToFree.free();
            } catch (Throwable t) {
                failure = mergeCleanupFailure(failure, t);
            } finally {
                CertificateLoader.closeQuietly(configToFree.arena);
            }
        }
        if (failure != null) {
            ExceptionUtils.handleThrowable(failure);
            if (failure instanceof Error e) {
                throw e;
            }
            if (failure instanceof RuntimeException e) {
                throw e;
            }
            throw new IllegalStateException(failure);
        }
    }


    /*
     * Releases the native SSL_CTX and callback arenas (but not certConfig, so
     * a failed initialize() can clean its partial context while keeping the
     * documented ownership of initialConfig). Handles are cleared before each
     * native call: if a free or close throws after completing the native
     * operation, a later lifecycle retry cannot free the same object twice.
     * Every cleanup phase is attempted, and a fatal Error (with VM errors
     * preferred) is propagated after the remaining phases have run.
     */
    private void releaseNativeContext() {
        Throwable fatal = null;
        MemorySegment context = sslCtx;
        sslCtx = MemorySegment.NULL;
        if (context != null && !context.equals(MemorySegment.NULL)) {
            try {
                openssl_h.SSL_CTX_free(context);
            } catch (Throwable t) {
                fatal = noteCleanupFailure(fatal, t,
                        "Error freeing QUIC SSL_CTX during bind cleanup");
            }
        }
        optionalNoCaCallback = MemorySegment.NULL;
        javaTrustCallback = MemorySegment.NULL;
        nativeVerifyCallback = MemorySegment.NULL;

        Arena arena = alpnCallbackArena;
        alpnCallbackArena = null;
        fatal = closeCallbackArena(arena, "ALPN", fatal);
        arena = sniCallbackArena;
        sniCallbackArena = null;
        fatal = closeCallbackArena(arena, "SNI", fatal);
        arena = pskCallbackArena;
        pskCallbackArena = null;
        fatal = closeCallbackArena(arena, "PSK", fatal);
        arena = verifyCallbackArena;
        verifyCallbackArena = null;
        fatal = closeCallbackArena(arena, "verify callback", fatal);

        if (fatal != null) {
            ExceptionUtils.handleThrowable(fatal);
            throw (Error) fatal;
        }
    }


    /**
     * Closes one callback arena without allowing a failure to skip the other
     * cleanup phases. The caller clears the arena field before invoking this
     * method so a failed close is never blindly retried.
     */
    private Throwable closeCallbackArena(Arena arena, String name, Throwable fatal) {
        if (arena == null) {
            return fatal;
        }
        try {
            arena.close();
        } catch (Throwable t) {
            fatal = noteCleanupFailure(fatal, t,
                    "Error closing " + name + " arena during bind cleanup");
        }
        return fatal;
    }


    /**
     * Records a cleanup failure while preserving a fatal Error (preferring a
     * VM error over other binding errors). Ordinary failures retain the existing
     * debug-only cleanup diagnostic behaviour.
     */
    private Throwable noteCleanupFailure(Throwable fatal, Throwable t, String message) {
        reportFatalFailure(t);
        if (t instanceof Error && !(t instanceof StackOverflowError)) {
            return mergeCleanupFailure(fatal, t);
        }
        try {
            if (log.isDebugEnabled()) {
                log.debug(message, QuicCertConfig.redactThrowable(t));
            }
        } catch (Throwable ignored) {
            // Cleanup diagnostics are best effort and must not skip other frees.
        }
        return fatal;
    }


    private static Throwable mergeCleanupFailure(Throwable fatal, Throwable next) {
        if (next == null) {
            return fatal;
        }
        if (fatal == null) {
            return next;
        }
        if (fatal == next) {
            return fatal;
        }
        boolean nextFatal = next instanceof Error && !(next instanceof StackOverflowError);
        boolean fatalIsFatal = fatal instanceof Error && !(fatal instanceof StackOverflowError);
        boolean preferNext = nextFatal && !fatalIsFatal ||
                next instanceof VirtualMachineError && !(fatal instanceof VirtualMachineError);
        Throwable selected = preferNext ? next : fatal;
        Throwable suppressed = preferNext ? fatal : next;
        for (Throwable failure : selected.getSuppressed()) {
            if (failure == suppressed) {
                return selected;
            }
        }
        Throwable toAdd = suppressed;
        for (Throwable failure : suppressed.getSuppressed()) {
            if (failure == selected) {
                // Do not create a suppression cycle. A shallow copy retains
                // the failure (including its error category) without the cycle.
                toAdd = QuicCertConfig.shallowDiagnosticCopy(suppressed);
                break;
            }
        }
        selected.addSuppressed(toAdd);
        return selected;
    }


    /**
     * Sets up ALPN select callback on the SSL_CTX to negotiate the protocols
     * advertised by the {@link QuicProtocol}. Uses a Java FFM upcall stub to
     * bridge the C callback to a Java method.
     * <p>
     * A QUIC server must negotiate an application protocol (RFC 9001 requires
     * TLS 1.3; RFC 9114 Section 3 identifies HTTP/3 by the ALPN "h3"
     * identifier). Without the callback no protocol is ever selected and the
     * endpoint would accept connections it cannot serve, so a setup failure
     * is fatal: the bind fails instead of starting such a listener.
     *
     * @throws java.io.IOException If the callback could not be installed
     */
    private void setupAlpnCallback() throws java.io.IOException {
        try {
            alpnCallbackArena = Arena.ofShared();

            // Upcall method signature: int(SSL*, const unsigned char**,
            // unsigned char*, const unsigned char*, unsigned int, void*)
            MethodHandle alpnCb = MethodHandles.lookup()
                    .findVirtual(QuicCertificateManager.class,
                            "alpnSelectCallback",
                            MethodType.methodType(int.class,
                                    MemorySegment.class, MemorySegment.class,
                                    MemorySegment.class, MemorySegment.class,
                                    int.class, MemorySegment.class))
                    .bindTo(this);

            FunctionDescriptor upcallDesc = FunctionDescriptor.of(
                    openssl_h.C_INT,
                    openssl_h.C_POINTER, openssl_h.C_POINTER,
                    openssl_h.C_POINTER, openssl_h.C_POINTER,
                    openssl_h.C_INT, openssl_h.C_POINTER);

            MemorySegment callback = Linker.nativeLinker()
                    .upcallStub(alpnCb, upcallDesc, alpnCallbackArena);

            // SSL_CTX_set_alpn_select_cb via direct symbol lookup
            MemorySegment alpnAddr =
                    openssl_h.SSL_CTX_set_alpn_select_cb$address();
            MethodHandle setAlpnCb = Linker.nativeLinker().downcallHandle(
                    alpnAddr,
                    FunctionDescriptor.ofVoid(
                            openssl_h.C_POINTER, openssl_h.C_POINTER,
                            openssl_h.C_POINTER));
            setAlpnCb.invokeExact(sslCtx, callback, MemorySegment.NULL);
            if (log.isDebugEnabled()) {
                log.debug("ALPN callback set for QUIC");
            }
        } catch (Throwable t) {
            ExceptionUtils.handleThrowable(t);
            throw new java.io.IOException(
                    sm.getString("quicEndpoint.alpnCallbackSetError"), t);
        }
    }


    /**
     * ALPN select callback - selects the first identifier, in the preference
     * order supplied by the application protocol
     * ({@link QuicProtocol#getAlpnIdentifiers()}), that the client offered.
     * When no application protocol has been configured yet, no identifier can
     * be selected and the handshake is rejected. Returns
     * {@code SSL_TLSEXT_ERR_OK} (0) on success and
     * {@code SSL_TLSEXT_ERR_ALERT_FATAL} (2) when no supported protocol is
     * offered.
     * <p>
     * Never called from Java code; the FFM upcall stub looks it up by name in
     * {@link #setupAlpnCallback()}, hence {@code @SuppressWarnings("unused")}.
     */
    @SuppressWarnings("unused")
    private int alpnSelectCallback(MemorySegment ssl, MemorySegment out,
            MemorySegment outlen, MemorySegment in, int inlen,
            MemorySegment arg) {
        // A throwable escaping an FFM upcall ends the process, so the whole
        // body - including the protocol access that precedes the arena work -
        // is guarded down to Throwable: an Error must not cross the native
        // boundary either. A failure rejects the handshake.
        try {
            QuicProtocol protocol = protocolSupplier.get();
            if (protocol == null) {
                return QuicBindings.SSL_TLSEXT_ERR_ALERT_FATAL;
            }
            String[] identifiers = protocol.getAlpnIdentifiers();
            try (Arena localArena = Arena.ofConfined()) {
                // The upcall descriptor declares the pointer arguments as
                // openssl_h.C_POINTER - an address layout carrying an
                // unbounded byte-sequence target layout - so the delivered
                // segment is already readable and writable (only a bare
                // ValueLayout.ADDRESS declaration would deliver a
                // zero-length segment; see the errno comments for that
                // case). The reinterpret is therefore a bound-limiting
                // defence, not a prerequisite for the reads: it shrinks the
                // unbounded segment to inlen so the scan below cannot run
                // past the offered-protocol list. The writes to out/outlen
                // need no such treatment.
                in = in.reinterpret(inlen, localArena, null);
                // Server preference order: for each configured identifier, scan
                // the client's list. This honours the order documented by
                // QuicProtocol.getAlpnIdentifiers(); scanning the client list
                // first would select the client's preferred match instead.
                // Match QuicProtocol.isServedIdentifier(): a null array or
                // null element is treated defensively as no usable identifier
                // instead of throwing an NPE inside the native upcall.
                if (identifiers != null) {
                    for (String identifier : identifiers) {
                        // ALPN identifiers are wire byte strings, not Java
                        // character sequences. Encode once per identifier and
                        // reject non-ASCII/overlong values instead of truncating
                        // characters to bytes.
                        byte[] identifierBytes = encodeAlpnIdentifier(identifier);
                        if (identifierBytes == null) {
                            // Invalid configured identifier: skip it. A
                            // misconfigured endpoint is probed by every
                            // handshake, so rate-limit the warning instead of
                            // logging once per ClientHello.
                            long count = ++alpnIdentifierRejectedCount;
                            long now = System.currentTimeMillis();
                            if (now - lastAlpnIdentifierRejectedLogMs >=
                                    CERT_APPLY_FAILURE_LOG_INTERVAL_MS) {
                                lastAlpnIdentifierRejectedLogMs = now;
                                log.warn(sm.getString(
                                        "quicEndpoint.alpnIdentifierRejected",
                                        identifier) +
                                        " (occurrence [" + count + "])");
                            }
                            continue;
                        }
                        int offset = 0;
                        while (offset < inlen) {
                            int protoLen = in.get(ValueLayout.JAVA_BYTE, offset) & 0xFF;
                            if (protoLen == 0) {
                                break;
                            }
                            // A malformed offered-protocol list can declare a
                            // length that overruns the buffer. Reject it explicitly
                            // (fall through to the no-match ALERT_FATAL below)
                            // rather than relying on the outer catch to turn an
                            // out-of-bounds read into an alert by accident.
                            if (protoLen > inlen - (offset + 1)) {
                                break;
                            }
                            if (protoLen == identifierBytes.length &&
                                    matchesAlpnIdentifier(in, offset + 1,
                                            identifierBytes)) {
                                out.set(ValueLayout.ADDRESS, 0,
                                        MemorySegment.ofAddress(
                                                in.address() + offset + 1));
                                outlen.set(ValueLayout.JAVA_BYTE, 0,
                                        (byte) protoLen);
                                return QuicBindings.SSL_TLSEXT_ERR_OK;
                            }
                            offset += 1 + protoLen;
                        }
                    }
                }
            }
        } catch (Throwable t) {
            // Must not throw across the native boundary, including Errors:
            // an exception escaping an FFM upcall is unrecoverable. Report and
            // reject the handshake instead. (ExceptionUtils.handleThrowable()
            // would rethrow VirtualMachineError, so it is deliberately not
            // used inside this upcall.)
            try {
                reportFatalFailure(t);
                long count = ++alpnSelectErrorCount;
                long now = System.currentTimeMillis();
                if (now - lastAlpnSelectErrorLogMs >=
                        CERT_APPLY_FAILURE_LOG_INTERVAL_MS) {
                    lastAlpnSelectErrorLogMs = now;
                    log.warn(sm.getString("quicEndpoint.alpnSelectError") +
                            " (occurrence [" + count + "])", t);
                }
            } catch (Throwable ignored) {
                // Reporting and logging are best effort; neither may escape
                // through the FFM upcall boundary.
            }
        }
        // For an endpoint that only serves one application protocol family,
        // ALERT_FATAL on no-match is the RFC 7301 / RFC 9114 correct behaviour
        // (returning the undefined warning code 1 makes OpenSSL continue the
        // handshake with no protocol selected).
        return QuicBindings.SSL_TLSEXT_ERR_ALERT_FATAL;
    }


    /**
     * Encodes an ALPN identifier as its wire bytes. ALPN identifiers are
     * byte strings (RFC 7301); this implementation accepts only ASCII
     * identifiers and at most 255 bytes. A non-ASCII or overlong identifier
     * is rejected rather than silently truncated, which would otherwise make
     * a configured identifier match an unintended byte string.
     *
     * @param identifier The configured identifier
     *
     * @return The encoded bytes, or {@code null} when the identifier is empty,
     *         non-ASCII, or longer than 255 bytes
     */
    private static byte[] encodeAlpnIdentifier(String identifier) {
        if (identifier == null) {
            return null;
        }
        int length = identifier.length();
        if (length == 0 || length > 255) {
            return null;
        }
        byte[] encoded = new byte[length];
        for (int i = 0; i < length; i++) {
            char c = identifier.charAt(i);
            if (c > 0x7F) {
                return null;
            }
            encoded[i] = (byte) c;
        }
        return encoded;
    }


    /**
     * Checks whether the protocol bytes offered at the given position of the
     * ALPN list match one supported identifier.
     *
     * @param in         The (reinterpreted) offered-protocol list
     * @param start      Offset of the first byte of the offered protocol
     * @param identifier The identifier supported by the application protocol,
     *                   already encoded as wire bytes
     *
     * @return {@code true} if the offered protocol matches the identifier
     */
    private static boolean matchesAlpnIdentifier(MemorySegment in, long start,
            byte[] identifier) {
        for (int i = 0; i < identifier.length; i++) {
            if (in.get(ValueLayout.JAVA_BYTE, start + i) != identifier[i]) {
                return false;
            }
        }
        return true;
    }


    /**
     * Sets up the SNI (server name) callback on the SSL_CTX. In OpenSSL 4.0
     * {@code SSL_CTX_set_tlsext_servername_callback()} is a macro over
     * {@code SSL_CTX_callback_ctrl()}.
     *
     * @throws java.io.IOException            If the callback could not be
     *                                        installed
     * @throws ReflectiveOperationException   If the upcall stub could not be
     *                                        created
     */
    private void setupSniCallback()
            throws java.io.IOException, ReflectiveOperationException {
        sniCallbackArena = Arena.ofShared();

        // Upcall method signature: int(SSL*, int *al, void *arg)
        MethodHandle sniCb = MethodHandles.lookup()
                .findVirtual(QuicCertificateManager.class, "sniCallback",
                        MethodType.methodType(int.class, MemorySegment.class,
                                MemorySegment.class, MemorySegment.class))
                .bindTo(this);

        FunctionDescriptor upcallDesc = FunctionDescriptor.of(
                openssl_h.C_INT,
                openssl_h.C_POINTER, openssl_h.C_POINTER, openssl_h.C_POINTER);

        MemorySegment callback = Linker.nativeLinker()
                .upcallStub(sniCb, upcallDesc, sniCallbackArena);

        long rc = QuicBindings.SSL_CTX_callback_ctrl(sslCtx,
                QuicBindings.SSL_CTRL_SET_TLSEXT_SERVERNAME_CB, callback);
        if (rc == 0) {
            throw new java.io.IOException(
                    sm.getString("quicEndpoint.sniCallbackSetError"));
        }
        if (log.isDebugEnabled()) {
            log.debug("SNI callback set for QUIC certificate selection");
        }
    }


    /**
     * Creates the FFM upcall stubs for the three verification paths:
     * {@code OPTIONAL_NO_CA} (the Tomcat optional-error rules), a Java
     * {@link javax.net.ssl.X509TrustManager}, and a native-store pass-through
     * that preserves OpenSSL's built-in verification result. All callbacks
     * reject the certificate on any Java failure and never throw across the
     * native boundary.
     *
     * @throws java.io.IOException If a callback stub could not be created
     */
    private void setupVerifyCallbacks() throws java.io.IOException {
        try {
            verifyCallbackArena = Arena.ofShared();

            MethodHandle optionalCb = MethodHandles.lookup()
                    .findVirtual(QuicCertificateManager.class,
                            "optionalNoCaVerifyCallback",
                            MethodType.methodType(int.class, int.class,
                                    MemorySegment.class))
                    .bindTo(this);
            FunctionDescriptor upcallDesc = FunctionDescriptor.of(
                    openssl_h.C_INT, openssl_h.C_INT, openssl_h.C_POINTER);
            optionalNoCaCallback = Linker.nativeLinker().upcallStub(
                    optionalCb, upcallDesc, verifyCallbackArena);

            MethodHandle javaTrustCb = MethodHandles.lookup()
                    .findVirtual(QuicCertificateManager.class,
                            "javaTrustVerifyCallback",
                            MethodType.methodType(int.class, int.class,
                                    MemorySegment.class))
                    .bindTo(this);
            javaTrustCallback = Linker.nativeLinker().upcallStub(
                    javaTrustCb, upcallDesc, verifyCallbackArena);

            MethodHandle nativeCb = MethodHandles.lookup()
                    .findVirtual(QuicCertificateManager.class,
                            "nativeVerifyCallback",
                            MethodType.methodType(int.class, int.class,
                                    MemorySegment.class))
                    .bindTo(this);
            nativeVerifyCallback = Linker.nativeLinker().upcallStub(
                    nativeCb, upcallDesc, verifyCallbackArena);
        } catch (Throwable t) {
            ExceptionUtils.handleThrowable(t);
            throw new java.io.IOException(
                    sm.getString("quicEndpoint.verifyCallbackSetError"), t);
        }
    }


    /**
     * SNI (server name) callback. Resolves the requested host name against
     * the configured {@link SSLHostConfig} entries using the same algorithm
     * as the endpoint's host resolution (exact match, then wildcard, then
     * default) and applies that host's certificate(s) to this connection. The
     * callback is invoked for every connection, including those without an
     * SNI extension (in which case the host name is {@code null} and the
     * default host is used). A syntactically valid name is always accepted so
     * that unknown host names simply fall back to the default certificate.
     * An invalid name (an empty name, a trailing-dot name, one containing any
     * non-ASCII character, or ASCII control/line-separator characters) is
     * rejected with a fatal alert instead of silently falling back to the
     * default identity.
     * <p>
     * This runs on the poll thread during the handshake. The native
     * certificate objects applied here belong to the current
     * {@link #certConfig}; {@code SSL_use_certificate()} and
     * {@code SSL_use_PrivateKey()} take their own references so the
     * configuration may be discarded afterwards.
     * <p>
     * Never called from Java code; the FFM upcall stub looks it up by name in
     * {@link #setupSniCallback()}, hence {@code @SuppressWarnings("unused")}.
     *
     * @param ssl the connection SSL object
     * @param al  pointer to the alert value to send on rejection
     * @param arg unused
     *
     * @return {@code SSL_TLSEXT_ERR_OK} when the host's certificate material
     *         was applied (or when no certificate configuration has been
     *         published yet, in the release window; the handshake then fails
     *         later because no certificate can be selected), otherwise
     *         {@code SSL_TLSEXT_ERR_ALERT_FATAL}; a
     *         host that also has pre-shared keys must not continue with PSK
     *         authentication after its configured certificates failed to
     *         apply, because that would silently change the authentication
     *         mode
     */
    @SuppressWarnings("unused")
    private int sniCallback(MemorySegment ssl, MemorySegment al,
            MemorySegment arg) {
        try {
            QuicCertConfig config = certConfig;
            if (config == null) {
                return QuicBindings.SSL_TLSEXT_ERR_OK;
            }
            String hostKey = resolveServingHostKey(ssl, config);
            if (hostKey == null) {
                // Invalid SNI (a present-but-empty name, a trailing period
                // rejected by RFC 6066 like Tomcat's TLSClientHelloExtractor,
                // any non-ASCII character, or ASCII control/line-separator
                // characters).
                // Fail the handshake rather than silently serving the default
                // certificate.
                long count = ++invalidSniNameCount;
                long now = System.currentTimeMillis();
                if (now - lastInvalidSniNameLogMs >=
                        CERT_APPLY_FAILURE_LOG_INTERVAL_MS) {
                    lastInvalidSniNameLogMs = now;
                    log.warn(sm.getString("quicEndpoint.invalidSniHostName",
                            Long.valueOf(count)));
                }
                setSniAlert(al, QuicBindings.SSL_AD_INTERNAL_ERROR);
                return QuicBindings.SSL_TLSEXT_ERR_ALERT_FATAL;
            }
            Long sslKey = Long.valueOf(ssl.address());
            String previousHostKey = connectionHostKey.get(sslKey);
            if (previousHostKey != null && !previousHostKey.equals(hostKey)) {
                // TLS 1.3 HelloRetryRequest invokes the SNI callback again for
                // the same connection. Reject a changed SNI host instead of
                // applying a weaker host's certificate and client-auth policy
                // while the endpoint keeps the first host's cached SNI for
                // request routing.
                setSniAlert(al, QuicBindings.SSL_AD_UNRECOGNIZED_NAME);
                return QuicBindings.SSL_TLSEXT_ERR_ALERT_FATAL;
            }
            if (!applyCertEntries(ssl, resolveCertEntries(config, hostKey))) {
                long count = ++sniCertApplyFailureCount;
                long now = System.currentTimeMillis();
                if (now - lastSniCertApplyFailureLogMs >=
                        CERT_APPLY_FAILURE_LOG_INTERVAL_MS) {
                    lastSniCertApplyFailureLogMs = now;
                    log.error(sm.getString("quicEndpoint.sniCertApplyFailed") +
                            " (occurrence [" + count + "])");
                }
                setSniAlert(al, QuicBindings.SSL_AD_INTERNAL_ERROR);
                return QuicBindings.SSL_TLSEXT_ERR_ALERT_FATAL;
            }
            connectionHostKey.put(sslKey, hostKey);
            applyClientAuth(ssl, config, hostKey);
            return QuicBindings.SSL_TLSEXT_ERR_OK;
        } catch (Throwable t) {
            try {
                reportFatalFailure(t);
                if (log.isErrorEnabled()) {
                    log.error(sm.getString("quicEndpoint.sniCallbackError"),
                            QuicCertConfig.redactThrowable(t));
                }
                // A throwable escaping an FFM upcall ends the process, including
                // a VirtualMachineError that ExceptionUtils.handleThrowable()
                // would rethrow. Reject the handshake instead of letting anything
                // cross the native boundary.
                setSniAlert(al, QuicBindings.SSL_AD_INTERNAL_ERROR);
            } catch (Throwable ignored) {
                // Reporting, logging and alert writing are best effort; none may
                // escape through the FFM upcall boundary.
            }
            return QuicBindings.SSL_TLSEXT_ERR_ALERT_FATAL;
        }
    }


    /**
     * Sets the alert value OpenSSL sends when the SNI callback returns
     * {@code SSL_TLSEXT_ERR_ALERT_FATAL}. Failure to write the optional
     * pointer is ignored; OpenSSL then uses its default alert.
     *
     * @param al    The {@code int *al} callback argument
     * @param alert The TLS alert description
     */
    private static void setSniAlert(MemorySegment al, int alert) {
        try {
            if (al == null || al.equals(MemorySegment.NULL)) {
                return;
            }
            al.reinterpret(ValueLayout.JAVA_INT.byteSize())
                    .set(ValueLayout.JAVA_INT, 0, alert);
        } catch (Throwable t) {
            // This helper runs inside the SNI upcall, so even fatal Errors must
            // not escape. Best-effort alert writing failure is only diagnosed.
            try {
                if (log.isDebugEnabled()) {
                    log.debug("Could not set QUIC SNI alert", t);
                }
            } catch (Throwable ignored) {
                // Logging must not escape through the FFM upcall boundary.
            }
        }
    }


    /**
     * Resolves the certificate entries for an already resolved serving host
     * key, so callers that need both the entries and the host's PSK selector
     * (the find-session callback) read the native SNI value only once.
     *
     * @param config  The current configuration snapshot
     * @param hostKey The lower-cased serving host key
     *
     * @return The entries of the serving host
     */
    private List<CertificateLoader.CertificateEntry> resolveCertEntries(
            QuicCertConfig config, String hostKey) {
        List<CertificateLoader.CertificateEntry> entries =
                config.certsByHost.get(hostKey);
        if (entries != null) {
            return entries;
        }
        if (hostKey.equals(config.defaultHostName)) {
            // The name matched no configured host (resolution already fell
            // back to the default host config) or matched the default host
            // itself: serving the default certificate is the documented
            // behaviour for both cases.
            return config.defaultCerts;
        }
        // Defensive fallback: the name matched a host key that is absent from
        // the snapshot. The configuration builder rejects a host without
        // loadable certificates and maps pre-shared-key-only hosts to an empty
        // list (handled above), so this branch should be unreachable; it is
        // kept as fail-closed defense in depth. Presenting the default host's
        // certificate would silently serve a name-mismatched identity, so
        // apply nothing: for builder-produced snapshots the immediately
        // following applyClientAuth() finds no client-auth entry for the same
        // non-default host and rejects the handshake with a fatal alert; even
        // if a hand-constructed inconsistent snapshot let the callback return
        // OK, TLS would later fail because no certificate can be selected.
        long now = System.currentTimeMillis();
        if (now - lastSniMissingLogMs >= SNI_MISSING_LOG_INTERVAL_MS) {
            lastSniMissingLogMs = now;
            log.error(sm.getString("quicEndpoint.sniHostCertificateMissing",
                    hostKey));
        }
        return List.of();
    }


    /**
     * Resolves the client-auth snapshot for an already resolved serving host
     * key, mirroring the default-host fallback and fail-closed behavior of
     * {@link #resolveCertEntries}.
     *
     * @param config  The current configuration snapshot
     * @param hostKey The lower-cased serving host key
     *
     * @return The host's client-auth snapshot; the default host's snapshot
     *         when {@code hostKey} is the default host and has no dedicated
     *         entry; or {@code null} for a non-default host key absent from
     *         the snapshot (causing the caller to fail closed)
     */
    private static QuicClientAuthConfig resolveClientAuth(QuicCertConfig config,
            String hostKey) {
        QuicClientAuthConfig auth = config.clientAuthByHost.get(hostKey);
        if (auth != null) {
            return auth;
        }
        if (hostKey.equals(config.defaultHostName)) {
            return config.defaultClientAuth;
        }
        return null;
    }


    /**
     * Applies one host's client-certificate verification policy to a
     * connection. The mode is always set explicitly, including {@code NONE},
     * so a context or connection default cannot leak into another host.
     * <p>
     * The native CA path attaches the per-host {@code X509_STORE} (with its
     * CRL flags) and installs a pass-through callback that preserves OpenSSL's
     * verification verdict; the Java trust-manager path installs the generic
     * Java callback; the {@code OPTIONAL_NO_CA} mode installs the optional-error
     * callback and attaches no store (CRL checking is disabled because there is
     * no verified issuer chain). A callback is installed for every mode
     * because {@code SSL_set_verify(ssl, mode, NULL)} does not clear a
     * callback left by an earlier SNI invocation (for example across a
     * HelloRetryRequest/reload).
     * <p>
     * Verification state left by a previous invocation is cleared before the
     * new policy is applied: a different policy that does not use a native
     * store detaches the old one, and the client CA name list is always
     * replaced (with an empty list when the new policy advertises none).
     * Otherwise a repeated SNI callback could advertise the previous host's
     * CAs or keep using its verification store/CRL flags.
     * <p>
     * The selected {@link QuicClientAuthConfig} is also captured per connection
     * so the later verify callback uses the policy that was applied here rather
     * than a snapshot installed by a concurrent certificate reload.
     * <p>
     * Ordinary failures to copy the optional client CA names are logged and do
     * not abort the handshake. Native binding failures may propagate as runtime
     * exceptions or {@link Error}s rather than being converted to
     * {@link IllegalStateException}.
     *
     * @param ssl     The connection SSL object
     * @param config  The current configuration snapshot
     * @param hostKey The lower-cased serving host key
     *
     * @throws IllegalStateException If the policy cannot be resolved or applied
     */
    private void applyClientAuth(MemorySegment ssl, QuicCertConfig config,
            String hostKey) {
        QuicClientAuthConfig auth = resolveClientAuth(config, hostKey);
        if (auth == null) {
            // A successfully built snapshot always carries a default entry;
            // fail closed rather than serving without authentication.
            throw new IllegalStateException(
                    sm.getString("quicEndpoint.clientAuthMissing", hostKey));
        }
        switch (auth.verification) {
            case NONE:
                detachVerifyStore(ssl);
                // Replace any callback left by a previous SNI invocation
                // (SSL_set_verify(..., NULL) does not clear one).
                openssl_h.SSL_set_verify(ssl, QuicBindings.SSL_VERIFY_NONE,
                        nativeVerifyCallback);
                break;
            case OPTIONAL_NO_CA:
                detachVerifyStore(ssl);
                openssl_h.SSL_set_verify(ssl, QuicBindings.SSL_VERIFY_PEER,
                        optionalNoCaCallback);
                break;
            case OPTIONAL:
                applyPeerVerification(ssl, auth, false);
                break;
            case REQUIRED:
                applyPeerVerification(ssl, auth, true);
                break;
            default:
                throw new IllegalStateException(
                        sm.getString("quicEndpoint.clientAuthMissing", hostKey));
        }
        QuicBindings.SSL_set_verify_depth(ssl, auth.verificationDepth);
        applyClientCaNames(ssl, auth);
        // A native SSL address may be reused after a connection is freed.
        // Drop any Java-trust verdict memoized for a previous connection at
        // this address before capturing the new policy, so a reused address
        // can never inherit a stale verdict even if a transport misses the
        // forget callback.
        Long key = Long.valueOf(ssl.address());
        javaTrustVerdicts.remove(key);
        // Capture the policy now. The later Certificate/CertificateVerify
        // flights may run in another engine tick, after a certificate reload
        // has replaced certConfig; the verify callbacks must continue with the
        // policy and trust source that were applied to this connection.
        connectionClientAuth.put(key, new ConnectionClientAuth(auth));
    }


    private void applyPeerVerification(MemorySegment ssl, QuicClientAuthConfig auth,
            boolean required) {
        int mode = QuicBindings.SSL_VERIFY_PEER;
        if (required) {
            mode |= QuicBindings.SSL_VERIFY_FAIL_IF_NO_PEER_CERT;
        }
        if (auth.javaTrust) {
            // The Java trust manager replaces native chain validation; no
            // native store is attached (its accepted issuers are advertised
            // as the client CA names instead). Detach a store left by a
            // previous SNI invocation so its CRL flags cannot influence the
            // pass-through verification before the Java callback overrides it.
            detachVerifyStore(ssl);
            openssl_h.SSL_set_verify(ssl, mode, javaTrustCallback);
        } else {
            if (!auth.verifyStore.equals(MemorySegment.NULL)) {
                // larg = 1 increments the store reference count for this SSL
                // object; existing connections keep their store when the
                // snapshot is freed on reload. A previous store is released by
                // ssl_cert_set_cert_store() before the new one is installed.
                long rc = QuicBindings.SSL_ctrl(ssl,
                        QuicBindings.SSL_CTRL_SET_VERIFY_CERT_STORE, 1L,
                        auth.verifyStore);
                if (rc != 1) {
                    throw new IllegalStateException(sm.getString(
                            "quicEndpoint.verifyStoreAttachFailed",
                            Long.valueOf(rc)));
                }
            } else {
                detachVerifyStore(ssl);
            }
            // Use a pass-through callback rather than NULL: OpenSSL's
            // SSL_set_verify() ignores a NULL callback and leaves any callback
            // installed by a previous SNI invocation in place. That could make
            // a HelloRetryRequest/reload run the previous mode's callback
            // against this native-store connection.
            openssl_h.SSL_set_verify(ssl, mode, nativeVerifyCallback);
        }
    }


    /**
     * Detaches the per-SSL verification store left by an earlier SNI
     * invocation. {@code SSL_CTRL_SET_VERIFY_CERT_STORE} with {@code larg=0}
     * and a NULL store releases the previous store and restores the
     * context-level default, so a Java-trust or no-verification policy does
     * not inherit another host's native store/CRL flags.
     *
     * @param ssl The connection SSL object
     */
    private static void detachVerifyStore(MemorySegment ssl) {
        long rc = QuicBindings.SSL_ctrl(ssl,
                QuicBindings.SSL_CTRL_SET_VERIFY_CERT_STORE, 0L,
                MemorySegment.NULL);
        if (rc != 1) {
            throw new IllegalStateException(sm.getString(
                    "quicEndpoint.verifyStoreDetachFailed", Long.valueOf(rc)));
        }
    }


    /**
     * Duplicates the host's prebuilt client CA name stack for one connection.
     * OpenSSL takes ownership of the stack supplied to
     * {@code SSL_set_client_CA_list()}, so a fresh copy is required for each
     * SSL object. A failure to build the copy is reported but does not abort
     * the handshake: the CA advertisement is an optional certificate-selection
     * hint, not part of verification.
     *
     * @param ssl  The connection SSL object
     * @param auth The host's client-auth snapshot
     */
    private void applyClientCaNames(MemorySegment ssl, QuicClientAuthConfig auth) {
        MemorySegment source = auth.clientCaNames;
        if (source.equals(MemorySegment.NULL)) {
            // Clear a list left by a previous SNI invocation. The new policy
            // advertises no CAs, so retaining the old host's list would give
            // the client a stale certificate-selection hint.
            QuicBindings.SSL_set_client_CA_list(ssl, MemorySegment.NULL);
            return;
        }
        int count = openssl_h_Compatibility.OPENSSL_sk_num(source);
        if (count <= 0) {
            QuicBindings.SSL_set_client_CA_list(ssl, MemorySegment.NULL);
            return;
        }
        MemorySegment copy = QuicBindings.OPENSSL_sk_new_null();
        if (copy.equals(MemorySegment.NULL)) {
            // A previous list must not survive a failed copy either.
            QuicBindings.SSL_set_client_CA_list(ssl, MemorySegment.NULL);
            log.warn(sm.getString("quicEndpoint.clientCaNamesCopyFailed"));
            return;
        }
        boolean success = false;
        try {
            for (int i = 0; i < count; i++) {
                MemorySegment name = openssl_h.OPENSSL_sk_value(source, i);
                if (name.equals(MemorySegment.NULL)) {
                    continue;
                }
                MemorySegment duplicate = QuicBindings.X509_NAME_dup(name);
                if (duplicate.equals(MemorySegment.NULL) ||
                        QuicBindings.OPENSSL_sk_push(copy, duplicate) == 0) {
                    if (!duplicate.equals(MemorySegment.NULL)) {
                        QuicBindings.X509_NAME_free(duplicate);
                    }
                    log.warn(sm.getString(
                            "quicEndpoint.clientCaNamesCopyFailed"));
                    return;
                }
            }
            QuicBindings.SSL_set_client_CA_list(ssl, copy);
            success = true;
        } finally {
            if (!success) {
                // Drop the previous list as well; the partially built copy is
                // freed below because it was never handed to OpenSSL. Keep the
                // free in its own finally so a failure clearing the old list
                // cannot leak the staged copy.
                try {
                    QuicBindings.SSL_set_client_CA_list(ssl, MemorySegment.NULL);
                } finally {
                    QuicClientAuthConfig.freeClientCaNames(copy);
                }
            }
        }
    }


    /**
     * Looks up the client-auth policy captured for a connection at SNI time.
     * Falls back to resolving the current snapshot only if the connection has
     * no captured entry, which should not happen for a connection whose SNI
     * callback completed successfully but keeps the callback robust across
     * lifecycle changes.
     *
     * @param ssl The connection SSL object
     *
     * @return The captured policy, or {@code null} if none can be resolved
     */
    private ConnectionClientAuth resolveConnectionClientAuth(MemorySegment ssl) {
        ConnectionClientAuth auth =
                connectionClientAuth.get(Long.valueOf(ssl.address()));
        if (auth != null) {
            return auth;
        }
        QuicCertConfig config = certConfig;
        if (config == null) {
            return null;
        }
        String hostKey = resolveServingHostKey(ssl, config);
        if (hostKey == null) {
            return null;
        }
        QuicClientAuthConfig snapshot = resolveClientAuth(config, hostKey);
        return snapshot == null ? null : new ConnectionClientAuth(snapshot);
    }


    /**
     * Releases the captured client-auth policy for a connection SSL that has
     * been freed. Called by the transports so the map cannot retain policies
     * for completed connections.
     *
     * @param sslAddress The native {@code SSL*} address
     */
    public void forgetConnection(long sslAddress) {
        Long key = Long.valueOf(sslAddress);
        connectionClientAuth.remove(key);
        connectionHostKey.remove(key);
        javaTrustVerdicts.remove(key);
    }


    /**
     * Clears any per-connection state recorded for a native {@code SSL*}
     * address before any handshake callback runs for that connection SSL (the
     * native SSL has already been accepted/allocated when the transport calls
     * this method). This defends against stale host bindings, client-auth
     * policies and Java-trust verdicts if a transport misses
     * {@code forgetConnection()} when the previous connection at that address is
     * freed. It also aligns the PSK key-exchange option on the new SSL object
     * before any ClientHello processing. A native call failure is propagated;
     * a read-back mismatch disables PSK in the find-session callback rather
     * than risking an unsafe PSK exchange.
     *
     * @param sslAddress The native {@code SSL*} address of the new connection
     */
    public void beginConnection(long sslAddress) {
        forgetConnection(sslAddress);
        QuicCertConfig config = certConfig;
        if (config == null || sslAddress == 0 || sslCtx == null ||
                sslCtx.equals(MemorySegment.NULL)) {
            return;
        }
        try {
            // This hook runs after SSL allocation but before any handshake
            // callback. Align the option here, while OpenSSL has not yet
            // latched the ClientHello key-exchange mode flags.
            alignPskOption(MemorySegment.ofAddress(sslAddress), config);
        } catch (Throwable t) {
            reportFatalFailure(t);
            ExceptionUtils.handleThrowable(t);
            if (t instanceof Error error) {
                throw error;
            }
            if (t instanceof RuntimeException runtimeException) {
                throw runtimeException;
            }
            throw new IllegalStateException(t);
        }
    }


    /**
     * Returns a callback that performs the same removal as
     * {@link #forgetConnection(long)} but captures only the per-connection
     * maps, not this manager. Transports that hand the callback to a Cleaner
     * state need this form: capturing the manager (or an adapter that holds
     * endpoint method references) would keep the endpoint and its connection
     * wrappers strongly reachable from the Cleaner. The captured client-auth
     * policy, SNI host binding and memoized Java-trust verdict are all removed,
     * so the caches cannot retain entries for freed connections and a reused
     * native {@code SSL*} address cannot inherit stale state.
     *
     * @return The map-only forget callback
     */
    public LongConsumer getForgetConnectionCallback() {
        Map<Long, ConnectionClientAuth> authMap = connectionClientAuth;
        Map<Long, String> hostKeyMap = connectionHostKey;
        Map<Long, Boolean> verdictMap = javaTrustVerdicts;
        return sslAddress -> {
            Long key = Long.valueOf(sslAddress);
            authMap.remove(key);
            hostKeyMap.remove(key);
            verdictMap.remove(key);
        };
    }


    /**
     * Verify callback for native-store verification. OpenSSL has already
     * performed the configured store/CRL verification and passes its verdict
     * in {@code preverifyOk}; returning that value preserves the built-in
     * result. The callback is installed (instead of passing {@code NULL}) to
     * replace a callback from a previous SNI invocation, because OpenSSL's
     * {@code SSL_set_verify()} does not clear a non-NULL callback.
     *
     * @param preverifyOk OpenSSL's verification verdict
     * @param x509ctx     The verification context (unused)
     *
     * @return {@code preverifyOk}
     */
    private int nativeVerifyCallback(int preverifyOk,
            MemorySegment /* X509_STORE_CTX */ x509ctx) {
        return preverifyOk;
    }


    /**
     * Verify callback for {@code OPTIONAL_NO_CA}. Matches the existing Tomcat
     * OpenSSL semantics: the optional/self-signed/untrusted errors are
     * accepted, while expiry, not-yet-valid and the other serious errors are
     * rejected. The callback first uses the policy captured for the connection
     * at SNI time, so a per-host mode or verification depth cannot be applied
     * to another host; only when no captured entry exists does it fall back to
     * resolving the current snapshot and serving host.
     * <p>
     * Never called from Java code; the FFM upcall stub looks it up by name in
     * {@link #setupVerifyCallbacks()}.
     */
    @SuppressWarnings("unused")
    private int optionalNoCaVerifyCallback(int preverifyOk,
            MemorySegment /* X509_STORE_CTX */ x509ctx) {
        try {
            MemorySegment ssl = openssl_h.X509_STORE_CTX_get_ex_data(x509ctx,
                    openssl_h.SSL_get_ex_data_X509_STORE_CTX_idx());
            if (ssl.equals(MemorySegment.NULL)) {
                return 0;
            }
            ConnectionClientAuth auth = resolveConnectionClientAuth(ssl);
            if (auth == null || !auth.optionalNoCa) {
                // The callback should only be installed for OPTIONAL_NO_CA
                // hosts; reject rather than accidentally accepting an
                // untrusted certificate for a CA-verifying host.
                return 0;
            }
            int ok = preverifyOk;
            int errnum = openssl_h.X509_STORE_CTX_get_error(x509ctx);
            boolean verifyErrorIsOptional =
                    errnum == openssl_h.X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT() ||
                    errnum == openssl_h.X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN() ||
                    errnum == openssl_h.X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY() ||
                    errnum == openssl_h.X509_V_ERR_CERT_UNTRUSTED() ||
                    errnum == openssl_h.X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE();
            if (verifyErrorIsOptional || errnum == openssl_h.X509_V_OK()) {
                ok = 1;
                // SSL_set_verify_result() is deliberately not called here: the
                // per-SSL verify callback runs inside X509_verify_cert(), and
                // OpenSSL overwrites s->verify_result with the store-context
                // error after the callback returns, so the write had no
                // effect. Nothing in the QUIC code reads SSL_get_verify_result;
                // the error mapping below uses the store-context state that
                // OpenSSL actually consumes.
            }
            // No CRL-check flags are ever set for the OPTIONAL_NO_CA mode this
            // callback serves (QuicClientAuthConfig builds no store for it and
            // detachVerifyStore() removes the per-SSL store), so OpenSSL's
            // check_revocation() never runs and neither UNABLE_TO_GET_CRL nor
            // CRL_HAS_EXPIRED can be reported here. The fail-open/remapping
            // branches inherited from the TCP engine's OCSP soft-fail path
            // (where OCSP is rejected for QUIC at config-build time) are
            // deliberately not reproduced: if this mode ever gained CRL
            // checking, an unknown CRL status must not silently accept a
            // certificate whose documented contract only waives trust-anchor
            // errors.
            return ok;
        } catch (Throwable t) {
            // Never throw across the native boundary. Only a binding failure
            // (an Error from the FFM downcall/upcall machinery) is fatal for
            // the endpoint generation; an ordinary data/configuration failure
            // simply rejects the certificate.
            try {
                if (t instanceof Error) {
                    reportFatalFailure(t);
                }
                if (log.isDebugEnabled()) {
                    log.debug("Error in QUIC OPTIONAL_NO_CA verify callback", t);
                }
            } catch (Throwable ignored) {
                // Reporting and logging are best effort and must not escape
                // through the FFM upcall boundary.
            }
            return 0;
        }
    }


    /**
     * Verify callback for the Java {@code X509TrustManager} path. The
     * untrusted chain supplied by the peer is converted to Java certificates
     * and passed to {@link javax.net.ssl.X509TrustManager#checkClientTrusted}.
     * On success the native error is cleared and the certificate accepted; on
     * any failure (including a trust-manager rejection) the certificate is
     * rejected and the handshake fails.
     * <p>
     * Never called from Java code; the FFM upcall stub looks it up by name in
     * {@link #setupVerifyCallbacks()}.
     */
    @SuppressWarnings("unused")
    private int javaTrustVerifyCallback(int preverifyOk,
            MemorySegment /* X509_STORE_CTX */ x509ctx) {
        Long verdictKey = null;
        try {
            MemorySegment ssl = openssl_h.X509_STORE_CTX_get_ex_data(x509ctx,
                    openssl_h.SSL_get_ex_data_X509_STORE_CTX_idx());
            if (ssl.equals(MemorySegment.NULL)) {
                return 0;
            }
            verdictKey = Long.valueOf(ssl.address());
            Boolean cached = javaTrustVerdicts.get(verdictKey);
            if (cached != null) {
                if (cached.booleanValue()) {
                    openssl_h.X509_STORE_CTX_set_error(x509ctx,
                            openssl_h.X509_V_OK());
                    return 1;
                }
                return 0;
            }
            ConnectionClientAuth auth = resolveConnectionClientAuth(ssl);
            if (auth == null || auth.trustManager == null) {
                return 0;
            }
            MemorySegment chain = openssl_h.X509_STORE_CTX_get0_untrusted(
                    x509ctx);
            if (chain.equals(MemorySegment.NULL)) {
                return 0;
            }
            int length = openssl_h_Compatibility.OPENSSL_sk_num(chain);
            if (length <= 0) {
                return 0;
            }
            byte[][] encodedChain = new byte[length][];
            try (Arena localArena = Arena.ofConfined()) {
                if (!populateCertificateChain(localArena, chain, encodedChain)) {
                    return 0;
                }
            }
            java.security.cert.X509Certificate[] peerCerts =
                    certificates(encodedChain);
            // The JSSE contract expects a real certificate authentication type
            // (for example RSA, EC, DSA or EdDSA), not a placeholder. TLS 1.3
            // ciphers do not carry a certificate-specific key-exchange NID, so
            // use the leaf certificate's public-key algorithm. This is the
            // property a custom X509TrustManager validates when it dispatches
            // on authType.
            auth.trustManager.checkClientTrusted(peerCerts,
                    clientAuthType(peerCerts));
            javaTrustVerdicts.put(verdictKey, Boolean.TRUE);
            openssl_h.X509_STORE_CTX_set_error(x509ctx,
                    openssl_h.X509_V_OK());
            return 1;
        } catch (Throwable t) {
            // Never throw across the native boundary. A trust-manager
            // rejection (CertificateException) or any other ordinary failure
            // only fails this certificate verification; only an Error from
            // the FFM binding machinery fails the endpoint generation.
            try {
                if (t instanceof java.security.cert.CertificateException &&
                        verdictKey != null) {
                    // Cache the rejection: the callback runs again for the next
                    // failed check/depth, and the peer chain cannot change.
                    javaTrustVerdicts.put(verdictKey, Boolean.FALSE);
                }
                if (t instanceof Error) {
                    reportFatalFailure(t);
                }
                if (log.isDebugEnabled()) {
                    log.debug("Error in QUIC Java trust-manager verify callback", t);
                }
            } catch (Throwable ignored) {
                // Cache updates, reporting and logging are best effort and must
                // not escape through the FFM upcall boundary.
            }
            return 0;
        }
    }


    private static boolean populateCertificateChain(Arena localArena,
            MemorySegment /* STACK_OF(X509) */ chain, byte[][] encodedChain) {
        for (int i = 0; i < encodedChain.length; i++) {
            MemorySegment x509 = openssl_h.OPENSSL_sk_value(chain, i);
            if (x509.equals(MemorySegment.NULL)) {
                return false;
            }
            MemorySegment outPointer = localArena.allocateFrom(
                    ValueLayout.ADDRESS, MemorySegment.NULL);
            int length = openssl_h.i2d_X509(x509, outPointer);
            MemorySegment buffer = outPointer.get(ValueLayout.ADDRESS, 0);
            if (length <= 0) {
                if (!buffer.equals(MemorySegment.NULL)) {
                    // CRYPTO_free(ptr, NULL, 0) is equivalent to
                    // OPENSSL_free(ptr) (which passes __FILE__/__LINE__):
                    // the file/line arguments are memory-debug metadata only.
                    // NULL is safe with the OpenSSL 4.0 default allocator,
                    // which is the supported target for this endpoint.
                    openssl_h.CRYPTO_free(buffer, MemorySegment.NULL, 0);
                }
                return false;
            }
            try {
                encodedChain[i] = buffer.reinterpret(length, localArena, null)
                        .toArray(ValueLayout.JAVA_BYTE);
            } finally {
                openssl_h.CRYPTO_free(buffer, MemorySegment.NULL, 0);
            }
        }
        return true;
    }


    private static final java.security.cert.CertificateFactory X509_CERTIFICATE_FACTORY =
            createX509CertificateFactory();


    private static java.security.cert.CertificateFactory createX509CertificateFactory() {
        try {
            return java.security.cert.CertificateFactory.getInstance("X.509");
        } catch (java.security.cert.CertificateException e) {
            throw new ExceptionInInitializerError(e);
        }
    }


    private static java.security.cert.X509Certificate[] certificates(
            byte[][] encodedChain) throws java.security.cert.CertificateException {
        // The X.509 CertificateFactory generate path is stateless per call,
        // so one shared instance is safe even when several endpoints' poll
        // threads (and the TCP engine's own TLS code) use it concurrently;
        // sharing it also avoids per-call instantiation (same pattern as the
        // TCP engine's OpenSSLContext.X509_CERT_FACTORY).
        java.security.cert.CertificateFactory factory = X509_CERTIFICATE_FACTORY;
        java.security.cert.X509Certificate[] result =
                new java.security.cert.X509Certificate[encodedChain.length];
        for (int i = 0; i < encodedChain.length; i++) {
            result[i] = (java.security.cert.X509Certificate) factory
                    .generateCertificate(new java.io.ByteArrayInputStream(
                            encodedChain[i]));
        }
        return result;
    }


    /**
     * Returns the JSSE client-certificate authentication type for a verified
     * peer chain. TLS 1.3 does not have a certificate-specific key-exchange
     * algorithm, so the leaf certificate's public-key algorithm is used as the
     * authentication type. Falls back to {@code UNKNOWN} only if the chain is
     * empty or the key algorithm is unavailable.
     *
     * @param peerCerts The peer certificate chain
     *
     * @return The authentication type
     */
    private static String clientAuthType(
            java.security.cert.X509Certificate[] peerCerts) {
        if (peerCerts.length > 0) {
            java.security.PublicKey key = peerCerts[0].getPublicKey();
            if (key != null) {
                String algorithm = key.getAlgorithm();
                if (algorithm != null && !algorithm.isEmpty()) {
                    return algorithm;
                }
            }
        }
        return "UNKNOWN";
    }


    /**
     * Resolves the host a connection is served by, the single shared form of
     * "server name (if any) -&gt; lower-case -&gt; snapshot host lookup
     * -&gt; default-host fallback" used by both the SNI certificate callback
     * and the pre-shared key find-session callback, so the two cannot drift
     * apart.
     * <p>
     * The lookup is deliberately performed against the immutable
     * {@link QuicCertConfig} snapshot rather than the endpoint's live
     * {@link SSLHostConfig} map. Certificate management mutates that map
     * before the native snapshot swap; resolving from the live map during that
     * window could return a host with no entries in the old snapshot (or the
     * default key for a just-removed host). The optional host resolver is used
     * only for additional alias mappings, and its result is accepted only when
     * that host key is also present in the snapshot.
     *
     * @param ssl    The connection SSL object
     * @param config The current configuration snapshot
     *
     * @return The lower-cased key of the serving host in the snapshot maps;
     *         {@link QuicCertConfig#defaultHostName} when no SNI was sent or
     *         the name resolved to no host at all; {@code null} for a malformed
     *         SNI (empty name, trailing dot, any non-ASCII character or invalid
     *         control characters), which
     *         callers treat as a failed handshake (SNI callback) or as "do not
     *         offer a PSK identity" (find-session callback)
     */
    private String resolveServingHostKey(MemorySegment ssl, QuicCertConfig config) {
        // Single shared SNI read (TLSEXT_NAMETYPE_HOST_NAME + lower-casing),
        // see QuicConnectionWrapper.readSniHostNameNative().
        String name = QuicConnectionWrapper.readSniHostNameNative(ssl);

        if (name == null) {
            return config.defaultHostName;
        }
        if (QuicConnectionWrapper.INVALID_SNI.equals(name)) {
            // Malformed SNI (any non-ASCII character or ASCII
            // control/line-separator characters): fail closed instead of
            // treating it as no SNI and falling back to the default identity.
            return null;
        }
        if (name.endsWith(".")) {
            // RFC 6066 server names do not have a trailing period; Tomcat's
            // TLSClientHelloExtractor rejects such names. Return a sentinel
            // that the callers treat as a failed handshake (the SNI callback)
            // or as "do not offer a PSK" (the find-session callback) instead
            // of falling back to the default host's identity.
            return null;
        }

        String snapshotKey = resolveSnapshotHostKey(config, name);
        if (snapshotKey != null) {
            return snapshotKey;
        }

        // Optional alias resolver compatibility. Its result is only used when
        // the host is present in the same snapshot, so a host added to the
        // live management map during a reload cannot be selected before the
        // native snapshot containing it is installed.
        if (hostResolver != null) {
            SSLHostConfig hostConfig = hostResolver.apply(name);
            if (hostConfig != null) {
                String hostKey =
                        hostConfig.getHostName().toLowerCase(Locale.ENGLISH);
                if (config.certsByHost.containsKey(hostKey)) {
                    return hostKey;
                }
            }
        }
        return config.defaultHostName;
    }


    /**
     * Exact/wildcard host lookup within the immutable certificate snapshot,
     * matching the base endpoint's resolution order.
     *
     * @param config The configuration snapshot
     * @param name   The lower-cased SNI host name
     *
     * @return The matching snapshot key, or {@code null} when no host matches
     */
    private static String resolveSnapshotHostKey(QuicCertConfig config,
            String name) {
        if (config.certsByHost.containsKey(name)) {
            return name;
        }
        int indexOfDot = name.indexOf('.');
        if (indexOfDot > -1) {
            String wildcard = "*" + name.substring(indexOfDot);
            if (config.certsByHost.containsKey(wildcard)) {
                return wildcard;
            }
        }
        return null;
    }


    /**
     * Applies a host's certificate entries to one connection. Applying the
     * same entries twice (the pre-shared key callback may have applied them
     * already, see {@link #resolvePskSelector}) is idempotent: the leaf and
     * key replace the ones of the same key type, and each applied entry's
     * chain replaces (never accumulates onto) the chain of its key slot -
     * see the chain handling inside.
     *
     * @param ssl     The connection SSL object
     * @param entries The entries to apply; an empty list applies nothing
     *
     * @return {@code true} if every entry was applied (including the vacuous
     *         case of an empty list), {@code false} if at least one failed
     */
    private boolean applyCertEntries(MemorySegment ssl,
            List<CertificateLoader.CertificateEntry> entries) {
        // Clear every certificate/key/chain slot first. SSL_use_certificate()
        // only replaces a slot of the same key type, so without clearing,
        // slots from a previous SNI host or from a certificate snapshot that
        // was reloaded during a paused handshake would remain attached to the
        // connection and could still be selected by OpenSSL.
        try {
            QuicBindings.SSL_certs_clear(ssl);
        } catch (Throwable t) {
            reportFatalFailure(t);
            ExceptionUtils.handleThrowable(t);
            return false;
        }
        // Apply every entry of the host. Entries of different key types
        // coexist on the connection (a repeated
        // SSL_use_certificate()/SSL_use_PrivateKey() pair only replaces the
        // certificate of the same key type), and OpenSSL selects among them
        // per handshake according to the client's signature algorithms.
        boolean allApplied = true;
        for (CertificateLoader.CertificateEntry entry : entries) {
            try {
                int rcCert = QuicBindings.SSL_use_certificate(ssl,
                        entry.leaf);
                int rcKey = QuicBindings.SSL_use_PrivateKey(ssl,
                        entry.key);
                if (rcCert != 1 || rcKey != 1) {
                    throw new IllegalStateException(
                            sm.getString(
                                    "quicEndpoint.certApplyError",
                                    Integer.valueOf(rcCert),
                                    Integer.valueOf(rcKey)));
                }
                // Replace the chain of the key slot the use_certificate call
                // above just selected, rather than accumulating onto it:
                // SSL_CTRL_CHAIN with a NULL stack is the
                // SSL_clear_chain_certs() macro (it frees the current key
                // entry's chain) and SSL_CTRL_CHAIN_CERT below is append-
                // only. Doing this replace-then-append on every application
                // makes re-applying the same entries idempotent (a client
                // offering a pre-shared key sees them applied by the PSK
                // callback first and by the SNI callback again), and stops
                // two same-key-type entries of one host from accumulating
                // each other's intermediates. (The original code attempted
                // the clear with SSL_CTRL_CLEAR_EXTRA_CHAIN_CERTS, which is
                // implemented only on SSL_CTX_ctrl: the SSL-level
                // ssl3_ctrl has no case for it, the call returned 0 having
                // cleared nothing - and the accepted-as-success 0 let every
                // re-application double the chain on the wire.)
                long rcClear = QuicBindings.SSL_ctrl(ssl,
                        QuicBindings.SSL_CTRL_CHAIN,
                        0L, MemorySegment.NULL);
                if (rcClear != 1) {
                    throw new IllegalStateException(
                            sm.getString(
                                    "quicEndpoint.chainCertClearError",
                                    Long.valueOf(rcClear)));
                }
                for (MemorySegment chainCert : entry.chain) {
                    long rcChain = QuicBindings.SSL_ctrl(ssl,
                            QuicBindings.SSL_CTRL_CHAIN_CERT, 1L,
                            chainCert);
                    if (rcChain != 1) {
                        throw new IllegalStateException(
                                sm.getString(
                                        "quicEndpoint.chainCertApplyError",
                                        Long.valueOf(rcChain)));
                    }
                }
            } catch (Throwable t) {
                reportFatalFailure(t);
                ExceptionUtils.handleThrowable(t);
                // Applying this entry failed; keep trying the remaining
                // entries but report the failure to the caller so the
                // handshake can be rejected instead of falling back to PSK.
                allApplied = false;
                // SSL_use_certificate() only replaces a previously set
                // certificate of the *same* key type
                // (SSL_CTX_use_certificate(3)), so entries already applied
                // remain attached to this connection while the remaining
                // entries are still attempted so all failures are reported.
                // Every caller treats false as a failure: the SNI callback
                // aborts the handshake and the PSK resolver offers no PSK
                // identity, so partial entries exist only on the rejected/
                // doomed connection and are never used for a completed
                // handshake. The exception already carries the specific reason (the
                // certApplyError / chainCertClearError / chainCertApplyError
                // message formatted with the return codes) and this method is
                // not SNI-specific (the PSK resolver applies entries too), so
                // report it under its own message rather than a
                // callback-specific headline. A client can trigger this on
                // every handshake for a misconfigured host, so log it at a
                // bounded interval with a cumulative occurrence count.
                long count = ++certApplyFailureCount;
                long now = System.currentTimeMillis();
                if (now - lastCertApplyFailureLogMs >=
                        CERT_APPLY_FAILURE_LOG_INTERVAL_MS) {
                    lastCertApplyFailureLogMs = now;
                    String message = QuicCertConfig.redactUriUserInfo(t.getMessage());
                    if (message == null) {
                        message = QuicCertConfig.redactUriUserInfo(t.toString());
                    }
                    log.warn(sm.getString("quicEndpoint.certApplyFailure",
                            Long.valueOf(count), message), QuicCertConfig.redactThrowable(t));
                }
            }
        }
        return allApplied;
    }


    /**
     * Sets up the TLS 1.3 pre-shared key find-session callback on the
     * SSL_CTX using {@link CertificateLoader#installFindSessionCallback} (the
     * same installation used by the socket connector), with a per-connection
     * resolver (one listener serves every configured host). The callback stub
     * is installed unconditionally because hosts may gain pre-shared keys on a
     * configuration reload and the context-level callback is created once, so
     * an installation failure aborts the bind rather than surfacing later as a
     * connection that cannot complete a pre-shared-key handshake.
     *
     * @throws java.io.IOException If the callback could not be installed
     */
    private void setupPskCallback() throws java.io.IOException {
        try {
            pskCallbackArena = Arena.ofShared();
            CertificateLoader.installFindSessionCallback(sslCtx,
                    this::resolvePskSelector, SESSION_ID_CONTEXT, pskCallbackArena);
            if (log.isDebugEnabled()) {
                log.debug("PSK find-session callback set for QUIC");
            }
        } catch (Throwable t) {
            ExceptionUtils.handleThrowable(t);
            throw new java.io.IOException(
                    sm.getString("quicEndpoint.pskCallbackSetError"), t);
        }
    }


    /**
     * Resolves the pre-shared key selector for one connection from its SNI
     * host name, using the same host resolution and default-host fallback as
     * the SNI certificate callback.
     * <p>
     * As a side effect the serving host's certificates (if any) are applied
     * to the connection here, before the selector is returned. The
     * find-session callback runs while the psk extension is being parsed;
     * the SNI callback (the certificate application point) only runs
     * afterwards, in the client-extension finalisation phase. OpenSSL 4.0
     * decides inside the psk parsing whether an unresolvable identity may
     * fall back to a full handshake by checking whether the connection
     * already has a certificate ({@code tls_parse_ctos_psk()},
     * {@code ssl/statem/extensions_srvr.c}); on the 3.0-3.5 lines no such
     * check exists and the handshake proceeds without PSK authentication
     * regardless. Applying the certificates here therefore matters only for
     * the 4.0 fallback condition, and the SNI callback applies the same
     * entries again later, which is idempotent.
     *
     * @param ssl The connection SSL object (provided by the find-session
     *            callback, which runs while the ClientHello extensions are
     *            being parsed, after the server name extension)
     *
     * @return The selector for the host the connection is served by, or
     *         {@code null} when there is no current snapshot, the SNI host is
     *         invalid, the host's certificate entries could not be applied,
     *         the PSK option is misaligned (no PSK identities offered), or the
     *         host has no pre-shared keys (the handshake then proceeds without
     *         pre-shared key authentication)
     */
    private OpenSSLPreSharedKeySelector resolvePskSelector(MemorySegment ssl) {
        try {
            QuicCertConfig config = certConfig;
            if (config == null) {
                return null;
            }
            // Resolve the serving host once and use it for both the certificate
            // entries and the PSK selector instead of reading the native SNI
            // value twice per PSK handshake.
            String hostKey = resolveServingHostKey(ssl, config);
            if (hostKey == null) {
                // Invalid SNI: do not offer a PSK identity. The SNI callback then
                // rejects the handshake fail-closed.
                return null;
            }
            if (!applyCertEntries(ssl, resolveCertEntries(config, hostKey))) {
                // Do not offer a PSK identity after the configured certificate
                // material failed to apply: that would let a certificate host
                // complete the handshake with pre-shared-key authentication
                // instead. The SNI callback runs later and rejects the handshake
                // when it cannot apply the material either. Note that a client
                // that offered a PSK identity may be terminated by OpenSSL's PSK
                // parser before that callback if no certificate was applied here.
                return null;
            }
            if (!isPskOptionAligned(ssl, config)) {
                // The certificate entries were applied above, so a client that
                // offered an unresolvable PSK identity can still fall back to the
                // certificate handshake. Do not offer PSK identities when the
                // connection's own option state cannot be aligned safely.
                return null;
            }
            OpenSSLPreSharedKeySelector selector =
                    config.pskByHost.get(hostKey);
            if (selector == null && hostKey.equals(config.defaultHostName)) {
                // The name resolved to the default host itself (or fell back to
                // it): its keys apply, which may be none.
                return config.defaultPskSelector;
            }
            return selector;
        } catch (RuntimeException | Error t) {
            // The find-session upcall catches this and rejects the identity.
            // Notify the endpoint's fatal-binding handler first: an SNI read
            // failure caused by a broken generated binding must fail the
            // generation, not just one PSK handshake.
            reportFatalFailure(t);
            throw t;
        }
    }
}
