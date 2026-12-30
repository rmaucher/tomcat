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
import java.io.InputStream;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.security.KeyStore;
import java.security.cert.CRL;
import java.security.cert.CRLException;
import java.security.cert.Certificate;
import java.security.cert.CertificateEncodingException;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXBuilderParameters;
import java.security.cert.X509CRL;
import java.security.cert.X509CertSelector;
import java.security.cert.X509Certificate;
import java.util.Collection;
import java.util.Enumeration;

import javax.net.ssl.CertPathTrustManagerParameters;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;

import org.apache.juli.logging.Log;
import org.apache.juli.logging.LogFactory;
import org.apache.tomcat.util.ExceptionUtils;
import org.apache.tomcat.util.file.ConfigFileLoader;
import org.apache.tomcat.util.net.SSLHostConfig;
import org.apache.tomcat.util.openssl.openssl_h;
import org.apache.tomcat.util.openssl.openssl_h_Compatibility;
import org.apache.tomcat.util.res.StringManager;

/**
 * Immutable, transport-neutral snapshot of the client-certificate
 * authentication configuration of one {@link SSLHostConfig}, together with
 * the native or Java trust material that implements it.
 * <p>
 * The configuration is validated once when the certificate snapshot is built,
 * so an unsupported combination (for example {@code ocspEnabled} for QUIC,
 * or {@code revocationEnabled} without a CRL source) fails the bind/reload
 * instead of silently weakening client authentication. The modes are:
 * <ul>
 * <li>{@code NONE}: no client certificate is requested. Trust and CRL
 *     settings are ignored.</li>
 * <li>{@code OPTIONAL}: a client certificate is requested. When one is
 *     presented it must verify against the configured trust material. When no
 *     trust source is configured the OpenSSL default verify paths are loaded
 *     best-effort; a missing or unreadable default CA store is silently
 *     ignored and leaves an empty store, so presented client certificates are
 *     then rejected at handshake (the endpoint still starts).</li>
 * <li>{@code OPTIONAL_NO_CA}: a client certificate is requested but not
 *     checked against the configured CAs. Invalid validity dates and other
 *     serious verification errors are still rejected. Trust and CRL settings
 *     are ignored because there is no verified issuer chain.</li>
 * <li>{@code REQUIRED}: a client certificate is required and must verify
 *     against an explicitly configured trust source.</li>
 * </ul>
 * <p>
 * Trust material comes from the OpenSSL-native
 * {@code caCertificateFile}/{@code caCertificatePath} pair or from Java trust
 * material; only native CA material cannot be combined with Java trust
 * material. A custom {@link X509TrustManager} takes precedence over and
 * ignores truststore attributes, while a Java truststore uses the configured
 * truststore attributes when no custom manager is named. The native source uses one
 * {@code X509_STORE} per host, optionally loaded with CRLs and CRL-check
 * flags. A Java truststore uses a PKIX trust manager with revocation checking
 * disabled in its parameters; the configured CRL is enforced locally by a
 * wrapper ({@code LocalCrlTrustManager}) after the chain has been validated
 * (never against the client certificate's CRL distribution points); a custom
 * trust manager owns the whole trust decision, so CRL configuration is
 * rejected for that path. The Java-trust CRL check covers only the
 * certificates the peer presents: an intermediate CA supplied by the
 * configured truststore itself can join the validated PKIX path without being
 * revocation-checked (the native path's {@code X509_V_FLAG_CRL_CHECK_ALL}
 * checks the whole validated chain). A build-time warning names that
 * limitation when a CRL is configured and the truststore holds candidate
 * intermediates. OCSP is never
 * used, and {@code OPTIONAL_NO_CA} ignores trust and CRL settings because it
 * has no verified issuer chain. CRLs are fail-closed for certificates that
 * require revocation coverage: a configured CRL must load, and a missing or
 * expired CRL fails the handshake. A self-issued certificate that also
 * verifies with its own public key (the self-signed case) is exempt from the
 * coverage check.
 * <p>
 * A custom {@link X509TrustManager} is invoked synchronously from the native
 * client-certificate verify callback running on the QUIC poll thread. Its
 * {@code checkClientTrusted()} implementation must be fast and must not perform
 * blocking I/O; a blocking manager stalls every connection on the endpoint for
 * the duration of the handshake. OpenSSL invokes the per-SSL verify callback
 * several times per {@code X509_verify_cert()} (chain-build rescue, per-depth
 * success signals and validity-time notifications), but the QUIC callback
 * memoizes the verdict per connection: {@code checkClientTrusted()} is normally
 * called once for an accepted chain and once for a {@code CertificateException}
 * rejection. Implementations should still be cheap, idempotent and thread-safe
 * in case a non-{@code CertificateException} failure or a retry re-invokes the
 * manager. The built-in Java PKIX trust manager used for a configured
 * truststore is local and does not make network requests.
 * <p>
 * Native resources ({@link #verifyStore}, {@link #clientCaNames}) are owned by
 * this object and released by {@link #free()}. Existing SSL objects take their
 * own references to the store when it is attached and the client CA names are
 * duplicated per connection, so the native resources may be freed after the
 * connections they served applied them. The SNI callback also captures this
 * policy per connection; the Java verify callbacks keep using the captured
 * trust manager and mode until the connection is freed, including across a
 * certificate reload.
 */
public final class QuicClientAuthConfig {

    private static final Log log = LogFactory.getLog(QuicClientAuthConfig.class);
    private static final StringManager sm =
            StringManager.getManager(QuicClientAuthConfig.class);

    /** RFC 5280 deltaCRLIndicator extension OID (2.5.29.27). */
    private static final String DELTA_CRL_OID = "2.5.29.27";

    /** The configured client-certificate verification mode. */
    public final SSLHostConfig.CertificateVerification verification;

    /*
     * The locator/truststore fields below are retained snapshots of the host
     * configuration, kept for diagnostics/javadoc cross-reference only: the
     * transport consumes only verification, verificationDepth, javaTrust,
     * optionalNoCa, verifyStore, trustManager and clientCaNames. In
     * particular the truststore password is never read or logged, so the
     * snapshot does not retain it (reduces heap-dump exposure; the password
     * stays only on the admin-managed SSLHostConfig).
     */

    /** The configured certificate verification chain depth. */
    public final int verificationDepth;

    /** The OpenSSL-native CA certificate file, or {@code null}. */
    public final String caCertificateFile;

    /** The OpenSSL-native CA certificate directory, or {@code null}. */
    public final String caCertificatePath;

    /** The Java truststore file, or {@code null}. */
    public final String truststoreFile;

    /** The Java truststore type, or {@code null}. */
    public final String truststoreType;

    /** The Java truststore provider, or {@code null}. */
    public final String truststoreProvider;

    /** The Java truststore algorithm, or {@code null}. */
    public final String truststoreAlgorithm;

    /** The custom Java {@link X509TrustManager} class name, or {@code null}. */
    public final String trustManagerClassName;

    /** The CRL file, or {@code null}. */
    public final String certificateRevocationListFile;

    /** The OpenSSL-native CRL hash directory, or {@code null}. */
    public final String certificateRevocationListPath;

    /**
     * Whether {@code SSLHostConfig.revocationEnabled} was configured. QUIC
     * keeps the JDK PKIX revocation checker disabled and enforces configured
     * CRLs locally (Java path) or in the native store; retained for validation
     * and diagnostics.
     */
    public final boolean revocationEnabled;

    /**
     * Whether the trust material is an OpenSSL-native {@code X509_STORE} built
     * from {@code caCertificateFile}/{@code caCertificatePath} (false for Java
     * trust managers and ignored modes). Diagnostic-only: the transport does
     * not read this field (the trust source is derivable from
     * {@link #verifyStore} and the CA attributes).
     */
    public final boolean nativeTrust;

    /** Whether a Java trust manager implements the trust decision. */
    public final boolean javaTrust;

    /** Whether the {@code OPTIONAL_NO_CA} callback controls verification. */
    public final boolean optionalNoCa;

    /**
     * Whether the native store's CRL-check flags are enabled (true only for
     * native/default-store paths that loaded a CRL source; false for the Java
     * trust-manager CRL enforcement and for ignored modes). Diagnostic-only:
     * the transport does not read this field, and it is not derivable from
     * {@link #certificateRevocationListFile}/{@link #certificateRevocationListPath}
     * alone without also checking the trust path and verification mode.
     */
    public final boolean crlCheckEnabled;

    /**
     * The per-host native {@code X509_STORE}, or {@link MemorySegment#NULL}
     * when a Java trust manager or no trust material is used.
     */
    public final MemorySegment verifyStore;

    /**
     * The Java trust manager used for verification, or {@code null} when the
     * native store, the {@code OPTIONAL_NO_CA} callback, the {@code NONE} mode
     * or an ignored mode is used.
     */
    public final X509TrustManager trustManager;

    /**
     * The prebuilt {@code STACK_OF(X509_NAME)} advertised to clients, or
     * {@link MemorySegment#NULL} when no CA names are available. The stack is
     * owned by this object; each connection duplicates it before handing the
     * copy to OpenSSL.
     */
    public final MemorySegment clientCaNames;

    private boolean freed;

    private QuicClientAuthConfig(
            SSLHostConfig.CertificateVerification verification,
            int verificationDepth, String caCertificateFile,
            String caCertificatePath, String truststoreFile,
            String truststoreType, String truststoreProvider,
            String truststoreAlgorithm,
            String trustManagerClassName, String certificateRevocationListFile,
            String certificateRevocationListPath, boolean revocationEnabled,
            boolean nativeTrust, boolean javaTrust, boolean optionalNoCa,
            boolean crlCheckEnabled, MemorySegment verifyStore,
            X509TrustManager trustManager, MemorySegment clientCaNames) {
        this.verification = verification;
        this.verificationDepth = verificationDepth;
        this.caCertificateFile = caCertificateFile;
        this.caCertificatePath = caCertificatePath;
        this.truststoreFile = truststoreFile;
        this.truststoreType = truststoreType;
        this.truststoreProvider = truststoreProvider;
        this.truststoreAlgorithm = truststoreAlgorithm;
        this.trustManagerClassName = trustManagerClassName;
        this.certificateRevocationListFile = certificateRevocationListFile;
        this.certificateRevocationListPath = certificateRevocationListPath;
        this.revocationEnabled = revocationEnabled;
        this.nativeTrust = nativeTrust;
        this.javaTrust = javaTrust;
        this.optionalNoCa = optionalNoCa;
        this.crlCheckEnabled = crlCheckEnabled;
        this.verifyStore = verifyStore;
        this.trustManager = trustManager;
        this.clientCaNames = clientCaNames;
    }


    /**
     * Builds and validates the client-auth snapshot of one host. No trust
     * material is created for {@code NONE} or {@code OPTIONAL_NO_CA}; the
     * native store or Java trust manager is created for the CA-verified
     * modes and any failure aborts the build.
     *
     * @param hostConfig The host configuration to snapshot
     *
     * @return The immutable client-auth snapshot
     *
     * @throws IllegalStateException If the configuration is unsupported or a
     *         trust/CRL source cannot be loaded
     */
    public static QuicClientAuthConfig build(SSLHostConfig hostConfig) {
        String hostName = hostConfig.getHostName();
        SSLHostConfig.CertificateVerification verification =
                hostConfig.getCertificateVerification();
        if (hostConfig.getOcspEnabled()) {
            // QUIC must not perform a synchronous OCSP HTTP request during
            // the handshake, and no OCSP response is loaded into the native
            // context. CRL is the supported revocation mechanism.
            throw new IllegalStateException(sm.getString(
                    "quicClientAuth.ocspUnsupported", hostName));
        }

        String caFile = trimToNull(hostConfig.getCaCertificateFile());
        String caPath = trimToNull(hostConfig.getCaCertificatePath());
        String truststoreFile = trimToNull(hostConfig.getTruststoreFile());
        boolean truststoreFileBlank = hostConfig.getTruststoreFile() != null &&
                truststoreFile == null;
        String trustManagerClassName =
                trimToNull(hostConfig.getTrustManagerClassName());
        String crlFile = trimToNull(hostConfig.getCertificateRevocationListFile());
        String crlPath = trimToNull(hostConfig.getCertificateRevocationListPath());
        boolean revocationEnabled = hostConfig.getRevocationEnabled();
        int depth = hostConfig.getCertificateVerificationDepth();

        boolean nativeTrust = caFile != null || caPath != null;
        boolean javaTrust = trustManagerClassName != null ||
                truststoreFile != null;
        boolean inMemoryTrust = false;
        if (!javaTrust) {
            // SSLHostConfig.setTrustStore(KeyStore) configures a Java trust
            // source without setting truststoreFile or a custom manager.
            // Use the I/O-free flag so a blank truststoreFile cannot trigger
            // SSLHostConfig.getTruststore() loading or be mistaken for a
            // configured in-memory truststore.
            inMemoryTrust = hostConfig.hasInMemoryTruststore();
            javaTrust = inMemoryTrust;
        }

        if (verification == SSLHostConfig.CertificateVerification.NONE) {
            if (nativeTrust || javaTrust || crlFile != null || crlPath != null ||
                    revocationEnabled) {
                log.warn(sm.getString("quicClientAuth.ignoredNone", hostName));
            }
            return new QuicClientAuthConfig(verification, depth,
                    caFile, caPath, truststoreFile,
                    trimToNull(hostConfig.getTruststoreType()),
                    trimToNull(hostConfig.getTruststoreProvider()),
                    trimToNull(hostConfig.getTruststoreAlgorithm()),
                    trustManagerClassName, crlFile, crlPath, revocationEnabled,
                    false, false, false, false, MemorySegment.NULL, null,
                    MemorySegment.NULL);
        }

        if (verification == SSLHostConfig.CertificateVerification.OPTIONAL_NO_CA) {
            if (nativeTrust || javaTrust || crlFile != null || crlPath != null ||
                    revocationEnabled) {
                // There is no verified issuer chain on which to apply trust or
                // CRL checks; accepting them would advertise enforcement that
                // does not happen.
                log.warn(sm.getString("quicClientAuth.ignoredOptionalNoCa",
                        hostName));
            }
            return new QuicClientAuthConfig(verification, depth,
                    caFile, caPath, truststoreFile,
                    trimToNull(hostConfig.getTruststoreType()),
                    trimToNull(hostConfig.getTruststoreProvider()),
                    trimToNull(hostConfig.getTruststoreAlgorithm()),
                    trustManagerClassName, crlFile, crlPath, revocationEnabled,
                    false, false, true, false, MemorySegment.NULL, null,
                    MemorySegment.NULL);
        }

        // A blank truststoreFile is only an error when the Java trust path is
        // actually going to load it: ignored modes returned above, a custom
        // trust manager ignores truststore attributes, a native CA source does
        // not use the Java truststore, and an in-memory truststore ignores the
        // blank file too.
        if (truststoreFileBlank && trustManagerClassName == null &&
                !nativeTrust && !inMemoryTrust) {
            throw new IllegalStateException(sm.getString(
                    "quicClientAuth.blankTruststoreFile", hostName));
        }

        // OPTIONAL and REQUIRED: a verifiable trust source is needed.
        if (nativeTrust && javaTrust) {
            throw new IllegalStateException(sm.getString(
                    "quicClientAuth.ambiguousTrustSource", hostName));
        }
        if (javaTrust && crlPath != null) {
            // The hash directory is an OpenSSL-native CRL lookup; the Java
            // trust path reads the configured CRL file and enforces it in
            // LocalCrlTrustManager instead.
            throw new IllegalStateException(sm.getString(
                    "quicClientAuth.crlPathWithJavaTrust", hostName));
        }
        if (trustManagerClassName != null && crlFile != null) {
            // A custom trust manager owns its verification policy; injecting
            // a CRL into a PKIX path would not apply it. Reject rather than
            // silently skip revocation checking.
            throw new IllegalStateException(sm.getString(
                    "quicClientAuth.crlWithCustomTrustManager", hostName));
        }
        if (revocationEnabled && crlFile == null && crlPath == null) {
            throw new IllegalStateException(sm.getString(
                    "quicClientAuth.revocationWithoutCrl", hostName));
        }
        if (verification == SSLHostConfig.CertificateVerification.REQUIRED &&
                !nativeTrust && !javaTrust) {
            throw new IllegalStateException(sm.getString(
                    "quicClientAuth.requiredWithoutTrust", hostName));
        }

        MemorySegment store = MemorySegment.NULL;
        MemorySegment clientCaNames = MemorySegment.NULL;
        X509TrustManager trustManager = null;
        boolean crlCheckEnabled = false;
        try (Arena localArena = Arena.ofConfined()) {
            if (nativeTrust) {
                store = createNativeStore(hostName, caFile, caPath, crlFile,
                        crlPath, localArena);
                crlCheckEnabled = crlFile != null || crlPath != null;
                clientCaNames = loadNativeClientCaNames(hostName, caFile, caPath,
                        localArena);
            } else if (javaTrust) {
                trustManager = createJavaTrustManager(hostName, hostConfig,
                        truststoreFile,
                        trimToNull(hostConfig.getTruststoreAlgorithm()),
                        trustManagerClassName, crlFile, revocationEnabled, depth);
                clientCaNames = loadJavaClientCaNames(hostName, trustManager,
                        localArena);
            } else {
                // OPTIONAL without an explicit trust source: use OpenSSL's
                // default verify paths. This is the documented equivalent of
                // the Java javax.net.ssl.trustStore default. REQUIRED without
                // an explicit source was rejected above.
                log.warn(sm.getString("quicClientAuth.defaultTrustStore",
                        hostName));
                store = createNativeStore(hostName, null, null, crlFile, crlPath,
                        localArena);
                crlCheckEnabled = crlFile != null || crlPath != null;
                clientCaNames = MemorySegment.NULL;
            }
        } catch (IllegalStateException e) {
            IllegalStateException diagnostic = QuicCertConfig.redactIllegalStateException(e);
            freeQuietly(store, clientCaNames, diagnostic);
            throw diagnostic;
        } catch (Throwable t) {
            // Release the native trust material before handleThrowable(): the
            // latter rethrows VirtualMachineErrors, which would skip the
            // cleanup below and leak the X509_STORE and CA-name stack.
            if (t instanceof Error e) {
                freeQuietly(store, clientCaNames, t);
                ExceptionUtils.handleThrowable(t);
                // Preserve fatal binding Errors (AssertionError/LinkageError)
                // and VM errors so the endpoint's fatal-binding policy can
                // fail the generation closed instead of wrapping them as a
                // configuration failure.
                throw e;
            }
            Throwable diagnostic = QuicCertConfig.redactThrowable(t);
            freeQuietly(store, clientCaNames, diagnostic);
            ExceptionUtils.handleThrowable(t);
            throw new IllegalStateException(sm.getString(
                    "quicClientAuth.buildError", hostName), diagnostic);
        }
        try {
            return new QuicClientAuthConfig(verification, depth, caFile,
                    caPath, truststoreFile,
                    trimToNull(hostConfig.getTruststoreType()),
                    trimToNull(hostConfig.getTruststoreProvider()),
                    trimToNull(hostConfig.getTruststoreAlgorithm()),
                    trustManagerClassName, crlFile, crlPath, revocationEnabled,
                    nativeTrust, javaTrust, false, crlCheckEnabled, store,
                    trustManager, clientCaNames);
        } catch (RuntimeException | Error t) {
            // The snapshot constructor only assigns fields, but even an
            // OutOfMemoryError there must release the native store and CA-name
            // stack that the caller has not yet taken ownership of.
            freeQuietly(store, clientCaNames, t);
            throw t;
        }
    }


    /**
     * Creates the per-host native trust store. With no configured CA source
     * the OpenSSL default verify paths are loaded best-effort, as documented
     * on the class: {@code X509_STORE_set_default_paths()} ignores a missing
     * or unreadable default CA file/directory (leaving an empty store, so
     * presented certificates are rejected) and reports failure only for
     * allocation failures, for which the check below is defensive. A
     * configured CA source that cannot be loaded is fatal.
     */
    private static MemorySegment createNativeStore(String hostName,
            String caFile, String caPath, String crlFile, String crlPath,
            Arena arena) {
        MemorySegment store = QuicBindings.X509_STORE_new();
        if (store.equals(MemorySegment.NULL)) {
            throw new IllegalStateException(sm.getString(
                    "quicClientAuth.storeCreateFailed", hostName));
        }
        try {
            MemorySegment fileSegment = MemorySegment.NULL;
            if (caFile != null) {
                try {
                    fileSegment = arena.allocateFrom(
                            SSLHostConfig.adjustRelativePath(caFile));
                } catch (java.io.FileNotFoundException e) {
                    throw new IllegalStateException(sm.getString(
                            "quicClientAuth.caLoadFailed", hostName,
                            QuicCertConfig.redactUriUserInfo(caFile)),
                            QuicCertConfig.redactThrowable(e));
                }
            }
            MemorySegment pathSegment = MemorySegment.NULL;
            if (caPath != null) {
                try {
                    pathSegment = arena.allocateFrom(
                            SSLHostConfig.adjustRelativePath(caPath));
                } catch (java.io.FileNotFoundException e) {
                    throw new IllegalStateException(sm.getString(
                            "quicClientAuth.caLoadFailed", hostName,
                            QuicCertConfig.redactUriUserInfo(caPath)),
                            QuicCertConfig.redactThrowable(e));
                }
            }
            if (caFile == null && caPath == null) {
                if (QuicBindings.X509_STORE_set_default_paths(store) != 1) {
                    throw new IllegalStateException(sm.getString(
                            "quicClientAuth.defaultTrustStoreFailed", hostName));
                }
            } else if (QuicBindings.X509_STORE_load_locations(store, fileSegment,
                    pathSegment) != 1) {
                String locations;
                if (caFile != null && caPath != null) {
                    locations = QuicCertConfig.redactUriUserInfo(caFile) + ", " +
                            QuicCertConfig.redactUriUserInfo(caPath);
                } else {
                    locations = QuicCertConfig.redactUriUserInfo(
                            caFile != null ? caFile : caPath);
                }
                throw new IllegalStateException(sm.getString(
                        "quicClientAuth.caLoadFailed", hostName, locations));
            }

            boolean crlLoaded = false;
            if (crlFile != null) {
                loadNativeCrl(store, crlFile, arena);
                crlLoaded = true;
            }
            if (crlPath != null) {
                loadNativeCrlDirectory(store, crlPath, arena);
                crlLoaded = true;
            }
            if (crlLoaded) {
                long flags = openssl_h.X509_V_FLAG_CRL_CHECK() |
                        openssl_h.X509_V_FLAG_CRL_CHECK_ALL() |
                        QuicBindings.X509_V_FLAG_USE_DELTAS;
                if (openssl_h.X509_STORE_set_flags(store, flags) != 1) {
                    throw new IllegalStateException(sm.getString(
                            "quicClientAuth.crlFlagsFailed", hostName));
                }
            }
            return store;
        } catch (Throwable t) {
            // Free the native store before handleThrowable(): the latter
            // rethrows VirtualMachineErrors, which would skip the free and
            // leak the X509_STORE. Preserve the original failure if the free
            // itself fails too.
            freeQuietly(store, MemorySegment.NULL, t);
            ExceptionUtils.handleThrowable(t);
            throw t;
        }
    }


    private static void loadNativeCrl(MemorySegment store, String crlFile,
            Arena arena) {
        MemorySegment lookup = openssl_h.X509_STORE_add_lookup(store,
                openssl_h.X509_LOOKUP_file());
        if (lookup.equals(MemorySegment.NULL)) {
            throw new IllegalStateException(sm.getString(
                    "quicClientAuth.crlLookupFailed",
                    QuicCertConfig.redactUriUserInfo(crlFile)));
        }
        String adjusted;
        try {
            adjusted = SSLHostConfig.adjustRelativePath(crlFile);
        } catch (java.io.FileNotFoundException e) {
            throw new IllegalStateException(sm.getString(
                    "quicClientAuth.crlLoadFailed",
                    QuicCertConfig.redactUriUserInfo(crlFile)),
                    QuicCertConfig.redactThrowable(e));
        }
        if (QuicBindings.X509_LOOKUP_ctrl(lookup, QuicBindings.X509_L_FILE_LOAD,
                arena.allocateFrom(adjusted), QuicBindings.X509_FILETYPE_PEM,
                MemorySegment.NULL) != 1) {
            throw new IllegalStateException(sm.getString(
                    "quicClientAuth.crlLoadFailed",
                    QuicCertConfig.redactUriUserInfo(crlFile)));
        }
    }


    private static void loadNativeCrlDirectory(MemorySegment store, String crlPath,
            Arena arena) {
        MemorySegment lookup = openssl_h.X509_STORE_add_lookup(store,
                openssl_h.X509_LOOKUP_hash_dir());
        if (lookup.equals(MemorySegment.NULL)) {
            throw new IllegalStateException(sm.getString(
                    "quicClientAuth.crlLookupFailed",
                    QuicCertConfig.redactUriUserInfo(crlPath)));
        }
        String adjusted;
        try {
            adjusted = SSLHostConfig.adjustRelativePath(crlPath);
        } catch (java.io.FileNotFoundException e) {
            throw new IllegalStateException(sm.getString(
                    "quicClientAuth.crlLoadFailed",
                    QuicCertConfig.redactUriUserInfo(crlPath)),
                    QuicCertConfig.redactThrowable(e));
        }
        if (QuicBindings.X509_LOOKUP_ctrl(lookup, QuicBindings.X509_L_ADD_DIR,
                arena.allocateFrom(adjusted), QuicBindings.X509_FILETYPE_PEM,
                MemorySegment.NULL) != 1) {
            throw new IllegalStateException(sm.getString(
                    "quicClientAuth.crlLoadFailed",
                    QuicCertConfig.redactUriUserInfo(crlPath)));
        }
    }


    private static MemorySegment loadNativeClientCaNames(String hostName,
            String caFile, String caPath, Arena arena) {
        if (caFile == null && caPath == null) {
            return MemorySegment.NULL;
        }
        MemorySegment names = QuicBindings.OPENSSL_sk_new_null();
        if (names.equals(MemorySegment.NULL)) {
            throw new IllegalStateException(sm.getString(
                    "quicClientAuth.clientCaNamesFailed", hostName));
        }
        boolean success = false;
        Throwable failure = null;
        try {
            if (caFile != null) {
                try {
                    String adjusted = SSLHostConfig.adjustRelativePath(caFile);
                    if (openssl_h.SSL_add_file_cert_subjects_to_stack(names,
                            arena.allocateFrom(adjusted)) != 1) {
                        log.warn(sm.getString("quicClientAuth.clientCaFileNamesFailed",
                                hostName, QuicCertConfig.redactUriUserInfo(caFile)));
                    }
                } catch (java.io.FileNotFoundException e) {
                    // The CA names are only a certificate-selection hint. A
                    // location that disappears after the store was loaded must
                    // not abort an otherwise usable client-auth snapshot.
                    log.warn(sm.getString("quicClientAuth.clientCaFileNamesFailed",
                            hostName, QuicCertConfig.redactUriUserInfo(caFile)));
                }
            }
            if (caPath != null) {
                try {
                    String adjusted = SSLHostConfig.adjustRelativePath(caPath);
                    if (QuicBindings.SSL_add_dir_cert_subjects_to_stack(names,
                            arena.allocateFrom(adjusted)) != 1) {
                        log.warn(sm.getString("quicClientAuth.clientCaPathNamesFailed",
                                hostName, QuicCertConfig.redactUriUserInfo(caPath)));
                    }
                } catch (java.io.FileNotFoundException e) {
                    log.warn(sm.getString("quicClientAuth.clientCaPathNamesFailed",
                            hostName, QuicCertConfig.redactUriUserInfo(caPath)));
                }
            }
            if (openssl_h_Compatibility.OPENSSL_sk_num(names) <= 0) {
                log.warn(sm.getString("quicClientAuth.noClientCaNames", hostName));
                return MemorySegment.NULL;
            }
            success = true;
            return names;
        } catch (Throwable t) {
            failure = t;
            throw t;
        } finally {
            if (!success) {
                freeQuietly(MemorySegment.NULL, names, failure);
            }
        }
    }


    private static X509TrustManager createJavaTrustManager(String hostName,
            SSLHostConfig hostConfig, String truststoreFile,
            String truststoreAlgorithm, String trustManagerClassName,
            String crlFile, boolean revocationEnabled, int depth) throws Exception {
        if (trustManagerClassName != null) {
            Class<?> clazz = QuicClientAuthConfig.class.getClassLoader()
                    .loadClass(trustManagerClassName);
            if (!X509TrustManager.class.isAssignableFrom(clazz)) {
                throw new IllegalStateException(sm.getString(
                        "quicClientAuth.invalidTrustManagerClass", hostName,
                        trustManagerClassName));
            }
            // The trust manager is invoked from the native verify callback on
            // the QUIC poll thread. There is no safe way to complete the TLS
            // callback asynchronously, so a manager that blocks stalls the
            // whole endpoint. Warn explicitly at configuration time instead of
            // leaving operators to infer this from the callback code.
            log.warn(sm.getString("quicClientAuth.customTrustManagerInline",
                    hostName, trustManagerClassName));
            if (hostConfig.isCertificateVerificationDepthConfigured()) {
                // The custom manager owns the whole trust decision, so the
                // depth applied at QuicCertificateManager has no effect. Warn
                // like the sibling non-PKIX path instead of silently
                // ignoring an explicitly configured security setting.
                log.warn(sm.getString("quicClientAuth.depthIgnoredTrustManager",
                        hostName, trustManagerClassName));
            }
            return (X509TrustManager) clazz.getConstructor().newInstance();
        }

        String truststoreFileForLog = truststoreFile == null ? "none" :
                QuicCertConfig.redactUriUserInfo(truststoreFile);
        KeyStore trustStore;
        try {
            trustStore = hostConfig.getTruststore();
        } catch (IOException e) {
            throw new IllegalStateException(sm.getString(
                    "quicClientAuth.trustStoreLoadFailed", hostName,
                    truststoreFileForLog), QuicCertConfig.redactThrowable(e));
        }
        if (trustStore == null) {
            throw new IllegalStateException(sm.getString(
                    "quicClientAuth.trustStoreLoadFailed", hostName,
                    truststoreFileForLog));
        }
        if (crlFile != null) {
            // LocalCrlTrustManager checks revocation only for the certificates
            // the peer presents. Intermediates supplied by the truststore
            // itself can join the validated PKIX path without a revocation
            // check, unlike the native X509_V_FLAG_CRL_CHECK_ALL path; warn so
            // operators can decide whether to keep such intermediates in the
            // truststore while relying on CRLs.
            int intermediates = countTruststoreIntermediates(trustStore);
            if (intermediates > 0) {
                log.warn(sm.getString("quicClientAuth.crlTruststoreIntermediates",
                        hostName, Integer.valueOf(intermediates)));
            }
        }
        String algorithm = truststoreAlgorithm == null ? "PKIX" :
                truststoreAlgorithm;
        // Reject a CRL with a non-PKIX trust-manager algorithm before parsing
        // the CRL file, so an unreadable CRL cannot mask the specific
        // crlWithNonPkixTrustManager diagnostic.
        if (!"PKIX".equalsIgnoreCase(algorithm) && crlFile != null) {
            throw new IllegalStateException(sm.getString(
                    "quicClientAuth.crlWithNonPkixTrustManager", hostName,
                    algorithm));
        }
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(algorithm);
        Collection<? extends CRL> crls = null;
        if (crlFile != null) {
            try {
                crls = getCRLs(crlFile);
            } catch (IOException | CertificateException | CRLException e) {
                throw new IllegalStateException(sm.getString(
                        "quicClientAuth.crlLoadFailed",
                        QuicCertConfig.redactUriUserInfo(crlFile)),
                        QuicCertConfig.redactThrowable(e));
            }
            // LocalCrlTrustManager evaluates every configured CRL as a
            // complete CRL. A delta CRL only lists revocations since its base
            // CRL, so treating it as complete would under-report revocations
            // (a certificate revoked before the delta's coverage window would
            // pass). OpenSSL's native path is delta-aware; this Java path is
            // not, so reject delta CRLs fail-closed at build time.
            for (CRL crl : crls) {
                if (crl instanceof X509CRL x509Crl &&
                        x509Crl.getExtensionValue(DELTA_CRL_OID) != null) {
                    throw new IllegalStateException(sm.getString(
                            "quicClientAuth.deltaCrlUnsupported", hostName,
                            QuicCertConfig.redactUriUserInfo(crlFile)));
                }
            }
            if (crls.isEmpty()) {
                // An empty/certificate-free CRL file would otherwise pass the
                // build and fail every non-self-signed client certificate at
                // handshake time. Surface the misconfiguration at bind/reload.
                throw new IllegalStateException(sm.getString(
                        "quicClientAuth.emptyCrlFile", hostName,
                        QuicCertConfig.redactUriUserInfo(crlFile)));
            }
        }
        if ("PKIX".equalsIgnoreCase(algorithm)) {
            PKIXBuilderParameters params = new PKIXBuilderParameters(trustStore,
                    new X509CertSelector());
            params.setMaxPathLength(depth);
            // Do not add the CRLs to the PKIX parameters: revocation is
            // evaluated locally after the chain has been validated (see
            // LocalCrlTrustManager), the JDK's non-legacy PKIX revocation
            // checker fetches CRLs from the client certificate's CRL
            // distribution points with synchronous HTTP(S) requests on the
            // QUIC poll thread, and a plain truststore path must not try to
            // fetch OCSP/CRL status during the handshake either. With
            // setRevocationEnabled(false) a CertStore added here would be
            // inert anyway.
            params.setRevocationEnabled(false);
            tmf.init(new CertPathTrustManagerParameters(params));
        } else {
            tmf.init(trustStore);
            if (hostConfig.isCertificateVerificationDepthConfigured()) {
                log.warn(sm.getString("quicClientAuth.depthIgnored", hostName,
                        algorithm));
            }
        }
        X509TrustManager trustManager = null;
        for (TrustManager manager : tmf.getTrustManagers()) {
            if (manager instanceof X509TrustManager x509TrustManager) {
                trustManager = x509TrustManager;
                break;
            }
        }
        if (trustManager == null) {
            throw new IllegalStateException(sm.getString(
                    "quicClientAuth.trustManagerMissing", hostName));
        }
        if (crlFile != null || revocationEnabled) {
            // getCRLs() never returns null; this path is only reached when a
            // CRL source is configured (revocationEnabled without a CRL is
            // rejected earlier), so the explicit empty-list fallback was
            // unreachable.
            return new LocalCrlTrustManager(trustManager, crls);
        }
        return trustManager;
    }


    /**
     * Counts truststore entries that are CA certificates and not self-issued:
     * candidate intermediates that PKIX path building may use without a
     * subsequent revocation check (see the class javadoc). The implementation
     * uses subject/issuer DN equality, so self-issued cross-signed
     * certificates are excluded as well. Diagnostics only; an unreadable entry
     * is skipped.
     *
     * @param trustStore the loaded Java truststore
     * @return the number of candidate intermediate CA entries
     */
    private static int countTruststoreIntermediates(KeyStore trustStore) {
        int count = 0;
        try {
            Enumeration<String> aliases = trustStore.aliases();
            while (aliases.hasMoreElements()) {
                String alias = aliases.nextElement();
                try {
                    if (!trustStore.isCertificateEntry(alias)) {
                        continue;
                    }
                    Certificate certificate = trustStore.getCertificate(alias);
                    if (!(certificate instanceof X509Certificate x509Certificate)) {
                        continue;
                    }
                    if (x509Certificate.getBasicConstraints() >= 0 &&
                            !x509Certificate.getSubjectX500Principal().equals(
                                    x509Certificate.getIssuerX500Principal())) {
                        count++;
                    }
                } catch (Exception e) {
                    // Skip only the unreadable entry so the remaining truststore
                    // entries are still counted for the intermediate warning.
                    if (log.isDebugEnabled()) {
                        log.debug(sm.getString(
                                "quicClientAuth.truststoreAliasInspectError",
                                QuicCertConfig.redactUriUserInfo(alias)),
                                QuicCertConfig.redactThrowable(e));
                    }
                }
            }
        } catch (Exception e) {
            if (log.isDebugEnabled()) {
                log.debug(sm.getString(
                        "quicClientAuth.truststoreInspectError"),
                        QuicCertConfig.redactThrowable(e));
            }
        }
        return count;
    }


    /**
     * Applies the configured CRLs on top of a JDK PKIX trust manager. Only the
     * certificates in the chain presented by the peer are checked; a
     * truststore-supplied intermediate that PKIX uses while building the
     * validated path is not revocation-checked (see the class javadoc; the
     * native path's {@code X509_V_FLAG_CRL_CHECK_ALL} covers the whole
     * validated chain).
     * <p>
     * The JDK's non-legacy PKIX revocation checker downloads CRLs from the CRL
     * distribution points of the presented client certificate (synchronous
     * HTTP(S) requests on the QUIC poll thread); this wrapper keeps the
     * handshake network-free and fail-closed, matching the configured-CRL-only
     * semantics documented on the class. The CRL file is trusted administrator
     * configuration, so the check matches issuer names and serial numbers
     * without re-verifying each CRL's signature. Except for a self-issued
     * certificate that also verifies with its own public key (the self-signed
     * case), a certificate is accepted only when a currently valid CRL from the
     * configured file covers its issuer; missing or expired coverage fails the
     * handshake.
     */
    private static final class LocalCrlTrustManager implements X509TrustManager {

        private final X509TrustManager delegate;
        private final Collection<? extends CRL> crls;

        LocalCrlTrustManager(X509TrustManager delegate,
                Collection<? extends CRL> crls) {
            this.delegate = delegate;
            this.crls = crls;
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType)
                throws CertificateException {
            delegate.checkClientTrusted(chain, authType);
            checkRevocation(chain);
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType)
                throws CertificateException {
            delegate.checkServerTrusted(chain, authType);
            checkRevocation(chain);
        }

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return delegate.getAcceptedIssuers();
        }

        private void checkRevocation(X509Certificate[] chain)
                throws CertificateException {
            java.util.Date now = new java.util.Date();
            for (X509Certificate cert : chain) {
                if (cert.getSubjectX500Principal().equals(
                        cert.getIssuerX500Principal())) {
                    // Subject/issuer DN equality means self-issued, not
                    // necessarily self-signed (CA key rollover/cross-
                    // certification, RFC 5280). Only exempt a certificate that
                    // actually verifies with its own public key; a self-issued
                    // certificate signed by another key must still be checked
                    // against the configured CRLs.
                    try {
                        cert.verify(cert.getPublicKey());
                        continue;
                    } catch (java.security.GeneralSecurityException
                            | RuntimeException e) {
                        // Self-issued but not self-signed (or not verifiable):
                        // fall through to the CRL revocation check.
                    }
                }
                boolean covered = false;
                boolean revoked = false;
                for (CRL crl : crls) {
                    if (!(crl instanceof java.security.cert.X509CRL x509Crl)) {
                        continue;
                    }
                    if (!x509Crl.getIssuerX500Principal().equals(
                            cert.getIssuerX500Principal())) {
                        continue;
                    }
                    java.util.Date thisUpdate = x509Crl.getThisUpdate();
                    if (thisUpdate != null && thisUpdate.after(now)) {
                        continue;
                    }
                    java.util.Date nextUpdate = x509Crl.getNextUpdate();
                    if (nextUpdate != null && nextUpdate.before(now)) {
                        continue;
                    }
                    covered = true;
                    java.util.Set<? extends java.security.cert.X509CRLEntry>
                            entries = x509Crl.getRevokedCertificates();
                    if (entries != null) {
                        for (java.security.cert.X509CRLEntry entry : entries) {
                            if (entry.getSerialNumber().equals(
                                    cert.getSerialNumber())) {
                                revoked = true;
                                break;
                            }
                        }
                    }
                    if (revoked) {
                        break;
                    }
                }
                if (revoked) {
                    throw new CertificateException(sm.getString(
                            "quicClientAuth.certificateRevoked",
                            cert.getSubjectX500Principal()));
                }
                if (!covered) {
                    throw new CertificateException(sm.getString(
                            "quicClientAuth.crlNotCovered",
                            cert.getSubjectX500Principal()));
                }
            }
        }
    }


    private static MemorySegment loadJavaClientCaNames(String hostName,
            X509TrustManager trustManager, Arena arena) {
        X509Certificate[] issuers = trustManager.getAcceptedIssuers();
        if (issuers == null || issuers.length == 0) {
            log.warn(sm.getString("quicClientAuth.noClientCaNames", hostName));
            return MemorySegment.NULL;
        }
        MemorySegment names = QuicBindings.OPENSSL_sk_new_null();
        if (names.equals(MemorySegment.NULL)) {
            throw new IllegalStateException(sm.getString(
                    "quicClientAuth.clientCaNamesFailed", hostName));
        }
        boolean success = false;
        Throwable failure = null;
        try {
            for (X509Certificate issuer : issuers) {
                MemorySegment certificate = MemorySegment.NULL;
                Throwable certificateFailure = null;
                try {
                    byte[] encoded = issuer.getEncoded();
                    MemorySegment encodedSegment = arena.allocateFrom(
                            ValueLayout.JAVA_BYTE, encoded);
                    MemorySegment encodedPointer = arena.allocateFrom(
                            ValueLayout.ADDRESS, encodedSegment);
                    certificate = openssl_h.d2i_X509(MemorySegment.NULL,
                            encodedPointer, encoded.length);
                    if (certificate.equals(MemorySegment.NULL)) {
                        log.warn(sm.getString(
                                "quicClientAuth.clientCaNameDecodeFailed",
                                hostName, issuer.getSubjectX500Principal()));
                        continue;
                    }
                    MemorySegment subject =
                            QuicBindings.X509_get_subject_name(certificate);
                    if (subject.equals(MemorySegment.NULL)) {
                        log.warn(sm.getString(
                                "quicClientAuth.clientCaNameDecodeFailed",
                                hostName, issuer.getSubjectX500Principal()));
                        continue;
                    }
                    MemorySegment duplicate = QuicBindings.X509_NAME_dup(subject);
                    if (duplicate.equals(MemorySegment.NULL) ||
                            QuicBindings.OPENSSL_sk_push(names, duplicate) == 0) {
                        if (!duplicate.equals(MemorySegment.NULL)) {
                            QuicBindings.X509_NAME_free(duplicate);
                        }
                        throw new IllegalStateException(sm.getString(
                                "quicClientAuth.clientCaNamesFailed", hostName));
                    }
                } catch (CertificateEncodingException e) {
                    certificateFailure = e;
                    // The accepted issuers are only a certificate-selection
                    // hint. An issuer that cannot be encoded must not abort the
                    // otherwise valid trust configuration.
                    log.warn(sm.getString("quicClientAuth.clientCaNameDecodeFailed",
                            hostName, issuer.getSubjectX500Principal()));
                    continue;
                } catch (Throwable t) {
                    certificateFailure = t;
                    throw t;
                } finally {
                    freeCertificate(certificate, certificateFailure);
                }
            }
            if (openssl_h_Compatibility.OPENSSL_sk_num(names) <= 0) {
                log.warn(sm.getString("quicClientAuth.noClientCaNames", hostName));
                return MemorySegment.NULL;
            }
            success = true;
            return names;
        } catch (Throwable t) {
            failure = t;
            throw t;
        } finally {
            if (!success) {
                freeQuietly(MemorySegment.NULL, names, failure);
            }
        }
    }


    private static Collection<? extends CRL> getCRLs(String crlFile)
            throws IOException, CertificateException, CRLException {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        try (InputStream is = ConfigFileLoader.getSource()
                .getResource(crlFile).getInputStream()) {
            return cf.generateCRLs(is);
        }
    }


    /**
     * Releases the native resources owned by this snapshot. Idempotent. Every
     * resource is attempted even if an earlier free fails. A failed native free
     * is not retried because the binding may already have released the object,
     * and retrying it could double-free it.
     */
    public synchronized void free() {
        if (freed) {
            return;
        }
        freed = true;
        freeQuietly(verifyStore, clientCaNames, null);
    }


    private static void freeQuietly(MemorySegment store, MemorySegment names,
            Throwable original) {
        if (original != null && !(original instanceof Error)) {
            // Keep ordinary build failures in the cleanup chain without
            // retaining an unsafe cause/suppression graph. Fatal Errors are
            // left intact so their type and propagation semantics are retained.
            original = QuicCertConfig.redactThrowable(original);
        }
        Throwable cleanupFailure = null;
        try {
            if (!names.equals(MemorySegment.NULL)) {
                freeClientCaNames(names);
            }
        } catch (Throwable t) {
            cleanupFailure = mergeCleanupFailures(cleanupFailure, t);
        }
        try {
            if (!store.equals(MemorySegment.NULL)) {
                QuicBindings.X509_STORE_free(store);
            }
        } catch (Throwable t) {
            cleanupFailure = mergeCleanupFailures(cleanupFailure, t);
        }
        if (cleanupFailure != null) {
            try {
                log.warn(sm.getString("quicClientAuth.freeError"),
                        QuicCertConfig.redactThrowable(cleanupFailure));
            } catch (Throwable t) {
                cleanupFailure = mergeCleanupFailures(cleanupFailure, t);
            }
        }
        // Keep the original build/configuration failure in the failure chain.
        // A fatal cleanup failure remains primary when necessary so the
        // endpoint's fatal-binding policy still fails the generation closed.
        Throwable failure = mergeCleanupFailures(original, cleanupFailure);
        if (failure != null) {
            propagateFatalFreeFailure(failure);
        }
    }


    private static Throwable mergeCleanupFailures(Throwable first, Throwable next) {
        if (first == null) {
            return next;
        }
        if (next == null || first == next) {
            return first;
        }
        Throwable selected = first;
        Throwable suppressed = next;
        if (isVmCleanupFailure(next) && !isVmCleanupFailure(first) ||
                !isFatalCleanupFailure(first) && isFatalCleanupFailure(next)) {
            selected = next;
            suppressed = first;
        }
        selected.addSuppressed(suppressed);
        return selected;
    }


    private static boolean isFatalCleanupFailure(Throwable t) {
        return t instanceof Error && !(t instanceof StackOverflowError);
    }


    private static boolean isVmCleanupFailure(Throwable t) {
        return t instanceof VirtualMachineError && !(t instanceof StackOverflowError);
    }


    /*
     * Propagates fatal cleanup failures instead of letting handleThrowable()
     * swallow generated-binding AssertionError/LinkageError. The fatal
     * throwable and every suppressed cleanup failure are inspected, so a
     * VirtualMachineError or binding Error recorded as suppressed is not lost
     * behind an earlier ordinary failure.
     */
    private static void propagateFatalFreeFailure(Throwable fatal) {
        Throwable selected = fatal;
        for (Throwable failure : fatal.getSuppressed()) {
            if (isVmCleanupFailure(failure) && !isVmCleanupFailure(selected) ||
                    !isFatalCleanupFailure(selected) && isFatalCleanupFailure(failure)) {
                selected = failure;
            }
        }
        // Do not add fatal back to selected here. If selected was already
        // suppressed on fatal, doing so would create a suppression cycle.
        if (selected instanceof Error e && !(e instanceof StackOverflowError)) {
            throw e;
        }
    }


    private static void freeCertificate(MemorySegment certificate,
            Throwable original) {
        if (original != null && !(original instanceof Error)) {
            original = QuicCertConfig.redactThrowable(original);
        }
        try {
            if (!certificate.equals(MemorySegment.NULL)) {
                openssl_h.X509_free(certificate);
            }
        } catch (Throwable cleanupFailure) {
            propagateFatalFreeFailure(
                    mergeCleanupFailures(original, cleanupFailure));
        }
    }


    /**
     * Frees every {@code X509_NAME} in a client CA-name stack and the stack
     * itself. Accepts {@link MemorySegment#NULL}. Package-private so the
     * certificate manager's per-connection copy uses the same ownership
     * implementation.
     *
     * @param names The stack to free, or {@link MemorySegment#NULL}
     */
    static void freeClientCaNames(MemorySegment names) {
        if (names.equals(MemorySegment.NULL)) {
            return;
        }
        Throwable failure = null;
        int count = 0;
        try {
            count = openssl_h_Compatibility.OPENSSL_sk_num(names);
        } catch (Throwable t) {
            failure = t;
        }
        for (int i = 0; i < count; i++) {
            try {
                MemorySegment name = openssl_h.OPENSSL_sk_value(names, i);
                if (!name.equals(MemorySegment.NULL)) {
                    QuicBindings.X509_NAME_free(name);
                }
            } catch (Throwable t) {
                // A failed free may have released this name already. Continue
                // with the other names and the stack, but never retry this one.
                failure = mergeCleanupFailures(failure, t);
            }
        }
        try {
            QuicBindings.OPENSSL_sk_free(names);
        } catch (Throwable t) {
            failure = mergeCleanupFailures(failure, t);
        }
        if (failure != null) {
            if (failure instanceof RuntimeException e) {
                throw e;
            }
            if (failure instanceof Error e) {
                throw e;
            }
            throw new AssertionError("Native client CA-name cleanup failed", failure);
        }
    }


    private static String trimToNull(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }
}
