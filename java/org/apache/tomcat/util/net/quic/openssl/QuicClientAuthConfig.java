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
import java.security.cert.CertPathParameters;
import java.security.cert.CertPathValidator;
import java.security.cert.CertStore;
import java.security.cert.CertStoreParameters;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.CollectionCertStoreParameters;
import java.security.cert.PKIXBuilderParameters;
import java.security.cert.PKIXRevocationChecker;
import java.security.cert.X509CertSelector;
import java.security.cert.X509Certificate;
import java.util.Collection;
import java.util.EnumSet;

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
 *     trust source is configured the OpenSSL default verify paths are used;
 *     if those are not usable the bind fails.</li>
 * <li>{@code OPTIONAL_NO_CA}: a client certificate is requested but not
 *     checked against the configured CAs. Invalid validity dates and other
 *     serious verification errors are still rejected. Trust and CRL settings
 *     are ignored because there is no verified issuer chain.</li>
 * <li>{@code REQUIRED}: a client certificate is required and must verify
 *     against an explicitly configured trust source.</li>
 * </ul>
 * <p>
 * Trust material comes from exactly one source: the OpenSSL-native
 * {@code caCertificateFile}/{@code caCertificatePath} pair, or a Java
 * truststore / custom {@link X509TrustManager}. The native source uses one
 * {@code X509_STORE} per host, optionally loaded with CRLs and CRL-check
 * flags. A Java truststore uses a PKIX trust manager whose parameters carry the
 * configured CRL and a CRL-only revocation checker ({@code PREFER_CRLS} plus
 * {@code NO_FALLBACK}); a custom trust manager replaces PKIX and its CRL
 * parameters, so CRL configuration is rejected for that path. OCSP is never
 * used, and {@code OPTIONAL_NO_CA} ignores trust and CRL settings because it
 * has no verified issuer chain. CRLs are fail-closed: a configured CRL must
 * load, and a missing or expired CRL fails the handshake.
 * <p>
 * A custom {@link X509TrustManager} is invoked synchronously from the native
 * client-certificate verify callback running on the QUIC poll thread. Its
 * {@code checkClientTrusted()} implementation must be fast and must not perform
 * blocking I/O; a blocking manager stalls every connection on the endpoint for
 * the duration of the handshake. The built-in Java PKIX trust manager used for
 * a configured truststore is local and does not make network requests.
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

    /** The configured client-certificate verification mode. */
    public final SSLHostConfig.CertificateVerification verification;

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

    /** The Java truststore password, or {@code null}. */
    public final String truststorePassword;

    /** The Java truststore algorithm, or {@code null}. */
    public final String truststoreAlgorithm;

    /** The custom Java {@link X509TrustManager} class name, or {@code null}. */
    public final String trustManagerClassName;

    /** The CRL file, or {@code null}. */
    public final String certificateRevocationListFile;

    /** The OpenSSL-native CRL hash directory, or {@code null}. */
    public final String certificateRevocationListPath;

    /** Whether the Java PKIX path was asked to enable revocation checking. */
    public final boolean revocationEnabled;

    /**
     * Whether the native store or Java trust manager was built from the
     * OpenSSL-native CA file/path source.
     */
    public final boolean nativeTrust;

    /** Whether a Java trust manager implements the trust decision. */
    public final boolean javaTrust;

    /** Whether the {@code OPTIONAL_NO_CA} callback controls verification. */
    public final boolean optionalNoCa;

    /** Whether the native store has CRL checking enabled. */
    public final boolean crlCheckEnabled;

    /**
     * The per-host native {@code X509_STORE}, or {@link MemorySegment#NULL}
     * when a Java trust manager or no trust material is used.
     */
    public final MemorySegment verifyStore;

    /**
     * The Java trust manager used for verification, or {@code null} when the
     * native store or the {@code OPTIONAL_NO_CA} callback is used.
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
            String truststorePassword, String truststoreAlgorithm,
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
        this.truststorePassword = truststorePassword;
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
        String trustManagerClassName =
                trimToNull(hostConfig.getTrustManagerClassName());
        String crlFile = trimToNull(hostConfig.getCertificateRevocationListFile());
        String crlPath = trimToNull(hostConfig.getCertificateRevocationListPath());
        boolean revocationEnabled = hostConfig.getRevocationEnabled();
        int depth = hostConfig.getCertificateVerificationDepth();

        boolean nativeTrust = caFile != null || caPath != null;
        boolean javaTrust = trustManagerClassName != null ||
                truststoreFile != null;

        if (verification == SSLHostConfig.CertificateVerification.NONE) {
            if (nativeTrust || javaTrust || crlFile != null || crlPath != null ||
                    revocationEnabled) {
                log.warn(sm.getString("quicClientAuth.ignoredNone", hostName));
            }
            return new QuicClientAuthConfig(verification, depth,
                    caFile, caPath, truststoreFile,
                    trimToNull(hostConfig.getTruststoreType()),
                    trimToNull(hostConfig.getTruststoreProvider()),
                    trimToNull(hostConfig.getTruststorePassword()),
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
                    trimToNull(hostConfig.getTruststorePassword()),
                    trimToNull(hostConfig.getTruststoreAlgorithm()),
                    trustManagerClassName, crlFile, crlPath, revocationEnabled,
                    false, false, true, false, MemorySegment.NULL, null,
                    MemorySegment.NULL);
        }

        // OPTIONAL and REQUIRED: a verifiable trust source is needed.
        if (!javaTrust) {
            // SSLHostConfig.setTrustStore(KeyStore) configures a Java trust
            // source without setting truststoreFile or a custom manager.
            javaTrust = hasInMemoryTrustStore(hostConfig);
        }
        if (nativeTrust && javaTrust) {
            throw new IllegalStateException(sm.getString(
                    "quicClientAuth.ambiguousTrustSource", hostName));
        }
        if (javaTrust && crlPath != null) {
            // The hash directory is an OpenSSL-native CRL lookup; Java PKIX
            // consumes the configured CRL file through its CertStore instead.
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
                        truststoreFile, hostConfig.getTruststoreType(),
                        hostConfig.getTruststoreProvider(),
                        hostConfig.getTruststorePassword(),
                        hostConfig.getTruststoreAlgorithm(),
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
            freeQuietly(store, clientCaNames);
            throw e;
        } catch (Throwable t) {
            ExceptionUtils.handleThrowable(t);
            freeQuietly(store, clientCaNames);
            throw new IllegalStateException(sm.getString(
                    "quicClientAuth.buildError", hostName), t);
        }
        try {
            return new QuicClientAuthConfig(verification, depth, caFile,
                    caPath, truststoreFile,
                    trimToNull(hostConfig.getTruststoreType()),
                    trimToNull(hostConfig.getTruststoreProvider()),
                    trimToNull(hostConfig.getTruststorePassword()),
                    trimToNull(hostConfig.getTruststoreAlgorithm()),
                    trustManagerClassName, crlFile, crlPath, revocationEnabled,
                    nativeTrust, javaTrust, false, crlCheckEnabled, store,
                    trustManager, clientCaNames);
        } catch (RuntimeException | Error t) {
            // The snapshot constructor only assigns fields, but even an
            // OutOfMemoryError there must release the native store and CA-name
            // stack that the caller has not yet taken ownership of.
            freeQuietly(store, clientCaNames);
            throw t;
        }
    }


    /**
     * Creates the per-host native trust store. With no configured CA source
     * the OpenSSL default verify paths are loaded; a failure to load either
     * the configured source or the defaults is fatal.
     */
    private static MemorySegment createNativeStore(String hostName,
            String caFile, String caPath, String crlFile, String crlPath,
            Arena arena) throws java.io.FileNotFoundException {
        MemorySegment store = QuicBindings.X509_STORE_new();
        if (store.equals(MemorySegment.NULL)) {
            throw new IllegalStateException(sm.getString(
                    "quicClientAuth.storeCreateFailed", hostName));
        }
        try {
            MemorySegment fileSegment = caFile == null ? MemorySegment.NULL :
                    arena.allocateFrom(SSLHostConfig.adjustRelativePath(caFile));
            MemorySegment pathSegment = caPath == null ? MemorySegment.NULL :
                    arena.allocateFrom(SSLHostConfig.adjustRelativePath(caPath));
            if (caFile == null && caPath == null) {
                if (QuicBindings.X509_STORE_set_default_paths(store) != 1) {
                    throw new IllegalStateException(sm.getString(
                            "quicClientAuth.defaultTrustStoreFailed", hostName));
                }
            } else if (QuicBindings.X509_STORE_load_locations(store, fileSegment,
                    pathSegment) != 1) {
                throw new IllegalStateException(sm.getString(
                        "quicClientAuth.caLoadFailed", hostName,
                        caFile != null ? caFile : caPath));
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
                        openssl_h.X509_V_FLAG_CRL_CHECK_ALL();
                if (openssl_h.X509_STORE_set_flags(store, flags) != 1) {
                    throw new IllegalStateException(sm.getString(
                            "quicClientAuth.crlFlagsFailed", hostName));
                }
            }
            return store;
        } catch (Throwable t) {
            ExceptionUtils.handleThrowable(t);
            QuicBindings.X509_STORE_free(store);
            throw t;
        }
    }


    private static void loadNativeCrl(MemorySegment store, String crlFile,
            Arena arena) throws java.io.FileNotFoundException {
        MemorySegment lookup = openssl_h.X509_STORE_add_lookup(store,
                openssl_h.X509_LOOKUP_file());
        if (lookup.equals(MemorySegment.NULL)) {
            throw new IllegalStateException(sm.getString(
                    "quicClientAuth.crlLookupFailed", crlFile));
        }
        String adjusted = SSLHostConfig.adjustRelativePath(crlFile);
        if (QuicBindings.X509_LOOKUP_ctrl(lookup, QuicBindings.X509_L_FILE_LOAD,
                arena.allocateFrom(adjusted), QuicBindings.X509_FILETYPE_PEM,
                MemorySegment.NULL) != 1) {
            throw new IllegalStateException(sm.getString(
                    "quicClientAuth.crlLoadFailed", crlFile));
        }
    }


    private static void loadNativeCrlDirectory(MemorySegment store, String crlPath,
            Arena arena) throws java.io.FileNotFoundException {
        MemorySegment lookup = openssl_h.X509_STORE_add_lookup(store,
                openssl_h.X509_LOOKUP_hash_dir());
        if (lookup.equals(MemorySegment.NULL)) {
            throw new IllegalStateException(sm.getString(
                    "quicClientAuth.crlLookupFailed", crlPath));
        }
        String adjusted = SSLHostConfig.adjustRelativePath(crlPath);
        if (QuicBindings.X509_LOOKUP_ctrl(lookup, QuicBindings.X509_L_ADD_DIR,
                arena.allocateFrom(adjusted), QuicBindings.X509_FILETYPE_PEM,
                MemorySegment.NULL) != 1) {
            throw new IllegalStateException(sm.getString(
                    "quicClientAuth.crlLoadFailed", crlPath));
        }
    }


    private static MemorySegment loadNativeClientCaNames(String hostName,
            String caFile, String caPath, Arena arena)
            throws java.io.FileNotFoundException {
        if (caFile == null && caPath == null) {
            return MemorySegment.NULL;
        }
        MemorySegment names = QuicBindings.OPENSSL_sk_new_null();
        if (names.equals(MemorySegment.NULL)) {
            throw new IllegalStateException(sm.getString(
                    "quicClientAuth.clientCaNamesFailed", hostName));
        }
        boolean success = false;
        try {
            if (caFile != null &&
                    openssl_h.SSL_add_file_cert_subjects_to_stack(names,
                            arena.allocateFrom(SSLHostConfig.adjustRelativePath(caFile))) != 1) {
                log.warn(sm.getString("quicClientAuth.clientCaFileNamesFailed",
                        hostName, caFile));
            }
            if (caPath != null &&
                    QuicBindings.SSL_add_dir_cert_subjects_to_stack(names,
                            arena.allocateFrom(SSLHostConfig.adjustRelativePath(caPath))) != 1) {
                log.warn(sm.getString("quicClientAuth.clientCaPathNamesFailed",
                        hostName, caPath));
            }
            if (openssl_h_Compatibility.OPENSSL_sk_num(names) <= 0) {
                log.warn(sm.getString("quicClientAuth.noClientCaNames", hostName));
                return MemorySegment.NULL;
            }
            success = true;
            return names;
        } finally {
            if (!success) {
                freeClientCaNames(names);
            }
        }
    }


    private static X509TrustManager createJavaTrustManager(String hostName,
            SSLHostConfig hostConfig, String truststoreFile, String truststoreType,
            String truststoreProvider, String truststorePassword,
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
            return (X509TrustManager) clazz.getConstructor().newInstance();
        }

        KeyStore trustStore = hostConfig.getTruststore();
        if (trustStore == null) {
            throw new IllegalStateException(sm.getString(
                    "quicClientAuth.trustStoreLoadFailed", hostName,
                    truststoreFile == null ? "none" : truststoreFile));
        }
        String algorithm = truststoreAlgorithm == null ? "PKIX" :
                truststoreAlgorithm;
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(algorithm);
        if ("PKIX".equalsIgnoreCase(algorithm)) {
            PKIXBuilderParameters params = new PKIXBuilderParameters(trustStore,
                    new X509CertSelector());
            params.setMaxPathLength(depth);
            if (crlFile != null) {
                Collection<? extends CRL> crls = getCRLs(crlFile);
                CertStoreParameters csp =
                        new CollectionCertStoreParameters(crls);
                params.addCertStore(CertStore.getInstance("Collection", csp));
            }
            if (crlFile != null || revocationEnabled) {
                // CRL-only revocation: prefer CRLs and never fall back to
                // OCSP (QUIC must not make an OCSP HTTP request). A missing
                // or expired CRL therefore fails the handshake.
                PKIXRevocationChecker checker = (PKIXRevocationChecker)
                        CertPathValidator.getInstance("PKIX")
                                .getRevocationChecker();
                checker.setOptions(EnumSet.of(
                        PKIXRevocationChecker.Option.PREFER_CRLS,
                        PKIXRevocationChecker.Option.NO_FALLBACK));
                params.addCertPathChecker(checker);
                params.setRevocationEnabled(true);
            } else {
                // PKIXBuilderParameters enables revocation checking by
                // default; a plain truststore path must not try to fetch
                // OCSP/CRL status during the QUIC handshake.
                params.setRevocationEnabled(false);
            }
            CertPathParameters certPathParameters = params;
            tmf.init(new CertPathTrustManagerParameters(certPathParameters));
        } else {
            tmf.init(trustStore);
            if (crlFile != null) {
                throw new IllegalStateException(sm.getString(
                        "quicClientAuth.crlWithNonPkixTrustManager", hostName,
                        algorithm));
            }
            if (hostConfig.isCertificateVerificationDepthConfigured()) {
                log.warn(sm.getString("quicClientAuth.depthIgnored", hostName,
                        algorithm));
            }
        }
        for (TrustManager manager : tmf.getTrustManagers()) {
            if (manager instanceof X509TrustManager x509TrustManager) {
                return x509TrustManager;
            }
        }
        throw new IllegalStateException(sm.getString(
                "quicClientAuth.trustManagerMissing", hostName));
    }


    private static MemorySegment loadJavaClientCaNames(String hostName,
            X509TrustManager trustManager, Arena arena)
            throws java.security.cert.CertificateEncodingException {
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
        try {
            for (X509Certificate issuer : issuers) {
                MemorySegment certificate = MemorySegment.NULL;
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
                } finally {
                    if (!certificate.equals(MemorySegment.NULL)) {
                        openssl_h.X509_free(certificate);
                    }
                }
            }
            if (openssl_h_Compatibility.OPENSSL_sk_num(names) <= 0) {
                log.warn(sm.getString("quicClientAuth.noClientCaNames", hostName));
                return MemorySegment.NULL;
            }
            success = true;
            return names;
        } finally {
            if (!success && !names.equals(MemorySegment.NULL)) {
                freeClientCaNames(names);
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
     * Releases the native resources owned by this snapshot. Idempotent.
     */
    public synchronized void free() {
        if (freed) {
            return;
        }
        freed = true;
        if (!clientCaNames.equals(MemorySegment.NULL)) {
            try {
                freeClientCaNames(clientCaNames);
            } catch (Throwable t) {
                ExceptionUtils.handleThrowable(t);
                log.warn(sm.getString("quicClientAuth.freeError"), t);
            }
        }
        if (!verifyStore.equals(MemorySegment.NULL)) {
            try {
                QuicBindings.X509_STORE_free(verifyStore);
            } catch (Throwable t) {
                ExceptionUtils.handleThrowable(t);
                log.warn(sm.getString("quicClientAuth.freeError"), t);
            }
        }
    }


    private static void freeQuietly(MemorySegment store, MemorySegment names) {
        if (!names.equals(MemorySegment.NULL)) {
            try {
                freeClientCaNames(names);
            } catch (Throwable t) {
                ExceptionUtils.handleThrowable(t);
                log.warn(sm.getString("quicClientAuth.freeError"), t);
            }
        }
        if (!store.equals(MemorySegment.NULL)) {
            try {
                QuicBindings.X509_STORE_free(store);
            } catch (Throwable t) {
                ExceptionUtils.handleThrowable(t);
                log.warn(sm.getString("quicClientAuth.freeError"), t);
            }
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
        int count = openssl_h_Compatibility.OPENSSL_sk_num(names);
        for (int i = 0; i < count; i++) {
            MemorySegment name = openssl_h.OPENSSL_sk_value(names, i);
            if (!name.equals(MemorySegment.NULL)) {
                QuicBindings.X509_NAME_free(name);
            }
        }
        QuicBindings.OPENSSL_sk_free(names);
    }


    private static boolean hasInMemoryTrustStore(SSLHostConfig hostConfig) {
        try {
            return hostConfig.getTruststore() != null;
        } catch (IOException ioe) {
            // getTruststore() only performs I/O when truststoreFile is set,
            // and callers short-circuit that case before calling this method.
            throw new IllegalStateException(sm.getString(
                    "quicClientAuth.trustStoreLoadFailed",
                    hostConfig.getHostName(), "in-memory"), ioe);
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
