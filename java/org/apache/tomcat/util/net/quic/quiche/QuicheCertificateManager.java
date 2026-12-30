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

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collection;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Supplier;

import org.apache.juli.logging.Log;
import org.apache.juli.logging.LogFactory;
import org.apache.tomcat.util.file.ConfigFileLoader;
import org.apache.tomcat.util.file.ConfigurationSource;
import org.apache.tomcat.util.net.SSLHostConfig;
import org.apache.tomcat.util.net.SSLHostConfigCertificate;
import org.apache.tomcat.util.net.quic.QuicProtocol;
import org.apache.tomcat.util.res.StringManager;

/**
 * Owns the {@code quiche_config} of the endpoint: the ALPN list, the
 * resolved default-host certificate entry and the rebuild/swap lifecycle.
 * <p>
 * A {@code quiche_config} carries exactly one certificate chain and one
 * private key (BoringSSL {@code SSL_CTX_use_certificate_chain_file} /
 * {@code SSL_CTX_use_PrivateKey_file}; a repeated load replaces the first),
 * so the endpoint serves the default host with a single certificate entry: the
 * RSA-typed entry when one is configured (widest client support), otherwise
 * the first configured entry; further entries are ignored with a warning. When
 * the entry references a separate chain file and the certificate file contains
 * only the leaf, the manager materializes one concatenated PEM (leaf +
 * intermediates) for quiche to load. If the certificate file already contains
 * multiple certificates, the configured chain file is ignored with a warning.
 * <p>
 * Client-certificate authentication supports {@code NONE} and
 * {@code OPTIONAL} only. For {@code OPTIONAL} the config loads the supported
 * native CA file/directory and enables {@code quiche_config_verify_peer(true)}:
 * a client certificate is requested, a presented certificate must verify, and a
 * client that presents none is still accepted (the quiche/BoringSSL server
 * {@code SSL_VERIFY_PEER} semantics). {@code OPTIONAL_NO_CA}, {@code REQUIRED},
 * Java truststores/custom trust managers, CRL/revocation configuration and a
 * configured verification depth are rejected at bind/reload time instead of
 * being silently downgraded. With {@code NONE}, configured trust/CRL/revocation
 * material is ignored with a warning because no client certificate is requested
 * or verified. One corner case is accepted deliberately: an inherited
 * JVM-default {@code javax.net.ssl.trustStore} on its own is treated as no host
 * Java trust source because the inherited file is irrelevant to the host and
 * quiche cannot use it. An explicitly configured in-memory {@code KeyStore}
 * is always rejected for {@code OPTIONAL}, even when that inherited file is
 * also present; {@code OPTIONAL} still requires a native CA location. OCSP is
 * rejected for QUIC because no synchronous OCSP request may be made during
 * the handshake.
 * <p>
 * quiche always issues TLS 1.3 session tickets and manages its own session
 * cache. The OpenSSL-only {@code disableSessionTickets} setting and non-default
 * {@code sessionCacheSize}/{@code sessionTimeout} values are rejected at
 * build time rather than being silently ignored. The default values (and
 * {@code -1}, meaning the implementation default) retain quiche's native
 * session policy. This does not claim to reproduce OpenSSL's session policy;
 * strict ticket/cache control requires a native transport redesign.
 * <p>
 * Note that quiche's {@code Config::new()} always loads the system default CA
 * store into its TLS context (there is no C API to suppress it), and the
 * configured CA location is added on top of it. For {@code OPTIONAL}
 * client-certificate verification, a certificate chaining to any system CA
 * therefore verifies in addition to one chaining to the configured CA. A
 * warning is logged at config build time. Unlike the OpenSSL QUIC transport,
 * this transport requires an explicit native CA location; the implicit system
 * store is not a substitute for that configuration, but remains additive.
 * Strict CA-only verification requires the OpenSSL QUIC transport.
 * <p>
 * The configured certificate file is passed to the native BoringSSL PEM
 * loader after a Java-side certificate pre-parse (needed for chain
 * detection). That pre-parse rejects private-key PEM blocks, so
 * {@code certificateFile} must contain certificate(s) only; a combined
 * certificate+private-key file fails the build with a certificate-parse
 * error (fail-closed). Supply the private key via
 * {@code certificateKeyFile}; the key must be an unencrypted PEM because
 * quiche 0.30.1 exposes no password callback for its PEM key loader. A
 * non-empty {@code certificateKeyPassword} or a non-blank
 * {@code certificateKeyPasswordFile} is rejected fail-closed at build time.
 * <p>
 * Relative {@code certificateFile}, {@code certificateKeyFile},
 * {@code certificateChainFile} and {@code caCertificateFile} values resolve
 * through the configured {@code ConfigFileLoader} source (normally
 * {@code CATALINA_BASE} in Tomcat, JVM working directory with the default
 * {@code ConfigurationSource}, and with URI/classpath support), while a
 * relative {@code caCertificatePath} is adjusted by
 * {@code SSLHostConfig.adjustRelativePath()} against {@code CATALINA_BASE};
 * see the HTTP/3 configuration documentation.
 * <p>
 * The config swap/free is serialized by this manager's monitor (like the
 * OpenSSL transport's {@code QuicCertificateManager.swapConfig}); when the
 * poll thread is running, the swap is additionally serialized on that thread
 * so it cannot race an accept. Existing connections keep the config they
 * were created with (a {@code quiche_conn} holds its own reference on the TLS
 * material), new accepts use the new generation. On reload the (blocking)
 * build runs {@link #prepareConfig} off the poll thread and only the fast
 * {@link #installConfig} swap is submitted to the poll thread, so the slow
 * file/native work never stalls the packet loop. When no poll loop is
 * running, the endpoint's certificate lifecycle lock serializes a direct
 * install with start-up and unbind.
 */
class QuicheCertificateManager {

    private static final Log log = LogFactory.getLog(QuicheCertificateManager.class);
    private static final StringManager sm =
            StringManager.getManager(QuicheEndpoint.class);

    /**
     * Server-advertised limit for client-initiated unidirectional streams.
     * HTTP/3 needs three (control, QPACK encoder, QPACK decoder). Keep a
     * small headroom for unknown/grease streams. Per-stream read buffers are
     * small initially: each client uni stream starts with
     * min(readBufferSize, UNI_INITIAL_READ_BUFFER_SIZE) and only identified
     * (non-discarded) streams grow to {@code readBufferSize} when the initial
     * buffer fills, so the limit of 16 bounds the aggregate per-connection
     * stream/bookkeeping cost without preallocating a full buffer per opened
     * stream.
     */
    private static final long INITIAL_MAX_STREAMS_UNI = 16;

    private static final long INITIAL_MAX_DATA = 16L * 1024 * 1024;

    private static final long INITIAL_MAX_STREAM_DATA = 16L * 1024 * 1024;

    /** The default SSLHostConfig session timeout, in seconds. */
    private static final int DEFAULT_SESSION_TIMEOUT = 86400;

    private final Supplier<QuicProtocol> protocolSupplier;

    /**
     * The current configuration generation. Immutable once published; read
     * by the poll thread when accepting connections.
     */
    private volatile Config config;

    /**
     * Set by {@link #release()} and cleared by {@link #initialize()}. The
     * current configuration can be installed or released concurrently on
     * lifecycle and JMX threads, so this flag is guarded by this object's
     * monitor together with the read/set/free sequence. An install that
     * arrives after release owns the supplied generation and must free it;
     * otherwise it would leak a config nothing will ever release.
     */
    private boolean released;

    private final AtomicLong generation = new AtomicLong();

    QuicheCertificateManager(Supplier<QuicProtocol> protocolSupplier) {
        this.protocolSupplier = protocolSupplier;
    }


    /**
     * An immutable configuration generation: the native config pointer plus
     * the materialized PEM file backing it (if any).
     */
    static final class Config {
        private final MemorySegment ptr;
        private final File materializedPem;
        private final File materializedCa;
        private final long generation;
        // The reload trigger that built this generation; part of the object
        // so the install-time log line names the trigger of the generation
        // actually installed, not of whichever reload submitted the task
        // (two racing reloads otherwise mismatch reason and generation).
        // Null for the generation built by initialize().
        private final String reason;

        Config(MemorySegment ptr, File materializedPem,
                File materializedCa, long generation, String reason) {
            this.ptr = ptr;
            this.materializedPem = materializedPem;
            this.materializedCa = materializedCa;
            this.generation = generation;
            this.reason = reason;
        }
    }


    MemorySegment getConfig() {
        Config c = config;
        return c == null ? MemorySegment.NULL : c.ptr;
    }


    /**
     * Builds and installs the initial configuration. Called from
     * {@code bind()} before the poll thread exists. A generation left over
     * from a previous bind of a restarted (not recreated) endpoint is
     * superseded and freed here. Bind runs with the poll loop stopped, so no
     * accept can race the free; existing connections may still hold the old
     * native TLS material through their own BoringSSL reference. Callers must
     * not invoke this while the poll thread is running - use
     * {@link #prepareConfig} plus {@link #installConfig} for reloads.
     *
     * @param sslHostConfig The default host configuration
     *
     * @throws IOException If the configuration (certificate, key, ALPN)
     *                     could not be built
     */
    synchronized void initialize(SSLHostConfig sslHostConfig) throws IOException {
        Config newConfig = buildConfig(sslHostConfig, null);
        Config old = config;
        config = newConfig;
        released = false;
        if (old != null) {
            freeConfig(old);
        }
    }


    /**
     * Builds a new configuration generation from the current host
     * configuration without installing it. Runs the file I/O (certificate
     * files, materialized PEM) and the native parsing, so it must NOT be
     * called on the endpoint's poll thread; the caller installs the result
     * with {@link #installConfig} on the poll thread and frees an unused
     * result with {@link #discardPrepared}.
     *
     * @param sslHostConfig The (new) default host configuration
     * @param reason        A short description of the reload trigger (log)
     *
     * @return The (not yet installed) configuration generation
     *
     * @throws IOException If the new configuration could not be built (the
     *                     previous configuration stays in place)
     */
    Config prepareConfig(SSLHostConfig sslHostConfig, String reason) throws IOException {
        try {
            return buildConfig(sslHostConfig, reason);
        } catch (IOException e) {
            log.warn(sm.getString("quicheEndpoint.certificateReloadFailed", reason), e);
            throw e;
        }
    }


    /**
     * Installs a prepared configuration generation as the current one. Must
     * run on the poll thread (or with the poll loop stopped) so the swap is
     * serialized with connection accepts. This is a fast operation (a field
     * swap, freeing the superseded generation and a log line) and is what
     * the endpoint's reload path submits as a poll task.
     *
     * @param newConfig A generation from {@link #prepareConfig}, not yet
     *                  installed or discarded. Its stored reason names the
     *                  reload trigger in the log line.
     *
     * @return {@code true} if the generation was installed; {@code false} if
     *         the manager had already been released. On a {@code false}
     *         return the manager has freed {@code newConfig}, so the caller
     *         must not discard it again.
     */
    synchronized boolean installConfig(Config newConfig) {
        if (released) {
            // A swap after release() would install a generation that nothing
            // will ever free (the unbind cleanup has already run). Discard it
            // here and report that ownership was consumed.
            freeConfig(newConfig);
            log.info(sm.getString("quicheEndpoint.certificateInstallAfterRelease",
                    Long.valueOf(newConfig.generation)));
            return false;
        }
        Config old = config;
        config = newConfig;
        if (old != null) {
            // A quiche_conn takes its own reference on the TLS material at
            // creation (SSL_new up-refs the SSL_CTX), so freeing the config
            // here cannot affect live connections; accepts run on the same
            // thread as this swap.
            freeConfig(old);
        }
        log.info(sm.getString("quicheEndpoint.certificateReloaded",
                newConfig.reason, Long.valueOf(newConfig.generation)));
        return true;
    }


    /**
     * Frees a prepared generation that was never installed (e.g. the reload
     * task could not be submitted because the endpoint stopped).
     *
     * @param prepared A generation from {@link #prepareConfig}, not yet
     *                 installed
     */
    void discardPrepared(Config prepared) {
        freeConfig(prepared);
    }


    /**
     * Releases the current configuration and any materialized PEM file.
     * Called after the poll loop has stopped (no config user can remain).
     */
    synchronized void release() {
        Config old = config;
        config = null;
        released = true;
        if (old != null) {
            freeConfig(old);
        }
    }


    private void freeConfig(Config c) {
        Error fatalError = null;
        try {
            QuicheBindings.quiche_config_free(c.ptr);
        } catch (Throwable t) {
            if (t instanceof Error e) {
                // A failed FFM downcall raises AssertionError (or a
                // LinkageError). Do not turn a broken binding into a
                // debug-level free error: finish the Java-side file cleanup
                // below and rethrow so the endpoint's fatal-binding policy
                // can record it.
                fatalError = e;
            } else if (log.isDebugEnabled()) {
                log.debug("Error freeing quiche config generation " + c.generation, t);
            }
        }
        deleteQuietly(c.materializedPem);
        deleteQuietly(c.materializedCa);
        if (fatalError != null) {
            throw fatalError;
        }
    }


    /**
     * Resolves the single certificate entry of the default host and builds a
     * new {@code quiche_config} from it.
     *
     * @param reason The reload trigger stored with the generation for the
     *               install-time log (null for the initial build)
     */
    private Config buildConfig(SSLHostConfig sslHostConfig, String reason)
            throws IOException {
        String hostName = sslHostConfig.getHostName();
        validateSessionPolicy(sslHostConfig, hostName);
        if (!sslHostConfig.getPreSharedKeys().isEmpty()) {
            // quiche 0.30.1 exposes no pre-shared-key configuration in its C
            // API. Silently ignoring a configured PSK would drop PSK
            // authentication on a mixed host or leave a PSK-only host failing
            // with a misleading "no certificate configured" error, so reject
            // the configuration at bind/reload time instead (fail-closed, like
            // the other unsupported security settings below).
            throw new IOException(sm.getString("quicheEndpoint.pskUnsupported",
                    hostName));
        }
        String cipherSuites = sslHostConfig.getCipherSuites();
        if (cipherSuites != null) {
            // quiche 0.30.1 exposes no cipher-list control and always serves
            // the fixed built-in TLS 1.3 suite set. Accept that set in any
            // order, but reject subsets, unknown suites or exclusions rather
            // than silently ignoring an administrator restriction.
            Set<String> expected = new HashSet<>();
            for (String suite : SSLHostConfig.DEFAULT_TLS_CIPHERS_13.split(":")) {
                expected.add(suite);
            }
            Set<String> requested = new HashSet<>();
            for (String value : cipherSuites.split(":")) {
                String suite = value.trim();
                if (suite.isEmpty()) {
                    continue;
                }
                if (!expected.contains(suite) || !requested.add(suite)) {
                    throw new IOException(sm.getString(
                            "quicheEndpoint.cipherSuitesUnsupported", hostName));
                }
            }
            if (!requested.equals(expected)) {
                throw new IOException(sm.getString(
                        "quicheEndpoint.cipherSuitesUnsupported", hostName));
            }
        }
        String groups = sslHostConfig.getGroups();
        if (sslHostConfig.isGroupsExplicitlyConfigured() &&
                groups != null && !groups.trim().isEmpty()) {
            // quiche 0.30.1's binding exposes no named-group configuration,
            // so silently using BoringSSL's default group list would discard
            // an explicit security-related restriction. Fail closed.
            throw new IOException(sm.getString(
                    "quicheEndpoint.groupsUnsupported", hostName, groups));
        }
        SSLHostConfig.CertificateVerification verification =
                sslHostConfig.getCertificateVerification();
        String caFile = trimToNull(sslHostConfig.getCaCertificateFile());
        String caPath = trimToNull(sslHostConfig.getCaCertificatePath());
        boolean nativeTrust = caFile != null || caPath != null;
        String rawTruststoreFile = sslHostConfig.getTruststoreFile();
        String truststoreFile = trimToNull(rawTruststoreFile);
        String trustManagerClassName =
                trimToNull(sslHostConfig.getTrustManagerClassName());
        String jvmDefaultTruststore =
                System.getProperty("javax.net.ssl.trustStore");
        // A truststoreFile inherited from the javax.net.ssl.trustStore JVM
        // default is not a host configuration and is irrelevant to the quiche
        // transport (which has no Java trust path); only a value that differs
        // from the JVM default blocks the native-CA configuration. For an
        // inherited blank value compare the raw strings as well so an explicit
        // blank truststoreFile (raw value non-null while the JVM property is
        // unset) is still rejected below.
        boolean truststoreInherited = isInheritedJvmDefaultTruststore(
                truststoreFile, jvmDefaultTruststore) ||
                (truststoreFile == null && rawTruststoreFile != null &&
                        rawTruststoreFile.equals(jvmDefaultTruststore));
        boolean truststoreFileBlank = rawTruststoreFile != null &&
                truststoreFile == null && !truststoreInherited;
        boolean inMemoryTrust = sslHostConfig.hasInMemoryTruststore();
        // An explicitly blank or otherwise non-inherited truststoreFile must
        // not hide an in-memory KeyStore. An in-memory KeyStore is always a
        // Java trust source; only the inherited JVM-default file is ignored.
        boolean javaTrust = (truststoreFile != null && !truststoreInherited) ||
                trustManagerClassName != null || inMemoryTrust;
        String crlFile =
                trimToNull(sslHostConfig.getCertificateRevocationListFile());
        String crlPath =
                trimToNull(sslHostConfig.getCertificateRevocationListPath());
        boolean revocationEnabled = sslHostConfig.getRevocationEnabled();

        if (sslHostConfig.getOcspEnabled()) {
            // QUIC must not perform a synchronous OCSP HTTP request during
            // the handshake.
            throw new IOException(sm.getString(
                    "quicheEndpoint.ocspUnsupported", hostName));
        }

        // A blank truststoreFile is only an error when it would be the Java
        // trust source (no native CA, custom manager or in-memory KeyStore)
        // and client-auth verification is not disabled. NONE modes ignore
        // trust material; native-CA/custom-manager configurations never
        // consult the blank file.
        if (truststoreFileBlank && trustManagerClassName == null &&
                !nativeTrust && !inMemoryTrust &&
                verification != SSLHostConfig.CertificateVerification.NONE) {
            throw new IOException(sm.getString(
                    "quicheEndpoint.blankTruststoreFile", hostName));
        }

        switch (verification) {
            case NONE:
                if (caFile != null || caPath != null || javaTrust ||
                        crlFile != null || crlPath != null ||
                        revocationEnabled) {
                    log.warn(sm.getString("quicheEndpoint.ignoredNone", hostName));
                }
                break;
            case OPTIONAL:
                if (caFile == null && caPath == null) {
                    // A presented certificate must be verifiable. quiche's
                    // Config::new() loads the system default CA store, so
                    // without a configured CA the certificate would be
                    // verified against the system CAs rather than accepted
                    // unconditionally. Requiring an explicit native CA is a
                    // deliberate conservative policy: client authentication
                    // against public web CAs is almost never intended.
                    // OpenSSL-QUIC instead falls back to the default paths
                    // with a warning (see the class javadoc).
                    throw new IOException(sm.getString(
                            "quicheEndpoint.optionalRequiresCa", hostName));
                }
                if (javaTrust) {
                    // quiche's server C API exposes only native CA locations;
                    // silently ignoring a Java trust source would be a
                    // fail-open downgrade. Name the configured source so a
                    // programmatic in-memory KeyStore is diagnosed too.
                    String trustSource = trustManagerClassName != null ?
                            "trustManagerClassName" : (truststoreFile != null &&
                                    !truststoreInherited) ?
                                    "truststoreFile" : "in-memory KeyStore";
                    throw new IOException(sm.getString(
                            "quicheEndpoint.javaTrustUnsupported", hostName,
                            trustSource));
                }
                if (crlFile != null || crlPath != null || revocationEnabled) {
                    // quiche 0.30.1 exposes no CRL-check control, so a CRL
                    // configuration cannot be honoured.
                    throw new IOException(sm.getString(
                            "quicheEndpoint.crlUnsupported", hostName));
                }
                if (sslHostConfig.isCertificateVerificationDepthConfigured()) {
                    // BoringSSL's verification depth is not exposed through
                    // quiche, so the configured limit would silently not be
                    // applied. Follow the class's fail-closed policy for
                    // unsupported security-relevant settings.
                    throw new IOException(sm.getString(
                            "quicheEndpoint.depthUnsupported", hostName));
                }
                break;
            case OPTIONAL_NO_CA:
                throw new IOException(sm.getString(
                        "quicheEndpoint.clientAuthModeUnsupported", hostName,
                        verification.name()));
            case REQUIRED:
                throw new IOException(sm.getString(
                        "quicheEndpoint.clientAuthModeUnsupported", hostName,
                        verification.name()));
            default:
                throw new IOException(sm.getString(
                        "quicheEndpoint.clientAuthModeUnsupported", hostName,
                        verification.name()));
        }

        File materializedCa = null;
        String caFilePath = null;
        String caDirPath = null;
        if (verification != SSLHostConfig.CertificateVerification.NONE) {
            try {
                if (caFile != null) {
                    URI caUri = configFileUri(caFile);
                    if ("file".equalsIgnoreCase(caUri.getScheme())) {
                        caFilePath = fileUriToPath(caUri, hostName, caFile,
                                "quicheEndpoint.caLoadFailed");
                    } else {
                        materializedCa = materializePem(
                                readConfigFileBytes(caFile), "quiche-ca-", false);
                        caFilePath = materializedCa.getAbsolutePath();
                    }
                }
                if (caPath != null) {
                    caDirPath = SSLHostConfig.adjustRelativePath(caPath);
                }
            } catch (IOException | RuntimeException | Error e) {
                deleteQuietly(materializedCa);
                throw e;
            }
        }

        File materializedPem = null;
        File materializedKey = null;
        String certPath;
        String keyPath;
        String certFile = null;
        String keyFile = null;
        try {
            SSLHostConfigCertificate certificate = resolveCertificate(sslHostConfig);
            String keyPassword = certificate.getCertificateKeyPassword();
            String keyPasswordFile =
                    trimToNull(certificate.getCertificateKeyPasswordFile());
            if ((keyPassword != null && !keyPassword.isEmpty()) ||
                    keyPasswordFile != null) {
                // quiche 0.30.1 loads the private key with no password
                // callback, so an encrypted PEM key cannot work. Reject the
                // configuration fail-closed instead of silently ignoring the
                // configured password and failing later with a generic native
                // TLS error.
                throw new IOException(sm.getString(
                        "quicheEndpoint.encryptedKeyUnsupported", hostName));
            }
            certFile = trimToNull(certificate.getCertificateFile());
            keyFile = trimToNull(certificate.getCertificateKeyFile());
            if (certFile == null || certFile.length() == 0) {
                throw new IOException(sm.getString(
                        "quicheEndpoint.certificateLoadFailed",
                        sslHostConfig.getHostName(),
                        "certificateFile is required by the quiche transport " +
                        "(keystore and PKCS#12 sources are not supported)"));
            }
            if (keyFile == null || keyFile.length() == 0) {
                // The quiche transport loads the certificate chain and the
                // private key from separate PEM files. The Java-side
                // pre-parse below rejects a combined certificate+key PEM
                // (fail-closed), and a cert-only file has no key for
                // quiche's native loader, so falling back to the certificate
                // file could never produce a working configuration. Reject
                // it directly so the operator gets an actionable message
                // instead of a native loader error.
                throw new IOException(sm.getString(
                        "quicheEndpoint.certificateLoadFailed",
                        sslHostConfig.getHostName(),
                        "certificateKeyFile is required by the quiche transport; " +
                        "the certificate file must contain certificates only (PEM)"));
            }
            if (certFile.toLowerCase(java.util.Locale.ENGLISH).endsWith(".p12") ||
                    certFile.toLowerCase(java.util.Locale.ENGLISH).endsWith(".pkcs12")) {
                throw new IOException(sm.getString(
                        "quicheEndpoint.certificateLoadFailed",
                        sslHostConfig.getHostName(),
                        "PKCS#12 certificate sources are not supported by the " +
                        "quiche transport (PEM files required)"));
            }
            String chainFile = trimToNull(certificate.getCertificateChainFile());
            URI certUri = configFileUri(certFile);
            List<X509Certificate> parsedCertificates = readCertificates(certFile);
            boolean certIncludesChain = parsedCertificates.size() > 1;
            boolean useChainFile = chainFile != null && chainFile.length() > 0 &&
                    !certIncludesChain;
            if (certIncludesChain && chainFile != null && chainFile.length() > 0) {
                log.warn(sm.getString("quicheEndpoint.chainFileIgnored",
                        sslHostConfig.getHostName(), redactUriUserInfo(certFile),
                        redactUriUserInfo(chainFile)));
            }
            if (useChainFile || !"file".equalsIgnoreCase(certUri.getScheme())) {
                materializedPem = materializeChainPem(certFile,
                        parsedCertificates, useChainFile ? chainFile : null);
                certPath = materializedPem.getAbsolutePath();
            } else {
                // A local file resource: quiche can load it directly, and no
                // temporary copy (which could include a combined private key)
                // is needed.
                certPath = fileUriToPath(certUri, hostName, certFile,
                        "quicheEndpoint.certificateLoadFailed");
            }
            URI keyUri = configFileUri(keyFile);
            if ("file".equalsIgnoreCase(keyUri.getScheme())) {
                keyPath = fileUriToPath(keyUri, hostName, keyFile,
                        "quicheEndpoint.certificateLoadFailed");
            } else {
                // Non-file configuration resources (URLs/classpath) cannot be
                // handed to the native PEM loader; materialize the key with
                // owner-only permissions and delete it with the generation.
                materializedKey = materializeKeyPem(keyFile);
                keyPath = materializedKey.getAbsolutePath();
            }
        } catch (IOException | RuntimeException | Error e) {
            deleteQuietly(materializedPem);
            deleteKeyMaterial(materializedKey);
            deleteQuietly(materializedCa);
            throw e;
        }

        MemorySegment cfg;
        try {
            cfg = QuicheBindings.quiche_config_new(
                    QuicheBindings.QUICHE_PROTOCOL_VERSION);
        } catch (RuntimeException | Error e) {
            // The native config was never created to own the materialized
            // files, one of which contains the private key. Delete them before
            // propagating (a binding Error is wrapped in an AssertionError by
            // the quiche bindings, and OOM is possible here too).
            deleteQuietly(materializedPem);
            deleteKeyMaterial(materializedKey);
            deleteQuietly(materializedCa);
            throw e;
        }
        if (cfg == null || cfg.address() == 0) {
            IOException ioe = new IOException(
                    sm.getString("quicheEndpoint.configCreateError"));
            // The config never existed to own the materialized files: delete
            // them here, or they leak on the restart-per-reload failure path.
            deleteQuietly(materializedPem);
            deleteKeyMaterial(materializedKey);
            deleteQuietly(materializedCa);
            throw ioe;
        }
        long gen = generation.incrementAndGet();
        try (Arena localArena = Arena.ofConfined()) {
            int rc = QuicheBindings.quiche_config_load_cert_chain_from_pem_file(cfg,
                    localArena.allocateFrom(certPath));
            if (rc < 0) {
                throw new IOException(sm.getString("quicheEndpoint.certificateLoadFailed",
                        sslHostConfig.getHostName(),
                        "quiche_config_load_cert_chain_from_pem_file failed for configured " +
                        "certificateFile [" + redactUriUserInfo(certFile) +
                        "] (loaded path [" + certPath +
                        "]): " + quicheErrorName(rc)));
            }
            rc = QuicheBindings.quiche_config_load_priv_key_from_pem_file(cfg,
                    localArena.allocateFrom(keyPath));
            if (rc < 0) {
                throw new IOException(sm.getString("quicheEndpoint.certificateLoadFailed",
                        sslHostConfig.getHostName(),
                        "quiche_config_load_priv_key_from_pem_file failed for configured " +
                        "certificateKeyFile [" + redactUriUserInfo(keyFile) +
                        "] (loaded path [" + keyPath +
                        "]): " + quicheErrorName(rc)));
            }
            if (materializedKey != null) {
                // The native loader has copied the key into the config; the
                // materialized file is no longer needed and must not outlive
                // this build (it would otherwise remain on disk for the whole
                // generation lifetime). Fail the build if deletion fails so
                // the outer cleanup can retry it instead of losing the path.
                IOException deleteFailure = deleteKeyMaterial(materializedKey);
                if (deleteFailure != null) {
                    throw new IOException(sm.getString(
                            "quicheEndpoint.materializedKeyDeleteError",
                            materializedKey), deleteFailure);
                }
                // Clear the field so Config/release do not try to delete it a
                // second time after a successful deletion.
                materializedKey = null;
            }

            if (verification == SSLHostConfig.CertificateVerification.OPTIONAL) {
                // Fail closed at the point verification is enabled as well as
                // during configuration validation. Enabling verify_peer(true)
                // with only quiche's implicit system store would make system
                // CAs the sole trust policy, which is not an OPTIONAL host
                // configuration supported by this transport. Requiring an
                // explicit location does not remove that implicit store: it
                // remains additive, so strict CA-only trust still needs the
                // OpenSSL transport or a native redesign.
                if (caFilePath == null && caDirPath == null) {
                    throw new IOException(sm.getString(
                            "quicheEndpoint.optionalRequiresCa", hostName));
                }
                if (caFilePath != null) {
                    rc = QuicheBindings.quiche_config_load_verify_locations_from_file(
                            cfg, localArena.allocateFrom(caFilePath));
                    if (rc < 0) {
                        throw new IOException(sm.getString(
                                "quicheEndpoint.caLoadFailed", hostName,
                                caFilePath + (caFile != null ? " [configured caCertificateFile [" +
                                        redactUriUserInfo(caFile) + "]]" : "") +
                                        ": " + quicheErrorName(rc)));
                    }
                }
                if (caDirPath != null) {
                    rc = QuicheBindings
                            .quiche_config_load_verify_locations_from_directory(
                                    cfg, localArena.allocateFrom(caDirPath));
                    if (rc < 0) {
                        throw new IOException(sm.getString(
                                "quicheEndpoint.caLoadFailed", hostName,
                                caDirPath + " [configured caCertificatePath [" + caPath +
                                "]]: " + quicheErrorName(rc)));
                    }
                }
                // Server-side SSL_VERIFY_PEER: request a client certificate
                // and fail when one is presented but does not verify; a
                // client that presents none is still allowed (OPTIONAL).
                QuicheBindings.quiche_config_verify_peer(cfg, true);
                // quiche's Config::new() always loads the system default CA
                // store (SSL_CTX_set_default_verify_paths) into the TLS
                // context before the configured CA location is added. There
                // is no quiche C API to clear it, so an OPTIONAL host
                // silently trusts the system CAs in addition to the
                // configured ones. Warn so operators can see the effective
                // policy (strict CA-only trust requires the OpenSSL QUIC
                // transport).
                log.warn(sm.getString(
                        "quicheEndpoint.optionalTrustsSystemCa", hostName));
            }

            QuicProtocol protocol = protocolSupplier.get();
            if (protocol != null) {
                byte[] alpn = encodeAlpn(protocol.getAlpnIdentifiers());
                MemorySegment alpnSeg = localArena.allocate(alpn.length);
                alpnSeg.asByteBuffer().put(alpn);
                rc = QuicheBindings.quiche_config_set_application_protos(cfg,
                        alpnSeg, alpn.length);
                if (rc < 0) {
                    throw new IOException(sm.getString("quicheEndpoint.alpnEncodeFailed",
                            quicheErrorName(rc)));
                }
                long idleMs = protocol.getIdleTimeoutMs();
                if (idleMs > 0) {
                    // Reliable: applied before any connection is created,
                    // unlike the OpenSSL feature-request fallback.
                    QuicheBindings.quiche_config_set_max_idle_timeout(cfg, idleMs);
                }
                long maxStreams = protocol.getMaxConcurrentStreams();
                if (maxStreams <= 0) {
                    // QuicProtocol documents "0 or less" as "use the
                    // transport default", but quiche's own default for
                    // initial_max_streams_bidi is 0 and a zero value (the
                    // encoder omits the parameter when it is zero, which
                    // RFC 9000 Section 18.2 reads as a limit of zero)
                    // disallows every bidirectional stream — an HTTP/3
                    // endpoint configured that way would serve no requests,
                    // silently. Floor to one usable stream.
                    maxStreams = 1;
                    if (log.isDebugEnabled()) {
                        log.debug("maxConcurrentStreams is " +
                                protocol.getMaxConcurrentStreams() +
                                "; advertising one bidirectional stream " +
                                "instead of quiche's default of zero");
                    }
                }
                // Actually advertised (initial_max_streams_bidi is a
                // transport parameter quiche controls), unlike OpenSSL.
                QuicheBindings.quiche_config_set_initial_max_streams_bidi(cfg, maxStreams);
                long maxOutstandingSentPackets =
                        protocol.getMaxOutstandingSentPackets();
                if (maxOutstandingSentPackets >= 0) {
                    QuicheBindings.quiche_config_set_max_outstanding_sent_packets(
                            cfg, maxOutstandingSentPackets);
                }
            } else {
                // No application protocol configured yet (a documented
                // embedded ordering: the protocol may be attached after bind).
                // The generation is valid but advertises no ALPN, so the
                // endpoint's ALPN gate will refuse every connection with
                // NO_APPLICATION_PROTOCOL_ERROR until a later rebuild. Log it
                // so the state is diagnosable at bind/reload time.
                log.warn(sm.getString("quicheEndpoint.noAlpnProtocol", hostName));
            }
            QuicheBindings.quiche_config_set_initial_max_streams_uni(cfg,
                    INITIAL_MAX_STREAMS_UNI);
            // quiche defaults every flow-control transport parameter to
            // zero, which silently discards all incoming stream data.
            // Without these, requests are fed but streams never become
            // readable.
            QuicheBindings.quiche_config_set_initial_max_data(cfg,
                    INITIAL_MAX_DATA);
            QuicheBindings.quiche_config_set_initial_max_stream_data_bidi_local(
                    cfg, INITIAL_MAX_STREAM_DATA);
            QuicheBindings.quiche_config_set_initial_max_stream_data_bidi_remote(
                    cfg, INITIAL_MAX_STREAM_DATA);
            QuicheBindings.quiche_config_set_initial_max_stream_data_uni(cfg,
                    INITIAL_MAX_STREAM_DATA);
            // Construct inside the guarded region so an allocation Error or an
            // Arena close failure is cleaned up with the native config and
            // materialized files below instead of leaking them.
            return new Config(cfg, materializedPem, materializedCa,
                    gen, reason);
        } catch (IOException | RuntimeException | Error e) {
            // Errors (OOM and friends) included: the native config and the
            // materialized PEM would otherwise leak on the way out. Cleanup is
            // guaranteed even when quiche_config_free() itself throws; a fatal
            // free Error is propagated with the original failure suppressed so
            // the endpoint's fatal-binding policy can record it.
            Throwable freeFailure = null;
            try {
                QuicheBindings.quiche_config_free(cfg);
            } catch (Throwable t) {
                freeFailure = t;
            } finally {
                deleteQuietly(materializedPem);
                deleteKeyMaterial(materializedKey);
                deleteQuietly(materializedCa);
            }
            if (freeFailure != null) {
                if (freeFailure instanceof Error error) {
                    error.addSuppressed(e);
                    throw error;
                }
                if (freeFailure instanceof RuntimeException re) {
                    re.addSuppressed(e);
                    throw re;
                }
                e.addSuppressed(freeFailure);
            }
            throw e;
        }
    }


    /**
     * Rejects session settings that quiche cannot honour. quiche 0.30.1 has no
     * C API for disabling tickets or setting a server session-cache size or
     * timeout, so silently accepting those settings would report a policy that
     * was not applied. Only the values representing quiche's implementation
     * default are accepted; {@code -1} has the same implementation-default
     * meaning as it does for JSSE. This is a fail-closed compatibility policy,
     * not an emulation of OpenSSL's session-cache or ticket policy.
     *
     * @param sslHostConfig The host configuration being built
     * @param hostName      The host name for the diagnostic
     *
     * @throws IOException If an unsupported session policy was requested
     */
    private static void validateSessionPolicy(SSLHostConfig sslHostConfig,
            String hostName) throws IOException {
        if (sslHostConfig.getDisableSessionTickets()) {
            throw sessionPolicyUnsupported(hostName, "disableSessionTickets");
        }
        if (sslHostConfig.getSessionCacheSize() != -1) {
            throw sessionPolicyUnsupported(hostName, "sessionCacheSize");
        }
        int timeout = sslHostConfig.getSessionTimeout();
        if (timeout < -1 || (timeout >= 0 && timeout != DEFAULT_SESSION_TIMEOUT)) {
            throw sessionPolicyUnsupported(hostName, "sessionTimeout");
        }
    }


    private static IOException sessionPolicyUnsupported(String hostName,
            String attribute) {
        return new IOException("Host [" + hostName + "] configures " + attribute +
                ", but the quiche QUIC transport does not expose that session " +
                "control. The configuration will be rejected rather than silently " +
                "ignoring the requested policy");
    }


    /**
     * Picks the single certificate entry the quiche config will carry: the RSA
     * entry when several are configured (widest client support), otherwise the
     * first configured entry.
     */
    private SSLHostConfigCertificate resolveCertificate(SSLHostConfig sslHostConfig)
            throws IOException {
        // Best-effort snapshot of the live host set: an admin certificate
        // change during a reload could race the copy (ConcurrentModificationException
        // or an inconsistent snapshot); buildConfig()'s broad
        // RuntimeException/Error cleanup releases materialized files on failure.
        Collection<SSLHostConfigCertificate> certificates =
                new ArrayList<>(sslHostConfig.getCertificates());
        if (certificates.isEmpty()) {
            throw new IOException(sm.getString("quicheEndpoint.certificateLoadFailed",
                    sslHostConfig.getHostName(), "no certificate configured"));
        }
        if (certificates.size() == 1) {
            return certificates.iterator().next();
        }
        SSLHostConfigCertificate chosen = null;
        for (SSLHostConfigCertificate certificate : certificates) {
            if (SSLHostConfigCertificate.Type.RSA.equals(certificate.getType())) {
                chosen = certificate;
                break;
            }
        }
        if (chosen == null) {
            chosen = certificates.iterator().next();
        }
        log.warn(sm.getString("quicheEndpoint.multipleCertificates",
                sslHostConfig.getHostName(),
                String.valueOf(chosen.getType())));
        return chosen;
    }


    /**
     * Materializes the concatenated PEM (leaf + intermediates) quiche loads
     * as a single chain file. The file is created directly at a random,
     * exclusively created temp path. Owner-only permissions are applied
     * before its content is written where supported; public chain data can
     * fall back to best-effort permission tightening on a non-POSIX temp
     * directory. The file is deleted when its generation is released.
     * <p>
     * The file lives in {@code java.io.tmpdir} (deliberate, reviewed): its
     * content is public certificate-chain data only - the private key is
     * never written here, quiche loads it from the configured key file - so
     * the shared temp directory is not a confidentiality boundary. Using the
     * exclusive temp path directly avoids a second predictable rename target
     * and does not follow a pre-planted symlink, while a key/cert swap between
     * materialize and load is self-defeating because the separately loaded key
     * must still match. A per-connector work/temp directory was considered and
     * rejected: the util.net layer has no access to the Server's temp location
     * without new configuration surface, and no config-free alternative here
     * changes the risk.
     */
    private File materializeChainPem(String certFile,
            List<X509Certificate> certificates, String chainFile)
            throws IOException {
        if (certificates.isEmpty()) {
            throw new IOException(sm.getString(
                    "quicheEndpoint.certParseError", redactUriUserInfo(certFile)));
        }
        if (chainFile != null && chainFile.length() > 0 &&
                certificates.size() <= 1) {
            certificates.addAll(readCertificates(chainFile));
        }
        return materializePem(toPem(certificates), "quiche-cert-", false);
    }


    /**
     * Materializes a private key PEM for a non-file configuration resource
     * (URL or classpath). The copy holds secret key material, so the temp file
     * is created with owner-only permissions before any bytes are written; a
     * failure to establish those permissions fails the materialization rather
     * than accepting broader access.
     *
     * @param keyFile The configuration resource name
     *
     * @return The owner-only temporary PEM file
     *
     * @throws IOException if the resource cannot be read or written, or the
     *                     file permissions cannot be restricted
     */
    private File materializeKeyPem(String keyFile) throws IOException {
        // A JVM crash or SIGKILL between temp-file creation and the normal
        // cleanup can leave this owner-only (0600) private-key PEM behind in
        // java.io.tmpdir; no in-process cleanup can run in that case. The
        // normal success path deletes it immediately after the native load,
        // and failure paths delete it in materializePem()'s finally.
        return materializePem(readConfigFileBytes(keyFile), "quiche-key-", true);
    }


    private File materializePem(byte[] data, String prefix, boolean sensitive)
            throws IOException {
        File dir = new File(System.getProperty("java.io.tmpdir", "."));
        File tmp = null;
        boolean materialized = false;
        try {
            try {
                // Create the temp file with owner-only permissions atomically,
                // before any certificate/key bytes are written.
                tmp = Files.createTempFile(dir.toPath(), prefix, ".pem",
                        PosixFilePermissions.asFileAttribute(
                                PosixFilePermissions.fromString("rw-------"))).toFile();
            } catch (UnsupportedOperationException e) {
                if (sensitive) {
                    // Never write key material without a verified owner-only
                    // permission boundary.
                    throw new IOException(sm.getString(
                            "quicheEndpoint.materializedKeyPermissions",
                            new File(dir, prefix + "*.pem")), e);
                }
                // Public certificate data can use a non-POSIX temp directory;
                // tightenPermissions() below remains best-effort for it.
                tmp = Files.createTempFile(dir.toPath(), prefix, ".pem").toFile();
            }
            // Belt-and-braces: verify the permission attribute took effect and
            // fail closed for sensitive material before writing it.
            tightenPermissions(tmp, sensitive);
            Files.write(tmp.toPath(), data);
            // The exclusive temp path is already the final materialized path;
            // no predictable second name or replacement rename is needed.
            materialized = true;
            return tmp;
        } finally {
            if (!materialized && tmp != null) {
                // Do not leave a partially written PEM behind after a failed
                // write, permission check or other materialization failure.
                if (sensitive) {
                    deleteKeyMaterial(tmp);
                } else {
                    deleteQuietly(tmp);
                }
            }
            if (sensitive) {
                // Best-effort removal of the obvious Java heap copy of key
                // material after the synchronous write attempt.
                java.util.Arrays.fill(data, (byte) 0);
            }
        }
    }


    private static byte[] toPem(List<X509Certificate> certificates)
            throws IOException {
        StringBuilder sb = new StringBuilder();
        Base64.Encoder encoder = Base64.getMimeEncoder(64, new byte[] { '\n' });
        for (X509Certificate certificate : certificates) {
            try {
                sb.append("-----BEGIN CERTIFICATE-----\n");
                sb.append(encoder.encodeToString(certificate.getEncoded()));
                sb.append("\n-----END CERTIFICATE-----\n");
            } catch (CertificateException e) {
                throw new IOException(sm.getString("quicheEndpoint.certEncodeError",
                        certificate.getSubjectX500Principal().getName()), e);
            }
        }
        return sb.toString().getBytes(StandardCharsets.US_ASCII);
    }


    private static List<X509Certificate> readCertificates(String path)
            throws IOException {
        InputStream in;
        try {
            in = ConfigFileLoader.getSource().getResource(path).getInputStream();
        } catch (IOException e) {
            throw new IOException(sm.getString(
                    "quicheEndpoint.certReadError", redactUriUserInfo(path)), e);
        }
        try (InputStream inClose = in) {
            java.security.cert.CertificateFactory cf =
                    java.security.cert.CertificateFactory.getInstance("X.509");
            List<X509Certificate> certificates = new ArrayList<>();
            for (Certificate certificate : cf.generateCertificates(inClose)) {
                if (certificate instanceof X509Certificate x509) {
                    certificates.add(x509);
                }
            }
            if (certificates.isEmpty()) {
                // CertificateFactory returns an empty collection for an empty
                // file. Fail closed so an empty certificate or chain file is
                // rejected consistently by buildConfig() and parseChain().
                throw new IOException(sm.getString(
                        "quicheEndpoint.certParseError", redactUriUserInfo(path)));
            }
            return certificates;
        } catch (CertificateException e) {
            throw new IOException(sm.getString("quicheEndpoint.certParseError",
                    redactUriUserInfo(path)), e);
        }
    }


    private static byte[] readConfigFileBytes(String path) throws IOException {
        try (InputStream in = ConfigFileLoader.getSource()
                .getResource(path).getInputStream()) {
            return in.readAllBytes();
        }
    }


    private static URI configFileUri(String path) throws IOException {
        try (ConfigurationSource.Resource resource =
                ConfigFileLoader.getSource().getResource(path)) {
            return resource.getURI();
        }
    }


    /**
     * Converts a file URI to a local path, translating invalid URI components
     * into the IOException contract used by certificate reloads.
     */
    private static String fileUriToPath(URI uri, String hostName,
            String configuredValue, String errorKey) throws IOException {
        try {
            return Paths.get(uri).toString();
        } catch (IllegalArgumentException e) {
            throw new IOException(sm.getString(errorKey, hostName,
                    "Invalid file URI [" + redactUriUserInfo(configuredValue) + "]"), e);
        }
    }


    /**
     * Returns a log-safe form of a configured certificate/key locator. URI
     * userinfo can contain credentials and must not be included in diagnostics.
     * Opaque URIs wrapping another URI and scheme-less network-path references
     * are handled as well as ordinary hierarchical URIs.
     *
     * @param locator The configured locator
     *
     * @return The locator with any URI userinfo omitted
     */
    private static String redactUriUserInfo(String locator) {
        return redactUriUserInfo(locator, 0);
    }


    private static String redactUriUserInfo(String locator, int depth) {
        if (locator == null) {
            return null;
        }
        try {
            URI uri = new URI(locator);
            if (uri.isOpaque()) {
                String ssp = uri.getRawSchemeSpecificPart();
                if (uri.getScheme() != null && depth < 4 &&
                        (ssp.startsWith("//") || ssp.indexOf("://") >= 0)) {
                    return uri.getScheme() + ":" +
                            redactUriUserInfo(ssp, depth + 1);
                }
                return stripUserInfoFallback(locator);
            }
            // Use the raw authority so registry-based authorities (for
            // example hosts containing '_' or an empty host) are redacted too.
            String authority = uri.getRawAuthority();
            if (authority == null || authority.lastIndexOf('@') < 0) {
                return locator;
            }
            StringBuilder sb = new StringBuilder();
            if (uri.getScheme() != null) {
                sb.append(uri.getScheme()).append(':');
            }
            sb.append("//");
            int at = authority.lastIndexOf('@');
            sb.append(authority.substring(at + 1));
            if (uri.getRawPath() != null) {
                sb.append(uri.getRawPath());
            }
            if (uri.getRawQuery() != null) {
                sb.append('?').append(uri.getRawQuery());
            }
            if (uri.getRawFragment() != null) {
                sb.append('#').append(uri.getRawFragment());
            }
            return sb.toString();
        } catch (URISyntaxException e) {
            // A custom ConfigFileLoader may accept a locator that is not a
            // valid URI. Still apply the best-effort strip so embedded
            // user:password@ credentials are not logged in the clear.
            return stripUserInfoFallback(locator);
        }
    }


    /**
     * Best-effort userinfo strip for a locator that is not a valid URI.
     * Supports scheme-qualified authorities and scheme-less network-path
     * references; a plain file path is returned unchanged.
     */
    private static String stripUserInfoFallback(String locator) {
        int authorityStart;
        if (locator.startsWith("//")) {
            authorityStart = 2;
        } else {
            int scheme = locator.indexOf("://");
            if (scheme < 0) {
                return locator;
            }
            authorityStart = scheme + 3;
        }
        int authorityEnd = locator.length();
        for (int i = authorityStart; i < locator.length(); i++) {
            char c = locator.charAt(i);
            if (c == '/' || c == '?' || c == '#') {
                authorityEnd = i;
                break;
            }
        }
        int at = locator.lastIndexOf('@', authorityEnd - 1);
        if (at < authorityStart) {
            return locator;
        }
        return locator.substring(0, authorityStart) + locator.substring(at + 1);
    }


    private static void deleteQuietly(File f) {
        if (f == null) {
            return;
        }
        try {
            Files.deleteIfExists(f.toPath());
        } catch (IOException | SecurityException e) {
            if (log.isDebugEnabled()) {
                log.debug("Error deleting QUIC materialized file " + f, e);
            }
        }
    }


    /**
     * Deletes materialized private-key material after the native config has
     * copied it. A failure is logged at WARN (not debug) because the file
     * contains secret key material that then remains on disk.
     *
     * @param f The materialized key file, may be {@code null}
     *
     * @return The deletion failure, or {@code null} if the file is gone
     */
    private static IOException deleteKeyMaterial(File f) {
        if (f == null) {
            return null;
        }
        try {
            Files.deleteIfExists(f.toPath());
            return null;
        } catch (IOException e) {
            log.warn(sm.getString("quicheEndpoint.materializedKeyDeleteError",
                    f), e);
            return e;
        } catch (SecurityException e) {
            IOException failure = new IOException(sm.getString(
                    "quicheEndpoint.materializedKeyDeleteError", f), e);
            log.warn(sm.getString("quicheEndpoint.materializedKeyDeleteError",
                    f), failure);
            return failure;
        }
    }


    private void tightenPermissions(File f, boolean sensitive) throws IOException {
        try {
            Files.setPosixFilePermissions(f.toPath(),
                    PosixFilePermissions.fromString("rw-------"));
        } catch (UnsupportedOperationException | IOException | SecurityException e) {
            if (sensitive) {
                throw new IOException(sm.getString(
                        "quicheEndpoint.materializedKeyPermissions", f), e);
            }
            if (log.isDebugEnabled()) {
                log.debug("Could not tighten permissions of " + f, e);
            }
        }
    }


    /**
     * Encodes the ALPN identifiers in the length-prefixed wire form quiche
     * expects ({@code [len][bytes][len][bytes]...}).
     *
     * @throws IOException if an identifier is empty, contains non-ASCII
     *                     characters, or exceeds the 255 byte length the
     *                     one-byte wire prefix can carry
     */
    private static byte[] encodeAlpn(String[] identifiers) throws IOException {
        int total = 0;
        byte[][] encoded = new byte[identifiers.length][];
        for (int i = 0; i < identifiers.length; i++) {
            String identifier = identifiers[i];
            if (identifier.isEmpty()) {
                throw new IOException(sm.getString(
                        "quicheEndpoint.alpnIdentifierInvalid", identifier));
            }
            for (int c = 0; c < identifier.length(); c++) {
                if (identifier.charAt(c) > 0x7F) {
                    // US_ASCII encoding is lenient: it would replace the
                    // character with '?' and corrupt the wire identifier.
                    // Reject instead, matching the OpenSSL transport.
                    throw new IOException(sm.getString(
                            "quicheEndpoint.alpnIdentifierInvalid", identifier));
                }
            }
            encoded[i] = identifier.getBytes(StandardCharsets.US_ASCII);
            if (encoded[i].length > 255) {
                // Silent truncation by the (byte) cast below would corrupt
                // the wire format; reject instead.
                throw new IOException(sm.getString(
                        "quicheEndpoint.alpnIdentifierTooLong", identifiers[i]));
            }
            total += encoded[i].length + 1;
        }
        byte[] out = new byte[total];
        int pos = 0;
        for (byte[] id : encoded) {
            out[pos++] = (byte) id.length;
            System.arraycopy(id, 0, out, pos, id.length);
            pos += id.length;
        }
        return out;
    }


    /**
     * Parses the certificate chain of the given entry with the JDK's
     * {@link java.security.cert.CertificateFactory} (quiche needs no Java
     * certificate objects; this serves the JMX/Manager/expiry consumers of
     * {@link org.apache.tomcat.util.net.quic.QuicSSLContext}).
     *
     * @param certificate The configured certificate entry
     *
     * @return The parsed chain, or {@code null} if it could not be read
     */
    X509Certificate[] parseChain(SSLHostConfigCertificate certificate) {
        // Trim the configured paths exactly like buildConfig() does: a
        // whitespace-padded path must not serve fine while the Manager/JMX and
        // expiry views report the chain as unavailable, or vice versa.
        String certFile = trimToNull(certificate.getCertificateFile());
        if (certFile == null) {
            return null;
        }
        List<X509Certificate> chain;
        try {
            chain = readCertificates(certFile);
        } catch (IOException e) {
            log.warn(sm.getString("quicheEndpoint.certChainLoadError",
                    redactUriUserInfo(certFile), redactUriUserInfo(e.getMessage())), e);
            return null;
        }
        String chainFile = trimToNull(certificate.getCertificateChainFile());
        if (chainFile != null && chain.size() <= 1) {
            try {
                chain.addAll(readCertificates(chainFile));
            } catch (IOException e) {
                log.warn(sm.getString("quicheEndpoint.certChainLoadError",
                        redactUriUserInfo(chainFile), redactUriUserInfo(e.getMessage())), e);
                return null;
            }
        }
        if (chain.isEmpty()) {
            return null;
        }
        return chain.toArray(new X509Certificate[0]);
    }


    private static String trimToNull(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }


    /**
     * Returns whether the configured truststore file is the inherited
     * {@code javax.net.ssl.trustStore} JVM default rather than a host
     * configuration. Used by the quiche transport, which has no Java trust
     * path, to avoid rejecting a host whose only "Java trust" string is the
     * JVM-wide default.
     *
     * @param truststoreFile      The configured truststore file (trimmed), may
     *                            be {@code null}
     * @param jvmDefaultTruststore The JVM default, may be {@code null}
     *
     * @return {@code true} if the configured value equals the trimmed JVM
     *         default
     */
    static boolean isInheritedJvmDefaultTruststore(String truststoreFile,
            String jvmDefaultTruststore) {
        return truststoreFile != null &&
                truststoreFile.equals(trimToNull(jvmDefaultTruststore));
    }


    private static String quicheErrorName(int rc) {
        return switch (rc) {
            case QuicheBindings.QUICHE_ERR_BUFFER_TOO_SHORT -> "BUFFER_TOO_SHORT";
            case QuicheBindings.QUICHE_ERR_UNKNOWN_VERSION -> "UNKNOWN_VERSION";
            case QuicheBindings.QUICHE_ERR_INVALID_FRAME -> "INVALID_FRAME";
            case QuicheBindings.QUICHE_ERR_INVALID_PACKET -> "INVALID_PACKET";
            case QuicheBindings.QUICHE_ERR_INVALID_STATE -> "INVALID_STATE";
            case QuicheBindings.QUICHE_ERR_INVALID_STREAM_STATE -> "INVALID_STREAM_STATE";
            case QuicheBindings.QUICHE_ERR_INVALID_TRANSPORT_PARAM -> "INVALID_TRANSPORT_PARAM";
            case QuicheBindings.QUICHE_ERR_CRYPTO_FAIL -> "CRYPTO_FAIL";
            case QuicheBindings.QUICHE_ERR_TLS_FAIL -> "TLS_FAIL";
            case QuicheBindings.QUICHE_ERR_FLOW_CONTROL -> "FLOW_CONTROL";
            case QuicheBindings.QUICHE_ERR_STREAM_LIMIT -> "STREAM_LIMIT";
            case QuicheBindings.QUICHE_ERR_FINAL_SIZE -> "FINAL_SIZE";
            case QuicheBindings.QUICHE_ERR_CONGESTION_CONTROL -> "CONGESTION_CONTROL";
            case QuicheBindings.QUICHE_ERR_STREAM_STOPPED -> "STREAM_STOPPED";
            case QuicheBindings.QUICHE_ERR_STREAM_RESET -> "STREAM_RESET";
            case QuicheBindings.QUICHE_ERR_ID_LIMIT -> "ID_LIMIT";
            case QuicheBindings.QUICHE_ERR_OUT_OF_IDENTIFIERS -> "OUT_OF_IDENTIFIERS";
            case QuicheBindings.QUICHE_ERR_KEY_UPDATE -> "KEY_UPDATE";
            case QuicheBindings.QUICHE_ERR_CRYPTO_BUFFER_EXCEEDED -> "CRYPTO_BUFFER_EXCEEDED";
            case QuicheBindings.QUICHE_ERR_INVALID_ACK_RANGE -> "INVALID_ACK_RANGE";
            case QuicheBindings.QUICHE_ERR_OPTIMISTIC_ACK_DETECTED -> "OPTIMISTIC_ACK_DETECTED";
            case QuicheBindings.QUICHE_ERR_INVALID_DCID_INITIALIZATION -> "INVALID_DCID_INITIALIZATION";
            default -> "ERROR(" + rc + ")";
        };
    }
}
