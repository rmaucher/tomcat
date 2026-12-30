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
import java.net.URI;
import java.net.URISyntaxException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

import org.apache.juli.logging.Log;
import org.apache.juli.logging.LogFactory;
import org.apache.tomcat.util.ExceptionUtils;
import org.apache.tomcat.util.net.SSLHostConfig;
import org.apache.tomcat.util.net.SSLHostConfigCertificate;
import org.apache.tomcat.util.net.SSLHostConfigPreSharedKey;
import org.apache.tomcat.util.net.openssl.OpenSSLPreSharedKeySelector;
import org.apache.tomcat.util.net.openssl.panama.CertificateLoader;
import org.apache.tomcat.util.net.openssl.panama.CertificateLoader.CertificateEntry;
import org.apache.tomcat.util.openssl.openssl_h;
import org.apache.tomcat.util.res.StringManager;

/**
 * Structurally immutable snapshot of all certificates and pre-shared keys
 * configured on an endpoint, keyed by lower case host name, plus the default
 * host's material. The arena owns the DER staging allocations of the snapshot
 * and is closed when the snapshot is discarded on reload or shutdown; the
 * OpenSSL-heap certificate objects are not arena-owned and are released
 * only by {@link #free()}. The collection structure is immutable, but the
 * {@link CertificateEntry#chain} array is a mutable Java-side view (see its
 * documentation). The pre-shared-key selectors are not deep snapshots: they
 * build an identity-to-object map referencing the live
 * {@code SSLHostConfigPreSharedKey} objects and read the key/digest live from
 * those objects at handshake time. There is no JMX write
 * path for the PSK objects and their fields are not volatile, so a PSK
 * changed at runtime is not guaranteed to be visible to the poll thread: a
 * PSK change requires a certificate/configuration reload to rebuild the
 * selector and the native snapshot.
 * <p>
 * The snapshot is built once by {@link #buildCertConfigOrThrow} on top of
 * {@link CertificateLoader#loadCertEntry} for the
 * server certificates and one {@link QuicClientAuthConfig} per host for the
 * client-certificate verification policy and trust material, and is released
 * with {@link #free()} when discarded (on certificate reload or endpoint
 * shutdown). The endpoint's SNI callback applies the certificates of the host
 * matching the negotiated server name to each incoming connection from the
 * current snapshot.
 * <p>
 * The native {@code SSL_CTX} is shared by all hosts and applies the default
 * host's TLS 1.3 cipher suites. A different per-host cipher-suite policy or an
 * explicitly configured named-group restriction is rejected while building
 * the snapshot; the transport does not silently substitute another host's
 * policy or OpenSSL's default groups.
 * <p>
 * A host that configures both certificates and pre-shared keys is rejected if
 * none of its certificates can be loaded, so its authentication mode cannot
 * silently change to pre-shared-key-only. Each host also carries its
 * {@link QuicClientAuthConfig} client-certificate verification snapshot
 * (mode, verification depth, trust material and CRL configuration), which is
 * validated when the snapshot is built. OCSP is rejected for QUIC and is not
 * part of the snapshot; CRL-only revocation is supported. See
 * {@link QuicCertificateManager} for the supported TLS surface.
 * <p>
 * Private keys are loaded through
 * {@link CertificateLoader#loadCertEntry(SSLHostConfigCertificate,
 * java.lang.foreign.Arena)}, i.e. from PEM material or a key store. Unlike the
 * TCP OpenSSL (Panama) engine, there is no OpenSSL {@code ENGINE} fallback:
 * an ENGINE-loaded private key that cannot be parsed from PEM/keystore
 * material is not supported for QUIC and is rejected at bind/reload time
 * (fail-closed). Convert such keys to plain PEM or keystore material for the
 * QUIC connector.
 */
public class QuicCertConfig {

    private static final Log log = LogFactory.getLog(QuicCertConfig.class);
    private static final StringManager sm =
            StringManager.getManager(QuicCertConfig.class);

    /**
     * Lower case host name of the default host.
     */
    public final String defaultHostName;

    /**
     * Certificates of the default host. Used when no SNI is sent, when
     * the SNI matches no configured host and as the fallback for the
     * default host itself. Empty for a pre-shared-key-only default host.
     */
    public final List<CertificateEntry> defaultCerts;

    /**
     * All hosts (including the default one) keyed by lower case host
     * name. Hosts that are pre-shared-key-only map to an empty list.
     */
    public final Map<String, List<CertificateEntry>> certsByHost;

    /**
     * Pre-shared key selectors of the hosts that have pre-shared keys
     * configured, keyed by lower case host name.
     */
    public final Map<String, OpenSSLPreSharedKeySelector> pskByHost;

    /**
     * Selector for the default host's pre-shared keys, or {@code null} if
     * the default host has none. Used when no SNI is sent, when the SNI
     * matches no configured host and as the fallback for the default host
     * itself.
     */
    public final OpenSSLPreSharedKeySelector defaultPskSelector;

    /**
     * Client-certificate authentication snapshots of all hosts (including the
     * default one) keyed by lower case host name. A host always has an entry;
     * hosts that do not request a client certificate carry a
     * {@code NONE}-mode snapshot.
     */
    public final Map<String, QuicClientAuthConfig> clientAuthByHost;

    /**
     * Client-certificate authentication snapshot of the default host. Used
     * when no SNI is sent, when the SNI matches no configured host and as
     * the fallback for the default host itself. Never {@code null} for a
     * successfully built snapshot.
     */
    public final QuicClientAuthConfig defaultClientAuth;

    /**
     * Whether the endpoint has pre-shared keys configured and no host
     * offers a certificate.
     */
    public final boolean pskOnly;

    /**
     * TLS 1.3 cipher suites to apply to the native SSL_CTX. Kept in the
     * snapshot so a certificate reload can re-apply the configured suites.
     */
    public final String cipherSuites;

    /**
     * Arena owning the DER staging allocations of this snapshot. The native
     * X.509 and private-key objects are allocated on the OpenSSL heap and are
     * released by {@link #free()}, which also closes this arena when the
     * snapshot is discarded.
     */
    public final Arena arena;

    /**
     * Identity set of entries whose native material has already been
     * released. {@link CertificateEntry} does not override {@code equals()},
     * so a HashSet de-duplicates by identity (an entry object is shared
     * between {@link #defaultCerts} and the {@link #certsByHost} values). It
     * also makes {@link #free()} idempotent if an entry free throws.
     */
    private final Set<CertificateEntry> freedEntries = new HashSet<>();


    /**
     * Creates an immutable certificate snapshot.
     *
     * @param defaultHostName       Lower case host name of the default host
     * @param defaultCerts          Certificates of the default host
     * @param certsByHost           All hosts (including the default one)
     *                              keyed by lower case host name
     * @param pskByHost             PSK selectors of the hosts that have
     *                              pre-shared keys configured, keyed by
     *                              lower case host name
     * @param defaultPskSelector    Selector for the default host's
     *                              pre-shared keys, or {@code null} if the
     *                              default host has none
     * @param clientAuthByHost      Client-certificate authentication
     *                              snapshots of all hosts keyed by lower case
     *                              host name
     * @param defaultClientAuth     Client-certificate authentication snapshot
     *                              of the default host
     * @param pskOnly               Whether the endpoint has pre-shared keys
     *                              configured and no host offers a
     *                              certificate
     * @param cipherSuites          TLS 1.3 cipher suites for the native context
     * @param arena                 Arena owning the DER staging allocations of
     *                              this snapshot; the native certificate
     *                              objects are released by {@link #free()}
     */
    public QuicCertConfig(String defaultHostName, List<CertificateEntry> defaultCerts,
            Map<String, List<CertificateEntry>> certsByHost,
            Map<String, OpenSSLPreSharedKeySelector> pskByHost,
            OpenSSLPreSharedKeySelector defaultPskSelector,
            Map<String, QuicClientAuthConfig> clientAuthByHost,
            QuicClientAuthConfig defaultClientAuth, boolean pskOnly,
            String cipherSuites, Arena arena) {
        // The snapshot is handed to the native SNI/PSK callbacks and read
        // while a later reload swaps in a new instance; copy and wrap the
        // collections so the documented immutability cannot be violated by a
        // caller and the input map is not mutated.
        this.defaultHostName = defaultHostName;
        Map<String, List<CertificateEntry>> certsCopy = new HashMap<>();
        for (Map.Entry<String, List<CertificateEntry>> host : certsByHost.entrySet()) {
            certsCopy.put(host.getKey(), Collections.unmodifiableList(
                    new ArrayList<>(host.getValue())));
        }
        this.defaultCerts = Collections.unmodifiableList(
                new ArrayList<>(defaultCerts));
        this.certsByHost = Collections.unmodifiableMap(certsCopy);
        this.pskByHost = Collections.unmodifiableMap(new HashMap<>(pskByHost));
        this.defaultPskSelector = defaultPskSelector;
        this.clientAuthByHost = Collections.unmodifiableMap(
                new HashMap<>(clientAuthByHost));
        this.defaultClientAuth = defaultClientAuth;
        this.pskOnly = pskOnly;
        this.cipherSuites = cipherSuites;
        this.arena = arena;
    }


    // ------------------------------------- Configuration build

    /**
     * Loads all configured certificates and pre-shared keys into a new
     * {@link QuicCertConfig}.
     * <p>
     * Individual certificate <em>load</em> failures are logged and skipped,
     * while a certificate/key pair validation failure rejects the entry and
     * therefore fails the build. A different per-host TLS 1.3 cipher-suite
     * policy or an explicit named-group restriction also fails the build,
     * because the shared native context cannot honour it. A host without
     * certificates is accepted when it is pre-shared-key-only. A host that
     * configures both certificates and
     * pre-shared keys but whose certificates all fail to load is rejected (the
     * build fails), because serving it would silently change its authentication
     * mode to pre-shared-key-only. A host that configures neither a loadable
     * certificate nor pre-shared keys also rejects the whole build. The method
     * returns {@code null} (after logging the specific error) when the build
     * cannot produce a usable snapshot. Fatal {@link Error}s from certificate
     * loading or snapshot construction (for example generated-binding
     * AssertionError/LinkageError or VirtualMachineError) propagate even when
     * the return-null path is selected.
     * {@link #buildCertConfigOrThrow(SSLHostConfig, SSLHostConfig[])} is the
     * variant that propagates ordinary configuration failures as an exception
     * instead.
     *
     * @param defaultHostConfig The configuration of the default host, whose
     *                          certificates and pre-shared keys are used when
     *                          no SNI match is found
     * @param hostConfigs       The configurations of all hosts (including
     *                          the default one) to load material for
     *
     * @return the new configuration, or {@code null} if the snapshot cannot
     *         be built
     */
    public static QuicCertConfig buildCertConfig(SSLHostConfig defaultHostConfig,
            SSLHostConfig[] hostConfigs) {
        return buildCertConfigInternal(defaultHostConfig, hostConfigs, false);
    }


    /**
     * Builds the certificate snapshot like {@link #buildCertConfig(SSLHostConfig,
     * SSLHostConfig[])} but propagates configuration failures as an
     * {@link IllegalStateException} containing the specific reason instead of
     * returning {@code null}. Used by the OpenSSL endpoint so a bind/reload
     * error names the real failure (for example unsupported required client
     * authentication) instead of a generic "no certificate" message. Fatal
     * {@link Error}s from certificate loading or snapshot construction (for
     * example generated-binding AssertionError/LinkageError or
     * VirtualMachineError) propagate from this method as well.
     *
     * @param defaultHostConfig The configuration of the default host
     * @param hostConfigs       The configurations of all hosts
     *
     * @return the new configuration
     *
     * @throws IllegalStateException If the snapshot cannot be built
     */
    public static QuicCertConfig buildCertConfigOrThrow(SSLHostConfig defaultHostConfig,
            SSLHostConfig[] hostConfigs) {
        return buildCertConfigInternal(defaultHostConfig, hostConfigs, true);
    }


    private static QuicCertConfig buildCertConfigInternal(SSLHostConfig defaultHostConfig,
            SSLHostConfig[] hostConfigs, boolean throwOnFailure) {
        Arena arena = Arena.ofShared();
        // Every entry successfully loaded before a failure leaves this
        // method must be released on the failure paths: the native X509 and
        // EVP_PKEY objects live on the OpenSSL heap, so closing the arena
        // alone does not free them.
        List<CertificateEntry> loaded = new ArrayList<>();
        // Client-auth snapshots own native stores and CA name stacks; they are
        // released alongside the certificate entries on every failure path.
        List<QuicClientAuthConfig> loadedClientAuth = new ArrayList<>();
        try {
            String defaultHostName = defaultHostConfig.getHostName().toLowerCase(Locale.ENGLISH);

            Map<String, List<CertificateEntry>> certsByHost = new HashMap<>();
            Map<String, OpenSSLPreSharedKeySelector> pskByHost = new HashMap<>();
            Map<String, QuicClientAuthConfig> clientAuthByHost = new HashMap<>();
            Map<String, String> originalHostNames = new HashMap<>();
            for (SSLHostConfig hostConfig : hostConfigs) {
                String hostName = hostConfig.getHostName().toLowerCase(Locale.ENGLISH);
                String original = originalHostNames.putIfAbsent(hostName,
                        hostConfig.getHostName());
                if (original != null &&
                        !original.equals(hostConfig.getHostName())) {
                    // SNI host names are case-insensitive. The current
                    // SSLHostConfig API cannot produce two configurations
                    // whose names differ only in case (setHostName() stores
                    // the lower-cased name and the base endpoint keys its map
                    // by it), so this guard is defensive against a future or
                    // reflectively modified SSLHostConfig invariant. This
                    // snapshot lower-cases them into one key, and the winner
                    // would depend on the map's unspecified iteration order.
                    // Fail closed instead of serving whichever policy
                    // happened to be applied last. Exact duplicates keep the
                    // established "later replaces earlier" behaviour (the
                    // base endpoint rejects them through its public API).
                    failBuild(sm.getString("quicEndpoint.duplicateHostName",
                            hostConfig.getHostName()));
                    return null;
                }
                // The shared SSL_CTX can apply only the default host's TLS 1.3
                // cipher list. Do not accept a different virtual-host policy
                // and then silently serve it with the default host's suites.
                if (hostConfig != defaultHostConfig &&
                        !Objects.equals(hostConfig.getCipherSuites(),
                                defaultHostConfig.getCipherSuites())) {
                    return failBuild("Per-host TLS 1.3 cipher suites are not supported by the shared OpenSSL QUIC context: " +
                            hostConfig.getHostName());
                }
                String groups = hostConfig.getGroups();
                if (hostConfig.isGroupsExplicitlyConfigured() && groups != null &&
                        !groups.trim().isEmpty()) {
                    // No per-connection group list is installed by this
                    // transport. Reject the restriction rather than replacing
                    // it with OpenSSL's default groups.
                    return failBuild("Explicit TLS named groups are not supported by the shared OpenSSL QUIC context: " +
                            hostConfig.getHostName() + " [" + groups + "]");
                }
                Set<String> protocols = hostConfig.getProtocols();
                boolean tls13Enabled = false;
                if (protocols != null) {
                    for (String protocol : protocols) {
                        if ("TLSv1.3".equalsIgnoreCase(protocol)) {
                            tls13Enabled = true;
                            break;
                        }
                    }
                }
                if (protocols != null && !tls13Enabled) {
                    // QUIC mandates TLS 1.3 (RFC 9001); a protocol set that
                    // excludes it cannot be honoured by this transport. An
                    // explicitly empty set is warned about too: it is exactly
                    // the configuration least compatible with QUIC.
                    log.warn(sm.getString("quicEndpoint.protocolsUnsupported",
                            hostConfig.getHostName(), protocols.toString()));
                }
                String ciphers = hostConfig.getCiphers();
                if (ciphers != null && !ciphers.trim().isEmpty() &&
                        !SSLHostConfig.DEFAULT_TLS_CIPHERS_12.equals(ciphers)) {
                    // TLS 1.3 selects cipher suites through cipherSuites, not
                    // the TLS 1.2 ciphers list, and the QUIC context uses only
                    // TLS 1.3. getCiphers() returns the default TLS 1.2 list
                    // when nothing was configured; warning about that default
                    // would incorrectly tell every operator they configured a
                    // TLS 1.2 setting.
                    log.warn(sm.getString("quicEndpoint.tls12CiphersUnsupported",
                            hostConfig.getHostName(), ciphers));
                }
                // Build and validate the client-certificate authentication
                // snapshot before loading the server certificates. Unsupported
                // combinations (OCSP, revocation without a CRL source, an
                // unusable trust store, a CRL that does not parse) fail the
                // whole build instead of being silently ignored.
                QuicClientAuthConfig clientAuth =
                        QuicClientAuthConfig.build(hostConfig);
                // Register ownership first: a VirtualMachineError landing in
                // the displacement/free below would otherwise strand the
                // snapshot's native trust material (the outer catch frees only
                // what is in loadedClientAuth).
                loadedClientAuth.add(clientAuth);
                QuicClientAuthConfig displacedClientAuth =
                        clientAuthByHost.put(hostName, clientAuth);
                if (displacedClientAuth != null &&
                        displacedClientAuth != clientAuth) {
                    // Two configurations share one lower-cased host name; the
                    // later one replaces the earlier, as everywhere else. The
                    // displaced snapshot is unreachable afterwards, so release
                    // its native trust material now.
                    loadedClientAuth.remove(displacedClientAuth);
                    displacedClientAuth.free();
                }

                List<CertificateEntry> entries = new ArrayList<>();
                for (SSLHostConfigCertificate certificate : hostConfig.getCertificates()) {
                    CertificateEntry entry = CertificateLoader.loadCertEntry(certificate, arena);
                    if (entry != null) {
                        // Register ownership before the validating check: a
                        // VirtualMachineError escaping validateCertKeyPair()
                        // (or the logging helpers below) would otherwise strand
                        // the entry's native X509/EVP_PKEY objects outside the
                        // failure-path list.
                        loaded.add(entry);
                        if (!validateCertKeyPair(entry)) {
                            // SSL_use_PrivateKey() rejects a mismatched pair
                            // once the certificate is installed ("key values
                            // mismatch", via ssl_set_pkey() ->
                            // X509_check_private_key()), so the temporary
                            // context check turns that into an early, named
                            // configuration error instead of a per-handshake
                            // failure for every client that selects this host.
                            // Equivalent to the TCP OpenSSL engine's
                            // SSL_CTX_check_private_key() in
                            // OpenSSLContext.applyCertEntry().
                            String certFileForLog =
                                    keyFileForLog(certificate);
                            // The entry is in `loaded`, so failBuild/
                            // freeLoadedEntries releases it exactly once; do
                            // not free it inline here.
                            return failBuild(sm.getString(
                                    "certificateLoader.certKeyMismatch",
                                    hostConfig.getHostName(), certFileForLog));
                        }
                        entries.add(entry);
                        if (log.isInfoEnabled()) {
                            log.info(sm.getString("certificateLoader.certificateLoaded",
                                    hostConfig.getHostName(),
                                    certificateFileForLog(certificate), entry.chain.length));
                        }
                    }
                }

                OpenSSLPreSharedKeySelector pskSelector = null;
                Set<SSLHostConfigPreSharedKey> psks = hostConfig.getPreSharedKeys();
                if (!psks.isEmpty()) {
                    // Duplicate or incomplete pre-shared-key configuration is a
                    // configuration error: preserve the selector's specific
                    // reason in the build failure instead of wrapping it in the
                    // generic build-failure message.
                    try {
                        pskSelector = new OpenSSLPreSharedKeySelector(psks);
                    } catch (IllegalArgumentException e) {
                        failBuild(sm.getString(
                                "certificateLoader.pskConfigError",
                                hostConfig.getHostName(), e.getMessage()));
                    }
                    pskByHost.put(hostName, pskSelector);
                    if (clientAuth.verification !=
                            SSLHostConfig.CertificateVerification.NONE) {
                        // A TLS 1.3 pre-shared-key handshake does not request a
                        // client certificate. Serving both on one host would
                        // let any client holding a PSK bypass the configured
                        // client-certificate policy, including REQUIRED.
                        return failBuild(sm.getString(
                                "quicClientAuth.pskWithClientAuth",
                                hostConfig.getHostName(),
                                clientAuth.verification.name()));
                    }
                } else {
                    // A later duplicate host without pre-shared keys displaces
                    // the earlier host's selector as well. Without this, the
                    // stale selector remains reachable through pskByHost and
                    // defaultPskSelector and can authenticate a client for the
                    // displaced host's PSK identities, bypassing the later
                    // host's certificate policy.
                    pskByHost.remove(hostName);
                }

                List<CertificateEntry> displaced;
                if (entries.isEmpty()) {
                    if (pskSelector != null && !hostConfig.isPreSharedKeyOnly()) {
                        // The host is configured with certificates and
                        // pre-shared keys, but none of its certificates could
                        // be loaded. Keeping the pre-shared key selector would
                        // silently switch the host from certificate
                        // authentication to pre-shared-key-only authentication,
                        // although the operator did not configure a
                        // pre-shared-key-only host. Fail the build (and
                        // therefore the bind or keep the previous reload
                        // snapshot) instead of accepting that downgrade.
                        return failBuild(sm.getString(
                                "certificateLoader.mixedAuthCertificateLoadFailed",
                                hostConfig.getHostName()));
                    } else if (pskSelector != null) {
                        // Host intentionally has no certificate: connections
                        // are authenticated with its pre-shared keys. Map it
                        // to an empty list so the SNI callback applies no
                        // certificate instead of falling back to the default
                        // host's.
                        displaced = certsByHost.put(hostName, List.of());
                        if (log.isInfoEnabled()) {
                            log.info(sm.getString("certificateLoader.pskOnlyHost",
                                    hostConfig.getHostName()));
                        }
                    } else {
                        // The host is neither pre-shared-key-only nor has a
                        // loadable certificate. Accepting it would make the
                        // endpoint start successfully but every handshake for
                        // this SNI fail later with no certificate to apply.
                        // Reject the whole build instead.
                        return failBuild(sm.getString(
                                "certificateLoader.certificateLoadFailed",
                                hostConfig.getHostName(),
                                sm.getString("certificateLoader.noCertificate")));
                    }
                } else {
                    displaced = certsByHost.put(hostName, entries);
                }
                if (displaced != null && !displaced.isEmpty()) {
                    // Two configurations share one lower-cased host name (the
                    // endpoint's host map is keyed case-sensitively): the
                    // later one replaces the earlier, as everywhere else. The
                    // displaced entries are unreachable from the snapshot
                    // afterwards, so release their native material now and
                    // drop them from the failure-path list to keep a later
                    // failure from freeing them a second time.
                    for (CertificateEntry entry : displaced) {
                        loaded.remove(entry);
                        try {
                            CertificateLoader.freeCertEntry(entry);
                        } catch (Throwable t) {
                            // Match freeEntry()/freeLoadedEntries(): an ordinary
                            // failure releasing one displaced entry must not
                            // abort the loop and leave the remaining displaced
                            // entries unreleased. The failed entry has already
                            // been removed from the failure-path list (retrying
                            // a partially freed certificate is unsafe), so log
                            // it rather than leaking silently. Fatal Errors
                            // propagate so the endpoint's fatal-binding policy
                            // fails the generation closed.
                            ExceptionUtils.handleThrowable(t);
                            if (t instanceof Error) {
                                throw (Error) t;
                            }
                            log.warn(sm.getString("certificateLoader.freeError"), t);
                        }
                    }
                }
            }

            List<CertificateEntry> defaultCerts = certsByHost.get(defaultHostName);
            if (defaultCerts == null) {
                defaultCerts = List.of();
            }
            OpenSSLPreSharedKeySelector defaultPskSelector = pskByHost.get(defaultHostName);
            QuicClientAuthConfig defaultClientAuth =
                    clientAuthByHost.get(defaultHostName);
            if (defaultClientAuth == null) {
                return failBuild(sm.getString(
                        "certificateLoader.certificateLoadFailed",
                        defaultHostConfig.getHostName(),
                        sm.getString("certificateLoader.noCertificateOrPsk")));
            }
            if (defaultCerts.isEmpty() && defaultPskSelector == null) {
                return failBuild(sm.getString(
                        "certificateLoader.certificateLoadFailed",
                        defaultHostConfig.getHostName(),
                        sm.getString("certificateLoader.noCertificateOrPsk")));
            }
            boolean pskOnly = !pskByHost.isEmpty() && !certsByHost.values().stream()
                    .anyMatch(entries -> !entries.isEmpty());
            return new QuicCertConfig(defaultHostName, defaultCerts, certsByHost, pskByHost,
                    defaultPskSelector, clientAuthByHost, defaultClientAuth, pskOnly,
                    defaultHostConfig.getCipherSuites(), arena);
        } catch (IllegalStateException e) {
            Throwable fatal = cleanupFailedBuild(loaded, loadedClientAuth,
                    arena);
            if (fatal != null) {
                fatal.addSuppressed(e);
                throw (Error) fatal;
            }
            log.error(sm.getString("certificateLoader.certificateBuildError"), e);
            if (throwOnFailure) {
                throw e;
            }
            return null;
        } catch (Throwable t) {
            // Release everything loaded so far before propagating, including a
            // VirtualMachineError: the entries and arena already own native
            // memory and must not leak because handleThrowable() rethrows the
            // VM error. Cleanup phases are isolated so one fatal Error does not
            // skip releasing the remaining entries or closing the arena.
            Throwable fatal = cleanupFailedBuild(loaded, loadedClientAuth,
                    arena);
            // Preserve generated-binding AssertionError/LinkageError and other
            // fatal Errors instead of wrapping them as a configuration failure,
            // so the endpoint's fatal-binding policy can fail the generation
            // closed (recordFatalBindingFailure filters binding-origin errors).
            if (t instanceof Error) {
                if (fatal != null && fatal != t) {
                    t.addSuppressed(fatal);
                }
                throw (Error) t;
            }
            if (fatal != null) {
                fatal.addSuppressed(t);
                throw (Error) fatal;
            }
            log.error(sm.getString("certificateLoader.certificateBuildError"), t);
            if (throwOnFailure) {
                throw new IllegalStateException(
                        sm.getString("certificateLoader.certificateBuildError"), t);
            }
            return null;
        }
    }


    /**
     * Throws an {@link IllegalStateException} for a build failure; the enclosing
     * catch owns the one-and-only cleanup and error log. Always throwing avoids
     * re-entering cleanup when a cleanup step itself fails (which could
     * double-free already-released native entries).
     *
     * @param message The specific failure message
     *
     * @return never returns
     */
    private static QuicCertConfig failBuild(String message) {
        throw new IllegalStateException(message);
    }


    /**
     * Releases every resource loaded by a failed build, attempting all cleanup
     * phases even if an earlier phase throws a fatal {@link Error}. Ordinary
     * failures are logged and ignored; the first fatal Error is returned (with
     * later fatal Errors attached as suppressed) so the caller can propagate it
     * after cleanup completes.
     *
     * @param loaded           Entries loaded before the failure
     * @param loadedClientAuth Client-auth snapshots built before the failure
     * @param arena            The snapshot arena
     *
     * @return The first fatal cleanup Error, or {@code null} if none occurred
     */
    private static Throwable cleanupFailedBuild(List<CertificateEntry> loaded,
            List<QuicClientAuthConfig> loadedClientAuth, Arena arena) {
        Throwable fatal = null;
        Set<CertificateEntry> processed = Collections.newSetFromMap(
                new IdentityHashMap<CertificateEntry, Boolean>());
        for (QuicClientAuthConfig clientAuth : loadedClientAuth) {
            if (clientAuth == null) {
                continue;
            }
            try {
                freeClientAuth(clientAuth);
            } catch (Throwable t) {
                fatal = noteCleanupFailure(fatal, t);
            }
        }
        for (CertificateEntry entry : loaded) {
            if (entry == null || !processed.add(entry)) {
                continue;
            }
            try {
                CertificateLoader.freeCertEntry(entry);
            } catch (Throwable t) {
                fatal = noteCleanupFailure(fatal, t);
            }
        }
        CertificateLoader.closeQuietly(arena);
        return fatal;
    }


    private static Throwable noteCleanupFailure(Throwable fatal, Throwable t) {
        if (t instanceof Error) {
            if (fatal == null) {
                return t;
            }
            if (fatal != t) {
                fatal.addSuppressed(t);
            }
            return fatal;
        }
        log.warn(sm.getString("certificateLoader.freeError"), t);
        return fatal;
    }


    /**
     * Releases the native objects and staging arena of this snapshot. The
     * snapshot is discarded after this method returns (or after a fatal
     * cleanup failure), so retaining its arena would retain the DER staging
     * allocations for no further use.
     * <p>
     * An entry object is shared between {@link #defaultCerts} and the
     * {@link #certsByHost} values, so entries are de-duplicated to avoid a
     * double free. Every entry and client-auth snapshot is attempted even if
     * an earlier cleanup fails. Ordinary failures are logged; the first fatal
     * {@link Error} is rethrown after all cleanup attempts, with later fatal
     * errors attached as suppressed. The arena is closed in a {@code finally}
     * block so a native cleanup failure cannot strand it.
     */
    public synchronized void free() {
        Throwable fatal = null;
        try {
            for (CertificateEntry entry : defaultCerts) {
                try {
                    freeEntry(entry);
                } catch (Throwable t) {
                    fatal = noteCleanupFailure(fatal, t);
                }
            }
            for (List<CertificateEntry> entries : certsByHost.values()) {
                for (CertificateEntry entry : entries) {
                    try {
                        freeEntry(entry);
                    } catch (Throwable t) {
                        fatal = noteCleanupFailure(fatal, t);
                    }
                }
            }
            for (QuicClientAuthConfig clientAuth : clientAuthByHost.values()) {
                try {
                    freeClientAuth(clientAuth);
                } catch (Throwable t) {
                    fatal = noteCleanupFailure(fatal, t);
                }
            }
            try {
                freeClientAuth(defaultClientAuth);
            } catch (Throwable t) {
                fatal = noteCleanupFailure(fatal, t);
            }
        } finally {
            CertificateLoader.closeQuietly(arena);
        }
        if (fatal != null) {
            throw (Error) fatal;
        }
    }


    /**
     * Frees one entry unless it has already been released. The entry is
     * marked before the native call so a throw cannot lead to a later second
     * free of the same native object; an ordinary failure is logged and the
     * remaining entries are still released, while fatal Errors (including
     * VirtualMachineError and generated-binding AssertionError/LinkageError)
     * propagate to {@link #free()}, which records them and continues with the
     * remaining cleanup attempts.
     *
     * @param entry The entry to release
     */
    private void freeEntry(CertificateEntry entry) {
        if (!freedEntries.add(entry)) {
            return;
        }
        try {
            CertificateLoader.freeCertEntry(entry);
        } catch (Throwable t) {
            ExceptionUtils.handleThrowable(t);
            if (t instanceof Error) {
                throw (Error) t;
            }
            log.warn(sm.getString("certificateLoader.freeError"), t);
        }
    }


    /**
     * Releases the native trust material of one client-auth snapshot. The
     * snapshot's own {@link QuicClientAuthConfig#free()} is idempotent, so a
     * host shared with {@link #defaultClientAuth} is safe to release twice.
     *
     * @param clientAuth The snapshot to release; may be {@code null}
     */
    private static void freeClientAuth(QuicClientAuthConfig clientAuth) {
        if (clientAuth == null) {
            return;
        }
        try {
            clientAuth.free();
        } catch (Throwable t) {
            ExceptionUtils.handleThrowable(t);
            if (t instanceof Error) {
                throw (Error) t;
            }
            log.warn(sm.getString("certificateLoader.freeError"), t);
        }
    }


    /**
     * Returns a short, log-safe description of where the private key for a
     * certificate is loaded from. For PEM configurations with a separate key
     * file, that is the key file the operator set; otherwise (key embedded in
     * the certificate file, or a keystore/bundle) it is the certificate
     * locator returned by {@link #certificateFileForLog}.
     *
     * @param certificate The certificate configuration to describe
     *
     * @return The key file locator, or the certificate locator / in-memory
     *         marker when no separate key file is configured
     */
    private static String keyFileForLog(SSLHostConfigCertificate certificate) {
        String file = certificate.getCertificateKeyFile();
        if (file == null) {
            return certificateFileForLog(certificate);
        }
        // Absolute locators may be URIs whose userinfo carries credentials
        // (user:secret@host); never log them in the clear.
        return redactUriUserInfo(file);
    }


    /**
     * Returns a short, log-safe description of where a certificate is
     * loaded from.
     *
     * @param certificate The certificate configuration to describe
     *
     * @return The certificate file, the key store file, an in-memory keystore
     *         marker, or a marker indicating that no certificate source is
     *         configured
     */
    private static String certificateFileForLog(SSLHostConfigCertificate certificate) {
        String file = certificate.getCertificateFile();
        if (file == null) {
            if (certificate.hasInMemoryKeystore()) {
                // The public getCertificateKeystore() performs keystore file
                // I/O and can throw for file-based configurations; the flag is
                // I/O-free.
                return "in-memory keystore";
            }
            file = certificate.getCertificateKeystoreFile();
        }
        if (file == null) {
            return "no configured certificate source";
        }
        // Absolute locators may be URIs whose userinfo carries credentials
        // (user:secret@host); never log them in the clear.
        return redactUriUserInfo(file);
    }


    /**
     * Removes the userinfo component from an absolute URI (including opaque
     * URIs wrapping a hierarchical URI, such as {@code jar:https://...}) or a
     * scheme-less network-path reference ({@code //user:pass@host/path}) for
     * logging, leaving the locator recognizable (scheme, host, path) without
     * credentials. A plain file path is returned unchanged.
     *
     * @param locator The configured certificate/keystore locator, or
     *                {@code null}
     *
     * @return The locator with any URI userinfo omitted, or {@code null} if
     *         the locator is {@code null}
     */
    static String redactUriUserInfo(String locator) {
        if (locator == null) {
            return null;
        }
        return redactUriUserInfo(locator, 0);
    }


    private static String redactUriUserInfo(String locator, int depth) {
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
            // Use the raw authority so registry-based authorities (for example
            // hosts containing '_' or an empty host) are redacted too;
            // URI.getRawAuthority() is needed because getRawUserInfo() returns
            // null for those forms. Scheme-less network-path references
            // (//user:pass@host/path) are handled the same way.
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
            // Not parseable as a URI (for example a locator accepted by a
            // custom ConfigFileLoader): still apply a best-effort userinfo
            // strip so an embedded user:password@ is not logged in the clear.
            return stripUserInfoFallback(locator);
        }
    }


    /**
     * Best-effort userinfo strip for a locator that is not a valid URI.
     * Supports scheme-qualified authorities ({@code scheme://user:pass@host})
     * and scheme-less network-path references ({@code //user:pass@host});
     * a plain file path is returned unchanged. The userinfo is the authority
     * component before the last '@' that precedes any path, query or fragment.
     *
     * @param locator The locator string
     *
     * @return The locator with a userinfo component removed, if one was found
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


    /**
     * Returns a diagnostic throwable that does not retain a cause chain which
     * could repeat an unredacted locator. The original throwable is retained
     * when its complete cause/suppression chain is already safe.
     *
     * @param t The throwable to sanitize for diagnostics
     *
     * @return The original or a sanitized diagnostic copy
     */
    static Throwable redactThrowable(Throwable t) {
        if (t == null || !requiresRedaction(t,
                Collections.newSetFromMap(new IdentityHashMap<Throwable, Boolean>()))) {
            return t;
        }
        return copyDiagnostic(t, false);
    }


    /**
     * Sanitizes an {@link IllegalStateException} while retaining its type and
     * stack frame. Cleanup failures are attached to the returned copy by the
     * caller, so the original failure is not exposed with an unsafe cause chain.
     *
     * @param e The exception to sanitize, or {@code null}
     *
     * @return The original exception when safe, otherwise a sanitized copy
     */
    static IllegalStateException redactIllegalStateException(IllegalStateException e) {
        if (e == null || !requiresRedaction(e,
                Collections.newSetFromMap(new IdentityHashMap<Throwable, Boolean>()))) {
            return e;
        }
        return (IllegalStateException) copyDiagnostic(e, true);
    }


    private static boolean requiresRedaction(Throwable t, Set<Throwable> seen) {
        if (t == null || !seen.add(t)) {
            return false;
        }
        String message = t.getMessage();
        if (!Objects.equals(message, redactUriUserInfo(message))) {
            return true;
        }
        if (requiresRedaction(t.getCause(), seen)) {
            return true;
        }
        for (Throwable suppressed : t.getSuppressed()) {
            if (requiresRedaction(suppressed, seen)) {
                return true;
            }
        }
        return false;
    }


    private static Throwable copyDiagnostic(Throwable t, boolean illegalState) {
        String message = redactUriUserInfo(t.getMessage());
        RuntimeException copy = illegalState ? new IllegalStateException(message) :
                new RuntimeException(message);
        copy.setStackTrace(t.getStackTrace());
        Throwable cause = t.getCause();
        if (cause != null && cause != t) {
            copy.initCause(shallowDiagnosticCopy(cause));
        }
        for (Throwable suppressed : t.getSuppressed()) {
            if (suppressed != t) {
                copy.addSuppressed(shallowDiagnosticCopy(suppressed));
            }
        }
        return copy;
    }


    static Throwable shallowDiagnosticCopy(Throwable t) {
        String message = redactUriUserInfo(t.getMessage());
        Throwable copy;
        if (t instanceof OutOfMemoryError) {
            copy = new OutOfMemoryError(message);
        } else if (t instanceof StackOverflowError) {
            copy = new StackOverflowError(message);
        } else if (t instanceof InternalError) {
            copy = new InternalError(message);
        } else if (t instanceof UnknownError) {
            copy = new UnknownError(message);
        } else if (t instanceof VirtualMachineError) {
            copy = new DiagnosticVirtualMachineError(message);
        } else if (t instanceof AssertionError) {
            copy = new AssertionError((Object) message);
        } else if (t instanceof LinkageError) {
            copy = new LinkageError(message);
        } else if (t instanceof Error) {
            copy = new Error(message);
        } else {
            copy = new RuntimeException(message);
        }
        copy.setStackTrace(t.getStackTrace());
        return copy;
    }


    /**
     * A sanitized VM error used when the original subtype has no public copy
     * constructor.
     */
    private static final class DiagnosticVirtualMachineError extends VirtualMachineError {
        private static final long serialVersionUID = 1L;

        DiagnosticVirtualMachineError(String message) {
            super(message);
        }
    }


    /**
     * Verifies that the private key of a loaded entry matches its leaf
     * certificate, using a temporary, otherwise unused SSL_CTX (the same
     * check the TCP OpenSSL engine performs with
     * {@code SSL_CTX_check_private_key()} in
     * {@code OpenSSLContext.applyCertEntry()}). Without it a readable but
     * mismatched pair would pass the snapshot build and fail for every client
     * that selects the host during the handshake, instead of being rejected
     * as a configuration error.
     * <p>
     * Failing to create the temporary context does not fail the build (the
     * real certificate application path reports its own errors); if the pair
     * cannot be installed into the temporary context, or the installed key
     * does not match the certificate, the entry is rejected. An ordinary
     * non-fatal exception escaping the check itself (for example a
     * {@link RuntimeException} from the binding) also rejects the entry
     * fail-closed after logging the cause; generated-binding
     * AssertionError/LinkageError and non-recoverable
     * VirtualMachineErrors propagate so the endpoint's fatal-binding policy can
     * fail the generation closed; StackOverflowError is treated as a
     * recoverable check failure and rejects the entry fail-closed.
     *
     * @param entry The loaded certificate/private-key entry
     *
     * @return {@code true} if the key matches the certificate (or the
     *         temporary context could not be allocated, so the check could not
     *         be run), {@code false} if the pair does not match or the check
     *         failed non-fatally
     */
    private static boolean validateCertKeyPair(CertificateEntry entry) {
        MemorySegment ctx = MemorySegment.NULL;
        try {
            ctx = openssl_h.SSL_CTX_new(openssl_h.TLS_server_method());
            if (ctx == null || ctx.equals(MemorySegment.NULL)) {
                return true;
            }
            // SSL_CTX_use_PrivateKey() checks the private key against the
            // certificate of the same type already installed in the context
            // and fails with "key values mismatch" for a mismatched pair.
            if (openssl_h.SSL_CTX_use_certificate(ctx, entry.leaf) != 1 ||
                    openssl_h.SSL_CTX_use_PrivateKey(ctx, entry.key) != 1) {
                return false;
            }
            return openssl_h.SSL_CTX_check_private_key(ctx) == 1;
        } catch (Throwable t) {
            ExceptionUtils.handleThrowable(t);
            if (t instanceof Error && !(t instanceof StackOverflowError)) {
                // Propagate fatal binding Errors (AssertionError/LinkageError)
                // to the builder's fatal-binding path instead of reporting a
                // pair mismatch and losing the original Error.
                throw (Error) t;
            }
            // A non-fatal failure of the check itself must not silently accept
            // an unvalidated entry. Reject it fail-closed and log the cause,
            // matching the class's fail-closed posture; a genuinely mismatched
            // pair would otherwise only be caught per connection at SNI time.
            log.warn(sm.getString("quicCertConfig.certKeyPairCheckFailed"), t);
            return false;
        } finally {
            if (ctx != null && !ctx.equals(MemorySegment.NULL)) {
                openssl_h.SSL_CTX_free(ctx);
            }
            // A key mismatch (or an SSL_CTX_new failure) leaves errors on
            // this thread's OpenSSL error queue; drop them so they do not
            // surface later as an unrelated bind/reload diagnostic.
            openssl_h.ERR_clear_error();
        }
    }
}
