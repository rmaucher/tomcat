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
package org.apache.tomcat.util.net.quic.ngtcp2;

import java.io.IOException;
import java.lang.foreign.MemorySegment;
import java.security.cert.X509Certificate;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Function;
import java.util.function.LongConsumer;
import java.util.function.Supplier;

import org.apache.tomcat.util.ExceptionUtils;
import org.apache.tomcat.util.net.SSLHostConfig;
import org.apache.tomcat.util.net.SSLHostConfigCertificate;
import org.apache.tomcat.util.net.openssl.panama.CertificateLoader;
import org.apache.tomcat.util.net.quic.QuicProtocol;
import org.apache.tomcat.util.net.quic.openssl.QuicCertConfig;
import org.apache.tomcat.util.net.quic.openssl.QuicCertificateManager;
import org.apache.tomcat.util.openssl.openssl_h;

/**
 * TLS configuration adapter for the ngtcp2 transport.
 * <p>
 * ngtcp2 uses a normal OpenSSL TLS context ({@code TLS_server_method}) through
 * {@code ngtcp2_crypto_ossl}. The common certificate loading, ALPN, SNI and
 * client-certificate authentication machinery lives in
 * {@link QuicCertificateManager}; this adapter gives it the ngtcp2-specific
 * SSL method and exposes the small configuration-generation API the ported
 * endpoint control flow expects. Client-certificate verification modes, trust
 * material and CRL-only revocation are therefore identical to the OpenSSL QUIC
 * endpoint; ngtcp2 does not maintain a second verify policy. Deployments must
 * keep the Java OpenSSL bindings and the {@code libssl} linked by
 * {@code libngtcp2_crypto_ossl} on the same native image.
 */
final class Ngtcp2CertificateManager {

    private static final org.apache.juli.logging.Log log =
            org.apache.juli.logging.LogFactory.getLog(Ngtcp2CertificateManager.class);
    private static final StringManagerHolder SM = new StringManagerHolder();

    private final QuicCertificateManager delegate;
    private volatile Function<Throwable, Error> fatalFailureHandler;

    Ngtcp2CertificateManager(Supplier<String> nameSupplier,
            Supplier<QuicProtocol> protocolSupplier,
            Function<String, SSLHostConfig> hostResolver) {
        this.delegate = new QuicCertificateManager(
                nameSupplier,
                protocolSupplier,
                hostResolver,
                openssl_h.TLS_server_method());
    }

    /**
     * Sets the reporter used for a fatal native-binding failure from the
     * shared certificate manager's upcall callbacks (SNI, ALPN, PSK or verify)
     * and native context-release cleanup, and from build-time certificate
     * snapshot construction. The reporter classifies the throwable and returns
     * the fatal binding {@link Error} (or {@code null} when it is not a binding
     * failure), allowing build() to fail the generation closed exactly like
     * the OpenSSL endpoint.
     *
     * @param handler The fatal-binding reporter, or {@code null}
     */
    void setFatalFailureHandler(Function<Throwable, Error> handler) {
        fatalFailureHandler = handler;
        if (handler == null) {
            delegate.setFatalFailureHandler(null);
        } else {
            delegate.setFatalFailureHandler(t -> reportFatalFailure(t));
        }
    }


    /*
     * Reports a possible fatal binding failure to the endpoint reporter, if
     * configured, and returns the fatal Error. Reporter failures are logged
     * best-effort and converted to {@code null}; non-recoverable
     * VirtualMachineErrors are rethrown by ExceptionUtils.handleThrowable().
     */
    private Error reportFatalFailure(Throwable t) {
        Function<Throwable, Error> handler = fatalFailureHandler;
        if (handler == null) {
            return null;
        }
        try {
            return handler.apply(t);
        } catch (Throwable handlerFailure) {
            ExceptionUtils.handleThrowable(handlerFailure);
            try {
                log.warn(SM.get("ngtcp2Endpoint.fatalFailureHandlerError"),
                        handlerFailure);
            } catch (Throwable ignored) {
                // Best effort only.
            }
            return null;
        }
    }


    void initialize(SSLHostConfig defaultHostConfig, SSLHostConfig[] hostConfigs)
            throws IOException {
        // build() throws on failure and never returns null.
        QuicCertConfig config = build(defaultHostConfig, hostConfigs, null);
        try {
            delegate.initialize(config);
        } catch (IllegalStateException e) {
            // The delegate may have rejected the snapshot as already
            // initialized, in which case the rejected snapshot stays with the
            // caller. If an unexpected failure happened after the delegate
            // installed it, however, the delegate still owns the live
            // configuration and freeing it here would leave a dangling
            // reference.
            if (!delegate.isInstalledConfig(config)) {
                freeConfig(config);
            }
            throw new IOException(e);
        } catch (IOException e) {
            throw e;
        } catch (Exception e) {
            throw new IOException(e);
        }
    }

    MemorySegment getConfig() {
        return delegate.getSslCtx();
    }

    X509Certificate[] parseChain(SSLHostConfigCertificate certificate) {
        return CertificateLoader.getCertificateChain(certificate);
    }

    Config prepareConfig(SSLHostConfig defaultHostConfig,
            SSLHostConfig[] hostConfigs, String reason) throws IOException {
        // build() throws on failure and never returns null.
        QuicCertConfig config = build(defaultHostConfig, hostConfigs, reason);
        return new Config(config, reason);
    }

    void installConfig(Config config) {
        if (config == null) {
            return;
        }
        // swapConfig() distinguishes a rejected cipher policy (the caller
        // still owns the snapshot) from a released manager (the snapshot was
        // freed inside swapConfig). Use the ownership outcome so a rejected
        // generation is released here instead of leaking its native objects.
        AtomicBoolean ownershipTransferred = new AtomicBoolean(false);
        try {
            delegate.swapConfig(config.config, config.reason, ownershipTransferred);
        } catch (Throwable t) {
            // Any failure escaping swapConfig before ownership transfer (a
            // rejected cipher policy, or an unexpected RuntimeException) leaves
            // the staged native snapshot in this caller's ownership and would
            // leak it unless released here; once the snapshot is installed
            // (ownershipTransferred) a later failure (freeing the previous
            // generation, applying PSK options) must not discard the live
            // configuration. The released-manager IllegalStateException is the
            // exception: swapConfig freed the snapshot itself before throwing.
            // The installed-configuration check also covers the tiny window in
            // which an asynchronous VM error lands between swapConfig's
            // certConfig assignment and the ownership-flag write: the snapshot
            // is then live even though the flag still reads false, so it must
            // not be freed (a leak on that path is strictly better than a
            // native use-after-free of the live configuration). This mirrors
            // the OpenSSL endpoint's swap task.
            if (!ownershipTransferred.get() &&
                    !(t instanceof IllegalStateException) &&
                    !delegate.isInstalledConfig(config.config)) {
                try {
                    discardPrepared(config);
                } catch (Throwable cleanupFailure) {
                    ExceptionUtils.handleThrowable(cleanupFailure);
                    t.addSuppressed(cleanupFailure);
                }
            }
            Error fatal = reportFatalFailure(t);
            ExceptionUtils.handleThrowable(t);
            if (fatal != null) {
                throw fatal;
            }
            throw t;
        }
    }

    void discardPrepared(Config config) {
        if (config != null) {
            freeConfig(config.config);
        }
    }


    /**
     * Releases a failed/uninstalled certificate snapshot. A fatal binding
     * failure is reported to the endpoint's fatal-failure handler before being
     * propagated, and the arena is always closed even when the native free
     * throws.
     */
    private void freeConfig(QuicCertConfig config) {
        if (config == null) {
            return;
        }
        try {
            config.free();
        } catch (Throwable t) {
            Error fatal = reportFatalFailure(t);
            ExceptionUtils.handleThrowable(t);
            if (fatal != null) {
                throw fatal;
            }
            if (t instanceof Error e) {
                throw e;
            }
            if (t instanceof RuntimeException re) {
                throw re;
            }
            throw new RuntimeException(t);
        } finally {
            CertificateLoader.closeQuietly(config.arena);
        }
    }


    void forgetConnection(long sslAddress) {
        delegate.forgetConnection(sslAddress);
    }

    void beginConnection(long sslAddress) {
        delegate.beginConnection(sslAddress);
    }

    LongConsumer getForgetConnectionCallback() {
        return delegate.getForgetConnectionCallback();
    }

    void release() {
        try {
            delegate.release();
        } catch (Throwable t) {
            Error fatal = reportFatalFailure(t);
            ExceptionUtils.handleThrowable(t);
            if (fatal != null) {
                throw fatal;
            }
            if (t instanceof Error e) {
                throw e;
            }
            if (t instanceof RuntimeException re) {
                throw re;
            }
            throw new RuntimeException(t);
        }
    }

    private QuicCertConfig build(SSLHostConfig defaultHostConfig,
            SSLHostConfig[] hostConfigs, String reason) throws IOException {
        try {
            // Use the throwing variant so configuration failures (for example
            // an unsupported OCSP/client-auth combination) surface their real
            // reason instead of the generic "no loadable certificate" message
            // the non-throwing variant reduces every failure to.
            return QuicCertConfig.buildCertConfigOrThrow(defaultHostConfig, hostConfigs);
        } catch (IllegalStateException e) {
            // QuicCertConfig.buildCertConfigOrThrow() already logged the
            // concrete configuration failure; do not emit a second ERROR record
            // for the same failure. Still run the fatal-binding classifier in
            // case a binding cause was wrapped, then report a reason-specific
            // exception message.
            Error fatal = reportFatalFailure(e);
            if (fatal != null) {
                throw fatal;
            }
            String detail = e.getMessage() != null ?
                    e.getMessage() : String.valueOf(e);
            if (reason == null) {
                throw new IOException(SM.get("ngtcp2Endpoint.certificateLoadFailed",
                        defaultHostConfig.getHostName(), detail), e);
            }
            throw new IOException(SM.get(
                    "ngtcp2Endpoint.certificateReloadFailedMessage",
                    reason, detail), e);
        } catch (Throwable t) {
            // Unexpected non-builder failure: log it once here with the cause.
            ExceptionUtils.handleThrowable(t);
            // Let the endpoint classify and record a fatal native-binding
            // failure before wrapping the failure as a configuration error.
            // A broken generated binding must fail the generation closed, not
            // be reported as a recoverable certificate configuration problem.
            Error fatal = reportFatalFailure(t);
            if (fatal != null) {
                throw fatal;
            }
            if (t instanceof Error e) {
                // Preserve ordinary JVM/programming Error propagation instead
                // of demoting it to a recoverable configuration IOException.
                throw e;
            }
            if (reason == null) {
                log.error(SM.get("ngtcp2Endpoint.certificateLoadFailed",
                        defaultHostConfig.getHostName(), String.valueOf(t)), t);
            } else {
                log.error(SM.get("ngtcp2Endpoint.certificateReloadFailed",
                        reason), t);
            }
            String detail = t.getMessage() != null ?
                    t.getMessage() : String.valueOf(t);
            if (reason == null) {
                throw new IOException(SM.get("ngtcp2Endpoint.certificateLoadFailed",
                        defaultHostConfig.getHostName(), detail), t);
            }
            throw new IOException(SM.get(
                    "ngtcp2Endpoint.certificateReloadFailedMessage",
                    reason, detail), t);
        }
    }

    static final class Config {
        private final QuicCertConfig config;
        private final String reason;

        Config(QuicCertConfig config, String reason) {
            this.config = config;
            this.reason = reason;
        }
    }

    /*
     * Indirection kept as defensive style: StringManager.getManager() only
     * reads the Class's package and does not initialize Ngtcp2Endpoint, so no
     * class-initialization cycle is actually possible either way.
     */
    private static final class StringManagerHolder {
        private final org.apache.tomcat.util.res.StringManager manager =
                org.apache.tomcat.util.res.StringManager.getManager(Ngtcp2Endpoint.class);

        String get(String key, Object... args) {
            return manager.getString(key, args);
        }
    }
}
