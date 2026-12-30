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
package org.apache.tomcat.util.net.quic;

import java.security.KeyManagementException;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;

import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLServerSocketFactory;
import javax.net.ssl.SSLSessionContext;
import javax.net.ssl.TrustManager;

import org.apache.juli.logging.Log;
import org.apache.juli.logging.LogFactory;
import org.apache.tomcat.util.net.SSLContext;
import org.apache.tomcat.util.res.StringManager;

/**
 * A minimal {@link SSLContext} implementation used by the QUIC endpoints
 * ({@code org.apache.tomcat.util.net.quic.openssl.QuicOpenSSLEndpoint},
 * {@code org.apache.tomcat.util.net.quic.quiche.QuicheEndpoint} and
 * {@code org.apache.tomcat.util.net.quic.ngtcp2.Ngtcp2Endpoint}) to expose
 * the TLS certificate information configured for a certificate to consumers
 * that read it through the certificate's SSLContext. In-tree consumers use it
 * for the Manager application's connector certificate diagnostics, the
 * certificate debug logging in {@code AbstractEndpoint.logCertificate()} and
 * the certificate expiry/reload checks in
 * {@code SSLHostConfig.certificatesExpiringBefore()}; this context is not a
 * JMX source.
 * <p>
 * The QUIC endpoints perform every handshake natively (OpenSSL, including the
 * OpenSSL TLS stack used through ngtcp2, or quiche),
 * so there is no real SSLContext behind it. This context therefore only reports the
 * configured certificate data: {@link #getCertificateChain(String)} returns
 * the chain configured for the certificate this context was created for,
 * which is not necessarily the chain a transport presents, and
 * {@link #getAcceptedIssuers()} returns {@code null} (unavailable): client-certificate
 * trust material is per host and is applied natively at handshake time, not
 * exposed through this reporting-only context. The {@code init()},
 * {@code createSSLEngine()}, {@code getServerSessionContext()},
 * {@code getServerSocketFactory()} and {@code getSupportedSSLParameters()}
 * methods throw {@link UnsupportedOperationException}; {@link #destroy()}
 * is a no-op because this context holds no resources. Inherited reporting
 * helpers remain usable for alias resolution.
 */
public class QuicSSLContext implements SSLContext {

    private static final Log log = LogFactory.getLog(QuicSSLContext.class);
    private static final StringManager sm =
            StringManager.getManager(QuicSSLContext.class);

    private final X509Certificate[] certificateChain;

    /**
     * Creates a context that reports the given certificate chain.
     *
     * @param certificateChain The chain to report, or {@code null} if the
     *                         chain could not be read from the configured
     *                         certificate source
     */
    public QuicSSLContext(X509Certificate[] certificateChain) {
        if (certificateChain == null) {
            this.certificateChain = null;
            log.warn(sm.getString("quicSslContext.nullChain"));
        } else {
            this.certificateChain = certificateChain.clone();
        }
    }


    /**
     * {@inheritDoc}
     * <p>
     * The alias is never used to select the chain: this context reports the
     * one chain of the certificate it was created for and returns that same
     * chain for any alias. Which certificate is actually presented is decided
     * by the transport, not here: the OpenSSL and ngtcp2 transports select
     * among the configured certificates by SNI and key type at handshake time,
     * whereas the quiche transport serves a single default certificate and
     * performs no SNI selection.
     *
     * @param alias The key alias (ignored)
     *
     * @return The configured certificate chain, or {@code null} if the chain
     *         could not be read from the configured certificate source
     */
    @Override
    public X509Certificate[] getCertificateChain(String alias) {
        if (certificateChain == null) {
            return null;
        }
        return certificateChain.clone();
    }


    /**
     * {@inheritDoc}
     * <p>
     * Client-certificate trust material is per host and applied natively at
     * handshake time, so this reporting-only context cannot expose accepted
     * issuers. Returning {@code null} (rather than an empty array) tells the
     * Manager that the value is unavailable for this connector instead of
     * falsely reporting that no trust anchors are configured.
     *
     * @return Always {@code null}: the accepted issuers are not available to
     *         this reporting-only context
     */
    @Override
    public X509Certificate[] getAcceptedIssuers() {
        return null;
    }


    /**
     * Not supported. Handshakes (and therefore the initialization of TLS
     * state) are performed natively by the QUIC endpoint, so this method
     * always throws {@link UnsupportedOperationException} (the
     * declared {@link KeyManagementException} is only the interface's
     * signature and is never thrown).
     *
     * @param kms Ignored
     * @param tms Ignored
     * @param sr  Ignored
     */
    @Override
    public void init(KeyManager[] kms, TrustManager[] tms, SecureRandom sr)
            throws KeyManagementException {
        throw new UnsupportedOperationException();
    }


    /**
     * No-op. This context holds no native resources.
     */
    @Override
    public void destroy() {
        // NO-OP
    }


    /**
     * Not supported. Handshakes are performed natively by the QUIC endpoint.
     *
     * @return never returns
     */
    @Override
    public SSLSessionContext getServerSessionContext() {
        throw new UnsupportedOperationException();
    }


    /**
     * Not supported. Handshakes are performed natively by the QUIC endpoint.
     *
     * @return never returns
     */
    @Override
    public SSLEngine createSSLEngine() {
        throw new UnsupportedOperationException();
    }


    /**
     * Not supported. This endpoint does not serve TLS over sockets.
     *
     * @return never returns
     */
    @Override
    public SSLServerSocketFactory getServerSocketFactory() {
        throw new UnsupportedOperationException();
    }


    /**
     * Not supported. OpenSSL reports the cipher list of the endpoint's native
     * SSL_CTX; ngtcp2 publishes a configured/built-in TLS 1.3 suite list
     * without reading a native SSL_CTX; quiche reports its fixed TLS 1.3
     * default suite list. All are published on the SSL host configuration.
     *
     * @return never returns
     */
    @Override
    public SSLParameters getSupportedSSLParameters() {
        throw new UnsupportedOperationException();
    }
}
