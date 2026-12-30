/*
 *  Licensed to the Apache Software Foundation (ASF) under one or more
 *  contributor license agreements.  See the NOTICE file distributed with
 *  this work for additional information regarding copyright ownership.
 *  The ASF licenses this file to You under the Apache License, Version 2.0
 *  (the "License"); you may not use this file except in compliance with
 *  the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */
package org.apache.coyote.http3;

import java.io.BufferedReader;
import java.io.FileInputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import javax.net.ssl.X509TrustManager;

import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.junit.Assert;
import org.junit.Assume;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.authenticator.SSLAuthenticator;
import org.apache.catalina.connector.Connector;
import org.apache.catalina.startup.TesterMapRealm;
import org.apache.catalina.startup.Tomcat;
import org.apache.tomcat.util.descriptor.web.LoginConfig;
import org.apache.tomcat.util.descriptor.web.SecurityCollection;
import org.apache.tomcat.util.descriptor.web.SecurityConstraint;
import org.apache.tomcat.util.net.SSLHostConfig;
import org.apache.tomcat.util.net.SSLHostConfigCertificate;
import org.apache.tomcat.util.net.SSLHostConfigPreSharedKey;

/**
 * Tests for QUIC client-certificate authentication: the four
 * {@code certificateVerification} modes, native CA file/path and Java
 * truststore/custom trust-manager sources, CRL-only revocation checking,
 * per-SNI policies, reloads and the quiche transport's documented
 * limitations.
 */
public class TestQuicClientAuth extends Http3TestBase {

    private static final String CERT_DIR = "test/org/apache/coyote/http3/";

    private static final String SERVER_CERT = CERT_DIR + "quic-default-cert.pem";
    private static final String SERVER_KEY = CERT_DIR + "quic-default-key.pem";
    private static final String CLIENT_CA = CERT_DIR + "quic-ca-cert.pem";
    private static final String CLIENT_CERT = CERT_DIR + "quic-client-cert.pem";
    private static final String CLIENT_KEY = CERT_DIR + "quic-client-key.pem";
    private static final String CLIENT_REVOKED_CERT =
            CERT_DIR + "quic-client-revoked-cert.pem";
    private static final String CLIENT_REVOKED_KEY =
            CERT_DIR + "quic-client-revoked-key.pem";
    private static final String CLIENT_EXPIRED_CERT =
            CERT_DIR + "quic-client-expired-cert.pem";
    private static final String CLIENT_EXPIRED_KEY =
            CERT_DIR + "quic-client-expired-key.pem";
    private static final String UNTRUSTED_CLIENT_CERT =
            CERT_DIR + "quic-client-untrusted-cert.pem";
    private static final String UNTRUSTED_CLIENT_KEY =
            CERT_DIR + "quic-client-untrusted-key.pem";
    private static final String UNTRUSTED_CA =
            CERT_DIR + "quic-client-untrusted-ca-cert.pem";
    private static final String CRL = CERT_DIR + "quic-ca-crl.pem";
    private static final String EXPIRED_CRL =
            CERT_DIR + "quic-ca-crl-expired.pem";
    private static final String MISSING_CRL =
            CERT_DIR + "quic-other-ca-crl.pem";
    private static final String CLIENT_CRLDP_CERT =
            CERT_DIR + "quic-client-crldp-cert.pem";
    private static final String CLIENT_CRLDP_KEY =
            CERT_DIR + "quic-client-crldp-key.pem";
    private static final String CLIENT_LARGE_CERT =
            CERT_DIR + "quic-client-large-cert.pem";
    private static final String CLIENT_LARGE_KEY =
            CERT_DIR + "quic-client-large-key.pem";
    private static final String TRUST_STORE_PASSWORD = "changeit";
    private static final String CA_DIR = CERT_DIR + "quic-ca-dir";
    private static final String CRL_DIR = CERT_DIR + "quic-crl-dir";

    @Override
    public void setUp() throws Exception {
        super.setUp();
        assumeQuicEnvironmentAvailable();
    }


    @Test
    public void testClientCertAuthenticationServletApi() throws Exception {
        SSLHostConfig host = clientAuthHost(null, "OPTIONAL", CLIENT_CA, null);
        startHttp3Server(TestQuicClientAuth::configureClientCertAuth, host);
        assertClientCert(clientRequest("/protected", null, CLIENT_CERT,
                CLIENT_KEY, 0), "CN=quic-client");

        // Without a client certificate the CLIENT-CERT protected resource
        // must fail authentication (401).
        ClientOutput unauthenticated = clientRequest("/protected", null,
                null, null, 0);
        Assert.assertEquals("Expected authentication failure",
                HttpServletResponse.SC_UNAUTHORIZED,
                unauthenticated.getResponses().get(0).getStatus());
    }


    @Test
    public void testNoneDoesNotRequestClientCert() throws Exception {
        startHttp3Server(clientAuthHost(null, "NONE", CLIENT_CA, null));
        assertResponse(clientRequest("/clientcert", null, null, null, 0));
        // NONE never requests a certificate, so even an untrusted client
        // certificate is not sent or checked.
        ClientOutput output = clientRequest("/clientcert", null,
                UNTRUSTED_CLIENT_CERT, UNTRUSTED_CLIENT_KEY, 0);
        assertResponse(output);
        Assert.assertEquals("NONE", new String(
                output.getResponses().get(0).getBody(),
                StandardCharsets.UTF_8));
    }


    @Test
    public void testOptionalNoClientCert() throws Exception {
        startHttp3Server(clientAuthHost(null, "OPTIONAL", CLIENT_CA, null));
        assertResponse(clientRequest("/clientcert", null, null, null, 0));
    }


    @Test
    public void testOptionalValidClientCert() throws Exception {
        startHttp3Server(clientAuthHost(null, "OPTIONAL", CLIENT_CA, null));
        ClientOutput output = clientRequest("/clientcert", null, CLIENT_CERT,
                CLIENT_KEY, 0);
        assertClientCert(output, "CN=quic-client");
    }


    @Test
    public void testClientCertChainResolvedOncePerConnection() throws Exception {
        // Two requests on one connection: the peer certificate chain is
        // resolved (native read on the poll thread, JCA parse on the worker
        // thread) once and cached on the connection, so every dispatch exposes
        // the same certificate without re-running the native read/parse.
        startHttp3Server(clientAuthHost(null, "OPTIONAL", CLIENT_CA, null));
        ClientOutput output = clientRequest("/clientcert", null, CLIENT_CERT,
                CLIENT_KEY, 0, "--requests", "2");
        int bodies = 0;
        String first = null;
        String last = null;
        for (String line : output.getLines()) {
            if (!line.startsWith("BODY=")) {
                continue;
            }
            String body = new String(Base64.getDecoder().decode(
                    line.substring("BODY=".length())), StandardCharsets.UTF_8);
            bodies++;
            if (first == null) {
                first = body;
            }
            last = body;
        }
        Assert.assertEquals(
                "Expected two servlet dispatches on one connection: " +
                        output.getLines(),
                2, bodies);
        Assert.assertEquals("CN=quic-client", first);
        Assert.assertEquals("CN=quic-client", last);
    }


    @Test
    public void testOptionalLargeClientCert() throws Exception {
        // A client certificate larger than 64 KiB. The OpenSSL/ngtcp2
        // transports accept it (their TLS certificate-message limits are
        // larger), while quiche 0.30.1 refuses QUIC CRYPTO stream data at
        // offsets >= 64 KiB (MAX_CRYPTO_STREAM_OFFSET) with FINAL_SIZE, so the
        // handshake cannot carry it. The certificate carries a 70,000-byte
        // custom extension and is signed by the test CA so OPTIONAL
        // verification would otherwise accept it.
        startHttp3Server(clientAuthHost(null, "OPTIONAL", CLIENT_CA, null));
        ClientOutput output = clientRequest("/clientcert", null,
                CLIENT_LARGE_CERT, CLIENT_LARGE_KEY, 0,
                "--crypto-buffer-size", "131072");
        if (endpointIsQuiche()) {
            // Documented quiche limitation: the handshake fails before the
            // certificate reaches the application.
            assertHandshakeFailure(output);
        } else {
            assertClientCert(output, "CN=quic-large");
        }
    }


    @Test
    public void testOptionalUntrustedClientCert() throws Exception {
        startHttp3Server(clientAuthHost(null, "OPTIONAL", CLIENT_CA, null));
        assertHandshakeFailure(clientRequest("/simple", null,
                UNTRUSTED_CLIENT_CERT, UNTRUSTED_CLIENT_KEY, 1));
    }


    @Test
    public void testOptionalExpiredClientCert() throws Exception {
        startHttp3Server(clientAuthHost(null, "OPTIONAL", CLIENT_CA, null));
        assertHandshakeFailure(clientRequest("/simple", null,
                CLIENT_EXPIRED_CERT, CLIENT_EXPIRED_KEY, 1));
    }


    @Test
    public void testOptionalNoCa() throws Exception {
        Assume.assumeFalse("The quiche transport supports OPTIONAL only", endpointIsQuiche());
        startHttp3Server(clientAuthHost(null, "OPTIONAL_NO_CA", null, null));
        assertResponse(clientRequest("/clientcert", null, null, null, 0));
        assertClientCert(clientRequest("/clientcert", null, UNTRUSTED_CLIENT_CERT,
                UNTRUSTED_CLIENT_KEY, 0), "CN=quic-client-untrusted");
        assertHandshakeFailure(clientRequest("/simple", null,
                CLIENT_EXPIRED_CERT, CLIENT_EXPIRED_KEY, 1));
    }


    @Test
    public void testRequired() throws Exception {
        Assume.assumeFalse("The quiche transport supports OPTIONAL only", endpointIsQuiche());
        startHttp3Server(clientAuthHost(null, "REQUIRED", CLIENT_CA, null));
        assertHandshakeFailure(clientRequest("/simple", null, null, null, 1));
        assertClientCert(clientRequest("/clientcert", null, CLIENT_CERT,
                CLIENT_KEY, 0), "CN=quic-client");
        assertHandshakeFailure(clientRequest("/simple", null,
                UNTRUSTED_CLIENT_CERT, UNTRUSTED_CLIENT_KEY, 1));
    }


    @Test
    public void testRequiredJavaTruststore() throws Exception {
        Assume.assumeFalse("The quiche transport supports native CA locations only",
                endpointIsQuiche());
        String trustStore = createTrustStore("quic-required-ca.jks");
        SSLHostConfig host = clientAuthHost(null, "REQUIRED", null, null);
        host.setTruststoreFile(trustStore);
        host.setTruststoreType("JKS");
        host.setTruststorePassword(TRUST_STORE_PASSWORD);
        startHttp3Server(host);
        assertHandshakeFailure(clientRequest("/simple", null, null, null, 1));
        assertClientCert(clientRequest("/clientcert", null, CLIENT_CERT,
                CLIENT_KEY, 0), "CN=quic-client");
        assertHandshakeFailure(clientRequest("/simple", null,
                UNTRUSTED_CLIENT_CERT, UNTRUSTED_CLIENT_KEY, 1));
    }


    @Test
    public void testRequiredInMemoryKeyStore() throws Exception {
        Assume.assumeFalse("The quiche transport supports native CA locations only",
                endpointIsQuiche());
        SSLHostConfig host = clientAuthHost(null, "REQUIRED", null, null);
        host.setTrustStore(createInMemoryTrustStore());
        startHttp3Server(host);
        assertHandshakeFailure(clientRequest("/simple", null, null, null, 1));
        assertClientCert(clientRequest("/clientcert", null, CLIENT_CERT,
                CLIENT_KEY, 0), "CN=quic-client");
        assertHandshakeFailure(clientRequest("/simple", null,
                UNTRUSTED_CLIENT_CERT, UNTRUSTED_CLIENT_KEY, 1));
    }


    @Test
    public void testCaPath() throws Exception {
        startHttp3Server(clientAuthHost(null, "OPTIONAL", null, absolute(CA_DIR)));
        assertClientCert(clientRequest("/clientcert", null, CLIENT_CERT,
                CLIENT_KEY, 0), "CN=quic-client");
    }


    @Test
    public void testEmptyCaPath() throws Exception {
        // A readable but empty CA directory leaves the advertised client CA
        // name stack empty. Building that snapshot must release the native
        // stack exactly once and still start the connector.
        Path emptyCaPath = Files.createTempDirectory(tempDir(),
                "empty-ca-path-");
        startHttp3Server(clientAuthHost(null, "OPTIONAL", null,
                emptyCaPath.toAbsolutePath().toString()));
        assertResponse(clientRequest("/clientcert", null, null, null, 0));
    }


    @Test
    public void testDuplicateHostDropsStalePskSelector() throws Exception {
        Assume.assumeFalse("The OpenSSL QUIC builder is required",
                endpointIsQuiche() || endpointIsNgtcp2());
        SSLHostConfig pskHost = new SSLHostConfig();
        pskHost.setHostName("dup.test");
        pskHost.setSslProtocol("tls");
        pskHost.setCertificateVerification("NONE");
        SSLHostConfigPreSharedKey psk = new SSLHostConfigPreSharedKey(pskHost);
        psk.setIdentity("dup-psk");
        psk.setKey("00112233445566778899aabbccddeeff"
                + "00112233445566778899aabbccddeeff");
        pskHost.addPreSharedKey(psk);

        SSLHostConfig certHost = clientAuthHost("dup.test", "REQUIRED",
                CLIENT_CA, null);
        // Resolve the FFM-backed snapshot builder reflectively so this test
        // class remains compilable against the Java 21 API. The OpenSSL QUIC
        // classes are compiled only by the Java 25+ FFM pass and are absent
        // on Java 21; the QUIC environment assumption above skips this test
        // there before this point is reached.
        Class<?> configClass = Class.forName(
                "org.apache.tomcat.util.net.quic.openssl.QuicCertConfig");
        Method build = configClass.getMethod("buildCertConfig",
                SSLHostConfig.class, SSLHostConfig[].class);
        Object config = build.invoke(null, certHost,
                new SSLHostConfig[] { pskHost, certHost });
        Assert.assertNotNull("The duplicate-host snapshot must build", config);
        try {
            // The later host has no PSKs, so the displaced PSK selector must
            // not stay reachable for its host name or as the default selector.
            Map<?, ?> pskByHost = (Map<?, ?>) configClass
                    .getField("pskByHost").get(config);
            Assert.assertFalse("A stale PSK selector was retained",
                    pskByHost.containsKey("dup.test"));
            Assert.assertNull("A stale default PSK selector was retained",
                    configClass.getField("defaultPskSelector").get(config));
            Assert.assertFalse("pskOnly must follow the retained certificates",
                    ((Boolean) configClass.getField("pskOnly").get(config))
                            .booleanValue());
            Object defaultClientAuth = configClass
                    .getField("defaultClientAuth").get(config);
            Object verification = defaultClientAuth.getClass()
                    .getField("verification").get(defaultClientAuth);
            Assert.assertEquals(SSLHostConfig.CertificateVerification.REQUIRED,
                    verification);
        } finally {
            try {
                configClass.getMethod("free").invoke(config);
            } finally {
                Object arena = configClass.getField("arena").get(config);
                try {
                    Class.forName("java.lang.foreign.Arena").getMethod("close")
                            .invoke(arena);
                } catch (Exception e) {
                    // free() now closes the snapshot arena; tolerate an
                    // already-closed arena here.
                    if (!(e.getCause() instanceof IllegalStateException)) {
                        throw e;
                    }
                }
            }
        }
    }


    @Test
    public void testJavaTruststore() throws Exception {
        Assume.assumeFalse("The quiche transport supports native CA locations only", endpointIsQuiche());
        String trustStore = createTrustStore("quic-client-ca.jks");
        SSLHostConfig host = clientAuthHost(null, "OPTIONAL", null, null);
        host.setTruststoreFile(trustStore);
        host.setTruststoreType("JKS");
        host.setTruststorePassword(TRUST_STORE_PASSWORD);
        startHttp3Server(host);
        assertClientCert(clientRequest("/clientcert", null, CLIENT_CERT,
                CLIENT_KEY, 0), "CN=quic-client");
        assertHandshakeFailure(clientRequest("/simple", null,
                UNTRUSTED_CLIENT_CERT, UNTRUSTED_CLIENT_KEY, 1));
    }


    @Test
    public void testInMemoryKeyStore() throws Exception {
        Assume.assumeFalse("The quiche transport supports native CA locations only", endpointIsQuiche());
        SSLHostConfig host = clientAuthHost(null, "OPTIONAL", null, null);
        host.setTrustStore(createInMemoryTrustStore());
        startHttp3Server(host);
        assertClientCert(clientRequest("/clientcert", null, CLIENT_CERT,
                CLIENT_KEY, 0), "CN=quic-client");
        assertHandshakeFailure(clientRequest("/simple", null,
                UNTRUSTED_CLIENT_CERT, UNTRUSTED_CLIENT_KEY, 1));
    }


    @Test
    public void testInvalidTrustManagerClassRejected() throws Exception {
        Assume.assumeFalse("The quiche transport supports native CA locations only",
                endpointIsQuiche());
        SSLHostConfig host = clientAuthHost(null, "OPTIONAL", null, null);
        host.setTrustManagerClassName("java.lang.Object");
        assertConnectorNotStarted(host);
    }


    @Test
    public void testCustomTrustManager() throws Exception {
        Assume.assumeFalse("The quiche transport supports native CA locations only", endpointIsQuiche());
        SSLHostConfig host = clientAuthHost(null, "OPTIONAL", null, null);
        host.setTrustManagerClassName(AcceptValidTrustManager.class.getName());
        startHttp3Server(host);
        assertClientCert(clientRequest("/clientcert", null, CLIENT_CERT,
                CLIENT_KEY, 0), "CN=quic-client");
        // The custom manager accepts a certificate that the CA would reject,
        // proving that the custom path controls the decision.
        assertClientCert(clientRequest("/clientcert", null,
                UNTRUSTED_CLIENT_CERT, UNTRUSTED_CLIENT_KEY, 0),
                "CN=quic-client-untrusted");
        assertHandshakeFailure(clientRequest("/simple", null,
                CLIENT_EXPIRED_CERT, CLIENT_EXPIRED_KEY, 1));
    }


    @Test
    public void testCustomTrustManagerAuthType() throws Exception {
        Assume.assumeFalse("The quiche transport supports native CA locations only",
                endpointIsQuiche());
        SSLHostConfig host = clientAuthHost(null, "OPTIONAL", null, null);
        host.setTrustManagerClassName(
                AuthTypeCheckingTrustManager.class.getName());
        startHttp3Server(host);
        assertClientCert(clientRequest("/clientcert", null, CLIENT_CERT,
                CLIENT_KEY, 0), "CN=quic-client");
    }


    @Test
    public void testCrlFile() throws Exception {
        Assume.assumeFalse("The quiche transport has no CRL support", endpointIsQuiche());
        startHttp3Server(clientAuthHost(null, "OPTIONAL", CLIENT_CA, null, CRL));
        assertClientCert(clientRequest("/clientcert", null, CLIENT_CERT,
                CLIENT_KEY, 0), "CN=quic-client");
        assertHandshakeFailure(clientRequest("/simple", null,
                CLIENT_REVOKED_CERT, CLIENT_REVOKED_KEY, 1));
    }


    @Test
    public void testCrlPath() throws Exception {
        Assume.assumeFalse("The quiche transport has no CRL support", endpointIsQuiche());
        startHttp3Server(clientAuthHost(null, "OPTIONAL", CLIENT_CA, null, null,
                absolute(CRL_DIR)));
        assertClientCert(clientRequest("/clientcert", null, CLIENT_CERT,
                CLIENT_KEY, 0), "CN=quic-client");
        assertHandshakeFailure(clientRequest("/simple", null,
                CLIENT_REVOKED_CERT, CLIENT_REVOKED_KEY, 1));
    }


    @Test
    public void testExpiredCrlFailsClosed() throws Exception {
        Assume.assumeFalse("The quiche transport has no CRL support", endpointIsQuiche());
        startHttp3Server(clientAuthHost(null, "OPTIONAL", CLIENT_CA, null,
                EXPIRED_CRL));
        assertHandshakeFailure(clientRequest("/simple", null, CLIENT_CERT,
                CLIENT_KEY, 1));
    }


    @Test
    public void testMissingCrlFailsClosed() throws Exception {
        Assume.assumeFalse("The quiche transport has no CRL support",
                endpointIsQuiche());
        // The CRL belongs to a different issuer, so the presented test-CA
        // certificate has no CRL and verification must fail closed.
        startHttp3Server(clientAuthHost(null, "OPTIONAL", CLIENT_CA, null,
                MISSING_CRL));
        assertHandshakeFailure(clientRequest("/simple", null, CLIENT_CERT,
                CLIENT_KEY, 1));
    }


    @Test
    public void testJavaTruststoreCrlFile() throws Exception {
        Assume.assumeFalse("The quiche transport has no CRL support", endpointIsQuiche());
        String trustStore = createTrustStore("quic-client-ca-crl.jks");
        SSLHostConfig host = clientAuthHost(null, "OPTIONAL", null, null);
        host.setTruststoreFile(trustStore);
        host.setTruststoreType("JKS");
        host.setTruststorePassword(TRUST_STORE_PASSWORD);
        host.setCertificateRevocationListFile(absolute(CRL));
        host.setRevocationEnabled(true);
        startHttp3Server(host);
        assertClientCert(clientRequest("/clientcert", null, CLIENT_CERT,
                CLIENT_KEY, 0), "CN=quic-client");
        assertHandshakeFailure(clientRequest("/simple", null,
                CLIENT_REVOKED_CERT, CLIENT_REVOKED_KEY, 1));
    }


    @Test
    public void testJavaTruststoreCrlDistributionPointNotFetched() throws Exception {
        Assume.assumeFalse("The quiche transport has no CRL support", endpointIsQuiche());
        // The configured CRL belongs to a different issuer, so the presented
        // certificate is not covered and the handshake must fail closed. The
        // certificate carries a CRL distribution point pointing at the local
        // listener below; the JDK's non-legacy PKIX revocation checker would
        // download that CRL synchronously on the QUIC poll thread, which the
        // connector must not do.
        java.net.ServerSocket listener;
        try {
            listener = new java.net.ServerSocket(19443);
        } catch (java.io.IOException ioe) {
            Assume.assumeNoException("CRLDP regression-test port unavailable", ioe);
            return;
        }
        listener.setSoTimeout(100);
        try {
            String trustStore = createTrustStore("quic-client-ca-crl.jks");
            SSLHostConfig host = clientAuthHost(null, "OPTIONAL", null, null);
            host.setTruststoreFile(trustStore);
            host.setTruststoreType("JKS");
            host.setTruststorePassword(TRUST_STORE_PASSWORD);
            host.setCertificateRevocationListFile(absolute(MISSING_CRL));
            host.setRevocationEnabled(true);
            startHttp3Server(host);
            assertHandshakeFailure(clientRequest("/simple", null,
                    CLIENT_CRLDP_CERT, CLIENT_CRLDP_KEY, 1));
            try (java.net.Socket socket = listener.accept()) {
                Assert.fail("CRL distribution point was fetched during the TLS handshake");
            } catch (java.net.SocketTimeoutException expected) {
                // Expected: no CRL distribution point lookup.
            }
        } finally {
            listener.close();
        }
    }


    @Test
    public void testOcspRejected() throws Exception {
        // ocspEnabled is rejected for QUIC in every mode.
        SSLHostConfig host = clientAuthHost(null, "OPTIONAL", CLIENT_CA, null);
        host.setOcspEnabled(true);
        assertConnectorNotStarted(host);
    }


    @Test
    public void testRevocationWithoutCrlRejected() throws Exception {
        SSLHostConfig host = clientAuthHost(null, "OPTIONAL", CLIENT_CA, null);
        host.setRevocationEnabled(true);
        assertConnectorNotStarted(host);
    }


    @Test
    public void testOptionalNoCaIgnoresRevocationWithoutCrl() throws Exception {
        Assume.assumeFalse("The quiche transport supports OPTIONAL only", endpointIsQuiche());
        SSLHostConfig host = clientAuthHost(null, "OPTIONAL_NO_CA", CLIENT_CA,
                null);
        host.setRevocationEnabled(true);
        startHttp3Server(host);
        assertResponse(clientRequest("/simple", null, null, null, 0));
    }


    @Test
    public void testRequiredWithoutTrustRejected() throws Exception {
        assertConnectorNotStarted(clientAuthHost(null, "REQUIRED", null, null));
    }


    @Test
    public void testAmbiguousInMemoryKeyStoreAndCaFileRejected() throws Exception {
        Assume.assumeFalse("The quiche transport supports native CA locations only",
                endpointIsQuiche());
        SSLHostConfig host = clientAuthHost(null, "OPTIONAL", CLIENT_CA, null);
        host.setTrustStore(createInMemoryTrustStore());
        assertConnectorNotStarted(host);
    }


    @Test
    public void testQuicheBlankTruststoreFileWithNativeCaAccepted()
            throws Exception {
        Assume.assumeTrue("quiche-specific", endpointIsQuiche());
        SSLHostConfig host = clientAuthHost(null, "OPTIONAL", CLIENT_CA, null);
        host.setTruststoreFile("");
        startHttp3Server(host);
        assertResponse(clientRequest("/simple", null, null, null, 0));
    }


    @Test
    public void testQuicheReorderedCipherSuitesAccepted() throws Exception {
        Assume.assumeTrue("quiche-specific", endpointIsQuiche());
        SSLHostConfig host = clientAuthHost(null, "OPTIONAL", CLIENT_CA, null);
        host.setCipherSuites("TLS_AES_128_GCM_SHA256:"
                + "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256");
        startHttp3Server(host);
        assertResponse(clientRequest("/simple", null, null, null, 0));
    }


    @Test
    public void testQuicheExplicitNamedGroupsRejected() throws Exception {
        Assume.assumeTrue("quiche-specific", endpointIsQuiche());
        SSLHostConfig host = clientAuthHost(null, "OPTIONAL", CLIENT_CA, null);
        host.setGroups("X25519:P-256");
        assertConnectorNotStarted(host);
    }


    @Test
    public void testBlankTruststoreFileWithNativeCaAccepted() throws Exception {
        Assume.assumeFalse("The quiche transport supports native CA locations only",
                endpointIsQuiche());
        // A blank truststoreFile must not be misclassified as an in-memory
        // Java truststore; the native CA source must still be accepted.
        SSLHostConfig host = clientAuthHost(null, "OPTIONAL", CLIENT_CA, null);
        host.setTruststoreFile("");
        startHttp3Server(host);
        assertResponse(clientRequest("/simple", null, null, null, 0));
    }


    @Test
    public void testBlankTruststoreFileWithoutTrustSourceRejected()
            throws Exception {
        Assume.assumeFalse("The quiche transport supports native CA locations only",
                endpointIsQuiche());
        // With no native CA, custom manager or genuine in-memory truststore,
        // a blank truststoreFile must fail the bind rather than constructing
        // an empty Java trust manager.
        SSLHostConfig host = clientAuthHost(null, "OPTIONAL", null, null);
        host.setTruststoreFile("");
        host.setTruststoreAlgorithm("SunX509");
        assertConnectorNotStarted(host);
    }


    @Test
    public void testCrlPathWithJavaTrustRejected() throws Exception {
        SSLHostConfig host = clientAuthHost(null, "OPTIONAL", null, null);
        host.setTruststoreFile(createTrustStore("config-fail.jks"));
        host.setTruststoreType("JKS");
        host.setTruststorePassword(TRUST_STORE_PASSWORD);
        host.setCertificateRevocationListPath(absolute(CRL_DIR));
        assertConnectorNotStarted(host);
    }


    @Test
    public void testQuicheUnsupportedModesRejected() throws Exception {
        Assume.assumeTrue("quiche-specific limitation", endpointIsQuiche());
        assertConnectorNotStarted(clientAuthHost(null, "OPTIONAL_NO_CA",
                null, null));
    }


    @Test
    public void testQuicheRequiredRejected() throws Exception {
        Assume.assumeTrue("quiche-specific limitation", endpointIsQuiche());
        assertConnectorNotStarted(clientAuthHost(null, "REQUIRED", CLIENT_CA,
                null));
    }


    @Test
    public void testQuicheJavaTrustRejected() throws Exception {
        Assume.assumeTrue("quiche-specific limitation", endpointIsQuiche());
        SSLHostConfig truststore = clientAuthHost(null, "OPTIONAL", CLIENT_CA,
                null);
        truststore.setTruststoreFile(createTrustStore("quiche-fail.jks"));
        truststore.setTruststoreType("JKS");
        truststore.setTruststorePassword(TRUST_STORE_PASSWORD);
        assertConnectorNotStarted(truststore);
    }


    @Test
    public void testQuicheInMemoryTrustRejected() throws Exception {
        Assume.assumeTrue("quiche-specific limitation", endpointIsQuiche());
        SSLHostConfig truststore = clientAuthHost(null, "OPTIONAL", CLIENT_CA,
                null);
        truststore.setTrustStore(createInMemoryTrustStore());
        assertConnectorNotStarted(truststore);
    }


    @Test
    public void testQuicheBlankTruststoreWithInMemoryTrustRejected() throws Exception {
        Assume.assumeTrue("quiche-specific limitation", endpointIsQuiche());
        SSLHostConfig truststore = clientAuthHost(null, "OPTIONAL", CLIENT_CA,
                null);
        truststore.setTruststoreFile("");
        truststore.setTrustStore(createInMemoryTrustStore());
        assertConnectorNotStarted(truststore);
    }


    @Test
    public void testQuicheCustomTrustRejected() throws Exception {
        Assume.assumeTrue("quiche-specific limitation", endpointIsQuiche());
        SSLHostConfig custom = clientAuthHost(null, "OPTIONAL", CLIENT_CA,
                null);
        custom.setTrustManagerClassName(AcceptValidTrustManager.class.getName());
        assertConnectorNotStarted(custom);
    }


    @Test
    public void testQuicheCrlRejected() throws Exception {
        Assume.assumeTrue("quiche-specific limitation", endpointIsQuiche());
        assertConnectorNotStarted(clientAuthHost(null, "OPTIONAL", CLIENT_CA,
                null, CRL));
    }


    @Test
    public void testPerSniPolicy() throws Exception {
        Assume.assumeTrue("The quiche transport has no SNI support",
                endpointSupportsSni());
        SSLHostConfig defaultHost = clientAuthHost(null, "OPTIONAL", CLIENT_CA,
                null);
        SSLHostConfig requiredHost = clientAuthHost("quic-required.test",
                "REQUIRED", CLIENT_CA, null);
        startHttp3Server(defaultHost, requiredHost);

        assertClientCert(clientRequest("/clientcert", "quic-required.test",
                CLIENT_CERT, CLIENT_KEY, 0), "CN=quic-client");
        assertHandshakeFailure(clientRequest("/simple", "quic-required.test",
                null, null, 1));
        assertResponse(clientRequest("/clientcert", "unknown.example", null,
                null, 0));
    }


    @Test
    public void testReloadCrl() throws Exception {
        Assume.assumeFalse("The quiche transport has no CRL support",
                endpointIsQuiche());
        SSLHostConfig initial = clientAuthHost(null, "OPTIONAL", CLIENT_CA, null);
        Connector connector = startHttp3Server(initial);
        // Without a CRL, the revoked certificate is not checked and the
        // handshake succeeds.
        assertClientCert(clientRequest("/clientcert", null,
                CLIENT_REVOKED_CERT, CLIENT_REVOKED_KEY, 0),
                "CN=quic-client-revoked");

        SSLHostConfig replacement = clientAuthHost(null, "OPTIONAL", CLIENT_CA,
                null, CRL);
        connector.getProtocolHandler().addSslHostConfig(replacement, true);

        long deadline = System.currentTimeMillis() + 10000;
        boolean reloaded = false;
        while (System.currentTimeMillis() < deadline) {
            ClientOutput output = clientRequest("/simple", null,
                    CLIENT_REVOKED_CERT, CLIENT_REVOKED_KEY, 1);
            if (output.getResponses().isEmpty()) {
                reloaded = true;
                break;
            }
            Thread.sleep(100);
        }
        Assert.assertTrue("The reloaded CRL was not applied", reloaded);
        assertClientCert(clientRequest("/clientcert", null, CLIENT_CERT,
                CLIENT_KEY, 0), "CN=quic-client");
    }


    @Test
    public void testReload() throws Exception {
        SSLHostConfig initial = clientAuthHost(null, "OPTIONAL", CLIENT_CA,
                null);
        Connector connector = startHttp3Server(initial);
        assertClientCert(clientRequest("/clientcert", null, CLIENT_CERT,
                CLIENT_KEY, 0), "CN=quic-client");

        // Replace the trust material: the previously accepted test-CA client
        // certificate must now fail, while the untrusted CA's certificate is
        // accepted by new connections.
        SSLHostConfig replacement = clientAuthHost(null, "OPTIONAL", UNTRUSTED_CA,
                null);
        connector.getProtocolHandler().addSslHostConfig(replacement, true);

        long deadline = System.currentTimeMillis() + 10000;
        boolean reloaded = false;
        while (System.currentTimeMillis() < deadline) {
            ClientOutput output = clientRequest("/simple", null,
                    UNTRUSTED_CLIENT_CERT, UNTRUSTED_CLIENT_KEY, 0);
            if (output.getResponses().size() == 1 &&
                    output.getResponses().get(0).getStatus() == 200) {
                reloaded = true;
                break;
            }
            Thread.sleep(100);
        }
        Assert.assertTrue("The reloaded trust configuration was not applied",
                reloaded);
        assertHandshakeFailure(clientRequest("/simple", null, CLIENT_CERT,
                CLIENT_KEY, 1));
    }


    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------


    private SSLHostConfig clientAuthHost(String hostName, String verification,
            String caFile, String caPath, String... optional) {
        SSLHostConfig host = new SSLHostConfig();
        if (hostName != null) {
            host.setHostName(hostName);
        }
        host.setSslProtocol("tls");
        host.setCertificateVerification(verification);
        if (caFile != null) {
            host.setCaCertificateFile(absolute(caFile));
        }
        if (caPath != null) {
            host.setCaCertificatePath(caPath);
        }
        if (optional.length > 0 && optional[0] != null) {
            host.setCertificateRevocationListFile(
                    absolute(optional[0]));
        }
        if (optional.length > 1 && optional[1] != null) {
            host.setCertificateRevocationListPath(optional[1]);
        }
        if (optional.length > 2 && optional[2] != null) {
            host.setRevocationEnabled(Boolean.parseBoolean(optional[2]));
        }
        if (optional.length > 3 && optional[3] != null) {
            host.setOcspEnabled(Boolean.parseBoolean(optional[3]));
        }
        SSLHostConfigCertificate certificate = new SSLHostConfigCertificate(
                host, SSLHostConfigCertificate.Type.UNDEFINED);
        certificate.setCertificateFile(absolute(SERVER_CERT));
        certificate.setCertificateKeyFile(absolute(SERVER_KEY));
        host.addCertificate(certificate);
        return host;
    }


    private void assertConnectorNotStarted(SSLHostConfig host) throws Exception {
        Connector connector = startHttp3Server(host);
        Assert.assertFalse("The connector must not be running for an invalid "
                + "client-auth configuration", connector.getState().isAvailable());
    }


    /**
     * Runs the client without asserting its exit code: a TLS handshake
     * failure may surface either as a client-process failure (exit 1) or as
     * a QUIC connection error reported on stdout (exit 0). The tests assert
     * on the absence of an HTTP response instead.
     */
    private ClientOutput clientRequest(String path, String sni, String cert,
            String key, int ignoredExpectedExitCode,
            String... extraClientArgs) throws Exception {
        List<String> command = clientCommand("get", "127.0.0.1",
                Integer.toString(port), path);
        command.add("--timeout");
        command.add("5");
        if (sni != null) {
            command.add("--sni");
            command.add(sni);
            // strictSni is enabled by default and compares the SNI with the
            // :authority host, so make the request authority match.
            command.add("--authority");
            command.add(sni + ":" + port);
        }
        if (cert != null) {
            command.add("--cert");
            command.add(absolute(cert));
            command.add("--key");
            command.add(absolute(key));
        }
        for (String extraClientArg : extraClientArgs) {
            command.add(extraClientArg);
        }
        Process process = new ProcessBuilder(command).start();
        List<String> lines = new ArrayList<>();
        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(process.getInputStream(),
                        StandardCharsets.ISO_8859_1))) {
            String line;
            while ((line = reader.readLine()) != null) {
                lines.add(line);
            }
        }
        Assert.assertTrue("The aioquic client timed out",
                process.waitFor(20, TimeUnit.SECONDS));
        return new ClientOutput(process.exitValue(), lines,
                readAll(process.getErrorStream()));
    }


    private static void assertResponse(ClientOutput output) {
        Assert.assertEquals("Expected one response: " + output.getLines() +
                " stderr: " + output.getStderr(), 1,
                output.getResponses().size());
        Assert.assertEquals("Expected status 200: " + output.getLines() +
                " stderr: " + output.getStderr(), 200,
                output.getResponses().get(0).getStatus());
    }


    private static void assertClientCert(ClientOutput output, String expected) {
        assertResponse(output);
        String body = new String(output.getResponses().get(0).getBody(),
                StandardCharsets.UTF_8);
        Assert.assertEquals(expected, body);
    }


    private static void assertHandshakeFailure(ClientOutput output) {
        Assert.assertTrue("Expected no response from a failed handshake",
                output.getResponses().isEmpty());
    }


    private static KeyStore createInMemoryTrustStore() throws Exception {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509Certificate ca;
        try (InputStream is = new FileInputStream(CLIENT_CA)) {
            ca = (X509Certificate) cf.generateCertificate(is);
        }
        KeyStore trustStore = KeyStore.getInstance("JKS");
        trustStore.load(null, null);
        trustStore.setCertificateEntry("quic-client-ca", ca);
        return trustStore;
    }


    private static String createTrustStore(String fileName) throws Exception {
        KeyStore trustStore = createInMemoryTrustStore();
        Path path = tempDir().resolve(fileName);
        try (OutputStream os = Files.newOutputStream(path)) {
            trustStore.store(os, TRUST_STORE_PASSWORD.toCharArray());
        }
        return path.toAbsolutePath().toString();
    }


    private static Path tempDir() throws Exception {
        Path dir = Paths.get(System.getProperty("tomcat.test.temp"));
        Files.createDirectories(dir);
        return dir;
    }


    /**
     * Configures a CLIENT-CERT protected resource and a realm that maps the
     * test client certificate subject DN to an authenticated principal.
     */
    private static void configureClientCertAuth(Context ctxt) {
        Tomcat.addServlet(ctxt, "clientcertAuth", new ClientCertServlet());
        ctxt.addServletMapping("/protected", "clientcertAuth");

        SecurityCollection collection = new SecurityCollection();
        collection.addPattern("/protected");
        SecurityConstraint constraint = new SecurityConstraint();
        constraint.addAuthRole("client-cert-role");
        constraint.addCollection(collection);
        ctxt.addConstraint(constraint);

        LoginConfig loginConfig = new LoginConfig();
        loginConfig.setAuthMethod("CLIENT-CERT");
        ctxt.setLoginConfig(loginConfig);

        TesterMapRealm realm = new TesterMapRealm();
        realm.addUserRole("CN=quic-client", "client-cert-role");
        ctxt.setRealm(realm);

        ctxt.getPipeline().addValve(new SSLAuthenticator());
    }


    /**
     * Test servlet exposing the peer certificate chain through the standard
     * Jakarta Servlet request attribute.
     */
    public static class ClientCertServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        @Override
        protected void doGet(HttpServletRequest request,
                HttpServletResponse response) throws java.io.IOException {
            Object attribute = request.getAttribute(
                    "jakarta.servlet.request.X509Certificate");
            response.setContentType("text/plain");
            if (attribute instanceof X509Certificate[] certs &&
                    certs.length > 0) {
                response.getWriter().print(
                        certs[0].getSubjectX500Principal().getName());
            } else {
                response.getWriter().print("NONE");
            }
        }
    }


    /**
     * A custom trust manager that accepts any currently valid client
     * certificate, regardless of its issuer. Used to prove that the custom
     * trust-manager path (rather than the CA store) makes the decision.
     */
    public static class AcceptValidTrustManager implements X509TrustManager {

        @Override
        public void checkClientTrusted(X509Certificate[] chain,
                String authType) throws java.security.cert.CertificateException {
            chain[0].checkValidity();
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain,
                String authType) throws java.security.cert.CertificateException {
            chain[0].checkValidity();
        }

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return new X509Certificate[0];
        }
    }


    /**
     * A custom trust manager that requires the JSSE authentication type to be
     * a real client-certificate key algorithm. The test client certificate is
     * RSA, so "UNKNOWN" is rejected and "RSA" is accepted.
     */
    public static class AuthTypeCheckingTrustManager
            implements X509TrustManager {

        @Override
        public void checkClientTrusted(X509Certificate[] chain,
                String authType) throws java.security.cert.CertificateException {
            chain[0].checkValidity();
            if (!"RSA".equals(authType)) {
                throw new java.security.cert.CertificateException(
                        "Unexpected client authType: " + authType);
            }
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain,
                String authType) throws java.security.cert.CertificateException {
            chain[0].checkValidity();
        }

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return new X509Certificate[0];
        }
    }


    @Override
    protected Connector startHttp3Server(SSLHostConfig... sslHostConfigs)
            throws Exception {
        return startHttp3Server((Context ctxt) -> {
            Tomcat.addServlet(ctxt, "clientcert", new ClientCertServlet());
            ctxt.addServletMapping("/clientcert", "clientcert");
        }, null, sslHostConfigs);
    }
}
