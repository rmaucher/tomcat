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
package org.apache.tomcat.util.net.quic.quiche;

import java.io.File;

import org.junit.Assert;
import org.junit.Assume;
import org.junit.Test;

import org.apache.tomcat.util.net.SSLHostConfig;
import org.apache.tomcat.util.net.SSLHostConfigCertificate;

/**
 * Unit tests for the quiche certificate manager's JVM-default truststore
 * detection.
 */
public class TestQuicheCertificateManager {

    private static final String CERT_DIR = "test/org/apache/coyote/http3/";

    @Test
    public void testInheritedTruststoreDoesNotBlockOptional() throws Exception {
        Assume.assumeTrue("The quiche native library is required",
                QuicheBindings.QUICHE_AVAILABLE);
        String previous = System.getProperty("javax.net.ssl.trustStore");
        // SSLHostConfig initializes truststoreFile from this system property.
        // The file deliberately does not exist: only the defect would try to
        // load it (and fail bind) instead of recognizing the inherited value.
        System.setProperty("javax.net.ssl.trustStore",
                new File("test/org/apache/coyote/http3/no-such-truststore.jks")
                        .getAbsolutePath());
        try {
            SSLHostConfig host = new SSLHostConfig();
            host.setHostName("inherited-truststore.test");
            host.setCertificateVerification("OPTIONAL");
            // Setting a JSSE trust property first makes setCaCertificateFile()
            // keep the inherited JVM-default truststoreFile (the production
            // configuration order that triggers the bug).
            host.setTruststoreAlgorithm("PKIX");
            host.setCaCertificateFile(new File(CERT_DIR + "quic-ca-cert.pem")
                    .getAbsolutePath());
            Assert.assertEquals("The test must reproduce the inherited truststore",
                    System.getProperty("javax.net.ssl.trustStore"),
                    host.getTruststoreFile());
            SSLHostConfigCertificate certificate =
                    new SSLHostConfigCertificate(host,
                            SSLHostConfigCertificate.Type.UNDEFINED);
            certificate.setCertificateFile(new File(
                    CERT_DIR + "quic-default-cert.pem").getAbsolutePath());
            certificate.setCertificateKeyFile(new File(
                    CERT_DIR + "quic-default-key.pem").getAbsolutePath());
            host.addCertificate(certificate);
            QuicheCertificateManager manager =
                    new QuicheCertificateManager(() -> null);
            try {
                // Must succeed: the inherited JVM-default truststore is not an
                // explicit Java trust source and must not block OPTIONAL.
                manager.initialize(host);
            } finally {
                manager.release();
            }
        } finally {
            if (previous == null) {
                System.clearProperty("javax.net.ssl.trustStore");
            } else {
                System.setProperty("javax.net.ssl.trustStore", previous);
            }
        }
    }

    @Test
    public void testInheritedJvmDefaultTruststoreDetection() {
        // No configured value: never the inherited default.
        Assert.assertFalse(QuicheCertificateManager
                .isInheritedJvmDefaultTruststore(null, "/etc/ssl/trust.jks"));
        // The configured value equals the JVM default: inherited.
        Assert.assertTrue(QuicheCertificateManager
                .isInheritedJvmDefaultTruststore("/etc/ssl/trust.jks",
                        "/etc/ssl/trust.jks"));
        // The JVM default is trimmed before comparison.
        Assert.assertTrue(QuicheCertificateManager
                .isInheritedJvmDefaultTruststore("/etc/ssl/trust.jks",
                        " /etc/ssl/trust.jks "));
        // A different explicit value: configured, not inherited.
        Assert.assertFalse(QuicheCertificateManager
                .isInheritedJvmDefaultTruststore("/etc/ssl/other.jks",
                        "/etc/ssl/trust.jks"));
        // No JVM default set: a configured value is explicit.
        Assert.assertFalse(QuicheCertificateManager
                .isInheritedJvmDefaultTruststore("/etc/ssl/trust.jks", null));
        Assert.assertFalse(QuicheCertificateManager
                .isInheritedJvmDefaultTruststore("/etc/ssl/trust.jks", ""));
    }
}
