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

import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;

import javax.net.ssl.KeyManager;
import javax.net.ssl.TrustManager;

import org.junit.Assert;
import org.junit.Test;

/**
 * Unit tests for the reporting-only QUIC SSL context: certificate-chain
 * defensive copies, alias independence, the unavailable accepted issuers, and
 * the documented unsupported operations.
 */
public class TestQuicSSLContext {

    private static final String CERT_FILE =
            "test/org/apache/coyote/http3/quic-leaf-cert.pem";


    private static X509Certificate loadCertificate() throws Exception {
        try (InputStream is = Files.newInputStream(Paths.get(CERT_FILE))) {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            return (X509Certificate) cf.generateCertificate(is);
        }
    }


    @Test
    public void testCertificateChainClone() throws Exception {
        X509Certificate cert = loadCertificate();
        X509Certificate[] chain = new X509Certificate[] { cert };
        QuicSSLContext ctx = new QuicSSLContext(chain);
        X509Certificate[] returned = ctx.getCertificateChain("alias");
        Assert.assertArrayEquals(chain, returned);
        Assert.assertNotSame(chain, returned);
        // Mutating the caller's array must not affect the context.
        chain[0] = null;
        Assert.assertSame(cert, ctx.getCertificateChain("alias")[0]);
        // Mutating a returned array must not affect later returns.
        returned[0] = null;
        Assert.assertSame(cert, ctx.getCertificateChain("alias")[0]);
    }


    @Test
    public void testAliasIndependence() throws Exception {
        X509Certificate cert = loadCertificate();
        QuicSSLContext ctx = new QuicSSLContext(new X509Certificate[] { cert });
        X509Certificate[] a = ctx.getCertificateChain("a");
        X509Certificate[] b = ctx.getCertificateChain("b");
        Assert.assertArrayEquals(a, b);
        Assert.assertNotSame(a, b);
    }


    @Test
    public void testNullChainAndAcceptedIssuers() {
        QuicSSLContext ctx = new QuicSSLContext(null);
        Assert.assertNull(ctx.getCertificateChain("alias"));
        // Reporting-only context: the per-host trust material is not available.
        Assert.assertNull(ctx.getAcceptedIssuers());
    }


    @Test
    public void testUnsupportedOperations() {
        QuicSSLContext ctx = new QuicSSLContext(null);
        Assert.assertThrows(UnsupportedOperationException.class,
                () -> ctx.createSSLEngine());
        Assert.assertThrows(UnsupportedOperationException.class,
                () -> ctx.getServerSessionContext());
        Assert.assertThrows(UnsupportedOperationException.class,
                () -> ctx.getServerSocketFactory());
        Assert.assertThrows(UnsupportedOperationException.class,
                () -> ctx.getSupportedSSLParameters());
        Assert.assertThrows(UnsupportedOperationException.class,
                () -> ctx.init(new KeyManager[0], new TrustManager[0], null));
        // destroy() is a documented no-op.
        ctx.destroy();
    }
}
