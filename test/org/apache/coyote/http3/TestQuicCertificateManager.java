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

import java.lang.reflect.Field;
import java.util.Map;

import org.junit.Assert;
import org.junit.Test;

import org.apache.tomcat.util.net.quic.openssl.QuicCertificateManager;

/**
 * White-box tests for {@link QuicCertificateManager} connection-forget
 * handling: both the per-connection client-auth policy and the memoized
 * Java-trust verdict must be removed when a connection SSL is freed. A
 * leftover verdict would let a reused native {@code SSL*} address inherit a
 * stale "trusted" result and bypass client-certificate verification.
 */
public class TestQuicCertificateManager {

    /**
     * The primary regression test for the Cleaner-oriented forget callback
     * used by the ngtcp2 transport: it must clear both maps.
     */
    @Test
    public void testForgetCallbackClearsBothMaps() throws Exception {
        QuicCertificateManager manager = newManager();
        long sslAddress = 0x2000L;
        put(manager, "connectionClientAuth", sslAddress, Boolean.TRUE);
        put(manager, "javaTrustVerdicts", sslAddress, Boolean.TRUE);

        manager.getForgetConnectionCallback().accept(sslAddress);

        Assert.assertTrue("client-auth policy survived the forget callback",
                map(manager, "connectionClientAuth").isEmpty());
        Assert.assertTrue("stale Java-trust verdict survived the forget callback",
                map(manager, "javaTrustVerdicts").isEmpty());
    }

    /**
     * The direct forget path (used by the OpenSSL transport) must stay
     * consistent with the callback form.
     */
    @Test
    public void testForgetConnectionClearsBothMaps() throws Exception {
        QuicCertificateManager manager = newManager();
        long sslAddress = 0x1000L;
        put(manager, "connectionClientAuth", sslAddress, Boolean.TRUE);
        put(manager, "javaTrustVerdicts", sslAddress, Boolean.TRUE);

        manager.forgetConnection(sslAddress);

        Assert.assertTrue("client-auth policy survived forgetConnection",
                map(manager, "connectionClientAuth").isEmpty());
        Assert.assertTrue("Java-trust verdict survived forgetConnection",
                map(manager, "javaTrustVerdicts").isEmpty());
    }

    /**
     * Entries for other addresses must not be affected.
     */
    @Test
    public void testForgetCallbackLeavesOtherAddressesUntouched() throws Exception {
        QuicCertificateManager manager = newManager();
        long forgotten = 0x3000L;
        long retained = 0x4000L;
        put(manager, "connectionClientAuth", forgotten, Boolean.TRUE);
        put(manager, "javaTrustVerdicts", forgotten, Boolean.TRUE);
        put(manager, "connectionClientAuth", retained, Boolean.TRUE);
        put(manager, "javaTrustVerdicts", retained, Boolean.TRUE);

        manager.getForgetConnectionCallback().accept(forgotten);

        Assert.assertEquals(1, map(manager, "connectionClientAuth").size());
        Assert.assertEquals(1, map(manager, "javaTrustVerdicts").size());
        Assert.assertTrue(map(manager, "connectionClientAuth")
                .containsKey(Long.valueOf(retained)));
        Assert.assertTrue(map(manager, "javaTrustVerdicts")
                .containsKey(Long.valueOf(retained)));
    }

    private static QuicCertificateManager newManager() {
        return new QuicCertificateManager(() -> "test-certificate-manager",
                () -> null, null);
    }

    private static Field field(QuicCertificateManager manager, String name)
            throws Exception {
        Field field = QuicCertificateManager.class.getDeclaredField(name);
        field.setAccessible(true);
        return field;
    }

    @SuppressWarnings({ "rawtypes", "unchecked" })
    private static void put(QuicCertificateManager manager, String name,
            long key, Object value) throws Exception {
        ((Map) field(manager, name).get(manager)).put(Long.valueOf(key), value);
    }

    @SuppressWarnings("rawtypes")
    private static Map map(QuicCertificateManager manager, String name)
            throws Exception {
        return (Map) field(manager, name).get(manager);
    }
}
