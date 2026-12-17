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
package org.apache.tomcat.util.net.quic;

import java.lang.reflect.Method;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;

import org.junit.Assert;
import org.junit.Assume;
import org.junit.Test;

/**
 * Unit tests for the shared {@link QuicEndpoint#unmapIpv4Mapped(InetSocketAddress)}
 * display helper.
 */
public class TestQuicEndpoint {

    private static final int PORT = 8443;


    @Test
    public void testNull() {
        Assert.assertNull(QuicEndpoint.unmapIpv4Mapped(null));
    }


    @Test
    public void testIpv4Passthrough() throws UnknownHostException {
        InetSocketAddress original = new InetSocketAddress(
                InetAddress.getByAddress(new byte[] { (byte) 192, 0, 2, 1 }),
                PORT);
        Assert.assertEquals(original, QuicEndpoint.unmapIpv4Mapped(original));
    }


    @Test
    public void testIpv4MappedUnmapped() throws UnknownHostException {
        byte[] bytes = new byte[16];
        bytes[10] = (byte) 0xFF;
        bytes[11] = (byte) 0xFF;
        bytes[12] = (byte) 192;
        bytes[13] = 0;
        bytes[14] = 2;
        bytes[15] = 1;
        // Construct an actual mapped Inet6Address (InetAddress.getByAddress()
        // already unmaps on the scope-0 path), so the conversion branch is
        // exercised rather than the pass-through branch.
        InetSocketAddress mapped = new InetSocketAddress(
                Inet6Address.getByAddress(null, bytes, -1), PORT);
        InetSocketAddress result = QuicEndpoint.unmapIpv4Mapped(mapped);
        Assert.assertEquals(
                InetAddress.getByAddress(new byte[] { (byte) 192, 0, 2, 1 }),
                result.getAddress());
        Assert.assertEquals(PORT, result.getPort());
    }


    @Test
    public void testUnspecifiedAndLoopbackUnchanged() throws UnknownHostException {
        byte[] unspecified = new byte[16];
        InetSocketAddress address = new InetSocketAddress(
                InetAddress.getByAddress(unspecified), PORT);
        Assert.assertEquals(address, QuicEndpoint.unmapIpv4Mapped(address));

        byte[] loopback = new byte[16];
        loopback[15] = 1;
        address = new InetSocketAddress(
                InetAddress.getByAddress(loopback), PORT);
        Assert.assertEquals(address, QuicEndpoint.unmapIpv4Mapped(address));
    }


    @Test
    public void testIpv4CompatibleNotUnmapped() throws UnknownHostException {
        // ::a.b.c.d (v4-compatible) must NOT be mapped to IPv4.
        byte[] bytes = new byte[16];
        bytes[12] = (byte) 192;
        bytes[13] = 0;
        bytes[14] = 2;
        bytes[15] = 1;
        InetSocketAddress compatible = new InetSocketAddress(
                InetAddress.getByAddress(bytes), PORT);
        Assert.assertEquals(compatible,
                QuicEndpoint.unmapIpv4Mapped(compatible));
    }


    @Test
    public void testPollZeroItemsNullArray() throws Exception {
        Class<?> pollClass;
        try {
            pollClass = Class.forName(
                    "org.apache.tomcat.util.net.quic.openssl.QuicPoll");
        } catch (Throwable t) {
            Assume.assumeTrue("OpenSSL QUIC bindings unavailable", false);
            return;
        }
        Class<?> segmentClass = Class.forName("java.lang.foreign.MemorySegment");
        Class<?> arenaClass = Class.forName("java.lang.foreign.Arena");
        Object arena = arenaClass.getMethod("ofConfined").invoke(null);
        try {
            Object resultCount = arenaClass.getMethod("allocate", long.class)
                    .invoke(arena, Long.valueOf(8L));
            Method poll = pollClass.getMethod("poll", segmentClass,
                    int.class, long.class, long.class, segmentClass);
            int result = ((Integer) poll.invoke(null, null, Integer.valueOf(0),
                    Long.valueOf(0L), Long.valueOf(0L), resultCount))
                    .intValue();
            Assert.assertEquals("Zero-item poll with a Java-null array must "
                    + "succeed with result count 0", 1, result);
        } finally {
            ((AutoCloseable) arena).close();
        }
    }


    @Test
    public void testUnresolvedUnchanged() {
        InetSocketAddress unresolved = InetSocketAddress.createUnresolved(
                "example.invalid", PORT);
        Assert.assertEquals(unresolved,
                QuicEndpoint.unmapIpv4Mapped(unresolved));
    }
}
