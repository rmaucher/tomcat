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
package org.apache.tomcat.util.net.quic.ngtcp2;

import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.ByteBuffer;
import java.security.cert.X509Certificate;

import org.junit.Assert;
import org.junit.Assume;
import org.junit.Test;

/**
 * Unit tests for the ngtcp2 connection wrapper's pure bookkeeping paths.
 */
public class TestNgtcp2ConnectionWrapper {

    private static boolean ngtcp2Available() {
        try {
            Class<?> endpointClass = Class.forName(
                    "org.apache.tomcat.util.net.quic.ngtcp2.Ngtcp2Endpoint");
            return (boolean) endpointClass.getMethod("isAvailable").invoke(null);
        } catch (Throwable t) {
            return false;
        }
    }


    private static Object createWrapper(Class<?> wrapperClass,
            Class<?> segmentClass) throws Exception {
        Object nullSeg = segmentClass.getField("NULL").get(null);
        Constructor<?> ctor = wrapperClass.getDeclaredConstructor(
                segmentClass, java.util.function.LongConsumer.class);
        ctor.setAccessible(true);
        return ctor.newInstance(nullSeg, null);
    }


    @Test
    public void testWriteToStreamOnClosingConnectionConsumesBuffer()
            throws Exception {
        Assume.assumeTrue("ngtcp2 bindings unavailable", ngtcp2Available());

        Class<?> wrapperClass = Class.forName(
                "org.apache.tomcat.util.net.quic.ngtcp2.Ngtcp2ConnectionWrapper");
        Class<?> streamClass = Class.forName(
                "org.apache.tomcat.util.net.quic.ngtcp2.Ngtcp2StreamWrapper");
        Class<?> segmentClass = Class.forName("java.lang.foreign.MemorySegment");
        Class<?> quicStreamClass = Class.forName(
                "org.apache.tomcat.util.net.quic.QuicStream");
        Object wrapper = createWrapper(wrapperClass, segmentClass);
        Constructor<?> streamCtor = streamClass.getDeclaredConstructor(
                long.class, wrapperClass, ByteBuffer.class);
        streamCtor.setAccessible(true);
        Object stream = streamCtor.newInstance(Long.valueOf(3L), wrapper,
                ByteBuffer.allocate(16));
        wrapperClass.getMethod("setClosing").invoke(wrapper);

        ByteBuffer data = ByteBuffer.wrap(new byte[] { 1, 2, 3 });
        Method writeToStream = wrapperClass.getMethod("writeToStream",
                quicStreamClass, ByteBuffer.class);
        int result = ((Integer) writeToStream.invoke(wrapper, stream, data))
                .intValue();
        Assert.assertEquals("Closing connection must consume the caller bytes",
                3, result);
        Assert.assertEquals("The buffer must be advanced to its limit",
                data.limit(), data.position());
    }


    @Test
    public void testCloseAllStreamsMarksServerUniOnlyWrapper() throws Exception {
        Assume.assumeTrue("ngtcp2 bindings unavailable", ngtcp2Available());

        Class<?> wrapperClass = Class.forName(
                "org.apache.tomcat.util.net.quic.ngtcp2.Ngtcp2ConnectionWrapper");
        Class<?> streamClass = Class.forName(
                "org.apache.tomcat.util.net.quic.ngtcp2.Ngtcp2StreamWrapper");
        Class<?> segmentClass = Class.forName("java.lang.foreign.MemorySegment");
        Object wrapper = createWrapper(wrapperClass, segmentClass);
        Constructor<?> streamCtor = streamClass.getDeclaredConstructor(
                long.class, wrapperClass, ByteBuffer.class);
        streamCtor.setAccessible(true);
        Object stream = streamCtor.newInstance(Long.valueOf(3L), wrapper,
                ByteBuffer.allocate(16));

        Field serverUniField = wrapperClass.getDeclaredField("serverUniStreams");
        serverUniField.setAccessible(true);
        @SuppressWarnings("unchecked")
        java.util.Map<Integer, Object> serverUni =
                (java.util.Map<Integer, Object>) serverUniField.get(wrapper);
        serverUni.put(Integer.valueOf(0), stream);

        wrapperClass.getMethod("closeAllStreams").invoke(wrapper);
        Assert.assertTrue("Server-uni-only wrapper must be marked deregistered",
                (boolean) streamClass.getMethod("isDeregistered")
                        .invoke(stream));
        Assert.assertTrue("Server-uni-only wrapper must be marked freed",
                (boolean) streamClass.getMethod("isFreed").invoke(stream));
        Assert.assertTrue("The server-uni map must be cleared",
                serverUni.isEmpty());
    }


    @Test
    public void testPeerCertCacheIsFirstWriterWinsAndIgnoresNull()
            throws Exception {
        Assume.assumeTrue("ngtcp2 bindings unavailable", ngtcp2Available());

        Class<?> wrapperClass = Class.forName(
                "org.apache.tomcat.util.net.quic.ngtcp2.Ngtcp2ConnectionWrapper");
        Class<?> segmentClass = Class.forName("java.lang.foreign.MemorySegment");
        Method cache = wrapperClass.getDeclaredMethod(
                "cachePeerCertsIfUnresolved", X509Certificate[].class);
        cache.setAccessible(true);
        Method resolved = wrapperClass.getDeclaredMethod(
                "isPeerCertsResolved");
        resolved.setAccessible(true);
        Method getCerts = wrapperClass.getDeclaredMethod("getCachedPeerCerts");
        getCerts.setAccessible(true);

        Object wrapper = createWrapper(wrapperClass, segmentClass);
        Assert.assertFalse("NULL must not be cached as a resolved chain",
                (boolean) cache.invoke(wrapper, (Object) null));
        Assert.assertFalse("Cache must remain unresolved after NULL",
                (boolean) resolved.invoke(wrapper));

        X509Certificate[] first = new X509Certificate[0];
        X509Certificate[] second = new X509Certificate[0];
        Assert.assertTrue("The first authoritative result must win",
                (boolean) cache.invoke(wrapper, (Object) first));
        Assert.assertFalse("A later resolver must not overwrite the first result",
                (boolean) cache.invoke(wrapper, (Object) second));
        Assert.assertTrue("Cache must be resolved after the first result",
                (boolean) resolved.invoke(wrapper));
        Assert.assertArrayEquals("The cached chain must be the first writer's array",
                first, (X509Certificate[]) getCerts.invoke(wrapper));
    }
}
