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
import java.lang.reflect.Method;
import java.nio.ByteBuffer;

import org.junit.Assert;
import org.junit.Assume;
import org.junit.Test;

/**
 * Unit tests for the ngtcp2 stream wrapper's lazy read-buffer growth.
 */
public class TestNgtcp2StreamWrapper {

    private static boolean ngtcp2Available() {
        try {
            Class<?> endpointClass = Class.forName(
                    "org.apache.tomcat.util.net.quic.ngtcp2.Ngtcp2Endpoint");
            return (boolean) endpointClass.getMethod("isAvailable").invoke(null);
        } catch (Throwable t) {
            return false;
        }
    }


    private static Object createStream(ByteBuffer buffer) throws Exception {
        Class<?> streamClass = Class.forName(
                "org.apache.tomcat.util.net.quic.ngtcp2.Ngtcp2StreamWrapper");
        Class<?> connectionClass = Class.forName(
                "org.apache.tomcat.util.net.quic.ngtcp2.Ngtcp2ConnectionWrapper");
        Constructor<?> ctor = streamClass.getDeclaredConstructor(
                long.class, connectionClass, ByteBuffer.class);
        ctor.setAccessible(true);
        return ctor.newInstance(Long.valueOf(0L), null, buffer);
    }


    private static ByteBuffer readBuffer(Object stream) throws Exception {
        Method get = stream.getClass().getMethod("getReadBuffer");
        return (ByteBuffer) get.invoke(stream);
    }


    @Test
    public void testGrowReadBufferRetainsBufferedBytes() throws Exception {
        Assume.assumeTrue("ngtcp2 bindings unavailable", ngtcp2Available());

        ByteBuffer initial = ByteBuffer.allocate(1024);
        byte[] expected = new byte[1024];
        for (int i = 0; i < expected.length; i++) {
            expected[i] = (byte) i;
        }
        initial.put(expected);

        Object stream = createStream(initial);
        Method grow = stream.getClass().getMethod(
                "growReadBuffer", int.class);
        grow.invoke(stream, Integer.valueOf(16384));

        ByteBuffer grown = readBuffer(stream);
        Assert.assertEquals(16384, grown.capacity());
        Assert.assertEquals("Buffered bytes must be retained", 1024,
                grown.position());
        byte[] actual = new byte[1024];
        grown.duplicate().flip().get(actual);
        Assert.assertArrayEquals(expected, actual);
    }


    @Test
    public void testSetDeregisteredToleratesNullConnection() throws Exception {
        Assume.assumeTrue("ngtcp2 bindings unavailable", ngtcp2Available());

        Object stream = createStream(ByteBuffer.allocate(1024));
        stream.getClass().getMethod("setWriteInterestIfAbsent").invoke(stream);
        stream.getClass().getMethod("setReadInterestIfAbsent").invoke(stream);
        stream.getClass().getMethod("setDeregistered").invoke(stream);
        Assert.assertTrue((Boolean) stream.getClass().getMethod("isDeregistered")
                .invoke(stream));
    }


    @Test
    public void testShrinkReadBufferOnlyWhenEmpty() throws Exception {
        Assume.assumeTrue("ngtcp2 bindings unavailable", ngtcp2Available());

        Method shrink = Class.forName(
                "org.apache.tomcat.util.net.quic.ngtcp2.Ngtcp2StreamWrapper")
                .getMethod("shrinkReadBuffer", int.class);

        Object emptyStream = createStream(ByteBuffer.allocate(16384));
        shrink.invoke(emptyStream, Integer.valueOf(1024));
        Assert.assertEquals("An empty grown buffer must shrink back", 1024,
                readBuffer(emptyStream).capacity());

        ByteBuffer nonEmpty = ByteBuffer.allocate(16384);
        nonEmpty.put((byte) 1);
        Object nonEmptyStream = createStream(nonEmpty);
        shrink.invoke(nonEmptyStream, Integer.valueOf(1024));
        Assert.assertEquals("A non-empty buffer must not be shrunk", 16384,
                readBuffer(nonEmptyStream).capacity());

        ByteBuffer flipped = ByteBuffer.allocate(16384);
        flipped.put((byte) 1).flip();
        Object flippedStream = createStream(flipped);
        shrink.invoke(flippedStream, Integer.valueOf(1024));
        Assert.assertEquals("A read-mode buffer must not be shrunk", 16384,
                readBuffer(flippedStream).capacity());
    }
}
