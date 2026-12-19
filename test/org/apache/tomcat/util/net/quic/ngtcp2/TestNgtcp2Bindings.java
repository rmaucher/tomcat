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
import java.util.Map;

import org.junit.Assert;
import org.junit.Assume;
import org.junit.Test;

/**
 * Unit tests for the ngtcp2 binding's Java-side connection/stream state
 * bookkeeping.
 */
public class TestNgtcp2Bindings {

    @SuppressWarnings("unchecked")
    private static Map<Long, Object> connectionStates(Class<?> bindingsClass)
            throws Exception {
        Field field = bindingsClass.getDeclaredField("CONN_STATES");
        field.setAccessible(true);
        return (Map<Long, Object>) field.get(null);
    }


    private static boolean ngtcp2Available() {
        try {
            Class<?> endpointClass = Class.forName(
                    "org.apache.tomcat.util.net.quic.ngtcp2.Ngtcp2Endpoint");
            return (boolean) endpointClass.getMethod("isAvailable").invoke(null);
        } catch (Throwable t) {
            return false;
        }
    }


    private static Object newConnState(Class<?> connStateClass,
            Class<?> segmentClass, Class<?> arenaClass, Object arena,
            Object conn, Object userDataKey) throws Exception {
        Method allocate = arenaClass.getMethod("allocate", long.class);
        Object local = allocate.invoke(arena, Long.valueOf(16L));
        Object remote = allocate.invoke(arena, Long.valueOf(16L));
        Object path = allocate.invoke(arena, Long.valueOf(128L));
        Object nullSeg = segmentClass.getField("NULL").get(null);
        Constructor<?> connCtor = connStateClass.getDeclaredConstructor(
                segmentClass, segmentClass, segmentClass, segmentClass,
                segmentClass, arenaClass, segmentClass, int.class,
                segmentClass, int.class, segmentClass);
        connCtor.setAccessible(true);
        return connCtor.newInstance(conn, nullSeg, nullSeg, nullSeg,
                userDataKey, arena, local, Integer.valueOf(16), remote,
                Integer.valueOf(16), path);
    }



    private static boolean getBoolean(Class<?> cls, Object obj, String name)
            throws Exception {
        Field field = cls.getDeclaredField(name);
        field.setAccessible(true);
        return field.getBoolean(obj);
    }


    private static long getLong(Class<?> cls, Object obj, String name)
            throws Exception {
        Field field = cls.getDeclaredField(name);
        field.setAccessible(true);
        return field.getLong(obj);
    }


    @SuppressWarnings("unchecked")
    private static Map<Long, Object> tokenStates(Class<?> bindingsClass)
            throws Exception {
        Field field = bindingsClass.getDeclaredField("TOKEN_STATES");
        field.setAccessible(true);
        return (Map<Long, Object>) field.get(null);
    }


    @Test
    public void testStopSendingReleasesQueuedSendChunks() throws Exception {
        Assume.assumeTrue("ngtcp2 bindings unavailable", ngtcp2Available());

        Class<?> bindingsClass = Class.forName(
                "org.apache.tomcat.util.net.quic.ngtcp2.Ngtcp2Bindings");
        Class<?> connStateClass = Class.forName(
                "org.apache.tomcat.util.net.quic.ngtcp2.Ngtcp2Bindings$ConnState");
        Class<?> streamStateClass = Class.forName(
                "org.apache.tomcat.util.net.quic.ngtcp2.Ngtcp2Bindings$StreamState");
        Class<?> sendChunkClass = Class.forName(
                "org.apache.tomcat.util.net.quic.ngtcp2.Ngtcp2Bindings$SendChunk");
        Class<?> segmentClass = Class.forName("java.lang.foreign.MemorySegment");
        Class<?> arenaClass = Class.forName("java.lang.foreign.Arena");
        Method allocate = arenaClass.getMethod("allocate", long.class);
        Method recvStopSending = bindingsClass.getDeclaredMethod(
                "recvStopSending", segmentClass, long.class, long.class,
                segmentClass, segmentClass);
        recvStopSending.setAccessible(true);

        Object arena = arenaClass.getMethod("ofConfined").invoke(null);
        Object chunkArena = null;
        try {
            Object conn = allocate.invoke(arena, Long.valueOf(8L));
            Object userDataKey = allocate.invoke(arena, Long.valueOf(8L));
            Object nullSeg = segmentClass.getField("NULL").get(null);
            Object st = newConnState(connStateClass, segmentClass, arenaClass,
                    arena, conn, userDataKey);

            Constructor<?> streamCtor =
                    streamStateClass.getDeclaredConstructor(long.class);
            streamCtor.setAccessible(true);
            Object ss = streamCtor.newInstance(Long.valueOf(3L));
            setLong(streamStateClass, ss, "queuedOffset", 100L);
            setLong(streamStateClass, ss, "sentOffset", 0L);
            streams(st).put(Long.valueOf(3L), ss);
            setLong(connStateClass, st, "queuedSendBytes", 100L);

            chunkArena = arenaClass.getMethod("ofConfined").invoke(null);
            Object segment = allocate.invoke(chunkArena, Long.valueOf(100L));
            Constructor<?> chunkCtor = sendChunkClass.getDeclaredConstructor(
                    arenaClass, segmentClass, long.class, int.class,
                    Thread.class, boolean.class);
            chunkCtor.setAccessible(true);
            Object chunk = chunkCtor.newInstance(chunkArena, segment,
                    Long.valueOf(0L), Integer.valueOf(100),
                    Thread.currentThread(), Boolean.FALSE);
            Field sendsField = streamStateClass.getDeclaredField("sends");
            sendsField.setAccessible(true);
            java.util.List<Object> sends = (java.util.List<Object>)
                    sendsField.get(ss);
            sends.add(chunk);

            Map<Long, Object> states = connectionStates(bindingsClass);
            Map<Long, Object> tokens = tokenStates(bindingsClass);
            long address = (long) segmentClass.getMethod("address")
                    .invoke(conn);
            long tokenAddress = (long) segmentClass.getMethod("address")
                    .invoke(userDataKey);
            states.put(Long.valueOf(address), st);
            tokens.put(Long.valueOf(tokenAddress), st);
            try {
                recvStopSending.invoke(null, conn, Long.valueOf(3L),
                        Long.valueOf(0L), userDataKey, nullSeg);

                Assert.assertTrue("STOP_SENDING must mark the write side reset",
                        getBoolean(streamStateClass, ss, "resetLocal"));
                Assert.assertTrue("Queued send chunks must be released",
                        sends.isEmpty());
                Assert.assertEquals("Queued-send accounting must be cleared",
                        0L, getLong(connStateClass, st, "queuedSendBytes"));
                Assert.assertEquals("Queued offset must match sent offset",
                        getLong(streamStateClass, ss, "sentOffset"),
                        getLong(streamStateClass, ss, "queuedOffset"));
            } finally {
                states.remove(Long.valueOf(address));
                tokens.remove(Long.valueOf(tokenAddress));
            }
        } finally {
            if (chunkArena != null) {
                try {
                    ((AutoCloseable) chunkArena).close();
                } catch (Throwable ignored) {
                    // Already closed by releaseQueuedSends().
                }
            }
            ((AutoCloseable) arena).close();
        }
    }


    @Test
    public void testStatelessResetDoesNotCreatePeerError() throws Exception {
        Assume.assumeTrue("ngtcp2 bindings unavailable", ngtcp2Available());

        Class<?> bindingsClass = Class.forName(
                "org.apache.tomcat.util.net.quic.ngtcp2.Ngtcp2Bindings");
        Class<?> connStateClass = Class.forName(
                "org.apache.tomcat.util.net.quic.ngtcp2.Ngtcp2Bindings$ConnState");
        Class<?> segmentClass = Class.forName("java.lang.foreign.MemorySegment");
        Class<?> arenaClass = Class.forName("java.lang.foreign.Arena");
        Method allocate = arenaClass.getMethod("allocate", long.class);
        Method callback = bindingsClass.getDeclaredMethod("recvStatelessReset",
                segmentClass, segmentClass, segmentClass);
        callback.setAccessible(true);
        Method peerError = bindingsClass.getDeclaredMethod("ngtcp2_conn_peer_error",
                segmentClass, segmentClass, segmentClass, segmentClass, segmentClass);
        peerError.setAccessible(true);

        Object arena = arenaClass.getMethod("ofConfined").invoke(null);
        try {
            Object conn = allocate.invoke(arena, Long.valueOf(8L));
            Object userDataKey = allocate.invoke(arena, Long.valueOf(8L));
            Object nullSeg = segmentClass.getField("NULL").get(null);
            Object st = newConnState(connStateClass, segmentClass, arenaClass,
                    arena, conn, userDataKey);
            Map<Long, Object> states = connectionStates(bindingsClass);
            Map<Long, Object> tokens = tokenStates(bindingsClass);
            long address = (long) segmentClass.getMethod("address").invoke(conn);
            long tokenAddress = (long) segmentClass.getMethod("address")
                    .invoke(userDataKey);
            states.put(Long.valueOf(address), st);
            tokens.put(Long.valueOf(tokenAddress), st);
            try {
                Assert.assertEquals(0, callback.invoke(null, conn, nullSeg,
                        userDataKey));
                Assert.assertTrue("The reset cause must be recorded",
                        getBoolean(connStateClass, st, "peerStatelessReset"));

                Object isApp = allocate.invoke(arena, Long.valueOf(8L));
                Object code = allocate.invoke(arena, Long.valueOf(8L));
                Object reason = allocate.invoke(arena, Long.valueOf(8L));
                Object reasonLen = allocate.invoke(arena, Long.valueOf(8L));
                Assert.assertFalse("A stateless reset has no CONNECTION_CLOSE "
                        + "error structure to capture",
                        (boolean) peerError.invoke(null, conn, isApp, code,
                                reason, reasonLen));
            } finally {
                states.remove(Long.valueOf(address));
                tokens.remove(Long.valueOf(tokenAddress));
            }
        } finally {
            ((AutoCloseable) arena).close();
        }
    }


    private static void setBoolean(Class<?> cls, Object obj, String name,
            boolean value) throws Exception {
        Field field = cls.getDeclaredField(name);
        field.setAccessible(true);
        field.setBoolean(obj, value);
    }


    @Test
    public void testClosingConnectionIsTerminalForStreamWrites()
            throws Exception {
        Assume.assumeTrue("ngtcp2 bindings unavailable", ngtcp2Available());

        Class<?> bindingsClass = Class.forName(
                "org.apache.tomcat.util.net.quic.ngtcp2.Ngtcp2Bindings");
        Class<?> connStateClass = Class.forName(
                "org.apache.tomcat.util.net.quic.ngtcp2.Ngtcp2Bindings$ConnState");
        Class<?> segmentClass = Class.forName("java.lang.foreign.MemorySegment");
        Class<?> arenaClass = Class.forName("java.lang.foreign.Arena");
        Method allocate = arenaClass.getMethod("allocate", long.class);
        Method capacity = bindingsClass.getDeclaredMethod(
                "ngtcp2_conn_stream_capacity", segmentClass, long.class);
        capacity.setAccessible(true);
        Method hasPending = bindingsClass.getDeclaredMethod(
                "ngtcp2_conn_has_pending_send", segmentClass);
        hasPending.setAccessible(true);
        Method writeTerminal = bindingsClass.getDeclaredMethod(
                "ngtcp2_conn_stream_write_terminal", segmentClass, long.class);
        writeTerminal.setAccessible(true);

        Object arena = arenaClass.getMethod("ofConfined").invoke(null);
        try {
            Object conn = allocate.invoke(arena, Long.valueOf(8L));
            Object st = newConnState(connStateClass, segmentClass, arenaClass,
                    arena, conn, segmentClass.getField("NULL").get(null));
            Map<Long, Object> states = connectionStates(bindingsClass);
            long address = (long) segmentClass.getMethod("address")
                    .invoke(conn);
            states.put(Long.valueOf(address), st);
            try {
                // A generated close packet makes stream writes terminal and
                // must remove queued stream data from the pending-send view.
                setBoolean(connStateClass, st, "closeWritten", true);
                Field queueField = connStateClass.getDeclaredField("sendQueue");
                queueField.setAccessible(true);
                java.util.Deque<Object> sendQueue = (java.util.Deque<Object>)
                        queueField.get(st);
                sendQueue.add(new Object());

                Assert.assertEquals("A closing connection must reject stream capacity",
                        -1L, ((Long) capacity.invoke(null, conn, Long.valueOf(3L)))
                                .longValue());
                Assert.assertFalse("Stream data must not count as pending once "
                        + "the close packet is written",
                        (boolean) hasPending.invoke(null, conn));
                Assert.assertTrue("A closing connection is write-terminal",
                        (boolean) writeTerminal.invoke(null, conn, Long.valueOf(3L)));

                // While the close is queued but not yet generated, it is the
                // one legitimate pending send; stream writes are already
                // terminal.
                setBoolean(connStateClass, st, "closeWritten", false);
                setBoolean(connStateClass, st, "closeQueued", true);
                sendQueue.clear();
                Assert.assertTrue("A queued close must remain pending",
                        (boolean) hasPending.invoke(null, conn));
                Assert.assertEquals(
                        "A connection with a queued close must reject stream capacity",
                        -1L, ((Long) capacity.invoke(null, conn, Long.valueOf(3L)))
                                .longValue());
            } finally {
                states.remove(Long.valueOf(address));
            }
        } finally {
            ((AutoCloseable) arena).close();
        }
    }


    @Test
    public void testLocalSendQueueCapBoundsAdmission() throws Exception {
        Assume.assumeTrue("ngtcp2 bindings unavailable", ngtcp2Available());

        Class<?> bindingsClass = Class.forName(
                "org.apache.tomcat.util.net.quic.ngtcp2.Ngtcp2Bindings");
        Field maxField = bindingsClass.getDeclaredField("MAX_QUEUED_SEND_BYTES");
        maxField.setAccessible(true);
        long max = maxField.getLong(null);

        Method method = bindingsClass.getDeclaredMethod("computeAdmission",
                long.class, long.class, long.class, long.class);
        method.setAccessible(true);

        // The peer advertises an effectively unlimited window (QUIC varint
        // maximum), but the local cap must still bound admission.
        long huge = (1L << 62) - 1;
        long atCap = ((Long) method.invoke(null, Long.valueOf(huge),
                Long.valueOf(huge), Long.valueOf(0L), Long.valueOf(max)))
                .longValue();
        Assert.assertEquals("A full local send queue must block admission",
                0L, atCap);

        long belowCap = ((Long) method.invoke(null, Long.valueOf(huge),
                Long.valueOf(huge), Long.valueOf(0L), Long.valueOf(max - 64)))
                .longValue();
        Assert.assertEquals(
                "Admission must be bounded by the remaining local queue",
                64L, belowCap);
    }


    private static Object getObject(Class<?> cls, Object obj, String name)
            throws Exception {
        Field field = cls.getDeclaredField(name);
        field.setAccessible(true);
        return field.get(obj);
    }


    private static void setObject(Class<?> cls, Object obj, String name,
            Object value) throws Exception {
        Field field = cls.getDeclaredField(name);
        field.setAccessible(true);
        field.set(obj, value);
    }


    @Test
    public void testOpenedServerUniStreamIdIsTerminal() throws Exception {
        Assume.assumeTrue("ngtcp2 bindings unavailable", ngtcp2Available());

        Class<?> bindingsClass = Class.forName(
                "org.apache.tomcat.util.net.quic.ngtcp2.Ngtcp2Bindings");
        Class<?> connStateClass = Class.forName(
                "org.apache.tomcat.util.net.quic.ngtcp2.Ngtcp2Bindings$ConnState");
        Class<?> segmentClass = Class.forName("java.lang.foreign.MemorySegment");
        Class<?> arenaClass = Class.forName("java.lang.foreign.Arena");
        Method allocate = arenaClass.getMethod("allocate", long.class);
        Method capacity = bindingsClass.getDeclaredMethod(
                "ngtcp2_conn_stream_capacity", segmentClass, long.class);
        capacity.setAccessible(true);
        Method writeTerminal = bindingsClass.getDeclaredMethod(
                "ngtcp2_conn_stream_write_terminal", segmentClass, long.class);
        writeTerminal.setAccessible(true);
        Method streamSend = bindingsClass.getDeclaredMethod(
                "ngtcp2_conn_stream_send", segmentClass, long.class,
                byte[].class, int.class, int.class, boolean.class);
        streamSend.setAccessible(true);

        Object arena = arenaClass.getMethod("ofConfined").invoke(null);
        try {
            Object conn = allocate.invoke(arena, Long.valueOf(8L));
            Object st = newConnState(connStateClass, segmentClass, arenaClass,
                    arena, conn, segmentClass.getField("NULL").get(null));
            Field openedField = connStateClass.getDeclaredField(
                    "openedServerUniStreamIds");
            openedField.setAccessible(true);
            Object opened = openedField.get(st);
            java.util.Set<Object> openedSet = (java.util.Set<Object>) opened;
            openedSet.add(Long.valueOf(3L));

            Map<Long, Object> states = connectionStates(bindingsClass);
            long address = (long) segmentClass.getMethod("address")
                    .invoke(conn);
            states.put(Long.valueOf(address), st);
            try {
                Assert.assertEquals(
                        "A closed/reclaimed server-uni ID must not regain synthetic capacity",
                        -1L, ((Long) capacity.invoke(null, conn, Long.valueOf(3L)))
                                .longValue());
                Assert.assertTrue(
                        "A previously opened server-uni ID must be write-terminal",
                        (boolean) writeTerminal.invoke(null, conn, Long.valueOf(3L)));
                long rc = ((Long) streamSend.invoke(null, conn, Long.valueOf(3L),
                        null, Integer.valueOf(0), Integer.valueOf(0),
                        Boolean.FALSE)).longValue();
                Assert.assertTrue(
                        "Sending on a previously opened server-uni ID must fail terminally",
                        rc < 0);
            } finally {
                states.remove(Long.valueOf(address));
            }
        } finally {
            ((AutoCloseable) arena).close();
        }
    }


    @Test
    public void testSegmentedDatagramAcceptsSingleShortPacket()
            throws Exception {
        Assume.assumeTrue("ngtcp2 bindings unavailable", ngtcp2Available());

        Class<?> bindingsClass = Class.forName(
                "org.apache.tomcat.util.net.quic.ngtcp2.Ngtcp2Bindings");
        Class<?> segmentClass = Class.forName("java.lang.foreign.MemorySegment");
        Class<?> arenaClass = Class.forName("java.lang.foreign.Arena");
        Method allocate = arenaClass.getMethod("allocate", long.class);
        Method sendSegmented = bindingsClass.getDeclaredMethod(
                "sendSegmentedDatagram", int.class, segmentClass, int[].class,
                int.class, int.class, int.class, segmentClass, int.class,
                segmentClass, segmentClass);
        sendSegmented.setAccessible(true);

        Object arena = arenaClass.getMethod("ofConfined").invoke(null);
        try {
            Object base = allocate.invoke(arena, Long.valueOf(2048L));
            Object scratch = allocate.invoke(arena, Long.valueOf(16384L));
            Object to = allocate.invoke(arena, Long.valueOf(32L));
            Object nullSeg = segmentClass.getField("NULL").get(null);
            int[] lens = new int[] { 100 }; // one short final/only packet
            try {
                long rc = ((Long) sendSegmented.invoke(null, Integer.valueOf(-1),
                        base, lens, Integer.valueOf(1), Integer.valueOf(1500),
                        Integer.valueOf(1500), to, Integer.valueOf(0), nullSeg,
                        scratch)).longValue();
                Assert.assertTrue("The send syscall on fd -1 should fail", rc < 0);
            } catch (java.lang.reflect.InvocationTargetException e) {
                if (e.getCause() instanceof IllegalArgumentException) {
                    Assert.fail("A single short packet must be accepted by "
                            + "the validation contract");
                }
                throw e;
            }
        } finally {
            ((AutoCloseable) arena).close();
        }
    }


    @Test
    public void testCloseResetsStaleCloseState() throws Exception {
        Assume.assumeTrue("ngtcp2 bindings unavailable", ngtcp2Available());

        Class<?> bindingsClass = Class.forName(
                "org.apache.tomcat.util.net.quic.ngtcp2.Ngtcp2Bindings");
        Class<?> connStateClass = Class.forName(
                "org.apache.tomcat.util.net.quic.ngtcp2.Ngtcp2Bindings$ConnState");
        Class<?> segmentClass = Class.forName("java.lang.foreign.MemorySegment");
        Class<?> arenaClass = Class.forName("java.lang.foreign.Arena");
        Method allocate = arenaClass.getMethod("allocate", long.class);
        Method close = bindingsClass.getDeclaredMethod(
                "ngtcp2_conn_close", segmentClass, boolean.class, long.class,
                segmentClass, long.class);
        close.setAccessible(true);

        Object arena = arenaClass.getMethod("ofConfined").invoke(null);
        try {
            Object conn = allocate.invoke(arena, Long.valueOf(8L));
            Object nullSeg = segmentClass.getField("NULL").get(null);
            Object st = newConnState(connStateClass, segmentClass, arenaClass,
                    arena, conn, nullSeg);
            Map<Long, Object> states = connectionStates(bindingsClass);
            long address = (long) segmentClass.getMethod("address")
                    .invoke(conn);
            states.put(Long.valueOf(address), st);
            try {
                Object reason = allocate.invoke(arena, Long.valueOf(1L));
                java.nio.ByteBuffer reasonBytes = (java.nio.ByteBuffer)
                        segmentClass.getMethod("asByteBuffer")
                                .invoke(reason);
                reasonBytes.put((byte) 'x');

                close.invoke(null, conn, Boolean.TRUE, Long.valueOf(42L),
                        reason, Long.valueOf(1L));
                Assert.assertEquals("The first close reason must be captured",
                        "x", getObject(connStateClass, st, "closeReason"));

                setBoolean(connStateClass, st, "closeWritten", true);
                setBoolean(connStateClass, st, "closeSent", true);
                setObject(connStateClass, st, "closePacket",
                        new byte[] { 1 });
                setLong(connStateClass, st, "closingDeadline", 999L);

                close.invoke(null, conn, Boolean.TRUE, Long.valueOf(43L),
                        nullSeg, Long.valueOf(0L));
                Assert.assertNull("A later close without a reason must clear "
                        + "the stale reason",
                        getObject(connStateClass, st, "closeReason"));
                Assert.assertFalse("A fresh close must reset closeWritten",
                        getBoolean(connStateClass, st, "closeWritten"));
                Assert.assertFalse("A fresh close must reset closeSent",
                        getBoolean(connStateClass, st, "closeSent"));
                Assert.assertNull("A fresh close must clear the cached packet",
                        getObject(connStateClass, st, "closePacket"));
                Assert.assertEquals("A fresh close must clear the deadline",
                        0L, getLong(connStateClass, st, "closingDeadline"));
                Assert.assertTrue("The fresh close must be queued",
                        getBoolean(connStateClass, st, "closeQueued"));
            } finally {
                states.remove(Long.valueOf(address));
            }
        } finally {
            ((AutoCloseable) arena).close();
        }
    }


    @Test
    public void testConnectionAdmissionCountsQueuedBytesOnOtherStreams()
            throws Exception {
        Assume.assumeTrue("ngtcp2 bindings unavailable", ngtcp2Available());

        Class<?> bindingsClass = Class.forName(
                "org.apache.tomcat.util.net.quic.ngtcp2.Ngtcp2Bindings");
        Class<?> connStateClass = Class.forName(
                "org.apache.tomcat.util.net.quic.ngtcp2.Ngtcp2Bindings$ConnState");
        Class<?> streamStateClass = Class.forName(
                "org.apache.tomcat.util.net.quic.ngtcp2.Ngtcp2Bindings$StreamState");
        Class<?> segmentClass = Class.forName("java.lang.foreign.MemorySegment");
        Class<?> arenaClass = Class.forName("java.lang.foreign.Arena");

        Object arena = arenaClass.getMethod("ofConfined").invoke(null);
        try {
            Method allocate = arenaClass.getMethod("allocate", long.class);
            Object conn = allocate.invoke(arena, Long.valueOf(8L));
            Object local = allocate.invoke(arena, Long.valueOf(16L));
            Object remote = allocate.invoke(arena, Long.valueOf(16L));
            Object path = allocate.invoke(arena, Long.valueOf(128L));
            Object nullSeg = segmentClass.getField("NULL").get(null);

            Constructor<?> connCtor = connStateClass.getDeclaredConstructor(
                    segmentClass, segmentClass, segmentClass, segmentClass,
                    segmentClass, arenaClass, segmentClass, int.class,
                    segmentClass, int.class, segmentClass);
            connCtor.setAccessible(true);
            Object st = connCtor.newInstance(conn, nullSeg, nullSeg, nullSeg,
                    nullSeg, arena, local, Integer.valueOf(16), remote,
                    Integer.valueOf(16), path);

            Map<Long, Object> states = connectionStates(bindingsClass);
            Map<Long, Object> streams = streams(st);
            long address = (long) segmentClass.getMethod("address")
                    .invoke(conn);
            states.put(Long.valueOf(address), st);
            try {
                Constructor<?> streamCtor =
                        streamStateClass.getDeclaredConstructor(long.class);
                streamCtor.setAccessible(true);

                // Lazy server-unidirectional streams avoid native capacity
                // queries while still exercising the admission formula.
                Object streamA = streamCtor.newInstance(Long.valueOf(3L));
                setLong(streamStateClass, streamA, "queuedOffset", 100L);
                setLong(streamStateClass, streamA, "sentOffset", 0L);
                streams.put(Long.valueOf(3L), streamA);
                setLong(connStateClass, st, "queuedSendBytes", 100L);

                Object streamB = streamCtor.newInstance(Long.valueOf(7L));
                streams.put(Long.valueOf(7L), streamB);

                Method capacity = bindingsClass.getDeclaredMethod(
                        "ngtcp2_conn_stream_capacity", segmentClass, long.class);
                capacity.setAccessible(true);
                long result = ((Long) capacity.invoke(null, conn, Long.valueOf(7L)))
                        .longValue();
                Assert.assertEquals(
                        "Queued bytes on another stream must reduce the "
                                + "connection-level admission",
                        65536 - 100, result);
            } finally {
                states.remove(Long.valueOf(address));
            }
        } finally {
            ((AutoCloseable) arena).close();
        }
    }


    @SuppressWarnings("unchecked")
    private static Map<Long, Object> streams(Object connState)
            throws Exception {
        Field field = connState.getClass().getDeclaredField("streams");
        field.setAccessible(true);
        return (Map<Long, Object>) field.get(connState);
    }


    private static void setLong(Class<?> cls, Object obj, String name,
            long value) throws Exception {
        Field field = cls.getDeclaredField(name);
        field.setAccessible(true);
        field.setLong(obj, value);
    }
}
