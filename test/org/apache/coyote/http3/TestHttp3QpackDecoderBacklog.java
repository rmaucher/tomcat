/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.coyote.http3;

import java.lang.reflect.Field;
import java.nio.ByteBuffer;
import java.util.ArrayDeque;
import java.util.List;

import org.junit.Assert;
import org.junit.Test;

import org.apache.tomcat.util.net.quic.QuicConnection;
import org.apache.tomcat.util.net.quic.QuicConnectionManager;
import org.apache.tomcat.util.net.quic.QuicStream;

/**
 * Verifies that QPACK decoder instructions are not serialized into
 * {@code InstructionChunk} allocations before the server QPACK decoder
 * stream exists and can accept bytes.
 */
public class TestHttp3QpackDecoderBacklog extends Http3TestBase {

    @Test
    public void testFlushWithoutDecoderStreamDoesNotSerializeInstructions()
            throws Exception {
        Http3ConnectionManager manager =
                new Http3ConnectionManager(newHttp3Protocol());
        StubConnection connection = new StubConnection();
        manager.connectionOpen(connection);

        Http3ConnectionManager.ConnectionState state = manager.getState(connection);
        Assert.assertNotNull(state);
        Assert.assertTrue(state.noteSectionAcknowledgment(4L));
        connection.setProtocolDataPending(true);

        manager.flushPendingProtocolData(connection);

        Assert.assertTrue("The pending mark must remain until the flush can "
                + "actually write", connection.isProtocolDataPending());
        Assert.assertEquals("No InstructionChunk may be allocated while the "
                + "decoder stream is unavailable", 0,
                unsentInstructions(state).size());
        Assert.assertEquals("The pending acknowledgment must not be consumed "
                + "by serialization", 1, pendingSectionAcks(state).size());
        Assert.assertEquals(Long.valueOf(4L), pendingSectionAcks(state).get(0));
        Assert.assertEquals("The insert-count watermark must not advance "
                + "without serialization", 0, lastReportedInserts(state));
        Assert.assertEquals(0, unsentInstructionCount(state));
    }


    @SuppressWarnings("unchecked")
    private static ArrayDeque<?> unsentInstructions(
            Http3ConnectionManager.ConnectionState state) throws Exception {
        Field field = state.getClass().getDeclaredField("unsentInstructions");
        field.setAccessible(true);
        return (ArrayDeque<?>) field.get(state);
    }


    @SuppressWarnings("unchecked")
    private static List<Long> pendingSectionAcks(
            Http3ConnectionManager.ConnectionState state) throws Exception {
        Field field = state.getClass().getDeclaredField("pendingSectionAcks");
        field.setAccessible(true);
        return (List<Long>) field.get(state);
    }


    private static long lastReportedInserts(
            Http3ConnectionManager.ConnectionState state) throws Exception {
        Field field = state.getClass().getDeclaredField("lastReportedInserts");
        field.setAccessible(true);
        return field.getLong(state);
    }


    private static int unsentInstructionCount(
            Http3ConnectionManager.ConnectionState state) throws Exception {
        Field field = state.getClass().getDeclaredField("unsentInstructionCount");
        field.setAccessible(true);
        return field.getInt(state);
    }


    private static final class StubConnection implements QuicConnection {

        private volatile boolean protocolDataPending;

        @Override
        public QuicConnectionManager getQuicConnectionManager() {
            return null;
        }

        @Override
        public String getSniHostName() {
            return "";
        }

        @Override
        public void failConnection(long appErrorCode, String reason) {
            // Not used by this test
        }

        @Override
        public int writeToStream(QuicStream stream, ByteBuffer data) {
            return 0;
        }

        @Override
        public void setProtocolDataPending(boolean pending) {
            this.protocolDataPending = pending;
        }

        @Override
        public boolean isProtocolDataPending() {
            return protocolDataPending;
        }
    }
}
