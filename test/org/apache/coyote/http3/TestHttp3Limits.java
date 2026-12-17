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

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.Base64;
import java.util.Map;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.junit.Assert;
import org.junit.Assume;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.connector.Connector;
import org.apache.catalina.startup.Tomcat;
import org.apache.tomcat.util.net.quic.QuicConnection;
import org.apache.tomcat.util.net.quic.QuicConnectionManager;
import org.apache.tomcat.util.net.quic.QuicStream;

/**
 * Tests for the limits imposed by the server on the size and number of
 * field section entries, on the length of request stream frames and on the
 * number of concurrent request streams.
 */
public class TestHttp3Limits extends Http3TestBase {


    @Test
    public void testFieldSectionTooLarge() throws Exception {
        startHttp3Server();

        // A field section larger than the MAX_FIELD_SECTION_SIZE setting
        // (16384) is a request error of type H3_MESSAGE_ERROR.
        ClientOutput output = rawRequest(fieldSectionHeaders(20, 1000));

        assertStreamError(output, H3_MESSAGE_ERROR);
    }


    @Test
    public void testFieldSectionUnderLimit() throws Exception {
        startHttp3Server();

        ClientOutput output = rawRequest(fieldSectionHeaders(10, 1200));

        Http3Response response = output.getResponse();
        validateStatus(response, 200);
        Assert.assertNull(output.getStreamError());
    }


    @Test
    public void testMaxFieldSectionSizeBeyondIntRangeStillServes()
            throws Exception {
        // maxFieldSectionSize is a long connector property. The decoder limit
        // is an int; 2^32 wraps to 0 under a narrowing cast, which the QPACK
        // decoder reads as "reject every non-empty field section" (the check
        // is maxHeaderSize >= 0 && size > maxHeaderSize), and larger values
        // wrap negative which disables the limit entirely. The cast must be
        // clamped so ordinary requests still succeed while a sane (int
        // range) limit is enforced.
        Connector connector = startHttp3Server();
        Assert.assertTrue(connector.setProperty("maxFieldSectionSize",
                "4294967296"));

        Http3Response response = get("/simple");
        validateStatus(response, 200);
    }


    @Test
    public void testTooManyHeaders() throws Exception {
        startHttp3Server();

        // 97 custom headers plus the 4 pseudo headers exceed the maximum
        // of 100 field section entries.
        ClientOutput output = rawRequest(headerCountHeaders(97));

        assertStreamError(output, H3_MESSAGE_ERROR);
    }


    @Test
    public void testHeaderCountAtLimit() throws Exception {
        startHttp3Server();

        // 96 custom headers plus the 4 pseudo headers reach the maximum
        // of 100 field section entries.
        ClientOutput output = rawRequest(headerCountHeaders(96));

        Http3Response response = output.getResponse();
        validateStatus(response, 200);
        Assert.assertNull(output.getStreamError());
    }


    @Test
    public void testOversizedDataFrameResetsStream() throws Exception {
        startHttp3Server();

        // HTTP/3 has no negotiated frame size limit (unlike HTTP/2's
        // SETTINGS_MAX_FRAME_SIZE), so a DATA frame declaring a length
        // above this implementation's 16 MiB buffering limit is protocol-
        // valid. The receiver declines to buffer it and rejects only the
        // affected request (RESET_STREAM with H3_FRAME_ERROR) instead of
        // failing the whole connection.
        long declaredLength = 16L * 1024 * 1024 + 1;
        ClientOutput output = runClient(rawCommandWith(
                "--headers",
                buildFieldSection(":method", "POST",
                        ":scheme", "https",
                        ":authority", "127.0.0.1:" + port,
                        ":path", "/simple",
                        "content-length", Long.toString(declaredLength)),
                "--frame-after-data", oversizedDataFrameB64(declaredLength),
                "--no-fin",
                "--timeout", "8"),
                CLIENT_TIMEOUT_SECONDS);

        assertStreamError(output, H3_FRAME_ERROR);
    }


    @Test
    public void testOversizedDataFrameStreamingResetsStream() throws Exception {
        startHttp3Server();

        // The body crosses the pre-buffering limit (64 KiB), so the
        // oversized DATA frame is parsed on the streaming read path while
        // the servlet reads the body. The frame is likewise rejected at
        // stream scope (RESET_STREAM with H3_FRAME_ERROR); the connection
        // survives and the response is suppressed by the stream reset.
        byte[] first = new byte[64 * 1024];
        Arrays.fill(first, (byte) 'a');
        long declaredLength = 16L * 1024 * 1024 + 1;
        ClientOutput output = runClient(rawCommandWith(
                "--headers",
                buildFieldSection(":method", "POST",
                        ":scheme", "https",
                        ":authority", "127.0.0.1:" + port,
                        ":path", "/echo",
                        "content-length",
                        Long.toString(first.length + declaredLength)),
                "--data", Base64.getEncoder().encodeToString(first),
                "--frame-after-data", oversizedDataFrameB64(declaredLength),
                "--timeout", "15"),
                CLIENT_TIMEOUT_SECONDS);

        assertStreamError(output, H3_FRAME_ERROR);
    }


    private static String oversizedDataFrameB64(long declaredLength) {
        byte[] type = encodeVarint(0x00);
        byte[] length = encodeVarint(declaredLength);
        byte[] payload = new byte[] { (byte) 'x' };
        byte[] frame = new byte[type.length + length.length + payload.length];
        System.arraycopy(type, 0, frame, 0, type.length);
        System.arraycopy(length, 0, frame, type.length, length.length);
        System.arraycopy(payload, 0, frame, type.length + length.length,
                payload.length);
        return Base64.getEncoder().encodeToString(frame);
    }


    @Test
    public void testPreHeaderIgnoredFrameAboveBufferLimitServes()
            throws Exception {
        startHttp3Server();

        // An ignored (unknown/reserved) frame's payload is discarded
        // without ever being buffered, so it may declare any QUIC varint
        // length: the reserved family is explicitly usable as padding
        // (RFC 9114 Sections 7.2.8, 10.7) and unknown values MUST be
        // ignored (Section 9) - the control stream already ignores
        // unknown frames of any size. The 16 MiB limit only protects
        // frames whose payload this receiver buffers (DATA, HEADERS), so
        // padding declared above it must not reset the request: the
        // payload is discarded as it arrives and the HEADERS frame that
        // follows is served normally.
        long declared = 16L * 1024 * 1024 + 1;
        int delivered = 64 * 1024;
        ClientOutput output = runClient(rawCommandWith(
                "--headers",
                buildFieldSection(simpleGetHeaders("/simple")),
                "--declared-frame", "0x21," + declared + "," + delivered,
                "--frame-delay", "1",
                // The payload is ~16 MiB and is discarded by the server, so
                // give the transfer headroom on loaded machines (the client
                // run itself is bounded by CLIENT_TIMEOUT_SECONDS = 60).
                "--timeout", "45"),
                CLIENT_TIMEOUT_SECONDS);

        Http3Response response = output.getResponse();
        validateStatus(response, 200);
        Assert.assertNull(output.getStreamError());
        Assert.assertNull(output.getConnectionError());
    }


    @Test
    public void testPreHeaderDataFrameRejectedEarly() throws Exception {
        startHttp3Server();

        // A DATA frame before the first HEADERS frame is an invalid frame
        // sequence (RFC 9114 Section 4.1) and a connection error of type
        // H3_FRAME_UNEXPECTED. It must be rejected at the frame header: the
        // client declares a huge (but protocol-valid, <= MAX_FRAME_LENGTH)
        // DATA length and delivers only a few bytes. A pre-header DATA frame
        // is never legitimate, so the frame payload must never be buffered
        // and the connection must fail as soon as the header is parsed.
        long declaredLength = 15L * 1024 * 1024;
        ClientOutput output = runClient(rawCommandWith(
                "--headers",
                buildFieldSection(simpleGetHeaders("/simple")),
                "--frame", declaredDataFrameB64(declaredLength, 4),
                "--no-fin",
                "--timeout", "8"),
                CLIENT_TIMEOUT_SECONDS);

        assertConnectionError(output, H3_FRAME_UNEXPECTED);
    }


    private static String declaredDataFrameB64(long declaredLength,
            int delivered) {
        byte[] type = encodeVarint(0x00);
        byte[] length = encodeVarint(declaredLength);
        byte[] payload = new byte[delivered];
        Arrays.fill(payload, (byte) 'x');
        byte[] frame =
                new byte[type.length + length.length + payload.length];
        System.arraycopy(type, 0, frame, 0, type.length);
        System.arraycopy(length, 0, frame, type.length, length.length);
        System.arraycopy(payload, 0, frame, type.length + length.length,
                payload.length);
        return Base64.getEncoder().encodeToString(frame);
    }


    @Test
    public void testMaxConcurrentStreams() throws Exception {
        Connector connector = startHttp3Server();

        // Use a non-default limit so the test proves the configured value
        // (not the hard-wired default) is propagated to the connection and
        // enforced (RFC 9114 Section 6.1.1).
        int limit = 50;
        ((AbstractHttp3Protocol) connector.getProtocolHandler())
                .setMaxConcurrentStreams(limit);

        // Open more concurrent request streams than the server accepts.
        // The /sleep endpoint holds each accepted stream open so that the
        // limit is deterministically reached before any stream completes.
        // The streams that are dropped are reset with H3_REQUEST_REJECTED
        // (the retryable refusal, RFC 9114 Section 8.1) and the server
        // informs the client via a GOAWAY frame (RFC 9114 Section 7.2.6).
        int streamCount = limit + 10;
        ClientOutput output = runClient(rawCommandWith(
                "--headers",
                buildFieldSection(simpleGetHeaders("/sleep?ms=5000")),
                "--streams", Integer.toString(streamCount),
                // 60 five-second requests in up to two transport waves, with
                // headroom for a loaded machine (bounded by
                // CLIENT_TIMEOUT_SECONDS = 60).
                "--timeout", "45"),
                CLIENT_TIMEOUT_SECONDS);

        int resultCount = output.getResponses().size()
                + output.getStreamResets().size();
        Assert.assertEquals(streamCount, resultCount);
        if (!endpointIsQuiche()) {
            // The quiche transport advertises the configured limit in its
            // transport parameters and rebuilds them on a runtime change, so
            // a conforming client never exceeds the application limit and no
            // stream is refused. The other transports keep a
            // transport-fixed advertisement, so the application limit (and
            // the GOAWAY that announces it) is exercised by the excess
            // streams.
            //
            // At least one stream must have been refused, otherwise the
            // configured limit was not enforced.
            Assert.assertFalse("Expected at least one stream to be refused by "
                    + "the concurrent stream limit, but all "
                    + output.getResponses().size()
                    + " streams were accepted",
                    output.getStreamResets().isEmpty());
            // The server must have sent a GOAWAY frame on its control stream.
            Assert.assertFalse("Expected a GOAWAY frame on the server control"
                    + " stream but none was received",
                    output.getCtrlGoaway().isEmpty());
            // RFC 9114 Section 5.2: the identifier is the ID of the first
            // client-initiated bidirectional stream that may not have been
            // processed - here the first refused stream, so a conformant
            // client retries the refused streams but never a processed one.
            // Successive frames MUST NOT carry a greater identifier (an
            // increase is a connection error of type H3_ID_ERROR at the
            // receiver): with the whole burst arriving at once and the
            // accepted streams held by /sleep, every frame must identify the
            // first refusal.
            long lowestRefused = output.getStreamResets().keySet().stream()
                    .mapToLong(Long::parseLong).min().getAsLong();
            for (String goawayId : output.getCtrlGoaway()) {
                Assert.assertEquals("Expected every GOAWAY identifier to name "
                        + "the first unprocessed stream ID",
                        Long.toString(lowestRefused), goawayId);
            }
            for (Map.Entry<String, Integer> reset
                    : output.getStreamResets().entrySet()) {
                Assert.assertEquals("Expected the excess stream "
                        + reset.getKey() + " to be reset with "
                        + "H3_REQUEST_REJECTED",
                        Integer.valueOf(H3_REQUEST_REJECTED),
                        reset.getValue());
            }
        }
    }


    @Test
    public void testStreamLimitReachedBeforeAnyStreamSendsGoaway()
            throws Exception {
        startHttp3Server();

        // The endpoint shutdown notification runs the same GOAWAY path as
        // the stream-limit notification. On a connection that never had a
        // request stream the recorded last-processed ID is -1, which the
        // GOAWAY frame builder rejects: the frame must instead be emitted
        // with identifier 0 (RFC 9114 Section 7.2.6: "no streams were
        // processed") rather than being dropped silently.
        // Hold a raw connection open (no request stream), stop the
        // connector while it is up, and check the GOAWAY on the wire.
        // Hold a raw connection open (no request stream), stop the
        // connector while it is up, and check the GOAWAY on the wire. Wait
        // for the connection to be established instead of using a fixed
        // sleep, so the test is not sensitive to machine load.
        Thread stopper = new Thread(() -> {
            try {
                AbstractHttp3Protocol protocol =
                        (AbstractHttp3Protocol) connector.getProtocolHandler();
                long deadline = System.currentTimeMillis() + 10000;
                while (protocol.getQuicEndpoint().getConnectionCount() == 0 &&
                        System.currentTimeMillis() < deadline) {
                    Thread.sleep(50);
                }
                // Give the connection handshake and SETTINGS a moment to complete.
                Thread.sleep(200);
                connector.stop();
            } catch (Exception e) {
                // The connector was already stopping
            }
        });
        stopper.setDaemon(true);
        stopper.start();

        ClientOutput output = runClient(rawCommandWith(
                "--no-request", "--wait", "4"), CLIENT_TIMEOUT_SECONDS);

        stopper.join(CLIENT_TIMEOUT_SECONDS * 1000);

        Assert.assertTrue("Expected a GOAWAY frame with identifier 0 on the "
                + "server control stream but got " + output.getCtrlGoaway(),
                output.getCtrlGoaway().contains("0"));
    }


    @Test
    public void testStreamLimitFrameIdentifierSemantics() throws Exception {
        Http3ConnectionManager manager =
                new Http3ConnectionManager(newHttp3Protocol());

        // RFC 9114 Section 5.2: the frame carries the ID of the first
        // client-initiated bidirectional stream that may not have been
        // processed - one four-ID step (RFC 9000 Section 2.1) after the
        // last processed one, never the last processed ID itself (that
        // request was accepted and may already have been executed). With
        // nothing processed the identifier is the first client stream
        // ID, 0.
        Http3ConnectionManager.ConnectionState noneProcessed =
                new Http3ConnectionManager.ConnectionState(null);
        Assert.assertEquals(0L, parseGoawayIdentifier(
                manager.getStreamLimitFrame(noneProcessed, -1)));

        Http3ConnectionManager.ConnectionState someProcessed =
                new Http3ConnectionManager.ConnectionState(null);
        Assert.assertEquals(12L, parseGoawayIdentifier(
                manager.getStreamLimitFrame(someProcessed, 8)));

        // Successive GOAWAY identifiers on one connection MUST NOT be
        // greater than any previously sent identifier (a conformant
        // receiver treats an increase as a connection error of type
        // H3_ID_ERROR). The last processed ID grows between refusals, so
        // the frame builder must clamp to what was already sent.
        Http3ConnectionManager.ConnectionState state =
                new Http3ConnectionManager.ConnectionState(null);
        Assert.assertEquals(12L, parseGoawayIdentifier(
                manager.getStreamLimitFrame(state, 8)));
        Assert.assertEquals(12L, parseGoawayIdentifier(
                manager.getStreamLimitFrame(state, 1000)));
        Assert.assertEquals(12L, state.getLastSentGoawayId());

        // Once a GOAWAY identifier has been sent, new streams at or above it
        // must be rejected: a client is entitled to retry them on another
        // connection. Streams below the identifier may still be accepted
        // (the client will not retry them).
        Assert.assertFalse("stream at GOAWAY identifier accepted",
                state.canAcceptStream(12));
        Assert.assertFalse("stream above GOAWAY identifier accepted",
                state.canAcceptStream(16));
        Assert.assertTrue("stream below GOAWAY identifier rejected",
                state.canAcceptStream(8));

        // Stream data can arrive out of order. The recorded processed ID is a
        // high-water mark, so a later lower ID must not move the GOAWAY
        // identifier backwards above an already-processed stream.
        Http3ConnectionManager.ConnectionState outOfOrder =
                new Http3ConnectionManager.ConnectionState(null);
        outOfOrder.setLastProcessedStreamId(8);
        outOfOrder.setLastProcessedStreamId(4);
        Assert.assertEquals(8L, outOfOrder.getLastProcessedStreamId());
        Assert.assertEquals(12L, parseGoawayIdentifier(
                manager.getStreamLimitFrame(outOfOrder,
                        outOfOrder.getLastProcessedStreamId())));

        // An out-of-range recorded stream ID must not overflow the +4 step
        // into a negative value that bypasses the GOAWAY identifier clamp.
        long maxClientBidirectionalStreamId = (1L << 62) - 4;
        Http3ConnectionManager.ConnectionState overflow =
                new Http3ConnectionManager.ConnectionState(null);
        overflow.setLastProcessedStreamId(Long.MAX_VALUE);
        Assert.assertEquals(maxClientBidirectionalStreamId,
                parseGoawayIdentifier(manager.getStreamLimitFrame(overflow,
                        overflow.getLastProcessedStreamId())));
        Assert.assertEquals(maxClientBidirectionalStreamId,
                overflow.getLastSentGoawayId());
    }


    @Test
    public void testMaxFieldSectionSizeZeroIsNotAbsent() throws Exception {
        Http3Settings absent =
                new Http3Settings(ByteBuffer.allocate(0));
        Assert.assertEquals(-1L, absent.getMaxFieldSectionSize());

        ByteBuffer payload = ByteBuffer.allocate(16);
        Qpack.encodeQuicInteger(payload,
                Constants.H3_SETTINGS_MAX_FIELD_SECTION_SIZE);
        Qpack.encodeQuicInteger(payload, 0);
        payload.flip();
        Http3Settings zero = new Http3Settings(payload);
        Assert.assertEquals(0L, zero.getMaxFieldSectionSize());
    }


    @Test
    public void testReservedSettingTakesPrecedenceOverDuplicate()
            throws Exception {
        // RFC 9114 Section 7.2.4.1 requires a reserved identifier to be a
        // connection error of type H3_SETTINGS_ERROR. When the same reserved
        // identifier appears twice, the reserved diagnostic must win over the
        // duplicate diagnostic (both fail with H3_SETTINGS_ERROR, so the
        // message distinguishes the classification).
        ByteBuffer reserved = ByteBuffer.allocate(16);
        Qpack.encodeQuicInteger(reserved, 0x02L);
        Qpack.encodeQuicInteger(reserved, 0L);
        Qpack.encodeQuicInteger(reserved, 0x02L);
        Qpack.encodeQuicInteger(reserved, 0L);
        reserved.flip();
        try {
            new Http3Settings(reserved);
            Assert.fail("A reserved SETTINGS identifier was accepted");
        } catch (Http3Exception e) {
            Assert.assertEquals(Http3Error.H3_SETTINGS_ERROR, e.getError());
            Assert.assertTrue("A repeated reserved identifier must report "
                    + "the reserved diagnostic, not the duplicate one: "
                    + e.getMessage(), e.getMessage().contains("Reserved"));
        }

        // A repeated genuinely-unknown identifier still reports the
        // duplicate diagnostic (RFC 9114 Section 7.2.4).
        ByteBuffer duplicate = ByteBuffer.allocate(16);
        Qpack.encodeQuicInteger(duplicate, 0x99L);
        Qpack.encodeQuicInteger(duplicate, 0L);
        Qpack.encodeQuicInteger(duplicate, 0x99L);
        Qpack.encodeQuicInteger(duplicate, 0L);
        duplicate.flip();
        try {
            new Http3Settings(duplicate);
            Assert.fail("A duplicate SETTINGS identifier was accepted");
        } catch (Http3Exception e) {
            Assert.assertEquals(Http3Error.H3_SETTINGS_ERROR, e.getError());
            Assert.assertTrue("A repeated unknown identifier must report the "
                    + "duplicate diagnostic: " + e.getMessage(),
                    e.getMessage().contains("Duplicate"));
        }
    }


    @Test
    public void testReservedSettingAfterCountLimitUsesSettingsError()
            throws Exception {
        // RFC 9114 Section 7.2.4.1 requires a reserved identifier to be a
        // connection error of type H3_SETTINGS_ERROR even when it is the
        // identifier that pushes the frame past MAX_SETTINGS. The count
        // limit must not replace the mandated reserved-identifier error with
        // H3_EXCESSIVE_LOAD.
        ByteBuffer payload = ByteBuffer.allocate(20000);
        for (int i = 0; i < Http3Settings.MAX_SETTINGS; i++) {
            Qpack.encodeQuicInteger(payload, 0x1000L + i);
            Qpack.encodeQuicInteger(payload, 0);
        }
        Qpack.encodeQuicInteger(payload, 0x00L);
        Qpack.encodeQuicInteger(payload, 0);
        payload.flip();
        try {
            new Http3Settings(payload);
            Assert.fail("A reserved SETTINGS identifier was accepted");
        } catch (Http3Exception e) {
            Assert.assertEquals("A reserved identifier after the count limit "
                    + "must use the mandated SETTINGS error, not the "
                    + "excessive-load resource-limit error",
                    Http3Error.H3_SETTINGS_ERROR, e.getError());
            Assert.assertTrue("A reserved identifier after the count limit "
                    + "must report the reserved-identifier diagnostic: "
                    + e.getMessage(), e.getMessage().contains("Reserved"));
        }
    }


    @Test
    public void testNegativeMaxFieldSectionSizeSnapshotIsClamped()
            throws Exception {
        // A negative configured limit is enforced and advertised as the
        // explicit zero-byte limit; the connection snapshot must expose the
        // same clamped effective value, not the raw negative configuration.
        AbstractHttp3Protocol protocol = newHttp3Protocol();
        protocol.setMaxFieldSectionSize(-1);
        Http3ConnectionManager manager = new Http3ConnectionManager(protocol);
        Assert.assertEquals(0L, manager.getMaxFieldSectionSize());
    }


    @Test
    public void testSharedDecoderRequiresSetCapacityBeforeInsert()
            throws Exception {
        Http3ConnectionManager manager =
                new Http3ConnectionManager(newHttp3Protocol());
        QpackDecoder decoder = manager.getSharedDecoder();

        // RFC 9204 Section 3.2.2: the initial dynamic table capacity is
        // zero, so an insert before Set Dynamic Table Capacity must be a
        // QPACK_ENCODER_STREAM_ERROR (entry larger than the capacity).
        ByteBuffer instruction = ByteBuffer.allocate(32);
        Qpack.encodeIrp(instruction, 0x40, 5, 1); // literal name, length 1
        instruction.put((byte) 'x');
        Qpack.encodeIrp(instruction, 0, 7, 1); // value, length 1
        instruction.put((byte) 'y');
        instruction.flip();
        try {
            decoder.processInstruction(instruction);
            Assert.fail("Insert before Set Dynamic Table Capacity accepted");
        } catch (QpackException expected) {
            // Expected
        }
    }


    @Test
    public void testMaxFieldSectionSizeIsClampedToFrameLimit()
            throws Exception {
        AbstractHttp3Protocol protocol = newHttp3Protocol();
        // A field section limit far above what the per-frame buffer and the
        // QPACK wire overhead can support must not be advertised verbatim.
        protocol.setMaxFieldSectionSize(8L * 1024 * 1024);
        Http3ConnectionManager manager = new Http3ConnectionManager(protocol);

        long effective = Constants.MAX_FIELD_SECTION_SIZE_FOR_FRAME_LIMIT;
        Assert.assertEquals("A configured size above the frame limit must be "
                + "clamped to the effective limit", effective,
                manager.getMaxFieldSectionSize());
        Assert.assertEquals("The decoder instance/fallback limit must use "
                + "the same frame-limit clamp", (int) effective,
                protocol.getMaxFieldSectionSizeInt());

        ByteBuffer init = manager.getServerUniStreamInitData(
                Http3ConnectionManager.SERVER_STREAM_INDEX_CONTROL);
        Assert.assertEquals(Constants.H3_STREAM_TYPE_CONTROL,
                decodeQuicInteger(init));
        Assert.assertEquals(Constants.H3_SETTINGS,
                decodeQuicInteger(init));
        long settingsLength = decodeQuicInteger(init);
        Assert.assertEquals(settingsLength, init.remaining());
        long advertised = -1;
        while (init.hasRemaining()) {
            long id = decodeQuicInteger(init);
            long value = decodeQuicInteger(init);
            if (id == Constants.H3_SETTINGS_MAX_FIELD_SECTION_SIZE) {
                advertised = value;
            }
        }
        Assert.assertEquals(effective, advertised);
    }


    @Test
    public void testZeroMaxFieldSectionSizeIsAdvertisedAsZero()
            throws Exception {
        // A zero-byte limit is enforced locally; omitting the setting would
        // tell the peer the RFC 9114 default of unlimited. Negative values
        // are also enforced as zero and must advertise the same value.
        for (long configured : new long[] { 0, -1 }) {
            AbstractHttp3Protocol protocol = newHttp3Protocol();
            protocol.setMaxFieldSectionSize(configured);
            Http3ConnectionManager manager =
                    new Http3ConnectionManager(protocol);

            ByteBuffer init = manager.getServerUniStreamInitData(
                    Http3ConnectionManager.SERVER_STREAM_INDEX_CONTROL);
            Assert.assertEquals(Constants.H3_STREAM_TYPE_CONTROL,
                    decodeQuicInteger(init));
            Assert.assertEquals(Constants.H3_SETTINGS,
                    decodeQuicInteger(init));
            long settingsLength = decodeQuicInteger(init);
            Assert.assertEquals(settingsLength, init.remaining());

            long advertised = -1;
            while (init.hasRemaining()) {
                long id = decodeQuicInteger(init);
                long value = decodeQuicInteger(init);
                if (id == Constants.H3_SETTINGS_MAX_FIELD_SECTION_SIZE) {
                    advertised = value;
                }
            }
            Assert.assertEquals("Configured maxFieldSectionSize " + configured +
                    " must advertise the enforced zero-byte limit", 0,
                    advertised);
        }
    }


    @Test
    public void testConnectionRequestPaddingBudget() {
        Http3ConnectionManager.ConnectionState state =
                new Http3ConnectionManager.ConnectionState(null);
        long limit = Http3ConnectionManager.MAX_CONNECTION_NON_BODY_BYTES;
        Assert.assertFalse("A frame exactly at the byte limit must be accepted",
                state.noteRequestNonBodyFrame(limit));
        Assert.assertTrue("A later frame must exceed the connection lifetime "
                + "request padding byte budget",
                state.noteRequestNonBodyFrame(1));
    }


    @Test
    public void testInboundQpackInstructionBudget() throws Exception {
        Http3ConnectionManager manager =
                new Http3ConnectionManager(newHttp3Protocol());
        QuicConnection connection = newConnection(manager);
        manager.connectionOpen(connection);

        // A valid but unbounded stream of tiny encoder instructions (Set
        // Dynamic Table Capacity 0) must not keep the QUIC poll thread busy
        // for the connection's lifetime. One instruction beyond the
        // per-connection budget must fail the connection with
        // H3_EXCESSIVE_LOAD.
        int limit = Http3ConnectionManager.MAX_QPACK_INSTRUCTIONS;
        ByteBuffer data = ByteBuffer.allocate(limit + 2);
        Qpack.encodeQuicInteger(data, Constants.H3_STREAM_TYPE_QPACK_ENCODER);
        for (int i = 0; i <= limit; i++) {
            data.put((byte) 0x20);
        }
        data.flip();
        try {
            manager.processClientUniStreamData(connection, 2, data);
            Assert.fail("An inbound QPACK instruction stream above the "
                    + "budget must fail the connection");
        } catch (Http3Exception e) {
            Assert.assertEquals(Http3Error.H3_EXCESSIVE_LOAD, e.getError());
        }
    }


    @Test
    public void testIncompleteQpackInstructionRetainedByteBudget()
            throws Exception {
        Http3ConnectionManager manager =
                new Http3ConnectionManager(newHttp3Protocol());
        QuicConnection connection = newConnection(manager);
        manager.connectionOpen(connection);

        // An Insert With Literal Name instruction whose complete name bytes
        // are retained but whose value is missing. Re-presenting it on every
        // read must charge the retained bytes against the connection budget
        // so re-parsing the retained prefix cannot continue indefinitely.
        int nameLen = 15000;
        ByteBuffer instruction = ByteBuffer.allocate(32768);
        Qpack.encodeIrp(instruction, 0x40, 5, nameLen);
        byte[] name = new byte[nameLen];
        Arrays.fill(name, (byte) 'a');
        instruction.put(name);
        instruction.put((byte) 1); // value length 1, payload missing
        instruction.flip();

        ByteBuffer first = ByteBuffer.allocate(32768);
        Qpack.encodeQuicInteger(first, Constants.H3_STREAM_TYPE_QPACK_ENCODER);
        first.put(instruction.duplicate());
        first.flip();
        manager.processClientUniStreamData(connection, 2, first);

        boolean failed = false;
        try {
            for (int i = 0; i < 9000; i++) {
                manager.processClientUniStreamData(connection, 2,
                        instruction.duplicate());
            }
        } catch (Http3Exception e) {
            Assert.assertEquals(Http3Error.H3_EXCESSIVE_LOAD, e.getError());
            failed = true;
        }
        Assert.assertTrue("Repeated re-parsing of an incomplete QPACK "
                + "instruction must exceed the retained-byte budget", failed);
    }


    @Test
    public void testIgnoredControlFrameBudget() throws Exception {
        Http3ConnectionManager manager =
                new Http3ConnectionManager(newHttp3Protocol());
        QuicConnection connection = newConnection(manager);
        manager.connectionOpen(connection);

        // SETTINGS is the required first control-stream frame; it is followed
        // by an unknown frame whose declared payload exceeds the ignored-data
        // budget. The connection must fail with H3_EXCESSIVE_LOAD instead of
        // consuming the padding indefinitely.
        ByteBuffer data = ByteBuffer.allocate(32);
        Qpack.encodeQuicInteger(data, Constants.H3_STREAM_TYPE_CONTROL);
        Qpack.encodeQuicInteger(data, Constants.H3_SETTINGS);
        Qpack.encodeQuicInteger(data, 0);
        Qpack.encodeQuicInteger(data, 0x80);
        Qpack.encodeQuicInteger(data,
                Http3ConnectionManager.MAX_IGNORED_BYTES + 1);
        data.flip();
        try {
            manager.processClientUniStreamData(connection, 2, data);
            Assert.fail("An ignored control frame above the budget must "
                    + "fail the connection");
        } catch (Http3Exception e) {
            Assert.assertEquals(Http3Error.H3_EXCESSIVE_LOAD, e.getError());
        }
    }


    @Test
    public void testUnknownUniStreamDataBudget() throws Exception {
        Http3ConnectionManager manager =
                new Http3ConnectionManager(newHttp3Protocol());
        QuicConnection connection = newConnection(manager);
        manager.connectionOpen(connection);

        // The first chunk identifies a reserved/unknown stream type; all
        // subsequent payload is discarded. Discarding must be bounded per
        // connection rather than allowing arbitrary padding work.
        ByteBuffer first = ByteBuffer.allocate(1024 * 1024 + 4);
        Qpack.encodeQuicInteger(first, 0x40);
        first.position(first.limit());
        first.flip();
        manager.processClientUniStreamData(connection, 2, first);

        boolean failed = false;
        try {
            for (int i = 0;
                    i <= Http3ConnectionManager.MAX_IGNORED_BYTES
                            / (1024 * 1024);
                    i++) {
                ByteBuffer chunk = ByteBuffer.allocate(1024 * 1024);
                chunk.position(chunk.limit());
                chunk.flip();
                manager.processClientUniStreamData(connection, 2, chunk);
            }
        } catch (Http3Exception e) {
            Assert.assertEquals(Http3Error.H3_EXCESSIVE_LOAD, e.getError());
            failed = true;
        }
        Assert.assertTrue("Discarding unknown uni-stream data above the "
                + "budget must fail the connection", failed);
    }


    private static QuicConnection newConnection(Http3ConnectionManager manager) {
        return new QuicConnection() {

            @Override
            public QuicConnectionManager getQuicConnectionManager() {
                return manager;
            }

            @Override
            public String getSniHostName() {
                return "";
            }

            @Override
            public void failConnection(long appErrorCode, String reason) {
                // Not used by these tests
            }

            @Override
            public int writeToStream(QuicStream stream, ByteBuffer data) {
                return 0;
            }
        };
    }


    @Test
    public void testMaxConcurrentStreamsRuntimeIncrease() throws Exception {
        port = findFreeUdpPort();
        Connector connector = newHttp3Connector(port);
        AbstractHttp3Protocol protocol =
                (AbstractHttp3Protocol) connector.getProtocolHandler();
        // The value configured before bind is baked into the quiche config
        // generation. The runtime increase below must rebuild it: otherwise
        // the client stays limited to the advertised single concurrent
        // stream and the 60-stream request cannot complete within the
        // timeout.
        protocol.setMaxConcurrentStreams(1);

        Tomcat tomcat = getTomcatInstance();
        tomcat.setConnector(connector);
        Context ctxt = getProgrammaticRootContext();
        Tomcat.addServlet(ctxt, "sleep", new HoldServlet());
        ctxt.addServletMapping("/sleep", "sleep");
        tomcat.start();

        protocol.setMaxConcurrentStreams(50);

        int streamCount = 60;
        ClientOutput output = runClient(rawCommandWith(
                "--headers",
                buildFieldSection(simpleGetHeaders("/sleep?ms=5000")),
                "--streams", Integer.toString(streamCount),
                "--timeout", "30"),
                CLIENT_TIMEOUT_SECONDS);

        int resultCount = output.getResponses().size()
                + output.getStreamResets().size();
        Assert.assertEquals(streamCount, resultCount);
        // All 60 streams must complete: with the pre-bind advertisement of
        // 1 and no rebuild, the client would open one stream at a time and
        // the 60 five-second requests could not finish within the timeout.
    }


    public static class HoldServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp)
                throws ServletException, IOException {
            long sleep = Long.parseLong(
                    req.getParameter("ms") == null ? "5000"
                            : req.getParameter("ms"));
            try {
                Thread.sleep(sleep);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            resp.setContentType("text/plain");
            resp.setCharacterEncoding("UTF-8");
            resp.getWriter().print("done");
        }
    }


    @Test
    public void testConfigurationBoundsAreValidated() {
        AbstractHttp3Protocol protocol = newHttp3Protocol();

        try {
            protocol.setMaxConcurrentStreams(0);
            Assert.fail("maxConcurrentStreams=0 must be rejected");
        } catch (IllegalArgumentException expected) {
            // Expected
        }
        try {
            protocol.setMaxConcurrentStreams(-1);
            Assert.fail("A negative maxConcurrentStreams must be rejected");
        } catch (IllegalArgumentException expected) {
            // Expected
        }
        try {
            protocol.setMaxConcurrentStreams((1L << 60) + 1);
            Assert.fail("A maxConcurrentStreams value above the QUIC "
                    + "stream-count limit must be rejected");
        } catch (IllegalArgumentException expected) {
            // Expected
        }
        protocol.setMaxConcurrentStreams(1L << 60);

        try {
            protocol.setQpackMaxTableCapacity(-1);
            Assert.fail("A negative qpackMaxTableCapacity must be rejected");
        } catch (IllegalArgumentException expected) {
            // Expected
        }
        try {
            protocol.setQpackMaxTableCapacity(((long) Integer.MAX_VALUE) + 1);
            Assert.fail("qpackMaxTableCapacity above the int decoder limit "
                    + "must be rejected");
        } catch (IllegalArgumentException expected) {
            // Expected
        }

        try {
            protocol.setQpackBlockedStreams(-1);
            Assert.fail("A negative qpackBlockedStreams must be rejected");
        } catch (IllegalArgumentException expected) {
            // Expected
        }

        try {
            protocol.setQpackBlockedStreamTimeoutMs(0);
            Assert.fail("A zero qpackBlockedStreamTimeoutMs must be rejected");
        } catch (IllegalArgumentException expected) {
            // Expected
        }
        try {
            protocol.setQpackBlockedStreamTimeoutMs(-1);
            Assert.fail("A negative qpackBlockedStreamTimeoutMs must be "
                    + "rejected");
        } catch (IllegalArgumentException expected) {
            // Expected
        }
        protocol.setQpackBlockedStreamTimeoutMs(1);
        protocol.setQpackBlockedStreamTimeoutMs(5000);
        // A timeout whose millisecond-to-nanosecond conversion overflows
        // would turn a deliberately long wait into an immediate return.
        long maxSafeTimeoutMs = Long.MAX_VALUE / 1_000_000L;
        try {
            protocol.setQpackBlockedStreamTimeoutMs(maxSafeTimeoutMs + 1);
            Assert.fail("A qpackBlockedStreamTimeoutMs value whose nanosecond "
                    + "conversion overflows must be rejected");
        } catch (IllegalArgumentException expected) {
            // Expected
        }
        protocol.setQpackBlockedStreamTimeoutMs(maxSafeTimeoutMs);

        // The ngtcp2 transport converts the idle timeout from milliseconds
        // to nanoseconds by multiplying by 1,000,000. A larger value would
        // overflow that conversion.
        long maxSafeIdleTimeoutMs =
                AbstractHttp3Protocol.MAX_IDLE_TIMEOUT_MS;
        try {
            protocol.setIdleTimeoutMs(maxSafeIdleTimeoutMs + 1);
            Assert.fail("An idleTimeoutMs value whose nanosecond conversion "
                    + "overflows must be rejected");
        } catch (IllegalArgumentException expected) {
            // Expected
        }
        protocol.setIdleTimeoutMs(0);
        protocol.setIdleTimeoutMs(-1);
        protocol.setIdleTimeoutMs(maxSafeIdleTimeoutMs);

        // The QPACK dynamic table is per connection. A multi-gigabyte
        // configured capacity would let a peer grow a single connection's
        // decoder state without any practical bound, so values above the
        // documented hard limit are rejected rather than accepted and
        // advertised.
        try {
            protocol.setQpackMaxTableCapacity(4L * 1024 * 1024 + 1);
            Assert.fail("qpackMaxTableCapacity above the decoder memory "
                    + "limit must be rejected");
        } catch (IllegalArgumentException expected) {
            // Expected
        }

        // Boundary values remain valid.
        protocol.setMaxConcurrentStreams(1);
        protocol.setQpackMaxTableCapacity(0);
        protocol.setQpackMaxTableCapacity(4L * 1024 * 1024);
        protocol.setQpackBlockedStreams(0);
    }


    @Test
    public void testMaxOutstandingSentPacketsValidation() {
        Assume.assumeTrue("The limit is quiche-specific", endpointIsQuiche());

        Http3QuicheProtocol protocol = new Http3QuicheProtocol();
        Assert.assertEquals("The default must defer to quiche",
                -1, protocol.getMaxOutstandingSentPackets());

        protocol.setMaxOutstandingSentPackets(-1);
        Assert.assertEquals(-1, protocol.getMaxOutstandingSentPackets());
        protocol.setMaxOutstandingSentPackets(0);
        Assert.assertEquals(0, protocol.getMaxOutstandingSentPackets());
        protocol.setMaxOutstandingSentPackets(22000);
        Assert.assertEquals(22000, protocol.getMaxOutstandingSentPackets());

        try {
            protocol.setMaxOutstandingSentPackets(-2);
            Assert.fail("A value below -1 must be rejected");
        } catch (IllegalArgumentException expected) {
            // Expected
        }
    }


    @Test
    public void testMaxOutstandingSentPacketsConfiguresTransport() throws Exception {
        Assume.assumeTrue("The limit is quiche-specific", endpointIsQuiche());

        startHttp3Server(null, connector -> Assert.assertTrue(
                connector.setProperty("maxOutstandingSentPackets", "1000")));

        Http3Response response = get("/simple");
        validateStatus(response, 200);
    }


    @Test
    public void testConnectionSettingsAreSnapshotted() throws Exception {
        AbstractHttp3Protocol protocol = newHttp3Protocol();
        protocol.setQpackMaxTableCapacity(1024);
        protocol.setQpackBlockedStreams(3);
        protocol.setMaxFieldSectionSize(8192);

        Http3ConnectionManager manager = new Http3ConnectionManager(protocol);

        // Change the connector properties after the per-connection manager
        // has captured its settings. The advertised SETTINGS and the decoder
        // hard limit must keep using the captured values, otherwise a peer
        // could be told a capacity the decoder rejects.
        protocol.setQpackMaxTableCapacity(2048);
        protocol.setQpackBlockedStreams(5);
        protocol.setMaxFieldSectionSize(16384);

        ByteBuffer init = manager.getServerUniStreamInitData(
                Http3ConnectionManager.SERVER_STREAM_INDEX_CONTROL);
        Assert.assertEquals(Constants.H3_STREAM_TYPE_CONTROL,
                decodeQuicInteger(init));
        Assert.assertEquals(Constants.H3_SETTINGS,
                decodeQuicInteger(init));
        long settingsLength = decodeQuicInteger(init);
        Assert.assertEquals(settingsLength, init.remaining());

        long qpackCapacity = -1;
        long blockedStreams = -1;
        long maxFieldSectionSize = -1;
        while (init.hasRemaining()) {
            long id = decodeQuicInteger(init);
            long value = decodeQuicInteger(init);
            if (id == Constants.H3_SETTINGS_QPACK_MAX_TABLE_CAPACITY) {
                qpackCapacity = value;
            } else if (id == Constants.H3_SETTINGS_QPACK_BLOCKED_STREAMS) {
                blockedStreams = value;
            } else if (id == Constants.H3_SETTINGS_MAX_FIELD_SECTION_SIZE) {
                maxFieldSectionSize = value;
            }
        }
        Assert.assertEquals(1024, qpackCapacity);
        Assert.assertEquals(3, blockedStreams);
        Assert.assertEquals(8192, maxFieldSectionSize);

        // The shared decoder hard limit must match the advertised capacity.
        QpackDecoder decoder = manager.getSharedDecoder();
        ByteBuffer tooLarge = ByteBuffer.allocate(16);
        Qpack.encodeIrp(tooLarge, 0x20, 5, 2048);
        tooLarge.flip();
        try {
            decoder.processInstruction(tooLarge);
            Assert.fail("A capacity above the snapshotted maximum must be "
                    + "rejected");
        } catch (QpackException expected) {
            // Expected
        }
        ByteBuffer accepted = ByteBuffer.allocate(16);
        Qpack.encodeIrp(accepted, 0x20, 5, 1024);
        accepted.flip();
        decoder.processInstruction(accepted);
    }


    @Test
    public void testServerQpackEncoderStreamSendsNoInstructions()
            throws Exception {
        Http3ConnectionManager manager =
                new Http3ConnectionManager(newHttp3Protocol());

        // The server encoder never inserts into a dynamic table. In
        // particular it must not send a Set Dynamic Table Capacity
        // instruction when the peer advertised a maximum capacity of zero
        // (the default); the stream carries only its type byte.
        ByteBuffer init = manager.getServerUniStreamInitData(
                Http3ConnectionManager.SERVER_STREAM_INDEX_QPACK_ENCODER);
        Assert.assertEquals(1, init.remaining());
        Assert.assertEquals(Constants.H3_STREAM_TYPE_QPACK_ENCODER, init.get());
    }


    /*
     * Parses the single QUIC variable-length integer payload of a GOAWAY
     * frame built by Http3ConnectionManager.getStreamLimitFrame.
     */
    private static long parseGoawayIdentifier(ByteBuffer frame) {
        Assert.assertEquals("frame type", (byte) Constants.H3_GOAWAY,
                frame.get());
        int len = (int) decodeQuicInteger(frame);
        Assert.assertEquals("payload length", len, frame.remaining());
        long id = decodeQuicInteger(frame);
        Assert.assertEquals("payload fully consumed", 0, frame.remaining());
        return id;
    }


    private static long decodeQuicInteger(ByteBuffer buffer) {
        int first = buffer.get() & 0xFF;
        int length = 1 << (first >> 6);
        long value = first & 0x3F;
        for (int i = 1; i < length; i++) {
            value = (value << 8) | (buffer.get() & 0xFF);
        }
        return value;
    }


    @Test
    public void testLargeResponse() throws Exception {
        startHttp3Server();

        Http3Response response = get("/large");

        validateStatus(response, 200);
        byte[] body = response.getBody();
        Assert.assertEquals(256 * 1024, body.length);
        // The body is a repeating 1024 byte pattern.
        Assert.assertEquals(0, body[0] & 0xFF);
        Assert.assertEquals(1, body[1] & 0xFF);
        Assert.assertEquals(250, body[250] & 0xFF);
        Assert.assertEquals(0, body[251] & 0xFF);
        Assert.assertEquals(1, body[1024 + 1] & 0xFF);
    }


    private String[] fieldSectionHeaders(int headerCount,
            int valueLength) {
        StringBuilder value = new StringBuilder(valueLength);
        for (int i = 0; i < valueLength; i++) {
            value.append((char) ('a' + (i % 26)));
        }
        String[] headers = new String[8 + headerCount * 2];
        headers[0] = ":method";
        headers[1] = "GET";
        headers[2] = ":scheme";
        headers[3] = "https";
        headers[4] = ":authority";
        headers[5] = "127.0.0.1:" + port;
        headers[6] = ":path";
        headers[7] = "/simple";
        for (int i = 0; i < headerCount; i++) {
            headers[8 + i * 2] = "x-large-" + i;
            headers[9 + i * 2] = value.toString();
        }
        return headers;
    }


    private String[] headerCountHeaders(int headerCount) {
        String[] headers = new String[8 + headerCount * 2];
        headers[0] = ":method";
        headers[1] = "GET";
        headers[2] = ":scheme";
        headers[3] = "https";
        headers[4] = ":authority";
        headers[5] = "127.0.0.1:" + port;
        headers[6] = ":path";
        headers[7] = "/simple";
        for (int i = 0; i < headerCount; i++) {
            headers[8 + i * 2] = "x-count-" + i;
            headers[9 + i * 2] = "value";
        }
        return headers;
    }
}
