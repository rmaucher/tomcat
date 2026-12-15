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

import java.nio.charset.StandardCharsets;

import org.junit.Assert;
import org.junit.Test;

/**
 * Tests for the ngtcp2 receive-path buffering. ngtcp2 invokes the
 * {@code recv_stream_data} callback once per in-order STREAM frame, so
 * contiguous payloads must be coalesced into a single chunk: otherwise a peer
 * can amplify the byte-based flow-control window into an unbounded number of
 * Java heap objects by framing its window as tiny STREAM frames.
 */
public class TestNgtcp2ReadBuffering {

    @Test
    public void testContiguousFramesCoalesceIntoOneChunk() {
        Ngtcp2Bindings.StreamState ss = new Ngtcp2Bindings.StreamState(4);
        int frames = 10000;
        byte[] one = new byte[1];
        for (int i = 0; i < frames; i++) {
            one[0] = (byte) i;
            Ngtcp2Bindings.bufferReadData(ss, i, one.clone(),
                    i == frames - 1);
        }
        Assert.assertEquals("contiguous frames must coalesce into one chunk",
                1, ss.reads.size());
        Ngtcp2Bindings.ReadChunk chunk = ss.reads.peekFirst();
        Assert.assertEquals(frames, chunk.length);
        Assert.assertEquals(frames, ss.readsEndOffset);
        Assert.assertTrue("FIN must be retained", chunk.fin);
        Assert.assertTrue(ss.finReceived);
        for (int i = 0; i < frames; i++) {
            Assert.assertEquals((byte) i, chunk.data[i]);
        }
    }


    @Test
    public void testCoalescingPreservesPartiallyConsumedData() {
        Ngtcp2Bindings.StreamState ss = new Ngtcp2Bindings.StreamState(8);
        Ngtcp2Bindings.bufferReadData(ss, 0, bytes("abc"), false);
        Ngtcp2Bindings.ReadChunk chunk = ss.reads.peekFirst();
        // Simulate the reader consuming "ab".
        chunk.off = 2;
        Ngtcp2Bindings.bufferReadData(ss, 3, bytes("def"), false);
        Assert.assertEquals(1, ss.reads.size());
        Assert.assertSame(chunk, ss.reads.peekFirst());
        Assert.assertEquals(6, chunk.length);
        byte[] remaining = new byte[chunk.length - chunk.off];
        System.arraycopy(chunk.data, chunk.off, remaining, 0, remaining.length);
        Assert.assertEquals("cdef",
                new String(remaining, StandardCharsets.US_ASCII));
    }


    @Test
    public void testNonContiguousFrameStaysSeparate() {
        Ngtcp2Bindings.StreamState ss = new Ngtcp2Bindings.StreamState(12);
        Ngtcp2Bindings.bufferReadData(ss, 0, bytes("abc"), false);
        Ngtcp2Bindings.bufferReadData(ss, 6, bytes("ghi"), false);
        Assert.assertEquals("a non-contiguous frame must not be merged",
                2, ss.reads.size());
        Assert.assertEquals(9, ss.readsEndOffset);
    }


    @Test
    public void testFinOnlyFrameKeepsFinMarker() {
        Ngtcp2Bindings.StreamState ss = new Ngtcp2Bindings.StreamState(16);
        Ngtcp2Bindings.bufferReadData(ss, 0, bytes("abc"), false);
        Ngtcp2Bindings.bufferReadData(ss, 3, new byte[0], true);
        Assert.assertEquals(2, ss.reads.size());
        Ngtcp2Bindings.ReadChunk finChunk = ss.reads.peekLast();
        Assert.assertEquals(0, finChunk.length);
        Assert.assertTrue(finChunk.fin);
        Assert.assertTrue(ss.finReceived);
        Assert.assertEquals(3, ss.readsEndOffset);
    }


    @Test
    public void testGrowthIsGeometric() {
        Ngtcp2Bindings.StreamState ss = new Ngtcp2Bindings.StreamState(20);
        int frames = 10000;
        for (int i = 0; i < frames; i++) {
            Ngtcp2Bindings.bufferReadData(ss, i, new byte[] { (byte) i }, false);
        }
        Ngtcp2Bindings.ReadChunk chunk = ss.reads.peekFirst();
        Assert.assertEquals(1, ss.reads.size());
        Assert.assertEquals(frames, chunk.length);
        // Geometric growth must keep the backing array within 2x the payload.
        Assert.assertTrue(chunk.data.length >= chunk.length);
        Assert.assertTrue(chunk.data.length <= 2 * chunk.length);
    }


    /**
     * A coalesced receive chunk must not accumulate the whole stream transfer.
     * The read path advances {@code off} but never removed the consumed prefix,
     * so before the compaction fix a contiguous multi-window transfer grew the
     * chunk backing array in lockstep with the bytes transferred instead of
     * staying within the advertised flow-control window. That defeated the
     * documented window-based heap bound and, past ~2 GiB, wrapped the int
     * length arithmetic.
     */
    @Test
    public void testConsumedPrefixIsCompactedDuringLongTransfer() {
        Ngtcp2Bindings.StreamState ss = new Ngtcp2Bindings.StreamState(28);
        int window = 1024 * 1024;
        int readSize = 16 * 1024;
        int frameSize = 16 * 1024;
        long total = 8L * window;
        long offset = 0;
        long read = 0;
        int peak = 0;
        byte[] frame = new byte[frameSize];
        while (read < total) {
            // Keep the peer's flow-control window full.
            while (offset - read < window) {
                Ngtcp2Bindings.bufferReadData(ss, offset, frame.clone(), false);
                offset += frameSize;
            }
            Ngtcp2Bindings.ReadChunk chunk = ss.reads.peekFirst();
            int n = Math.min(chunk.length - chunk.off, readSize);
            Assert.assertTrue("the window must leave readable data", n > 0);
            chunk.off += n;
            read += n;
            if (chunk.off >= chunk.length) {
                ss.reads.pollFirst();
            } else {
                chunk.compact();
            }
            Ngtcp2Bindings.ReadChunk live = ss.reads.peekFirst();
            if (live != null) {
                peak = Math.max(peak, live.data.length);
            }
        }
        Assert.assertEquals("a contiguous transfer must stay in one chunk",
                1, ss.reads.size());
        Assert.assertTrue("Backing array must stay bounded by a small multiple of the window, peak was "
                + peak, peak <= 3 * window);
        Assert.assertEquals(offset, ss.readsEndOffset);
    }


    /**
     * The receive data buffers must hold a maximum UDP GRO coalesced read.
     * The kernel coalesces up to {@code GRO_MAX_SIZE} (8 * 65535) bytes, and
     * {@code recvmsg()} without MSG_TRUNC returns the truncated length, so a
     * smaller buffer would silently corrupt the trailing segment of the GRO
     * split. This pins the sizing contract used by the endpoint's receive
     * passes.
     */
    @Test
    public void testGroReceiveBufferSizing() {
        // Linux GRO_MAX_SIZE is (8 * 65535u): the cap that prevents overflow
        // in the kernel's GRO aggregation.
        int kernelGroMaxSize = 8 * 65535;
        Assert.assertTrue("A maximum GRO coalesced read must fit the GRO receive buffer",
                Ngtcp2Endpoint.receiveBufferSize(true) >= kernelGroMaxSize);
        Assert.assertEquals(kernelGroMaxSize, Ngtcp2Endpoint.receiveBufferSize(true));
        // Without GRO a single maximum UDP datagram (65535 payload bytes) is
        // the largest read that can arrive.
        Assert.assertTrue("A maximum UDP datagram must fit the non-GRO receive buffer",
                Ngtcp2Endpoint.receiveBufferSize(false) >= 65535);
        Assert.assertEquals(65536, Ngtcp2Endpoint.receiveBufferSize(false));
    }


    private static byte[] bytes(String value) {
        return value.getBytes(StandardCharsets.US_ASCII);
    }
}