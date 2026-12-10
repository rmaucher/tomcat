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
package org.apache.tomcat.util.net.quic.openssl;

import org.junit.Assert;
import org.junit.Test;

/**
 * Decision-table regression test for {@link QuicEventDispatcher#classify(long,
 * boolean)}. The class is pure Java and the event masks are compile-time
 * constants, so no native QUIC library is required to run this test.
 */
public class TestQuicEventDispatcher {

    private static final long F = QuicPoll.SSL_POLL_EVENT_F;
    private static final long EL = QuicPoll.SSL_POLL_EVENT_EL;
    private static final long EC = QuicPoll.SSL_POLL_EVENT_EC;
    private static final long ECD = QuicPoll.SSL_POLL_EVENT_ECD;
    private static final long ER = QuicPoll.SSL_POLL_EVENT_ER;
    private static final long EW = QuicPoll.SSL_POLL_EVENT_EW;
    private static final long IC = QuicPoll.SSL_POLL_EVENT_IC;
    private static final long ISB = QuicPoll.SSL_POLL_EVENT_ISB;
    private static final long ISU = QuicPoll.SSL_POLL_EVENT_ISU;
    private static final long R = QuicPoll.SSL_POLL_EVENT_R;
    private static final long OSB = QuicPoll.SSL_POLL_EVENT_OSB;
    private static final long W = QuicPoll.SSL_POLL_EVENT_W;


    @Test
    public void testErrorBucketPriority() {
        // Any error bit on the listener is LISTENER_ERROR.
        Assert.assertEquals(QuicEventDispatcher.QuicEvent.LISTENER_ERROR,
                QuicEventDispatcher.classify(F | EC | ER, true));
        Assert.assertEquals(QuicEventDispatcher.QuicEvent.LISTENER_ERROR,
                QuicEventDispatcher.classify(EL, true));
        // A live connection close wins over a stream error.
        Assert.assertEquals(QuicEventDispatcher.QuicEvent.CONNECTION_CLOSE,
                QuicEventDispatcher.classify(ECD | ER, false));
        Assert.assertEquals(QuicEventDispatcher.QuicEvent.CONNECTION_CLOSE,
                QuicEventDispatcher.classify(EC, false));
        Assert.assertEquals(QuicEventDispatcher.QuicEvent.STREAM_ERROR,
                QuicEventDispatcher.classify(ER | EW, false));
        Assert.assertEquals(QuicEventDispatcher.QuicEvent.STREAM_ERROR,
                QuicEventDispatcher.classify(EW, false));
        // A non-listener error bucket no specific handler claims.
        Assert.assertEquals(QuicEventDispatcher.QuicEvent.ERROR_OTHER,
                QuicEventDispatcher.classify(F | EL, false));
    }


    @Test
    public void testIncomingBucketPriority() {
        Assert.assertEquals(QuicEventDispatcher.QuicEvent.INCOMING_CONNECTION,
                QuicEventDispatcher.classify(IC | ISB | R, false));
        Assert.assertEquals(QuicEventDispatcher.QuicEvent.INCOMING_STREAM,
                QuicEventDispatcher.classify(ISB | R, false));
        Assert.assertEquals(QuicEventDispatcher.QuicEvent.INCOMING_STREAM,
                QuicEventDispatcher.classify(ISU, false));
        Assert.assertEquals(QuicEventDispatcher.QuicEvent.READABLE,
                QuicEventDispatcher.classify(R, false));
    }


    @Test
    public void testOutgoingBucketPriority() {
        Assert.assertEquals(QuicEventDispatcher.QuicEvent.OUTGOING_STREAM,
                QuicEventDispatcher.classify(OSB | W, false));
        Assert.assertEquals(QuicEventDispatcher.QuicEvent.WRITABLE,
                QuicEventDispatcher.classify(W, false));
        // The IN bucket is serviced before the OUT bucket.
        Assert.assertEquals(QuicEventDispatcher.QuicEvent.READABLE,
                QuicEventDispatcher.classify(R | W, false));
    }


    @Test
    public void testNoServiceableEvent() {
        Assert.assertEquals(QuicEventDispatcher.QuicEvent.NONE,
                QuicEventDispatcher.classify(0, false));
        Assert.assertEquals(QuicEventDispatcher.QuicEvent.NONE,
                QuicEventDispatcher.classify(0, true));
        // A bit no bucket claims must not be mistaken for a serviceable event.
        Assert.assertEquals(QuicEventDispatcher.QuicEvent.NONE,
                QuicEventDispatcher.classify(1L << 62, false));
    }


    @Test
    public void testProgressClassification() {
        // Rejected / no-op events must not count as progress, otherwise a
        // persistent level-triggered flag keeps the poll loop spinning.
        Assert.assertFalse(QuicEventDispatcher.QuicEvent.ERROR_OTHER.countsAsProgress());
        Assert.assertFalse(QuicEventDispatcher.QuicEvent.LISTENER_ERROR.countsAsProgress());
        Assert.assertFalse(QuicEventDispatcher.QuicEvent.NONE.countsAsProgress());
        Assert.assertTrue(QuicEventDispatcher.QuicEvent.CONNECTION_CLOSE.countsAsProgress());
        Assert.assertTrue(QuicEventDispatcher.QuicEvent.STREAM_ERROR.countsAsProgress());
        Assert.assertTrue(QuicEventDispatcher.QuicEvent.INCOMING_CONNECTION.countsAsProgress());
        Assert.assertTrue(QuicEventDispatcher.QuicEvent.INCOMING_STREAM.countsAsProgress());
        Assert.assertTrue(QuicEventDispatcher.QuicEvent.READABLE.countsAsProgress());
        Assert.assertTrue(QuicEventDispatcher.QuicEvent.OUTGOING_STREAM.countsAsProgress());
        Assert.assertTrue(QuicEventDispatcher.QuicEvent.WRITABLE.countsAsProgress());
    }
}
