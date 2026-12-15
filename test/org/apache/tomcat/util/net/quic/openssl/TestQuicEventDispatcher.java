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
package org.apache.tomcat.util.net.quic.openssl;

import org.junit.Assert;
import org.junit.Test;

/**
 * Pins the pure {@code SSL_poll()} revents decision table of
 * {@link QuicEventDispatcher}. The classifier is load-bearing priority and
 * progress logic consumed by the QUIC poll loop (the no-progress backoff
 * depends on which events count as progress) and is testable without any
 * native library: it only inspects the revents mask.
 */
public class TestQuicEventDispatcher {

    private static void assertClassify(QuicEventDispatcher.QuicEvent expected,
            boolean progress, long revents, boolean isListener) {
        QuicEventDispatcher.QuicEvent actual = QuicEventDispatcher.classify(
                revents, isListener);
        Assert.assertEquals("revents=0x" + Long.toHexString(revents) +
                ", listener=" + isListener, expected, actual);
        Assert.assertEquals("countsAsProgress for " + expected, progress,
                actual.countsAsProgress());
    }


    @Test
    public void testSingleFlags() {
        // The poll-failure flag is handled by the caller before classify(),
        // but the pure function stays total for a caller that forgets to
        // filter it: a non-listener degrades to no-progress ERROR_OTHER, the
        // listener reports LISTENER_ERROR (also no progress).
        assertClassify(QuicEventDispatcher.QuicEvent.ERROR_OTHER, false,
                QuicPoll.SSL_POLL_EVENT_F, false);
        assertClassify(QuicEventDispatcher.QuicEvent.LISTENER_ERROR, false,
                QuicPoll.SSL_POLL_EVENT_F, true);

        // EL is a listener-only error flag; on a non-listener it is the
        // defensive no-progress fallback.
        assertClassify(QuicEventDispatcher.QuicEvent.ERROR_OTHER, false,
                QuicPoll.SSL_POLL_EVENT_EL, false);
        assertClassify(QuicEventDispatcher.QuicEvent.LISTENER_ERROR, false,
                QuicPoll.SSL_POLL_EVENT_EL, true);

        // EC/ECD report a connection close (progress) on non-listeners; any
        // error flag on the listener is LISTENER_ERROR.
        assertClassify(QuicEventDispatcher.QuicEvent.CONNECTION_CLOSE, true,
                QuicPoll.SSL_POLL_EVENT_EC, false);
        assertClassify(QuicEventDispatcher.QuicEvent.CONNECTION_CLOSE, true,
                QuicPoll.SSL_POLL_EVENT_ECD, false);
        assertClassify(QuicEventDispatcher.QuicEvent.LISTENER_ERROR, false,
                QuicPoll.SSL_POLL_EVENT_EC, true);

        // ER/EW report a stream error (progress) on non-listeners.
        assertClassify(QuicEventDispatcher.QuicEvent.STREAM_ERROR, true,
                QuicPoll.SSL_POLL_EVENT_ER, false);
        assertClassify(QuicEventDispatcher.QuicEvent.STREAM_ERROR, true,
                QuicPoll.SSL_POLL_EVENT_EW, false);
        assertClassify(QuicEventDispatcher.QuicEvent.LISTENER_ERROR, false,
                QuicPoll.SSL_POLL_EVENT_ER, true);

        // Readable/writable: the listener has no special handling outside the
        // error bucket.
        assertClassify(QuicEventDispatcher.QuicEvent.READABLE, true,
                QuicPoll.SSL_POLL_EVENT_R, false);
        assertClassify(QuicEventDispatcher.QuicEvent.READABLE, true,
                QuicPoll.SSL_POLL_EVENT_R, true);
        assertClassify(QuicEventDispatcher.QuicEvent.WRITABLE, true,
                QuicPoll.SSL_POLL_EVENT_W, false);
        assertClassify(QuicEventDispatcher.QuicEvent.WRITABLE, true,
                QuicPoll.SSL_POLL_EVENT_W, true);

        // Incoming/outgoing stream and connection flags.
        assertClassify(QuicEventDispatcher.QuicEvent.INCOMING_CONNECTION, true,
                QuicPoll.SSL_POLL_EVENT_IC, false);
        assertClassify(QuicEventDispatcher.QuicEvent.INCOMING_STREAM, true,
                QuicPoll.SSL_POLL_EVENT_ISB, false);
        assertClassify(QuicEventDispatcher.QuicEvent.INCOMING_STREAM, true,
                QuicPoll.SSL_POLL_EVENT_ISU, true);
        assertClassify(QuicEventDispatcher.QuicEvent.OUTGOING_STREAM, true,
                QuicPoll.SSL_POLL_EVENT_OSB, false);
        assertClassify(QuicEventDispatcher.QuicEvent.OUTGOING_STREAM, true,
                QuicPoll.SSL_POLL_EVENT_OSU, true);
    }


    @Test
    public void testPriorityOrder() {
        // ERROR beats IN and OUT: EC is claimed before ER in the error bucket.
        assertClassify(QuicEventDispatcher.QuicEvent.CONNECTION_CLOSE, true,
                QuicPoll.SSL_POLL_EVENT_EC | QuicPoll.SSL_POLL_EVENT_ER, false);
        assertClassify(QuicEventDispatcher.QuicEvent.STREAM_ERROR, true,
                QuicPoll.SSL_POLL_EVENT_ER | QuicPoll.SSL_POLL_EVENT_IC, false);
        // A listener error flag wins over an incoming flag.
        assertClassify(QuicEventDispatcher.QuicEvent.LISTENER_ERROR, false,
                QuicPoll.SSL_POLL_EVENT_EL | QuicPoll.SSL_POLL_EVENT_IC, true);
        assertClassify(QuicEventDispatcher.QuicEvent.ERROR_OTHER, false,
                QuicPoll.SSL_POLL_EVENT_EL | QuicPoll.SSL_POLL_EVENT_IC, false);

        // IN beats OUT and the IN sub-flags keep their order: IS before R.
        assertClassify(QuicEventDispatcher.QuicEvent.INCOMING_STREAM, true,
                QuicPoll.SSL_POLL_EVENT_ISB | QuicPoll.SSL_POLL_EVENT_R, false);

        // OUT sub-flags keep their order: OS before W.
        assertClassify(QuicEventDispatcher.QuicEvent.OUTGOING_STREAM, true,
                QuicPoll.SSL_POLL_EVENT_OSB | QuicPoll.SSL_POLL_EVENT_W, false);
        assertClassify(QuicEventDispatcher.QuicEvent.OUTGOING_STREAM, true,
                QuicPoll.SSL_POLL_EVENT_OSU | QuicPoll.SSL_POLL_EVENT_W, true);

        // OUT only: W wins when no outgoing-stream flag is set.
        assertClassify(QuicEventDispatcher.QuicEvent.WRITABLE, true,
                QuicPoll.SSL_POLL_EVENT_W, false);
    }


    @Test
    public void testNoServiceableFlags() {
        assertClassify(QuicEventDispatcher.QuicEvent.NONE, false, 0L, false);
        assertClassify(QuicEventDispatcher.QuicEvent.NONE, false, 0L, true);
        // An unknown high bit alone is no serviceable bucket.
        assertClassify(QuicEventDispatcher.QuicEvent.NONE, false,
                1L << 40, false);
        // An unknown high bit does not disturb a known IN flag.
        assertClassify(QuicEventDispatcher.QuicEvent.READABLE, true,
                (1L << 40) | QuicPoll.SSL_POLL_EVENT_R, false);
    }
}
