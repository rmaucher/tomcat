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

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import org.junit.Assert;
import org.junit.Test;

/**
 * Unit tests for the closed-mailbox submission contract of
 * {@link QuicNativeMailbox}: a submission that observes the mailbox closed
 * must be rejected without taking {@code submitLock}, because
 * {@link QuicNativeMailbox#close()} holds that lock across the discard
 * listeners, and those listeners may re-enter native-access sections which
 * queue deferred work (the submitLock -&gt; native-access lock ordering that
 * would otherwise be inverted).
 */
public class TestQuicNativeMailbox {

    private static final long TIMEOUT_MS = 5000;


    @Test
    public void testSubmitPollTaskRejectedAfterCloseWithoutBlockingOnDiscard()
            throws Exception {
        QuicNativeMailbox mailbox = new QuicNativeMailbox(s -> {
            // No confinement assertion in the unit test.
        });
        CountDownLatch discardEntered = new CountDownLatch(1);
        CountDownLatch releaseDiscard = new CountDownLatch(1);
        AtomicBoolean discarded = new AtomicBoolean();

        Assert.assertTrue(mailbox.submitPollTask(new BlockingDiscardTask(
                discardEntered, releaseDiscard, discarded)));

        Thread closer = new Thread(() -> mailbox.close(), "mailbox-closer");
        closer.start();
        // close() now holds submitLock and is blocked inside onDiscard().
        Assert.assertTrue("discard listener was not invoked",
                discardEntered.await(TIMEOUT_MS, TimeUnit.MILLISECONDS));

        // The fix: a closed mailbox rejects the submission via the volatile
        // fast path instead of blocking on submitLock held by close(). Run the
        // submission on a separate thread so a regression shows up as a
        // timeout instead of a hung test.
        AtomicBoolean accepted = new AtomicBoolean(true);
        CountDownLatch submitted = new CountDownLatch(1);
        Thread submitter = new Thread(() -> {
            accepted.set(mailbox.submitPollTask(() -> {
                // Never expected to run.
            }));
            submitted.countDown();
        }, "mailbox-submitter");
        submitter.start();
        Assert.assertTrue(
                "submitPollTask() blocked on submitLock while the mailbox discard listener was running",
                submitted.await(TIMEOUT_MS, TimeUnit.MILLISECONDS));
        Assert.assertFalse("submitPollTask() must reject a closed mailbox", accepted.get());

        releaseDiscard.countDown();
        closer.join(TIMEOUT_MS);
        submitter.join(TIMEOUT_MS);
        Assert.assertFalse("closer thread did not terminate", closer.isAlive());
        Assert.assertFalse("submitter thread did not terminate", submitter.isAlive());
        Assert.assertTrue("discard listener must be notified", discarded.get());
    }


    @Test
    public void testAddDeferredWhileOpenRejectedAfterClose() {
        QuicNativeMailbox mailbox = new QuicNativeMailbox(s -> {
            // No confinement assertion in the unit test.
        });
        AtomicBoolean ran = new AtomicBoolean();
        Assert.assertTrue(mailbox.addDeferredWhileOpen(() -> ran.set(true)));
        Assert.assertTrue(ran.get());

        mailbox.close();
        ran.set(false);
        Assert.assertFalse(mailbox.addDeferredWhileOpen(() -> ran.set(true)));
        Assert.assertFalse("insertion must not run for a closed mailbox", ran.get());
    }


    @Test
    public void testSubmitPollTaskRejectedAfterClose() {
        QuicNativeMailbox mailbox = new QuicNativeMailbox(s -> {
            // No confinement assertion in the unit test.
        });
        AtomicBoolean discarded = new AtomicBoolean();
        Assert.assertTrue(mailbox.submitPollTask(new DiscardTask(discarded)));
        mailbox.close();
        Assert.assertTrue("queued discard listener must be notified", discarded.get());
        Assert.assertFalse(mailbox.submitPollTask(() -> {
            // Never expected to run.
        }));
    }


    private static class DiscardTask implements Runnable, QuicNativeMailbox.DiscardListener {

        private final AtomicBoolean discarded;

        DiscardTask(AtomicBoolean discarded) {
            this.discarded = discarded;
        }

        @Override
        public void run() {
            // The task body is not expected to run in these tests.
        }

        @Override
        public void onDiscard() {
            discarded.set(true);
        }
    }


    private static class BlockingDiscardTask extends DiscardTask {

        private final CountDownLatch entered;
        private final CountDownLatch release;

        BlockingDiscardTask(CountDownLatch entered, CountDownLatch release,
                AtomicBoolean discarded) {
            super(discarded);
            this.entered = entered;
            this.release = release;
        }

        @Override
        public void onDiscard() {
            entered.countDown();
            try {
                release.await(TIMEOUT_MS, TimeUnit.MILLISECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            super.onDiscard();
        }
    }
}
