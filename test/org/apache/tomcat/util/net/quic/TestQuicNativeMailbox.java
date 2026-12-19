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

import java.lang.reflect.Field;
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
    public void testOpenDiscardsWithClosedState() {
        final QuicNativeMailbox[] mailboxRef = new QuicNativeMailbox[1];
        AtomicBoolean resubmitted = new AtomicBoolean(true);
        AtomicBoolean discarded = new AtomicBoolean();
        QuicNativeMailbox mailbox = new QuicNativeMailbox(s -> {
            // No confinement assertion in the unit test.
        });
        mailboxRef[0] = mailbox;
        Assert.assertTrue(mailbox.submitPollTask(new ResubmittingDiscardTask(
                mailboxRef, discarded, resubmitted)));
        mailbox.open();
        Assert.assertTrue("Open discard listener must be notified",
                discarded.get());
        Assert.assertFalse("Submission during open discard must be rejected "
                + "while the mailbox is discarding", resubmitted.get());
        Assert.assertFalse("Rejected task must not remain queued",
                mailbox.drainPollTasks());
    }


    @Test
    public void testDiscardDrainsQueueWhenConfinementCheckThrows() {
        AtomicBoolean throwCheck = new AtomicBoolean(true);
        AtomicBoolean discarded = new AtomicBoolean();
        QuicNativeMailbox mailbox = new QuicNativeMailbox(s -> {
            if (throwCheck.get()) {
                throw new AssertionError("confinement failure");
            }
        });

        Assert.assertTrue(mailbox.submitPollTask(new DiscardTask(discarded)));
        try {
            mailbox.close();
            Assert.fail("Expected confinement failure from close()");
        } catch (AssertionError expected) {
            // Expected
        }
        Assert.assertFalse("onDiscard must not run on an unpermitted thread",
                discarded.get());
        throwCheck.set(false);
        Assert.assertFalse("close() must drain the queue despite confinement "
                + "failure", mailbox.drainPollTasks());

        mailbox.open();
        Assert.assertTrue(mailbox.submitPollTask(new DiscardTask(discarded)));
        throwCheck.set(true);
        try {
            mailbox.open();
            Assert.fail("Expected confinement failure from open()");
        } catch (AssertionError expected) {
            // Expected
        }
        Assert.assertFalse("onDiscard must not run on an unpermitted thread",
                discarded.get());
        throwCheck.set(false);
        Assert.assertFalse("open() must drain the queue despite confinement "
                + "failure", mailbox.drainPollTasks());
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


    @Test
    public void testSubmissionFromBeforeCloseOpenIsRejected() throws Exception {
        assertCloseOpenSubmissionRejected(false);
    }


    @Test
    public void testDeferredFromBeforeCloseOpenIsRejected() throws Exception {
        assertCloseOpenSubmissionRejected(true);
    }


    private static void assertCloseOpenSubmissionRejected(boolean deferred)
            throws Exception {
        TestMailbox mailbox = new TestMailbox();
        Field lockField = QuicNativeMailbox.class.getDeclaredField("submitLock");
        lockField.setAccessible(true);
        Object submitLock = lockField.get(mailbox);
        AtomicBoolean accepted = new AtomicBoolean();
        AtomicBoolean ran = new AtomicBoolean();
        Thread submitter = new Thread(() -> {
            if (deferred) {
                accepted.set(mailbox.addDeferred(() -> ran.set(true)));
            } else {
                accepted.set(mailbox.submitPollTask(() -> ran.set(true)));
            }
        }, "mailbox-close-open-submitter");
        submitter.setDaemon(true);
        try {
            synchronized (submitLock) {
                submitter.start();
                long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(TIMEOUT_MS);
                while (submitter.getState() != Thread.State.BLOCKED &&
                        System.nanoTime() < deadline) {
                    Thread.sleep(1L);
                }
                Assert.assertEquals("Submitter did not reach submitLock",
                        Thread.State.BLOCKED, submitter.getState());
                // Reentrant lifecycle calls force close()->open() to complete
                // while the submission is parked before its in-lock check.
                mailbox.close();
                mailbox.open();
            }
            submitter.join(TIMEOUT_MS);
            Assert.assertFalse("Submitter did not finish", submitter.isAlive());
            Assert.assertFalse("A pre-close submission must not survive reopen",
                    accepted.get());
            Assert.assertFalse("A rejected task must not remain queued",
                    mailbox.drainPollTasks());
            Assert.assertFalse("A rejected task must not execute", ran.get());
        } finally {
            if (submitter.isAlive()) {
                submitter.interrupt();
            }
            mailbox.close();
        }
    }


    private static final class TestMailbox extends QuicNativeMailbox {
        TestMailbox() {
            super(s -> {
                // No confinement assertion in this unit test.
            });
        }

        boolean addDeferred(Runnable insertion) {
            return addDeferredWhileOpen(insertion);
        }
    }


    private static class ResubmittingDiscardTask implements Runnable,
            QuicNativeMailbox.DiscardListener {

        private final QuicNativeMailbox[] mailboxRef;
        private final AtomicBoolean discarded;
        private final AtomicBoolean resubmitted;

        ResubmittingDiscardTask(QuicNativeMailbox[] mailboxRef,
                AtomicBoolean discarded, AtomicBoolean resubmitted) {
            this.mailboxRef = mailboxRef;
            this.discarded = discarded;
            this.resubmitted = resubmitted;
        }

        @Override
        public void run() {
            // Not expected to run.
        }

        @Override
        public void onDiscard() {
            discarded.set(true);
            resubmitted.set(mailboxRef[0].submitPollTask(() -> {
                // Not expected to run.
            }));
        }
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
