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
package org.apache.tomcat.util.net.quic;

import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.function.Consumer;

import org.apache.juli.logging.Log;
import org.apache.juli.logging.LogFactory;
import org.apache.tomcat.util.ExceptionUtils;
import org.apache.tomcat.util.res.StringManager;

/**
 * Single owner of the work queue that crosses an endpoint's poll-thread
 * confinement boundary. QUIC connections are not thread-safe for concurrent
 * access, so every native operation runs on the poll thread; other threads
 * hand work to it through this queue:
 * <ul>
 * <li>{@code pollTasks}: generic tasks (worker native hops and claim-waiter
 * retry submissions, which are re-submitted by release paths and never by a
 * running task itself - see the per-endpoint starvation notes) drained on
 * every poll iteration and during shutdown.</li>
 * </ul>
 * <p>
 * The OpenSSL endpoint extends this class with its transport-specific
 * deferred stream-drain and Cleaner stream/connection-free queues
 * ({@code org.apache.tomcat.util.net.quic.openssl.QuicNativeMailbox}); the
 * ngtcp2 endpoint uses this base class directly, and the quiche transport
 * uses it too (quiche streams carry no native handle; the final
 * {@code quiche_conn} free is performed by the connection wrapper's
 * Cleaner).
 * <p>
 * The drain performs native work and must run on the poll thread, or on any
 * single thread while the poll loop has stopped; a confinement check is applied
 * to each drain so a future mis-threading is caught under {@code -ea}.
 */
public class QuicNativeMailbox {

    private static final Log log = LogFactory.getLog(QuicNativeMailbox.class);
    private static final StringManager sm =
            StringManager.getManager(QuicNativeMailbox.class);

    private final ConcurrentLinkedQueue<Runnable> pollTasks =
            new ConcurrentLinkedQueue<>();

    /**
     * Set by {@link #close()} when the endpoint has finished stopping: tasks
     * submitted afterwards target connections that may already be freed, so
     * they are dropped instead of queued (they would otherwise linger in this
     * queue - it is reused across endpoint stop/start cycles - and run
     * against the freed connections on the next start).
     */
    private volatile boolean closed;

    /**
     * Guards the check-vs-act of {@link #submitPollTask} against
     * {@link #close()}: without it, a submission that checked {@code closed}
     * as {@code false} could add its task after the close's discard ran,
     * stranding the task (and anything it references) in the queue until the
     * next {@link #open()}. With the lock, a submission either completes
     * before the close (its task is then covered by the close's discard) or
     * observes {@code closed} and is rejected - nothing is ever stranded.
     */
    private final Object submitLock = new Object();

    /**
     * A queued task that holds a resource (for example an active-handler
     * reference that must be balanced) which is not released by the garbage
     * collector. {@link #discardPollTasks()} invokes {@link #onDiscard()} for
     * such a task instead of dropping it silently, so a task discarded by
     * {@link #close()} or {@link #open()} cannot leave its reference elevated
     * forever.
     */
    public interface DiscardListener {

        /**
         * Releases whatever the discarded task owns. Called at most once per
         * discarded queue entry, on the thread performing the discard. The
         * same task object may be queued more than once (claim-waiter
         * retries), so an implementation that owns a reference must make this
         * method idempotent: a discarded entry may belong to a task object
         * whose earlier copy already ran.
         */
        void onDiscard();
    }

    /**
     * Applied at the start of every drain with the operation name; asserts
     * the poll-thread (or stopped-poll-thread) confinement invariant. Used
     * by the drains of subclasses too.
     */
    protected final Consumer<String> confinementCheck;

    /**
     * Wakes the poll thread after work is queued. May be {@code null} until
     * the endpoint has created its wake primitive; a queued task without a
     * kick is still executed on the next timed poll-loop iteration.
     */
    private volatile Runnable waker;

    /**
     * Optional handler for a task failure. When set, the handler owns the
     * logging and may rethrow a fatal binding failure; when {@code null}, the
     * mailbox logs and continues.
     */
    private final Consumer<Throwable> taskFailureHandler;


    /**
     * Creates the mailbox.
     *
     * @param confinementCheck applied at the start of every drain with the
     *                         operation name; asserts the poll-thread
     *                         (or stopped-poll-thread) confinement invariant
     */
    public QuicNativeMailbox(Consumer<String> confinementCheck) {
        this(confinementCheck, null);
    }


    /**
     * Creates the mailbox with a task-failure handler.
     *
     * @param confinementCheck  applied at the start of every drain with the
     *                          operation name; asserts the poll-thread
     *                          (or stopped-poll-thread) confinement invariant
     * @param taskFailureHandler handles a task failure instead of the default
     *                          log-and-continue behaviour; may be {@code null}
     */
    public QuicNativeMailbox(Consumer<String> confinementCheck,
            Consumer<Throwable> taskFailureHandler) {
        this.confinementCheck = java.util.Objects.requireNonNull(
                confinementCheck, "confinementCheck");
        this.taskFailureHandler = taskFailureHandler;
    }


    /**
     * Sets the callback used to wake the poll thread when work is queued
     * from another thread.
     *
     * @param waker The wake callback, or {@code null}
     */
    public void setWaker(Runnable waker) {
        this.waker = waker;
    }


    /**
     * Runs a subclass-owned deferred-queue insertion while the mailbox is
     * open, with the same close/open exclusion as
     * {@link #submitPollTask(Runnable)}. This lets a subclass reject an
     * enqueue that would otherwise land in its queue after {@link #close()}
     * already drained it: such an entry would be stranded until the mailbox is
     * reopened or closed again. The insertion itself must be a fast,
     * non-blocking queue add.
     *
     * @param insertion The queue insertion to run while the mailbox is open
     *
     * @return {@code true} if the mailbox was open and the insertion ran;
     *         {@code false} if it was dropped because the mailbox is closed
     */
    protected boolean addDeferredWhileOpen(Runnable insertion) {
        synchronized (submitLock) {
            if (closed) {
                return false;
            }
            insertion.run();
            return true;
        }
    }


    /**
     * Queues a task to run on the poll thread. The task must be a single fast
     * operation (one native call or one bookkeeping mutation) and must never
     * block, since drains run single-threaded on the poll thread (or, after
     * the poll loop has stopped, on the one thread the endpoint's confinement
     * policy permits - see the class documentation).
     * <p>
     * Every submission kicks the endpoint's wake primitive so a task queued
     * while the poll thread waits in {@code poll(2)} is executed on the next
     * iteration instead of after the remaining wait timeout. The eventfd
     * counter is drained by the poll loop at the top of each iteration before
     * this queue, so a submission racing the drain cannot be lost: either the
     * drain takes the task or the kick still wakes the wait.
     *
     * @param task The task to run on the poll thread
     *
     * <p>
     * The waker may run after a concurrent {@link #close()} has released the
     * native wake primitive (the closed check and the queue add are atomic,
     * but the kick deliberately runs outside the lock). Waker implementations
     * must therefore tolerate a kick after close (the bundled wakeups
     * double-check their own closed flag under the close monitor).
     *
     * @return {@code true} if the task was queued (even if the optional wake
     *         failed with a non-fatal error; the poll loop's next timed
     *         iteration still runs it), {@code false} if it was dropped
     *         because the mailbox is closed (endpoint stopped). A
     *         {@code VirtualMachineError} raised by the waker is rethrown
     *         after the task has been queued.
     *
     * @throws NullPointerException if the task is {@code null}
     */
    public boolean submitPollTask(Runnable task) {
        if (task == null) {
            throw new NullPointerException("task");
        }
        // The closed check and the add are atomic against close() (see
        // submitLock): the waker callback runs outside the lock so a slow
        // kick never serializes submissions.
        synchronized (submitLock) {
            if (closed) {
                return false;
            }
            pollTasks.add(task);
        }
        Runnable w = waker;
        if (w != null) {
            try {
                w.run();
            } catch (Throwable t) {
                // The task is already queued; it will run on the poll loop's
                // next iteration (a wake failure only delays it until the
                // current timed wait expires). Propagating the exception
                // would make the caller believe the task was not accepted and
                // release accounting that the queued task still owns.
                ExceptionUtils.handleThrowable(t);
                log.warn(sm.getString("mailbox.wakerError"), t);
            }
        }
        return true;
    }


    /**
     * Closes the mailbox at the end of the endpoint stop: queued tasks are
     * discarded (their target connections are freed by the stop path) and
     * later submissions are rejected until {@link #open()}.
     *
     * @throws Error if a discard listener or the task failure handler rethrows
     *         a fatal failure; the queue has already been fully drained and
     *         the mailbox remains closed
     */
    public void close() {
        // Keep the discard and the closed=true write atomic against both
        // submitPollTask() and open(): otherwise a concurrent open() could
        // re-open the mailbox between this method releasing submitLock and
        // its discard running, letting a worker have a task accepted and then
        // silently discarded without onDiscard() notification.
        synchronized (submitLock) {
            closed = true;
            discardPollTasks();
        }
    }


    /**
     * Re-opens the mailbox for a new endpoint start, discarding anything a
     * racing stop-path submission may have left behind.
     *
     * @throws Error if a discard listener or the task failure handler rethrows
     *         a fatal failure; the queue has already been fully drained and
     *         the mailbox is left open
     */
    public void open() {
        // Keep the discard and the reopen atomic against submitPollTask();
        // otherwise a worker that checks closed between the discard and the
        // closed=false write sees "closed" and has its task rejected even
        // though the mailbox is about to be usable again. discardPollTasks()
        // must still run while closed is true so onDiscard notifications also
        // cannot resubmit during the discard.
        synchronized (submitLock) {
            try {
                discardPollTasks();
            } finally {
                // discardPollTasks() drains the whole queue before rethrowing
                // the first failure, so the mailbox must be open afterwards
                // even when that failure propagates: a failed reopen must not
                // leave the mailbox permanently closed.
                closed = false;
            }
        }
    }


    /**
     * Drops all queued poll tasks without running them. A task implementing
     * {@link DiscardListener} is notified so the references it holds are
     * balanced even though its body never runs.
     * <p>
     * Must be called while holding {@link #submitLock} (as {@link #close()} and
     * {@link #open()} do), so a concurrent submission cannot add a task that
     * this drain has already passed; the discard and the closed-state change
     * must also be atomic with respect to {@code submitPollTask()}.
     */
    private void discardPollTasks() {
        // The onDiscard() callbacks perform native work (connection/stream
        // frees), so this drain must respect the same confinement invariant as
        // drainPollTasks(). All current close()/open() callers satisfy it
        // (the poll thread is stopped).
        confinementCheck.accept("discardPollTasks");
        Runnable task;
        // A failure handler (or ExceptionUtils.handleThrowable() for a VM
        // error) may rethrow. Do not abort the remaining discards: remember
        // the first rethrown failure and rethrow it once the queue has been
        // drained, so close()/open() cannot leave tasks stranded.
        Throwable rethrown = null;
        while ((task = pollTasks.poll()) != null) {
            if (task instanceof DiscardListener) {
                try {
                    ((DiscardListener) task).onDiscard();
                } catch (Throwable t) {
                    if (taskFailureHandler != null) {
                        try {
                            taskFailureHandler.accept(t);
                        } catch (Throwable handlerFailure) {
                            if (rethrown == null ||
                                    (!(rethrown instanceof Error) &&
                                    handlerFailure instanceof Error)) {
                                rethrown = handlerFailure;
                            }
                        }
                    } else {
                        try {
                            ExceptionUtils.handleThrowable(t);
                        } catch (Throwable fatal) {
                            if (rethrown == null ||
                                    (!(rethrown instanceof Error) &&
                                    fatal instanceof Error)) {
                                rethrown = fatal;
                            }
                            continue;
                        }
                        log.warn(sm.getString("mailbox.discardListenerError"), t);
                    }
                }
            }
        }
        if (rethrown instanceof Error e) {
            throw e;
        }
        if (rethrown instanceof RuntimeException e) {
            throw e;
        }
        if (rethrown != null) {
            throw new AssertionError("should not reach here", rethrown);
        }
    }


    /**
     * Reports whether any poll task is queued. The poll loop shortens its
     * wait while tasks are pending so a queued hop is picked up on the next
     * iteration rather than after a full interval.
     *
     * @return {@code true} if at least one poll task is queued
     */
    public boolean hasPollTasks() {
        return !pollTasks.isEmpty();
    }


    /**
     * Runs all queued poll tasks. Called at the top of every poll loop
     * iteration, BEFORE the socket read and per-connection processing, so
     * tasks that queue frames or free native objects take effect before the
     * next send/recv pass sees them. If the task-failure handler rethrows (a
     * fatal binding failure), the drain aborts and the remaining tasks stay
     * queued until {@link #close()} or {@link #open()} discards them.
     *
     * @return {@code true} if at least one task ran
     */
    public boolean drainPollTasks() {
        confinementCheck.accept("drainPollTasks");
        Runnable task;
        boolean ranAny = false;
        while ((task = pollTasks.poll()) != null) {
            ranAny = true;
            try {
                task.run();
            } catch (Throwable t) {
                if (taskFailureHandler != null) {
                    taskFailureHandler.accept(t);
                } else {
                    ExceptionUtils.handleThrowable(t);
                    log.warn(sm.getString("mailbox.pollTaskError"), t);
                }
            }
        }
        return ranAny;
    }
}
