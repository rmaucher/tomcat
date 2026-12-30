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
 * hand work to it through this queue: {@code pollTasks} holds generic tasks
 * (worker native hops and claim-waiter retry submissions, which are
 * re-submitted by release paths and never by a running task itself - see the
 * per-endpoint starvation notes), drained on every poll iteration and during
 * shutdown.
 * <p>
 * The OpenSSL endpoint extends this class with its transport-specific
 * deferred stream-drain and Cleaner stream/connection-free queues
 * ({@code org.apache.tomcat.util.net.quic.openssl.QuicNativeMailbox}); the
 * ngtcp2 endpoint uses this base class directly, and the quiche transport
 * uses it too (quiche streams carry no native handle; the connection wrapper
 * owns the {@code quiche_conn} free through its shared
 * {@code freeState}/{@code freeConnOnce()} paths, with the Cleaner as a
 * fallback for connections that become unreachable before an explicit cleanup
 * runs).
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
     * Whether the endpoint has permanently stopped. Unlike {@link #closed},
     * this is false during the transitional discard/reopen window of
     * {@link #open()}, so callers can distinguish "no poll thread will run
     * again" from "a new poll generation is being started".
     */
    private volatile boolean stopped = true;

    /**
     * Identifies the current open/close generation. Submissions capture it
     * before the closed fast path and must still match under submitLock, so a
     * submission parked across close()->open() cannot enter the new generation.
     */
    private volatile long generation;

    /**
     * Guards the check-vs-act of {@link #submitPollTask} against
     * {@link #close()}: without it, a submission that checked {@code closed}
     * as {@code false} could add its task after the close's discard ran,
     * stranding the task (and anything it references) in the queue until the
     * next {@link #open()}. With the lock, a submission either completes
     * before the close (its task is then covered by the close's discard) or
     * observes {@code closed} and is rejected - nothing is ever stranded.
     * <p>
     * A closed mailbox is additionally rejected by a volatile fast-path check
     * before this lock is taken (see {@link #submitPollTask(Runnable)} and
     * {@link #addDeferredWhileOpen(Runnable)}): close()/open() hold this lock
     * across {@link #discardPollTasks()}, so a post-stop submission that
     * blocked here could invert the documented submitLock -&gt; native-access
     * lock order (discard listeners re-enter the endpoint's native-access
     * drains, which queue deferred work while holding that lock) and deadlock
     * the endpoint stop/start. The fast path also means a submission observing
     * {@code closed == true} during {@link #open()} (while {@code open()} still
     * holds this lock and runs {@link #discardPollTasks()} with {@code closed}
     * true) is rejected without waiting for the reopen to finish. The in-lock
     * check provides atomicity only for submissions that reach the lock.
     * <p>
     * The fast path is a lock-order mitigation, not an atomic guarantee: a
     * submission that reads a stale {@code closed == false} immediately before
     * close()'s store can still block on submitLock. The generation captured
     * on entry is rechecked under that lock, so a close/open cycle rejects the
     * stale submission instead of admitting it into the new generation. Callers
     * must still preserve the endpoint invariants that (a) the stop/unbind and
     * start threads call close()/open() before taking their native-access lock,
     * (b) a late worker reaches a native-access-lock-held submission only after
     * its own submit already observed {@code closed == true}, and (c) discard
     * listeners run on the close/open thread, where submitLock is reentrant. A
     * new native-access-lock-held submission path must preserve that invariant.
     */
    private final Object submitLock = new Object();

    /**
     * The thread currently performing a discard, or {@code null}. This is
     * guarded by {@code submitLock} and lets lifecycle methods reject a
     * reentrant {@code close()}/{@code open()} from a {@link DiscardListener}
     * instead of allowing monitor reentrancy to corrupt the generation state.
     */
    private Thread discardThread;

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
         * discarded queue entry, on the thread performing the discard, while
         * the mailbox holds {@code submitLock} (as {@code close()}/{@code open()}
         * do). Implementations must therefore not block on a lock that can be
         * held by a thread which itself needs {@code submitLock}: the
         * documented lock order is {@code submitLock} -> native-access lock,
         * and a listener that blocks in the opposite direction would deadlock
         * endpoint stop/start. The same task object may be queued more than
         * once (claim-waiter retries), so an implementation that owns a
         * reference must make this method idempotent: a discarded entry may
         * belong to a task object whose earlier copy already ran.
         * <p>
         * Implementations must not call {@link QuicNativeMailbox#close()} or
         * {@link QuicNativeMailbox#open()} on this mailbox from this callback;
         * doing so throws {@link IllegalStateException}.
         */
        void onDiscard();
    }


    /**
     * Distinguishes a lifecycle call rejected during a discard from an ordinary
     * listener failure, so the rejection is not silently logged and lost.
     */
    private static final class ReentrantLifecycleException extends IllegalStateException {
        private static final long serialVersionUID = 1L;

        ReentrantLifecycleException(String message) {
            super(message);
        }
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
     *
     * @throws NullPointerException if {@code confinementCheck} is {@code null}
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
     *
     * @throws NullPointerException if {@code confinementCheck} is {@code null}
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
     *         {@code false} if it was rejected because the mailbox was closed
     *         (including the discard window during {@link #open()}) or because
     *         a close/open generation changed while waiting for
     *         {@code submitLock}. Acceptance does not guarantee a later drain;
     *         a concurrent lifecycle transition may discard the deferred work
     */
    protected boolean addDeferredWhileOpen(Runnable insertion) {
        // Fast-path rejection without taking submitLock: a closed mailbox can
        // never accept the insertion, and taking the lock here while a
        // concurrent close()/open() is running discard listeners (which may
        // re-enter native-access drains that in turn queue deferred work)
        // would invert the submitLock -> native-access lock order and could
        // deadlock the endpoint stop/start. The fast path is a mitigation, not
        // an atomic guarantee (a stale closed == false read immediately before
        // close()'s store can still block on submitLock; see the submitLock
        // field doc for the caller invariant that keeps this safe). The
        // in-lock check below keeps the close-vs-insert atomicity for the open
        // case and rejects submissions parked across a close/open cycle.
        long submissionGeneration = generation;
        if (closed) {
            return false;
        }
        synchronized (submitLock) {
            if (closed || submissionGeneration != generation) {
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
     * When a waker is installed, every accepted submission kicks the
     * endpoint's wake primitive so a task queued while the poll thread waits
     * in {@code poll(2)} is executed on the next iteration instead of after
     * the remaining wait timeout; rejected submissions return {@code false}
     * without kicking. The eventfd counter is drained by the poll loop at the
     * top of each iteration before this queue, so a submission racing the
     * drain cannot be lost: either the drain takes the task or the kick still
     * wakes the wait. When no waker is installed (during endpoint startup or
     * after {@link #setWaker(Runnable)} clears it), a queued task still runs
     * on the next timed poll-loop iteration.
     *
     * <p>
     * The waker may run after a concurrent {@link #close()} has released the
     * native wake primitive (the closed check and the queue add are atomic,
     * but the kick deliberately runs outside the lock). Waker implementations
     * must therefore tolerate a kick after close (the bundled wakeups
     * double-check their own closed flag under the close monitor).
     *
     * @param task The task to run on the poll thread
     *
     * @return {@code true} if the task was accepted by the atomic queue
     *         insertion (even if the optional wake failed with a non-fatal
     *         error), {@code false} if it was rejected because the mailbox was
     *         closed (including the discard window during {@link #open()}) or
     *         because a close/open generation changed while waiting for
     *         {@code submitLock}. Acceptance does not guarantee execution: a
     *         concurrent {@link #close()} or {@link #open()} may discard the
     *         task before it runs, so tasks owning resources must implement
     *         {@link DiscardListener}. A {@code VirtualMachineError} raised by
     *         the waker is rethrown after the task has been queued, except
     *         {@code StackOverflowError} (which
     *         {@code ExceptionUtils.handleThrowable()} swallows; the task is
     *         already queued and may run on the next bounded iteration).
     *
     * @throws NullPointerException if the task is {@code null}
     */
    public boolean submitPollTask(Runnable task) {
        if (task == null) {
            throw new NullPointerException("task");
        }
        long submissionGeneration = generation;
        // Fast-path rejection of a closed mailbox without taking submitLock.
        // close()/open() hold that lock across discardPollTasks(), whose
        // discard listeners may re-enter the endpoint's native-access drains;
        // those drains can queue deferred work (e.g. the stalled-drain cascade
        // deferral) while holding the native-access lock. A post-stop
        // submission that instead blocked on submitLock here would invert the
        // documented submitLock -> native-access lock order and could
        // deadlock the endpoint stop/start. The fast path is a mitigation, not
        // an atomic guarantee: a submission that reads a stale closed == false
        // immediately before close()'s store can still block on submitLock;
        // the submitLock field doc records the caller invariants that keep
        // that safe. The in-lock generation check also rejects submissions
        // parked across a close/open cycle.
        if (closed) {
            return false;
        }
        // The closed check and the add are atomic against close() (see
        // submitLock): the waker callback runs outside the lock so a slow
        // kick never serializes submissions.
        synchronized (submitLock) {
            if (closed || submissionGeneration != generation) {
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
                // current timed wait expires). Propagating a non-fatal wake
                // failure would make the caller believe the task was not
                // accepted and release accounting that the queued task still
                // owns; fatal VM errors are rethrown by
                // ExceptionUtils.handleThrowable() as documented (except
                // StackOverflowError, which it swallows).
                ExceptionUtils.handleThrowable(t);
                log.warn(sm.getString("mailbox.wakerError"), t);
            }
        }
        return true;
    }


    /**
     * Whether the endpoint has permanently stopped. This is false during the
     * transitional discard/reopen window of {@link #open()}, even though
     * {@link #submitPollTask(Runnable)} may temporarily reject submissions
     * while that window is in progress.
     *
     * @return {@code true} if no poll thread will run again until the next
     *         explicit {@link #open()}
     */
    public boolean isStopped() {
        return stopped;
    }


    /**
     * Closes the mailbox at the end of the endpoint stop: queued tasks are
     * discarded (their target connections are freed by the stop path) and
     * later submissions are rejected until {@link #open()}. A
     * confinement-check failure drops all queued tasks without notifying their
     * {@link DiscardListener}s.
     * <p>
     * A discard listener's own failure is normally not propagated: without a
     * task failure handler it is logged and only unswallowed
     * {@code VirtualMachineError}s are rethrown; with one it is handed to the
     * handler, and only a failure thrown by the handler itself propagates.
     * Handled failures are rethrown after the queue is drained. If an
     * unexpected failure interrupts the discard, the mailbox remains closed
     * and any remaining entries are left for a subsequent discard.
     *
     * @throws Error if the confinement check or the task failure handler
     *         rethrows a fatal failure
     * @throws RuntimeException if the confinement check or the task failure
     *         handler rethrows a runtime exception
     * @throws IllegalStateException if called reentrantly from a
     *         {@link DiscardListener}
     */
    public void close() {
        // Keep the discard and the closed=true write atomic against both
        // submitPollTask() and open(): otherwise a concurrent open() could
        // re-open the mailbox between this method releasing submitLock and
        // its discard running, letting a worker have a task accepted and then
        // silently discarded without onDiscard() notification.
        synchronized (submitLock) {
            if (discardThread == Thread.currentThread()) {
                throw new ReentrantLifecycleException(
                        "close() called reentrantly from a DiscardListener");
            }
            stopped = true;
            closed = true;
            generation++;
            discardThread = Thread.currentThread();
            try {
                discardPollTasks();
            } finally {
                discardThread = null;
            }
        }
    }


    /**
     * Re-opens the mailbox for a new endpoint start, unconditionally discarding
     * any queued tasks (including when the mailbox is already open) so a
     * racing stop-path submission cannot survive. A confinement-check failure
     * drops all queued tasks without notifying their {@link DiscardListener}s.
     * <p>
     * A discard listener's own failure is normally not propagated: without a
     * task failure handler it is logged and only unswallowed
     * {@code VirtualMachineError}s are rethrown; with one it is handed to the
     * handler, and only a failure thrown by the handler itself propagates.
     * If discarding fails, the mailbox is left closed and its stopped state is
     * restored, so a failed start cannot accept work that no poll thread will
     * service. A later {@code open()} can retry after the failure is repaired.
     *
     * @throws Error if the confinement check or the task failure handler
     *         rethrows a fatal failure; the mailbox is left closed
     * @throws RuntimeException if the confinement check or the task failure
     *         handler rethrows a runtime exception; the mailbox is left closed
     * @throws IllegalStateException if called reentrantly from a
     *         {@link DiscardListener}
     */
    public void open() {
        // Keep the discard and the reopen atomic against submissions that
        // reach submitLock. A submission using the volatile fast path can still
        // observe closed == true during the discard phase and be rejected even
        // though the mailbox is about to be usable again; the lock prevents a
        // submission that reaches the in-lock check from landing between the
        // discard and the closed=false write. discardPollTasks() must still
        // run while closed is true so onDiscard notifications also cannot
        // resubmit during the discard.
        synchronized (submitLock) {
            if (discardThread == Thread.currentThread()) {
                throw new ReentrantLifecycleException(
                        "open() called reentrantly from a DiscardListener");
            }
            // Discard must run while closed even when open() is called on an
            // already-open mailbox: otherwise a discard listener re-enters
            // submitPollTask()/addDeferredWhileOpen() and its work is accepted
            // while closed == false and then dropped by the discard loop.
            // The endpoint is starting a new poll generation, so it is not
            // permanently stopped even though submissions are rejected during
            // the discard window.
            boolean wasStopped = stopped;
            stopped = false;
            closed = true;
            boolean discardCompleted = false;
            discardThread = Thread.currentThread();
            try {
                discardPollTasks();
                discardCompleted = true;
            } finally {
                discardThread = null;
                // Invalidate submissions captured during the discard before
                // publishing the new generation. Publish an open mailbox only
                // after a successful discard; on failure, fail closed so a
                // start that published no poll thread cannot accept work.
                generation++;
                if (discardCompleted) {
                    closed = false;
                } else {
                    closed = true;
                    stopped = wasStopped;
                }
            }
        }
    }


    /**
     * Drops all queued poll tasks without running them. A task implementing
     * {@link DiscardListener} is notified so the references it holds are
     * balanced even though its body never runs, unless the confinement check
     * itself fails: in that case every queued task is still drained to keep the
     * mailbox empty, but no {@link DiscardListener} is notified and the
     * confinement failure is rethrown after the drain. Failures from listeners,
     * handlers and logging are merged and rethrown after the drain. If an
     * unexpected failure interrupts the loop, remaining entries are cleared
     * without invoking their listeners where possible.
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
        Throwable confinementFailure = null;
        try {
            confinementCheck.accept("discardPollTasks");
        } catch (Throwable t) {
            confinementFailure = t;
        }
        Runnable task;
        // A failure handler (or ExceptionUtils.handleThrowable() for a VM
        // error) may rethrow. Do not abort the remaining discards: merge each
        // failure and rethrow the selected failure once the queue has been
        // drained, so close()/open() cannot leave handled tasks stranded.
        Throwable rethrown = confinementFailure;
        try {
            while ((task = pollTasks.poll()) != null) {
                if (confinementFailure != null) {
                    // The confinement check failed: drop the queued task to keep
                    // close()/open() from leaving stale tasks executable on a later
                    // drain, but do not run native onDiscard() work on an
                    // unpermitted thread. The confinement failure is rethrown
                    // after the queue has been emptied.
                    continue;
                }
                if (task instanceof DiscardListener) {
                    try {
                        ((DiscardListener) task).onDiscard();
                    } catch (Throwable t) {
                        if (t instanceof ReentrantLifecycleException) {
                            // A lifecycle call from a listener is a programming
                            // error, not a recoverable listener failure. Drain
                            // the remaining entries, then propagate it so the
                            // rejection cannot be silently lost.
                            rethrown = mergeDrainFailures(rethrown, t);
                            continue;
                        }
                        if (taskFailureHandler != null) {
                            try {
                                taskFailureHandler.accept(t);
                            } catch (Throwable handlerFailure) {
                                rethrown = mergeDrainFailures(rethrown,
                                        handlerFailure);
                            }
                        } else {
                            try {
                                ExceptionUtils.handleThrowable(t);
                            } catch (Throwable fatal) {
                                rethrown = mergeDrainFailures(rethrown, fatal);
                                continue;
                            }
                            try {
                                log.warn(sm.getString(
                                        "mailbox.discardListenerError"), t);
                            } catch (Throwable loggingFailure) {
                                rethrown = mergeDrainFailures(rethrown,
                                        loggingFailure);
                            }
                        }
                    }
                }
            }
        } catch (Throwable t) {
            // An unexpected failure from queue iteration must not leave stale
            // tasks available to a later drain. Drop the remaining entries
            // without invoking native discard callbacks.
            rethrown = mergeDrainFailures(rethrown, t);
            try {
                pollTasks.clear();
            } catch (Throwable cleanupFailure) {
                rethrown = mergeDrainFailures(rethrown, cleanupFailure);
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
     * Combines failures from a discard drain without losing diagnostics. A
     * non-{@code StackOverflowError} {@link VirtualMachineError} is preferred
     * over other failures; otherwise an {@link Error} is preferred over a
     * non-{@code Error} failure. The losing failure is attached as suppressed.
     *
     * @param first The failure already recorded, or {@code null}
     * @param next The next failure to record
     *
     * @return The failure to rethrow after the drain
     */
    private static Throwable mergeDrainFailures(Throwable first, Throwable next) {
        if (first == null) {
            return next;
        }
        if (first == next) {
            return first;
        }
        Throwable selected = first;
        Throwable suppressed = next;
        if (next instanceof VirtualMachineError &&
                !(next instanceof StackOverflowError) &&
                (!(first instanceof VirtualMachineError) ||
                        first instanceof StackOverflowError)) {
            selected = next;
            suppressed = first;
        } else if (!(first instanceof Error) && next instanceof Error) {
            selected = next;
            suppressed = first;
        } else if (first instanceof StackOverflowError &&
                next instanceof VirtualMachineError) {
            selected = next;
            suppressed = first;
        }
        selected.addSuppressed(suppressed);
        return selected;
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
     * next send/recv pass sees them. The ngtcp2 and quiche poll loops also run
     * a second drain after the receive pass (to pick up tasks workers queued
     * while reacting to delivered data, with the hop-mark consume-before-drain
     * ordering); the two drains are intentional, not redundant: the first
     * covers work queued before the wait, the second covers work queued by
     * handlers during the receive pass. The OpenSSL endpoint drains once per
     * iteration and relies on the wake kick plus the pending-task wait
     * shortening to run mid-iteration submissions on the next iteration. The
     * drain aborts and the remaining tasks stay queued until {@link #close()}
     * or {@link #open()} discards them if either the task-failure handler
     * rethrows (a fatal binding failure) or, when no handler is configured,
     * {@code ExceptionUtils.handleThrowable()} rethrows a
     * {@code VirtualMachineError} other than {@code StackOverflowError}.
     *
     * @return {@code true} if at least one task was dequeued and attempted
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
