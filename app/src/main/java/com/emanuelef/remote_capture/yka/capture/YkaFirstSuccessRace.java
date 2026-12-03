/*
 * YKAPhone is free software: you can redistribute it and/or modify it under
 * the terms of the GNU General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or any later version.
 */
package com.emanuelef.remote_capture.yka.capture;

import java.util.Map;
import java.util.WeakHashMap;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.Callable;
import java.util.concurrent.CancellationException;
import java.util.concurrent.ExecutorCompletionService;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Future;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/** Runs both candidates concurrently while giving the first candidate deterministic priority. */
final class YkaFirstSuccessRace {
    private static final long DEFAULT_TIMEOUT_SECONDS = 5;
    private static final long PREFERRED_PRIORITY_MILLIS = 900;
    private static final int CANDIDATE_WORKERS = 2;
    private static final int CANDIDATE_QUEUE_CAPACITY = 2;
    private static final AtomicInteger CANDIDATE_THREAD_SEQUENCE = new AtomicInteger();
    private static final Object RACE_SLOTS_LOCK = new Object();
    private static final Map<ExecutorService, RaceSlots> RACE_SLOTS =
            new WeakHashMap<>();

    private YkaFirstSuccessRace() {
    }

    /** Controller-owned executor with a hard cap on active and queued candidates. */
    static ExecutorService newCandidateExecutor() {
        ThreadPoolExecutor executor = new ThreadPoolExecutor(
                CANDIDATE_WORKERS, CANDIDATE_WORKERS, 0L,
                TimeUnit.MILLISECONDS,
                new ArrayBlockingQueue<>(CANDIDATE_QUEUE_CAPACITY),
                daemonCandidateThreadFactory());
        return executor;
    }

    private static ThreadFactory daemonCandidateThreadFactory() {
        return task -> {
            Thread thread = new Thread(task, "YkaCandidate-"
                    + CANDIDATE_THREAD_SEQUENCE.incrementAndGet());
            thread.setDaemon(true);
            return thread;
        };
    }

    static <T> T firstNonNull(ExecutorService executor,
                              Callable<T> first,
                              Callable<T> second) {
        return firstNonNull(executor, first, second, false);
    }

    static <T> T firstNonNull(ExecutorService executor,
                              Callable<T> first,
                              Callable<T> second, boolean preferredMustFinish) {
        return firstNonNull(executor, first, second,
                DEFAULT_TIMEOUT_SECONDS, TimeUnit.SECONDS, preferredMustFinish);
    }

    static <T> T firstNonNull(ExecutorService executor,
                              Callable<T> first,
                              Callable<T> second,
                              long timeout,
                              TimeUnit timeoutUnit) {
        return firstNonNull(executor, first, second, timeout, timeoutUnit, false);
    }

    static <T> T firstNonNull(ExecutorService executor,
                              Callable<T> first,
                              Callable<T> second,
                              long timeout,
                              TimeUnit timeoutUnit,
                              boolean preferredMustFinish) {
        if(executor == null || first == null || second == null)
            throw new IllegalArgumentException("race arguments are required");
        if(timeout <= 0 || timeoutUnit == null)
            throw new IllegalArgumentException("race timeout is required");

        ExecutorCompletionService<T> completions =
                new ExecutorCompletionService<>(executor);
        RaceSlots slots = raceSlots(executor);
        CandidateLease<T> fallbackLease = slots.fallback.tryAcquire(second);
        Future<T> fallback = null;
        if(fallbackLease != null) {
            try {
                // Submit fallback first so it owns the surviving worker when
                // an older preferred task is still ignoring cancellation.
                fallback = completions.submit(fallbackLease);
            } catch(RejectedExecutionException saturatedFallback) {
                fallbackLease.releaseIfNeverStarted();
            }
        }
        CandidateLease<T> preferredLease = slots.preferred.tryAcquire(first);
        Future<T> preferred = null;
        if(preferredLease != null) {
            try {
                preferred = completions.submit(preferredLease);
            } catch(RejectedExecutionException saturatedPreferred) {
                preferredLease.releaseIfNeverStarted();
            }
        }
        if(preferred == null && fallback == null)
            throw new AnalysisRaceCapacityException(
                    "analysis race worker capacity is exhausted", null);
        Throwable preferredFailure = null;
        Throwable fallbackFailure = null;
        boolean preferredDone = preferred == null;
        boolean fallbackDone = fallback == null;
        T deferredFallback = null;
        long deadlineNanos = System.nanoTime() + timeoutUnit.toNanos(timeout);
        long preferenceDeadlineNanos = preferredMustFinish ? deadlineNanos
                : Math.min(deadlineNanos,
                System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(
                        PREFERRED_PRIORITY_MILLIS));

        try {
            while(!preferredDone || !fallbackDone) {
                long now = System.nanoTime();
                if(deferredFallback != null && (preferredDone
                        || now >= preferenceDeadlineNanos))
                    return drainPreferredOrFallback(completions, preferred,
                            deferredFallback, preferredMustFinish);
                long waitDeadline = deferredFallback == null
                        ? deadlineNanos : Math.min(deadlineNanos,
                        preferenceDeadlineNanos);
                long remainingNanos = waitDeadline - now;
                if(remainingNanos <= 0) {
                    if(deferredFallback != null)
                        return drainPreferredOrFallback(completions, preferred,
                                deferredFallback, preferredMustFinish);
                    throw new AnalysisRaceTimeoutException();
                }

                Future<T> completed = completions.poll(remainingNanos,
                        TimeUnit.NANOSECONDS);
                if(completed == null) {
                    if(deferredFallback != null)
                        return drainPreferredOrFallback(completions, preferred,
                                deferredFallback, preferredMustFinish);
                    throw new AnalysisRaceTimeoutException();
                }
                boolean isPreferred = completed == preferred;
                try {
                    T value = completed.get();
                    if(isPreferred) {
                        preferredDone = true;
                        if(value != null)
                            return value;
                    } else {
                        fallbackDone = true;
                        if(value != null)
                            deferredFallback = value;
                    }
                } catch(ExecutionException | CancellationException failure) {
                    if(isPreferred) {
                        preferredDone = true;
                        preferredFailure = unwrap(failure);
                        rejectConflictedIdentity(preferredFailure);
                    } else {
                        fallbackDone = true;
                        fallbackFailure = unwrap(failure);
                    }
                }
            }
        } catch(InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("analysis race interrupted", interrupted);
        } finally {
            if(preferred != null && !preferred.isDone()) {
                preferred.cancel(true);
                preferredLease.releaseIfNeverStarted();
            }
            if(fallback != null && !fallback.isDone()) {
                fallback.cancel(true);
                fallbackLease.releaseIfNeverStarted();
            }
        }

        if(deferredFallback != null && (!preferredMustFinish || preferred != null))
            return deferredFallback;
        if(deferredFallback != null)
            throw new AnalysisRaceCapacityException(
                    "configured account identity candidate was unavailable", null);
        Throwable failure = preferredFailure != null ? preferredFailure : fallbackFailure;
        if(failure instanceof RuntimeException)
            throw (RuntimeException)failure;
        if(failure instanceof Error)
            throw (Error)failure;
        if(failure != null)
            throw new IllegalStateException("analysis race failed", failure);
        return null;
    }

    private static <T> T drainPreferredOrFallback(
            ExecutorCompletionService<T> completions,
            Future<T> preferred,
            T deferredFallback,
            boolean preferredMustFinish) throws InterruptedException {
        if(preferredMustFinish && preferred == null)
            throw new AnalysisRaceCapacityException(
                    "configured account identity candidate was unavailable", null);
        // A preferred completion can be queued at the exact priority
        // deadline. Drain the queue before committing to the fallback.
        Future<T> completed;
        while((completed = completions.poll()) != null) {
            if(completed != preferred)
                continue;
            try {
                T value = completed.get();
                if(value != null)
                    return value;
            } catch(ExecutionException | CancellationException failure) {
                rejectConflictedIdentity(unwrap(failure));
            }
        }
        // FutureTask publishes completion before CompletionService enqueues
        // the notification; cover that tiny hand-off window as well.
        if(preferred != null && preferred.isDone()) {
            try {
                T value = preferred.get(0, TimeUnit.NANOSECONDS);
                if(value != null)
                    return value;
            } catch(ExecutionException | CancellationException failure) {
                rejectConflictedIdentity(unwrap(failure));
            } catch(java.util.concurrent.TimeoutException ignored) {
                if(preferredMustFinish)
                    throw new AnalysisRaceTimeoutException();
            }
        } else if(preferredMustFinish) {
            throw new AnalysisRaceTimeoutException();
        }
        return deferredFallback;
    }

    private static void rejectConflictedIdentity(Throwable failure) {
        if(YkaAutoCaptureProcessor.isAccountIdentityConflicted(failure))
            throw (YkaAutoCaptureProcessor.AccountIdentityFailure)failure;
    }

    private static Throwable unwrap(Throwable failure) {
        return failure instanceof ExecutionException && failure.getCause() != null
                ? failure.getCause() : failure;
    }

    static boolean isTimeout(Throwable failure) {
        return failure instanceof AnalysisRaceTimeoutException;
    }

    static boolean isCapacityExhausted(Throwable failure) {
        return failure instanceof AnalysisRaceCapacityException;
    }

    private static RaceSlots raceSlots(ExecutorService executor) {
        synchronized(RACE_SLOTS_LOCK) {
            RaceSlots slots = RACE_SLOTS.get(executor);
            if(slots == null) {
                slots = new RaceSlots();
                RACE_SLOTS.put(executor, slots);
            }
            return slots;
        }
    }

    static void forgetExecutor(ExecutorService executor) {
        synchronized(RACE_SLOTS_LOCK) {
            RACE_SLOTS.remove(executor);
        }
    }

    private static final class RaceSlots {
        final CandidateSlot preferred = new CandidateSlot();
        final CandidateSlot fallback = new CandidateSlot();
    }

    private static final class CandidateSlot {
        private final AtomicBoolean occupied = new AtomicBoolean();

        <T> CandidateLease<T> tryAcquire(Callable<T> delegate) {
            return occupied.compareAndSet(false, true)
                    ? new CandidateLease<>(this, delegate) : null;
        }

        void release() {
            occupied.set(false);
        }
    }

    private static final class CandidateLease<T> implements Callable<T> {
        private static final int RESERVED = 0;
        private static final int STARTED = 1;
        private static final int RELEASED = 2;

        private final CandidateSlot slot;
        private final Callable<T> delegate;
        private final AtomicInteger state = new AtomicInteger(RESERVED);

        CandidateLease(CandidateSlot slot, Callable<T> delegate) {
            this.slot = slot;
            this.delegate = delegate;
        }

        @Override
        public T call() throws Exception {
            if(!state.compareAndSet(RESERVED, STARTED))
                return null;
            try {
                return delegate.call();
            } finally {
                release();
            }
        }

        void releaseIfNeverStarted() {
            if(state.compareAndSet(RESERVED, RELEASED))
                slot.release();
        }

        private void release() {
            if(state.getAndSet(RELEASED) != RELEASED)
                slot.release();
        }
    }

    private static final class AnalysisRaceTimeoutException
            extends IllegalStateException {
        AnalysisRaceTimeoutException() {
            super("analysis race timed out");
        }

        AnalysisRaceTimeoutException(String message, Throwable cause) {
            super(message, cause);
        }
    }

    private static final class AnalysisRaceCapacityException
            extends IllegalStateException {
        AnalysisRaceCapacityException(String message, Throwable cause) {
            super(message, cause);
        }
    }
}
