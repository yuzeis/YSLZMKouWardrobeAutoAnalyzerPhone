/*
 * YKAPhone is free software: you can redistribute it and/or modify it under
 * the terms of the GNU General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or any later version.
 */
package com.emanuelef.remote_capture.yka.capture;

import java.util.concurrent.Callable;
import java.util.concurrent.CancellationException;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/** Runs both candidates concurrently while giving the first candidate deterministic priority. */
final class YkaFirstSuccessRace {
    private static final long DEFAULT_TIMEOUT_SECONDS = 5;

    private YkaFirstSuccessRace() {
    }

    static <T> T firstNonNull(ExecutorService executor,
                              Callable<T> first,
                              Callable<T> second) {
        return firstNonNull(executor, first, second,
                DEFAULT_TIMEOUT_SECONDS, TimeUnit.SECONDS);
    }

    static <T> T firstNonNull(ExecutorService executor,
                              Callable<T> first,
                              Callable<T> second,
                              long timeout,
                              TimeUnit timeoutUnit) {
        if(executor == null || first == null || second == null)
            throw new IllegalArgumentException("race arguments are required");
        if(timeout <= 0 || timeoutUnit == null)
            throw new IllegalArgumentException("race timeout is required");

        Future<T> preferred = executor.submit(first);
        Future<T> fallback = executor.submit(second);
        Throwable preferredFailure = null;
        Throwable fallbackFailure = null;
        boolean preferredTimedOut = false;
        long deadlineNanos = System.nanoTime() + timeoutUnit.toNanos(timeout);

        try {
            try {
                T preferredResult = getBeforeDeadline(preferred, deadlineNanos);
                if(preferredResult != null)
                    return preferredResult;
            } catch(ExecutionException | CancellationException failure) {
                preferredFailure = unwrap(failure);
            } catch(TimeoutException timeoutFailure) {
                preferredTimedOut = true;
            }

            try {
                T fallbackResult = preferredTimedOut
                        ? fallback.get(0, TimeUnit.NANOSECONDS)
                        : getBeforeDeadline(fallback, deadlineNanos);
                if(fallbackResult != null)
                    return fallbackResult;
            } catch(ExecutionException | CancellationException failure) {
                fallbackFailure = unwrap(failure);
            } catch(TimeoutException timeoutFailure) {
                throw new IllegalStateException("analysis race timed out");
            }
        } catch(InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("analysis race interrupted", interrupted);
        } finally {
            if(!preferred.isDone())
                preferred.cancel(true);
            if(!fallback.isDone())
                fallback.cancel(true);
        }

        Throwable failure = preferredFailure != null ? preferredFailure : fallbackFailure;
        if(failure instanceof RuntimeException)
            throw (RuntimeException)failure;
        if(failure instanceof Error)
            throw (Error)failure;
        if(failure != null)
            throw new IllegalStateException("analysis race failed", failure);
        return null;
    }

    private static <T> T getBeforeDeadline(Future<T> future, long deadlineNanos)
            throws InterruptedException, ExecutionException, TimeoutException {
        long remainingNanos = deadlineNanos - System.nanoTime();
        if(remainingNanos <= 0)
            throw new TimeoutException();
        return future.get(remainingNanos, TimeUnit.NANOSECONDS);
    }

    private static Throwable unwrap(Throwable failure) {
        return failure instanceof ExecutionException && failure.getCause() != null
                ? failure.getCause() : failure;
    }
}
