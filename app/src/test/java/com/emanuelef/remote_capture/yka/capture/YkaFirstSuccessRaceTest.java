package com.emanuelef.remote_capture.yka.capture;

import org.junit.Assert;
import org.junit.Test;

import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

public class YkaFirstSuccessRaceTest {
    @Test public void candidateExecutorStartsWorkersLazily() throws Exception {
        ThreadPoolExecutor executor =
                (ThreadPoolExecutor)YkaFirstSuccessRace.newCandidateExecutor();
        try {
            Assert.assertEquals(0, executor.getPoolSize());
            Assert.assertEquals("ready", executor.submit(() -> "ready")
                    .get(1, TimeUnit.SECONDS));
            Assert.assertTrue(executor.getPoolSize() > 0);
        } finally {
            executor.shutdownNow();
            YkaFirstSuccessRace.forgetExecutor(executor);
        }
    }

    @Test public void preferredValidatedCandidateWinsAlthoughFallbackIsFaster()
            throws Exception {
        ExecutorService executor = Executors.newFixedThreadPool(2);
        CountDownLatch configuredStarted = new CountDownLatch(1);
        try {
            String result = YkaFirstSuccessRace.firstNonNull(executor,
                    () -> {
                        configuredStarted.countDown();
                        Thread.sleep(100);
                        return "configuration";
                    },
                    () -> {
                        Assert.assertTrue(configuredStarted.await(2, TimeUnit.SECONDS));
                        return "built_in";
                    });

            Assert.assertEquals("configuration", result);
        } finally {
            executor.shutdownNow();
        }
    }

    @Test public void earlyNullCannotBeatLaterValidatedCandidate() {
        ExecutorService executor = Executors.newFixedThreadPool(2);
        try {
            Assert.assertEquals("built_in", YkaFirstSuccessRace.firstNonNull(executor,
                    () -> null,
                    () -> "built_in"));
        } finally {
            executor.shutdownNow();
        }
    }

    @Test public void earlyFailureCannotBeatLaterValidatedCandidate() {
        ExecutorService executor = Executors.newFixedThreadPool(2);
        try {
            Assert.assertEquals("built_in", YkaFirstSuccessRace.firstNonNull(executor,
                    () -> {
                        throw new IllegalStateException("bad configuration");
                    },
                    () -> "built_in"));
        } finally {
            executor.shutdownNow();
        }
    }

    @Test public void twoIncompleteCandidatesRemainIncomplete() {
        ExecutorService executor = Executors.newFixedThreadPool(2);
        try {
            Assert.assertNull(YkaFirstSuccessRace.firstNonNull(executor,
                    () -> null,
                    () -> null));
        } finally {
            executor.shutdownNow();
        }
    }

    @Test public void preferredAccountConflictVetoesReadyFallback() {
        ExecutorService executor = YkaFirstSuccessRace.newCandidateExecutor();
        CountDownLatch fallbackReady = new CountDownLatch(1);
        try {
            YkaAutoCaptureProcessor.AccountIdentityFailure failure = Assert.assertThrows(
                    YkaAutoCaptureProcessor.AccountIdentityFailure.class,
                    () -> YkaFirstSuccessRace.firstNonNull(executor, () -> {
                        Assert.assertTrue(fallbackReady.await(1, TimeUnit.SECONDS));
                        throw new YkaAutoCaptureProcessor.AccountIdentityFailure(false);
                    }, () -> {
                        fallbackReady.countDown();
                        return "built_in";
                    }));
            Assert.assertTrue(YkaAutoCaptureProcessor.isAccountIdentityConflicted(failure));
        } finally {
            executor.shutdownNow();
        }
    }

    @Test public void configuredIdentityDecisionCannotBeSkippedAtDeadline() {
        ExecutorService executor = YkaFirstSuccessRace.newCandidateExecutor();
        CountDownLatch configuredActive = new CountDownLatch(1);
        CountDownLatch configuredRelease = new CountDownLatch(1);
        try {
            RuntimeException timeout = Assert.assertThrows(RuntimeException.class,
                    () -> YkaFirstSuccessRace.firstNonNull(executor, () -> {
                        configuredActive.countDown();
                        configuredRelease.await();
                        return "configured";
                    }, () -> {
                        Assert.assertTrue(configuredActive.await(1, TimeUnit.SECONDS));
                        return "built_in";
                    }, 300, TimeUnit.MILLISECONDS, true));
            Assert.assertTrue(YkaFirstSuccessRace.isTimeout(timeout));
        } finally {
            configuredRelease.countDown();
            executor.shutdownNow();
        }
    }

    @Test public void timesOutAndCancelsUnfinishedCandidates() {
        ExecutorService executor = Executors.newFixedThreadPool(2);
        try {
            long started = System.nanoTime();
            try {
                YkaFirstSuccessRace.firstNonNull(executor,
                        () -> {
                            Thread.sleep(10_000);
                            return "late-first";
                        },
                        () -> {
                            Thread.sleep(10_000);
                            return "late-second";
                        },
                        50, TimeUnit.MILLISECONDS);
                Assert.fail("expected race timeout");
            } catch(IllegalStateException expected) {
                Assert.assertEquals("analysis race timed out", expected.getMessage());
            }
            Assert.assertTrue(TimeUnit.NANOSECONDS.toMillis(
                    System.nanoTime() - started) < 1000);
        } finally {
            executor.shutdownNow();
        }
    }

    @Test public void completedFallbackIsUsedWhenPreferredTimesOut() {
        ExecutorService executor = Executors.newFixedThreadPool(2);
        try {
            Assert.assertEquals("built_in", YkaFirstSuccessRace.firstNonNull(executor,
                    () -> {
                        Thread.sleep(10_000);
                        return "configuration";
                    },
                    () -> "built_in",
                    50, TimeUnit.MILLISECONDS));
        } finally {
            executor.shutdownNow();
        }
    }

    @Test public void realisticConfiguredAnalysisStillWinsWithinPriorityWindow()
            throws Exception {
        ExecutorService executor = Executors.newFixedThreadPool(2);
        try {
            Assert.assertEquals("configuration", YkaFirstSuccessRace.firstNonNull(
                    executor,
                    () -> {
                        Thread.sleep(700);
                        return "configuration";
                    },
                    () -> "built_in"));
        } finally {
            executor.shutdownNow();
        }
    }

    @Test public void completedFallbackWinsAfterShortPreferredWindow() {
        ExecutorService executor = Executors.newFixedThreadPool(2);
        try {
            long started = System.nanoTime();
            Assert.assertEquals("built_in", YkaFirstSuccessRace.firstNonNull(executor,
                    () -> {
                        Thread.sleep(10_000);
                        return "configuration";
                    },
                    () -> "built_in",
                    2, TimeUnit.SECONDS));
            long elapsedMillis = TimeUnit.NANOSECONDS.toMillis(
                    System.nanoTime() - started);
            Assert.assertTrue("fallback returned before the preferred window",
                    elapsedMillis >= 800);
            Assert.assertTrue("fallback waited for the full race timeout",
                    elapsedMillis < 1600);
        } finally {
            executor.shutdownNow();
        }
    }

    @Test public void preferredCompletionQueuedAtDeadlineIsDrainedBeforeFallback()
            throws Exception {
        ExecutorService executor = Executors.newSingleThreadExecutor();
        try {
            Assert.assertEquals("configuration", YkaFirstSuccessRace.firstNonNull(
                    executor,
                    () -> "configuration",
                    () -> "built_in",
                    2, TimeUnit.SECONDS));
        } finally {
            executor.shutdownNow();
        }
    }

    @Test public void cooperativeTimeoutReleasesTheManagedWorkerPool()
            throws Exception {
        ExecutorService executor = YkaFirstSuccessRace.newCandidateExecutor();
        CountDownLatch started = new CountDownLatch(2);
        CountDownLatch stopped = new CountDownLatch(2);
        AtomicInteger daemonWorkers = new AtomicInteger();
        AtomicInteger namedWorkers = new AtomicInteger();
        try {
            try {
                YkaFirstSuccessRace.firstNonNull(executor,
                        () -> {
                            Thread worker = Thread.currentThread();
                            if(worker.isDaemon()) daemonWorkers.incrementAndGet();
                            if(worker.getName().startsWith("YkaCandidate-"))
                                namedWorkers.incrementAndGet();
                            started.countDown();
                            try {
                                while(true) Thread.sleep(10_000);
                            } finally {
                                stopped.countDown();
                            }
                        },
                        () -> {
                            Thread worker = Thread.currentThread();
                            if(worker.isDaemon()) daemonWorkers.incrementAndGet();
                            if(worker.getName().startsWith("YkaCandidate-"))
                                namedWorkers.incrementAndGet();
                            started.countDown();
                            try {
                                while(true) Thread.sleep(10_000);
                            } finally {
                                stopped.countDown();
                            }
                        },
                        100, TimeUnit.MILLISECONDS);
                Assert.fail("expected race timeout");
            } catch(IllegalStateException expected) {
                Assert.assertEquals("analysis race timed out", expected.getMessage());
                Assert.assertTrue(YkaFirstSuccessRace.isTimeout(expected));
            }
            Assert.assertTrue(started.await(1, TimeUnit.SECONDS));
            Assert.assertTrue(stopped.await(1, TimeUnit.SECONDS));
            Assert.assertEquals(2, daemonWorkers.get());
            Assert.assertEquals(2, namedWorkers.get());
            Assert.assertEquals("next", executor.submit(() -> "next").get(
                    1, TimeUnit.SECONDS));
            executor.shutdownNow();
            Assert.assertTrue(executor.awaitTermination(1, TimeUnit.SECONDS));
        } finally {
            executor.shutdownNow();
            YkaFirstSuccessRace.forgetExecutor(executor);
        }
    }

    @Test public void repeatedFallbacksDoNotQueueBehindInterruptIgnoringPreferred()
            throws Exception {
        ExecutorService executor = YkaFirstSuccessRace.newCandidateExecutor();
        ThreadPoolExecutor bounded = (ThreadPoolExecutor)executor;
        AtomicInteger preferredExecutions = new AtomicInteger();
        AtomicInteger ignoredInterrupts = new AtomicInteger();
        CountDownLatch slowPreferredStarted = new CountDownLatch(1);
        CountDownLatch releaseSlowPreferred = new CountDownLatch(1);
        CountDownLatch slowPreferredStopped = new CountDownLatch(1);
        try {
            Assert.assertEquals("fallback-0", YkaFirstSuccessRace.firstNonNull(
                    executor,
                    () -> {
                        preferredExecutions.incrementAndGet();
                        slowPreferredStarted.countDown();
                        try {
                            while(true) {
                                try {
                                    releaseSlowPreferred.await();
                                    break;
                                } catch(InterruptedException ignored) {
                                    ignoredInterrupts.incrementAndGet();
                                }
                            }
                            return "late-configuration";
                        } finally {
                            slowPreferredStopped.countDown();
                        }
                    },
                    () -> "fallback-0",
                    2, TimeUnit.SECONDS));
            Assert.assertTrue(slowPreferredStarted.await(1, TimeUnit.SECONDS));

            int largestQueue = bounded.getQueue().size();
            for(int round = 1; round <= 100; round++) {
                final int currentRound = round;
                Assert.assertEquals("fallback-" + currentRound,
                        YkaFirstSuccessRace.firstNonNull(executor,
                                () -> {
                                    preferredExecutions.incrementAndGet();
                                    return "configuration-" + currentRound;
                                },
                                () -> "fallback-" + currentRound,
                                2, TimeUnit.SECONDS));
                largestQueue = Math.max(largestQueue, bounded.getQueue().size());
            }

            Assert.assertEquals("new preferred work accumulated behind the stuck task",
                    1, preferredExecutions.get());
            Assert.assertTrue("interrupt-ignoring behavior was not exercised",
                    ignoredInterrupts.get() > 0);
            Assert.assertTrue("candidate queue exceeded its fixed capacity",
                    largestQueue <= 2);

            releaseSlowPreferred.countDown();
            awaitCandidateWorkers(executor);
            Assert.assertEquals("configuration-recovered",
                    YkaFirstSuccessRace.firstNonNull(executor,
                            () -> "configuration-recovered",
                            () -> "fallback-recovered",
                            2, TimeUnit.SECONDS));
        } finally {
            releaseSlowPreferred.countDown();
            executor.shutdownNow();
            slowPreferredStopped.await(1, TimeUnit.SECONDS);
        }
    }

    @Test public void repeatedPreferredsDoNotQueueBehindInterruptIgnoringFallback()
            throws Exception {
        ExecutorService executor = YkaFirstSuccessRace.newCandidateExecutor();
        ThreadPoolExecutor bounded = (ThreadPoolExecutor)executor;
        AtomicInteger fallbackExecutions = new AtomicInteger();
        AtomicInteger ignoredInterrupts = new AtomicInteger();
        CountDownLatch slowFallbackStarted = new CountDownLatch(1);
        CountDownLatch releaseSlowFallback = new CountDownLatch(1);
        CountDownLatch slowFallbackStopped = new CountDownLatch(1);
        try {
            Assert.assertEquals("configuration-0", YkaFirstSuccessRace.firstNonNull(
                    executor,
                    () -> {
                        Assert.assertTrue(slowFallbackStarted.await(
                                1, TimeUnit.SECONDS));
                        return "configuration-0";
                    },
                    () -> {
                        fallbackExecutions.incrementAndGet();
                        slowFallbackStarted.countDown();
                        try {
                            while(true) {
                                try {
                                    releaseSlowFallback.await();
                                    break;
                                } catch(InterruptedException ignored) {
                                    ignoredInterrupts.incrementAndGet();
                                }
                            }
                            return "late-fallback";
                        } finally {
                            slowFallbackStopped.countDown();
                        }
                    },
                    2, TimeUnit.SECONDS));

            int largestQueue = bounded.getQueue().size();
            for(int round = 1; round <= 100; round++) {
                final int currentRound = round;
                Assert.assertEquals("configuration-" + currentRound,
                        YkaFirstSuccessRace.firstNonNull(executor,
                                () -> "configuration-" + currentRound,
                                () -> {
                                    fallbackExecutions.incrementAndGet();
                                    return "fallback-" + currentRound;
                                },
                                2, TimeUnit.SECONDS));
                largestQueue = Math.max(largestQueue, bounded.getQueue().size());
            }

            Assert.assertEquals("new fallback work accumulated behind the stuck task",
                    1, fallbackExecutions.get());
            Assert.assertTrue("interrupt-ignoring behavior was not exercised",
                    ignoredInterrupts.get() > 0);
            Assert.assertTrue("candidate queue exceeded its fixed capacity",
                    largestQueue <= 2);

            releaseSlowFallback.countDown();
            awaitCandidateWorkers(executor);
            Assert.assertEquals("fallback-recovered",
                    YkaFirstSuccessRace.firstNonNull(executor,
                            () -> null,
                            () -> "fallback-recovered",
                            2, TimeUnit.SECONDS));
        } finally {
            releaseSlowFallback.countDown();
            executor.shutdownNow();
            YkaFirstSuccessRace.forgetExecutor(executor);
            slowFallbackStopped.await(1, TimeUnit.SECONDS);
        }
    }

    @Test public void capacityExhaustionIsDistinctAndFinishStyleTasksReleaseSlots()
            throws Exception {
        ExecutorService executor = YkaFirstSuccessRace.newCandidateExecutor();
        try {
            for(int round = 0; round < 5; round++) {
                CountDownLatch started = new CountDownLatch(2);
                CountDownLatch release = new CountDownLatch(1);
                try {
                    Callable<String> worker = () -> awaitReleaseIgnoringInterrupts(started, release);
                    IllegalStateException timeout = Assert.assertThrows(IllegalStateException.class,
                            () -> YkaFirstSuccessRace.firstNonNull(executor, worker, worker,
                                    2, TimeUnit.SECONDS));
                    Assert.assertTrue(YkaFirstSuccessRace.isTimeout(timeout));
                    Assert.assertTrue(started.await(1, TimeUnit.SECONDS));

                    IllegalStateException exhausted = Assert.assertThrows(IllegalStateException.class,
                            () -> YkaFirstSuccessRace.firstNonNull(executor, () -> "unused-preferred",
                                    () -> "unused-fallback", 1, TimeUnit.SECONDS));
                    Assert.assertTrue(YkaFirstSuccessRace.isCapacityExhausted(exhausted));
                    Assert.assertFalse(YkaFirstSuccessRace.isTimeout(exhausted));
                } finally {
                    release.countDown();
                }

                awaitCandidateWorkers(executor);
            }

            Assert.assertEquals("recovered", YkaFirstSuccessRace.firstNonNull(
                    executor, () -> "recovered", () -> "fallback", 1,
                    TimeUnit.SECONDS));
        } finally {
            executor.shutdownNow();
            YkaFirstSuccessRace.forgetExecutor(executor);
        }
    }

    private static void awaitCandidateWorkers(ExecutorService executor) throws Exception {
        // A lease releases its slot after the candidate returns. Both pool
        // threads must reach this barrier before the next race starts.
        CyclicBarrier workersFinished = new CyclicBarrier(3);
        Callable<Integer> checkpoint = workersFinished::await;
        executor.submit(checkpoint);
        executor.submit(checkpoint);
        workersFinished.await(2, TimeUnit.SECONDS);
    }

    private static String awaitReleaseIgnoringInterrupts(
            CountDownLatch started, CountDownLatch release) {
        started.countDown();
        while(true) {
            try {
                release.await();
                return "finished";
            } catch(InterruptedException ignored) {
                // Finish-style worker: cancellation is observed but ignored.
            }
        }
    }
}
