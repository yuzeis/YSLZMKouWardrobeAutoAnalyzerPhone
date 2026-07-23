package com.emanuelef.remote_capture.yka.capture;

import org.junit.Assert;
import org.junit.Test;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

public class YkaFirstSuccessRaceTest {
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
}
