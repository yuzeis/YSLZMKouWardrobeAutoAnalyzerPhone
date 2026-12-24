package com.emanuelef.remote_capture.yka.capture;

import android.content.Context;

import androidx.test.core.app.ApplicationProvider;

import com.emanuelef.remote_capture.model.Prefs;
import com.google.gson.JsonObject;

import org.junit.Assert;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

import java.io.File;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Collections;
import java.util.Deque;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 27)
public class YkaAutoCaptureControllerRobolectricTest {
    @Test public void nativeLimitDuringAnalysisCannotQueueASecondAnalysis()
            throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        YkaAutoCaptureController controller = new YkaAutoCaptureController(
                context, new YkaAutoCaptureController.Listener() {
                    @Override public void onSuccess(YkaAutoCaptureProcessor.Result result) {
                        Assert.fail("unexpected capture success");
                    }

                    @Override public void onFailure(String reason) {
                        Assert.fail("unexpected capture failure: " + reason);
                    }
                });
        try {
            YkaPcapNgRollingSpool spool = (YkaPcapNgRollingSpool)getField(
                    controller, "mSpool");
            spool.setHeader(pcapngHeader());
            spool.append(pcapngBlock(6, 12));
            setBooleanField(controller, "mHeaderAdded", true);
            setBooleanField(controller, "mAnalysisRunning", true);
            long taskGeneration = ((Long)getField(
                    controller, "mTaskGeneration")).longValue();

            controller.onNativeSessionLimitReached();

            Assert.assertTrue((boolean)getField(controller, "mSessionLimitReached"));
            Assert.assertTrue(spool.hasPendingData());
            Assert.assertNull(getField(controller, "mPendingTask"));
            Assert.assertEquals(taskGeneration,
                    ((Long)getField(controller, "mTaskGeneration")).longValue());
        } finally {
            controller.close();
        }
    }

    @Test public void aFullCaptureFileOrAnalysisSpoolEndsWithTheSizeLimitReason() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        TerminalListener full = new TerminalListener();
        try(YkaAutoCaptureController controller = new YkaAutoCaptureController(context, full)) {
            controller.onNativeSessionLimitReached();
            assertSizeLimit(full);
        }
        TerminalListener spool = new TerminalListener();
        try(YkaAutoCaptureController controller = new YkaAutoCaptureController(context, spool)) {
            setField(controller, "mSessionCaptureBytes",
                    YkaAutoCaptureController.MAX_SESSION_CAPTURE_BYTES - 1L);
            Assert.assertFalse(controller.offerResult(tcpPacketBlock(443)).matchedTarget);
            Assert.assertFalse((boolean)getField(controller, "mCompleted"));
            controller.offerResult(tcpPacketBlock(controller.primaryServicePort()));
            assertSizeLimit(spool);
        }
    }

    @Test public void onlyAStoredCaptureHasANativeSizeLimit() {
        Assert.assertEquals(0, YkaAutoCaptureController.maxDumpBytes(Prefs.DumpMode.NONE));
        for(Prefs.DumpMode mode : new Prefs.DumpMode[] {
                Prefs.DumpMode.PCAP_FILE, Prefs.DumpMode.TCP_EXPORTER })
            Assert.assertEquals(YkaAutoCaptureController.MAX_SESSION_CAPTURE_BYTES,
                    YkaAutoCaptureController.maxDumpBytes(mode));
    }

    @Test public void transientAnalysisMissRetainsValidatedCandidate() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        YkaAutoCaptureProcessor.Result candidate = result("profile", "configuration");
        YkaAutoCaptureController controller = new YkaAutoCaptureController(
                context, new NoOpListener());
        try {
            String fingerprint = YkaAutoCaptureController.candidateFingerprint(
                    candidate.accountBindingSha256, candidate.canonicalSha256,
                    candidate.c2Base64Sha256, candidate.parserMode,
                    candidate.analysisSource);
            setField(controller, "mCandidateResult", candidate);
            setField(controller, "mCandidateFingerprint", fingerprint);
            setField(controller, "mCandidateSinceNanos", System.nanoTime());
            setField(controller, "mCandidateCaptureGeneration", 7L);
            setField(controller, "mCaptureGeneration", 7L);
            setField(controller, "mLastAnalyzedCaptureGeneration", 7L);
            setField(controller, "mCandidateConfirmations", 2);

            Method method = YkaAutoCaptureController.class.getDeclaredMethod(
                    "scheduleRetainedCandidateLocked", boolean.class);
            method.setAccessible(true);
            method.invoke(controller, false);

            Assert.assertSame(candidate, getField(controller, "mCandidateResult"));
            Assert.assertEquals(fingerprint,
                    getField(controller, "mCandidateFingerprint"));
            Assert.assertEquals(2, getField(controller, "mCandidateConfirmations"));
            Assert.assertNotNull(getField(controller, "mPendingTask"));
        } finally {
            controller.close();
        }
    }

    @Test public void targetDataWithoutASpoolCannotPublishAnOlderCandidate() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        TerminalListener listener = new TerminalListener();
        try(YkaAutoCaptureController controller = new YkaAutoCaptureController(context, listener)) {
            armStableCandidate(controller);
            Path directory = new File(context.getCacheDir(), "yka-auto-capture").toPath();
            Files.delete(directory);
            Files.createFile(directory);
            try {
                YkaAutoCaptureController.OfferResult unrelated =
                        controller.offerResult(tcpPacketBlock(443));
                Assert.assertFalse(unrelated.matchedTarget);
                Assert.assertFalse((boolean)getField(controller, "mCompleted"));

                YkaAutoCaptureController.OfferResult target =
                        controller.offerResult(tcpPacketBlock(controller.primaryServicePort()));
                Assert.assertTrue(target.matchedTarget);
                assertInputLoss(controller, listener, "append PCAPNG analysis data");
            } finally {
                Files.delete(directory);
            }
        }
    }

    @Test public void unreadableSpooledWindowCannotPublishAnOlderCandidate() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        TerminalListener listener = new TerminalListener();
        try(YkaAutoCaptureController controller = new YkaAutoCaptureController(context, listener)) {
            armStableCandidate(controller);
            YkaPcapNgRollingSpool spool = (YkaPcapNgRollingSpool)getField(controller, "mSpool");
            spool.append(tcpPacketBlock(controller.primaryServicePort()));
            YkaPcapNgRollingSpool.Segment segment = spool.takeForAnalysis();
            Files.write(segment.file.toPath(), new byte[0]);
            readySegments(spool).addFirst(segment);
            setField(controller, "mCaptureGeneration", 8L);

            Method analyze = YkaAutoCaptureController.class.getDeclaredMethod("analyzeLatest",
                    long.class);
            analyze.setAccessible(true);
            analyze.invoke(controller, (long)getField(controller, "mTaskGeneration"));

            assertInputLoss(controller, listener, "read PCAPNG analysis window");
        }
    }

    @Test public void truncatedChunkWithKnownTargetDataCannotPublishAnOlderCandidate()
            throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        TerminalListener listener = new TerminalListener();
        try(YkaAutoCaptureController controller = new YkaAutoCaptureController(context, listener)) {
            armStableCandidate(controller);
            byte[] target = tcpPacketBlock(controller.primaryServicePort());
            YkaPcapNgRollingSpool spool = (YkaPcapNgRollingSpool)getField(controller, "mSpool");
            spool.append(target);
            setField(controller, "mCaptureGeneration", 8L);
            // The incomplete suffix forces the filter to reject the preceding complete packet too.
            byte[] incompleteChunk = Arrays.copyOf(target, target.length + 1);
            Assert.assertTrue(controller.offerResult(incompleteChunk).matchedTarget);
            assertInputLoss(controller, listener, "filter target packets");
            Assert.assertEquals(true, listener.diagnostics.get("pending_input"));
            Assert.assertEquals(8L, listener.diagnostics.get("capture_generation"));
            Assert.assertEquals((long)target.length, listener.diagnostics.get("spooled_input_bytes"));
        }
    }

    @Test public void damageAheadOfTargetDataCannotPublishAnOlderCandidate() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        TerminalListener listener = new TerminalListener();
        try(YkaAutoCaptureController controller = new YkaAutoCaptureController(context, listener)) {
            armStableCandidate(controller);
            byte[] target = tcpPacketBlock(controller.primaryServicePort());
            // The tail of a block that the previous flush split. Framing is lost from the
            // first byte, so the filter cannot see the target packet behind it.
            byte[] damaged = new byte[target.length + 1];
            System.arraycopy(target, 0, damaged, 1, target.length);
            Assert.assertFalse(controller.offerResult(damaged).matchedTarget);
            assertInputLoss(controller, listener, "filter target packets");
        }
    }

    @Test public void damagedChunkBeforeAnyTargetDataIsStillIgnored() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        TerminalListener listener = new TerminalListener();
        try(YkaAutoCaptureController controller = new YkaAutoCaptureController(context, listener)) {
            YkaPcapNgRollingSpool spool = (YkaPcapNgRollingSpool)getField(controller, "mSpool");
            spool.setHeader(pcapngHeader());
            setField(controller, "mHeaderAdded", true);

            Assert.assertTrue(controller.offerResult(new byte[13]).accepted);
            Assert.assertFalse((boolean)getField(controller, "mCompleted"));
            Assert.assertFalse(listener.terminal.await(200, TimeUnit.MILLISECONDS));

            // Once a target packet has reached the spool, the same damage is lost input.
            Assert.assertTrue(controller.offerResult(
                    tcpPacketBlock(controller.primaryServicePort())).matchedTarget);
            controller.offerResult(new byte[13]);
            Assert.assertTrue(listener.terminal.await(5, TimeUnit.SECONDS));
            Assert.assertEquals(0, listener.successes.get());
            Assert.assertTrue(listener.reason.get(), listener.reason.get().startsWith(
                    YkaAutoCaptureController.FAILURE_ANALYSIS_INPUT_LOST + ":"));
        }
    }

    @Test public void bareAcknowledgementsWaitForPayloadOrTheIdleLimit()
            throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        try(YkaAutoCaptureController controller = new YkaAutoCaptureController(
                context, new NoOpListener())) {
            YkaPcapNgRollingSpool spool = (YkaPcapNgRollingSpool)getField(controller, "mSpool");
            spool.setHeader(pcapngHeader());
            setField(controller, "mHeaderAdded", true);
            int port = controller.primaryServicePort();

            synchronized(getField(controller, "mLock")) {
                Assert.assertTrue(controller.offerResult(
                        tcpPacketBlock(40000, port, 0x10, new byte[0])).matchedTarget);
                ScheduledFuture<?> idle = (ScheduledFuture<?>)getField(controller, "mPendingTask");
                Assert.assertNotNull(idle);
                Assert.assertTrue(controller.offerResult(
                        tcpPacketBlock(port, 40000, 0x10, new byte[0])).matchedTarget);
                Assert.assertSame(idle, getField(controller, "mPendingTask"));
                Assert.assertTrue(idle.getDelay(TimeUnit.MILLISECONDS) > 1_000);
                Assert.assertTrue(spool.hasPendingData());
                Assert.assertEquals(2L, getField(controller, "mCaptureGeneration"));

                Assert.assertTrue(controller.offerResult(
                        tcpPacketBlock(port, 40000, 0x18, new byte[]{4})).matchedTarget);
                ScheduledFuture<?> prompt = (ScheduledFuture<?>)getField(controller, "mPendingTask");
                Assert.assertNotSame(idle, prompt);
                Assert.assertTrue(idle.isCancelled());
                Assert.assertTrue(prompt.getDelay(TimeUnit.MILLISECONDS) <= 500);
            }
            Assert.assertTrue(YkaAutoCaptureController.shouldStartAnalysis(false, true));
            Assert.assertFalse(YkaAutoCaptureController.shouldStartAnalysis(false, false));
        }
    }

    @Test public void reportsOnceWhenEveryConnectionBeganBeforeTheAnalyzableRange()
            throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        AtomicInteger exceeded = new AtomicInteger();
        YkaAutoCaptureController.Listener listener = new YkaAutoCaptureController.Listener() {
            @Override public void onDecodableRangeExceeded() { exceeded.incrementAndGet(); }
            @Override public void onSuccess(YkaAutoCaptureProcessor.Result result) {
                Assert.fail("unexpected capture success");
            }
            @Override public void onFailure(String reason) {
                Assert.fail("unexpected capture failure: " + reason);
            }
        };
        try(YkaAutoCaptureController controller = new YkaAutoCaptureController(context, listener)) {
            YkaPcapNgRollingSpool spool = (YkaPcapNgRollingSpool)getField(controller, "mSpool");
            spool.setHeader(pcapngHeader());
            setField(controller, "mHeaderAdded", true);
            Method analyze = YkaAutoCaptureController.class.getDeclaredMethod("analyzeLatest",
                    long.class);
            analyze.setAccessible(true);
            int filler = 5 * 1024 * 1024;

            // One window still holds the session from its first byte: nothing to report.
            spool.append(pcapngBlock(0x40000001, filler));
            analyze.invoke(controller, (long)getField(controller, "mTaskGeneration"));
            Assert.assertEquals(0, exceeded.get());

            // The next block seals that window. While the sealed window waits for its
            // own pass, the session start is still readable.
            spool.append(pcapngBlock(0x40000002, filler));
            Assert.assertEquals(0L, spool.analysisStartOffset());
            analyze.invoke(controller, (long)getField(controller, "mTaskGeneration"));
            Assert.assertTrue(spool.analysisStartOffset() > 0L);
            Assert.assertEquals(1, exceeded.get());

            analyze.invoke(controller, (long)getField(controller, "mTaskGeneration"));
            Assert.assertEquals(1, exceeded.get());
        }
    }

    @Test public void connectionOpenedInsideTheWindowKeepsTheRangeUsable() {
        Assert.assertFalse(YkaAutoCaptureController.decodableRangeExceeded(0L, 0L));
        Assert.assertFalse(YkaAutoCaptureController.decodableRangeExceeded(4096L, 4096L));
        Assert.assertFalse(YkaAutoCaptureController.decodableRangeExceeded(4096L, 9000L));
        Assert.assertTrue(YkaAutoCaptureController.decodableRangeExceeded(4097L, 4096L));
    }

    @Test public void terminalCallbackIsDeliveredExactlyOnce() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        TerminalListener listener = new TerminalListener();
        try(YkaAutoCaptureController controller = new YkaAutoCaptureController(context, listener)) {
            armStableCandidate(controller);
            completeCandidateFromTimer(controller);
            Assert.assertEquals("stable_candidate", listener.diagnostics.get("terminal_path"));
            Assert.assertEquals(7L, listener.diagnostics.get("capture_generation"));
            Assert.assertEquals(7L, listener.diagnostics.get("last_analysis_generation"));
            Assert.assertEquals(7L, listener.diagnostics.get("candidate_generation"));
            Assert.assertEquals(false, listener.diagnostics.get("pending_input"));

            Method success = YkaAutoCaptureController.class.getDeclaredMethod(
                    "deliverSuccess", YkaAutoCaptureController.Listener.class,
                    YkaAutoCaptureProcessor.Result.class, long.class, Map.class);
            success.setAccessible(true);
            success.invoke(controller, listener, getField(controller, "mCandidateResult"),
                    1_200L, Collections.emptyMap());

            Assert.assertEquals(1, listener.diagnosticCallbacks.get());
            Assert.assertEquals(1, listener.successes.get());
            Assert.assertNull(listener.reason.get());
        }
    }

    @Test public void retainedCandidateReportsItsOlderInputGeneration() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        TerminalListener listener = new TerminalListener();
        try(YkaAutoCaptureController controller = new YkaAutoCaptureController(context, listener)) {
            armStableCandidate(controller);
            setField(controller, "mCaptureGeneration", 8L);
            setField(controller, "mLastAnalyzedCaptureGeneration", 8L);

            completeCandidateFromTimer(controller);

            Assert.assertEquals(1, listener.successes.get());
            Assert.assertEquals("retained_after_newer_input",
                    listener.diagnostics.get("terminal_path"));
            Assert.assertEquals(7L, listener.diagnostics.get("candidate_generation"));
            Assert.assertEquals(8L, listener.diagnostics.get("last_analysis_generation"));
            Assert.assertEquals(8L, listener.diagnostics.get("capture_generation"));
            Assert.assertEquals(false, listener.diagnostics.get("pending_input"));
        }
    }

    @Test(timeout = 20000L)
    public void finalAnalysisTimeoutReportsRetainedCandidate() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        TerminalListener listener = new TerminalListener();
        CountDownLatch release = new CountDownLatch(1);
        try(YkaAutoCaptureController controller = new YkaAutoCaptureController(context, listener)) {
            armStableCandidate(controller);
            ExecutorService workers = (ExecutorService)getField(controller, "mCandidateWorkers");
            CountDownLatch occupied = new CountDownLatch(2);
            // Keep both workers occupied so the real analysis race reaches its deadline.
            for(int i = 0; i < 2; i++) {
                workers.submit(() -> {
                    occupied.countDown();
                    try {
                        release.await();
                    } catch(InterruptedException interrupted) {
                        Thread.currentThread().interrupt();
                    }
                });
            }
            Assert.assertTrue(occupied.await(5, TimeUnit.SECONDS));
            YkaPcapNgRollingSpool spool = (YkaPcapNgRollingSpool)getField(controller, "mSpool");
            byte[] packet = tcpPacketBlock(controller.primaryServicePort());
            spool.append(packet);
            setField(controller, "mCaptureGeneration", 8L);
            // Start at the final attempt after the one allowed retry.
            setField(controller, "mAnalysisTimeoutRetries", 1);
            Method analyze = YkaAutoCaptureController.class.getDeclaredMethod("analyzeLatest",
                    long.class);
            analyze.setAccessible(true);
            analyze.invoke(controller, (long)getField(controller, "mTaskGeneration"));

            Assert.assertEquals(1, listener.successes.get());
            Assert.assertEquals("analysis_timeout", listener.lastOutcome);
            Assert.assertEquals("retained_after_timeout",
                    listener.diagnostics.get("terminal_path"));
            Assert.assertEquals(1, listener.diagnostics.get("consecutive_timeout_retries"));
            Assert.assertEquals(7L, listener.diagnostics.get("candidate_generation"));
            Assert.assertEquals(8L, listener.diagnostics.get("last_analysis_generation"));
            Assert.assertEquals(8L, listener.diagnostics.get("capture_generation"));
            Assert.assertEquals((long)packet.length, listener.diagnostics.get("spooled_input_bytes"));
            Assert.assertEquals(pcapngHeader().length + packet.length,
                    listener.diagnostics.get("last_analysis_window_bytes"));
        } finally {
            release.countDown();
        }
    }

    @Test public void finalizationFreezesTheCaptureWatermark() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        YkaAutoCaptureController controller = new YkaAutoCaptureController(
                context, new NoOpListener());
        try {
            setField(controller, "mFinalizingCandidate", true);
            long generation = (long)getField(controller, "mCaptureGeneration");

            Assert.assertTrue(controller.offer(new byte[]{1, 2, 3, 4}));

            Assert.assertEquals(generation,
                    ((Long)getField(controller, "mCaptureGeneration")).longValue());
            YkaPcapNgRollingSpool spool = (YkaPcapNgRollingSpool)getField(
                    controller, "mSpool");
            Assert.assertFalse(spool.hasPendingData());
        } finally {
            controller.close();
        }
    }

    @Test public void terminalFailureToleratesAnAlreadyClosedCoordinator()
            throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        YkaAutoCaptureController controller = new YkaAutoCaptureController(
                context, new NoOpListener());
        try {
            ScheduledExecutorService coordinator = (ScheduledExecutorService)getField(
                    controller, "mCoordinator");
            coordinator.shutdownNow();
            Method stop = YkaAutoCaptureController.class.getDeclaredMethod(
                    "stopLocked", String.class);
            stop.setAccessible(true);

            stop.invoke(controller, "test terminal failure");

            Assert.assertTrue((boolean)getField(controller, "mCompleted"));
        } finally {
            controller.close();
        }
    }

    private static void completeCandidateFromTimer(YkaAutoCaptureController controller)
            throws Exception {
        Method complete = YkaAutoCaptureController.class.getDeclaredMethod(
                "completeCandidateIfStable", long.class, String.class, long.class);
        complete.setAccessible(true);
        complete.invoke(controller, getField(controller, "mTaskGeneration"),
                getField(controller, "mCandidateFingerprint"),
                getField(controller, "mCandidateCaptureGeneration"));
    }

    private static void armStableCandidate(YkaAutoCaptureController controller) throws Exception {
        YkaPcapNgRollingSpool spool = (YkaPcapNgRollingSpool)getField(controller, "mSpool");
        spool.setHeader(pcapngHeader());
        setField(controller, "mHeaderAdded", true);
        YkaAutoCaptureProcessor.Result candidate = result("profile", "configuration");
        setField(controller, "mCandidateResult", candidate);
        setField(controller, "mCandidateFingerprint", YkaAutoCaptureController.candidateFingerprint(
                candidate.accountBindingSha256, candidate.canonicalSha256,
                candidate.c2Base64Sha256, candidate.parserMode, candidate.analysisSource));
        setField(controller, "mCandidateSinceNanos",
                System.nanoTime() - TimeUnit.SECONDS.toNanos(2));
        setField(controller, "mCandidateCaptureGeneration", 7L);
        setField(controller, "mCaptureGeneration", 7L);
        setField(controller, "mLastAnalyzedCaptureGeneration", 7L);
        setField(controller, "mCandidateConfirmations", 2);
    }

    private static void assertSizeLimit(TerminalListener listener) throws Exception {
        Assert.assertTrue(listener.terminal.await(5, TimeUnit.SECONDS));
        Assert.assertTrue(listener.reason.get(), listener.reason.get().startsWith(
                YkaAutoCaptureController.FAILURE_SESSION_LIMIT + ":"));
    }

    private static void assertInputLoss(YkaAutoCaptureController controller,
                                        TerminalListener listener, String operation)
            throws Exception {
        Assert.assertTrue("no terminal callback after input loss",
                listener.terminal.await(5, TimeUnit.SECONDS));
        Assert.assertEquals(0, listener.successes.get());
        Assert.assertNotNull(listener.reason.get());
        Assert.assertTrue(listener.reason.get(), listener.reason.get().startsWith(
                YkaAutoCaptureController.FAILURE_ANALYSIS_INPUT_LOST + ":"));
        Assert.assertTrue(listener.reason.get(), listener.reason.get().contains(operation));
        Assert.assertEquals(1, listener.diagnosticCallbacks.get());
        Assert.assertEquals("input_lost", listener.diagnostics.get("terminal_path"));
        Assert.assertEquals(7L, listener.diagnostics.get("candidate_generation"));
        Assert.assertEquals(2, listener.diagnostics.get("candidate_confirmations"));
        Assert.assertTrue((boolean)getField(controller, "mCompleted"));
        Assert.assertNull(getField(controller, "mCandidateResult"));
        Assert.assertNull(getField(controller, "mPendingTask"));
    }

    @SuppressWarnings("unchecked")
    private static Deque<YkaPcapNgRollingSpool.Segment> readySegments(YkaPcapNgRollingSpool spool)
            throws Exception {
        return (Deque<YkaPcapNgRollingSpool.Segment>)getField(spool, "mReady");
    }

    private static Object getField(Object target, String name) throws Exception {
        Field field = target.getClass().getDeclaredField(name);
        field.setAccessible(true);
        return field.get(target);
    }

    private static void setBooleanField(Object target, String name, boolean value)
            throws Exception {
        Field field = YkaAutoCaptureController.class.getDeclaredField(name);
        field.setAccessible(true);
        field.setBoolean(target, value);
    }

    private static void setField(Object target, String name, Object value) throws Exception {
        Field field = YkaAutoCaptureController.class.getDeclaredField(name);
        field.setAccessible(true);
        field.set(target, value);
    }

    @SuppressWarnings("unchecked")
    private static YkaAutoCaptureProcessor.Result result(String parserMode,
                                                         String analysisSource)
            throws Exception {
        Constructor<YkaAutoCaptureProcessor.Result> constructor =
                (Constructor<YkaAutoCaptureProcessor.Result>)
                        YkaAutoCaptureProcessor.Result.class.getDeclaredConstructors()[0];
        constructor.setAccessible(true);
        String hash = String.join("", Collections.nCopies(64, "A"));
        return constructor.newInstance(new JsonObject(), "{}", "AQAB",
                Collections.emptyList(), "123456", hash, hash, hash, hash,
                parserMode, "configuration", analysisSource, "config-id", 1L,
                hash, "dictionary-id", 1L, hash, 1, 1, hash);
    }

    private static final class TerminalListener implements YkaAutoCaptureController.Listener {
        final AtomicInteger diagnosticCallbacks = new AtomicInteger();
        final AtomicInteger successes = new AtomicInteger();
        final AtomicReference<String> reason = new AtomicReference<>();
        final CountDownLatch terminal = new CountDownLatch(1);
        Map<String, Object> diagnostics;
        String lastOutcome;

        @Override public void onAnalysisOutcome(String outcome) {
            lastOutcome = outcome;
        }

        @Override public void onAnalysisFinished(Map<String, Object> diagnostics) {
            this.diagnostics = diagnostics;
            diagnosticCallbacks.incrementAndGet();
        }

        @Override public void onSuccess(YkaAutoCaptureProcessor.Result result) {
            Assert.assertNotNull(diagnostics);
            successes.incrementAndGet();
            terminal.countDown();
        }

        @Override public void onFailure(String failure) {
            Assert.assertNotNull(diagnostics);
            reason.set(failure);
            terminal.countDown();
        }
    }

    private static final class NoOpListener implements YkaAutoCaptureController.Listener {
        @Override public void onSuccess(YkaAutoCaptureProcessor.Result result) { }

        @Override public void onFailure(String reason) { }
    }

    private static byte[] pcapngHeader() {
        byte[] header = new byte[48];
        ByteBuffer buffer = ByteBuffer.wrap(header).order(ByteOrder.LITTLE_ENDIAN);
        buffer.putInt(0x0A0D0D0A).putInt(28).putInt(0x1A2B3C4D);
        buffer.putShort((short)1).putShort((short)0).putLong(-1L).putInt(28);
        buffer.putInt(1).putInt(20).putShort((short)101).putShort((short)0);
        buffer.putInt(65535).putInt(20);
        return header;
    }

    private static byte[] tcpPacketBlock(int destinationPort) {
        return tcpPacketBlock(40000, destinationPort, 0, new byte[0]);
    }

    private static byte[] tcpPacketBlock(int sourcePort, int destinationPort, int flags,
                                         byte[] payload) {
        int packetLength = 40 + payload.length;
        int packet = 28;
        byte[] block = pcapngBlock(6, 32 + ((packetLength + 3) & ~3));
        ByteBuffer buffer = ByteBuffer.wrap(block).order(ByteOrder.LITTLE_ENDIAN);
        buffer.putInt(20, packetLength).putInt(24, packetLength);
        buffer.order(ByteOrder.BIG_ENDIAN);
        buffer.put(packet, (byte)0x45);
        buffer.putShort(packet + 2, (short)packetLength);
        buffer.put(packet + 9, (byte)6);
        buffer.putShort(packet + 20, (short)sourcePort);
        buffer.putShort(packet + 22, (short)destinationPort);
        buffer.put(packet + 32, (byte)0x50);
        buffer.put(packet + 33, (byte)flags);
        System.arraycopy(payload, 0, block, packet + 40, payload.length);
        return block;
    }

    private static byte[] pcapngBlock(int type, int length) {
        byte[] block = new byte[length];
        ByteBuffer buffer = ByteBuffer.wrap(block).order(ByteOrder.LITTLE_ENDIAN);
        buffer.putInt(type).putInt(length);
        buffer.putInt(length - 4, length);
        return block;
    }
}
