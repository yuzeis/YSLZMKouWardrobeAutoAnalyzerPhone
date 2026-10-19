package com.emanuelef.remote_capture.yka.capture;

import android.content.Context;

import androidx.test.core.app.ApplicationProvider;

import com.google.gson.JsonObject;

import org.junit.Assert;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Collections;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.atomic.AtomicInteger;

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

    @Test public void terminalCallbackIsDeliveredExactlyOnce() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        AtomicInteger successes = new AtomicInteger();
        AtomicInteger failures = new AtomicInteger();
        YkaAutoCaptureController.Listener listener = new YkaAutoCaptureController.Listener() {
            @Override public void onSuccess(YkaAutoCaptureProcessor.Result result) {
                successes.incrementAndGet();
            }

            @Override public void onFailure(String reason) {
                failures.incrementAndGet();
            }
        };
        YkaAutoCaptureController controller = new YkaAutoCaptureController(context, listener);
        try {
            Method success = YkaAutoCaptureController.class.getDeclaredMethod(
                    "deliverSuccess", YkaAutoCaptureController.Listener.class,
                    YkaAutoCaptureProcessor.Result.class, long.class);
            success.setAccessible(true);
            YkaAutoCaptureProcessor.Result candidate = result("profile", "configuration");

            success.invoke(controller, listener, candidate, 1_200L);
            success.invoke(controller, listener, candidate, 1_200L);

            Assert.assertEquals(1, successes.get());
            Assert.assertEquals(0, failures.get());
        } finally {
            controller.close();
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

    private static Object getField(Object target, String name) throws Exception {
        Field field = YkaAutoCaptureController.class.getDeclaredField(name);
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
                hash, "dictionary-id", 1L, hash, 1, hash);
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

    private static byte[] pcapngBlock(int type, int length) {
        byte[] block = new byte[length];
        ByteBuffer buffer = ByteBuffer.wrap(block).order(ByteOrder.LITTLE_ENDIAN);
        buffer.putInt(type).putInt(length);
        buffer.putInt(length - 4, length);
        return block;
    }
}
