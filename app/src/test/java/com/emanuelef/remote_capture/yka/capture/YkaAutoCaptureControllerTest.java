package com.emanuelef.remote_capture.yka.capture;

import org.junit.Assert;
import org.junit.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.Arrays;

public class YkaAutoCaptureControllerTest {
    @Test public void fullSessionLimitAllows512MibOfDownloadNoise() {
        Assert.assertEquals(512 * 1024 * 1024,
                YkaAutoCaptureController.MAX_SESSION_CAPTURE_BYTES);
    }

    @Test public void candidateFingerprintTracksOnlyImportIdentityAndTransportContent() {
        String baseline = YkaAutoCaptureController.candidateFingerprint(
                "binding", "canonical-a", "j1-a");

        Assert.assertEquals(baseline, YkaAutoCaptureController.candidateFingerprint(
                "binding", "canonical-a", "j1-a"));
        Assert.assertNotEquals(baseline, YkaAutoCaptureController.candidateFingerprint(
                "binding", "canonical-b", "j1-a"));
        Assert.assertNotEquals(baseline, YkaAutoCaptureController.candidateFingerprint(
                "binding", "canonical-a", "j1-b"));
    }

    @Test public void candidateStateFingerprintResetsWhenParserProvenanceChanges() {
        String fallback = YkaAutoCaptureController.candidateFingerprint(
                "binding", "canonical", "j1", "content_fallback", "built_in");
        String profile = YkaAutoCaptureController.candidateFingerprint(
                "binding", "canonical", "j1", "profile", "configuration");

        Assert.assertNotEquals(fallback, profile);
        Assert.assertEquals(profile, YkaAutoCaptureController.candidateFingerprint(
                "binding", "canonical", "j1", "profile", "configuration"));
    }

    @Test public void protocolCandidateHasPriorityBeforeAssetSource() {
        Assert.assertTrue(YkaAutoCaptureController.candidatePriority(
                "profile", YkaAutoCaptureProcessor.SOURCE_BUILT_IN)
                > YkaAutoCaptureController.candidatePriority(
                "content_fallback", YkaAutoCaptureProcessor.SOURCE_CONFIGURATION));
        Assert.assertTrue(YkaAutoCaptureController.candidatePriority(
                "profile", YkaAutoCaptureProcessor.SOURCE_CONFIGURATION)
                > YkaAutoCaptureController.candidatePriority(
                "profile", YkaAutoCaptureProcessor.SOURCE_BUILT_IN));
    }

    @Test public void captureLimitCheckFailsClosedBeforeIntegerOverflow() {
        Assert.assertFalse(YkaAutoCaptureController.wouldExceedCaptureLimit(1024, 2048));
        Assert.assertFalse(YkaAutoCaptureController.wouldExceedCaptureLimit(
                8 * 1024 * 1024 - 1, 1));
        Assert.assertTrue(YkaAutoCaptureController.wouldExceedCaptureLimit(
                8 * 1024 * 1024, 1));
        Assert.assertTrue(YkaAutoCaptureController.wouldExceedCaptureLimit(
                Integer.MAX_VALUE, Integer.MAX_VALUE));
        Assert.assertTrue(YkaAutoCaptureController.wouldExceedCaptureLimit(-1, 1));
    }

    @Test public void activeProfileSelectsTheCaptureLocatorPort() throws Exception {
        String profiles = new String(Files.readAllBytes(
                Path.of("src/main/assets/yka/YKACompatibilityProfiles.json")),
                StandardCharsets.UTF_8);
        Assert.assertEquals(9227,
                YkaAutoCaptureController.primaryServicePort(profiles));
    }

    @Test public void captureBufferAppendsOnlyNewChunksInOrder() {
        byte[] buffer = new byte[4];
        int used = YkaAutoCaptureController.appendCaptureBytes(
                buffer, 0, new byte[]{1, 2});
        used = YkaAutoCaptureController.appendCaptureBytes(
                buffer, used, new byte[]{3});
        used = YkaAutoCaptureController.appendCaptureBytes(
                buffer, used, new byte[]{4});
        Assert.assertEquals(4, used);
        Assert.assertArrayEquals(new byte[]{1, 2, 3, 4}, buffer);
    }

    @Test public void lateHeaderIsPrependedBeforeBufferedCaptureChunks() {
        byte[] buffer = new byte[5];
        int used = YkaAutoCaptureController.appendCaptureBytes(
                buffer, 0, new byte[]{1, 2});
        used = YkaAutoCaptureController.appendCaptureBytes(
                buffer, used, new byte[]{3});
        used = YkaAutoCaptureController.prependCaptureBytes(
                buffer, used, new byte[]{9, 8});
        Assert.assertEquals(5, used);
        Assert.assertArrayEquals(new byte[]{9, 8, 1, 2, 3}, buffer);
    }

    @Test public void candidateNeedsPresenceTwoConfirmationsAndStableWindow() {
        Assert.assertFalse(YkaAutoCaptureController.candidateReady(1200, 1));
        Assert.assertFalse(YkaAutoCaptureController.candidateReady(1199, 2));
        Assert.assertTrue(YkaAutoCaptureController.candidateReady(1200, 2));
        Assert.assertFalse(YkaAutoCaptureController.candidateCanBePublished(
                false, 10_000, 10));
        Assert.assertFalse(YkaAutoCaptureController.candidateCanBePublished(
                true, 1_199, 2));
        Assert.assertFalse(YkaAutoCaptureController.candidateCanBePublished(
                true, 1_200, 1));
        Assert.assertTrue(YkaAutoCaptureController.candidateCanBePublished(
                true, 1_200, 2));
    }

    @Test public void timerCannotPublishBeforeAllCapturedDataWasAnalyzed() {
        Assert.assertFalse(YkaAutoCaptureController.candidateCanCompleteFromTimer(
                true, 2, 4, 5, false, false));
        Assert.assertFalse(YkaAutoCaptureController.candidateCanCompleteFromTimer(
                true, 2, 5, 5, true, false));
        Assert.assertFalse(YkaAutoCaptureController.candidateCanCompleteFromTimer(
                true, 2, 5, 5, false, true));
        Assert.assertTrue(YkaAutoCaptureController.candidateCanCompleteFromTimer(
                true, 2, 5, 5, false, false));
    }

    @Test public void truncationDoesNotBypassCandidatePublicationGate() {
        Assert.assertFalse(YkaAutoCaptureController.candidateCanBePublished(
                true, 0, 1));
        Assert.assertFalse(YkaAutoCaptureController.candidateCanBePublished(
                true, 1_199, 2));
        Assert.assertFalse(YkaAutoCaptureController.candidateCanBePublished(
                true, 9_999, 1));
        Assert.assertTrue(YkaAutoCaptureController.candidateCanBePublished(
                true, 1_200, 2));
    }

    @Test public void failedAnalysisUsesGeometricCaptureGrowthThreshold() {
        Assert.assertEquals(64 * 1024,
                YkaAutoCaptureController.nextAnalysisThreshold(0));
        Assert.assertEquals(192 * 1024,
                YkaAutoCaptureController.nextAnalysisThreshold(128 * 1024));
        Assert.assertEquals(8 * 1024 * 1024,
                YkaAutoCaptureController.nextAnalysisThreshold(7 * 1024 * 1024));
    }

    @Test public void capacityRecoveryUsesBoundedExponentialBackoff() {
        Assert.assertEquals(75L,
                YkaAutoCaptureController.capacityRetryDelayMillis(1));
        Assert.assertEquals(150L,
                YkaAutoCaptureController.capacityRetryDelayMillis(2));
        Assert.assertEquals(1200L,
                YkaAutoCaptureController.capacityRetryDelayMillis(5));
        Assert.assertEquals(1200L,
                YkaAutoCaptureController.capacityRetryDelayMillis(8));
        Assert.assertTrue(YkaAutoCaptureController.capacityRetryAllowed(8));
        Assert.assertFalse(YkaAutoCaptureController.capacityRetryAllowed(9));
        Assert.assertEquals(0,
                YkaAutoCaptureController.capacityRetryStateAfterOutcome(false, 8));
        Assert.assertEquals(8,
                YkaAutoCaptureController.capacityRetryStateAfterOutcome(true, 8));
    }

    @Test public void analysisTimeoutRetryNeedsNewDataAndUnusedSessionBudget() {
        Assert.assertEquals(1, YkaAutoCaptureController.ANALYSIS_TIMEOUT_RETRY_LIMIT);
        Assert.assertTrue(YkaAutoCaptureController.analysisTimeoutRetryAllowed(true, 0));
        Assert.assertFalse(YkaAutoCaptureController.analysisTimeoutRetryAllowed(false, 0));
        Assert.assertFalse(YkaAutoCaptureController.analysisTimeoutRetryAllowed(true, 1));
    }

    @Test public void capacityRetryDoesNotConsumeAnalysisTimeoutBudget() {
        Assert.assertTrue(YkaAutoCaptureController.analysisTimeoutRetryAllowed(true, 0));
        Assert.assertEquals(8,
                YkaAutoCaptureController.capacityRetryStateAfterOutcome(true, 8));
        Assert.assertTrue(YkaAutoCaptureController.analysisTimeoutRetryAllowed(true, 0));
    }

    @Test(expected = IllegalArgumentException.class)
    public void capacityRecoveryRejectsUnboundedRetryNumber() {
        YkaAutoCaptureController.capacityRetryDelayMillis(9);
    }

    @Test public void nativeLimitCannotStartASecondConcurrentAnalysis() {
        Assert.assertTrue(YkaAutoCaptureController.shouldScheduleLimitAnalysis(
                true, false));
        Assert.assertFalse(YkaAutoCaptureController.shouldScheduleLimitAnalysis(
                true, true));
        Assert.assertFalse(YkaAutoCaptureController.shouldScheduleLimitAnalysis(
                false, false));
    }

    @Test public void publishedCapturePrefixStaysStableWhileSuffixIsAppended()
            throws Exception {
        int prefixLength = 64 * 1024;
        byte[] buffer = new byte[512 * 1024];
        for(int index = 0; index < prefixLength; index++)
            buffer[index] = (byte)(index & 0xff);
        byte[] expectedHash = sha256(buffer, prefixLength);
        Thread writer = new Thread(() -> {
            int used = prefixLength;
            byte[] chunk = new byte[1024];
            Arrays.fill(chunk, (byte)0x5a);
            while(used < buffer.length)
                used = YkaAutoCaptureController.appendCaptureBytes(
                        buffer, used, chunk);
        });
        writer.start();
        while(writer.isAlive())
            Assert.assertArrayEquals(expectedHash, sha256(buffer, prefixLength));
        writer.join();
        Assert.assertArrayEquals(expectedHash, sha256(buffer, prefixLength));
    }

    @Test(expected = IllegalArgumentException.class)
    public void captureBufferRejectsOverflow() {
        YkaAutoCaptureController.appendCaptureBytes(
                new byte[2], 1, new byte[]{2, 3});
    }

    private static byte[] sha256(byte[] value, int length) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(value, 0, length);
            return digest.digest();
        } catch(Exception error) {
            throw new AssertionError(error);
        }
    }
}
