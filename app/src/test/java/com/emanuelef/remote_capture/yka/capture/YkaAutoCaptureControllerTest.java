package com.emanuelef.remote_capture.yka.capture;

import org.junit.Assert;
import org.junit.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

public class YkaAutoCaptureControllerTest {
    @Test public void fullSessionLimitAllowsAtLeast256Mib() {
        Assert.assertTrue(YkaAutoCaptureController.MAX_SESSION_CAPTURE_BYTES
                >= 256 * 1024 * 1024);
    }

    @Test public void candidateFingerprintTracksCanonicalAndTransportContent() {
        List<String> warnings = List.of("visible warning");
        String baseline = YkaAutoCaptureController.candidateFingerprint(
                "binding", "canonical-a", "j1-a", warnings);

        Assert.assertEquals(baseline, YkaAutoCaptureController.candidateFingerprint(
                "binding", "canonical-a", "j1-a", warnings));
        Assert.assertNotEquals(baseline, YkaAutoCaptureController.candidateFingerprint(
                "binding", "canonical-b", "j1-a", warnings));
        Assert.assertNotEquals(baseline, YkaAutoCaptureController.candidateFingerprint(
                "binding", "canonical-a", "j1-b", warnings));
        Assert.assertNotEquals(baseline, YkaAutoCaptureController.candidateFingerprint(
                "binding", "canonical-a", "j1-a", List.of("changed warning")));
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

    @Test public void captureSnapshotIsAssembledWithoutChangingChunkOrder() {
        Assert.assertArrayEquals(new byte[]{1, 2, 3, 4},
                YkaAutoCaptureController.assembleSnapshot(
                        List.of(new byte[]{1, 2}, new byte[]{3}, new byte[]{4}), 4));
    }

    @Test(expected = IllegalArgumentException.class)
    public void captureSnapshotRejectsLengthMismatch() {
        YkaAutoCaptureController.assembleSnapshot(
                List.of(new byte[]{1, 2}, new byte[]{3}), 4);
    }
}
