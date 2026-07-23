package com.emanuelef.remote_capture.yka.capture;

import org.junit.Assert;
import org.junit.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashSet;

public class YkaTargetAppsTest {
    @Test public void realDeviceAndMumuVersionsPassByDefault() {
        Assert.assertNull(YkaTargetApps.compatibilityWarning(
                YkaTargetApps.TESTED_SIGNER_SHA256,
                YkaTargetApps.GENERAL_DEVICE_VERSION_CODE));
        Assert.assertNull(YkaTargetApps.compatibilityWarning(
                YkaTargetApps.TESTED_SIGNER_SHA256,
                YkaTargetApps.MUMU_COMPAT_VERSION_CODE));
    }

    @Test public void futureVersionAndDifferentSignerAreWarningsNotBlockers() {
        String warning = YkaTargetApps.compatibilityWarning("different-signer", 2000L);

        Assert.assertNotNull(warning);
        Assert.assertTrue(warning.contains("signing certificate"));
        Assert.assertTrue(warning.contains("versionCode 2000"));
        Assert.assertNull(YkaTargetApps.validateTargetSelection(
                Collections.singleton(YkaTargetApps.OFFICIAL_PACKAGE)));
    }

    @Test public void missingSignerIsOnlyACompatibilityWarning() {
        String warning = YkaTargetApps.compatibilityWarning(
                null, YkaTargetApps.GENERAL_DEVICE_VERSION_CODE);

        Assert.assertNotNull(warning);
        Assert.assertTrue(warning.contains("unavailable"));
    }

    @Test public void targetSelectionStillRejectsWrongOrMultiplePackages() {
        Assert.assertNotNull(YkaTargetApps.validateTargetSelection(Collections.emptySet()));
        Assert.assertNotNull(YkaTargetApps.validateTargetSelection(
                Collections.singleton("com.example.other")));
        Assert.assertNotNull(YkaTargetApps.validateTargetSelection(new LinkedHashSet<>(
                Arrays.asList(YkaTargetApps.OFFICIAL_PACKAGE, "com.example.other"))));
    }
}
