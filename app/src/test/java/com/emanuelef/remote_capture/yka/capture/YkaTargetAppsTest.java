package com.emanuelef.remote_capture.yka.capture;

import org.junit.Assert;
import org.junit.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Set;

public class YkaTargetAppsTest {
    @Test public void realDeviceAndMumuVersionsPassByDefault() {
        Assert.assertNull(YkaTargetApps.compatibilityWarning(
                YkaTargetApps.TESTED_SIGNER_SHA256,
                YkaTargetApps.GENERAL_DEVICE_VERSION_CODE));
        Assert.assertNull(YkaTargetApps.compatibilityWarning(
                YkaTargetApps.TESTED_SIGNER_SHA256,
                YkaTargetApps.MUMU_COMPAT_VERSION_CODE));
    }

    @Test public void onlyASingleSeaPackageIsASeaTarget() {
        String sea = "com.archosaur.sea.yslzm.gp";
        Assert.assertTrue(YkaTargetApps.isSeaTarget(Collections.singleton(sea)));
        Assert.assertFalse(YkaTargetApps.isSeaTarget(
                Collections.singleton(YkaTargetApps.OFFICIAL_PACKAGE)));
        Assert.assertFalse(YkaTargetApps.isSeaTarget(new LinkedHashSet<>(
                Arrays.asList(sea, YkaTargetApps.OFFICIAL_PACKAGE))));
        Assert.assertFalse(YkaTargetApps.isSeaTarget(Collections.emptySet()));
        Assert.assertFalse(YkaTargetApps.isSeaTarget(null));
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

    @Test public void explicitlySelectedUnknownChannelIsAccepted() {
        Assert.assertNull(YkaTargetApps.validateTargetSelection(
                Collections.singleton("com.zulong.yslzm.channel")));
        Assert.assertTrue(YkaTargetApps.isLikelyPackageName(
                "com.zulong.yslzm.channel"));
        Assert.assertTrue(YkaTargetApps.isLikelyPackageName(
                "com.publisher.lifemakeover.beta"));
        Assert.assertTrue(YkaTargetApps.isLikelyPackageName(
                "com.publisher.life.makeover.beta"));
        Assert.assertFalse(YkaTargetApps.isLikelyPackageName(
                "com.tools.yslzmhelper"));
        Assert.assertFalse(YkaTargetApps.isLikelyPackageName(
                "com.publisher.lifemakeoverwiki"));
        Assert.assertFalse(YkaTargetApps.isLikelyPackageName(
                "com.publisher.lifemakeover.wiki"));
        Assert.assertFalse(YkaTargetApps.isLikelyPackageName(
                "com.tools.yslzm.wiki"));
        Assert.assertFalse(YkaTargetApps.isLikelyPackageName(
                "com.publisher.life.makeover.helper"));
        Assert.assertFalse(YkaTargetApps.isLikelyPackageName(
                "com.example.notes"));
    }

    @Test public void labelsRecognizeBothLocalizedGameNames() {
        Assert.assertTrue(YkaTargetApps.isLikelyLabel("以闪亮之名"));
        Assert.assertTrue(YkaTargetApps.isLikelyLabel("Life   Makeover"));
        Assert.assertFalse(YkaTargetApps.isLikelyLabel("以闪亮之名攻略"));
        Assert.assertFalse(YkaTargetApps.isLikelyLabel("Life Makeover Wiki"));
        Assert.assertFalse(YkaTargetApps.isLikelyLabel("Photo Editor"));
    }

    @Test public void targetSelectionRejectsEmptyOrMultiplePackages() {
        Assert.assertNotNull(YkaTargetApps.validateTargetSelection(Collections.emptySet()));
        Assert.assertNotNull(YkaTargetApps.validateTargetSelection(
                Collections.singleton("com.example.notes")));
        Assert.assertNotNull(YkaTargetApps.validateTargetSelection(new LinkedHashSet<>(
                Arrays.asList(YkaTargetApps.OFFICIAL_PACKAGE, "com.example.other"))));
    }

    @Test public void unknownFutureVersionAndSignerRemainCompatibilityWarnings() {
        String warning = YkaTargetApps.compatibilityWarning("different-signer", 2000L);
        Assert.assertNotNull(warning);
        Assert.assertTrue(warning.contains("signing certificate"));
        Assert.assertTrue(warning.contains("versionCode 2000"));
        Assert.assertNull(YkaTargetApps.validateTargetSelection(
                Collections.singleton("com.zulong.yslzm.channel")));
    }

    @Test public void customTargetRequiresCurrentExplicitConfirmation() {
        Set<String> selected = Collections.singleton("com.example.notes");
        Assert.assertNotNull(YkaTargetApps.validateCustomTargetConfirmation(
                "custom", "", selected));
        Assert.assertNotNull(YkaTargetApps.validateCustomTargetConfirmation(
                "custom", "com.example.other", selected));
        Assert.assertNull(YkaTargetApps.validateCustomTargetConfirmation(
                "custom", "com.example.notes", selected));
        Assert.assertNull(YkaTargetApps.validateCustomTargetConfirmation(
                "auto", "", selected));
    }

    @Test public void sharedUidCannotBeTreatedAsPackageIsolated() {
        Assert.assertFalse(YkaTargetApps.hasOtherPackagesForUid(
                "com.zulong.yslzm", new String[]{"com.zulong.yslzm"}));
        Assert.assertTrue(YkaTargetApps.hasOtherPackagesForUid(
                "com.zulong.yslzm",
                new String[]{"com.zulong.yslzm", "com.example.shared"}));
        Assert.assertFalse(YkaTargetApps.hasOtherPackagesForUid(
                "com.zulong.yslzm", null));
    }
}
