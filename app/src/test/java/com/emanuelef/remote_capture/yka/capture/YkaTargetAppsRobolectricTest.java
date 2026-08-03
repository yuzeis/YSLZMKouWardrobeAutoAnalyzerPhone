package com.emanuelef.remote_capture.yka.capture;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.Signature;
import android.content.SharedPreferences;

import androidx.test.core.app.ApplicationProvider;
import androidx.preference.PreferenceManager;

import org.junit.After;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.Shadows;
import org.robolectric.annotation.Config;
import org.robolectric.shadows.ShadowPackageManager;

import java.util.Collections;
import java.util.Set;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 27)
public class YkaTargetAppsRobolectricTest {
    private static final String CHANNEL_PACKAGE = "com.zulong.yslzm.channel";
    private static final String LABEL_ONLY_PACKAGE = "com.publisher.fashiongame";
    private static final String UNRELATED_PACKAGE = "com.example.notes";
    private ShadowPackageManager packageManager;
    private Context context;
    private final Set<String> officialTarget =
            Collections.singleton(YkaTargetApps.OFFICIAL_PACKAGE);

    @Before public void setUp() {
        context = ApplicationProvider.getApplicationContext();
        packageManager = Shadows.shadowOf(context.getPackageManager());
    }

    @After public void tearDown() {
        packageManager.removePackage(YkaTargetApps.OFFICIAL_PACKAGE);
        packageManager.removePackage(CHANNEL_PACKAGE);
        packageManager.removePackage(LABEL_ONLY_PACKAGE);
        packageManager.removePackage(UNRELATED_PACKAGE);
    }

    @Test public void realDevice1049PassesInstalledTargetGate() {
        installOfficialPackage((int) YkaTargetApps.GENERAL_DEVICE_VERSION_CODE);

        Assert.assertNull(YkaTargetApps.validateInstalledTargets(context, officialTarget));
        String warning = YkaTargetApps.inspectCompatibility(context, officialTarget);
        Assert.assertNotNull(warning); // The synthetic signer is intentionally untested.
        Assert.assertFalse(warning.contains("versionCode"));
    }

    @Test public void mumu1072PassesInstalledTargetGate() {
        installOfficialPackage((int) YkaTargetApps.MUMU_COMPAT_VERSION_CODE);

        Assert.assertNull(YkaTargetApps.validateInstalledTargets(context, officialTarget));
        String warning = YkaTargetApps.inspectCompatibility(context, officialTarget);
        Assert.assertNotNull(warning); // The synthetic signer is intentionally untested.
        Assert.assertFalse(warning.contains("versionCode"));
    }

    @Test public void futureIdentityWarnsWithoutBecomingATargetError() {
        installOfficialPackage(2000);

        Assert.assertNull(YkaTargetApps.validateInstalledTargets(context, officialTarget));
        String warning = YkaTargetApps.inspectCompatibility(context, officialTarget);
        Assert.assertNotNull(warning);
        Assert.assertTrue(warning.contains("signing certificate"));
        Assert.assertTrue(warning.contains("versionCode 2000"));
    }

    @Test public void missingOfficialPackageIsBlocking() {
        Assert.assertNotNull(YkaTargetApps.validateInstalledTargets(context, officialTarget));
    }

    @Test public void explicitlySelectedUnknownChannelPassesInstalledTargetGate() {
        installPackage(CHANNEL_PACKAGE, 2000);
        Set<String> selected = Collections.singleton(CHANNEL_PACKAGE);

        Assert.assertNull(YkaTargetApps.validateInstalledTargets(context, selected));
        Assert.assertNotNull(YkaTargetApps.inspectCompatibility(context, selected));
    }

    @Test public void explicitlySelectedMissingChannelIsRejected() {
        Set<String> selected = Collections.singleton(CHANNEL_PACKAGE);

        Assert.assertNotNull(YkaTargetApps.validateInstalledTargets(context, selected));
    }

    @Test public void labelOnlyLifeMakeoverChannelPassesInstalledTargetGate() {
        installPackage(LABEL_ONLY_PACKAGE, 2000, "Life Makeover");

        Assert.assertNull(YkaTargetApps.validateInstalledTargets(context,
                Collections.singleton(LABEL_ONLY_PACKAGE)));
    }

    @Test public void labelOnlyPackageWithoutLauncherIsNotAutoSelected() {
        installPackage(LABEL_ONLY_PACKAGE, 2000, "Life Makeover");

        Assert.assertNull(YkaTargetApps.findInstalledKnownPackage(context));
    }

    @Test public void arbitraryInstalledApplicationCannotCrossTargetGate() {
        installPackage(UNRELATED_PACKAGE, 1, "Notes");

        String error = YkaTargetApps.validateInstalledTargets(context,
                Collections.singleton(UNRELATED_PACKAGE));
        Assert.assertNotNull(error);
        Assert.assertTrue(error.contains("does not match Life Makeover"));
    }

    @Test public void explicitCustomApplicationMayPassIdentityGate() {
        installPackage(UNRELATED_PACKAGE, 1, "Notes");
        Assert.assertNull(YkaTargetApps.validateInstalledTargets(context,
                Collections.singleton(UNRELATED_PACKAGE), true));
    }

    @Test public void legacyUnrelatedFilterIsClearedInsteadOfBecomingCustom() {
        installPackage(UNRELATED_PACKAGE, 1, "Meituan");
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(context);
        prefs.edit().putStringSet(com.emanuelef.remote_capture.model.Prefs.PREF_APP_FILTER,
                Collections.singleton(UNRELATED_PACKAGE)).remove(
                        com.emanuelef.remote_capture.model.Prefs.PREF_YKA_TARGET_SOURCE).commit();
        YkaTargetApps.autoSelectKnownTargetIfUnset(context, prefs);
        Assert.assertTrue(com.emanuelef.remote_capture.model.Prefs.getAppFilter(prefs).isEmpty());
        Assert.assertEquals(com.emanuelef.remote_capture.model.Prefs.YKA_TARGET_SOURCE_AUTO,
                com.emanuelef.remote_capture.model.Prefs.getYkaTargetSource(prefs));
    }

    @SuppressWarnings("deprecation")
    private void installOfficialPackage(int versionCode) {
        installPackage(YkaTargetApps.OFFICIAL_PACKAGE, versionCode);
    }

    @SuppressWarnings("deprecation")
    private void installPackage(String packageName, int versionCode) {
        installPackage(packageName, versionCode, packageName);
    }

    @SuppressWarnings("deprecation")
    private void installPackage(String packageName, int versionCode, String label) {
        PackageInfo info = new PackageInfo();
        info.packageName = packageName;
        info.versionCode = versionCode;
        info.applicationInfo = new ApplicationInfo();
        info.applicationInfo.packageName = info.packageName;
        info.applicationInfo.nonLocalizedLabel = label;
        info.signatures = new Signature[]{new Signature(new byte[]{1, 2, 3, 4})};
        packageManager.installPackage(info);
    }
}
