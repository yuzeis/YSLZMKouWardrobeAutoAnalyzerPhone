package com.emanuelef.remote_capture.yka.capture;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.Signature;

import androidx.test.core.app.ApplicationProvider;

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

    @SuppressWarnings("deprecation")
    private void installOfficialPackage(int versionCode) {
        PackageInfo info = new PackageInfo();
        info.packageName = YkaTargetApps.OFFICIAL_PACKAGE;
        info.versionCode = versionCode;
        info.applicationInfo = new ApplicationInfo();
        info.applicationInfo.packageName = info.packageName;
        info.signatures = new Signature[]{new Signature(new byte[]{1, 2, 3, 4})};
        packageManager.installPackage(info);
    }
}
