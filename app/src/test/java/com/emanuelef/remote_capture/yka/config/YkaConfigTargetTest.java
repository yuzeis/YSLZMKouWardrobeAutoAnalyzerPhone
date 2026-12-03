package com.emanuelef.remote_capture.yka.config;

import android.content.Context;
import android.content.SharedPreferences;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;

import androidx.preference.PreferenceManager;
import androidx.test.core.app.ApplicationProvider;

import com.emanuelef.remote_capture.model.Prefs;
import com.emanuelef.remote_capture.yka.capture.YkaTargetApps;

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
public class YkaConfigTargetTest {
    private static final String OFFICIAL = YkaTargetApps.OFFICIAL_PACKAGE;
    private static final String CHANNEL = "com.zulong.yslzm.channel";
    private static final Set<String> OFFICIAL_TARGET = Collections.singleton(OFFICIAL);
    private static final Set<String> CHANNEL_TARGET = Collections.singleton(CHANNEL);

    private Context context;
    private SharedPreferences prefs;
    private ShadowPackageManager packages;

    @Before public void setUp() {
        context = ApplicationProvider.getApplicationContext();
        prefs = PreferenceManager.getDefaultSharedPreferences(context);
        packages = Shadows.shadowOf(context.getPackageManager());
    }

    @Test public void dualInstallOnlyAppliesTheSelectedChannelsVersionRange() {
        install(OFFICIAL, 1000);
        install(CHANNEL, 1001);
        prefs.edit().putStringSet(Prefs.PREF_APP_FILTER, CHANNEL_TARGET).apply();

        YkaConfigStore.GameTarget selected = YkaConfigStore.gameTarget(context,
                YkaConfigStore.selectedPackages(context));
        Assert.assertEquals(CHANNEL, selected.packageName);
        Assert.assertEquals(1001, selected.versionCode);
        Assert.assertEquals(-1, selected.versionForConfiguration());
        Assert.assertNotNull(YkaConfigStore.open(context).builtinSnapshot());
        Assert.assertTrue(YkaTargetApps.inspectCompatibility(context, CHANNEL_TARGET)
                .contains("channel versionCode 1001 cannot be compared"));

        YkaConfigStore.GameTarget official = YkaConfigStore.gameTarget(context, OFFICIAL_TARGET);
        Assert.assertEquals(1000, official.versionForConfiguration());
        IllegalArgumentException incompatible = Assert.assertThrows(IllegalArgumentException.class,
                () -> YkaConfigDictionaryPairStore.open(context, OFFICIAL_TARGET).snapshot());
        Assert.assertTrue(incompatible.getMessage().contains("outside configuration range"));
    }

    @Test public void captureCacheTracksThePackageAndItsInstalledVersion() {
        install(CHANNEL, 1001);
        YkaConfigDictionaryPairStore.open(context, CHANNEL_TARGET).snapshot();
        Assert.assertTrue(YkaConfigDictionaryPairStore.hasLatest(context, CHANNEL_TARGET));

        install(OFFICIAL, 1049);
        Assert.assertTrue(YkaConfigDictionaryPairStore.hasLatest(context, CHANNEL_TARGET));
        Assert.assertFalse(YkaConfigDictionaryPairStore.hasLatest(context, OFFICIAL_TARGET));
        YkaConfigDictionaryPairStore.open(context, OFFICIAL_TARGET).snapshot();
        Assert.assertTrue(YkaConfigDictionaryPairStore.hasLatest(context, OFFICIAL_TARGET));

        packages.removePackage(OFFICIAL);
        install(OFFICIAL, 1072);
        Assert.assertFalse(YkaConfigDictionaryPairStore.hasLatest(context, OFFICIAL_TARGET));
        YkaConfigDictionaryPairStore.open(context, OFFICIAL_TARGET).latestOrSnapshot();
        Assert.assertTrue(YkaConfigDictionaryPairStore.hasLatest(context, OFFICIAL_TARGET));
    }

    @SuppressWarnings("deprecation")
    private void install(String packageName, int version) {
        PackageInfo pkg = new PackageInfo();
        pkg.packageName = packageName;
        pkg.versionCode = version;
        pkg.applicationInfo = new ApplicationInfo();
        pkg.applicationInfo.packageName = packageName;
        packages.installPackage(pkg);
    }
}
