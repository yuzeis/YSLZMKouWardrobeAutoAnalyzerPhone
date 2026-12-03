package com.emanuelef.remote_capture.model;

import android.content.Context;
import android.content.SharedPreferences;

import androidx.preference.PreferenceManager;
import androidx.test.core.app.ApplicationProvider;

import com.emanuelef.remote_capture.BuildConfig;

import org.junit.After;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;

import java.util.Objects;

@RunWith(RobolectricTestRunner.class)
public class PrefsYkaCollectorMigrationTest {
    private SharedPreferences prefs;

    @Before public void setUp() {
        Context context = ApplicationProvider.getApplicationContext();
        prefs = PreferenceManager.getDefaultSharedPreferences(context);
        prefs.edit().clear().commit();
    }

    @After public void tearDown() {
        prefs.edit().clear().commit();
    }

    @Test public void freshInstallUsesOfficialCollector() {
        Prefs.YkaRemoteCollectorSettings settings =
                Prefs.migrateYkaRemoteCollector(prefs);

        assertOfficial(settings);
        Assert.assertEquals(Prefs.YKA_REMOTE_COLLECTOR_ROUTE_OFFICIAL,
                prefs.getString(Prefs.PREF_YKA_REMOTE_COLLECTOR_ROUTE, ""));
        Assert.assertFalse(prefs.contains(Prefs.PREF_COLLECTOR_IP_KEY));
        Assert.assertFalse(prefs.contains(Prefs.PREF_COLLECTOR_PORT_KEY));
        Assert.assertEquals("127.0.0.1", Prefs.getCollectorIp(prefs));
        Assert.assertEquals(1234, Prefs.getCollectorPort(prefs));
    }

    @Test public void legacyLoopbackDefaultsMigrateToOfficial() {
        prefs.edit()
                .putString(Prefs.PREF_YKA_REMOTE_COLLECTOR_ROUTE,
                        Prefs.YKA_REMOTE_COLLECTOR_ROUTE_MANUAL)
                .putString(Prefs.PREF_COLLECTOR_IP_KEY, "127.0.0.1")
                .putString(Prefs.PREF_COLLECTOR_PORT_KEY, "1234")
                .commit();

        assertOfficial(Prefs.migrateYkaRemoteCollector(prefs));
    }

    @Test public void bothLegacyRoutesMigrateAndIgnoreStaleHostAndPort() {
        for(String legacyRoute : new String[]{"primary", "backup"}) {
            prefs.edit()
                    .putString(Prefs.PREF_YKA_REMOTE_COLLECTOR_ROUTE, legacyRoute)
                    .putString(Prefs.PREF_COLLECTOR_IP_KEY, "old.example.com")
                    .putString(Prefs.PREF_COLLECTOR_PORT_KEY, "1")
                    .commit();

            assertOfficial(Prefs.migrateYkaRemoteCollector(prefs));
            Assert.assertEquals(Prefs.YKA_REMOTE_COLLECTOR_ROUTE_OFFICIAL,
                    prefs.getString(Prefs.PREF_YKA_REMOTE_COLLECTOR_ROUTE, null));
            Assert.assertEquals("old.example.com", Prefs.getCollectorIp(prefs));
            Assert.assertEquals(1, Prefs.getCollectorPort(prefs));
        }
    }

    @Test public void explicitManualCollectorIsPreserved() {
        prefs.edit()
                .putString(Prefs.PREF_YKA_REMOTE_COLLECTOR_ROUTE,
                        Prefs.YKA_REMOTE_COLLECTOR_ROUTE_MANUAL)
                .putString(Prefs.PREF_COLLECTOR_IP_KEY, "collector.example.cn")
                .putString(Prefs.PREF_COLLECTOR_PORT_KEY, "24443")
                .commit();

        Prefs.YkaRemoteCollectorSettings settings =
                Prefs.migrateYkaRemoteCollector(prefs);
        Assert.assertEquals(Prefs.YKA_REMOTE_COLLECTOR_ROUTE_MANUAL, settings.route);
        Assert.assertEquals("collector.example.cn", settings.hostname);
        Assert.assertEquals(24443, settings.port);
    }

    @Test public void manualSelectionOfEitherRetiredHostMigratesWithoutRewritingGenericEndpoint() {
        for(String retiredHost : new String[]{"M5.CTYMC.CN", "by.ctymc.cn"}) {
            prefs.edit()
                    .putString(Prefs.PREF_YKA_REMOTE_COLLECTOR_ROUTE,
                            Prefs.YKA_REMOTE_COLLECTOR_ROUTE_MANUAL)
                    .putString(Prefs.PREF_COLLECTOR_IP_KEY, retiredHost)
                    .putString(Prefs.PREF_COLLECTOR_PORT_KEY, "24443")
                    .commit();

            assertOfficial(Prefs.migrateYkaRemoteCollector(prefs));
            Assert.assertEquals(retiredHost, Prefs.getCollectorIp(prefs));
            Assert.assertEquals(24443, Prefs.getCollectorPort(prefs));
        }
    }

    @Test public void ykaMigrationDoesNotRewriteGenericExporterEndpoint() {
        prefs.edit()
                .putString(Prefs.PREF_YKA_REMOTE_COLLECTOR_ROUTE,
                        Prefs.YKA_REMOTE_COLLECTOR_ROUTE_OFFICIAL)
                .putString(Prefs.PREF_COLLECTOR_IP_KEY, "lan.example.test")
                .putString(Prefs.PREF_COLLECTOR_PORT_KEY, "34567")
                .commit();

        assertOfficial(Prefs.migrateYkaRemoteCollector(prefs));
        Assert.assertEquals("lan.example.test", Prefs.getCollectorIp(prefs));
        Assert.assertEquals(34567, Prefs.getCollectorPort(prefs));
    }

    @Test public void missingYkaRouteDoesNotReuseLegacyGenericExporterEndpoint() {
        prefs.edit()
                .putString(Prefs.PREF_COLLECTOR_IP_KEY, "192.0.2.10")
                .putString(Prefs.PREF_COLLECTOR_PORT_KEY, "23406")
                .commit();

        assertOfficial(Prefs.migrateYkaRemoteCollector(prefs));
        Assert.assertEquals("192.0.2.10", Prefs.getCollectorIp(prefs));
        Assert.assertEquals(23406, Prefs.getCollectorPort(prefs));
    }

    @Test public void unknownYkaRouteUsesOfficialCollector() {
        prefs.edit()
                .putString(Prefs.PREF_YKA_REMOTE_COLLECTOR_ROUTE, "legacy-online-route")
                .putString(Prefs.PREF_COLLECTOR_IP_KEY, "old.example.com")
                .putString(Prefs.PREF_COLLECTOR_PORT_KEY, "1")
                .commit();

        assertOfficial(Prefs.migrateYkaRemoteCollector(prefs));
    }

    @Test public void malformedGenericExporterTypesDoNotCrashCaptureSettings() {
        prefs.edit()
                .putInt(Prefs.PREF_COLLECTOR_IP_KEY, 1)
                .putBoolean(Prefs.PREF_COLLECTOR_PORT_KEY, true)
                .commit();

        Assert.assertEquals("127.0.0.1", Prefs.getCollectorIp(prefs));
        Assert.assertEquals(1234, Prefs.getCollectorPort(prefs));
        Prefs.YkaRemoteCollectorSettings settings =
                Prefs.resolveYkaRemoteCollector(prefs);
        assertOfficial(settings);
    }

    private static void assertOfficial(Prefs.YkaRemoteCollectorSettings settings) {
        Assert.assertEquals("official", settings.route);
        Assert.assertTrue("migration must use the build configuration for the official host",
                Objects.equals(BuildConfig.YKA_COLLECTOR_HOST, settings.hostname));
        Assert.assertEquals(BuildConfig.YKA_COLLECTOR_HOST == null ? 0 : 443, settings.port);
    }
}
