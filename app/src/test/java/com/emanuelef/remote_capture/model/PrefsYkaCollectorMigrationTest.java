package com.emanuelef.remote_capture.model;

import android.content.Context;
import android.content.SharedPreferences;

import androidx.preference.PreferenceManager;
import androidx.test.core.app.ApplicationProvider;

import org.junit.After;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;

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

    @Test public void freshInstallUsesPrimaryCollector() {
        Prefs.YkaRemoteCollectorSettings settings =
                Prefs.migrateYkaRemoteCollector(prefs);

        assertPrimary(settings);
        Assert.assertEquals(Prefs.YKA_REMOTE_COLLECTOR_ROUTE_PRIMARY,
                prefs.getString(Prefs.PREF_YKA_REMOTE_COLLECTOR_ROUTE, ""));
        Assert.assertFalse(prefs.contains(Prefs.PREF_COLLECTOR_IP_KEY));
        Assert.assertFalse(prefs.contains(Prefs.PREF_COLLECTOR_PORT_KEY));
        Assert.assertEquals("127.0.0.1", Prefs.getCollectorIp(prefs));
        Assert.assertEquals(1234, Prefs.getCollectorPort(prefs));
    }

    @Test public void legacyLoopbackDefaultsMigrateToPrimary() {
        prefs.edit()
                .putString(Prefs.PREF_YKA_REMOTE_COLLECTOR_ROUTE,
                        Prefs.YKA_REMOTE_COLLECTOR_ROUTE_MANUAL)
                .putString(Prefs.PREF_COLLECTOR_IP_KEY, "127.0.0.1")
                .putString(Prefs.PREF_COLLECTOR_PORT_KEY, "1234")
                .commit();

        assertPrimary(Prefs.migrateYkaRemoteCollector(prefs));
    }

    @Test public void builtInRouteIgnoresStaleHostAndPort() {
        prefs.edit()
                .putString(Prefs.PREF_YKA_REMOTE_COLLECTOR_ROUTE,
                        Prefs.YKA_REMOTE_COLLECTOR_ROUTE_BACKUP)
                .putString(Prefs.PREF_COLLECTOR_IP_KEY, "old.example.com")
                .putString(Prefs.PREF_COLLECTOR_PORT_KEY, "1")
                .commit();

        Prefs.YkaRemoteCollectorSettings settings =
                Prefs.migrateYkaRemoteCollector(prefs);
        Assert.assertEquals(Prefs.YKA_REMOTE_COLLECTOR_ROUTE_BACKUP, settings.route);
        Assert.assertEquals(Prefs.YKA_REMOTE_COLLECTOR_BACKUP_HOST, settings.hostname);
        Assert.assertEquals(Prefs.YKA_REMOTE_COLLECTOR_PORT, settings.port);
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

    @Test public void explicitManualBuiltInHostDoesNotEnableFallback() {
        prefs.edit()
                .putString(Prefs.PREF_YKA_REMOTE_COLLECTOR_ROUTE,
                        Prefs.YKA_REMOTE_COLLECTOR_ROUTE_MANUAL)
                .putString(Prefs.PREF_COLLECTOR_IP_KEY,
                        Prefs.YKA_REMOTE_COLLECTOR_PRIMARY_HOST)
                .putString(Prefs.PREF_COLLECTOR_PORT_KEY,
                        Integer.toString(Prefs.YKA_REMOTE_COLLECTOR_PORT))
                .commit();

        Prefs.YkaRemoteCollectorSettings settings =
                Prefs.migrateYkaRemoteCollector(prefs);
        Assert.assertEquals(Prefs.YKA_REMOTE_COLLECTOR_ROUTE_MANUAL, settings.route);
        Assert.assertEquals(Prefs.YKA_REMOTE_COLLECTOR_PRIMARY_HOST, settings.hostname);
        Assert.assertEquals(Prefs.YKA_REMOTE_COLLECTOR_PORT, settings.port);
    }

    @Test public void ykaMigrationDoesNotRewriteGenericExporterEndpoint() {
        prefs.edit()
                .putString(Prefs.PREF_YKA_REMOTE_COLLECTOR_ROUTE,
                        Prefs.YKA_REMOTE_COLLECTOR_ROUTE_PRIMARY)
                .putString(Prefs.PREF_COLLECTOR_IP_KEY, "lan.example.test")
                .putString(Prefs.PREF_COLLECTOR_PORT_KEY, "34567")
                .commit();

        assertPrimary(Prefs.migrateYkaRemoteCollector(prefs));
        Assert.assertEquals("lan.example.test", Prefs.getCollectorIp(prefs));
        Assert.assertEquals(34567, Prefs.getCollectorPort(prefs));
    }

    @Test public void missingYkaRouteDoesNotReuseLegacyGenericExporterEndpoint() {
        prefs.edit()
                .putString(Prefs.PREF_COLLECTOR_IP_KEY, "192.0.2.10")
                .putString(Prefs.PREF_COLLECTOR_PORT_KEY, "23406")
                .commit();

        assertPrimary(Prefs.migrateYkaRemoteCollector(prefs));
        Assert.assertEquals("192.0.2.10", Prefs.getCollectorIp(prefs));
        Assert.assertEquals(23406, Prefs.getCollectorPort(prefs));
    }

    @Test public void unknownYkaRouteFallsBackToCurrentPrimary() {
        prefs.edit()
                .putString(Prefs.PREF_YKA_REMOTE_COLLECTOR_ROUTE, "legacy-online-route")
                .putString(Prefs.PREF_COLLECTOR_IP_KEY, "old.example.com")
                .putString(Prefs.PREF_COLLECTOR_PORT_KEY, "1")
                .commit();

        assertPrimary(Prefs.migrateYkaRemoteCollector(prefs));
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
        assertPrimary(settings);
    }

    private static void assertPrimary(Prefs.YkaRemoteCollectorSettings settings) {
        Assert.assertEquals(Prefs.YKA_REMOTE_COLLECTOR_ROUTE_PRIMARY, settings.route);
        Assert.assertEquals(Prefs.YKA_REMOTE_COLLECTOR_PRIMARY_HOST, settings.hostname);
        Assert.assertEquals(Prefs.YKA_REMOTE_COLLECTOR_PORT, settings.port);
    }
}
