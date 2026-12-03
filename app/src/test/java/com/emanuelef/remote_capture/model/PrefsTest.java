package com.emanuelef.remote_capture.model;

import com.emanuelef.remote_capture.BuildConfig;

import org.junit.Test;

import java.util.Objects;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

public class PrefsTest {
    @Test
    public void onlyTheOfficialRouteUsesTheBuildConfiguredEndpoint() {
        String official = Prefs.YKA_REMOTE_COLLECTOR_ROUTE_OFFICIAL;
        boolean configured = BuildConfig.YKA_COLLECTOR_HOST != null;
        assertEquals(configured, Prefs.isYkaOfficialCollectorConfigured());
        assertTrue("official host must match the build configuration",
                Objects.equals(BuildConfig.YKA_COLLECTOR_HOST, Prefs.getYkaRemoteCollectorHost(official)));
        assertEquals(configured ? 443 : 0, Prefs.getYkaRemoteCollectorPort(official));
        assertNull(Prefs.getYkaRemoteCollectorHost("primary"));
        assertNull(Prefs.getYkaRemoteCollectorHost("backup"));
        assertNull(Prefs.getYkaRemoteCollectorHost(Prefs.YKA_REMOTE_COLLECTOR_ROUTE_MANUAL));
        assertEquals(0, Prefs.getYkaRemoteCollectorPort(Prefs.YKA_REMOTE_COLLECTOR_ROUTE_MANUAL));
    }
}
