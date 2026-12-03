package com.emanuelef.remote_capture.model;

import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

public class PrefsTest {
    @Test
    public void onlyTheOfficialRouteHasABuiltInEndpoint() {
        assertEquals("diag.yslzm.nyarot.com", Prefs.getYkaRemoteCollectorHost(Prefs.YKA_REMOTE_COLLECTOR_ROUTE_OFFICIAL));
        assertEquals(443, Prefs.getYkaRemoteCollectorPort(Prefs.YKA_REMOTE_COLLECTOR_ROUTE_OFFICIAL));
        assertNull(Prefs.getYkaRemoteCollectorHost("primary"));
        assertNull(Prefs.getYkaRemoteCollectorHost("backup"));
        assertNull(Prefs.getYkaRemoteCollectorHost(Prefs.YKA_REMOTE_COLLECTOR_ROUTE_MANUAL));
        assertEquals(0, Prefs.getYkaRemoteCollectorPort(Prefs.YKA_REMOTE_COLLECTOR_ROUTE_MANUAL));
    }
}
