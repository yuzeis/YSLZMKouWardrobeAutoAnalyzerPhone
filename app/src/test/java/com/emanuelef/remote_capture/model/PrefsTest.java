package com.emanuelef.remote_capture.model;

import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

public class PrefsTest {
    @Test
    public void ykaRemoteCollectorRoutesUseTheConfiguredEndpoints() {
        assertEquals("m5.ctymc.cn", Prefs.getYkaRemoteCollectorHost(Prefs.YKA_REMOTE_COLLECTOR_ROUTE_PRIMARY));
        assertEquals("by.ctymc.cn", Prefs.getYkaRemoteCollectorHost(Prefs.YKA_REMOTE_COLLECTOR_ROUTE_BACKUP));
        assertEquals(23406, Prefs.getYkaRemoteCollectorPort(Prefs.YKA_REMOTE_COLLECTOR_ROUTE_PRIMARY));
        assertEquals(23406, Prefs.getYkaRemoteCollectorPort(Prefs.YKA_REMOTE_COLLECTOR_ROUTE_BACKUP));
        assertNull(Prefs.getYkaRemoteCollectorHost(Prefs.YKA_REMOTE_COLLECTOR_ROUTE_MANUAL));
        assertEquals(0, Prefs.getYkaRemoteCollectorPort(Prefs.YKA_REMOTE_COLLECTOR_ROUTE_MANUAL));
    }
}
