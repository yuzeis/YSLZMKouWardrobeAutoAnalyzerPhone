package com.emanuelef.remote_capture.yka.compat;

import android.content.pm.ServiceInfo;

import org.junit.Assert;
import org.junit.Test;

public class YkaForegroundServicePolicyTest {
    @Test public void captureStartsWithoutClaimingMediaPlayback() {
        int type = YkaForegroundServicePolicy.typeMask(false);
        Assert.assertEquals(ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE, type);
        Assert.assertEquals(0, type & ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PLAYBACK);
    }

    @Test public void activeCueAddsMediaPlaybackWithoutDroppingSpecialUse() {
        int type = YkaForegroundServicePolicy.typeMask(true);
        Assert.assertNotEquals(0, type & ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        Assert.assertNotEquals(0, type & ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PLAYBACK);
    }
}
