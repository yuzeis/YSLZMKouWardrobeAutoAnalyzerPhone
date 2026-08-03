package com.emanuelef.remote_capture;

import org.junit.Assert;
import org.junit.Test;

public class CaptureServiceClipboardPolicyTest {
    @Test public void backgroundClipboardWritesAreRepeatedBeforeVpnStops() {
        Assert.assertEquals(4,
                CaptureService.ykaBackgroundClipboardMaxAttempts());
        Assert.assertEquals(150L,
                CaptureService.ykaBackgroundClipboardRetryDelayMillis(0));
        Assert.assertEquals(350L,
                CaptureService.ykaBackgroundClipboardRetryDelayMillis(1));
        Assert.assertEquals(750L,
                CaptureService.ykaBackgroundClipboardRetryDelayMillis(2));
        Assert.assertEquals(-1L,
                CaptureService.ykaBackgroundClipboardRetryDelayMillis(3));
        Assert.assertTrue(
                CaptureService.ykaBackgroundClipboardStopGraceMillis()
                        > CaptureService.ykaBackgroundClipboardRetryDelayMillis(2));
        Assert.assertTrue(
                CaptureService.ykaBackgroundClipboardStopGraceMillis()
                        < 1_000L);
    }
}
