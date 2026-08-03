package com.emanuelef.remote_capture.yka.compat;

import org.junit.Assert;
import org.junit.Test;

public class YkaZeroByteWatchdogTest {
    @Test public void zeroBytesAreClassifiedAfterBoundedTimeout() {
        YkaZeroByteWatchdog watchdog = new YkaZeroByteWatchdog(1000L);
        watchdog.start(10L);
        Assert.assertEquals(YkaZeroByteWatchdog.State.WAITING_FOR_PACKET, watchdog.poll(1009L));
        Assert.assertEquals(YkaZeroByteWatchdog.State.NO_FIRST_PACKET, watchdog.poll(1010L));
    }

    @Test public void packetWithoutYkaFrameGetsDifferentDiagnosis() {
        YkaZeroByteWatchdog watchdog = new YkaZeroByteWatchdog(1000L);
        watchdog.start(0L);
        watchdog.onPacket();
        Assert.assertEquals(YkaZeroByteWatchdog.State.NO_YKA_FRAME, watchdog.poll(1000L));
        watchdog.onPacket();
        watchdog.onYkaFrame();
        Assert.assertEquals(YkaZeroByteWatchdog.State.NO_YKA_FRAME, watchdog.state());
    }

    @Test public void ykaFrameStopsWatchdogAsSuccess() {
        YkaZeroByteWatchdog watchdog = new YkaZeroByteWatchdog(1000L);
        watchdog.start(0L);
        watchdog.onYkaFrame();
        Assert.assertEquals(YkaZeroByteWatchdog.State.SUCCESS, watchdog.poll(5000L));
    }
}
