package com.emanuelef.remote_capture.yka.compat;

import org.junit.Assert;
import org.junit.Test;

import java.util.Map;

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

    @Test public void emptyNativeCallbackIsVisibleButStillNoFirstPacket() {
        YkaZeroByteWatchdog watchdog = new YkaZeroByteWatchdog(1000L);
        watchdog.start(0L);
        watchdog.onNativeDumpCallback(0);

        Map<String, Long> stats = watchdog.trafficStats();
        Assert.assertEquals(1L, stats.get("native_dump_callbacks").longValue());
        Assert.assertEquals(0L, stats.get("native_dump_nonempty_callbacks").longValue());
        Assert.assertEquals(0L, stats.get("native_dump_bytes").longValue());
        Assert.assertEquals(YkaZeroByteWatchdog.State.NO_FIRST_PACKET, watchdog.poll(1000L));
    }

    @Test public void nonemptyCallbackAndFirstTargetChunkAreRecorded() {
        YkaZeroByteWatchdog watchdog = new YkaZeroByteWatchdog(1000L);
        watchdog.start(0L);
        watchdog.onNativeDumpCallback(4);
        watchdog.onPacket();
        watchdog.onFirstTargetPortChunk();
        watchdog.onFirstTargetPortChunk();

        Map<String, Long> stats = watchdog.trafficStats();
        Assert.assertEquals(1L, stats.get("native_dump_callbacks").longValue());
        Assert.assertEquals(1L, stats.get("native_dump_nonempty_callbacks").longValue());
        Assert.assertEquals(4L, stats.get("native_dump_bytes").longValue());
        Assert.assertEquals(1L,
                stats.get("first_target_port_chunk_seen").longValue());
    }

    @Test public void startClearsTrafficStats() {
        YkaZeroByteWatchdog watchdog = new YkaZeroByteWatchdog(1000L);
        watchdog.start(0L);
        watchdog.onNativeDumpCallback(4);
        watchdog.onFirstTargetPortChunk();
        watchdog.start(10L);

        Map<String, Long> stats = watchdog.trafficStats();
        Assert.assertEquals(0L, stats.get("native_dump_callbacks").longValue());
        Assert.assertEquals(0L, stats.get("native_dump_nonempty_callbacks").longValue());
        Assert.assertEquals(0L, stats.get("native_dump_bytes").longValue());
        Assert.assertEquals(0L,
                stats.get("first_target_port_chunk_seen").longValue());
    }
}
