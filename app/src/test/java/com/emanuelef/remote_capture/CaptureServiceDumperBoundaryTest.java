package com.emanuelef.remote_capture;

import android.content.Context;
import android.net.Uri;

import androidx.preference.PreferenceManager;
import androidx.test.core.app.ApplicationProvider;

import com.emanuelef.remote_capture.interfaces.PcapDumper;
import com.emanuelef.remote_capture.model.CaptureSettings;
import com.emanuelef.remote_capture.pcap_dump.FileDumper;

import org.junit.Assert;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;

import java.io.IOException;
import java.io.File;
import java.nio.file.Files;
import java.lang.reflect.Field;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.LinkedBlockingDeque;
import java.util.concurrent.TimeUnit;

@RunWith(RobolectricTestRunner.class)
public class CaptureServiceDumperBoundaryTest {
    @Test public void localFileWritesItsSessionHeaderOnceEvenIfNoPacketsArrive() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        byte[] header = {1, 2, 3};
        File file = new File(context.getCacheDir(), "capture-output.pcap");
        FileDumper dumper = new FileDumper(context, Uri.fromFile(file));
        dumper.startDumper();
        dumper.setHeader(header);
        dumper.stopDumper();
        Assert.assertArrayEquals(header, Files.readAllBytes(file.toPath()));

        FileDumper next = new FileDumper(context, Uri.fromFile(file));
        next.startDumper();
        next.setHeader(new byte[] {4, 5});
        next.dumpData(new byte[] {6});
        next.dumpData(new byte[] {7});
        next.stopDumper();
        Assert.assertArrayEquals(new byte[] {4, 5, 6, 7}, Files.readAllBytes(file.toPath()));
    }

    @Test public void firstTargetNotificationRequiresAnUnseenMatch() {
        Assert.assertTrue(CaptureService.shouldReportFirstTargetPacket(false, true));
        Assert.assertFalse(CaptureService.shouldReportFirstTargetPacket(true, true));
        Assert.assertFalse(CaptureService.shouldReportFirstTargetPacket(false, false));
    }

    @Test public void fullDumpQueueNeverHoldsAnalysisBoundaryWhileWaiting() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        CaptureService service = new CaptureService();
        CaptureSettings settings = new CaptureSettings(context,
                PreferenceManager.getDefaultSharedPreferences(context));
        settings.yka_capture = false;
        LinkedBlockingDeque<byte[]> queue = new LinkedBlockingDeque<>(1);
        Assert.assertTrue(queue.offer(new byte[] {1}));

        set(service, "mSettings", settings);
        set(service, "mDumper", new NoOpDumper());
        set(service, "mDumpQueue", queue);
        set(service, "mDumperStopSent", false);
        set(service, "mYkaCaptureCompleted", false);
        Object boundary = get(service, "mYkaDumpBoundaryLock");

        Thread producer = new Thread(() -> service.dumpPcapData(new byte[] {2}),
                "full-dump-queue-producer");
        producer.setDaemon(true);
        producer.start();
        long stateDeadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(1);
        while(producer.getState() != Thread.State.TIMED_WAITING
                && System.nanoTime() < stateDeadline)
            Thread.yield();
        Assert.assertTrue(producer.isAlive());

        CountDownLatch acquired = new CountDownLatch(1);
        Thread terminal = new Thread(() -> {
            synchronized(boundary) {
                try { set(service, "mYkaCaptureCompleted", true); }
                catch(Exception error) { throw new AssertionError(error); }
                acquired.countDown();
            }
        }, "capture-terminal-transition");
        terminal.setDaemon(true);
        terminal.start();

        boolean lockWasAvailable = acquired.await(1, TimeUnit.SECONDS);
        if(!lockWasAvailable)
            set(service, "mDumperStopSent", true);
        Assert.assertTrue("queue backpressure held the terminal-state lock", lockWasAvailable);
        producer.join(TimeUnit.SECONDS.toMillis(1));
        Assert.assertFalse("producer did not observe terminal capture state", producer.isAlive());
    }

    private static Object get(Object target, String name) throws Exception {
        Field field = CaptureService.class.getDeclaredField(name);
        field.setAccessible(true);
        return field.get(target);
    }

    private static void set(Object target, String name, Object value) throws Exception {
        Field field = CaptureService.class.getDeclaredField(name);
        field.setAccessible(true);
        field.set(target, value);
    }

    private static final class NoOpDumper implements PcapDumper {
        @Override public void startDumper() throws IOException { }
        @Override public void stopDumper() throws IOException { }
        @Override public String getBpf() { return ""; }
        @Override public void dumpData(byte[] data) throws IOException { }
    }
}
