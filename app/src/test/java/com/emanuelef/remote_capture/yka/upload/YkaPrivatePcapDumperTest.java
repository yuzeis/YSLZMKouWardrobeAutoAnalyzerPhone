package com.emanuelef.remote_capture.yka.upload;

import org.junit.Assert;
import org.junit.Test;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.lang.reflect.Field;
import java.nio.file.Files;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

public class YkaPrivatePcapDumperTest {
    @Test public void forceCloseDoesNotWaitForBlockedBufferedWriteMonitor() throws Exception {
        File destination = Files.createTempFile("yka-force-close", ".pcapng").toFile();
        BlockingFileOutputStream blocked = new BlockingFileOutputStream(destination);
        YkaPrivatePcapDumper dumper = new YkaPrivatePcapDumper(destination);
        setField(dumper, "rawOutput", blocked);
        setField(dumper, "output", blocked);
        AtomicReference<Throwable> writerFailure = new AtomicReference<>();
        Thread writer = new Thread(() -> {
            try {
                dumper.dumpData(new byte[] {1, 2, 3});
            } catch(Throwable error) {
                writerFailure.set(error);
            }
        }, "YkaBlockedPcapWriterTest");
        writer.start();
        Assert.assertTrue(blocked.writeStarted.await(2, TimeUnit.SECONDS));

        long started = System.nanoTime();
        dumper.forceClose();
        long elapsedMillis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);

        writer.join(2000L);
        Assert.assertFalse("writer must be released by raw descriptor close", writer.isAlive());
        Assert.assertTrue(writerFailure.get() instanceof IOException);
        Assert.assertTrue("force close must not wait for the blocked writer monitor",
                elapsedMillis < 1000L);
        try {
            dumper.dumpData(new byte[] {4});
            Assert.fail("closed dumper accepted another chunk");
        } catch(IOException expected) {
            Assert.assertTrue(expected.getMessage().contains("not open"));
        } finally {
            destination.delete();
        }
    }

    @Test public void emptyCaptureUsesLegalFallbackHeaderWhenNativeHeaderIsUnavailable()
            throws Exception {
        File destination = Files.createTempFile("yka-header-only", ".pcapng").toFile();
        YkaPrivatePcapDumper dumper = new YkaPrivatePcapDumper(destination, null);
        try {
            dumper.startDumper();
            dumper.stopDumper();
            byte[] capture = Files.readAllBytes(destination.toPath());
            Assert.assertTrue(YkaPrivatePcapDumper.isValidPcapNgHeader(capture));
            Assert.assertEquals(48, capture.length);
            Assert.assertEquals(0x0a, capture[0] & 0xff);
            Assert.assertEquals(1, capture[12] & 0xff);
            Assert.assertEquals(0, capture[13] & 0xff);
            Assert.assertEquals(0, capture[14] & 0xff);
            Assert.assertEquals(0, capture[15] & 0xff);
            Assert.assertEquals(0x65, capture[36] & 0xff);
        } finally {
            destination.delete();
        }
    }

    @Test public void rejectsUnknownPcapNgSectionVersion() {
        byte[] header = YkaPrivatePcapDumper.fallbackPcapNgHeader();
        header[12] = 0;
        header[14] = 1;
        Assert.assertFalse(YkaPrivatePcapDumper.isValidPcapNgHeader(header));
    }

    private static void setField(Object target, String name, Object value) throws Exception {
        Field field = target.getClass().getDeclaredField(name);
        field.setAccessible(true);
        field.set(target, value);
    }

    private static final class BlockingFileOutputStream extends FileOutputStream {
        final CountDownLatch writeStarted = new CountDownLatch(1);
        final CountDownLatch closed = new CountDownLatch(1);

        BlockingFileOutputStream(File file) throws IOException {
            super(file, false);
        }

        @Override public void write(byte[] data, int offset, int length) throws IOException {
            writeStarted.countDown();
            try {
                if(!closed.await(5, TimeUnit.SECONDS))
                    throw new IOException("test writer was not released");
            } catch(InterruptedException error) {
                Thread.currentThread().interrupt();
                throw new IOException("test writer interrupted", error);
            }
            throw new IOException("descriptor closed during write");
        }

        @Override public void write(byte[] data) throws IOException {
            write(data, 0, data.length);
        }

        @Override public void close() throws IOException {
            closed.countDown();
            super.close();
        }
    }
}
