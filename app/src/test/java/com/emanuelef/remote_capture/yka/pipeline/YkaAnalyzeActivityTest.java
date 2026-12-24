package com.emanuelef.remote_capture.yka.pipeline;

import org.junit.Assert;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.Method;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Set;

@RunWith(RobolectricTestRunner.class)
public class YkaAnalyzeActivityTest {
    @Test
    public void savedStateContractDoesNotCarryReportJsonOrParseItOnRestore() throws Exception {
        String source = new String(Files.readAllBytes(findActivitySource()),
                StandardCharsets.UTF_8);
        Assert.assertFalse("large report state key must stay removed", source.contains("STATE_REPORT_JSON"));
        Assert.assertFalse("report JSON must not be restored on the UI thread", source.contains("JsonParser"));
        Assert.assertFalse("full report field must not be persisted in the Activity", source.contains("mReportJson"));
        int saveStart = source.indexOf("onSaveInstanceState");
        Assert.assertTrue(saveStart >= 0);
        int saveEnd = source.indexOf("\n    }", saveStart);
        Assert.assertTrue(saveEnd > saveStart);
        String saveMethod = source.substring(saveStart, saveEnd);
        Assert.assertFalse(saveMethod.contains("REPORT_GSON"));
        Assert.assertFalse(saveMethod.contains("mReport"));
    }

    @Test
    public void readBoundedUsesKnownSizeAndReadsExactly() throws Exception {
        Method method = readBoundedMethod();
        byte[] expected = "known-size".getBytes(StandardCharsets.UTF_8);
        byte[] actual = invoke(method, new ByteArrayInputStream(expected), 64, expected.length);
        Assert.assertArrayEquals(expected, actual);
    }

    @Test
    public void readBoundedHandlesShortReadsFromContentProvider() throws Exception {
        Method method = readBoundedMethod();
        byte[] expected = "short-read-provider".getBytes(StandardCharsets.UTF_8);
        byte[] actual = invoke(method, new ChunkedInputStream(expected, 2), 64, -1);
        Assert.assertArrayEquals(expected, actual);
    }

    @Test
    public void readBoundedRejectsKnownSizeAndUnknownSizeOverflow() throws Exception {
        Method method = readBoundedMethod();
        byte[] oversized = new byte[9];
        try {
            invoke(method, new ByteArrayInputStream(oversized), 8, oversized.length);
            Assert.fail("known size beyond limit must be rejected");
        } catch (IOException expected) {
            Assert.assertTrue(expected.getMessage().contains("exceeds"));
        }
        byte[] atLimitPlusExtra = new byte[9];
        try {
            invoke(method, new ByteArrayInputStream(atLimitPlusExtra), 8, 8);
            Assert.fail("a reported size equal to the limit must still reject a trailing byte");
        } catch (IOException expected) {
            Assert.assertTrue(expected.getMessage().contains("exceeds"));
        }
        try {
            invoke(method, new ByteArrayInputStream(oversized), 8, -1);
            Assert.fail("unknown size beyond limit must be rejected");
        } catch (IOException expected) {
            Assert.assertTrue(expected.getMessage().contains("exceeds"));
        }
    }

    @Test
    public void readBoundedContinuesWhenProviderSizeIsTooSmall() throws Exception {
        Method method = readBoundedMethod();
        byte[] expected = "123456".getBytes(StandardCharsets.UTF_8);
        byte[] actual = invoke(method, new ByteArrayInputStream(expected), 16, 4);
        Assert.assertArrayEquals(expected, actual);
    }

    @Test
    public void oversizedFileFallsBackToItsServicePortData() throws Exception {
        // Section and interface blocks only: nothing in the file belongs to the service port.
        ByteBuffer header = ByteBuffer.allocate(48).order(ByteOrder.LITTLE_ENDIAN);
        for (int value : new int[]{0x0A0D0D0A, 28, 0x1A2B3C4D, 1, -1, -1, 28, 1, 20, 101, 0, 20})
            header.putInt(value);
        ByteBuffer file = ByteBuffer.allocate(148).order(ByteOrder.LITTLE_ENDIAN);
        file.put(header.array()).putInt(5).putInt(100).putInt(144, 100);

        YkaAnalyzeActivity.LoadedCapture whole = YkaAnalyzeActivity.loadCapture(
                () -> new ByteArrayInputStream(file.array()), 148, 148, Set.of(9227));
        Assert.assertFalse(whole.servicePortsOnly);
        Assert.assertArrayEquals(file.array(), whole.bytes);
        Assert.assertEquals(148, whole.length);
        Assert.assertEquals(0, whole.cutOffBytes);
        for (long knownSize : new long[]{148, -1}) {
            YkaAnalyzeActivity.LoadedCapture filtered = YkaAnalyzeActivity.loadCapture(
                    () -> new ByteArrayInputStream(file.array()), knownSize, 120, Set.of(9227));
            Assert.assertTrue(filtered.servicePortsOnly);
            Assert.assertArrayEquals(header.array(), filtered.bytes);
            Assert.assertEquals(header.capacity(), filtered.length);
        }
        YkaAnalyzeActivity.LoadedCapture cut = YkaAnalyzeActivity.loadCapture(
                () -> new ByteArrayInputStream(file.array(), 0, 100), 100, 148, Set.of(9227));
        Assert.assertFalse(cut.servicePortsOnly);
        Assert.assertEquals(48, cut.length);
        Assert.assertEquals(52, cut.cutOffBytes);
    }

    private static Method readBoundedMethod() throws Exception {
        Method method = YkaAnalyzeActivity.class.getDeclaredMethod(
                "readBounded", InputStream.class, int.class, long.class);
        method.setAccessible(true);
        return method;
    }

    private static byte[] invoke(Method method, InputStream input, int limit, long knownSize)
            throws Exception {
        try {
            return (byte[]) method.invoke(null, input, limit, knownSize);
        } catch (java.lang.reflect.InvocationTargetException error) {
            Throwable cause = error.getCause();
            if (cause instanceof Exception)
                throw (Exception) cause;
            throw error;
        }
    }

    private static Path findActivitySource() {
        Path current = Path.of(System.getProperty("user.dir")).toAbsolutePath().normalize();
        for (int i = 0; i < 6 && current != null; i++, current = current.getParent()) {
            Path candidate = current.resolve("app/src/main/java/com/emanuelef/remote_capture/yka/pipeline/YkaAnalyzeActivity.java");
            if (Files.isRegularFile(candidate))
                return candidate;
        }
        throw new AssertionError("Cannot locate YkaAnalyzeActivity.java from user.dir="
                + System.getProperty("user.dir"));
    }

    private static final class ChunkedInputStream extends InputStream {
        private final ByteArrayInputStream delegate;
        private final int chunkSize;

        ChunkedInputStream(byte[] data, int chunkSize) {
            this.delegate = new ByteArrayInputStream(data);
            this.chunkSize = chunkSize;
        }

        @Override public int read() { return delegate.read(); }

        @Override public int read(byte[] buffer, int offset, int length) {
            return delegate.read(buffer, offset, Math.min(length, chunkSize));
        }
    }
}
