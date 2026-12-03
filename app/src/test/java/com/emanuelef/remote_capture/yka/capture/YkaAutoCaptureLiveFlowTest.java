package com.emanuelef.remote_capture.yka.capture;

import android.content.Context;

import androidx.test.core.app.ApplicationProvider;

import com.emanuelef.remote_capture.yka.config.YkaConfigDictionaryPairStore;
import com.emanuelef.remote_capture.yka.pipeline.YkaCaptureAnalyzer;

import org.junit.Assert;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

import java.io.ByteArrayOutputStream;
import java.lang.reflect.Field;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Drives the controller with one synthetic game session delivered in pieces, the way
 * the capture thread delivers it, and compares the export with a one-shot analysis of
 * the same bytes.
 */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 27)
public class YkaAutoCaptureLiveFlowTest {
    private static final int CLIENT_PORT = 40000;

    @Test(timeout = 60_000)
    public void sessionDeliveredInPiecesExportsWhatOneShotAnalysisExports() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        YkaConfigDictionaryPairStore.Snapshot pair =
                YkaConfigDictionaryPairStore.open(context).snapshot();
        AtomicReference<YkaAutoCaptureProcessor.Result> exported = new AtomicReference<>();
        AtomicReference<String> failure = new AtomicReference<>();
        List<String> outcomes = new ArrayList<>();
        CountDownLatch terminal = new CountDownLatch(1);
        YkaAutoCaptureController.Listener listener = new YkaAutoCaptureController.Listener() {
            @Override public void onAnalysisOutcome(String outcome) {
                outcomes.add(outcome);
            }

            @Override public void onSuccess(YkaAutoCaptureProcessor.Result result) {
                exported.set(result);
                terminal.countDown();
            }
            @Override public void onFailure(String reason) {
                failure.set(reason);
                terminal.countDown();
            }
        };

        try(YkaAutoCaptureController controller =
                    new YkaAutoCaptureController(context, listener, pair)) {
            int port = controller.primaryServicePort();
            byte[] wardrobe = frame(576, concat(
                    bytesField(2, concat(field(1, 42), field(5, 1))), field(32, 0)));
            byte[] lottery = frame(737, concat(field(2, 1), field(3, 0),
                    bytesField(7, concat(field(1, 81), field(5, 7)))));
            byte[] shot = frame(740, concat(field(2, 1), field(6, 25571),
                    field(6, 0), field(6, 0)));
            byte[] server = concat(frame(1, new byte[0]), wardrobe, lottery, shot);
            byte[] identity = "100000000000001$fixture@1".getBytes(StandardCharsets.US_ASCII);
            byte[] client = concat(frame(3, concat(compact(identity.length), identity)),
                    frame(143, field(2, 0)));

            byte[] header = pcapngHeader();
            byte[] opening = concat(
                    packetBlock(tcp(true, 100, 0x02, port, new byte[0])),
                    packetBlock(tcp(false, 200, 0x12, port, new byte[0])),
                    packetBlock(tcp(true, 101, 0x10, port, new byte[0])));
            byte[] openingAck = packetBlock(tcp(true, 101, 0x10, port, new byte[0]));
            byte[] serverData = packetBlock(tcp(false, 201, 0x18, port, server));
            byte[] serverAck = packetBlock(tcp(false, 201 + server.length, 0x10, port,
                    new byte[0]));
            byte[] clientData = packetBlock(tcp(true, 101, 0x18, port, client));
            byte[] whole = concat(header, opening, openingAck, serverData, serverAck, clientData);
            YkaAutoCaptureProcessor.Result expected =
                    YkaAutoCaptureProcessor.process(whole, pair);
            Assert.assertNotNull("the synthetic session must be exportable", expected);
            Assert.assertEquals("100000000000001", expected.accountId);

            YkaPcapNgRollingSpool spool = (YkaPcapNgRollingSpool)field(controller, "mSpool");
            spool.setHeader(header);
            setField(controller, "mHeaderAdded", true);

            Assert.assertTrue(controller.offerResult(opening).matchedTarget);
            awaitAnalyzed(controller);
            Assert.assertEquals(List.of("configured_target_not_observed"), outcomes);
            // A fresh pass over connection setup without business data has the same outcome.
            Assert.assertTrue(controller.offerResult(openingAck).matchedTarget);
            awaitAnalyzed(controller);
            Assert.assertEquals(List.of("configured_target_not_observed"), outcomes);

            Assert.assertTrue(controller.offerResult(serverData).matchedTarget);
            // Let the analyzer read the server data before the client frames arrive.
            awaitAnalyzed(controller);
            synchronized(field(controller, "mLock")) {
                Assert.assertTrue(controller.offerResult(serverAck).matchedTarget);
                ScheduledFuture<?> idle = (ScheduledFuture<?>)field(controller, "mPendingTask");
                Assert.assertNotNull(idle);
                Assert.assertTrue("bare ACK should use the idle delay",
                        idle.getDelay(TimeUnit.MILLISECONDS) > 1_000);

                // The login and wardrobe confirmation arrive in a client-only chunk.
                Assert.assertTrue(controller.offerResult(clientData).matchedTarget);
                ScheduledFuture<?> prompt = (ScheduledFuture<?>)field(controller, "mPendingTask");
                Assert.assertNotSame("client payload should bring the analysis forward", idle, prompt);
                Assert.assertTrue(idle.isCancelled());
                Assert.assertTrue(prompt.getDelay(TimeUnit.MILLISECONDS) <= 500);
            }

            Assert.assertTrue("no terminal callback", terminal.await(30, TimeUnit.SECONDS));
            Assert.assertNull(failure.get());
            Assert.assertEquals("candidate_validated", outcomes.get(outcomes.size() - 1));
            YkaAutoCaptureProcessor.Result result = exported.get();
            Assert.assertEquals(expected.canonicalJson, result.canonicalJson);
            Assert.assertEquals(expected.c2Base64, result.c2Base64);
            Assert.assertEquals(expected.accountId, result.accountId);
            Assert.assertEquals(expected.accountBindingSha256, result.accountBindingSha256);
            // The window digest was built up across passes and still names these bytes.
            Assert.assertEquals(YkaCaptureAnalyzer.captureSha256(whole),
                    result.report.getAsJsonObject("capture").get("sha256").getAsString());
            Assert.assertEquals(whole.length,
                    result.report.getAsJsonObject("capture").get("size_bytes").getAsInt());
        }
    }

    private static void awaitAnalyzed(YkaAutoCaptureController controller) throws Exception {
        Object lock = field(controller, "mLock");
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(20);
        while(System.nanoTime() < deadline) {
            synchronized(lock) {
                if(!(boolean)field(controller, "mAnalysisRunning")
                        && (long)field(controller, "mLastAnalyzedCaptureGeneration")
                        >= (long)field(controller, "mCaptureGeneration"))
                    return;
            }
            Thread.sleep(20);
        }
        Assert.fail("the first analysis pass did not finish");
    }

    private static Object field(Object target, String name) throws Exception {
        Field field = target.getClass().getDeclaredField(name);
        field.setAccessible(true);
        return field.get(target);
    }

    private static void setField(Object target, String name, Object value) throws Exception {
        Field field = target.getClass().getDeclaredField(name);
        field.setAccessible(true);
        field.set(target, value);
    }

    private static byte[] pcapngHeader() {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        for(int value : new int[]{0x0A0D0D0A, 28, 0x1A2B3C4D, 1, -1, -1, 28, 1, 20, 101, 0, 20})
            writeInt(output, value);
        return output.toByteArray();
    }

    private static byte[] packetBlock(byte[] packet) {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        int padded = (packet.length + 3) & ~3;
        for(int value : new int[]{6, 32 + padded, 0, 0, 0, packet.length, packet.length})
            writeInt(output, value);
        output.write(packet, 0, packet.length);
        for(int index = packet.length; index < padded; index++)
            output.write(0);
        writeInt(output, 32 + padded);
        return output.toByteArray();
    }

    private static byte[] tcp(boolean fromClient, int sequence, int flags, int serverPort,
                              byte[] body) {
        byte[] packet = new byte[40 + body.length];
        packet[0] = 0x45;
        packet[2] = (byte)(packet.length >>> 8);
        packet[3] = (byte)packet.length;
        packet[8] = 64;
        packet[9] = 6;
        packet[12] = 10;
        packet[15] = (byte)(fromClient ? 1 : 2);
        packet[16] = 10;
        packet[19] = (byte)(fromClient ? 2 : 1);
        int sourcePort = fromClient ? CLIENT_PORT : serverPort;
        int destinationPort = fromClient ? serverPort : CLIENT_PORT;
        ByteBuffer.wrap(packet).putShort(20, (short)sourcePort)
                .putShort(22, (short)destinationPort).putInt(24, sequence);
        packet[32] = 0x50;
        packet[33] = (byte)flags;
        System.arraycopy(body, 0, packet, 40, body.length);
        return packet;
    }

    private static byte[] frame(int type, byte[] payload) {
        return concat(compact(type), compact(payload.length), payload);
    }

    private static byte[] field(int number, long value) {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        writeVarint(output, (long)number << 3);
        writeVarint(output, value);
        return output.toByteArray();
    }

    private static byte[] bytesField(int number, byte[] value) {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        writeVarint(output, (long)number << 3 | 2);
        writeVarint(output, value.length);
        output.write(value, 0, value.length);
        return output.toByteArray();
    }

    private static byte[] compact(long value) {
        if(value < 128)
            return new byte[]{(byte)value};
        if(value < 16384)
            return new byte[]{(byte)(0x80 | (value >> 8)), (byte)value};
        throw new IllegalArgumentException("test compact value is too large");
    }

    private static void writeVarint(ByteArrayOutputStream output, long value) {
        while(value >= 128) {
            output.write((byte)(value | 0x80));
            value >>>= 7;
        }
        output.write((byte)value);
    }

    private static byte[] concat(byte[]... values) {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        for(byte[] value : values)
            output.write(value, 0, value.length);
        return output.toByteArray();
    }

    private static void writeInt(ByteArrayOutputStream output, int value) {
        byte[] bytes = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN)
                .putInt(value).array();
        output.write(bytes, 0, bytes.length);
    }
}
