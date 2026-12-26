package com.emanuelef.remote_capture.yka.capture;

import android.content.Context;

import androidx.preference.PreferenceManager;
import androidx.test.core.app.ApplicationProvider;

import com.emanuelef.remote_capture.model.Prefs;
import com.emanuelef.remote_capture.yka.config.YkaConfigDictionaryPairStore;
import com.emanuelef.remote_capture.yka.pipeline.YkaCaptureAnalyzer;
import com.google.gson.JsonObject;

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
import java.util.Random;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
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

            // The game downloads more than the session limit before it logs in.
            byte[] download = packetBlock(tcp(false, 1, 0x18, 443, new byte[60_000]));
            for(long sent = 0; sent <= YkaAutoCaptureController.MAX_SESSION_CAPTURE_BYTES;
                    sent += download.length)
                Assert.assertFalse(controller.offerResult(download).matchedTarget);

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

    /**
     * The dumper writes the UID map once, at the start of the session. After the first
     * window is full, a SEA player who logs in again must still get a result.
     */
    @Test(timeout = 120_000)
    public void seaReconnectAfterWindowRolloverStillExports() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        YkaConfigDictionaryPairStore.Snapshot pair =
                YkaConfigDictionaryPairStore.open(context).snapshot();
        AtomicReference<YkaAutoCaptureProcessor.Result> exported = new AtomicReference<>();
        AtomicReference<String> failure = new AtomicReference<>();
        CountDownLatch terminal = new CountDownLatch(1);
        YkaAutoCaptureController.Listener listener = new YkaAutoCaptureController.Listener() {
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
                    new YkaAutoCaptureController(context, listener, pair, true)) {
            int port = controller.primaryServicePort();
            YkaPcapNgRollingSpool spool = (YkaPcapNgRollingSpool)field(controller, "mSpool");
            spool.setHeader(pcapngHeader());
            setField(controller, "mHeaderAdded", true);

            Assert.assertTrue(controller.offer(concat(
                    packetBlock(tcp(true, 100, 0x02, port, new byte[0])),
                    packetBlock(tcp(false, 200, 0x12, port, new byte[0])))));
            byte[] body = new byte[1400];
            new Random(9227).nextBytes(body);
            int sequence = 201;
            while(spool.analysisStartOffset() == 0) {
                ByteArrayOutputStream chunk = new ByteArrayOutputStream();
                for(int index = 0; index < 180; index++, sequence += body.length)
                    chunk.writeBytes(packetBlock(tcp(false, sequence, 0x18, port, body)));
                Assert.assertTrue(controller.offer(chunk.toByteArray()));
                awaitAnalyzed(controller);
            }
            Assert.assertNull(failure.get());
            Assert.assertNull(exported.get());

            // Two rows without a count, the shape only the SEA server sends.
            byte[] draws = frame(737, concat(field(2, 1), field(3, 0),
                    bytesField(7, concat(field(1, 4), field(2, 1))),
                    bytesField(7, concat(field(1, 81), field(2, 1), field(3, 0),
                            field(4, 0), field(5, 7))),
                    bytesField(7, concat(field(1, 5), field(2, 1)))));
            byte[] server = concat(frame(1, new byte[0]),
                    frame(576, concat(bytesField(2, concat(field(1, 42), field(5, 1))),
                            field(32, 0))),
                    frame(637, bytesField(2, field(1, 123))), draws,
                    frame(740, concat(field(2, 1), field(6, 25571), field(6, 0), field(6, 0))));
            byte[] identity = "100000000000001$fixture@1".getBytes(StandardCharsets.US_ASCII);
            byte[] client = concat(frame(3, concat(compact(identity.length), identity)),
                    frame(143, field(2, 0)));
            int clientPort = CLIENT_PORT + 1;
            Assert.assertTrue(controller.offer(concat(
                    packetBlock(tcp(true, 100, 0x02, clientPort, port, new byte[0])),
                    packetBlock(tcp(false, 200, 0x12, clientPort, port, new byte[0])),
                    packetBlock(tcp(true, 101, 0x18, clientPort, port, client)),
                    packetBlock(tcp(false, 201, 0x18, clientPort, port, server)))));

            Assert.assertTrue("no terminal callback", terminal.await(30, TimeUnit.SECONDS));
            Assert.assertNull(failure.get());
            Assert.assertEquals("100000000000001", exported.get().accountId);
            Assert.assertTrue(exported.get().warnings.stream()
                    .anyMatch(warning -> warning.contains("SEA")));
        }
    }

    @Test(timeout = 60_000)
    public void waitsForTheOwnHomeWhenTheFurnitureIsWanted() throws Exception {
        try(HomeSession session = new HomeSession(true)) {
            session.sendWardrobe();
            Assert.assertTrue(session.waiting.await(30, TimeUnit.SECONDS));
            // Well past the time after which a result is delivered without the option.
            Assert.assertFalse(session.terminal.await(3, TimeUnit.SECONDS));
            session.send(wrapped(544, concat(field(1, 544), field(2, 91))));
            session.send(wrapped(521, concat(field(2, 9), bytesField(13, concat(field(1, 92),
                    bytesField(2, concat(field(1, 2000), field(2, 1))))))));
            Assert.assertFalse("somebody else's home", session.terminal.await(4, TimeUnit.SECONDS));
            session.send(wrapped(521, concat(field(2, 9), bytesField(13, concat(field(1, 91),
                    bytesField(2, concat(field(1, 1790), field(2, 3), field(3, 1))))))));
            Assert.assertTrue(session.terminal.await(30, TimeUnit.SECONDS));
            Assert.assertNull(session.failure.get());
            Assert.assertEquals("[[1790,3,1]]", session.exported.get().report
                    .getAsJsonObject("items").getAsJsonObject("furniture")
                    .get("entries").toString());
            Assert.assertEquals(1, session.waits.get());
        }
    }

    @Test(timeout = 60_000)
    public void aWaitingResultIsDeliveredWhenTheUserStopsOrTheCaptureBreaks() throws Exception {
        for(boolean broken : new boolean[] { false, true }) {
            try(HomeSession session = new HomeSession(true)) {
                Assert.assertFalse("nothing to save yet", session.controller.finishWithoutHome());
                session.sendWardrobe();
                Assert.assertTrue(session.waiting.await(30, TimeUnit.SECONDS));
                if(broken) session.controller.onNativeDumpFailure();
                else Assert.assertTrue(session.controller.finishWithoutHome());
                Assert.assertTrue(session.terminal.await(30, TimeUnit.SECONDS));
                Assert.assertNull(session.failure.get());
                JsonObject items = session.exported.get().report.getAsJsonObject("items");
                Assert.assertFalse(items.getAsJsonObject("furniture")
                        .get("complete").getAsBoolean());
                Assert.assertTrue(items.getAsJsonObject("photo_locks")
                        .get("complete").getAsBoolean());
                Assert.assertFalse(session.controller.finishWithoutHome());
            }
        }
    }

    @Test(timeout = 60_000)
    public void doesNotWaitForTheHomeWithoutTheOption() throws Exception {
        try(HomeSession session = new HomeSession(false)) {
            session.sendWardrobe();
            Assert.assertTrue(session.terminal.await(30, TimeUnit.SECONDS));
            Assert.assertNotNull(session.exported.get());
            Assert.assertEquals(0, session.waits.get());
        }
    }

    /** One login with a complete wardrobe on which further server data can be sent. */
    private static final class HomeSession implements AutoCloseable,
            YkaAutoCaptureController.Listener {
        final AtomicReference<YkaAutoCaptureProcessor.Result> exported = new AtomicReference<>();
        final AtomicReference<String> failure = new AtomicReference<>();
        final CountDownLatch waiting = new CountDownLatch(1);
        final CountDownLatch terminal = new CountDownLatch(1);
        final AtomicInteger waits = new AtomicInteger();
        final YkaAutoCaptureController controller;
        final int port;
        int sequence = 201;

        HomeSession(boolean furniture) throws Exception {
            Context context = ApplicationProvider.getApplicationContext();
            PreferenceManager.getDefaultSharedPreferences(context).edit()
                    .putBoolean(Prefs.PREF_YKA_CAPTURE_FURNITURE, furniture).commit();
            controller = new YkaAutoCaptureController(context, this,
                    YkaConfigDictionaryPairStore.open(context).snapshot());
            port = controller.primaryServicePort();
            ((YkaPcapNgRollingSpool)field(controller, "mSpool")).setHeader(pcapngHeader());
            setField(controller, "mHeaderAdded", true);
        }

        void sendWardrobe() {
            byte[] identity = "100000000000001$fixture@1".getBytes(StandardCharsets.US_ASCII);
            Assert.assertTrue(controller.offer(concat(
                    packetBlock(tcp(true, 100, 0x02, port, new byte[0])),
                    packetBlock(tcp(false, 200, 0x12, port, new byte[0])),
                    packetBlock(tcp(true, 101, 0x18, port, concat(
                            frame(3, concat(compact(identity.length), identity)),
                            frame(143, field(2, 0))))))));
            send(concat(frame(1, new byte[0]),
                    frame(576, concat(bytesField(2, concat(field(1, 42), field(5, 1))),
                            field(32, 0))),
                    frame(737, concat(field(2, 1), field(3, 0),
                            bytesField(7, concat(field(1, 81), field(5, 7))))),
                    frame(740, concat(field(2, 1), field(6, 25571), field(6, 0), field(6, 0)))));
        }

        void send(byte[] server) {
            Assert.assertTrue(controller.offer(
                    packetBlock(tcp(false, sequence, 0x18, port, server))));
            sequence += server.length;
        }

        @Override public void onWaitingForHome() {
            waits.incrementAndGet();
            waiting.countDown();
        }

        @Override public void onSuccess(YkaAutoCaptureProcessor.Result result) {
            exported.set(result);
            terminal.countDown();
        }

        @Override public void onFailure(String reason) {
            failure.set(reason);
            terminal.countDown();
        }

        @Override public void close() {
            controller.close();
        }
    }

    private static byte[] wrapped(int command, byte[] body) {
        return frame(34, concat(compact(body.length + 2),
                new byte[] { (byte)command, (byte)(command >> 8) }, body));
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
        return tcp(fromClient, sequence, flags, CLIENT_PORT, serverPort, body);
    }

    private static byte[] tcp(boolean fromClient, int sequence, int flags, int clientPort,
                              int serverPort, byte[] body) {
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
        int sourcePort = fromClient ? clientPort : serverPort;
        int destinationPort = fromClient ? serverPort : clientPort;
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
