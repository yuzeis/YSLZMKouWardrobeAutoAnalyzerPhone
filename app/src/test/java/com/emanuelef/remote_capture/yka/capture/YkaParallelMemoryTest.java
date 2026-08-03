package com.emanuelef.remote_capture.yka.capture;

import org.junit.Assert;
import org.junit.Test;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

/** Exercises both live candidates on one high-varint-density wardrobe snapshot. */
public class YkaParallelMemoryTest {
    private static final int WARDROBE_ROW_COUNT = 16_000;

    @Test(timeout = 30_000)
    public void manySmallWardrobeRowsRunBothCandidatesWithoutRetainedReport()
            throws Exception {
        WardrobePayload payload = wardrobePayload();
        Assert.assertEquals(WARDROBE_ROW_COUNT, payload.rowCount);
        Assert.assertTrue("rows must exercise a dense varint stream",
                payload.varintCount >= WARDROBE_ROW_COUNT * 2);
        byte[] capture = pcapng(serverPackets(serverStream(payload.bytes)));
        ExecutorService candidates = Executors.newFixedThreadPool(2);
        try {
            YkaAutoCaptureProcessor.Result result =
                    YkaAutoCaptureProcessor.processFastest(capture,
                            asset("YKAPoolCatalog.json"),
                            asset("YKACompactCatalog.json"),
                            asset("YKACompatibilityProfiles.json"), candidates);
            Assert.assertNull("synthetic payload has no account identity", result);
            // Do not retain a completed report/result as a baseline for the next run.
            result = null;
        } finally {
            candidates.shutdownNow();
            Assert.assertTrue(candidates.awaitTermination(5, TimeUnit.SECONDS));
        }
        capture = null;
    }

    private static String asset(String name) throws Exception {
        return new String(Files.readAllBytes(
                Path.of("src/main/assets/yka", name)), StandardCharsets.UTF_8);
    }

    private static byte[] serverStream(byte[] protobufBytes) {
        ByteArrayOutputStream wrapper = new ByteArrayOutputStream();
        writeCompactUInt(wrapper, protobufBytes.length + 2L);
        wrapper.write(0x40);
        wrapper.write(0x02);
        wrapper.write(protobufBytes, 0, protobufBytes.length);
        byte[] wrapperBytes = wrapper.toByteArray();

        ByteArrayOutputStream stream = new ByteArrayOutputStream();
        stream.write(0x01);
        stream.write(0x00);
        stream.write(0x22);
        writeCompactUInt(stream, wrapperBytes.length);
        stream.write(wrapperBytes, 0, wrapperBytes.length);
        return stream.toByteArray();
    }

    private static WardrobePayload wardrobePayload() {
        ByteArrayOutputStream protobuf = new ByteArrayOutputStream();
        int varintCount = 0;
        // Keep the compact protocol prefix and one known scalar field from the
        // fixture, then add many small repeated wardrobe-like records.  This
        // exercises the real varint path rather than a single padding blob.
        protobuf.write(0x80);
        protobuf.write(0x02);
        varintCount++;
        protobuf.write(0x01);
        protobuf.write(0x12);
        protobuf.write(0x02);
        protobuf.write(0x08);
        protobuf.write(0x01);
        varintCount++;
        varintCount++;
        for (int row = 0; row < WARDROBE_ROW_COUNT; row++) {
            // field 2: repeated embedded row { id = 1; owned = 2 }.
            protobuf.write(0x12);
            int rowLength = rowVarintLength(row) + 3;
            protobuf.write(rowLength);
            protobuf.write(0x08);
            writeVarint(protobuf, row);
            varintCount++;
            protobuf.write(0x10);
            protobuf.write(0x01);
            varintCount++;
        }
        return new WardrobePayload(protobuf.toByteArray(), WARDROBE_ROW_COUNT,
                varintCount);
    }

    private static int rowVarintLength(int value) {
        int length = 1;
        while ((value >>>= 7) != 0)
            length++;
        return length;
    }

    private static final class WardrobePayload {
        final byte[] bytes;
        final int rowCount;
        final int varintCount;

        WardrobePayload(byte[] bytes, int rowCount, int varintCount) {
            this.bytes = bytes;
            this.rowCount = rowCount;
            this.varintCount = varintCount;
        }
    }

    private static byte[][] serverPackets(byte[] stream) {
        int payloadBytes = 60 * 1024;
        byte[][] packets = new byte[(stream.length + payloadBytes - 1) / payloadBytes][];
        int offset = 0;
        int sequence = 1;
        for(int index = 0; index < packets.length; index++) {
            int length = Math.min(payloadBytes, stream.length - offset);
            packets[index] = serverPacket(sequence,
                    Arrays.copyOfRange(stream, offset, offset + length));
            offset += length;
            sequence += length;
        }
        return packets;
    }

    private static byte[] serverPacket(int sequence, byte[] body) {
        byte[] packet = new byte[40 + body.length];
        packet[0] = 0x45;
        packet[2] = (byte)(packet.length >>> 8);
        packet[3] = (byte)packet.length;
        packet[8] = 64;
        packet[9] = 6;
        packet[12] = 10;
        packet[15] = 2;
        packet[16] = 10;
        packet[19] = 1;
        int tcp = 20;
        packet[tcp] = 0x24;
        packet[tcp + 1] = 0x0b;
        packet[tcp + 2] = (byte)(40000 >>> 8);
        packet[tcp + 3] = (byte)40000;
        packet[tcp + 4] = (byte)(sequence >>> 24);
        packet[tcp + 5] = (byte)(sequence >>> 16);
        packet[tcp + 6] = (byte)(sequence >>> 8);
        packet[tcp + 7] = (byte)sequence;
        packet[tcp + 12] = 0x50;
        packet[tcp + 13] = 0x10;
        System.arraycopy(body, 0, packet, 40, body.length);
        return packet;
    }

    private static byte[] pcapng(byte[][] packets) {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        littleInt(output, 0x0A0D0D0A);
        littleInt(output, 28);
        littleInt(output, 0x1A2B3C4D);
        littleInt(output, 1);
        littleInt(output, -1);
        littleInt(output, -1);
        littleInt(output, 28);
        littleInt(output, 1);
        littleInt(output, 20);
        littleInt(output, 101);
        littleInt(output, 0);
        littleInt(output, 20);
        for(byte[] packet : packets) {
            int padded = (packet.length + 3) & ~3;
            int blockLength = 32 + padded;
            littleInt(output, 6);
            littleInt(output, blockLength);
            littleInt(output, 0);
            littleInt(output, 0);
            littleInt(output, 0);
            littleInt(output, packet.length);
            littleInt(output, packet.length);
            output.write(packet, 0, packet.length);
            for(int index = packet.length; index < padded; index++)
                output.write(0);
            littleInt(output, blockLength);
        }
        return output.toByteArray();
    }

    private static void writeCompactUInt(ByteArrayOutputStream output, long value) {
        if(value < 0x80) {
            output.write((int)value);
        } else if(value < 0x4000) {
            output.write(0x80 | (int)(value >>> 8));
            output.write((int)value);
        } else if(value < 0x20000000L) {
            output.write(0xC0 | (int)(value >>> 24));
            output.write((int)(value >>> 16));
            output.write((int)(value >>> 8));
            output.write((int)value);
        } else {
            output.write(0xE0);
            output.write((int)(value >>> 24));
            output.write((int)(value >>> 16));
            output.write((int)(value >>> 8));
            output.write((int)value);
        }
    }

    private static void writeVarint(ByteArrayOutputStream output, long value) {
        long remaining = value;
        do {
            int next = (int)(remaining & 0x7f);
            remaining >>>= 7;
            output.write(remaining == 0 ? next : next | 0x80);
        } while(remaining != 0);
    }

    private static void littleInt(ByteArrayOutputStream output, int value) {
        byte[] bytes = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN)
                .putInt(value).array();
        output.write(bytes, 0, bytes.length);
    }
}
