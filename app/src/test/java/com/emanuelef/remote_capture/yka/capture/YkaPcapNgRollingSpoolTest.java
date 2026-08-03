package com.emanuelef.remote_capture.yka.capture;

import com.emanuelef.remote_capture.yka.pcap.PcapCapture;
import com.emanuelef.remote_capture.yka.pcap.PcapNgReader;
import com.emanuelef.remote_capture.yka.pcap.YkaTcpFlow;
import com.emanuelef.remote_capture.yka.pcap.YkaTcpReassembler;

import org.junit.Assert;
import org.junit.Test;

import java.io.File;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

public class YkaPcapNgRollingSpoolTest {
    private static final int WINDOW_BYTES = 96 * 1024;

    @Test public void rollsAcrossManyWindowsWithHeaderInEveryAnalysisSegment()
            throws Exception {
        File directory = Files.createTempDirectory("yka-rolling-spool-").toFile();
        byte[] header = pcapngHeader();
        byte[] packet = pcapngBlock(6, 32 * 1024);
        YkaPcapNgRollingSpool spool = new YkaPcapNgRollingSpool(
                directory, header, WINDOW_BYTES);
        List<YkaPcapNgRollingSpool.Segment> segments = new ArrayList<>();
        try {
            for(int index = 0; index < 9; index++)
                spool.append(packet);
            YkaPcapNgRollingSpool.Segment segment;
            while((segment = spool.takeForAnalysis()) != null)
                segments.add(segment);

            Assert.assertTrue(segments.size() >= 3);
            Assert.assertTrue(spool.maxObservedWindowBytes() <= WINDOW_BYTES);
            byte[] analysisWindow = new byte[WINDOW_BYTES];
            for(YkaPcapNgRollingSpool.Segment current : segments) {
                Assert.assertTrue(current.length <= WINDOW_BYTES);
                spool.readInto(current, analysisWindow);
                Assert.assertArrayEquals(header, slice(analysisWindow, header.length));
                Assert.assertArrayEquals(packet, slice(analysisWindow, header.length,
                        packet.length));
            }
        } finally {
            for(YkaPcapNgRollingSpool.Segment segment : segments)
                spool.release(segment);
            spool.close();
            Assert.assertTrue(directory.delete());
        }
    }

    @Test public void lateHeaderMakesBufferedWindowValidWithoutGrowingIt()
            throws Exception {
        File directory = Files.createTempDirectory("yka-rolling-late-header-").toFile();
        byte[] header = pcapngHeader();
        byte[] packet = pcapngBlock(6, 16 * 1024);
        YkaPcapNgRollingSpool spool = new YkaPcapNgRollingSpool(
                directory, null, WINDOW_BYTES);
        YkaPcapNgRollingSpool.Segment segment = null;
        try {
            spool.append(packet);
            spool.append(packet);
            spool.setHeader(header);
            segment = spool.takeForAnalysis();
            Assert.assertNotNull(segment);
            Assert.assertTrue(segment.length <= WINDOW_BYTES);
            byte[] analysisWindow = new byte[WINDOW_BYTES];
            spool.readInto(segment, analysisWindow);
            Assert.assertArrayEquals(header, slice(analysisWindow, header.length));
        } finally {
            spool.release(segment);
            spool.close();
            Assert.assertTrue(directory.delete());
        }
    }

    @Test public void nextWindowReassemblesTcpFramesThatStartedBeforeRotation()
            throws Exception {
        int windowBytes = 128 * 1024;
        File directory = Files.createTempDirectory("yka-rolling-tcp-").toFile();
        YkaPcapNgRollingSpool spool = new YkaPcapNgRollingSpool(
                directory, pcapngHeader(), windowBytes);
        YkaPcapNgRollingSpool.Segment first = null;
        YkaPcapNgRollingSpool.Segment second = null;
        try {
            spool.append(pcapngBlock(0x40000001, 112 * 1024));
            spool.append(enhancedPacket(tcpPacket(40000, 9227, 100, 0x02, new byte[0])));
            spool.append(enhancedPacket(tcpPacket(9227, 40000, 500, 0x12, new byte[0])));
            spool.append(enhancedPacket(tcpPacket(40000, 9227, 101, 0x10, new byte[0])));
            spool.append(enhancedPacket(tcpPacket(40000, 9227, 101, 0x18,
                    new byte[]{'A', 'B'})));
            // This block rolls the window; the following payload must still see the handshake.
            spool.append(pcapngBlock(0x40000002, 16 * 1024));
            spool.append(enhancedPacket(tcpPacket(40000, 9227, 103, 0x18,
                    new byte[]{'C', 'D'})));

            first = spool.takeForAnalysis();
            second = spool.takeForAnalysis();
            Assert.assertNotNull(first);
            Assert.assertNotNull(second);
            byte[] analysisWindow = new byte[windowBytes];
            spool.readInto(second, analysisWindow);
            PcapCapture capture = PcapNgReader.read(analysisWindow, second.length);
            List<YkaTcpFlow> flows = YkaTcpReassembler.reassembleAll(capture, Set.of(9227));
            Assert.assertEquals(1, flows.size());
            Assert.assertTrue(flows.get(0).handshakeComplete());
            Assert.assertArrayEquals(new byte[]{'A', 'B', 'C', 'D'},
                    flows.get(0).clientToServer);
        } finally {
            spool.release(first);
            spool.release(second);
            spool.close();
            Assert.assertTrue(directory.delete());
        }
    }

    @Test public void fourMibOverlapPreservesTwoMibTcpPayloadAcrossAnEightMibWindow()
            throws Exception {
        int mib = 1024 * 1024;
        int windowBytes = YkaAutoCaptureController.MAX_ANALYSIS_WINDOW_BYTES;
        File directory = Files.createTempDirectory("yka-rolling-large-tcp-").toFile();
        YkaPcapNgRollingSpool spool = new YkaPcapNgRollingSpool(
                directory, pcapngHeader(), windowBytes);
        YkaPcapNgRollingSpool.Segment first = null;
        YkaPcapNgRollingSpool.Segment second = null;
        int payloadFrameBytes = 60 * 1024;
        int payloadFrameCount = 35;
        int payloadBytes = payloadFrameBytes * payloadFrameCount;
        try {
            spool.append(pcapngBlock(0x40000003, 5 * mib + 512 * 1024));
            spool.append(enhancedPacket(tcpPacket(40000, 9227, 100, 0x02, new byte[0])));
            spool.append(enhancedPacket(tcpPacket(9227, 40000, 500, 0x12, new byte[0])));
            spool.append(enhancedPacket(tcpPacket(40000, 9227, 101, 0x10, new byte[0])));
            int nextSequence = appendPayloadFrames(spool, 101, (byte)'A',
                    payloadFrameBytes, payloadFrameCount);
            spool.append(pcapngBlock(0x40000004, mib));
            appendPayloadFrames(spool, nextSequence, (byte)'B', payloadFrameBytes,
                    payloadFrameCount);

            first = spool.takeForAnalysis();
            second = spool.takeForAnalysis();
            Assert.assertNotNull(first);
            Assert.assertNotNull(second);
            Assert.assertTrue(spool.maxObservedWindowBytes() <= windowBytes);
            byte[] analysisWindow = new byte[windowBytes];
            spool.readInto(second, analysisWindow);
            List<YkaTcpFlow> flows = YkaTcpReassembler.reassembleAll(
                    PcapNgReader.read(analysisWindow, second.length), Set.of(9227));
            Assert.assertEquals(1, flows.size());
            Assert.assertTrue(flows.get(0).handshakeComplete());
            Assert.assertTrue(payloadBytes >= 2 * mib);
            Assert.assertEquals(2 * payloadBytes, flows.get(0).clientToServer.length);
            Assert.assertEquals('A', flows.get(0).clientToServer[0]);
            Assert.assertEquals('A', flows.get(0).clientToServer[payloadBytes - 1]);
            Assert.assertEquals('B', flows.get(0).clientToServer[payloadBytes]);
            Assert.assertEquals('B', flows.get(0).clientToServer[2 * payloadBytes - 1]);
        } finally {
            spool.release(first);
            spool.release(second);
            spool.close();
            Assert.assertTrue(directory.delete());
        }
    }

    @Test public void sessionLimitStopsAt256MibWithoutRequiringA256MibWindow() {
        long beforeLimit = YkaAutoCaptureController.MAX_SESSION_CAPTURE_BYTES - 1L;
        Assert.assertFalse(YkaAutoCaptureController.sessionLimitReached(beforeLimit));
        Assert.assertEquals(YkaAutoCaptureController.MAX_SESSION_CAPTURE_BYTES,
                YkaAutoCaptureController.advanceSessionBytes(beforeLimit, 1));
        Assert.assertTrue(YkaAutoCaptureController.sessionLimitReached(
                YkaAutoCaptureController.MAX_SESSION_CAPTURE_BYTES));
        Assert.assertFalse(YkaAutoCaptureController.fitsSessionLimit(
                YkaAutoCaptureController.MAX_SESSION_CAPTURE_BYTES - 1L, 2));
        Assert.assertEquals(8 * 1024 * 1024,
                YkaAutoCaptureController.MAX_ANALYSIS_WINDOW_BYTES);
    }

    @Test public void stableCandidateRequiresAFrozenFullyAnalyzedWatermark() {
        Assert.assertTrue(YkaAutoCaptureController.candidateCanComplete(
                true, 1_200, 2, 7, 7, false));
        Assert.assertFalse(YkaAutoCaptureController.candidateCanComplete(
                true, 1_200, 2, 7, 8, false));
        Assert.assertFalse(YkaAutoCaptureController.candidateCanComplete(
                true, 1_200, 2, 7, 7, true));
        Assert.assertFalse(YkaAutoCaptureController.candidateCanComplete(
                true, 1_199, 2, 7, 7, false));
        Assert.assertTrue(YkaAutoCaptureController.shouldFreezeForFinalAnalysis(
                1_200, 2, true));
        Assert.assertFalse(YkaAutoCaptureController.shouldFreezeForFinalAnalysis(
                1_199, 2, true));
        Assert.assertFalse(YkaAutoCaptureController.shouldFreezeForFinalAnalysis(
                1_200, 2, false));
    }

    @Test public void recoverableAnalysisErrorsTransitionToVisibleFailure() {
        Assert.assertTrue(YkaAutoCaptureController.shouldStopForAnalysisError(
                new OutOfMemoryError("analysis heap")));
        Assert.assertTrue(YkaAutoCaptureController.shouldStopForAnalysisError(
                new StackOverflowError("analysis recursion")));
        Assert.assertFalse(YkaAutoCaptureController.shouldStopForAnalysisError(
                new ThreadDeath()));
        Assert.assertFalse(YkaAutoCaptureController.shouldStopForAnalysisError(
                new InternalError("virtual machine failure")));
    }

    @Test public void oversizedContextBlockResetsOverlapAndReportsWarning()
            throws Exception {
        File directory = Files.createTempDirectory("yka-rolling-oversized-").toFile();
        YkaPcapNgRollingSpool spool = new YkaPcapNgRollingSpool(
                directory, pcapngHeader(), WINDOW_BYTES);
        try {
            spool.append(pcapngBlock(6, 64 * 1024));
            List<String> warnings = spool.drainWarnings();
            Assert.assertEquals(1, warnings.size());
            Assert.assertTrue(warnings.get(0).contains("overlap context reset"));
            Assert.assertTrue(spool.drainWarnings().isEmpty());
            spool.append(pcapngBlock(6, 16 * 1024));
        } finally {
            spool.close();
            Assert.assertTrue(directory.delete());
        }
    }

    @Test public void failedContextTrimKeepsOldContextWritableAndLeaksNoFiles()
            throws Exception {
        File directory = Files.createTempDirectory("yka-rolling-trim-failure-").toFile();
        AtomicInteger copies = new AtomicInteger();
        YkaPcapNgRollingSpool spool = new YkaPcapNgRollingSpool(
                directory, pcapngHeader(), WINDOW_BYTES,
                (source, offset, length, destination) -> {
                    if(copies.incrementAndGet() == 2)
                        throw new IOException("injected context trim failure");
                    YkaPcapNgRollingSpool.copyFileRange(
                            source, offset, length, destination);
                });
        byte[] block = pcapngBlock(6, 16 * 1024);
        try {
            for(int index = 0; index < 6; index++)
                spool.append(block);
            try {
                spool.append(block);
                Assert.fail("expected injected context trim failure");
            } catch(IOException expected) {
                Assert.assertTrue(expected.getMessage().contains("injected"));
            }
            spool.append(block);
            Assert.assertTrue(spool.hasPendingData());
        } finally {
            spool.close();
            Assert.assertTrue(directory.delete());
        }
    }

    @Test public void uncheckedContextTrimFailureIsCleanedAndNormalized()
            throws Exception {
        File directory = Files.createTempDirectory("yka-rolling-trim-runtime-").toFile();
        AtomicInteger copies = new AtomicInteger();
        YkaPcapNgRollingSpool spool = new YkaPcapNgRollingSpool(
                directory, pcapngHeader(), WINDOW_BYTES,
                (source, offset, length, destination) -> {
                    if(copies.incrementAndGet() == 2)
                        throw new IllegalStateException("injected unchecked trim failure");
                    YkaPcapNgRollingSpool.copyFileRange(
                            source, offset, length, destination);
                });
        byte[] block = pcapngBlock(6, 16 * 1024);
        try {
            for(int index = 0; index < 6; index++)
                spool.append(block);
            try {
                spool.append(block);
                Assert.fail("expected normalized context trim failure");
            } catch(IOException expected) {
                Assert.assertTrue(expected.getMessage().contains("context replacement"));
                Assert.assertTrue(expected.getCause() instanceof IllegalStateException);
            }
            spool.append(block);
            Assert.assertTrue(spool.hasPendingData());
        } finally {
            spool.close();
            Assert.assertTrue(directory.delete());
        }
    }

    private static byte[] pcapngBlock(int type, int length) {
        if(length < 12 || (length & 3) != 0)
            throw new IllegalArgumentException("invalid test PCAPNG block length");
        byte[] block = new byte[length];
        ByteBuffer buffer = ByteBuffer.wrap(block).order(ByteOrder.LITTLE_ENDIAN);
        buffer.putInt(type);
        buffer.putInt(length);
        buffer.putInt(length - 4, length);
        return block;
    }

    private static byte[] pcapngHeader() {
        byte[] header = new byte[48];
        ByteBuffer buffer = ByteBuffer.wrap(header).order(ByteOrder.LITTLE_ENDIAN);
        buffer.putInt(0x0A0D0D0A).putInt(28).putInt(0x1A2B3C4D);
        buffer.putShort((short)1).putShort((short)0).putLong(-1L).putInt(28);
        buffer.putInt(1).putInt(20).putShort((short)101).putShort((short)0);
        buffer.putInt(65535).putInt(20);
        return header;
    }

    private static byte[] enhancedPacket(byte[] packet) {
        int padded = (packet.length + 3) & ~3;
        byte[] block = new byte[32 + padded];
        ByteBuffer buffer = ByteBuffer.wrap(block).order(ByteOrder.LITTLE_ENDIAN);
        buffer.putInt(6).putInt(block.length).putInt(0).putLong(0);
        buffer.putInt(packet.length).putInt(packet.length).put(packet);
        buffer.putInt(block.length - 4, block.length);
        return block;
    }

    private static int appendPayloadFrames(YkaPcapNgRollingSpool spool, int sequence,
                                           byte value, int frameBytes, int frameCount)
            throws Exception {
        byte[] payload = new byte[frameBytes];
        java.util.Arrays.fill(payload, value);
        for(int index = 0; index < frameCount; index++) {
            spool.append(enhancedPacket(tcpPacket(40000, 9227, sequence, 0x18, payload)));
            sequence += frameBytes;
        }
        return sequence;
    }

    private static byte[] tcpPacket(int sourcePort, int destinationPort,
                                    int sequence, int flags, byte[] payload) {
        byte[] packet = new byte[40 + payload.length];
        packet[0] = 0x45;
        packet[2] = (byte)(packet.length >>> 8);
        packet[3] = (byte)packet.length;
        packet[8] = 64;
        packet[9] = 6;
        packet[12] = 10;
        packet[15] = (byte)(sourcePort == 9227 ? 2 : 1);
        packet[16] = 10;
        packet[19] = (byte)(sourcePort == 9227 ? 1 : 2);
        int tcp = 20;
        packet[tcp] = (byte)(sourcePort >>> 8);
        packet[tcp + 1] = (byte)sourcePort;
        packet[tcp + 2] = (byte)(destinationPort >>> 8);
        packet[tcp + 3] = (byte)destinationPort;
        packet[tcp + 4] = (byte)(sequence >>> 24);
        packet[tcp + 5] = (byte)(sequence >>> 16);
        packet[tcp + 6] = (byte)(sequence >>> 8);
        packet[tcp + 7] = (byte)sequence;
        packet[tcp + 12] = 0x50;
        packet[tcp + 13] = (byte)flags;
        System.arraycopy(payload, 0, packet, 40, payload.length);
        return packet;
    }

    private static byte[] slice(byte[] value, int length) {
        return slice(value, 0, length);
    }

    private static byte[] slice(byte[] value, int offset, int length) {
        byte[] slice = new byte[length];
        System.arraycopy(value, offset, slice, 0, length);
        return slice;
    }
}
