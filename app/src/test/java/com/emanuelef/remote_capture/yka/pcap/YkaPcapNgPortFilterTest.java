package com.emanuelef.remote_capture.yka.pcap;

import org.junit.Assert;
import org.junit.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;
import java.util.Set;

public class YkaPcapNgPortFilterTest {
    @Test public void retainsOnlyConfiguredTcpPortBlocks() throws Exception {
        byte[] unrelated = enhancedPacket(ipv4Tcp(40000, 443, new byte[]{1, 2, 3}));
        byte[] game = enhancedPacket(ipv4Tcp(40000, 9227, new byte[]{4, 5, 6}));
        byte[] filtered = YkaPcapNgPortFilter.retainTcpPorts(
                concat(unrelated, game), Set.of(9227));

        Assert.assertArrayEquals(game, filtered);
        PcapCapture parsed = PcapNgReader.read(concat(preamble(), filtered));
        Assert.assertEquals(1, parsed.packets.size());
        Assert.assertEquals(1, YkaTcpReassembler.reassemble(parsed).size());
    }

    @Test public void filteredResultPreservesBytesAndReportsTargetMatch() {
        byte[] unrelated = enhancedPacket(ipv4Tcp(40000, 443, new byte[]{1, 2, 3}));
        byte[] game = enhancedPacket(ipv4Tcp(40000, 9227, new byte[]{4, 5, 6}));
        byte[] chunk = concat(preamble(), concat(unrelated, game));

        YkaPcapNgPortFilter.FilterResult result =
                YkaPcapNgPortFilter.retainTcpPortsWithMatch(chunk, Set.of(9227));

        Assert.assertArrayEquals(concat(preamble(), game), result.retainedBytes);
        Assert.assertArrayEquals(result.retainedBytes,
                YkaPcapNgPortFilter.retainTcpPorts(chunk, Set.of(9227)));
        Assert.assertTrue(result.matchedTarget);
    }

    @Test public void streamedFileKeepsTheSameBlocksForEveryReadSize() throws Exception {
        byte[] download = enhancedPacket(ipv4Tcp(40000, 443, new byte[60_000]));
        byte[] game = enhancedPacket(ipv4Tcp(40000, 9227, new byte[]{4, 5, 6}));
        // Larger than the read buffer, so it has to grow.
        byte[] otherBlock = new byte[1_500_000];
        ByteBuffer.wrap(otherBlock).order(ByteOrder.LITTLE_ENDIAN).putInt(0, 5)
                .putInt(4, otherBlock.length).putInt(otherBlock.length - 4, otherBlock.length);
        byte[] file = concat(concat(preamble(), download),
                concat(concat(game, otherBlock), concat(download, game)));
        byte[] expected = concat(preamble(), concat(game, game));
        for(int readSize : new int[]{7, 8192, file.length}) {
            InputStream input = new ByteArrayInputStream(file) {
                @Override public synchronized int read(byte[] target, int offset, int length) {
                    return super.read(target, offset, Math.min(length, readSize));
                }
            };
            YkaPcapNgPortFilter.FilteredFile filtered = YkaPcapNgPortFilter.retainTcpPorts(
                    input, Set.of(9227), 2_000_000);
            Assert.assertArrayEquals(expected, filtered.retainedBytes);
            Assert.assertEquals(0, filtered.cutOffBytes);
        }
    }

    @Test public void streamedFileRejectsTooMuchTargetDataAndDamagedInput() throws Exception {
        byte[] game = enhancedPacket(ipv4Tcp(40000, 9227, new byte[600]));
        byte[] file = concat(preamble(), concat(game, game));
        Assert.assertThrows(YkaPcapNgPortFilter.CaptureTooLargeException.class,
                () -> YkaPcapNgPortFilter.retainTcpPorts(new ByteArrayInputStream(file),
                        Set.of(9227), file.length - 4));
        byte[] badLength = file.clone();
        badLength[preamble().length + 4] ^= 1;
        byte[] oversizedBlock = file.clone();
        ByteBuffer.wrap(oversizedBlock).order(ByteOrder.LITTLE_ENDIAN)
                .putInt(preamble().length + game.length + 4, 1024 * 1024);
        for(byte[] damaged : new byte[][]{badLength, oversizedBlock,
                Arrays.copyOf(file, 20), new byte[64], game}) {
            Assert.assertEquals(damaged.length,
                    YkaPcapNgPortFilter.lengthWithoutCutOffBlock(damaged));
            Assert.assertThrows(IllegalArgumentException.class,
                    () -> YkaPcapNgPortFilter.retainTcpPorts(new ByteArrayInputStream(damaged),
                            Set.of(9227), 2_000_000));
        }
    }

    @Test public void onlyAnIncompleteLastBlockIsCutOff() throws Exception {
        byte[] game = enhancedPacket(ipv4Tcp(40000, 9227, new byte[600]));
        byte[] complete = concat(preamble(), game);
        byte[] file = concat(complete, game);
        Assert.assertEquals(file.length, YkaPcapNgPortFilter.lengthWithoutCutOffBlock(file));
        for(int length = complete.length + 1; length < file.length; length++) {
            byte[] cut = Arrays.copyOf(file, length);
            Assert.assertEquals(complete.length,
                    YkaPcapNgPortFilter.lengthWithoutCutOffBlock(cut));
            YkaPcapNgPortFilter.FilteredFile filtered = YkaPcapNgPortFilter.retainTcpPorts(
                    new ByteArrayInputStream(cut), Set.of(9227), 2_000_000);
            Assert.assertArrayEquals(complete, filtered.retainedBytes);
            Assert.assertEquals(length - complete.length, filtered.cutOffBytes);
        }
    }

    @Test public void filteredResultDoesNotTreatContextAsTarget() {
        YkaPcapNgPortFilter.FilterResult result =
                YkaPcapNgPortFilter.retainTcpPortsWithMatch(preamble(), Set.of(9227));

        Assert.assertArrayEquals(preamble(), result.retainedBytes);
        Assert.assertFalse(result.matchedTarget);
    }

    @Test public void downloadOnlyChunkDoesNotConsumeAnalysisWindow() {
        byte[] download = enhancedPacket(ipv4Tcp(40000, 443, new byte[64 * 1024]));
        Assert.assertEquals(0, YkaPcapNgPortFilter.retainTcpPorts(
                download, Set.of(9227)).length);
    }

    @Test public void acceptsConfiguredPortOnEitherDirection() {
        byte[] game = enhancedPacket(ipv4Tcp(9227, 40000, new byte[]{1}));
        Assert.assertArrayEquals(game, YkaPcapNgPortFilter.retainTcpPorts(
                game, Set.of(9227)));
    }

    @Test public void fragmentedIpv4FirstPacketIsNotRetained() {
        byte[] packet = ipv4Tcp(40000, 9227, new byte[]{1, 2, 3});
        packet[6] = 0x20;
        Assert.assertEquals(0, YkaPcapNgPortFilter.retainTcpPorts(
                enhancedPacket(packet), Set.of(9227)).length);
    }

    @Test public void snaplenTruncatedTargetPacketIsRetainedForErrorEvidence()
            throws Exception {
        byte[] block = enhancedPacket(ipv4Tcp(40000, 9227, new byte[]{1, 2, 3}));
        ByteBuffer.wrap(block, 24, 4).order(ByteOrder.LITTLE_ENDIAN).putInt(44);
        byte[] filtered = YkaPcapNgPortFilter.retainTcpPorts(block, Set.of(9227));
        Assert.assertArrayEquals(block, filtered);
        PcapCapture parsed = PcapNgReader.read(concat(preamble(), filtered));
        Assert.assertTrue(parsed.packets.isEmpty());
        Assert.assertEquals(1, parsed.packetErrors().size());
    }

    @Test public void unsupportedIpv6FragmentAndAuthenticationHeadersAreNotRetained() {
        Assert.assertEquals(0, YkaPcapNgPortFilter.retainTcpPorts(
                enhancedPacket(ipv6ExtensionTcp(44)), Set.of(9227)).length);
        Assert.assertEquals(0, YkaPcapNgPortFilter.retainTcpPorts(
                enhancedPacket(ipv6ExtensionTcp(51)), Set.of(9227)).length);
    }

    @Test public void retainsDynamicInterfaceDescriptionForMatchingPacket()
            throws Exception {
        byte[] interfaceDescription = interfaceDescription();
        byte[] game = enhancedPacket(1,
                ipv4Tcp(40000, 9227, new byte[]{7, 8, 9}));
        byte[] filtered = YkaPcapNgPortFilter.retainTcpPorts(
                concat(interfaceDescription, game), Set.of(9227));

        Assert.assertArrayEquals(concat(interfaceDescription, game), filtered);
        PcapCapture parsed = PcapNgReader.read(concat(preamble(), filtered));
        Assert.assertEquals(1, parsed.packets.size());
        Assert.assertEquals(1, YkaTcpReassembler.reassemble(parsed).size());
    }

    @Test public void matchingPacketProbeDoesNotMistakeContextForTraffic() {
        Assert.assertFalse(YkaPcapNgPortFilter.containsTcpPortPacket(
                preamble(), Set.of(9227)));
        Assert.assertTrue(YkaPcapNgPortFilter.containsTcpPortPacket(
                concat(preamble(), enhancedPacket(
                        ipv4Tcp(40000, 9227, new byte[]{1}))), Set.of(9227)));
    }

    @Test(expected = IllegalArgumentException.class)
    public void rejectsTruncatedPcapngBlock() {
        YkaPcapNgPortFilter.retainTcpPorts(new byte[13], Set.of(9227));
    }

    @Test public void malformedTailPreservesEarlierTargetMatch() {
        byte[] game = enhancedPacket(ipv4Tcp(40000, 9227, new byte[]{1, 2, 3}));
        byte[] malformedTail = new byte[13];

        try {
            YkaPcapNgPortFilter.retainTcpPortsWithMatch(
                    concat(game, malformedTail), Set.of(9227));
            Assert.fail("expected malformed chunk rejection");
        } catch(YkaPcapNgPortFilter.MalformedChunkException error) {
            Assert.assertTrue(error.matchedTarget);
        }
    }

    @Test public void damageAheadOfATargetPacketCannotReportTheMatch() {
        byte[] game = enhancedPacket(ipv4Tcp(40000, 9227, new byte[]{1, 2, 3}));
        // The tail of a block that an earlier flush split: framing is lost from byte 0.
        try {
            YkaPcapNgPortFilter.retainTcpPortsWithMatch(
                    concat(new byte[]{0x7f}, game), Set.of(9227));
            Assert.fail("expected malformed chunk rejection");
        } catch(YkaPcapNgPortFilter.MalformedChunkException error) {
            Assert.assertFalse(error.matchedTarget);
        }
    }

    @Test public void reportsPayloadInBothDirectionsAndConnectionControl() {
        Set<Integer> ports = Set.of(9227);
        YkaPcapNgPortFilter.FilterResult clientData = YkaPcapNgPortFilter
                .retainTcpPortsWithMatch(enhancedPacket(
                        ipv4Tcp(40000, 9227, new byte[]{1, 2, 3})), ports);
        Assert.assertTrue(clientData.matchedTarget);
        Assert.assertTrue(clientData.tcpPayload);
        Assert.assertFalse(clientData.connectionControl);
        Assert.assertFalse(clientData.serviceConnectionOpened);

        YkaPcapNgPortFilter.FilterResult serverAck = YkaPcapNgPortFilter
                .retainTcpPortsWithMatch(enhancedPacket(
                        withFlags(ipv4Tcp(9227, 40000, new byte[0]), 0x10)), ports);
        Assert.assertTrue(serverAck.matchedTarget);
        Assert.assertFalse(serverAck.tcpPayload);
        Assert.assertFalse(serverAck.connectionControl);

        YkaPcapNgPortFilter.FilterResult serverData = YkaPcapNgPortFilter
                .retainTcpPortsWithMatch(enhancedPacket(
                        withFlags(ipv4Tcp(9227, 40000, new byte[]{9}), 0x18)), ports);
        Assert.assertTrue(serverData.tcpPayload);
        Assert.assertFalse(serverData.connectionControl);

        YkaPcapNgPortFilter.FilterResult open = YkaPcapNgPortFilter
                .retainTcpPortsWithMatch(enhancedPacket(
                        withFlags(ipv4Tcp(40000, 9227, new byte[0]), 0x02)), ports);
        Assert.assertTrue(open.connectionControl);
        Assert.assertTrue(open.serviceConnectionOpened);
        Assert.assertFalse(open.tcpPayload);

        YkaPcapNgPortFilter.FilterResult accept = YkaPcapNgPortFilter
                .retainTcpPortsWithMatch(enhancedPacket(
                        withFlags(ipv4Tcp(9227, 40000, new byte[0]), 0x12)), ports);
        Assert.assertTrue(accept.connectionControl);
        Assert.assertFalse(accept.serviceConnectionOpened);

        for(int closing : new int[]{0x11, 0x04}) {
            Assert.assertTrue(YkaPcapNgPortFilter.retainTcpPortsWithMatch(enhancedPacket(
                    withFlags(ipv4Tcp(9227, 40000, new byte[0]), closing)), ports)
                    .connectionControl);
        }

        // Context blocks and unrelated traffic never ask for an analysis pass.
        YkaPcapNgPortFilter.FilterResult unrelated = YkaPcapNgPortFilter
                .retainTcpPortsWithMatch(concat(preamble(), enhancedPacket(
                        withFlags(ipv4Tcp(443, 40000, new byte[]{1}), 0x18))), ports);
        Assert.assertFalse(unrelated.matchedTarget);
        Assert.assertFalse(unrelated.tcpPayload);
        Assert.assertFalse(unrelated.connectionControl);
    }

    @Test public void unreadableTcpHeaderInEitherDirectionIsTreatedAsPossiblePayload() {
        Set<Integer> ports = Set.of(9227);
        // The IP total length is larger than the captured bytes (snaplen, offload).
        byte[] truncated = ipv4Tcp(9227, 40000, new byte[0]);
        truncated[2] = 0x05;
        truncated[3] = (byte)0xDC;
        YkaPcapNgPortFilter.FilterResult lengthUnknown = YkaPcapNgPortFilter
                .retainTcpPortsWithMatch(enhancedPacket(truncated), ports);
        Assert.assertTrue(lengthUnknown.matchedTarget);
        Assert.assertTrue(lengthUnknown.tcpPayload);
        Assert.assertTrue(lengthUnknown.connectionControl);

        byte[] badOffset = ipv4Tcp(9227, 40000, new byte[]{1});
        badOffset[20 + 12] = 0x10;
        YkaPcapNgPortFilter.FilterResult headerUnknown = YkaPcapNgPortFilter
                .retainTcpPortsWithMatch(enhancedPacket(badOffset), ports);
        Assert.assertTrue(headerUnknown.tcpPayload);

        byte[] client = ipv4Tcp(40000, 9227, new byte[0]);
        client[2] = 0x05;
        client[3] = (byte)0xDC;
        Assert.assertTrue(YkaPcapNgPortFilter.retainTcpPortsWithMatch(
                enhancedPacket(client), ports).tcpPayload);
    }

    private static byte[] withFlags(byte[] packet, int flags) {
        packet[20 + 13] = (byte)flags;
        return packet;
    }

    private static byte[] preamble() {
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
        output.write(101);
        output.write(0);
        output.write(0);
        output.write(0);
        littleInt(output, 0);
        littleInt(output, 20);
        return output.toByteArray();
    }

    private static byte[] enhancedPacket(byte[] packet) {
        return enhancedPacket(0, packet);
    }

    private static byte[] enhancedPacket(int interfaceId, byte[] packet) {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        int padded = (packet.length + 3) & ~3;
        int blockLength = 32 + padded;
        littleInt(output, 6);
        littleInt(output, blockLength);
        littleInt(output, interfaceId);
        littleInt(output, 0);
        littleInt(output, 0);
        littleInt(output, packet.length);
        littleInt(output, packet.length);
        output.write(packet, 0, packet.length);
        for(int index = packet.length; index < padded; index++)
            output.write(0);
        littleInt(output, blockLength);
        return output.toByteArray();
    }

    private static byte[] interfaceDescription() {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        littleInt(output, 1);
        littleInt(output, 20);
        output.write(101);
        output.write(0);
        output.write(0);
        output.write(0);
        littleInt(output, 0);
        littleInt(output, 20);
        return output.toByteArray();
    }

    private static byte[] ipv4Tcp(int sourcePort, int destinationPort, byte[] payload) {
        byte[] packet = new byte[40 + payload.length];
        packet[0] = 0x45;
        packet[2] = (byte)(packet.length >>> 8);
        packet[3] = (byte)packet.length;
        packet[8] = 64;
        packet[9] = 6;
        packet[12] = 10;
        packet[15] = 1;
        packet[16] = 10;
        packet[19] = 2;
        int tcp = 20;
        packet[tcp] = (byte)(sourcePort >>> 8);
        packet[tcp + 1] = (byte)sourcePort;
        packet[tcp + 2] = (byte)(destinationPort >>> 8);
        packet[tcp + 3] = (byte)destinationPort;
        packet[tcp + 7] = 1;
        packet[tcp + 12] = 0x50;
        System.arraycopy(payload, 0, packet, 40, payload.length);
        return packet;
    }

    private static byte[] ipv6ExtensionTcp(int extensionHeader) {
        byte[] packet = new byte[68];
        packet[0] = 0x60;
        packet[4] = 0;
        packet[5] = 28;
        packet[6] = (byte)extensionHeader;
        packet[7] = 64;
        packet[40] = 6;
        packet[41] = 0;
        int tcp = 48;
        packet[tcp] = (byte)(40000 >>> 8);
        packet[tcp + 1] = (byte)40000;
        packet[tcp + 2] = (byte)(9227 >>> 8);
        packet[tcp + 3] = (byte)9227;
        packet[tcp + 12] = 0x50;
        return packet;
    }

    private static byte[] concat(byte[] first, byte[] second) {
        byte[] result = new byte[first.length + second.length];
        System.arraycopy(first, 0, result, 0, first.length);
        System.arraycopy(second, 0, result, first.length, second.length);
        return result;
    }

    private static void littleInt(ByteArrayOutputStream output, int value) {
        byte[] encoded = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN)
                .putInt(value).array();
        output.write(encoded, 0, encoded.length);
    }
}
