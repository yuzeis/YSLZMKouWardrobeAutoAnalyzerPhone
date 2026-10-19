package com.emanuelef.remote_capture.yka.pcap;

import org.junit.Assert;
import org.junit.Test;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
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
