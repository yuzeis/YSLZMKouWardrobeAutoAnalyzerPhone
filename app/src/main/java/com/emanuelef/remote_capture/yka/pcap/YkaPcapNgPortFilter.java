/*
 * YKAPhone is free software: you can redistribute it and/or modify it under
 * the terms of the GNU General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or any later version.
 */
package com.emanuelef.remote_capture.yka.pcap;

import java.io.ByteArrayOutputStream;
import java.util.Set;

/**
 * Extracts complete PCAPNG enhanced-packet blocks for selected TCP ports.
 *
 * <p>The native dumper flushes only between complete blocks. Keeping the full
 * capture on disk while feeding only game-service blocks to the live analyzer
 * prevents patch and CDN traffic from becoming Java-heap pressure.</p>
 */
public final class YkaPcapNgPortFilter {
    private static final long SECTION_HEADER_BLOCK = 0x0A0D0D0AL;
    private static final long INTERFACE_DESCRIPTION_BLOCK = 1;
    private static final long ENHANCED_PACKET_BLOCK = 6;
    private static final int EPB_PACKET_OFFSET = 28;

    private YkaPcapNgPortFilter() {
    }

    public static final class FilterResult {
        public final byte[] retainedBytes;
        public final boolean matchedTarget;

        private FilterResult(byte[] retainedBytes, boolean matchedTarget) {
            this.retainedBytes = retainedBytes;
            this.matchedTarget = matchedTarget;
        }
    }

    /** A malformed chunk that may still contain a previously validated target packet. */
    public static final class MalformedChunkException extends IllegalArgumentException {
        public final boolean matchedTarget;

        private MalformedChunkException(String message, boolean matchedTarget,
                                        IllegalArgumentException cause) {
            super(message, cause);
            this.matchedTarget = matchedTarget;
        }
    }

    public static byte[] retainTcpPorts(byte[] blocks, Set<Integer> ports) {
        return retainTcpPortsWithMatch(blocks, ports).retainedBytes;
    }

    /** Filters a chunk once and reports whether any complete target packet was observed. */
    public static FilterResult retainTcpPortsWithMatch(byte[] blocks, Set<Integer> ports) {
        if(blocks == null || blocks.length == 0)
            return new FilterResult(new byte[0], false);
        if(ports == null || ports.isEmpty())
            throw new IllegalArgumentException("at least one analysis port is required");

        ByteArrayOutputStream retained = null;
        boolean matchedTarget = false;
        int offset = 0;
        while(offset < blocks.length) {
            try {
                if(blocks.length - offset < 12)
                    throw new IllegalArgumentException("truncated PCAPNG block");
                long blockType = littleU32(blocks, offset);
                long blockLengthValue = littleU32(blocks, offset + 4);
                if(blockLengthValue < 12 || blockLengthValue > Integer.MAX_VALUE
                        || (blockLengthValue & 3) != 0
                        || blockLengthValue > blocks.length - offset)
                    throw new IllegalArgumentException("invalid PCAPNG block length");
                int blockLength = (int)blockLengthValue;
                if(littleU32(blocks, offset + blockLength - 4) != blockLengthValue)
                    throw new IllegalArgumentException("PCAPNG block trailer mismatch");

                boolean keepContext = blockType == SECTION_HEADER_BLOCK
                        || blockType == INTERFACE_DESCRIPTION_BLOCK;
                boolean keepPacket = blockType == ENHANCED_PACKET_BLOCK
                        && enhancedPacketMatches(blocks, offset, blockLength, ports);
                matchedTarget |= keepPacket;
                if(keepContext || keepPacket) {
                    if(retained == null)
                        retained = new ByteArrayOutputStream(
                                Math.min(blocks.length, 64 * 1024));
                    retained.write(blocks, offset, blockLength);
                }
                offset += blockLength;
            } catch(IllegalArgumentException error) {
                throw new MalformedChunkException(error.getMessage(), matchedTarget, error);
            }
        }
        return new FilterResult(retained == null ? new byte[0] : retained.toByteArray(),
                matchedTarget);
    }

    /** Returns true only when a complete enhanced-packet block matches a configured port. */
    public static boolean containsTcpPortPacket(byte[] blocks, Set<Integer> ports) {
        if(blocks == null || blocks.length == 0)
            return false;
        if(ports == null || ports.isEmpty())
            throw new IllegalArgumentException("at least one analysis port is required");

        int offset = 0;
        while(offset < blocks.length) {
            if(blocks.length - offset < 12)
                throw new IllegalArgumentException("truncated PCAPNG block");
            long blockType = littleU32(blocks, offset);
            long blockLengthValue = littleU32(blocks, offset + 4);
            if(blockLengthValue < 12 || blockLengthValue > Integer.MAX_VALUE
                    || (blockLengthValue & 3) != 0
                    || blockLengthValue > blocks.length - offset)
                throw new IllegalArgumentException("invalid PCAPNG block length");
            int blockLength = (int)blockLengthValue;
            if(littleU32(blocks, offset + blockLength - 4) != blockLengthValue)
                throw new IllegalArgumentException("PCAPNG block trailer mismatch");
            if(blockType == ENHANCED_PACKET_BLOCK
                    && enhancedPacketMatches(blocks, offset, blockLength, ports))
                return true;
            offset += blockLength;
        }
        return false;
    }

    private static boolean enhancedPacketMatches(byte[] block, int offset,
                                                 int blockLength,
                                                 Set<Integer> ports) {
        if(blockLength < 32)
            throw new IllegalArgumentException("short enhanced packet block");
        long capturedLengthValue = littleU32(block, offset + 20);
        if(capturedLengthValue > Integer.MAX_VALUE)
            throw new IllegalArgumentException("packet length exceeds supported range");
        int capturedLength = (int)capturedLengthValue;
        long paddedLength = (capturedLengthValue + 3L) & ~3L;
        if(EPB_PACKET_OFFSET + paddedLength + 4L > blockLength)
            throw new IllegalArgumentException("packet extends beyond PCAPNG block");
        return packetMatches(block, offset + EPB_PACKET_OFFSET, capturedLength, ports);
    }

    private static boolean packetMatches(byte[] packet, int offset, int length,
                                         Set<Integer> ports) {
        if(length < 1)
            return false;
        int version = (packet[offset] >>> 4) & 0x0F;
        int tcpOffset;
        if(version == 4) {
            if(length < 20)
                return false;
            int headerLength = (packet[offset] & 0x0F) * 4;
            if(headerLength < 20 || headerLength > length || u8(packet, offset + 9) != 6)
                return false;
            int fragment = u16be(packet, offset + 6);
            if((fragment & 0x3FFF) != 0)
                return false;
            tcpOffset = offset + headerLength;
        } else if(version == 6) {
            tcpOffset = ipv6TcpOffset(packet, offset, length);
            if(tcpOffset < 0)
                return false;
        } else {
            return false;
        }
        if(tcpOffset + 4 > offset + length)
            return false;
        int sourcePort = u16be(packet, tcpOffset);
        int destinationPort = u16be(packet, tcpOffset + 2);
        return ports.contains(sourcePort) || ports.contains(destinationPort);
    }

    private static int ipv6TcpOffset(byte[] packet, int offset, int length) {
        if(length < 40)
            return -1;
        int nextHeader = u8(packet, offset + 6);
        int cursor = offset + 40;
        int end = offset + length;
        for(int headers = 0; headers < 8; headers++) {
            if(nextHeader == 6)
                return cursor;
            if(cursor + 2 > end)
                return -1;
            if(nextHeader == 0 || nextHeader == 43 || nextHeader == 60) {
                int following = u8(packet, cursor);
                int headerLength = (u8(packet, cursor + 1) + 1) * 8;
                if(headerLength < 8 || cursor + headerLength > end)
                    return -1;
                nextHeader = following;
                cursor += headerLength;
            } else if(nextHeader == 44) {
                return -1;
            } else if(nextHeader == 51) {
                return -1;
            } else {
                return -1;
            }
        }
        return -1;
    }

    private static int u8(byte[] bytes, int offset) {
        return bytes[offset] & 0xFF;
    }

    private static int u16be(byte[] bytes, int offset) {
        return (u8(bytes, offset) << 8) | u8(bytes, offset + 1);
    }

    private static long littleU32(byte[] bytes, int offset) {
        return ((long)u8(bytes, offset))
                | ((long)u8(bytes, offset + 1) << 8)
                | ((long)u8(bytes, offset + 2) << 16)
                | ((long)u8(bytes, offset + 3) << 24);
    }
}
