/*
 * YKAPhone is free software: you can redistribute it and/or modify it under
 * the terms of the GNU General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or any later version.
 */
package com.emanuelef.remote_capture.yka.pcap;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InterruptedIOException;
import java.util.Arrays;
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
    private static final long LITTLE_ENDIAN_MAGIC = 0x1A2B3C4DL;
    private static final int STREAM_BUFFER_BYTES = 1024 * 1024;
    /** The dumper hands over at most this much at once, so no block of its files is larger. */
    private static final int MAX_CUT_OFF_BLOCK_BYTES = 512 * 1024;
    private static final int EPB_PACKET_OFFSET = 28;
    private static final int PACKET_MATCHES = 1;
    private static final int PACKET_TCP_PAYLOAD = 2;
    private static final int PACKET_CONNECTION_CONTROL = 4;
    private static final int PACKET_SERVICE_OPEN = 8;

    private YkaPcapNgPortFilter() {
    }

    public static final class FilterResult {
        public final byte[] retainedBytes;
        public final boolean matchedTarget;
        /**
         * A retained packet carries, or may carry, TCP payload in either direction.
         * Unreadable TCP headers count as payload so that analysis is never skipped on a
         * guess.
         */
        public final boolean tcpPayload;
        /** A retained packet opens, closes or resets a service connection. */
        public final boolean connectionControl;
        /** A retained packet is a client SYN that starts a new service connection. */
        public final boolean serviceConnectionOpened;

        private FilterResult(byte[] retainedBytes, int traits) {
            this.retainedBytes = retainedBytes;
            this.matchedTarget = (traits & PACKET_MATCHES) != 0;
            this.tcpPayload = (traits & PACKET_TCP_PAYLOAD) != 0;
            this.connectionControl = (traits & PACKET_CONNECTION_CONTROL) != 0;
            this.serviceConnectionOpened = (traits & PACKET_SERVICE_OPEN) != 0;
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

    /** The data to analyze is larger than the analyzer accepts. */
    public static final class CaptureTooLargeException extends IOException {
        public CaptureTooLargeException(int limit) {
            super("input exceeds " + limit + " bytes");
        }
    }

    /** The retained blocks of a capture file. */
    public static final class FilteredFile {
        public final byte[] retainedBytes;
        /** Size of an incomplete last block, which is not part of the retained bytes. */
        public final int cutOffBytes;

        private FilteredFile(byte[] retainedBytes, int cutOffBytes) {
            this.retainedBytes = retainedBytes;
            this.cutOffBytes = cutOffBytes;
        }
    }

    /**
     * Returns where the last complete block ends when writing stopped inside the block after
     * it, for example because the storage was full. Any other damage is left to the reader:
     * the whole length is returned.
     */
    public static int lengthWithoutCutOffBlock(byte[] capture) {
        if(capture.length < 12 || littleU32(capture, 0) != SECTION_HEADER_BLOCK
                || littleU32(capture, 8) != LITTLE_ENDIAN_MAGIC)
            return capture.length;
        int offset = 0;
        while(offset < capture.length) {
            int remaining = capture.length - offset;
            long blockLength = remaining < 8 ? 0 : littleU32(capture, offset + 4);
            if(remaining >= 8 && blockLength >= 12 && (blockLength & 3) == 0
                    && blockLength <= remaining) {
                offset += (int)blockLength;
                continue;
            }
            return offset > 0 && isCutOff(remaining, blockLength) ? offset : capture.length;
        }
        return capture.length;
    }

    private static boolean isCutOff(int remaining, long blockLength) {
        return remaining < 8 || (blockLength > remaining && (blockLength & 3) == 0
                && blockLength <= MAX_CUT_OFF_BLOCK_BYTES);
    }

    /**
     * Filters a capture file of any size without holding it in memory.
     *
     * @param maxRetainedBytes largest accepted size of the retained blocks together, and of
     *                         any single block in the file
     */
    public static FilteredFile retainTcpPorts(InputStream input, Set<Integer> ports,
                                              int maxRetainedBytes) throws IOException {
        ByteArrayOutputStream retained = new ByteArrayOutputStream();
        byte[] buffer = new byte[STREAM_BUFFER_BYTES];
        int filled = 0;
        boolean sectionSeen = false;
        boolean ended = false;
        while(!ended) {
            if(Thread.currentThread().isInterrupted())
                throw new InterruptedIOException("capture filtering was interrupted");
            int read = input.read(buffer, filled, buffer.length - filled);
            ended = read < 0;
            if(read > 0)
                filled += read;
            if(!sectionSeen && filled >= 12) {
                if(littleU32(buffer, 0) != SECTION_HEADER_BLOCK
                        || littleU32(buffer, 8) != LITTLE_ENDIAN_MAGIC)
                    throw new IllegalArgumentException("not a little-endian PCAPNG capture");
                sectionSeen = true;
            }
            int complete = 0;
            while(sectionSeen && filled - complete >= 8) {
                long blockLength = littleU32(buffer, complete + 4);
                if(blockLength < 12 || blockLength > maxRetainedBytes || (blockLength & 3) != 0)
                    throw new IllegalArgumentException("invalid PCAPNG block length");
                if(blockLength > filled - complete) {
                    if(blockLength > buffer.length)
                        buffer = Arrays.copyOf(buffer, (int)blockLength);
                    break;
                }
                complete += (int)blockLength;
            }
            if(complete == 0)
                continue;
            byte[] kept = retainTcpPorts(Arrays.copyOf(buffer, complete), ports);
            if(kept.length > maxRetainedBytes - retained.size())
                throw new CaptureTooLargeException(maxRetainedBytes);
            retained.write(kept, 0, kept.length);
            filled -= complete;
            System.arraycopy(buffer, complete, buffer, 0, filled);
        }
        if(filled != 0 && (retained.size() == 0
                || !isCutOff(filled, filled < 8 ? 0 : littleU32(buffer, 4))))
            throw new IllegalArgumentException("truncated PCAPNG block");
        return new FilteredFile(retained.toByteArray(), filled);
    }

    public static byte[] retainTcpPorts(byte[] blocks, Set<Integer> ports) {
        return retainTcpPortsWithMatch(blocks, ports).retainedBytes;
    }

    /** Filters a chunk once and reports whether any complete target packet was observed. */
    public static FilterResult retainTcpPortsWithMatch(byte[] blocks, Set<Integer> ports) {
        if(blocks == null || blocks.length == 0)
            return new FilterResult(new byte[0], 0);
        if(ports == null || ports.isEmpty())
            throw new IllegalArgumentException("at least one analysis port is required");

        ByteArrayOutputStream retained = null;
        int traits = 0;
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
                        || blockType == INTERFACE_DESCRIPTION_BLOCK
                        || (blockType == PcapNgReader.CUSTOM_BLOCK
                            && PcapNgReader.isUidMap(blocks, offset, blockLength, true)
                            && PcapNgReader.isSeaPackage(blocks, offset));
                int packetTraits = blockType == ENHANCED_PACKET_BLOCK
                        ? enhancedPacketTraits(blocks, offset, blockLength, ports) : 0;
                boolean keepPacket = (packetTraits & PACKET_MATCHES) != 0;
                traits |= packetTraits;
                if(keepContext || keepPacket) {
                    if(retained == null)
                        retained = new ByteArrayOutputStream(
                                Math.min(blocks.length, 64 * 1024));
                    retained.write(blocks, offset, blockLength);
                }
                offset += blockLength;
            } catch(IllegalArgumentException error) {
                throw new MalformedChunkException(error.getMessage(),
                        (traits & PACKET_MATCHES) != 0, error);
            }
        }
        return new FilterResult(retained == null ? new byte[0] : retained.toByteArray(),
                traits);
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
                    && enhancedPacketTraits(blocks, offset, blockLength, ports) != 0)
                return true;
            offset += blockLength;
        }
        return false;
    }

    private static int enhancedPacketTraits(byte[] block, int offset,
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
        return packetTraits(block, offset + EPB_PACKET_OFFSET, capturedLength, ports);
    }

    /** Returns 0 for a packet outside the configured ports, otherwise its PACKET_* bits. */
    private static int packetTraits(byte[] packet, int offset, int length,
                                    Set<Integer> ports) {
        if(length < 1)
            return 0;
        int version = (packet[offset] >>> 4) & 0x0F;
        int tcpOffset;
        // End of the IP datagram inside the captured bytes; -1 when the IP length field
        // cannot be trusted.
        int datagramEnd;
        if(version == 4) {
            if(length < 20)
                return 0;
            int headerLength = (packet[offset] & 0x0F) * 4;
            if(headerLength < 20 || headerLength > length || u8(packet, offset + 9) != 6)
                return 0;
            int fragment = u16be(packet, offset + 6);
            if((fragment & 0x3FFF) != 0)
                return 0;
            tcpOffset = offset + headerLength;
            int totalLength = u16be(packet, offset + 2);
            datagramEnd = totalLength >= headerLength && totalLength <= length
                    ? offset + totalLength : -1;
        } else if(version == 6) {
            tcpOffset = ipv6TcpOffset(packet, offset, length);
            if(tcpOffset < 0)
                return 0;
            int payloadLength = u16be(packet, offset + 4);
            datagramEnd = payloadLength != 0 && 40 + payloadLength <= length
                    ? offset + 40 + payloadLength : -1;
        } else {
            return 0;
        }
        if(tcpOffset + 4 > offset + length)
            return 0;
        int sourcePort = u16be(packet, tcpOffset);
        int destinationPort = u16be(packet, tcpOffset + 2);
        boolean fromService = ports.contains(sourcePort);
        boolean toService = ports.contains(destinationPort);
        if(!fromService && !toService)
            return 0;

        int traits = PACKET_MATCHES;
        if(datagramEnd < 0 || tcpOffset + 14 > datagramEnd) {
            // Truncated or inconsistent headers: assume the packet matters.
            return traits | PACKET_CONNECTION_CONTROL | PACKET_TCP_PAYLOAD;
        }
        int tcpHeaderLength = ((u8(packet, tcpOffset + 12) >>> 4) & 0x0F) * 4;
        if(tcpHeaderLength < 20 || tcpOffset + tcpHeaderLength > datagramEnd) {
            return traits | PACKET_CONNECTION_CONTROL | PACKET_TCP_PAYLOAD;
        }
        int flags = u8(packet, tcpOffset + 13);
        if((flags & 0x07) != 0)
            traits |= PACKET_CONNECTION_CONTROL;
        if((flags & 0x12) == 0x02 && toService)
            traits |= PACKET_SERVICE_OPEN;
        if(datagramEnd - tcpOffset - tcpHeaderLength > 0)
            traits |= PACKET_TCP_PAYLOAD;
        return traits;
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
