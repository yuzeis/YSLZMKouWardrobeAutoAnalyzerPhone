package com.emanuelef.remote_capture.yka.pcap;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CancellationException;

/** Strict, bounded PCAPNG reader for SHB, IDB and EPB blocks using DLT_RAW. */
public final class PcapNgReader {
    private static final int SHB = 0x0A0D0D0A;
    private static final int IDB = 1;
    private static final int EPB = 6;
    static final int CUSTOM_BLOCK = 0x0BAD;
    private static final int PCAPDROID_PEN = 62652;
    public static final String SEA_PACKAGE_NAME = "com.archosaur.sea.yslzm.gp";
    private static final byte[] SEA_PACKAGE =
            SEA_PACKAGE_NAME.getBytes(StandardCharsets.US_ASCII);
    private static final int DLT_RAW = 101;
    private static final int MAX = 64 * 1024 * 1024;
    private static final int MAX_PACKETS = 200_000;
    static final int MAX_INTERFACES_PER_SECTION = 4096;

    private PcapNgReader() {
    }

    public static PcapCapture read(byte[] bytes) throws PcapNgException {
        return read(bytes, bytes == null ? 0 : bytes.length);
    }

    public static PcapCapture read(byte[] bytes, int captureLength)
            throws PcapNgException {
        if(bytes == null)
            throw new PcapNgException("capture is null");
        if(captureLength < 0 || captureLength > bytes.length)
            throw new PcapNgException("capture length is outside input");
        if(captureLength > MAX)
            throw new PcapNgException("capture exceeds 64 MiB");

        int offset = 0;
        boolean littleEndian = true;
        boolean haveSection = false;
        byte[] seaComment = null;
        List<Integer> links = new ArrayList<>();
        List<PcapPacket> packets = new ArrayList<>();
        List<String> packetErrors = new ArrayList<>();
        int packetErrorTotalCount = 0;
        int enhancedPacketIndex = 0;
        while(offset < captureLength) {
            checkInterrupted();
            if(captureLength - offset < 12)
                throw new PcapNgException("truncated block header");

            boolean sectionHeader = rawU32(bytes, offset) == SHB;
            if(sectionHeader) {
                int byteOrderMagic = rawU32(bytes, offset + 8);
                if(byteOrderMagic == 0x1A2B3C4D)
                    littleEndian = true;
                else if(byteOrderMagic == 0x4D3C2B1A)
                    littleEndian = false;
                else
                    throw new PcapNgException("invalid section byte-order magic");
            } else if(!haveSection) {
                throw new PcapNgException("section header is required before data blocks");
            }

            long typeValue = u32(bytes, offset, littleEndian);
            long lengthValue = u32(bytes, offset + 4, littleEndian);
            if(lengthValue < 12 || lengthValue > Integer.MAX_VALUE
                    || (lengthValue & 3) != 0
                    || lengthValue > captureLength - offset)
                throw new PcapNgException("invalid block length");
            int length = (int)lengthValue;
            int end = offset + length;
            if(u32(bytes, end - 4, littleEndian) != lengthValue)
                throw new PcapNgException("block length trailer does not match");

            if(sectionHeader) {
                if(typeValue != (SHB & 0xFFFFFFFFL) || length < 28)
                    throw new PcapNgException("invalid section header");
                if(u16(bytes, offset + 12, littleEndian) != 1
                        || u16(bytes, offset + 14, littleEndian) != 0)
                    throw new PcapNgException("unsupported section version");
                haveSection = true;
                links.clear();
                seaComment = null;
            } else if(typeValue == CUSTOM_BLOCK && isUidMap(bytes, offset, length, littleEndian)) {
                long uid = u32(bytes, offset + 16, littleEndian);
                if(uid <= Integer.MAX_VALUE) {
                    byte[] comment = ("u-" + uid).getBytes(StandardCharsets.US_ASCII);
                    if(isSeaPackage(bytes, offset))
                        seaComment = comment;
                    else if(java.util.Arrays.equals(seaComment, comment))
                        seaComment = null;
                }
            } else if(typeValue == IDB) {
                if(length < 20)
                    throw new PcapNgException("short interface description block");
                if(links.size() == MAX_INTERFACES_PER_SECTION)
                    throw new PcapNgException("section contains more than "
                            + MAX_INTERFACES_PER_SECTION + " interface descriptions");
                links.add(u16(bytes, offset + 8, littleEndian));
            } else if(typeValue == EPB) {
                int packetIndex = enhancedPacketIndex++;
                if(length < 32)
                    throw new PcapNgException("short enhanced packet block");
                long interfaceValue = u32(bytes, offset + 8, littleEndian);
                if(interfaceValue > Integer.MAX_VALUE)
                    throw new PcapNgException("interface id exceeds the supported range");
                Integer link = interfaceValue < links.size()
                        ? links.get((int)interfaceValue) : null;
                if(link == null) {
                    packetErrorTotalCount++;
                    addPacketError(packetErrors, "packet " + packetIndex
                            + ": missing interface description for interface "
                            + interfaceValue);
                } else if(link != DLT_RAW) {
                    packetErrorTotalCount++;
                    addPacketError(packetErrors, "packet " + packetIndex
                            + ": unsupported link type " + link
                            + " for interface " + interfaceValue);
                } else {
                    long timestamp = (u32(bytes, offset + 12, littleEndian) << 32)
                            | u32(bytes, offset + 16, littleEndian);
                    long capturedLength = u32(bytes, offset + 20, littleEndian);
                    long originalLength = u32(bytes, offset + 24, littleEndian);
                    if(capturedLength > MAX || capturedLength > Integer.MAX_VALUE)
                        throw new PcapNgException("invalid packet caplen");
                    long paddedLength = (capturedLength + 3L) & ~3L;
                    if(28L + paddedLength + 4L > length)
                        throw new PcapNgException("packet caplen extends beyond its block");
                    if(capturedLength == originalLength) {
                        if(packets.size() >= MAX_PACKETS)
                            throw new PcapNgException("capture contains more than "
                                    + MAX_PACKETS + " packets");
                        byte[] packet = new byte[(int)capturedLength];
                        System.arraycopy(bytes, offset + 28, packet, 0, packet.length);
                        boolean sea = seaComment != null && matchesUidComment(bytes,
                                offset + 28 + (int)paddedLength, end - 4, littleEndian, seaComment);
                        packets.add(new PcapPacket(link, timestamp, packet, sea));
                    } else {
                        packetErrorTotalCount++;
                        addPacketError(packetErrors, "packet " + packetIndex
                                + ": snaplen-truncated packet skipped");
                    }
                }
            }
            offset = end;
        }
        if(!haveSection)
            throw new PcapNgException("capture has no section header");
        return new PcapCapture(packets, packetErrors, packetErrorTotalCount);
    }

    // See pcap_dump.h pcapng_pd_uid_map_block_t and dump_packet_pcapng().
    // Never identify a channel by scanning application data or display names.
    static boolean isUidMap(byte[] bytes, int offset, int length, boolean littleEndian) {
        if(length < 28 || u32(bytes, offset + 8, littleEndian) != PCAPDROID_PEN
                || u16(bytes, offset + 12, littleEndian) != 1 || bytes[offset + 14] != 1)
            return false;
        int names = (bytes[offset + 20] & 255) + (bytes[offset + 21] & 255);
        return ((22 + names + 3) & ~3) + 4 == length;
    }

    static boolean isSeaPackage(byte[] bytes, int offset) {
        return (bytes[offset + 20] & 255) == SEA_PACKAGE.length
                && matches(bytes, offset + 22, SEA_PACKAGE);
    }

    private static boolean matchesUidComment(byte[] bytes, int at, int end,
                                             boolean littleEndian, byte[] expected) {
        boolean found = false;
        while(end - at >= 4) {
            int code = u16(bytes, at, littleEndian);
            int length = u16(bytes, at + 2, littleEndian);
            at += 4;
            if(code == 0)
                return found && length == 0 && at == end;
            if(length > end - at)
                return false;
            if(code == 1) {
                if(found || length != expected.length || !matches(bytes, at, expected))
                    return false;
                found = true;
            }
            at += (length + 3) & ~3;
        }
        return found && at == end;
    }

    private static boolean matches(byte[] bytes, int offset, byte[] expected) {
        for(int i = 0; i < expected.length; i++)
            if(bytes[offset + i] != expected[i])
                return false;
        return true;
    }

    private static void addPacketError(List<String> errors, String error) {
        if(errors.size() < PcapCapture.MAX_RETAINED_PACKET_ERRORS)
            errors.add(error);
    }

    private static void checkInterrupted() {
        if(Thread.currentThread().isInterrupted())
            throw new CancellationException("PCAPNG parsing cancelled");
    }

    private static int rawU32(byte[] bytes, int offset) {
        return (bytes[offset] & 0xFF)
                | ((bytes[offset + 1] & 0xFF) << 8)
                | ((bytes[offset + 2] & 0xFF) << 16)
                | ((bytes[offset + 3] & 0xFF) << 24);
    }

    private static int u16(byte[] bytes, int offset, boolean littleEndian) {
        if(littleEndian)
            return (bytes[offset] & 0xFF) | ((bytes[offset + 1] & 0xFF) << 8);
        return ((bytes[offset] & 0xFF) << 8) | (bytes[offset + 1] & 0xFF);
    }

    private static long u32(byte[] bytes, int offset, boolean littleEndian) {
        int value;
        if(littleEndian) {
            value = rawU32(bytes, offset);
        } else {
            value = (bytes[offset + 3] & 0xFF)
                    | ((bytes[offset + 2] & 0xFF) << 8)
                    | ((bytes[offset + 1] & 0xFF) << 16)
                    | ((bytes[offset] & 0xFF) << 24);
        }
        return value & 0xFFFFFFFFL;
    }
}
