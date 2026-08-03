package com.emanuelef.remote_capture.yka.pcap;

import java.util.Locale;

/** Bounded DLT_RAW IPv4/IPv6 TCP decoder. */
final class IpTcpDecoder {
    private IpTcpDecoder() {
    }

    static TcpSegment decode(byte[] packet) throws PcapNgException {
        if(packet.length == 0)
            return null;
        int version = (packet[0] >>> 4) & 0xF;
        int tcpOffset;
        int packetEnd;
        String source;
        String destination;
        if(version == 4) {
            if(packet.length < 20)
                throw new PcapNgException("truncated IPv4 header");
            int headerLength = (packet[0] & 0xF) * 4;
            int totalLength = u16(packet, 2);
            if(headerLength < 20 || totalLength < headerLength || totalLength > packet.length)
                throw new PcapNgException("invalid or truncated IPv4 length");
            if((packet[9] & 0xFF) != 6)
                return null;
            int fragment = u16(packet, 6);
            if((fragment & 0x3FFF) != 0)
                throw new PcapNgException("fragmented IPv4 TCP is unsupported");
            tcpOffset = headerLength;
            packetEnd = totalLength;
            source = address4(packet, 12);
            destination = address4(packet, 16);
        } else if(version == 6) {
            if(packet.length < 40)
                throw new PcapNgException("truncated IPv6 header");
            int payloadLength = u16(packet, 4);
            packetEnd = 40 + payloadLength;
            if(packetEnd > packet.length)
                throw new PcapNgException("truncated IPv6 payload");
            int nextHeader = packet[6] & 0xFF;
            tcpOffset = 40;
            for(int extensions = 0; nextHeader != 6 && extensions < 8; extensions++) {
                if(nextHeader == 44)
                    throw new PcapNgException("fragmented IPv6 TCP is unsupported");
                if(nextHeader != 0 && nextHeader != 43 && nextHeader != 60)
                    return null;
                if(tcpOffset + 2 > packetEnd)
                    throw new PcapNgException("truncated IPv6 extension header");
                int following = packet[tcpOffset] & 0xFF;
                int extensionLength = ((packet[tcpOffset + 1] & 0xFF) + 1) * 8;
                if(extensionLength < 8 || tcpOffset + extensionLength > packetEnd)
                    throw new PcapNgException("invalid IPv6 extension header length");
                tcpOffset += extensionLength;
                nextHeader = following;
            }
            if(nextHeader != 6)
                return null;
            source = address6(packet, 8);
            destination = address6(packet, 24);
        } else {
            return null;
        }

        if(tcpOffset + 20 > packetEnd)
            throw new PcapNgException("truncated TCP header");
        int sourcePort = u16(packet, tcpOffset);
        int destinationPort = u16(packet, tcpOffset + 2);
        long sequence = ((long)(packet[tcpOffset + 4] & 0xFF) << 24)
                | ((long)(packet[tcpOffset + 5] & 0xFF) << 16)
                | ((long)(packet[tcpOffset + 6] & 0xFF) << 8)
                | (packet[tcpOffset + 7] & 0xFFL);
        int tcpHeaderLength = ((packet[tcpOffset + 12] >>> 4) & 0xF) * 4;
        if(tcpHeaderLength < 20 || tcpOffset + tcpHeaderLength > packetEnd)
            throw new PcapNgException("invalid TCP header length");
        int flags = packet[tcpOffset + 13] & 0xFF;
        byte[] payload = new byte[packetEnd - tcpOffset - tcpHeaderLength];
        System.arraycopy(packet, tcpOffset + tcpHeaderLength, payload, 0, payload.length);
        return new TcpSegment(source, destination, sourcePort, destinationPort, sequence, payload,
                (flags & 0x02) != 0, (flags & 0x10) != 0,
                (flags & 0x01) != 0, (flags & 0x04) != 0);
    }

    private static int u16(byte[] packet, int offset) {
        return ((packet[offset] & 0xFF) << 8) | (packet[offset + 1] & 0xFF);
    }

    private static String address4(byte[] packet, int offset) {
        return String.format(Locale.ROOT, "%d.%d.%d.%d", packet[offset] & 0xFF,
                packet[offset + 1] & 0xFF, packet[offset + 2] & 0xFF,
                packet[offset + 3] & 0xFF);
    }

    private static String address6(byte[] packet, int offset) {
        StringBuilder output = new StringBuilder();
        for(int index = 0; index < 16; index += 2) {
            if(index != 0)
                output.append(':');
            output.append(String.format(Locale.ROOT, "%x",
                    ((packet[offset + index] & 0xFF) << 8)
                            | (packet[offset + index + 1] & 0xFF)));
        }
        return output.toString();
    }
}
