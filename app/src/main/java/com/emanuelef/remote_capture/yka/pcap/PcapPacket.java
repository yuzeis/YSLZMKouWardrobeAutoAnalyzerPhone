package com.emanuelef.remote_capture.yka.pcap;

public final class PcapPacket {
    public final int linkType;
    public final long timestampMicros;
    public final byte[] data;
    final boolean sea;
    public PcapPacket(int linkType, long timestampMicros, byte[] data) {
        this(linkType, timestampMicros, data, false);
    }
    PcapPacket(int linkType, long timestampMicros, byte[] data, boolean sea) {
        this.linkType = linkType; this.timestampMicros = timestampMicros; this.data = data;
        this.sea = sea;
    }
}
