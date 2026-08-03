package com.emanuelef.remote_capture.yka.pcap;

final class TcpSegment {
    final String srcAddress;
    final String dstAddress;
    final int srcPort;
    final int dstPort;
    final long sequence;
    final byte[] payload;
    final boolean syn;
    final boolean ack;
    final boolean fin;
    final boolean rst;

    TcpSegment(String srcAddress, String dstAddress, int srcPort, int dstPort, long sequence,
               byte[] payload, boolean syn, boolean ack, boolean fin, boolean rst) {
        this.srcAddress = srcAddress;
        this.dstAddress = dstAddress;
        this.srcPort = srcPort;
        this.dstPort = dstPort;
        this.sequence = sequence;
        this.payload = payload;
        this.syn = syn;
        this.ack = ack;
        this.fin = fin;
        this.rst = rst;
    }
}
