package com.emanuelef.remote_capture.yka.pcap;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

public final class PcapCapture {
    public final List<PcapPacket> packets;
    private final List<String> packetErrors;

    public PcapCapture(List<PcapPacket> packets) {
        this(packets, Collections.emptyList());
    }

    public PcapCapture(List<PcapPacket> packets, List<String> packetErrors) {
        this.packets = Collections.unmodifiableList(new ArrayList<>(packets));
        this.packetErrors = new ArrayList<>(packetErrors);
    }

    synchronized void recordPacketError(String error) {
        if(error != null && !error.isBlank() && !packetErrors.contains(error))
            packetErrors.add(error);
    }

    public synchronized List<String> packetErrors() {
        return Collections.unmodifiableList(new ArrayList<>(packetErrors));
    }
}
