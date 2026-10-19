package com.emanuelef.remote_capture.yka.pcap;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

public final class PcapCapture {
    static final int MAX_RETAINED_PACKET_ERRORS = 256;
    public final List<PcapPacket> packets;
    private final Set<String> packetErrors;
    private int packetErrorTotalCount;

    public PcapCapture(List<PcapPacket> packets) {
        this(packets, Collections.emptyList());
    }

    public PcapCapture(List<PcapPacket> packets, List<String> packetErrors) {
        this(packets, packetErrors, packetErrors == null ? 0 : packetErrors.size());
    }

    PcapCapture(List<PcapPacket> packets, List<String> packetErrors,
                int packetErrorTotalCount) {
        this.packets = Collections.unmodifiableList(new ArrayList<>(packets));
        this.packetErrors = new LinkedHashSet<>();
        if(packetErrors != null) {
            for(String error : packetErrors) {
                if(this.packetErrors.size() >= MAX_RETAINED_PACKET_ERRORS)
                    break;
                if(error != null && !error.isBlank())
                    this.packetErrors.add(error);
            }
        }
        this.packetErrorTotalCount = Math.max(this.packetErrors.size(),
                packetErrorTotalCount);
    }

    synchronized void recordPacketError(String error) {
        if(error == null || error.isBlank())
            return;
        packetErrorTotalCount++;
        if(packetErrors.size() < MAX_RETAINED_PACKET_ERRORS)
            packetErrors.add(error);
    }

    public synchronized List<String> packetErrors() {
        return Collections.unmodifiableList(new ArrayList<>(packetErrors));
    }

    public synchronized int packetErrorTotalCount() {
        return packetErrorTotalCount;
    }

    public synchronized int packetErrorSuppressedCount() {
        return Math.max(0, packetErrorTotalCount - packetErrors.size());
    }
}
