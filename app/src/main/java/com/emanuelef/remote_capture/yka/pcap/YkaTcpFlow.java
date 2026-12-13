package com.emanuelef.remote_capture.yka.pcap;

/** One directionally identified TCP connection instance. */
public final class YkaTcpFlow {
    public final int connectionIndex;
    public final String clientAddress;
    public final String serverAddress;
    public final int clientPort;
    public final int serverPort;
    public final byte[] clientToServer;
    public final byte[] serverToClient;
    public final boolean clientSynSeen;
    public final boolean serverSynSeen;
    public final boolean finOrResetSeen;
    public final String reassemblyError;
    public final long clientGapBytes;
    public final long serverGapBytes;
    public final long clientConflictBytes;
    public final long serverConflictBytes;
    /** Packet-list index of the most recent payload observed on this connection. */
    public final int lastPayloadPacketIndex;
    public final boolean sea;

    YkaTcpFlow(int connectionIndex, String clientAddress, String serverAddress, int clientPort,
               int serverPort,
               byte[] clientToServer, byte[] serverToClient, boolean clientSynSeen,
               boolean serverSynSeen, boolean finOrResetSeen, String reassemblyError,
               long clientGapBytes, long serverGapBytes,
               long clientConflictBytes, long serverConflictBytes,
               int lastPayloadPacketIndex, boolean sea) {
        this.connectionIndex = connectionIndex;
        this.clientAddress = clientAddress;
        this.serverAddress = serverAddress;
        this.clientPort = clientPort;
        this.serverPort = serverPort;
        this.clientToServer = clientToServer;
        this.serverToClient = serverToClient;
        this.clientSynSeen = clientSynSeen;
        this.serverSynSeen = serverSynSeen;
        this.finOrResetSeen = finOrResetSeen;
        this.reassemblyError = reassemblyError;
        this.clientGapBytes = clientGapBytes;
        this.serverGapBytes = serverGapBytes;
        this.clientConflictBytes = clientConflictBytes;
        this.serverConflictBytes = serverConflictBytes;
        this.lastPayloadPacketIndex = lastPayloadPacketIndex;
        this.sea = sea;
    }

    public boolean handshakeComplete() {
        return clientSynSeen && serverSynSeen;
    }

    public long gapBytes() {
        return clientGapBytes + serverGapBytes;
    }

    public long conflictBytes() {
        return clientConflictBytes + serverConflictBytes;
    }
}
