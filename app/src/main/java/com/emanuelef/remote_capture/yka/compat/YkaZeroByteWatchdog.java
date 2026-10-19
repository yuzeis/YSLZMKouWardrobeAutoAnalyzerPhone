package com.emanuelef.remote_capture.yka.compat;

import java.util.LinkedHashMap;
import java.util.Map;

/** Bounded watchdog that distinguishes zero traffic from traffic that has no YKA frames. */
public final class YkaZeroByteWatchdog {
    public enum State {
        IDLE,
        WAITING_FOR_PACKET,
        WAITING_FOR_PACKET_EXTENDED,
        CAPTURING,
        NO_FIRST_PACKET,
        NO_YKA_FRAME,
        SUCCESS
    }

    private final long softTimeoutMs;
    private final long hardTimeoutMs;
    private long startedAtMs = -1L;
    private boolean packetSeen;
    private boolean ykaFrameSeen;
    private long nativeDumpCallbacks;
    private long nativeDumpNonemptyCallbacks;
    private long nativeDumpBytes;
    private boolean firstTargetPortChunkSeen;
    private State state = State.IDLE;

    public YkaZeroByteWatchdog(long softTimeoutMs, long hardTimeoutMs) {
        if(softTimeoutMs <= 0L)
            throw new IllegalArgumentException("softTimeoutMs must be positive");
        if(hardTimeoutMs < softTimeoutMs)
            throw new IllegalArgumentException("hardTimeoutMs must not precede softTimeoutMs");
        this.softTimeoutMs = softTimeoutMs;
        this.hardTimeoutMs = hardTimeoutMs;
    }

    public synchronized void start(long nowMs) {
        startedAtMs = nowMs;
        packetSeen = false;
        ykaFrameSeen = false;
        nativeDumpCallbacks = 0L;
        nativeDumpNonemptyCallbacks = 0L;
        nativeDumpBytes = 0L;
        firstTargetPortChunkSeen = false;
        state = State.WAITING_FOR_PACKET;
    }
    public synchronized void onNativeDumpCallback(int byteCount) {
        nativeDumpCallbacks++;
        if(byteCount > 0) {
            nativeDumpNonemptyCallbacks++;
            nativeDumpBytes += byteCount;
        }
    }
    public synchronized void onFirstTargetPortChunk() {
        firstTargetPortChunkSeen = true;
    }
    public synchronized boolean onPacket() {
        boolean resumedAfterSoftTimeout = state == State.WAITING_FOR_PACKET_EXTENDED;
        if(startedAtMs >= 0L && !isTerminal(state)) {
            packetSeen = true;
            state = State.CAPTURING;
        }
        return resumedAfterSoftTimeout;
    }
    public synchronized void onYkaFrame() { if (startedAtMs >= 0L && !isTerminal(state)) { packetSeen = true; ykaFrameSeen = true; state = State.SUCCESS; } }

    public synchronized State poll(long nowMs) {
        if (state == State.IDLE || state == State.SUCCESS) return state;
        long elapsedMs = nowMs - startedAtMs;
        if(elapsedMs < softTimeoutMs) return state;
        if(!packetSeen && elapsedMs < hardTimeoutMs) {
            state = State.WAITING_FOR_PACKET_EXTENDED;
            return state;
        }
        state = packetSeen ? (ykaFrameSeen ? State.SUCCESS : State.NO_YKA_FRAME) : State.NO_FIRST_PACKET;
        return state;
    }

    public synchronized State state() { return state; }

    public synchronized Map<String, Long> trafficStats() {
        Map<String, Long> stats = new LinkedHashMap<>();
        stats.put("native_dump_callbacks", nativeDumpCallbacks);
        stats.put("native_dump_nonempty_callbacks", nativeDumpNonemptyCallbacks);
        stats.put("native_dump_bytes", nativeDumpBytes);
        stats.put("first_target_port_chunk_seen", firstTargetPortChunkSeen ? 1L : 0L);
        return stats;
    }

    private static boolean isTerminal(State value) {
        return value == State.NO_FIRST_PACKET || value == State.NO_YKA_FRAME
                || value == State.SUCCESS;
    }
}
