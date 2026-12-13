package com.emanuelef.remote_capture.yka.pcap;

import java.util.ArrayList;
import java.util.Collections;
import java.util.concurrent.CancellationException;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/** Reassembles bounded TCP connection instances with strict overlap handling. */
public final class YkaTcpReassembler {
    private static final int LEGACY_PORT = 9227;
    private static final int MAX = 64 * 1024 * 1024;
    private static final long TCP_SEQUENCE_SPACE = 0x1_0000_0000L;

    private YkaTcpReassembler() {
    }

    private static final class Direction {
        final TreeMap<Long, byte[]> segments = new TreeMap<>();
        long uniqueBytes;
        long gapBytes;
        long conflictBytes;
        boolean synSeen;
        long baseSequence;
        long finOffset = -1;
        long resetOffset = -1;
        boolean lowSequenceSeen;
        boolean highSequenceSeen;

        void noteSyn(long sequence) throws PcapNgException {
            checkInterrupted();
            long candidate = (sequence + 1) & 0xFFFFFFFFL;
            if(synSeen && baseSequence != candidate)
                throw new PcapNgException("conflicting TCP SYN sequence");
            if(!segments.isEmpty() && !synSeen)
                throw new PcapNgException("TCP SYN appears after payload data");
            synSeen = true;
            baseSequence = candidate;
        }

        void add(long sequence, boolean syn, byte[] source) throws PcapNgException {
            checkInterrupted();
            if(source.length == 0)
                return;
            long start = offset(sequence, syn);
            long end = start + source.length;
            if(!synSeen && noSynSequenceWrap(start, end))
                throw new PcapNgException("TCP sequence wrapped without SYN");
            if(end < start || end > TCP_SEQUENCE_SPACE)
                throw new PcapNgException("TCP sequence span wraps more than once");
            if(finOffset >= 0 && end > finOffset)
                throw new PcapNgException("TCP payload beyond FIN");

            ArrayList<PendingSegment> additions = new ArrayList<>();
            long cursor = start;
            Map.Entry<Long, byte[]> candidate = segments.floorEntry(start);
            if(candidate == null
                    || candidate.getKey() + candidate.getValue().length <= start)
                candidate = segments.ceilingEntry(start);
            while(candidate != null && candidate.getKey() < end) {
                checkInterrupted();
                long existingStart = candidate.getKey();
                long existingEnd = existingStart + candidate.getValue().length;
                if(existingEnd <= cursor) {
                    candidate = segments.higherEntry(existingStart);
                    continue;
                }
                if(existingStart > cursor) {
                    long uncoveredEnd = Math.min(existingStart, end);
                    additions.add(slice(source, start, cursor, uncoveredEnd));
                    cursor = uncoveredEnd;
                }
                if(cursor >= end)
                    break;
                long overlapStart = Math.max(cursor, existingStart);
                long overlapEnd = Math.min(end, existingEnd);
                long conflicts = countOverlapConflicts(source, start,
                        candidate.getValue(), existingStart, overlapStart, overlapEnd);
                if(conflicts != 0) {
                    conflictBytes += conflicts;
                    throw new PcapNgException("conflicting TCP retransmission");
                }
                cursor = Math.max(cursor, overlapEnd);
                candidate = segments.higherEntry(existingStart);
            }
            if(cursor < end)
                additions.add(slice(source, start, cursor, end));

            long addedBytes = 0;
            for(PendingSegment addition : additions)
                addedBytes += addition.bytes.length;
            if(uniqueBytes + addedBytes > MAX)
                throw new PcapNgException("TCP stream exceeds 64 MiB");
            for(PendingSegment addition : additions)
                segments.put(addition.start, addition.bytes);
            uniqueBytes += addedBytes;
            if(!synSeen) {
                lowSequenceSeen |= start < MAX;
                highSequenceSeen |= end > TCP_SEQUENCE_SPACE - MAX;
            }
        }

        private long offset(long sequence, boolean syn) {
            long sequencePosition = (sequence + (syn ? 1 : 0)) & 0xFFFFFFFFL;
            return synSeen ? (sequencePosition - baseSequence) & 0xFFFFFFFFL
                    : sequencePosition;
        }

        boolean payloadWithinFin(TcpSegment segment) {
            return finOffset >= 0 && canAcceptPayload(segment.sequence, segment.syn,
                    segment.payload.length);
        }

        boolean matchesControl(TcpSegment segment) {
            if(segment.syn)
                return synSeen && ((segment.sequence + 1) & 0xFFFFFFFFL) == baseSequence;
            long position = offset(segment.sequence, false);
            return (segment.fin && position == finOffset)
                    || (segment.rst && position == resetOffset)
                    || (!segments.isEmpty() && position == lastPayloadEnd());
        }

        private long lastPayloadEnd() {
            Map.Entry<Long, byte[]> last = segments.lastEntry();
            return last == null ? 0 : last.getKey() + last.getValue().length;
        }

        void noteClose(TcpSegment segment) throws PcapNgException {
            long position = offset(segment.sequence, segment.syn) + segment.payload.length;
            if(segment.fin) {
                if((finOffset >= 0 && position != finOffset) || position < lastPayloadEnd())
                    throw new PcapNgException("conflicting TCP FIN position");
                finOffset = position;
            }
            if(segment.rst)
                resetOffset = position;
        }

        private boolean noSynSequenceWrap(long start, long end) {
            if(end > TCP_SEQUENCE_SPACE)
                return true;
            boolean newLow = start < MAX;
            boolean newHigh = end > TCP_SEQUENCE_SPACE - MAX;
            if(!newLow && !newHigh)
                return false;
            return (newLow && highSequenceSeen) || (newHigh && lowSequenceSeen);
        }

        byte[] finish() throws PcapNgException {
            checkInterrupted();
            gapBytes = 0;
            if(segments.isEmpty() && (!synSeen || finOffset <= 0))
                return new byte[0];
            long next = synSeen ? 0 : segments.firstKey();
            for(Map.Entry<Long, byte[]> segment : segments.entrySet()) {
                checkInterrupted();
                if(segment.getKey() > next)
                    gapBytes += segment.getKey() - next;
                next = Math.max(next,
                        segment.getKey() + segment.getValue().length);
            }
            if(finOffset > next)
                gapBytes += finOffset - next;
            if(gapBytes != 0) {
                if(!synSeen && gapBytes > MAX)
                    throw new PcapNgException("TCP sequence wrapped without SYN "
                            + "or exceeded the bounded reassembly window");
                throw new PcapNgException("TCP stream has " + gapBytes
                        + " missing bytes");
            }
            byte[] output = new byte[(int)uniqueBytes];
            int outputOffset = 0;
            next = segments.firstKey();
            for(Map.Entry<Long, byte[]> segment : segments.entrySet()) {
                checkInterrupted();
                System.arraycopy(segment.getValue(), 0, output, outputOffset,
                        segment.getValue().length);
                outputOffset += segment.getValue().length;
                next += segment.getValue().length;
            }
            return output;
        }

        void releaseSegments() {
            segments.clear();
            uniqueBytes = 0;
        }

        /**
         * Returns whether a payload can belong to this SYN-anchored generation.
         * A late retransmission from an older generation otherwise looks like a
         * huge wrapped offset and must not poison the currently active flow.
         */
        boolean canAcceptPayload(long sequence, boolean syn, int payloadLength) {
            if(payloadLength == 0)
                return true;
            long start = offset(sequence, syn);
            long end = start + payloadLength;
            if(end < start || end > TCP_SEQUENCE_SPACE
                    || (synSeen && end > MAX) || (finOffset >= 0 && end > finOffset))
                return false;
            if(!synSeen && !segments.isEmpty()) {
                long first = segments.firstKey();
                long last = segments.lastKey() + segments.lastEntry().getValue().length;
                long low = Math.min(first, start);
                long high = Math.max(last, end);
                if(high - low > MAX)
                    return false;
            }
            return true;
        }

        boolean overlapsKnownPayload(long sequence, boolean syn, int payloadLength) {
            if(payloadLength == 0 || !canAcceptPayload(sequence, syn, payloadLength))
                return false;
            long payloadSequence = (sequence + (syn ? 1 : 0)) & 0xFFFFFFFFL;
            long start = synSeen ? ((payloadSequence - baseSequence) & 0xFFFFFFFFL)
                    : payloadSequence;
            long end = start + payloadLength;
            Map.Entry<Long, byte[]> candidate = segments.floorEntry(start);
            if(candidate == null)
                candidate = segments.ceilingEntry(start);
            while(candidate != null && candidate.getKey() < end) {
                long candidateEnd = candidate.getKey() + candidate.getValue().length;
                if(candidateEnd > start)
                    return true;
                candidate = segments.higherEntry(candidate.getKey());
            }
            return false;
        }

        boolean matchesKnownPayload(long sequence, boolean syn, byte[] source) {
            if(source.length == 0)
                return false;
            long payloadSequence = (sequence + (syn ? 1 : 0)) & 0xFFFFFFFFL;
            long start = synSeen ? ((payloadSequence - baseSequence) & 0xFFFFFFFFL)
                    : payloadSequence;
            long end = start + source.length;
            if(end < start || end > TCP_SEQUENCE_SPACE
                    || (synSeen && end > MAX))
                return false;
            long cursor = start;
            Map.Entry<Long, byte[]> candidate = segments.floorEntry(start);
            if(candidate == null)
                candidate = segments.ceilingEntry(start);
            while(candidate != null && cursor < end) {
                long existingStart = candidate.getKey();
                long existingEnd = existingStart + candidate.getValue().length;
                if(existingEnd <= cursor) {
                    candidate = segments.higherEntry(candidate.getKey());
                    continue;
                }
                if(existingStart > cursor)
                    return false;
                long overlapStart = cursor;
                long overlapEnd = Math.min(end, existingEnd);
                int sourceOffset = (int)(overlapStart - start);
                int existingOffset = (int)(overlapStart - existingStart);
                for(int index = 0; index < overlapEnd - overlapStart; index++) {
                    if(source[sourceOffset + index]
                            != candidate.getValue()[existingOffset + index])
                        return false;
                }
                cursor = overlapEnd;
                candidate = segments.higherEntry(candidate.getKey());
            }
            return cursor >= end;
        }

        private static PendingSegment slice(byte[] source, long sourceStart,
                                            long start, long end) {
            int sourceOffset = (int)(start - sourceStart);
            int length = (int)(end - start);
            if(sourceOffset == 0 && length == source.length)
                return new PendingSegment(start, source);
            byte[] copy = new byte[length];
            System.arraycopy(source, sourceOffset, copy, 0, length);
            return new PendingSegment(start, copy);
        }

        private static long countOverlapConflicts(byte[] source, long sourceStart,
                                                  byte[] existing, long existingStart,
                                                  long overlapStart, long overlapEnd) {
            int sourceOffset = (int)(overlapStart - sourceStart);
            int existingOffset = (int)(overlapStart - existingStart);
            int length = (int)(overlapEnd - overlapStart);
            long conflicts = 0;
            for(int index = 0; index < length; index++) {
                if((index & 0x3FFF) == 0)
                    checkInterrupted();
                if(existing[existingOffset + index] != source[sourceOffset + index])
                    conflicts++;
            }
            return conflicts;
        }
    }

    private static final class PendingSegment {
        final long start;
        final byte[] bytes;

        PendingSegment(long start, byte[] bytes) {
            this.start = start;
            this.bytes = bytes;
        }
    }

    private static final class Flow {
        final int index;
        final String clientAddress;
        final String serverAddress;
        final int clientPort;
        final int serverPort;
        final Direction client = new Direction();
        final Direction server = new Direction();
        boolean closed;
        boolean clientClosed;
        boolean serverClosed;
        boolean midstreamReconnect;
        boolean tupleGenerationAfterReuse;
        Flow previousGeneration;
        long clientSynSequence = -1;
        String error;
        int lastPayloadPacketIndex = -1;
        boolean allPayloadsSea = true;

        Flow(int index, String clientAddress, String serverAddress, int clientPort,
             int serverPort) {
            this.index = index;
            this.clientAddress = clientAddress;
            this.serverAddress = serverAddress;
            this.clientPort = clientPort;
            this.serverPort = serverPort;
        }
    }

    public static List<YkaTcpFlow> reassemble(PcapCapture capture) throws PcapNgException {
        return reassemble(capture, Collections.singleton(LEGACY_PORT), false, false);
    }

    public static List<YkaTcpFlow> reassemble(PcapCapture capture,
                                               Set<Integer> servicePorts)
            throws PcapNgException {
        return reassemble(capture, servicePorts, false, false);
    }

    /**
     * Reassembles every TCP flow whose client opening SYN is present. Flows on a configured
     * service port are also accepted mid-stream. Per-flow failures are returned as evidence
     * so unrelated app traffic cannot make the complete capture unreadable.
     */
    public static List<YkaTcpFlow> reassembleAll(PcapCapture capture) throws PcapNgException {
        return reassemble(capture, Collections.singleton(LEGACY_PORT), true, true);
    }

    public static List<YkaTcpFlow> reassembleAll(PcapCapture capture,
                                                 Set<Integer> servicePorts)
            throws PcapNgException {
        return reassemble(capture, servicePorts, true, true);
    }

    private static List<YkaTcpFlow> reassemble(PcapCapture capture,
                                               Set<Integer> requestedServicePorts,
                                               boolean includeUnknownPorts,
                                               boolean tolerateFlowErrors)
            throws PcapNgException {
        if(capture == null)
            throw new PcapNgException("capture is null");
        Set<Integer> servicePorts = checkedServicePorts(requestedServicePorts);
        Map<String, Flow> active = new LinkedHashMap<>();
        ArrayList<Flow> all = new ArrayList<>();
        for(int packetIndex = 0; packetIndex < capture.packets.size(); packetIndex++) {
            PcapPacket packet = capture.packets.get(packetIndex);
            checkInterrupted();
            TcpSegment segment;
            try {
                segment = IpTcpDecoder.decode(packet.data);
            } catch(PcapNgException error) {
                if(!tolerateFlowErrors)
                    throw error;
                capture.recordPacketError("packet " + packetIndex + ": "
                        + error.getMessage());
                continue;
            }
            if(segment == null)
                continue;
            boolean openingSyn = segment.syn && !segment.ack;
            String forwardKey = key(segment.srcAddress, segment.srcPort,
                    segment.dstAddress, segment.dstPort);
            String reverseKey = key(segment.dstAddress, segment.dstPort,
                    segment.srcAddress, segment.srcPort);
            Flow flow = active.get(forwardKey);
            boolean fromClient = flow != null;
            String key = forwardKey;
            if(flow == null) {
                flow = active.get(reverseKey);
                if(flow != null) {
                    fromClient = false;
                    key = reverseKey;
                }
            }

            // A reconnect can reuse the same four-tuple after FIN/RST while capture
            // misses its new SYN. Never append that payload to the closed session;
            // preserve the already-known direction and start a fresh midstream flow.
            boolean directionClosed = flow != null && (fromClient
                    ? flow.clientClosed : flow.serverClosed);
            boolean tupleGenerationAfterReuse = false;
            boolean closedTupleContinuation = !openingSyn && flow != null
                    && directionClosed && segment.payload.length != 0;
            if(closedTupleContinuation) {
                Direction closedDirection = fromClient ? flow.client : flow.server;
                // FIN may be captured before the last data segments. Keep data
                // inside its sequence range in the closing connection.
                if(!closedDirection.matchesKnownPayload(segment.sequence, segment.syn,
                        segment.payload) && !closedDirection.payloadWithinFin(segment))
                    tupleGenerationAfterReuse = true;
                if(tupleGenerationAfterReuse)
                    flow = null;
            }

            if(openingSyn) {
                if(!includeUnknownPorts && !servicePorts.contains(segment.dstPort))
                    continue;
                fromClient = true;
                key = forwardKey;
                flow = active.get(key);
            } else if(flow == null && !closedTupleContinuation) {
                if(servicePorts.contains(segment.dstPort)) {
                    fromClient = true;
                    key = forwardKey;
                } else if(servicePorts.contains(segment.srcPort)) {
                    fromClient = false;
                    key = reverseKey;
                } else {
                    continue;
                }
            }

            if(openingSyn && flow != null
                    && (flow.closed || flow.clientSynSequence != segment.sequence)) {
                tupleGenerationAfterReuse = true;
                flow = null;
            }
            if(flow == null) {
                Flow replacedGeneration = active.get(key);
                String clientAddress = fromClient ? segment.srcAddress : segment.dstAddress;
                String serverAddress = fromClient ? segment.dstAddress : segment.srcAddress;
                int clientPort = fromClient ? segment.srcPort : segment.dstPort;
                int serverPort = fromClient ? segment.dstPort : segment.srcPort;
                flow = new Flow(all.size(), clientAddress, serverAddress, clientPort,
                        serverPort);
                flow.midstreamReconnect = closedTupleContinuation;
                flow.tupleGenerationAfterReuse = tupleGenerationAfterReuse;
                flow.previousGeneration = replacedGeneration;
                active.put(key, flow);
                all.add(flow);
            }

            // A tuple can be reused immediately after a reconnect. If a delayed
            // packet from the previous generation arrives after the new SYN, route
            // it back to that generation instead of corrupting the active flow.
            boolean routedHistorical = false;
            if(!openingSyn && segment.payload.length == 0
                    && (segment.syn || segment.fin || segment.rst)
                    && flow.previousGeneration != null) {
                Direction direction = fromClient ? flow.client : flow.server;
                if(!direction.matchesControl(segment)) {
                    Flow previous = findHistoricalControlFlow(flow, segment);
                    if(previous != null) {
                        flow = previous;
                        fromClient = sameClientDirection(flow, segment);
                        routedHistorical = true;
                    }
                }
            }
            if(segment.payload.length != 0 && flow != null) {
                Direction activeDirection = fromClient ? flow.client : flow.server;
                boolean activeCanAccept = activeDirection.canAcceptPayload(
                        segment.sequence, segment.syn, segment.payload.length);
                boolean activeOverlap = activeDirection.overlapsKnownPayload(
                        segment.sequence, segment.syn, segment.payload.length);
                if(!activeOverlap && !activeDirection.segments.isEmpty()) {
                    Flow previous = findHistoricalPayloadFlow(flow, segment, !activeCanAccept);
                    if(previous != null) {
                        flow = previous;
                        fromClient = sameClientDirection(flow, segment);
                        routedHistorical = true;
                    } else if(!activeCanAccept && (openingSyn || flow.midstreamReconnect
                            || flow.tupleGenerationAfterReuse)) {
                        // An out-of-window packet cannot belong to this generation;
                        // dropping it is safer than turning it into a poisoned flow.
                        continue;
                    }
                } else if(!activeCanAccept) {
                    Flow previous = findHistoricalPayloadFlow(flow, segment, true);
                    if(previous != null) {
                        flow = previous;
                        fromClient = sameClientDirection(flow, segment);
                        routedHistorical = true;
                    } else if(openingSyn || flow.midstreamReconnect
                            || flow.tupleGenerationAfterReuse) {
                        // An out-of-window packet cannot belong to this generation;
                        // dropping it is safer than turning it into a poisoned flow.
                        continue;
                    }
                }
            }
            if(flow.error != null)
                continue;
            Direction direction = fromClient ? flow.client : flow.server;
            try {
                if(segment.syn) {
                    direction.noteSyn(segment.sequence);
                    if(openingSyn)
                        flow.clientSynSequence = segment.sequence;
                }
                direction.add(segment.sequence, segment.syn, segment.payload);
                if(segment.payload.length != 0)
                    flow.allPayloadsSea &= packet.sea;
                if(segment.fin || segment.rst)
                    direction.noteClose(segment);
                if(segment.payload.length != 0 && !routedHistorical)
                    flow.lastPayloadPacketIndex = packetIndex;
            } catch(PcapNgException error) {
                if(!tolerateFlowErrors)
                    throw error;
                flow.error = error.getMessage();
            }
            if(segment.fin || segment.rst) {
                if(fromClient)
                    flow.clientClosed = true;
                else
                    flow.serverClosed = true;
                flow.closed = flow.clientClosed || flow.serverClosed;
            }
        }

        ArrayList<YkaTcpFlow> result = new ArrayList<>(all.size());
        for(Flow flow : all) {
            checkInterrupted();
            byte[] client = new byte[0];
            byte[] server = new byte[0];
            try {
                client = flow.client.finish();
            } catch(PcapNgException error) {
                if(!tolerateFlowErrors)
                    throw error;
                if(flow.error == null)
                    flow.error = error.getMessage();
            } finally {
                flow.client.releaseSegments();
            }
            try {
                server = flow.server.finish();
            } catch(PcapNgException error) {
                if(!tolerateFlowErrors)
                    throw error;
                if(flow.error == null)
                    flow.error = error.getMessage();
            } finally {
                flow.server.releaseSegments();
            }
            result.add(new YkaTcpFlow(flow.index, flow.clientAddress, flow.serverAddress,
                    flow.clientPort, flow.serverPort, client, server,
                    flow.client.synSeen, flow.server.synSeen, flow.closed, flow.error,
                    flow.client.gapBytes, flow.server.gapBytes,
                    flow.client.conflictBytes, flow.server.conflictBytes,
                    flow.lastPayloadPacketIndex,
                    flow.lastPayloadPacketIndex >= 0 && flow.allPayloadsSea));
        }
        return result;
    }

    private static Set<Integer> checkedServicePorts(Set<Integer> requested)
            throws PcapNgException {
        if(requested == null || requested.isEmpty())
            throw new PcapNgException("service ports are missing");
        LinkedHashSet<Integer> ports = new LinkedHashSet<>();
        for(Integer port : requested) {
            if(port == null || port <= 0 || port > 65535)
                throw new PcapNgException("service ports contain an invalid value");
            ports.add(port);
        }
        return ports;
    }

    private static Flow findHistoricalPayloadFlow(Flow active, TcpSegment segment,
                                                    boolean allowFinRange) {
        Flow candidate = active.previousGeneration;
        int generations = 0;
        while(candidate != null && generations++ < 4) {
            boolean fromClient = sameClientDirection(candidate, segment);
            Direction direction = fromClient ? candidate.client : candidate.server;
            if(direction.matchesKnownPayload(segment.sequence, segment.syn,
                    segment.payload) || (allowFinRange && direction.payloadWithinFin(segment)))
                return candidate;
            candidate = candidate.previousGeneration;
        }
        return null;
    }

    private static Flow findHistoricalControlFlow(Flow active, TcpSegment segment) {
        Flow candidate = active.previousGeneration;
        for(int generation = 0; candidate != null && generation < 4; generation++) {
            Direction direction = sameClientDirection(candidate, segment)
                    ? candidate.client : candidate.server;
            // A reused opening sequence cannot distinguish two identical SYN-ACKs.
            if(direction.matchesControl(segment) && (!segment.syn
                    || !active.client.synSeen || active.clientSynSequence != candidate.clientSynSequence))
                return candidate;
            candidate = candidate.previousGeneration;
        }
        return null;
    }

    private static boolean sameClientDirection(Flow flow, TcpSegment segment) {
        return flow.clientAddress.equals(segment.srcAddress)
                && flow.clientPort == segment.srcPort
                && flow.serverAddress.equals(segment.dstAddress)
                && flow.serverPort == segment.dstPort;
    }

    private static void checkInterrupted() {
        if(Thread.currentThread().isInterrupted())
            throw new CancellationException("TCP reassembly cancelled");
    }

    private static String key(String clientAddress, int clientPort,
                              String serverAddress, int serverPort) {
        return clientAddress + '|' + clientPort + '|' + serverAddress + '|' + serverPort;
    }
}
