/*
 * YKAPhone is free software: you can redistribute it and/or modify it under
 * the terms of the GNU General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or any later version.
 */
package com.emanuelef.remote_capture.yka.pipeline;

import com.emanuelef.remote_capture.yka.business.YkaAccountFacts;
import com.emanuelef.remote_capture.yka.business.YkaBusiness;
import com.emanuelef.remote_capture.yka.business.YkaContentResolver;
import com.emanuelef.remote_capture.yka.config.YkaConfigBundle;
import com.emanuelef.remote_capture.yka.pcap.PcapCapture;
import com.emanuelef.remote_capture.yka.pcap.PcapNgException;
import com.emanuelef.remote_capture.yka.pcap.PcapNgReader;
import com.emanuelef.remote_capture.yka.pcap.PcapPacket;
import com.emanuelef.remote_capture.yka.pcap.YkaTcpFlow;
import com.emanuelef.remote_capture.yka.pcap.YkaTcpReassembler;
import com.emanuelef.remote_capture.yka.profile.YkaCompatibilityProfile;
import com.emanuelef.remote_capture.yka.protocol.YkaProtocol;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import java.math.BigInteger;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CancellationException;
import java.util.concurrent.locks.ReentrantLock;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** End-to-end offline analysis of a YKAPhone PCAPNG capture. */
public final class YkaCaptureAnalyzer {
    public static final int MAX_CAPTURE_BYTES = 64 * 1024 * 1024;
    private static final int UNKNOWN_PORT_CLIENT_PROBE_BYTES = 4096;
    private static final int UNKNOWN_PORT_SERVER_PROBE_BYTES = 32 * 1024;
    private static final int MAX_UNKNOWN_PORT_PROBE_FLOWS = 32;
    private static final int MAX_UNKNOWN_PORT_PROBE_TOTAL_BYTES = 2 * 1024 * 1024;
    private static final int MAX_DECODE_CACHE_ENTRIES = 8;
    private static final long MAX_DECODE_CACHE_BYTES = 16L * 1024 * 1024;
    // Leave room for the largest currently supported single capture and its decoded stream.
    private static final long MAX_CANDIDATE_DECODE_BYTES =
            (long)MAX_CAPTURE_BYTES + YkaProtocol.MAX_MPPC_OUTPUT;
    private static final int MAX_BUSINESS_CACHE_ENTRIES = 2;
    private static final int MAX_FRAME_EVIDENCE = 4096;
    private static final int MAX_OPCODE_EVIDENCE = 4096;
    private static final int MAX_DECODE_ERRORS = 512;
    private static final Pattern ACCOUNT_IDENTITY_PATTERN = Pattern.compile(
            "([1-9][0-9]{5,14})\\$([A-Za-z0-9_-]{1,32})@([1-9][0-9]{0,9})");

    private YkaCaptureAnalyzer() {
    }

    /** Per-analysis budget: unknown app traffic must not turn content probing into a scan. */
    private static final class UnknownPortProbeBudget {
        private int flowCount;
        private int byteCount;

        boolean reserve(YkaTcpFlow flow) {
            if(flowCount >= MAX_UNKNOWN_PORT_PROBE_FLOWS)
                return false;
            int bytes = Math.min(flow.clientToServer.length,
                    UNKNOWN_PORT_CLIENT_PROBE_BYTES)
                    + Math.min(flow.serverToClient.length,
                    UNKNOWN_PORT_SERVER_PROBE_BYTES);
            if(bytes <= 0 || byteCount > MAX_UNKNOWN_PORT_PROBE_TOTAL_BYTES - bytes)
                return false;
            flowCount++;
            byteCount += bytes;
            return true;
        }
    }

    /**
     * Reserve the bounded unknown-port probe budget for the most recently active
     * connections first. A reconnect can otherwise sit behind many older download
     * flows and never reach the content resolver.
     */
    private static Set<Integer> selectUnknownPortProbeFlows(
            List<YkaTcpFlow> flows, YkaCompatibilityProfile profile) {
        ArrayList<YkaTcpFlow> candidates = new ArrayList<>();
        for(YkaTcpFlow flow : flows) {
            checkCancelled();
            if(!profile.isKnownServicePort(flow.serverPort)
                    && flow.reassemblyError == null
                    && (flow.clientToServer.length != 0
                    || flow.serverToClient.length != 0))
                candidates.add(flow);
        }
        Collections.sort(candidates, (left, right) -> {
            int packetOrder = Integer.compare(right.lastPayloadPacketIndex,
                    left.lastPayloadPacketIndex);
            if(packetOrder != 0)
                return packetOrder;
            return Integer.compare(right.connectionIndex, left.connectionIndex);
        });
        UnknownPortProbeBudget budget = new UnknownPortProbeBudget();
        LinkedHashSet<Integer> selected = new LinkedHashSet<>();
        for(YkaTcpFlow flow : candidates) {
            checkCancelled();
            if(!budget.reserve(flow))
                continue;
            selected.add(flow.connectionIndex);
        }
        return selected;
    }

    /**
     * Immutable parse/reassembly snapshot shared by the configured and content-fallback
     * candidates. The packet list is deliberately discarded after TCP reassembly so the
     * parallel semantic passes retain one stream copy instead of two complete PCAP parses.
     */
    public static final class PreparedCapture {
        private final int captureLength;
        private final String captureSha256;
        private final int packetCount;
        /** Time of the newest packet, or 0 when the file has no usable time. */
        private final long lastPacketSeconds;
        private final List<String> packetErrors;
        private final int packetErrorTotalCount;
        private final List<YkaTcpFlow> observedFlows;
        private final Set<Integer> servicePorts;
        private final boolean seaTarget;
        private final ReentrantLock decodeCacheLock = new ReentrantLock();
        private final LinkedHashMap<String, DecodedPair> decodeCache =
                new LinkedHashMap<String, DecodedPair>(MAX_DECODE_CACHE_ENTRIES,
                        0.75f, true);
        private int decodeCacheHits;
        private long decodeCacheBytes;
        private final YkaProtocol.ProtobufParseCache protobufParseCache =
                new YkaProtocol.ProtobufParseCache();
        /**
         * Business decoding is the largest allocation in a candidate pass. Keep only
         * the immutable base report here; callers receive a fork before any analyzer
         * or catalog metadata is appended.
         */
        private final ReentrantLock businessCacheLock = new ReentrantLock();
        private final LinkedHashMap<String, JsonObject> businessCache =
                new LinkedHashMap<String, JsonObject>(MAX_BUSINESS_CACHE_ENTRIES, 0.75f, true);
        private int businessCacheHits;
        private int businessCacheBuilds;

        private PreparedCapture(int captureLength,
                                 String captureSha256, int packetCount,
                                 long lastPacketSeconds,
                                 List<String> packetErrors,
                                 int packetErrorTotalCount,
                                 List<YkaTcpFlow> observedFlows,
                                Set<Integer> servicePorts, boolean seaTarget) {
            this.captureLength = captureLength;
            this.captureSha256 = captureSha256;
            this.packetCount = packetCount;
            this.lastPacketSeconds = lastPacketSeconds;
            this.packetErrors = Collections.unmodifiableList(
                    new ArrayList<>(packetErrors));
            this.packetErrorTotalCount = packetErrorTotalCount;
            this.observedFlows = Collections.unmodifiableList(
                    new ArrayList<>(observedFlows));
            this.servicePorts = Collections.unmodifiableSet(
                    new LinkedHashSet<>(servicePorts));
            this.seaTarget = seaTarget;
        }

        public int packetCount() {
            return packetCount;
        }

        public int observedFlowCount() {
            return observedFlows.size();
        }

        int decodeCacheSize() {
            acquireDecodeCacheLockInterruptibly();
            try {
                return decodeCache.size();
            } finally {
                decodeCacheLock.unlock();
            }
        }

        int decodeCacheHits() {
            acquireDecodeCacheLockInterruptibly();
            try {
                return decodeCacheHits;
            } finally {
                decodeCacheLock.unlock();
            }
        }

        YkaProtocol.ProtobufParseCache protobufParseCache() {
            return protobufParseCache;
        }

        int businessCacheSize() {
            acquireBusinessCacheLockInterruptibly();
            try {
                return businessCache.size();
            } finally {
                businessCacheLock.unlock();
            }
        }

        int businessCacheHits() {
            acquireBusinessCacheLockInterruptibly();
            try {
                return businessCacheHits;
            } finally {
                businessCacheLock.unlock();
            }
        }

        int businessCacheBuilds() {
            acquireBusinessCacheLockInterruptibly();
            try {
                return businessCacheBuilds;
            } finally {
                businessCacheLock.unlock();
            }
        }

        JsonObject businessReport(List<YkaProtocol.CompactFrame> serverFrames,
                                  List<YkaProtocol.CompactFrame> clientFrames) {
            String key = businessContentKey(serverFrames, clientFrames);
            acquireBusinessCacheLockInterruptibly();
            try {
                JsonObject base = businessCache.get(key);
                if(base == null) {
                    checkCancelled();
                    // Holding the small lock while building is intentional: two race
                    // candidates with the same resolved content must never duplicate
                    // the large wardrobe JsonArray on the heap.
                    base = YkaBusiness.analyze(serverFrames, clientFrames, protobufParseCache);
                    businessCache.put(key, base);
                    businessCacheBuilds++;
                    while(businessCache.size() > MAX_BUSINESS_CACHE_ENTRIES)
                        businessCache.remove(businessCache.entrySet().iterator().next().getKey());
                } else {
                    businessCacheHits++;
                }
                return forkBusinessReport(base);
            } finally {
                businessCacheLock.unlock();
            }
        }

        private void acquireBusinessCacheLockInterruptibly() {
            try {
                businessCacheLock.lockInterruptibly();
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                throw new CancellationException("YKA analysis cancelled");
            }
        }

        private void requireCompatible(YkaCompatibilityProfile profile) {
            if(profile == null || !servicePorts.containsAll(profile.servicePorts))
                throw new IllegalArgumentException(
                        "prepared capture does not cover the compatibility service ports");
        }

        private DecodedPair decoded(YkaTcpFlow flow, YkaCompatibilityProfile profile) {
            // decodeServerStream also reads the wrapper ids and business opcodes (tail
            // recovery), so they are part of the key; otherwise two race candidates with
            // different profiles get whichever decode ran first.
            String key = profile.parserVersion + ":"
                    + profile.serverHandshakeTypeIds + ":"
                    + profile.keyExchangeTypeIds + ":"
                    + profile.serverBusinessWrapperTypeIds + ":"
                    + profile.businessOpcodes + ":" + flow.connectionIndex;
            acquireDecodeCacheLockInterruptibly();
            try {
                DecodedPair existing = decodeCache.get(key);
                if(existing != null) {
                    decodeCacheHits++;
                    return existing;
                }
                checkCancelled();
                DecodedPair decoded = new DecodedPair(
                        YkaProtocol.decodeClientStream(stream(flow.connectionIndex,
                                flow.clientToServer, flow.clientGapBytes,
                                flow.clientConflictBytes)),
                        YkaProtocol.decodeServerStream(stream(flow.connectionIndex,
                                flow.serverToClient, flow.serverGapBytes,
                                flow.serverConflictBytes), profile), flow.clientToServer.length);
                long bytes = decoded.retainedBytes();
                if(bytes <= MAX_DECODE_CACHE_BYTES) {
                    decodeCache.put(key, decoded);
                    decodeCacheBytes += bytes;
                    while(decodeCache.size() > MAX_DECODE_CACHE_ENTRIES
                            || decodeCacheBytes > MAX_DECODE_CACHE_BYTES) {
                        String oldest = decodeCache.keySet().iterator().next();
                        decodeCacheBytes -= decodeCache.remove(oldest).retainedBytes();
                    }
                }
                return decoded;
            } finally {
                decodeCacheLock.unlock();
            }
        }

        private void acquireDecodeCacheLockInterruptibly() {
            try {
                decodeCacheLock.lockInterruptibly();
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                throw new CancellationException("YKA analysis cancelled");
            }
        }
    }

    private static final class DecodedPair {
        final YkaProtocol.DecodedClientStream client;
        final YkaProtocol.DecodedServerStream server;
        final int clientBytes;

        DecodedPair(YkaProtocol.DecodedClientStream client,
                    YkaProtocol.DecodedServerStream server, int clientBytes) {
            this.client = client;
            this.server = server;
            this.clientBytes = clientBytes;
        }

        long retainedBytes() {
            return (long)clientBytes + server.getPlaintextBytes() + server.getDecompressedBytes();
        }
    }

    private static DecodedPair decodedForFlow(PreparedCapture prepared, YkaTcpFlow flow,
                                              YkaCompatibilityProfile profile) {
        DecodedPair decoded = prepared.decoded(flow, profile);
        if(profile.isKnownServicePort(flow.serverPort)
                || hasResolvedWardrobeEvidence(decoded.server.getFrames(),
                decoded.client.getFrames(), profile, prepared.protobufParseCache()))
            return decoded;

        YkaProtocol.DecodedServerStream plaintext =
                YkaProtocol.decodeServerPlaintextStream(stream(flow.connectionIndex,
                        flow.serverToClient, flow.serverGapBytes,
                        flow.serverConflictBytes));
        if(hasResolvedWardrobeEvidence(plaintext.getFrames(), decoded.client.getFrames(),
                profile, prepared.protobufParseCache()))
            return new DecodedPair(decoded.client, plaintext, flow.clientToServer.length);
        return decoded;
    }

    public static PreparedCapture prepare(byte[] pcapng, int captureLength,
                                          Set<Integer> servicePorts)
            throws PcapNgException {
        return prepare(pcapng, captureLength, servicePorts, null);
    }

    public static PreparedCapture prepare(byte[] pcapng, int captureLength,
                                          Set<Integer> servicePorts,
                                          String precomputedCaptureSha256)
            throws PcapNgException {
        return prepare(pcapng, captureLength, servicePorts, precomputedCaptureSha256, false);
    }

    /**
     * @param seaTarget the VPN admitted only the SEA package, so every connection belongs to
     *                  it. The capture's own UID map is written once per session and is gone
     *                  from later analysis windows. Imported files pass {@code false} and
     *                  rely on that map and the per-packet UID comments.
     */
    public static PreparedCapture prepare(byte[] pcapng, int captureLength,
                                          Set<Integer> servicePorts,
                                          String precomputedCaptureSha256,
                                          boolean seaTarget)
            throws PcapNgException {
        if(pcapng == null || captureLength == 0)
            throw new PcapNgException("capture is empty");
        if(captureLength < 0 || captureLength > pcapng.length)
            throw new PcapNgException("capture length is outside input");
        if(captureLength > MAX_CAPTURE_BYTES)
            throw new PcapNgException("capture exceeds 64 MiB");
        if(servicePorts == null || servicePorts.isEmpty())
            throw new PcapNgException("service ports are missing");

        checkCancelled();
        PcapCapture capture = PcapNgReader.read(pcapng, captureLength);
        checkCancelled();
        List<YkaTcpFlow> observedFlows = YkaTcpReassembler.reassembleAll(
                capture, servicePorts);
        checkCancelled();
        return new PreparedCapture(captureLength,
                captureSha(pcapng, captureLength, precomputedCaptureSha256),
                capture.packets.size(), lastPacketSeconds(capture), capture.packetErrors(),
                capture.packetErrorTotalCount(), observedFlows, servicePorts, seaTarget);
    }

    private static long lastPacketSeconds(PcapCapture capture) {
        long newest = 0;
        for(PcapPacket packet : capture.packets)
            newest = Math.max(newest, packet.timestampMicros / 1_000_000L);
        // The reader assumes microseconds; a file in another unit gives a year out of range.
        return newest >= 1_600_000_000L && newest < 4_000_000_000L ? newest : 0;
    }

    /** Analyze without catalogs. A capture cannot become exportable through this overload. */
    public static JsonObject analyze(byte[] pcapng) {
        return analyze(pcapng, null, null, null);
    }

    /**
     * Analyze with the exact bundled pool and compact catalog JSON texts.
     * Malformed captures or catalog assets produce an auditable
     * {@code instrumentation_unreadable} report. Valid captures whose game protocol
     * cannot be decoded are reported as {@code unreadable} instead of absence claims.
     */
    public static JsonObject analyze(byte[] pcapng, String poolCatalogJson,
                                     String compactCatalogJson) {
        return analyze(pcapng, poolCatalogJson, compactCatalogJson, null);
    }

    public static JsonObject analyze(byte[] pcapng, String poolCatalogJson,
                                     String compactCatalogJson,
                                     String compatibilityProfileJson) {
        return analyze(pcapng, poolCatalogJson, compactCatalogJson,
                compatibilityProfileJson, null);
    }

    public static JsonObject analyze(byte[] pcapng, String poolCatalogJson,
                                     String compactCatalogJson,
                                     String compatibilityProfileJson,
                                     String precomputedCaptureSha256) {
        return analyze(pcapng, pcapng == null ? 0 : pcapng.length,
                poolCatalogJson, compactCatalogJson, compatibilityProfileJson,
                precomputedCaptureSha256);
    }

    public static JsonObject analyze(byte[] pcapng, int captureLength,
                                     String poolCatalogJson,
                                     String compactCatalogJson,
                                     String compatibilityProfileJson,
                                     String precomputedCaptureSha256) {
        try {
            YkaCompatibilityProfile profile = compatibilityProfileJson == null
                    ? YkaCompatibilityProfile.builtIn()
                    : YkaCompatibilityProfile.load(compatibilityProfileJson);
            PreparedCapture prepared = prepare(pcapng, captureLength,
                    profile.servicePorts, precomputedCaptureSha256);
            return analyzePreparedInternal(prepared, poolCatalogJson,
                    compactCatalogJson, profile, null);
        } catch(CancellationException cancelled) {
            throw cancelled;
        } catch(PcapNgException | RuntimeException error) {
            return instrumentationUnreadable(error, pcapng, captureLength,
                    validPrecomputedCaptureShaOrNull(precomputedCaptureSha256));
        }
    }

    public static JsonObject analyze(PreparedCapture prepared,
                                     String poolCatalogJson,
                                     String compactCatalogJson,
                                     String compatibilityProfileJson) {
        try {
            if(prepared == null)
                throw new IllegalArgumentException("prepared capture is missing");
            YkaCompatibilityProfile profile = compatibilityProfileJson == null
                    ? YkaCompatibilityProfile.builtIn()
                    : YkaCompatibilityProfile.load(compatibilityProfileJson);
            prepared.requireCompatible(profile);
            return analyzePreparedInternal(prepared, poolCatalogJson,
                    compactCatalogJson, profile, null);
        } catch(CancellationException cancelled) {
            throw cancelled;
        } catch(PcapNgException | RuntimeException error) {
            return instrumentationUnreadable(error, null,
                    prepared == null ? 0 : prepared.captureLength,
                    prepared == null ? null : prepared.captureSha256);
        }
    }

    /** Analyze with one already verified immutable hot-configuration snapshot. */
    public static JsonObject analyze(byte[] pcapng, YkaConfigBundle bundle) {
        return analyze(pcapng, bundle, null);
    }

    public static JsonObject analyze(byte[] pcapng, YkaConfigBundle bundle,
                                     String precomputedCaptureSha256) {
        return analyze(pcapng, pcapng == null ? 0 : pcapng.length,
                bundle, precomputedCaptureSha256);
    }

    public static JsonObject analyze(byte[] pcapng, int captureLength,
                                     YkaConfigBundle bundle,
                                     String precomputedCaptureSha256) {
        try {
            if(bundle == null)
                throw new IllegalArgumentException("verified configuration is missing");
            YkaCompatibilityProfile profile = bundle.compatibilityProfile();
            if(profile == null)
                throw new IllegalArgumentException(
                        "verified compatibility profile is missing");
            PreparedCapture prepared = prepare(pcapng, captureLength,
                    profile.servicePorts, precomputedCaptureSha256);
            return analyzePreparedInternal(prepared, bundle.poolCatalogJson(),
                    bundle.compactCatalogJson(), profile, bundle);
        } catch(CancellationException cancelled) {
            throw cancelled;
        } catch(PcapNgException | RuntimeException error) {
            return instrumentationUnreadable(error, pcapng, captureLength,
                    validPrecomputedCaptureShaOrNull(precomputedCaptureSha256));
        }
    }

    public static JsonObject analyze(PreparedCapture prepared,
                                     YkaConfigBundle bundle) {
        try {
            if(prepared == null)
                throw new IllegalArgumentException("prepared capture is missing");
            if(bundle == null)
                throw new IllegalArgumentException("verified configuration is missing");
            YkaCompatibilityProfile profile = bundle.compatibilityProfile();
            if(profile == null)
                throw new IllegalArgumentException(
                        "verified compatibility profile is missing");
            prepared.requireCompatible(profile);
            return analyzePreparedInternal(prepared, bundle.poolCatalogJson(),
                    bundle.compactCatalogJson(), profile, bundle);
        } catch(CancellationException cancelled) {
            throw cancelled;
        } catch(PcapNgException | RuntimeException error) {
            return instrumentationUnreadable(error, null,
                    prepared == null ? 0 : prepared.captureLength,
                    prepared == null ? null : prepared.captureSha256);
        }
    }

    /**
     * Fallback race candidate: built-in protocol constants against the catalogs of an
     * already verified bundle. Going through the bundle keys the catalog cache by the
     * verified section hashes, instead of hashing ~0.9 MB of catalog text on every
     * analysis tick (≈10 ms per tick on a desktop JVM) and caching a second copy.
     */
    public static JsonObject analyzeWithBuiltInProfile(PreparedCapture prepared,
                                                       YkaConfigBundle bundle) {
        try {
            if(prepared == null)
                throw new IllegalArgumentException("prepared capture is missing");
            if(bundle == null)
                throw new IllegalArgumentException("verified configuration is missing");
            YkaCompatibilityProfile profile = YkaCompatibilityProfile.builtIn();
            prepared.requireCompatible(profile);
            return analyzePreparedInternal(prepared, bundle.poolCatalogJson(),
                    bundle.compactCatalogJson(), profile, bundle);
        } catch(CancellationException cancelled) {
            throw cancelled;
        } catch(PcapNgException | RuntimeException error) {
            return instrumentationUnreadable(error, null,
                    prepared == null ? 0 : prepared.captureLength,
                    prepared == null ? null : prepared.captureSha256);
        }
    }

    /**
     * Returns true after a configured wrapper or content-validated wardrobe frame is decoded.
     * TCP handshakes, empty payloads, partial frames, and malformed captures intentionally
     * remain false so live diagnostics do not confuse traffic with protocol data.
     */
    public static boolean hasRecognizedYkaFrame(byte[] pcapng, int captureLength,
                                                YkaCompatibilityProfile profile) {
        if(pcapng == null || profile == null || captureLength <= 0
                || captureLength > pcapng.length || captureLength > MAX_CAPTURE_BYTES)
            return false;
        try {
            return hasRecognizedYkaFrame(prepare(pcapng, captureLength,
                    profile.servicePorts), profile);
        } catch(CancellationException cancelled) {
            throw cancelled;
        } catch(PcapNgException | RuntimeException unreadableCapture) {
            return false;
        }
    }

    public static boolean hasRecognizedYkaFrame(PreparedCapture prepared,
                                                YkaCompatibilityProfile profile) {
        if(prepared == null || profile == null)
            return false;
        try {
            prepared.requireCompatible(profile);
            Set<Integer> unknownPortProbeFlows = selectUnknownPortProbeFlows(
                    prepared.observedFlows, profile);
            for(YkaTcpFlow flow : prepared.observedFlows) {
                if(Thread.currentThread().isInterrupted())
                    throw new CancellationException("YKA frame probe cancelled");
                if(!profile.isKnownServicePort(flow.serverPort)
                        && !unknownPortProbe(flow, profile, unknownPortProbeFlows))
                    continue;
                if(flow.reassemblyError != null
                        || (flow.clientToServer.length == 0
                        && flow.serverToClient.length == 0))
                    continue;
                try {
                    DecodedPair decoded = decodedForFlow(prepared, flow, profile);
                    if(hasConfiguredBusinessWrapper(decoded.server.getFrames(), profile)
                            || hasResolvedWardrobeEvidence(decoded.server.getFrames(),
                            decoded.client.getFrames(), profile,
                            prepared.protobufParseCache()))
                        return true;
                } catch(CancellationException cancelled) {
                    throw cancelled;
                } catch(RuntimeException ignoredMalformedFlow) {
                    // A later flow in the same capture may still contain a complete frame.
                }
            }
            return false;
        } catch(CancellationException cancelled) {
            throw cancelled;
        } catch(RuntimeException unreadableCapture) {
            return false;
        }
    }

    private static boolean hasConfiguredBusinessWrapper(
            List<YkaProtocol.CompactFrame> frames, YkaCompatibilityProfile profile) {
        for(YkaProtocol.CompactFrame frame : frames) {
            if(!profile.serverBusinessWrapperTypeIds.contains(frame.getTypeId()))
                continue;
            byte[] payload = frame.getPayload();
            try {
                YkaProtocol.CompactUIntRead length = YkaProtocol.readCompactUInt(payload, 0);
                long payloadEnd = (long)length.getNextOffset() + length.getValue();
                if(length.getValue() >= 2 && payloadEnd == payload.length)
                    return true;
            } catch(RuntimeException malformedWrapper) {
                // A configured outer type still needs a complete business wrapper.
            }
        }
        return false;
    }

    /** Bound unknown-port work before committing to a potentially huge decode. */
    private static boolean unknownPortProbe(YkaTcpFlow flow,
                                            YkaCompatibilityProfile profile,
                                            Set<Integer> selectedFlows) {
        if(!flow.handshakeComplete() || flow.reassemblyError != null)
            return false;
        if(selectedFlows == null || !selectedFlows.contains(flow.connectionIndex))
            return false;
        int clientLength = Math.min(flow.clientToServer.length,
                UNKNOWN_PORT_CLIENT_PROBE_BYTES);
        int serverLength = Math.min(flow.serverToClient.length,
                UNKNOWN_PORT_SERVER_PROBE_BYTES);
        if(clientLength == 0 && serverLength == 0)
            return false;
        try {
            byte[] clientPrefix = Arrays.copyOf(flow.clientToServer, clientLength);
            byte[] serverPrefix = Arrays.copyOf(flow.serverToClient, serverLength);
            YkaProtocol.DecodedClientStream client = YkaProtocol.decodeClientStream(
                    stream(flow.connectionIndex,
                            clientPrefix,
                            flow.clientGapBytes, flow.clientConflictBytes));
            YkaProtocol.DecodedServerStream server = YkaProtocol.decodeServerStream(
                    stream(flow.connectionIndex,
                            serverPrefix,
                            flow.serverGapBytes, flow.serverConflictBytes), profile);
            if(hasFrame(client.getFrames(), profile.clientAuthenticationTypeIds)
                    && hasFrame(server.getFrames(), profile.serverHandshakeTypeIds))
                return true;
            if(hasConfiguredBusinessWrapper(server.getFrames(), profile)
                    || hasResolvedWardrobeEvidence(server.getFrames(), client.getFrames(),
                    profile, null))
                return true;
            YkaProtocol.PartialCompactFrame partial = server.getPartialFrame();
            Set<Long> wardrobeOpcodes = profile.businessOpcodes.get("fashion_info");
            if(partial != null && hasFrame(server.getFrames(),
                    profile.serverHandshakeTypeIds)
                    && (profile.serverBusinessWrapperTypeIds.contains(partial.getTypeId())
                    || (wardrobeOpcodes != null
                    && wardrobeOpcodes.contains(partial.getTypeId()))))
                return true;
            YkaProtocol.FrameParseResult rawPlaintext =
                    YkaProtocol.parseCompactFrames(serverPrefix,
                            "plaintext-content-probe");
            YkaProtocol.PartialCompactFrame rawPartial = rawPlaintext.getPartial();
            if(rawPlaintext.getError() == null && rawPartial != null
                    && rawPartial.getDeclaredLength()
                    <= (long)flow.serverToClient.length - rawPartial.getOffset())
                return true;
            if(rawPlaintext.getError() == null
                    && hasResolvedWardrobeEvidence(rawPlaintext.getFrames(),
                    client.getFrames(), profile, null))
                return true;
            // Shifted builds can change both the handshake and wrapper opcodes. Two
            // complete server frames (or one followed by a framed partial) are enough
            // to justify the bounded full decode; isCandidate still requires a resolved
            // wardrobe payload before accepting the unknown-port flow.
            return server.getFrames().size() >= 2
                    || (!server.getFrames().isEmpty() && partial != null);
        } catch(CancellationException cancelled) {
            throw cancelled;
        } catch(RuntimeException ignoredMalformedPrefix) {
            return false;
        }
    }

    private static final class CandidateFlow {
        final YkaTcpFlow flow;
        final DecodedPair decoded;
        final JsonObject evidence;
        final boolean partial;
        final boolean decodeFailed;
        final boolean recoverableTrailingTruncation;
        final boolean carriesAccountIdentity;
        boolean fatalDecodeFailure;

        CandidateFlow(YkaTcpFlow flow, DecodedPair decoded, JsonObject evidence,
                      boolean partial, boolean decodeFailed,
                      boolean recoverableTrailingTruncation, boolean carriesAccountIdentity) {
            this.flow = flow;
            this.decoded = decoded;
            this.evidence = evidence;
            this.partial = partial;
            this.decodeFailed = decodeFailed;
            this.recoverableTrailingTruncation = recoverableTrailingTruncation;
            this.carriesAccountIdentity = carriesAccountIdentity;
        }
    }

    private static final class WardrobeFlowSelection {
        final int index;
        final int packetIndex;
        final int quality;

        WardrobeFlowSelection(int index, int packetIndex, int quality) {
            this.index = index;
            this.packetIndex = packetIndex;
            this.quality = quality;
        }
    }

    // Keep exactly one TCP flow whenever wardrobe content is available. Captures often
    // start after login, so an older connection may contain an account frame while a
    // reconnect contains the wardrobe. Never bind or combine those separate sessions.
    private static WardrobeFlowSelection selectWardrobeFlow(List<CandidateFlow> candidateFlows,
                                                            PreparedCapture prepared,
                                                            YkaCompatibilityProfile profile) {
        int selectedIndex = -1;
        int selectedPacketIndex = -1;
        int selectedQuality = -1;
        for(int index = 0; index < candidateFlows.size(); index++) {
            checkCancelled();
            CandidateFlow candidate = candidateFlows.get(index);
            int wardrobeQuality = resolvedWardrobeQuality(
                    candidate.decoded.server.getFrames(), candidate.decoded.client.getFrames(),
                    profile, prepared.protobufParseCache(), candidate.partial,
                    candidate.decodeFailed);
            candidate.evidence.addProperty("wardrobe_selection_quality", wardrobeQuality);
            int lastPacket = candidate.flow.lastPayloadPacketIndex;
            boolean newerTie = lastPacket > selectedPacketIndex
                    || (lastPacket == selectedPacketIndex
                    && (selectedIndex < 0 || candidate.flow.connectionIndex
                    > candidateFlows.get(selectedIndex).flow.connectionIndex));
            if(wardrobeQuality >= 0 && (wardrobeQuality > selectedQuality
                    || (wardrobeQuality == selectedQuality && newerTie))) {
                selectedIndex = index;
                selectedPacketIndex = lastPacket;
                selectedQuality = wardrobeQuality;
            }
        }
        return new WardrobeFlowSelection(selectedIndex, selectedPacketIndex, selectedQuality);
    }

    private static JsonObject analyzePreparedInternal(PreparedCapture prepared,
                                              String poolCatalogJson,
                                              String compactCatalogJson,
                                              YkaCompatibilityProfile profile,
                                              YkaConfigBundle configBundle)
            throws PcapNgException {
        if(prepared == null)
            throw new PcapNgException("prepared capture is missing");
        checkCancelled();
        prepared.requireCompatible(profile);
        List<YkaTcpFlow> observedFlows = prepared.observedFlows;
        ArrayList<CandidateFlow> candidateFlows = new ArrayList<>();
        ArrayList<YkaProtocol.CompactFrame> serverFrames = new ArrayList<>();
        ArrayList<YkaProtocol.CompactFrame> clientFrames = new ArrayList<>();
        ArrayList<List<YkaProtocol.CompactFrame>> serverFrameGroups = new ArrayList<>();
        ArrayList<List<YkaProtocol.CompactFrame>> clientFrameGroups = new ArrayList<>();
        JsonArray flowEvidence = new JsonArray();
        JsonArray frameEvidence = new JsonArray();
        int frameEvidenceTotalCount = 0;
        JsonArray decodeErrors = new JsonArray();
        int decodeErrorTotalCount = prepared.packetErrorTotalCount;
        for(String packetError : prepared.packetErrors) {
            checkCancelled();
            addError(decodeErrors, -1, "packet", "packet_skipped", packetError);
        }
        boolean hasIdentityBearingFlow = false;
        long candidateDecodeBytes = 0;
        Set<Integer> unknownPortProbeFlows = selectUnknownPortProbeFlows(
                observedFlows, profile);

        for(YkaTcpFlow observed : observedFlows) {
            checkCancelled();
            boolean knownServicePort = profile.isKnownServicePort(observed.serverPort);
            if(!knownServicePort
                    && !unknownPortProbe(observed, profile, unknownPortProbeFlows))
                continue;
            DecodedPair decoded = decodedForFlow(prepared, observed, profile);
            YkaProtocol.DecodedClientStream client = decoded.client;
            YkaProtocol.DecodedServerStream server = decoded.server;
            boolean configuredSignature = !knownServicePort
                    && hasFrame(client.getFrames(), profile.clientAuthenticationTypeIds)
                    && hasFrame(server.getFrames(), profile.serverHandshakeTypeIds);
            boolean carriesWardrobeEvidence = !knownServicePort
                    && !configuredSignature
                    && hasResolvedWardrobeEvidence(server.getFrames(), client.getFrames(),
                    profile, prepared.protobufParseCache());
            if(!isCandidate(observed, client, server, profile,
                    carriesWardrobeEvidence))
                continue;
            candidateDecodeBytes += decoded.retainedBytes();
            if(candidateDecodeBytes > MAX_CANDIDATE_DECODE_BYTES)
                throw new PcapNgException("combined decoded candidate streams exceed the analysis budget");
            YkaTcpFlow flow = observed;
            JsonObject evidence = new JsonObject();
            evidence.addProperty("stream_id", flow.connectionIndex);
            evidence.addProperty("connection_index", flow.connectionIndex);
            evidence.addProperty("client_address", flow.clientAddress);
            evidence.addProperty("client_port", flow.clientPort);
            evidence.addProperty("server_address", flow.serverAddress);
            evidence.addProperty("server_port", flow.serverPort);
            boolean knownPort = knownServicePort;
            evidence.addProperty("known_service_port", knownPort);
            evidence.addProperty("locator", knownPort ? "profile_port" : "protocol_signature");
            evidence.addProperty("client_bytes", flow.clientToServer.length);
            evidence.addProperty("server_bytes", flow.serverToClient.length);
            evidence.addProperty("client_syn_seen", flow.clientSynSeen);
            evidence.addProperty("server_syn_seen", flow.serverSynSeen);
            evidence.addProperty("handshake_complete", flow.handshakeComplete());
            evidence.addProperty("fin_or_reset_seen", flow.finOrResetSeen);
            evidence.addProperty("client_gap_bytes", flow.clientGapBytes);
            evidence.addProperty("server_gap_bytes", flow.serverGapBytes);
            evidence.addProperty("client_conflict_bytes", flow.clientConflictBytes);
            evidence.addProperty("server_conflict_bytes", flow.serverConflictBytes);
            evidence.addProperty("last_payload_packet_index", flow.lastPayloadPacketIndex);
            evidence.addProperty("gap_bytes", flow.gapBytes());
            evidence.addProperty("conflict_bytes", flow.conflictBytes());
            boolean recoverableTrailingTruncation =
                    server.hasRecoverableTrailingTruncation();
            // PCAP capture can begin after the TCP handshake. Complete, gap-free compact
            // frames are still valid evidence; missing SYN packets are diagnostic only.
            boolean partial = client.getPartialFrame() != null
                    || (server.getPartialFrame() != null
                    && !recoverableTrailingTruncation);
            boolean failed = flow.reassemblyError != null
                    || client.getDecodeError() != null
                    || (server.getDecodeError() != null
                    && !recoverableTrailingTruncation);
            boolean carriesAccountIdentity = hasUniqueClientAuthenticationIdentity(
                    client.getFrames(), profile.clientAuthenticationTypeIds);
            hasIdentityBearingFlow |= carriesAccountIdentity;
            evidence.addProperty("client_frames", client.getFrames().size());
            evidence.addProperty("server_frames", server.getFrames().size());
            evidence.addProperty("client_transport", client.getTransportMode());
            evidence.addProperty("server_transport", server.getTransportMode());
            evidence.addProperty("mppc_blocks", server.getMppcBlocks());
            evidence.addProperty("recoverable_trailing_truncation",
                    recoverableTrailingTruncation);

            if(flow.reassemblyError != null) {
                decodeErrorTotalCount++;
                addError(decodeErrors, flow.connectionIndex, "tcp", "reassembly_error",
                        flow.reassemblyError);
            }

            if(client.getPartialFrame() != null) {
                decodeErrorTotalCount++;
                addError(decodeErrors, flow.connectionIndex, "client", "partial_frame",
                        "compact frame is incomplete");
            }
            if(server.getPartialFrame() != null) {
                decodeErrorTotalCount++;
                addError(decodeErrors, flow.connectionIndex, "server", "partial_frame",
                        "compact frame is incomplete");
            }
            if(client.getDecodeError() != null) {
                decodeErrorTotalCount++;
                addError(decodeErrors, flow.connectionIndex, "client", "decode_error",
                        client.getDecodeError());
            }
            if(server.getDecodeError() != null) {
                decodeErrorTotalCount++;
                addError(decodeErrors, flow.connectionIndex, "server", "decode_error",
                        server.getDecodeError());
            }
            candidateFlows.add(new CandidateFlow(flow, decoded, evidence, partial, failed,
                    recoverableTrailingTruncation, carriesAccountIdentity));
            flowEvidence.add(evidence);
        }

        WardrobeFlowSelection wardrobeSelection = selectWardrobeFlow(candidateFlows,
                prepared, profile);
        boolean singleWardrobeSelection = wardrobeSelection.index >= 0;
        boolean selectedWardrobeHasIdentity = singleWardrobeSelection
                && candidateFlows.get(wardrobeSelection.index).carriesAccountIdentity;
        int selectionStart = 0;
        int lastClosedDecodeError = -1;
        boolean unclosedDecodeError = false;
        for(int index = 0; index < candidateFlows.size(); index++) {
            checkCancelled();
            CandidateFlow candidate = candidateFlows.get(index);
            candidate.fatalDecodeFailure = candidate.decodeFailed && (singleWardrobeSelection
                    ? index == wardrobeSelection.index
                    : (candidate.carriesAccountIdentity || !hasIdentityBearingFlow));
            if(!candidate.fatalDecodeFailure)
                continue;
            if(candidate.flow.finOrResetSeen)
                lastClosedDecodeError = index;
            else
                unclosedDecodeError = true;
        }
        if(singleWardrobeSelection)
            selectionStart = wardrobeSelection.index;
        else if(lastClosedDecodeError >= 0)
            selectionStart = lastClosedDecodeError + 1;
        boolean decoderFailed = unclosedDecodeError;
        boolean transportPartial = false;
        boolean selectedRecoverableTrailingTruncation = false;
        boolean selectedEvidence = false;
        boolean allSelectedFlowsSea = true;
        for(int index = 0; index < candidateFlows.size(); index++) {
            checkCancelled();
            CandidateFlow candidate = candidateFlows.get(index);
            boolean unusableNonIdentityFlow = hasIdentityBearingFlow
                    && !candidate.carriesAccountIdentity
                    && (candidate.decodeFailed || candidate.partial);
            boolean selected = singleWardrobeSelection
                    ? index == wardrobeSelection.index
                    : index >= selectionStart && !unusableNonIdentityFlow;
            candidate.evidence.addProperty("selected_for_analysis", selected);
            if(!selected)
                continue;
            allSelectedFlowsSea &= prepared.seaTarget || candidate.flow.sea;
            if(candidate.fatalDecodeFailure)
                decoderFailed = true;
            if(candidate.partial)
                transportPartial = true;
            if(candidate.recoverableTrailingTruncation)
                selectedRecoverableTrailingTruncation = true;
            YkaProtocol.DecodedClientStream client = candidate.decoded.client;
            YkaProtocol.DecodedServerStream server = candidate.decoded.server;
            clientFrames.addAll(client.getFrames());
            serverFrames.addAll(server.getFrames());
            frameEvidenceTotalCount += addFrameEvidence(frameEvidence,
                    candidate.flow.connectionIndex, "client_to_server", client.getFrames());
            frameEvidenceTotalCount += addFrameEvidence(frameEvidence,
                    candidate.flow.connectionIndex, "server_to_client", server.getFrames());
            clientFrameGroups.add(client.getFrames());
            serverFrameGroups.add(server.getFrames());
            selectedEvidence |= !client.getFrames().isEmpty() || !server.getFrames().isEmpty();
        }
        if(lastClosedDecodeError >= 0 && !selectedEvidence)
            decoderFailed = true;
        JsonObject selection = new JsonObject();
        selection.addProperty("stream_start_index", selectionStart);
        selection.addProperty("discarded_stream_count", singleWardrobeSelection
                ? Math.max(0, candidateFlows.size() - 1) : selectionStart);
        selection.addProperty("recovered_after_closed_decode_error", lastClosedDecodeError >= 0);
        selection.addProperty("selected_evidence_present", selectedEvidence);
        selection.addProperty("selection_basis", singleWardrobeSelection
                ? selectedWardrobeHasIdentity
                ? "account_identity_same_flow" : "wardrobe_flow_quality"
                : hasIdentityBearingFlow
                ? "account_identity" : "legacy_candidate_flows");
        selection.addProperty("selected_flow_count",
                countSelectedFlows(flowEvidence));
        selection.addProperty("selected_last_payload_packet_index",
                wardrobeSelection.packetIndex);
        selection.addProperty("selected_wardrobe_quality", wardrobeSelection.quality);
        selection.addProperty("selection_order", singleWardrobeSelection
                ? "quality_then_last_payload_packet_index"
                : "connection_recovery_boundary");
        selection.addProperty("ignored_non_identity_decode_error_count",
                countIgnoredDecodeFailures(candidateFlows));
        selection.addProperty("recoverable_trailing_truncation",
                selectedRecoverableTrailingTruncation);
        selection.addProperty("boundary_rule",
                singleWardrobeSelection ? "single_best_wardrobe_flow"
                        : "last_closed_identity_decode_error_suffix");

        checkCancelled();
        YkaContentResolver.Result resolved = YkaContentResolver.resolveByFlow(
                serverFrameGroups, clientFrameGroups, profile,
                prepared.protobufParseCache(), allSelectedFlowsSea && !serverFrameGroups.isEmpty());
        checkCancelled();
        JsonObject report = prepared.businessReport(resolved.serverFrames, resolved.clientFrames);
        checkCancelled();
        report.addProperty("opcode_resolution", resolved.mode);
        JsonArray observedOpcodes = new JsonArray();
        List<Long> sortedObservedOpcodes = new ArrayList<>(resolved.observedOpcodes);
        checkCancelled();
        Collections.sort(sortedObservedOpcodes);
        checkCancelled();
        for(Long opcode : sortedObservedOpcodes) {
            checkCancelled();
            observedOpcodes.add(opcode);
        }
        report.add("observed_opcodes", observedOpcodes);
        JsonArray ambiguousOpcodes = new JsonArray();
        List<Long> sortedAmbiguousOpcodes =
                new ArrayList<>(resolved.ambiguousObservedOpcodes);
        checkCancelled();
        Collections.sort(sortedAmbiguousOpcodes);
        checkCancelled();
        for(Long opcode : sortedAmbiguousOpcodes) {
            checkCancelled();
            ambiguousOpcodes.add(opcode);
        }
        report.add("ambiguous_observed_opcodes", ambiguousOpcodes);
        JsonArray opcodeMap = new JsonArray();
        for(YkaContentResolver.ResolutionEvidence resolution : resolved.resolutions) {
            checkCancelled();
            if(opcodeMap.size() >= MAX_OPCODE_EVIDENCE)
                continue;
            JsonObject entry = new JsonObject();
            entry.addProperty("semantic", resolution.semanticOpcode);
            entry.addProperty("outer_opcode", resolution.observedOuterOpcode);
            entry.addProperty("inner_opcode", resolution.observedInnerOpcode);
            entry.addProperty("resolution_mode", resolution.mode);
            opcodeMap.add(entry);
        }
        report.add("observed_opcode_map", opcodeMap);
        report.addProperty("observed_opcode_map_total_count", resolved.resolutions.size());
        report.addProperty("observed_opcode_map_included_count", opcodeMap.size());
        report.addProperty("observed_opcode_map_truncated_count",
                Math.max(0, resolved.resolutions.size() - opcodeMap.size()));
        report.addProperty("observed_opcode_map_truncated",
                resolved.resolutions.size() > opcodeMap.size());
        JsonObject captureEvidence = captureEvidence(prepared, observedFlows, candidateFlows,
                serverFrames, clientFrames, flowEvidence, decodeErrors,
                decodeErrorTotalCount, frameEvidence, frameEvidenceTotalCount);
        captureEvidence.addProperty("compatibility_profile_id", profile.profileId);
        captureEvidence.addProperty("compatibility_parser_version", profile.parserVersion);
        captureEvidence.addProperty("expected_catalog_bundle_id", profile.catalogBundleId);
        if(configBundle != null) {
            captureEvidence.addProperty("config_id", configBundle.configId());
            captureEvidence.addProperty("config_version", configBundle.configVersion());
            captureEvidence.addProperty("config_payload_sha256",
                    configBundle.signedPayloadSha256());
        }
        captureEvidence.add("analysis_selection", selection);
        YkaProtocol.ProtobufParseCache protobufCache = prepared.protobufParseCache();
        captureEvidence.addProperty("protobuf_cache_hits", protobufCache.hitCount());
        captureEvidence.addProperty("protobuf_cache_misses", protobufCache.missCount());
        captureEvidence.addProperty("protobuf_cache_parsed_varint_count",
                protobufCache.parsedVarintCount());
        captureEvidence.addProperty("protobuf_cache_entries", protobufCache.size());
        captureEvidence.addProperty("protobuf_cache_input_bytes", protobufCache.inputBytes());
        captureEvidence.addProperty("protobuf_cache_retained_bytes",
                protobufCache.retainedBytes());
        captureEvidence.addProperty("business_cache_entries", prepared.businessCacheSize());
        captureEvidence.addProperty("business_cache_hits", prepared.businessCacheHits());
        captureEvidence.addProperty("business_cache_builds", prepared.businessCacheBuilds());
        if(prepared.lastPacketSeconds > 0)
            captureEvidence.addProperty("last_packet_epoch_s", prepared.lastPacketSeconds);
        report.add("capture", captureEvidence);
        // The extra sections are measured on the CN client. They belong to one login, so
        // they are left out when several connections were read together.
        if(singleWardrobeSelection && !allSelectedFlowsSea) {
            try {
                YkaAccountFacts.addTo(report, resolved.serverFrames, serverFrames,
                        profile.serverBusinessWrapperTypeIds);
            } catch(CancellationException cancelled) {
                throw cancelled;
            } catch(RuntimeException error) {
                // Nothing else in the report depends on them.
                report.remove(YkaAccountFacts.ITEMS);
                report.remove(YkaAccountFacts.RECHARGE);
            }
        }
        JsonObject accountIdentity = accountIdentityEvidence(clientFrames,
                profile.clientAuthenticationTypeIds);
        report.add("account_identity", accountIdentity);

        if(candidateFlows.isEmpty()) {
            String reason = observedFlows.isEmpty()
                    ? "no directionally identifiable TCP flow was observed"
                    : "target protocol signature was not observed";
            addUnavailableCatalogs(report, reason);
            addVerdict(report, "not_triggered", false, false,
                    false, false, false, false, false,
                    Collections.singletonList("target_protocol_not_observed"));
            return report;
        }

        if(decoderFailed) {
            addUnavailableCatalogs(report, "protocol decoding failed");
            return markUnreadable(report, "ProtocolDecodeException",
                    "one or more TCP streams could not be decoded");
        }

        boolean catalogLoaded = false;
        if(poolCatalogJson == null && compactCatalogJson == null) {
            addUnavailableCatalogs(report, "catalog JSON was not supplied");
        } else {
            try {
                checkCancelled();
                YkaCatalogBundle catalogs = configBundle == null
                        ? YkaCatalogBundle.load(poolCatalogJson, compactCatalogJson)
                        : YkaCatalogBundle.load(configBundle);
                if(profile.bindsCatalogBundle()
                        && profile.catalogBundleIdValue != catalogs.catalogIdValue())
                    throw new IllegalArgumentException(
                            "compatibility profile catalog bundle does not match loaded catalog");
                catalogs.enrich(report);
                checkCancelled();
                normalizeWardrobeCounts(report);
                catalogLoaded = true;
            } catch(CancellationException cancelled) {
                throw cancelled;
            } catch(RuntimeException error) {
                addUnavailableCatalogs(report, safeMessage(error));
                return markInstrumentationUnreadable(report,
                        error.getClass().getSimpleName(), safeMessage(error));
            }
        }

        JsonObject coverage = object(report, "data_coverage");
        JsonObject wardrobe = object(coverage, "wardrobe_presence");
        JsonObject photo = object(coverage, "photo_info");
        JsonObject shot = object(coverage, "shot_src_unlocks");
        boolean wardrobeSnapshotComplete = booleanValue(wardrobe, "snapshot_complete");
        boolean standardWardrobeComplete = booleanValue(wardrobe,
                "standard_wardrobe_complete");
        boolean wardrobeStatusUsable = evidenceStatusUsable(wardrobe);
        boolean photoComplete = booleanValue(photo, "completeness")
                && evidenceStatusUsable(photo);
        boolean shotComplete = booleanValue(shot, "snapshot_complete")
                && evidenceStatusUsable(shot);
        boolean framesObserved = !serverFrames.isEmpty() || !clientFrames.isEmpty();
        boolean transportComplete = !transportPartial && framesObserved;
        boolean catalogCompatible = catalogLoaded && catalogMatchesWardrobe(wardrobe);
        boolean drawEvidenceNonConflicting = drawEvidenceNonConflicting(coverage);
        String accountIdentityStatus = stringValue(accountIdentity, "status");
        boolean accountIdentityConsistent = !"conflict".equals(accountIdentityStatus);
        boolean opcodeMappingUnambiguous = resolved.ambiguousObservedOpcodes.isEmpty();
        boolean opcodeMappingValidated =
                !"profile_unvalidated".equals(resolved.mode);

        ArrayList<String> blockers = new ArrayList<>();
        ArrayList<String> limitations = new ArrayList<>();
        if(selectedRecoverableTrailingTruncation)
            limitations.add("capture_ended_mid_mppc_tail_after_complete_frames");
        if(!transportComplete)
            blockers.add("transport_capture_incomplete");
        if(!wardrobeSnapshotComplete || !wardrobeStatusUsable)
            blockers.add("wardrobe_snapshot_incomplete");
        if(!standardWardrobeComplete)
            blockers.add("standard_wardrobe_incomplete");
        if(!catalogCompatible)
            blockers.add("catalog_metadata_unavailable_or_incompatible");
        if(!drawEvidenceNonConflicting)
            blockers.add("draw_evidence_conflicted_or_incomplete");
        if("conflict".equals(accountIdentityStatus))
            blockers.add("account_identity_conflicted");
        else if(!"observed_present".equals(accountIdentityStatus))
            limitations.add("account_identity_unobserved");
        if(!opcodeMappingUnambiguous)
            blockers.add("opcode_mapping_ambiguous");
        if(!opcodeMappingValidated)
            blockers.add("opcode_mapping_unvalidated");

        // Photo metadata does not change the ownership proof, but the current import
        // schema represents a missing draw snapshot as 0. Keep an unobserved draw
        // snapshot report-only so unknown data can never become a destructive zero.
        if(!photoComplete)
            limitations.add("photo_snapshot_incomplete");
        boolean drawSnapshotUnobserved = drawEvidenceUnobserved(coverage);
        if(drawSnapshotUnobserved) {
            limitations.add("draw_count_unobserved");
            blockers.add("draw_count_unobserved");
        }

        // The current import schema has no unknown state for backgrounds. An incomplete
        // 740 snapshot would turn an unknown background into unowned, so it remains
        // report-only even though it is not part of the standard wardrobe snapshot.
        if(!shotComplete) {
            limitations.add("shot_src_snapshot_incomplete");
            blockers.add("shot_src_snapshot_incomplete");
            blockers.add("background_ownership_unknown");
        }

        String dataQuality = blockers.isEmpty()
                ? (limitations.isEmpty() ? "COMPLETE" : "DEGRADED_SAFE")
                : "REPORT_ONLY";
        // Legacy consumers only understand readable/export_allowed. Keep that pair
        // true exactly when the new policy says an import can be emitted safely.
        String status = "REPORT_ONLY".equals(dataQuality) ? "partial" : "readable";
        addVerdict(report, status, transportComplete, wardrobeSnapshotComplete,
                standardWardrobeComplete, photoComplete, shotComplete, catalogCompatible,
                drawEvidenceNonConflicting, blockers, limitations, dataQuality);
        object(object(report, "verdict"), "requirements").addProperty(
                "account_identity_consistent", accountIdentityConsistent);
        object(object(report, "verdict"), "requirements").addProperty(
                "account_identity_observed", "observed_present".equals(accountIdentityStatus));
        object(object(report, "verdict"), "requirements").addProperty(
                "account_identity_required", false);
        object(object(report, "verdict"), "requirements").addProperty(
                "opcode_mapping_unambiguous", opcodeMappingUnambiguous);
        object(object(report, "verdict"), "requirements").addProperty(
                "opcode_mapping_validated", opcodeMappingValidated);
        object(object(report, "verdict"), "requirements").addProperty(
                "draw_snapshot_observed", !drawSnapshotUnobserved);
        object(object(report, "verdict"), "requirements").addProperty(
                "photo_snapshot_required", false);
        return report;
    }

    private static void checkCancelled() {
        if(Thread.currentThread().isInterrupted())
            throw new CancellationException("YKA analysis cancelled");
    }

    /** Produce an auditable error report without turning unreadable input into absence. */
    public static JsonObject instrumentationUnreadable(Throwable error) {
        return instrumentationUnreadable(error, null, 0, null);
    }

    private static JsonObject instrumentationUnreadable(Throwable error,
                                                        byte[] captureBytes,
                                                        int captureLength,
                                                        String captureSha256) {
        JsonObject report = new JsonObject();
        report.addProperty("schema_version", 1);
        JsonObject coverage = new JsonObject();
        JsonObject wardrobe = new JsonObject();
        wardrobe.addProperty("status", "instrumentation_unreadable");
        JsonObject catalog = new JsonObject();
        catalog.addProperty("status", "unavailable");
        catalog.addProperty("expected_source", "bundled_pool_catalog");
        wardrobe.add("catalog", catalog);
        coverage.add("wardrobe_presence", wardrobe);
        report.add("data_coverage", coverage);
        report.add("wardrobe_presence", wardrobe);
        if(captureBytes != null
                || validPrecomputedCaptureShaOrNull(captureSha256) != null) {
            JsonObject capture = new JsonObject();
            capture.addProperty("format", "unknown_or_invalid");
            capture.addProperty("size_bytes", captureLength);
            capture.addProperty("sha256", captureSha(
                    captureBytes, captureLength, captureSha256));
            report.add("capture", capture);
        }
        return markInstrumentationUnreadable(report,
                error == null ? "unknown" : error.getClass().getSimpleName(),
                safeMessage(error));
    }

    private static JsonObject markInstrumentationUnreadable(JsonObject report, String type,
                                                            String message) {
        JsonObject failure = new JsonObject();
        failure.addProperty("type", type == null ? "unknown" : type);
        failure.addProperty("message", message == null ? "unknown error" : message);
        report.add("failure", failure);
        addVerdict(report, "instrumentation_unreadable", false, false,
                false, false, false, false, false,
                Collections.singletonList("instrumentation_error"));
        return report;
    }

    private static JsonObject markUnreadable(JsonObject report, String type,
                                             String message) {
        JsonObject failure = new JsonObject();
        failure.addProperty("type", type == null ? "unknown" : type);
        failure.addProperty("message", message == null ? "unknown error" : message);
        report.add("failure", failure);
        addVerdict(report, "unreadable", false, false,
                false, false, false, false, false,
                Collections.singletonList("protocol_unreadable"));
        return report;
    }

    private static void addVerdict(JsonObject report, String status,
                                   boolean transportComplete,
                                   boolean wardrobeSnapshotComplete,
                                   boolean standardWardrobeComplete,
                                   boolean photoComplete, boolean shotSrcComplete,
                                   boolean catalogCompatible,
                                   boolean drawEvidenceNonConflicting,
                                   List<String> blockers) {
        addVerdict(report, status, transportComplete, wardrobeSnapshotComplete,
                standardWardrobeComplete, photoComplete, shotSrcComplete,
                catalogCompatible, drawEvidenceNonConflicting, blockers,
                Collections.emptyList(), "REPORT_ONLY");
    }

    private static void addVerdict(JsonObject report, String status,
                                   boolean transportComplete,
                                   boolean wardrobeSnapshotComplete,
                                   boolean standardWardrobeComplete,
                                   boolean photoComplete, boolean shotSrcComplete,
                                   boolean catalogCompatible,
                                   boolean drawEvidenceNonConflicting,
                                   List<String> blockers, List<String> limitations,
                                   String dataQuality) {
        boolean exportAllowed = "COMPLETE".equals(dataQuality)
                || "DEGRADED_SAFE".equals(dataQuality);
        report.addProperty("analysis_status", status);
        report.addProperty("export_allowed", exportAllowed);
        JsonObject verdict = new JsonObject();
        verdict.addProperty("status", status);
        verdict.addProperty("data_quality", dataQuality);
        verdict.addProperty("export_policy", exportAllowed
                ? ("COMPLETE".equals(dataQuality) ? "FULL" : "SAFE_DEGRADED")
                : "REPORT_ONLY");
        JsonObject requirements = new JsonObject();
        requirements.addProperty("transport_complete", transportComplete);
        requirements.addProperty("wardrobe_snapshot_complete", wardrobeSnapshotComplete);
        requirements.addProperty("standard_wardrobe_complete", standardWardrobeComplete);
        requirements.addProperty("photo_snapshot_complete", photoComplete);
        requirements.addProperty("shot_src_snapshot_complete", shotSrcComplete);
        requirements.addProperty("catalog_metadata_compatible", catalogCompatible);
        requirements.addProperty("draw_evidence_non_conflicting",
                drawEvidenceNonConflicting);
        verdict.add("requirements", requirements);
        JsonArray blockerArray = new JsonArray();
        for(String blocker : blockers) {
            checkCancelled();
            blockerArray.add(blocker);
        }
        verdict.add("blockers", blockerArray);
        JsonArray limitationArray = new JsonArray();
        for(String limitation : limitations) {
            checkCancelled();
            limitationArray.add(limitation);
        }
        verdict.add("limitations", limitationArray);
        report.add("verdict", verdict);
    }

    private static JsonObject captureEvidence(PreparedCapture prepared,
                                              List<YkaTcpFlow> observedFlows,
                                              List<CandidateFlow> candidateFlows,
                                              List<YkaProtocol.CompactFrame> serverFrames,
                                              List<YkaProtocol.CompactFrame> clientFrames,
                                               JsonArray flowEvidence,
                                               JsonArray decodeErrors,
                                               int decodeErrorTotalCount,
                                               JsonArray frameEvidence,
                                              int frameEvidenceTotalCount) {
        JsonObject evidence = new JsonObject();
        evidence.addProperty("format", "pcapng");
        evidence.addProperty("link_type", "DLT_RAW");
        evidence.addProperty("size_bytes", prepared.captureLength);
        evidence.addProperty("sha256", prepared.captureSha256);
        evidence.addProperty("packet_count", prepared.packetCount);
        int legacyPortFlows = 0;
        for(CandidateFlow candidate : candidateFlows) {
            checkCancelled();
            if(candidate.flow.serverPort == YkaProtocol.GAME_SERVICE_PORT)
                legacyPortFlows++;
        }
        evidence.addProperty("observed_tcp_flow_count", observedFlows.size());
        evidence.addProperty("candidate_flow_count", candidateFlows.size());
        evidence.addProperty("target_traffic_observed", !candidateFlows.isEmpty());
        evidence.addProperty("port_9227_flow_count", legacyPortFlows);
        evidence.addProperty("server_frame_count", serverFrames.size());
        evidence.addProperty("client_frame_count", clientFrames.size());
        int includedFrameCount = frameEvidence.size();
        evidence.addProperty("frame_evidence_total_count", frameEvidenceTotalCount);
        evidence.addProperty("frame_evidence_included_count", includedFrameCount);
        evidence.addProperty("frame_evidence_truncated_count",
                Math.max(0, frameEvidenceTotalCount - includedFrameCount));
        evidence.addProperty("frame_evidence_truncated",
                frameEvidenceTotalCount > includedFrameCount);
        evidence.addProperty("decode_error_total_count", decodeErrorTotalCount);
        evidence.addProperty("decode_errors_truncated_count",
                Math.max(0, decodeErrorTotalCount - decodeErrors.size()));
        evidence.addProperty("decode_errors_truncated",
                decodeErrorTotalCount > decodeErrors.size());
        evidence.add("flows", flowEvidence);
        evidence.add("frames", frameEvidence);
        evidence.add("decode_errors", decodeErrors);
        return evidence;
    }

    private static int addFrameEvidence(JsonArray output, int streamId,
                                        String direction,
                                        List<YkaProtocol.CompactFrame> frames) {
        int total = frames.size();
        for(YkaProtocol.CompactFrame frame : frames) {
            checkCancelled();
            if(output.size() >= MAX_FRAME_EVIDENCE)
                continue;
            byte[] payload = frame.getPayload();
            JsonObject value = new JsonObject();
            value.addProperty("stream_id", streamId);
            value.addProperty("direction", direction);
            value.addProperty("offset", frame.getOffset());
            value.addProperty("type_id", frame.getTypeId());
            value.addProperty("declared_length", frame.getDeclaredLength());
            value.addProperty("payload_length", payload.length);
            value.addProperty("payload_sha256", sha256(payload));
            value.addProperty("transport", frame.getTransport());
            output.add(value);
        }
        return total;
    }

    private static boolean isCandidate(YkaTcpFlow flow,
                                       YkaProtocol.DecodedClientStream client,
                                       YkaProtocol.DecodedServerStream server,
                                       YkaCompatibilityProfile profile,
                                       boolean carriesWardrobeEvidence) {
        if(profile.isKnownServicePort(flow.serverPort)) {
            return !client.getFrames().isEmpty() || !server.getFrames().isEmpty()
                    || client.getPartialFrame() != null || server.getPartialFrame() != null
                    || client.getDecodeError() != null || server.getDecodeError() != null
                    || flow.reassemblyError != null;
        }
        if(!flow.handshakeComplete() || flow.reassemblyError != null)
            return false;
        boolean recoverableTrailingTruncation =
                server.hasRecoverableTrailingTruncation();
        if(client.getPartialFrame() != null
                || (server.getPartialFrame() != null
                && !recoverableTrailingTruncation)
                || client.getDecodeError() != null
                || (server.getDecodeError() != null
                && !recoverableTrailingTruncation))
            return false;
        if(hasFrame(client.getFrames(), profile.clientAuthenticationTypeIds)
                && hasFrame(server.getFrames(), profile.serverHandshakeTypeIds)) return true;
        return carriesWardrobeEvidence;
    }

    private static boolean hasResolvedWardrobeEvidence(
            List<YkaProtocol.CompactFrame> serverFrames,
            List<YkaProtocol.CompactFrame> clientFrames,
            YkaCompatibilityProfile profile,
            YkaProtocol.ProtobufParseCache cache) {
        try {
            YkaContentResolver.Result inferred = YkaContentResolver.resolve(
                    serverFrames, clientFrames, profile, cache);
            for(YkaProtocol.CompactFrame frame : inferred.serverFrames) {
                checkCancelled();
                if(frame.getTypeId() == YkaBusiness.FASHION_INFO)
                    return true;
            }
            return false;
        } catch(CancellationException cancelled) {
            throw cancelled;
        } catch(RuntimeException ignoredMalformedFlow) {
            return false;
        }
    }

    /**
     * Ranks same-capture wardrobe flows without combining their contents. The primary
     * signal is a complete wardrobe snapshot plus its terminal acknowledgement; clean
     * transport and the other export-bearing snapshots make an older complete reconnect
     * beat a newer connection that only delivered an initial wardrobe fragment.
     */
    private static int resolvedWardrobeQuality(
            List<YkaProtocol.CompactFrame> serverFrames,
            List<YkaProtocol.CompactFrame> clientFrames,
            YkaCompatibilityProfile profile,
            YkaProtocol.ProtobufParseCache cache,
            boolean transportPartial,
            boolean decodeFailed) {
        try {
            YkaContentResolver.Result inferred = YkaContentResolver.resolve(
                    serverFrames, clientFrames, profile, cache);
            boolean wardrobe = false;
            boolean terminalCursor = false;
            boolean terminalAck = false;
            boolean drawCount = false;
            boolean shotUnlocks = false;
            boolean photoInfo = false;
            boolean diyWardrobe = false;
            for(YkaProtocol.CompactFrame frame : inferred.serverFrames) {
                checkCancelled();
                long typeId = frame.getTypeId();
                String evidence = frame.getTransport();
                if(evidence.startsWith("profile_ignored_error:"))
                    continue;
                boolean validated = evidence.startsWith("profile:")
                        || evidence.startsWith("content_fallback:");
                if(typeId == YkaBusiness.FASHION_INFO) {
                    if(!validated) {
                        if(!evidence.startsWith("profile_recovered:"))
                            terminalCursor = false;
                        continue;
                    }
                    wardrobe = true;
                    YkaProtocol.ProtobufParseResult parsed = cache == null
                            ? YkaProtocol.parseProtobuf(frame.getPayload())
                            : cache.parse(frame.getPayload());
                    List<BigInteger> cursors = YkaProtocol.protobufVarints(parsed, 32);
                    if(parsed.isComplete() && !cursors.isEmpty()
                            && cursors.get(0).signum() == 0)
                        terminalCursor = true;
                } else if(typeId == YkaBusiness.DIY_FASHION_DATA) {
                    diyWardrobe = true;
                } else if(typeId == YkaBusiness.PHOTO_INFO) {
                    photoInfo = true;
                } else if(typeId == YkaBusiness.LUCKYDRAW_OPERATE_RE) {
                    if(!evidence.startsWith("profile_recovered:"))
                        drawCount = validated;
                } else if(typeId == YkaBusiness.PHOTO_OPERATE_RE) {
                    if(!evidence.startsWith("profile_operation:")
                            && !evidence.startsWith("profile_recovered:"))
                        shotUnlocks = validated;
                }
            }
            if(!wardrobe)
                return -1;
            for(YkaProtocol.CompactFrame frame : inferred.clientFrames) {
                checkCancelled();
                if(frame.getTypeId() != YkaBusiness.FASHION_INFO_ACK)
                    continue;
                if(!frame.getTransport().startsWith("profile:")
                        && !frame.getTransport().startsWith("content_fallback:"))
                    continue;
                YkaProtocol.ProtobufParseResult parsed = cache == null
                        ? YkaProtocol.parseProtobuf(frame.getPayload())
                        : cache.parse(frame.getPayload());
                List<BigInteger> cursors = YkaProtocol.protobufVarints(parsed, 2);
                if(parsed.isComplete() && !cursors.isEmpty()
                        && cursors.get(0).signum() == 0) {
                    terminalAck = true;
                    break;
                }
            }
            boolean clean = !transportPartial && !decodeFailed;
            boolean exportCore = clean && terminalCursor && terminalAck
                    && drawCount && shotUnlocks;
            int quality = 1;
            if(exportCore) quality += 1_000_000;
            if(terminalCursor) quality += 100_000;
            if(terminalAck) quality += 50_000;
            if(drawCount) quality += 25_000;
            if(shotUnlocks) quality += 25_000;
            if(!decodeFailed) quality += 10_000;
            if(!transportPartial) quality += 10_000;
            if(photoInfo) quality += 1_000;
            if(diyWardrobe) quality += 1_000;
            return quality;
        } catch(CancellationException cancelled) {
            throw cancelled;
        } catch(RuntimeException ignoredMalformedFlow) {
            return -1;
        }
    }

    private static int countSelectedFlows(JsonArray flowEvidence) {
        int count = 0;
        for(JsonElement element : flowEvidence) {
            checkCancelled();
            JsonObject flow = element.getAsJsonObject();
            if(booleanValue(flow, "selected_for_analysis"))
                count++;
        }
        return count;
    }

    private static int countIgnoredDecodeFailures(List<CandidateFlow> candidateFlows) {
        int count = 0;
        for(CandidateFlow candidate : candidateFlows) {
            checkCancelled();
            if(candidate.decodeFailed && !candidate.fatalDecodeFailure)
                count++;
        }
        return count;
    }

    private static boolean hasFrame(List<YkaProtocol.CompactFrame> frames,
                                    Set<Long> typeIds) {
        for(YkaProtocol.CompactFrame frame : frames) {
            checkCancelled();
            if(typeIds.contains(frame.getTypeId()))
                return true;
        }
        return false;
    }

    private static JsonObject accountIdentityEvidence(
            List<YkaProtocol.CompactFrame> clientFrames,
            Set<Long> authenticationTypeIds) {
        Set<String> identities = new LinkedHashSet<>();
        Set<Long> frameTypes = new LinkedHashSet<>();
        List<AccountIdentityObservation> observations = clientAuthenticationIdentities(
                clientFrames, authenticationTypeIds);
        for(AccountIdentityObservation observation : observations) {
            checkCancelled();
            identities.add(observation.identity);
            frameTypes.add(observation.frameType);
        }

        JsonObject evidence = new JsonObject();
        evidence.addProperty("observation_count", observations.size());
        evidence.addProperty("unique_identity_count", identities.size());
        if(identities.isEmpty()) {
            evidence.addProperty("status", "observed_absent");
            return evidence;
        }
        if(identities.size() != 1) {
            evidence.addProperty("status", "conflict");
            return evidence;
        }

        String canonical = identities.iterator().next();
        Matcher matcher = ACCOUNT_IDENTITY_PATTERN.matcher(canonical);
        if(!matcher.matches())
            throw new IllegalStateException("validated account identity did not reparse");
        evidence.addProperty("status", "observed_present");
        evidence.addProperty("account_id", matcher.group(1));
        evidence.addProperty("channel", matcher.group(2));
        evidence.addProperty("server_id", matcher.group(3));
        evidence.addProperty("evidence_strength", "framed_client_authentication");
        JsonArray authenticationFrameTypes = new JsonArray();
        for(Long frameType : frameTypes) {
            checkCancelled();
            authenticationFrameTypes.add(frameType);
        }
        evidence.add("authentication_frame_types", authenticationFrameTypes);
        evidence.addProperty("fingerprint_sha256", sha256(
                canonical.getBytes(StandardCharsets.US_ASCII)));
        return evidence;
    }

    private static boolean hasUniqueClientAuthenticationIdentity(
            List<YkaProtocol.CompactFrame> frames,
            Set<Long> authenticationTypeIds) {
        Set<String> identities = new LinkedHashSet<>();
        for(AccountIdentityObservation observation : clientAuthenticationIdentities(
                frames, authenticationTypeIds)) {
            checkCancelled();
            identities.add(observation.identity);
        }
        return identities.size() == 1;
    }

    private static List<AccountIdentityObservation> clientAuthenticationIdentities(
            List<YkaProtocol.CompactFrame> frames,
            Set<Long> authenticationTypeIds) {
        List<AccountIdentityObservation> observations = new ArrayList<>();
        for(YkaProtocol.CompactFrame frame : frames) {
            checkCancelled();
            if(authenticationTypeIds == null
                    || !authenticationTypeIds.contains(frame.getTypeId()))
                continue;
            byte[] payload = frame.getPayload();
            try {
                YkaProtocol.CompactUIntRead identityLength = YkaProtocol.readCompactUInt(
                        payload, 0);
                long identityEnd = (long)identityLength.getNextOffset()
                        + identityLength.getValue();
                if(identityLength.getValue() == 0 || identityEnd > payload.length)
                    continue;
                String identity = new String(payload, identityLength.getNextOffset(),
                        (int)identityLength.getValue(), StandardCharsets.US_ASCII);
                if(ACCOUNT_IDENTITY_PATTERN.matcher(identity).matches())
                    observations.add(new AccountIdentityObservation(identity,
                            frame.getTypeId()));
            } catch(RuntimeException ignored) {
                // Not an authentication payload.
            }
        }
        return observations;
    }

    private static final class AccountIdentityObservation {
        final String identity;
        final long frameType;
        AccountIdentityObservation(String identity, long frameType) {
            this.identity = identity;
            this.frameType = frameType;
        }
    }

    private static void normalizeWardrobeCounts(JsonObject report) {
        JsonObject wardrobe = object(object(report, "data_coverage"),
                "wardrobe_presence");
        JsonElement fashionsElement = wardrobe.get("fashions");
        if(fashionsElement == null || !fashionsElement.isJsonArray())
            return;
        int standardCount = 0;
        for(JsonElement element : fashionsElement.getAsJsonArray()) {
            checkCancelled();
            if(!element.isJsonObject())
                continue;
            JsonElement kind = element.getAsJsonObject().get("kind");
            if(kind == null || !kind.isJsonPrimitive()
                    || !"diy_instance".equals(kind.getAsString()))
                standardCount++;
        }
        wardrobe.addProperty("standard_fashion_count", standardCount);
        report.add("wardrobe_presence", wardrobe);
    }

    private static boolean catalogMatchesWardrobe(JsonObject wardrobe) {
        JsonObject catalog = objectOrNull(wardrobe, "catalog");
        if(catalog == null || !"loaded".equals(stringValue(catalog, "status")))
            return false;
        String sha = stringValue(catalog, "sha256");
        Long catalogCount = integerValue(catalog, "fashion_catalog_count");
        Long ownedCount = integerValue(wardrobe, "standard_fashion_count");
        return sha != null && sha.matches("[0-9A-Fa-f]{64}")
                && catalogCount != null && catalogCount > 0
                && ownedCount != null && ownedCount >= 0 && ownedCount <= catalogCount;
    }

    private static boolean evidenceStatusUsable(JsonObject evidence) {
        String status = stringValue(evidence, "status");
        return "observed_present".equals(status) || "observed_absent".equals(status);
    }

    private static boolean drawEvidenceNonConflicting(JsonObject coverage) {
        JsonObject draw = objectOrNull(coverage, "draw_count");
        JsonObject pool = objectOrNull(coverage, "pool_presence");
        if(draw == null)
            return pool == null || !conflictingEvidenceStatus(stringValue(pool, "status"));
        String status = stringValue(draw, "status");
        if(conflictingEvidenceStatus(status))
            return false;
        if(pool != null && conflictingEvidenceStatus(stringValue(pool, "status")))
            return false;
        // Draws made after the last pool snapshot leave its amounts stale.
        JsonElement drawsAfter = draw.get("draws_after_snapshot");
        if(drawsAfter != null && drawsAfter.isJsonPrimitive()
                && drawsAfter.getAsJsonPrimitive().isNumber()
                && drawsAfter.getAsLong() > 0)
            return false;
        return !booleanValue(draw, "snapshot_observed")
                || booleanValue(draw, "snapshot_complete");
    }

    private static boolean drawEvidenceUnobserved(JsonObject coverage) {
        JsonObject draw = objectOrNull(coverage, "draw_count");
        if(draw == null)
            return true;
        return !booleanValue(draw, "snapshot_observed")
                && !conflictingEvidenceStatus(stringValue(draw, "status"));
    }

    private static boolean conflictingEvidenceStatus(String status) {
        return "partial".equals(status) || "observed_error".equals(status)
                || "instrumentation_unreadable".equals(status);
    }

    private static void addUnavailableCatalogs(JsonObject report, String reason) {
        JsonObject coverage = object(report, "data_coverage");
        JsonObject wardrobe = object(coverage, "wardrobe_presence");
        JsonObject catalog = new JsonObject();
        catalog.addProperty("status", "unavailable");
        catalog.addProperty("expected_source", "bundled_pool_catalog");
        catalog.addProperty("reason", reason == null ? "unavailable" : reason);
        wardrobe.add("catalog", catalog);
        report.add("wardrobe_presence", wardrobe);

        JsonObject lottery = object(report, "lottery");
        JsonObject drawCount = object(lottery, "draw_count");
        JsonObject byPoolId = objectOrNull(drawCount, "by_pool_id");
        if(byPoolId == null)
            byPoolId = new JsonObject();
        drawCount.add("by_pool_key", new JsonObject());
        drawCount.add("unmapped_by_pool_id", byPoolId.deepCopy());
        drawCount.addProperty("observed_pool_count", byPoolId.size());
        drawCount.addProperty("snapshot_observed", booleanValue(lottery,
                "snapshot_observed"));
        JsonObject mapping = new JsonObject();
        mapping.addProperty("status", "unavailable");
        mapping.addProperty("expected_source", "bundled_pool_catalog");
        mapping.addProperty("mapped_pool_count", 0);
        mapping.addProperty("unmapped_pool_count", byPoolId.size());
        mapping.addProperty("reason", reason == null ? "unavailable" : reason);
        drawCount.add("pool_id_to_key_catalog", mapping);
        coverage.add("draw_count", drawCount);

        JsonObject catalogs = new JsonObject();
        JsonObject pool = new JsonObject();
        pool.addProperty("status", "unavailable");
        pool.addProperty("expected_source", "bundled_pool_catalog");
        pool.addProperty("reason", reason == null ? "unavailable" : reason);
        JsonObject compact = new JsonObject();
        compact.addProperty("status", "unavailable");
        compact.addProperty("expected_source", "bundled_compact_catalog");
        compact.addProperty("reason", reason == null ? "unavailable" : reason);
        catalogs.add("pool_catalog", pool);
        catalogs.add("compact_catalog", compact);
        report.add("catalogs", catalogs);
    }

    private static YkaProtocol.TcpReassembly stream(int id, byte[] payload,
                                                    long gapBytes,
                                                    long conflictBytes) {
        return YkaProtocol.TcpReassembly.adoptReassembledStream(id, 0, payload,
                payload.length == 0 ? 0 : 1, gapBytes, conflictBytes);
    }

    static String businessContentKey(List<YkaProtocol.CompactFrame> serverFrames,
                                     List<YkaProtocol.CompactFrame> clientFrames) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            updateBusinessContentKey(digest, (byte) 1, serverFrames);
            updateBusinessContentKey(digest, (byte) 2, clientFrames);
            byte[] value = digest.digest();
            StringBuilder output = new StringBuilder(value.length * 2);
            for(byte item : value)
                output.append(String.format(Locale.ROOT, "%02X", item & 0xFF));
            return output.toString();
        } catch(NoSuchAlgorithmException error) {
            throw new IllegalStateException("SHA-256 is unavailable", error);
        }
    }

    private static void updateBusinessContentKey(MessageDigest digest, byte direction,
                                                  List<YkaProtocol.CompactFrame> frames) {
        digest.update(direction);
        if(frames == null) {
            updateBusinessContentKeyLong(digest, 0);
            return;
        }
        updateBusinessContentKeyLong(digest, frames.size());
        for(YkaProtocol.CompactFrame frame : frames) {
            updateBusinessContentKeyLong(digest, frame.getOffset());
            updateBusinessContentKeyLong(digest, frame.getTypeId());
            String transportValue = frame.getTransport() == null ? "" : frame.getTransport();
            byte[] transport = transportValue.getBytes(StandardCharsets.UTF_8);
            updateBusinessContentKeyLong(digest, transport.length);
            digest.update(transport);
            byte[] payload = frame.getPayload();
            updateBusinessContentKeyLong(digest, payload.length);
            digest.update(payload);
        }
    }

    private static void updateBusinessContentKeyLong(MessageDigest digest, long value) {
        for(int shift = 56; shift >= 0; shift -= 8)
            digest.update((byte) (value >>> shift));
    }

    /**
     * Fork only containers known to be mutated after business decoding. Large arrays
     * such as wardrobe fashions and immutable evidence objects remain shared.
     */
    private static JsonObject forkBusinessReport(JsonObject base) {
        JsonObject report = shallowCopy(base);
        JsonObject coverage = shallowCopy(object(base, "data_coverage"));
        JsonObject wardrobe = shallowCopy(object(base, "wardrobe_presence"));
        JsonObject lottery = shallowCopy(object(base, "lottery"));
        JsonObject drawCount = shallowCopy(object(lottery, "draw_count"));
        coverage.add("wardrobe_presence", wardrobe);
        coverage.add("draw_count", drawCount);
        lottery.add("draw_count", drawCount);
        report.add("data_coverage", coverage);
        report.add("wardrobe_presence", wardrobe);
        report.add("lottery", lottery);
        return report;
    }

    private static JsonObject shallowCopy(JsonObject source) {
        JsonObject copy = new JsonObject();
        if(source != null)
            for(Map.Entry<String, JsonElement> entry : source.entrySet())
                copy.add(entry.getKey(), entry.getValue());
        return copy;
    }

    private static void addError(JsonArray errors, int streamId, String direction,
                                 String kind, String message) {
        if(errors.size() >= MAX_DECODE_ERRORS)
            return;
        JsonObject error = new JsonObject();
        error.addProperty("stream_id", streamId);
        error.addProperty("direction", direction);
        error.addProperty("kind", kind);
        error.addProperty("message", message == null ? kind : message);
        errors.add(error);
    }

    private static JsonObject object(JsonObject source, String key) {
        JsonObject value = objectOrNull(source, key);
        if(value == null)
            throw new IllegalArgumentException(key + " must be an object");
        return value;
    }

    private static JsonObject objectOrNull(JsonObject source, String key) {
        JsonElement value = source == null ? null : source.get(key);
        return value != null && value.isJsonObject() ? value.getAsJsonObject() : null;
    }

    private static boolean booleanValue(JsonObject source, String key) {
        JsonElement value = source == null ? null : source.get(key);
        return value != null && value.isJsonPrimitive()
                && value.getAsJsonPrimitive().isBoolean() && value.getAsBoolean();
    }

    private static String stringValue(JsonObject source, String key) {
        JsonElement value = source == null ? null : source.get(key);
        return value != null && value.isJsonPrimitive()
                && value.getAsJsonPrimitive().isString() ? value.getAsString() : null;
    }

    private static Long integerValue(JsonObject source, String key) {
        JsonElement value = source == null ? null : source.get(key);
        if(value == null || !value.isJsonPrimitive()
                || !value.getAsJsonPrimitive().isNumber()
                || !value.toString().matches("-?(0|[1-9][0-9]*)"))
            return null;
        try {
            return value.getAsLong();
        } catch(RuntimeException ignored) {
            return null;
        }
    }

    private static String safeMessage(Throwable error) {
        if(error == null)
            return "unknown error";
        String message = error.getMessage();
        return message == null || message.trim().isEmpty()
                ? error.getClass().getSimpleName() : message;
    }

    public static String captureSha256(byte[] captureBytes) {
        return captureSha256(captureBytes,
                captureBytes == null ? 0 : captureBytes.length);
    }

    public static String captureSha256(byte[] captureBytes, int captureLength) {
        if(captureBytes == null)
            throw new IllegalArgumentException("capture is null");
        if(captureLength < 0 || captureLength > captureBytes.length)
            throw new IllegalArgumentException("capture length is outside input");
        return sha256(captureBytes, captureLength);
    }

    private static String captureSha(byte[] captureBytes, int captureLength,
                                     String precomputedCaptureSha256) {
        if(precomputedCaptureSha256 == null)
            return sha256(captureBytes, captureLength);
        if(!precomputedCaptureSha256.matches("[0-9A-F]{64}"))
            throw new IllegalArgumentException(
                    "precomputed capture SHA-256 is invalid");
        return precomputedCaptureSha256;
    }

    private static String validPrecomputedCaptureShaOrNull(String value) {
        return value != null && value.matches("[0-9A-F]{64}") ? value : null;
    }

    private static String sha256(byte[] bytes) {
        return sha256(bytes, bytes.length);
    }

    private static String sha256(byte[] bytes, int length) {
        try {
            MessageDigest messageDigest = MessageDigest.getInstance("SHA-256");
            messageDigest.update(bytes, 0, length);
            byte[] digest = messageDigest.digest();
            StringBuilder output = new StringBuilder(digest.length * 2);
            for(byte value : digest)
                output.append(String.format(Locale.ROOT, "%02X", value & 0xFF));
            return output.toString();
        } catch(NoSuchAlgorithmException error) {
            throw new IllegalStateException("SHA-256 is unavailable", error);
        }
    }
}
