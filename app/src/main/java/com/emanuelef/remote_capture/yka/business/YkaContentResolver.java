package com.emanuelef.remote_capture.yka.business;

import com.emanuelef.remote_capture.yka.profile.YkaCompatibilityProfile;
import com.emanuelef.remote_capture.yka.protocol.YkaProtocol;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Resolves changed opcodes from stable protobuf/content fingerprints, fail-closed on ambiguity. */
public final class YkaContentResolver {
    public static final class ResolutionEvidence {
        public final long semanticOpcode;
        public final long observedOuterOpcode;
        public final long observedInnerOpcode;
        public final String mode;
        private ResolutionEvidence(long semanticOpcode, long observedOuterOpcode,
                                   long observedInnerOpcode, String mode) {
            this.semanticOpcode = semanticOpcode;
            this.observedOuterOpcode = observedOuterOpcode;
            this.observedInnerOpcode = observedInnerOpcode;
            this.mode = mode;
        }
    }

    public static final class Result {
        public final List<YkaProtocol.CompactFrame> serverFrames;
        public final List<YkaProtocol.CompactFrame> clientFrames;
        public final String mode;
        public final Set<Long> observedOpcodes;
        public final Set<Long> ambiguousObservedOpcodes;
        public final List<ResolutionEvidence> resolutions;
        private Result(List<YkaProtocol.CompactFrame> serverFrames,
                       List<YkaProtocol.CompactFrame> clientFrames, String mode,
                       Set<Long> observedOpcodes, Set<Long> ambiguousObservedOpcodes,
                       List<ResolutionEvidence> resolutions) {
            this.serverFrames = Collections.unmodifiableList(serverFrames);
            this.clientFrames = Collections.unmodifiableList(clientFrames);
            this.mode = mode;
            this.observedOpcodes = Collections.unmodifiableSet(observedOpcodes);
            this.ambiguousObservedOpcodes = Collections.unmodifiableSet(
                    ambiguousObservedOpcodes);
            this.resolutions = Collections.unmodifiableList(new ArrayList<>(resolutions));
        }
        public static Result profile(List<YkaProtocol.CompactFrame> server,
                                     List<YkaProtocol.CompactFrame> client) {
            return new Result(new ArrayList<>(server), new ArrayList<>(client), "profile",
                    new LinkedHashSet<Long>(), new LinkedHashSet<Long>(),
                    new ArrayList<ResolutionEvidence>());
        }
    }

    private static final Map<String, Long> SEMANTICS = new LinkedHashMap<>();
    static {
        SEMANTICS.put("fashion_info_ack", 143L); SEMANTICS.put("fashion_info", 576L);
        SEMANTICS.put("active_fashion", 577L); SEMANTICS.put("fashion_expire", 609L);
        SEMANTICS.put("fashion_renew", 610L); SEMANTICS.put("photo_info", 637L);
        SEMANTICS.put("diy_fashion_data", 722L); SEMANTICS.put("fashion_obtain_suit", 734L);
        SEMANTICS.put("luckydraw_operate_re", 737L); SEMANTICS.put("photo_operate_re", 740L);
    }

    private YkaContentResolver() {}

    public static Result resolve(List<YkaProtocol.CompactFrame> server,
                                 List<YkaProtocol.CompactFrame> client,
                                 YkaCompatibilityProfile profile) {
        Set<Long> observed = new LinkedHashSet<>();
        List<ResolvedFrame> resolvedServer = resolveList(server, profile, observed, false);
        List<ResolvedFrame> resolvedClient = resolveList(client, profile, observed, true);
        Set<Long> validatedProfileSemantics = new LinkedHashSet<>();
        for(ResolvedFrame resolved : concatResolved(resolvedServer, resolvedClient))
            if("profile".equals(resolved.mode) && profilePayloadValidated(resolved))
                validatedProfileSemantics.add(resolved.frame.getTypeId());
        resolvedServer = preferValidatedProfile(resolvedServer, validatedProfileSemantics);
        resolvedClient = preferValidatedProfile(resolvedClient, validatedProfileSemantics);
        List<ResolvedFrame> combined = concatResolved(resolvedServer, resolvedClient);
        Map<Long, Set<Long>> semanticByObservedOpcode = new LinkedHashMap<>();
        for(ResolvedFrame resolved : combined)
            semanticByObservedOpcode.computeIfAbsent(resolved.observedOpcode,
                    ignored -> new LinkedHashSet<Long>()).add(resolved.frame.getTypeId());
        Set<Long> ambiguous = new LinkedHashSet<>();
        for(Map.Entry<Long, Set<Long>> entry : semanticByObservedOpcode.entrySet())
            if(entry.getValue().size() > 1) ambiguous.add(entry.getKey());
        Map<Long, Set<Long>> fallbackOpcodesBySemantic = new LinkedHashMap<>();
        for(ResolvedFrame resolved : combined)
            if("content_fallback".equals(resolved.mode))
                fallbackOpcodesBySemantic.computeIfAbsent(resolved.frame.getTypeId(),
                        ignored -> new LinkedHashSet<Long>()).add(resolved.observedOpcode);
        for(Set<Long> fallbackOpcodes : fallbackOpcodesBySemantic.values())
            if(fallbackOpcodes.size() > 1) ambiguous.addAll(fallbackOpcodes);
        List<YkaProtocol.CompactFrame> s = withoutAmbiguous(resolvedServer, ambiguous);
        List<YkaProtocol.CompactFrame> c = withoutAmbiguous(resolvedClient, ambiguous);
        observed.clear();
        for(ResolvedFrame frame : resolvedServer)
            if(!ambiguous.contains(frame.observedOpcode)) observed.add(frame.observedOpcode);
        for(ResolvedFrame frame : resolvedClient)
            if(!ambiguous.contains(frame.observedOpcode)) observed.add(frame.observedOpcode);
        boolean fallback = false;
        for (YkaProtocol.CompactFrame f : concat(s, c))
            if (f.getTransport().startsWith("content_fallback:")) fallback = true;
        return new Result(s, c, fallback ? "content_fallback" : "profile", observed, ambiguous,
                evidenceWithoutAmbiguous(combined, ambiguous));
    }

    private static List<ResolvedFrame> resolveList(List<YkaProtocol.CompactFrame> input,
                                                    YkaCompatibilityProfile profile,
                                                    Set<Long> observed,
                                                    boolean clientDirection) {
        List<ResolvedFrame> out = new ArrayList<>();
        for (YkaProtocol.CompactFrame frame : input) {
            observed.add(frame.getTypeId());
            boolean configuredWrapper =
                    profile.serverBusinessWrapperTypeIds.contains(frame.getTypeId());
            long configuredDirect = configuredSemantic(profile, frame.getTypeId());

            if (configuredWrapper) {
                Candidate wrapped = unwrap(frame);
                if (wrapped == null)
                    continue;
                observed.add(wrapped.commandId);
                long configured = configuredSemantic(profile, wrapped.commandId);
                if(!allowedDirection(configured, clientDirection)
                        || (configured != 0 && !profilePayloadValidated(configured,
                        wrapped.payload)))
                    configured = 0;
                String semantic = semanticForPayload(wrapped.payload, clientDirection);
                long contentId = semanticId(semantic);
                if (contentId != 0 && contentId != configured) {
                    out.add(normalized(frame, contentId, wrapped.payload,
                            "content_fallback", wrapped.commandId));
                } else if (configured != 0) {
                    out.add(normalized(frame, configured, wrapped.payload,
                            "profile", wrapped.commandId));
                } else if (contentId != 0) {
                    out.add(normalized(frame, contentId, wrapped.payload,
                            "content_fallback", wrapped.commandId));
                }
                continue;
            }

            if (configuredDirect != 0 && allowedDirection(configuredDirect, clientDirection)) {
                if(!profilePayloadValidated(configuredDirect, frame.getPayload()))
                    continue;
                long contentId = semanticId(semanticForPayload(frame.getPayload(),
                        clientDirection));
                if (contentId != 0 && contentId != configuredDirect) {
                    out.add(normalized(frame, contentId, frame.getPayload(),
                            "content_fallback", frame.getTypeId()));
                } else {
                    out.add(normalized(frame, configuredDirect, frame.getPayload(),
                            "profile", frame.getTypeId()));
                }
                continue;
            }

            List<ResolvedCandidate> candidates = new ArrayList<>(2);
            long directContentId = semanticId(semanticForPayload(frame.getPayload(),
                    clientDirection));
            if (directContentId != 0)
                candidates.add(new ResolvedCandidate(directContentId, frame.getPayload(),
                        frame.getTypeId()));
            Candidate wrapped = unwrap(frame);
            if (wrapped != null) {
                observed.add(wrapped.commandId);
                long wrappedConfiguredId = configuredSemantic(profile, wrapped.commandId);
                if(!allowedDirection(wrappedConfiguredId, clientDirection)
                        || (wrappedConfiguredId != 0
                        && !profilePayloadValidated(wrappedConfiguredId, wrapped.payload)))
                    wrappedConfiguredId = 0;
                long wrappedContentId = semanticId(semanticForPayload(wrapped.payload,
                        clientDirection));
                long wrappedSemanticId = wrappedConfiguredId;
                if(wrappedContentId != 0 && wrappedContentId != wrappedConfiguredId)
                    wrappedSemanticId = wrappedContentId;
                if(wrappedSemanticId != 0)
                    candidates.add(new ResolvedCandidate(wrappedSemanticId,
                            wrapped.payload, wrapped.commandId));
            }
            if (candidates.size() == 1) {
                ResolvedCandidate candidate = candidates.get(0);
                out.add(normalized(frame, candidate.semanticId, candidate.payload,
                        "content_fallback", candidate.observedOpcode));
            }
        }
        return out;
    }

    private static ResolvedFrame normalized(YkaProtocol.CompactFrame frame,
                                            long semanticId, byte[] payload,
                                            String mode, long observedOpcode) {
        return new ResolvedFrame(YkaProtocol.normalizedFrame(frame.getOffset(), semanticId,
                payload, mode + ":outer=" + frame.getTypeId() + ",inner="
                        + observedOpcode), observedOpcode, frame.getTypeId(), mode);
    }

    private static long configuredSemantic(YkaCompatibilityProfile profile, long observed) {
        for (Map.Entry<String, Set<Long>> e : profile.businessOpcodes.entrySet())
            if (e.getValue().contains(observed)) return SEMANTICS.containsKey(e.getKey()) ? SEMANTICS.get(e.getKey()) : 0;
        return 0;
    }

    private static long semanticId(String name) { return name == null ? 0 : SEMANTICS.get(name); }

    private static String semanticForPayload(byte[] payload, boolean clientDirection) {
        List<String> matches = new ArrayList<>();
        if(clientDirection) {
            if(isAck(payload)) matches.add("fashion_info_ack");
        } else {
            if(isWardrobe(payload)) matches.add("fashion_info");
            if(isLottery(payload)) matches.add("luckydraw_operate_re");
            if(isShot(payload)) matches.add("photo_operate_re");
        }
        return matches.size() == 1 ? matches.get(0) : null;
    }

    private static boolean complete(byte[] data) {
        try { return YkaProtocol.parseProtobuf(data).isComplete(); }
        catch (RuntimeException e) { return false; }
    }
    private static boolean isAck(byte[] d) {
        YkaProtocol.ProtobufParseResult p = parse(d); if (p == null) return false;
        return p.getFields().size() == 1 && first(p, 2) != null && first(p, 2) == 0;
    }
    private static boolean isWardrobe(byte[] d) {
        YkaProtocol.ProtobufParseResult p = parse(d); if (p == null || first(p, 32) == null) return false;
        List<byte[]> rows = YkaProtocol.protobufBytes(p, 2); if (rows.isEmpty()) rows = YkaProtocol.protobufBytes(p, 4);
        if (rows.isEmpty()) return false;
        for (byte[] row : rows) { YkaProtocol.ProtobufParseResult q = parse(row); if (q == null || first(q, 1) == null || first(q, 1) <= 0) return false; }
        return true;
    }
    private static boolean isLottery(byte[] d) {
        YkaProtocol.ProtobufParseResult p = parse(d); if (p == null || first(p, 2) == null || first(p, 2) != 1) return false;
        if (YkaProtocol.protobufVarints(p, 2).size() != 1
                || YkaProtocol.protobufVarints(p, 3).size() > 1
                || (first(p, 3) != null && first(p, 3) != 0)) return false;
        List<byte[]> rows = YkaProtocol.protobufBytes(p, 7); if (rows.isEmpty()) return false;
        for (byte[] row : rows) { YkaProtocol.ProtobufParseResult q = parse(row); if (q == null || first(q, 1) == null || first(q, 1) <= 0 || first(q, 5) == null || first(q, 5) < 0) return false; }
        return true;
    }
    private static boolean isShot(byte[] d) {
        YkaProtocol.ProtobufParseResult p = parse(d); if (p == null || first(p, 2) == null || first(p, 2) != 1) return false;
        if (YkaProtocol.protobufVarints(p, 2).size() != 1
                || YkaProtocol.protobufVarints(p, 3).size() > 1
                || (first(p, 3) != null && first(p, 3) != 0)) return false;
        List<BigInteger> values = new ArrayList<>(YkaProtocol.protobufVarints(p, 6));
        for (byte[] packed : YkaProtocol.protobufBytes(p, 6)) { int pos = 0; while (pos < packed.length) { try { YkaProtocol.VarintRead r = YkaProtocol.readProtobufVarint(packed, pos); values.add(r.getValue()); pos = r.getNextOffset(); } catch (RuntimeException e) { return false; } } }
        if (values.size() < 6 || values.size() % 3 != 0) return false;
        BigInteger maximum = BigInteger.valueOf(0x7FFFFFFFL);
        Set<BigInteger> ids = new LinkedHashSet<>();
        for (int i = 0; i < values.size(); i += 3) if (values.get(i).signum() <= 0
                || values.get(i).compareTo(maximum) > 0 || !ids.add(values.get(i))
                || values.get(i + 1).signum() < 0 || values.get(i + 1).compareTo(maximum) > 0
                || values.get(i + 2).signum() < 0 || values.get(i + 2).compareTo(maximum) > 0) return false;
        return true;
    }
    private static YkaProtocol.ProtobufParseResult parse(byte[] d) { return d == null || !complete(d) ? null : YkaProtocol.parseProtobuf(d); }
    private static Long first(YkaProtocol.ProtobufParseResult p, long f) { List<BigInteger> v = YkaProtocol.protobufVarints(p, f); return v.isEmpty() ? null : v.get(0).longValue(); }
    private static List<YkaProtocol.CompactFrame> concat(List<YkaProtocol.CompactFrame> a, List<YkaProtocol.CompactFrame> b) { List<YkaProtocol.CompactFrame> r = new ArrayList<>(a); r.addAll(b); return r; }
    private static List<ResolvedFrame> concatResolved(List<ResolvedFrame> a,
                                                       List<ResolvedFrame> b) {
        List<ResolvedFrame> result = new ArrayList<>(a); result.addAll(b); return result;
    }
    private static List<ResolvedFrame> preferValidatedProfile(
            List<ResolvedFrame> frames, Set<Long> profileSemantics) {
        List<ResolvedFrame> result = new ArrayList<>();
        for(ResolvedFrame frame : frames)
            if(!"content_fallback".equals(frame.mode)
                    || !profileSemantics.contains(frame.frame.getTypeId())) result.add(frame);
        return result;
    }
    private static boolean profilePayloadValidated(ResolvedFrame resolved) {
        return profilePayloadValidated(resolved.frame.getTypeId(), resolved.frame.getPayload());
    }
    private static boolean profilePayloadValidated(long semantic, byte[] payload) {
        return complete(payload);
    }
    private static boolean allowedDirection(long semantic, boolean clientDirection) {
        if(semantic == 0) return true;
        return clientDirection ? semantic == 143L : semantic != 143L;
    }
    private static List<YkaProtocol.CompactFrame> withoutAmbiguous(
            List<ResolvedFrame> frames, Set<Long> ambiguous) {
        List<YkaProtocol.CompactFrame> result = new ArrayList<>();
        for(ResolvedFrame frame : frames)
            if(!ambiguous.contains(frame.observedOpcode)) result.add(frame.frame);
        return result;
    }
    private static List<ResolutionEvidence> evidenceWithoutAmbiguous(
            List<ResolvedFrame> frames, Set<Long> ambiguous) {
        List<ResolutionEvidence> result = new ArrayList<>();
        for(ResolvedFrame frame : frames)
            if(!ambiguous.contains(frame.observedOpcode))
                result.add(new ResolutionEvidence(frame.frame.getTypeId(), frame.outerOpcode,
                        frame.observedOpcode, frame.mode));
        return result;
    }
    private static Candidate unwrap(YkaProtocol.CompactFrame f) {
        byte[] d = f.getPayload(); if (d.length < 3) return null;
        try { YkaProtocol.CompactUIntRead len = YkaProtocol.readCompactUInt(d, 0); long end = (long) len.getNextOffset() + len.getValue();
            if (len.getValue() < 2 || end != d.length) return null;
            int p = len.getNextOffset(); int cmd = (d[p] & 255) | ((d[p + 1] & 255) << 8);
            return new Candidate(cmd, Arrays.copyOfRange(d, p + 2, d.length));
        } catch (RuntimeException e) { return null; }
    }
    private static final class Candidate { final long commandId; final byte[] payload; Candidate(long id, byte[] p) { commandId = id; payload = p; } }
    private static final class ResolvedFrame {
        final YkaProtocol.CompactFrame frame;
        final long observedOpcode;
        final long outerOpcode;
        final String mode;
        ResolvedFrame(YkaProtocol.CompactFrame frame, long observedOpcode,
                      long outerOpcode, String mode) {
            this.frame = frame;
            this.observedOpcode = observedOpcode;
            this.outerOpcode = outerOpcode;
            this.mode = mode;
        }
    }
    private static final class ResolvedCandidate {
        final long semanticId;
        final byte[] payload;
        final long observedOpcode;
        ResolvedCandidate(long semanticId, byte[] payload, long observedOpcode) {
            this.semanticId = semanticId;
            this.payload = payload;
            this.observedOpcode = observedOpcode;
        }
    }
}
