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
import java.util.concurrent.CancellationException;

/** Resolves changed opcodes from stable protobuf/content fingerprints, fail-closed on ambiguity. */
public final class YkaContentResolver {
    static final String SEA_PARTIAL_DRAW = "profile_sea_partial_draw";
    private static final ThreadLocal<YkaProtocol.ProtobufParseCache> ACTIVE_CACHE =
            new ThreadLocal<>();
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
        return resolveByFlow(Collections.singletonList(server),
                Collections.singletonList(client), profile);
    }

    public static Result resolve(List<YkaProtocol.CompactFrame> server,
                                  List<YkaProtocol.CompactFrame> client,
                                  YkaCompatibilityProfile profile,
                                  YkaProtocol.ProtobufParseCache cache) {
        return resolveByFlow(Collections.singletonList(server),
                Collections.singletonList(client), profile, cache);
    }

    public static Result resolveByFlow(
            List<? extends List<YkaProtocol.CompactFrame>> serverFlows,
            List<? extends List<YkaProtocol.CompactFrame>> clientFlows,
            YkaCompatibilityProfile profile) {
        return resolveByFlow(serverFlows, clientFlows, profile, null);
    }

    /** Resolve using a per-capture protobuf cache shared with the business analyzer. */
    public static Result resolveByFlow(
            List<? extends List<YkaProtocol.CompactFrame>> serverFlows,
            List<? extends List<YkaProtocol.CompactFrame>> clientFlows,
            YkaCompatibilityProfile profile,
            YkaProtocol.ProtobufParseCache cache) {
        return resolveByFlow(serverFlows, clientFlows, profile, cache, false);
    }

    public static Result resolveByFlow(
            List<? extends List<YkaProtocol.CompactFrame>> serverFlows,
            List<? extends List<YkaProtocol.CompactFrame>> clientFlows,
            YkaCompatibilityProfile profile, YkaProtocol.ProtobufParseCache cache,
            boolean sea) {
        YkaProtocol.ProtobufParseCache previous = ACTIVE_CACHE.get();
        if (cache != null) ACTIVE_CACHE.set(cache);
        try {
            return resolveByFlowInternal(serverFlows, clientFlows, profile, sea);
        } finally {
            if (previous == null) ACTIVE_CACHE.remove();
            else ACTIVE_CACHE.set(previous);
        }
    }

    private static Result resolveByFlowInternal(
            List<? extends List<YkaProtocol.CompactFrame>> serverFlows,
            List<? extends List<YkaProtocol.CompactFrame>> clientFlows,
            YkaCompatibilityProfile profile, boolean sea) {
        if(serverFlows == null || clientFlows == null || profile == null
                || serverFlows.size() != clientFlows.size())
            throw new IllegalArgumentException("server/client flow groups must align");
        Set<Long> observed = new LinkedHashSet<>();
        List<ResolvedFrame> resolvedServer = new ArrayList<>();
        List<ResolvedFrame> resolvedClient = new ArrayList<>();
        for(int index = 0; index < serverFlows.size(); index++) {
            checkCancelled();
            List<YkaProtocol.CompactFrame> server = serverFlows.get(index);
            List<YkaProtocol.CompactFrame> client = clientFlows.get(index);
            if(server == null || client == null)
                throw new IllegalArgumentException("flow group is null");
            // Frame offsets are positions within one TCP direction.
            resolvedServer.addAll(preferValidatedProfile(
                    resolveList(server, profile, false, false, sea)));
            resolvedClient.addAll(preferValidatedProfile(
                    resolveList(client, profile, true, hasWardrobeEvidence(server), false)));
        }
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
        for(ResolvedFrame frame : resolvedServer)
            if(!ambiguous.contains(frame.observedOpcode)) observed.add(frame.observedOpcode);
        for(ResolvedFrame frame : resolvedClient)
            if(!ambiguous.contains(frame.observedOpcode)) observed.add(frame.observedOpcode);
        boolean fallback = false;
        boolean unvalidatedProfile = false;
        for (YkaProtocol.CompactFrame f : concat(s, c))
            if (f.getTransport().startsWith("content_fallback:")) fallback = true;
            else if(f.getTransport().startsWith("profile_unvalidated:"))
                unvalidatedProfile = true;
        String mode = unvalidatedProfile ? "profile_unvalidated"
                : fallback ? "content_fallback" : "profile";
        return new Result(s, c, mode, observed, ambiguous,
                evidenceWithoutAmbiguous(combined, ambiguous));
    }

    private static List<ResolvedFrame> resolveList(List<YkaProtocol.CompactFrame> input,
                                                    YkaCompatibilityProfile profile,
                                                    boolean clientDirection,
                                                    boolean allowClientAckFallback, boolean sea) {
        List<ResolvedFrame> out = new ArrayList<>();
        for (YkaProtocol.CompactFrame frame : input) {
            checkCancelled();
            boolean configuredWrapper =
                    profile.serverBusinessWrapperTypeIds.contains(frame.getTypeId());
            long configuredDirect = configuredSemantic(profile, frame.getTypeId());

            if (configuredWrapper) {
                Candidate wrapped = unwrap(frame);
                if (wrapped == null)
                    continue;
                long configured = configuredSemantic(profile, wrapped.commandId);
                if(!allowedDirection(configured, clientDirection))
                    configured = 0;
                if(configured != 0 && !profilePayloadAccepted(configured, wrapped.payload)) {
                    // Keep server frames: dropping a malformed configured frame made an
                    // incomplete snapshot look complete. The business layer marks it
                    // partial. A malformed client ack is still ignored (it never adds data).
                    if(!clientDirection)
                        out.add(normalized(frame, configured, wrapped.payload,
                                "profile_malformed", wrapped.commandId));
                    continue;
                }
                String semantic = semanticForPayload(wrapped.payload, clientDirection,
                        allowClientAckFallback);
                long contentId = semanticId(semantic);
                if (contentId != 0 && contentId != configured
                        && !profilePayloadValidated(configured, wrapped.payload)) {
                    out.add(normalized(frame, contentId, wrapped.payload,
                            "content_fallback", wrapped.commandId));
                } else if (configured != 0) {
                    out.add(normalized(frame, configured, wrapped.payload,
                            profileMode(configured, wrapped.payload, sea),
                            wrapped.commandId));
                } else if (contentId != 0) {
                    out.add(normalized(frame, contentId, wrapped.payload,
                            "content_fallback", wrapped.commandId));
                }
                continue;
            }

            byte[] directPayload = frame.getPayload();
            if (configuredDirect != 0 && allowedDirection(configuredDirect, clientDirection)) {
                if(!profilePayloadAccepted(configuredDirect, directPayload)) {
                    if(!clientDirection)
                        out.add(normalized(frame, configuredDirect, directPayload,
                                "profile_malformed", frame.getTypeId()));
                    continue;
                }
                long contentId = semanticId(semanticForPayload(directPayload,
                        clientDirection, allowClientAckFallback));
                if (contentId != 0 && contentId != configuredDirect
                        && !profilePayloadValidated(configuredDirect, directPayload)) {
                    out.add(normalized(frame, contentId, directPayload,
                            "content_fallback", frame.getTypeId()));
                } else {
                    out.add(normalized(frame, configuredDirect, directPayload,
                            profileMode(configuredDirect, directPayload, sea),
                            frame.getTypeId()));
                }
                continue;
            }

            List<ResolvedCandidate> candidates = new ArrayList<>(2);
            long directContentId = semanticId(semanticForPayload(directPayload,
                    clientDirection, allowClientAckFallback));
            if (directContentId != 0)
                candidates.add(new ResolvedCandidate(directContentId, directPayload,
                        frame.getTypeId()));
            Candidate wrapped = unwrap(frame);
            if (wrapped != null) {
                long wrappedConfiguredId = configuredSemantic(profile, wrapped.commandId);
                if(!allowedDirection(wrappedConfiguredId, clientDirection)
                        || (wrappedConfiguredId != 0
                        && !profilePayloadValidated(wrappedConfiguredId, wrapped.payload)))
                    wrappedConfiguredId = 0;
                long wrappedContentId = semanticId(semanticForPayload(wrapped.payload,
                        clientDirection, allowClientAckFallback));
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

    private static String semanticForPayload(byte[] payload, boolean clientDirection,
                                             boolean allowClientAckFallback) {
        YkaProtocol.ProtobufParseResult parsed = parse(payload);
        if(parsed == null)
            return null;
        List<String> matches = new ArrayList<>();
        if(clientDirection) {
            if(allowClientAckFallback && isAck(parsed))
                matches.add("fashion_info_ack");
        } else {
            if(isWardrobe(parsed, false)) matches.add("fashion_info");
            if(isLotterySnapshot(parsed, false)) matches.add("luckydraw_operate_re");
            if(isShot(parsed, 6)) matches.add("photo_operate_re");
        }
        return matches.size() == 1 ? matches.get(0) : null;
    }

    private static boolean hasWardrobeEvidence(
            List<YkaProtocol.CompactFrame> serverFrames) {
        for(YkaProtocol.CompactFrame frame : serverFrames) {
            checkCancelled();
            if(isWardrobe(frame.getPayload()))
                return true;
            Candidate wrapped = unwrap(frame);
            if(wrapped != null && isWardrobe(wrapped.payload))
                return true;
        }
        return false;
    }

    private static boolean complete(byte[] data) {
        return parse(data) != null;
    }
    private static boolean isAck(byte[] d) {
        YkaProtocol.ProtobufParseResult p = parse(d); return p != null && isAck(p);
    }
    private static boolean isAck(YkaProtocol.ProtobufParseResult p) {
        return p.getFields().size() == 1 && first(p, 2) != null && first(p, 2) == 0;
    }
    private static boolean isWardrobe(byte[] d) {
        YkaProtocol.ProtobufParseResult p = parse(d);
        return p != null && isWardrobe(p, false);
    }
    private static boolean isWardrobe(YkaProtocol.ProtobufParseResult p, boolean allowEmpty) {
        List<BigInteger> cursors = YkaProtocol.protobufVarints(p, 32);
        if(cursors.size() != 1 || hasWrongWireType(p, 32, 0)
                || hasWrongWireType(p, 2, 2))
            return false;
        List<byte[]> rows = YkaProtocol.protobufBytes(p, 2);
        if(rows.isEmpty())
            rows = YkaProtocol.protobufBytes(p, 4);
        if(rows.isEmpty())
            return allowEmpty && cursors.get(0).signum() == 0;
        for(byte[] row : rows) {
            YkaProtocol.ProtobufParseResult detail = parse(row);
            if(detail == null || first(detail, 1) == null || first(detail, 1) <= 0)
                return false;
        }
        return true;
    }

    private static boolean isLotterySnapshot(YkaProtocol.ProtobufParseResult p,
                                             boolean allowEmpty) {
        if(!isSuccessfulSnapshot(p) || hasWrongWireType(p, 7, 2))
            return false;
        List<byte[]> rows = YkaProtocol.protobufBytes(p, 7);
        if(rows.isEmpty())
            return allowEmpty && !hasField(p, 6);
        Set<Long> ids = new LinkedHashSet<>();
        for(byte[] row : rows) {
            YkaProtocol.ProtobufParseResult detail = parse(row);
            if(detail == null)
                return false;
            Long id = first(detail, 1);
            Long amount = first(detail, 5);
            if(id == null || id <= 0 || !ids.add(id) || amount == null || amount < 0)
                return false;
        }
        return true;
    }

    // Only a configured SEA response may contain the two short rows. Never use
    // this as a fingerprint for discovering unknown opcodes or inferring amounts.
    private static boolean isSeaPartialDraw(YkaProtocol.ProtobufParseResult p) {
        if(!isSuccessfulSnapshot(p) || !hasField(p, 3))
            return false;
        List<byte[]> rows = YkaProtocol.protobufBytes(p, 7);
        if(rows.size() < 3 || p.getFields().size() != rows.size() + 2)
            return false;
        Set<Long> ids = new LinkedHashSet<>();
        int missing = 0;
        for(byte[] row : rows) {
            YkaProtocol.ProtobufParseResult detail = parse(row);
            if(detail == null)
                return false;
            int fields = detail.getFields().size();
            if(fields != 2 && fields != 5)
                return false;
            // Both shapes contain exactly one varint per field, numbered 1..N.
            for(int field = 1; field <= fields; field++) {
                List<BigInteger> values = YkaProtocol.protobufVarints(detail, field);
                if(values.size() != 1 || values.get(0).bitLength() > 31)
                    return false;
            }
            long id = first(detail, 1);
            if(id <= 0 || !ids.add(id))
                return false;
            if(fields == 2) {
                if((id != 4 && id != 5) || first(detail, 2) != 1)
                    return false;
                missing++;
            }
        }
        return missing == 2;
    }

    private static boolean isSuccessfulSnapshot(YkaProtocol.ProtobufParseResult p) {
        List<BigInteger> operations = YkaProtocol.protobufVarints(p, 2);
        List<BigInteger> status = YkaProtocol.protobufVarints(p, 3);
        return operations.size() == 1 && BigInteger.ONE.equals(operations.get(0))
                && (status.isEmpty() || (status.size() == 1 && status.get(0).signum() == 0))
                && !hasWrongWireType(p, 2, 0) && !hasWrongWireType(p, 3, 0);
    }

    private static boolean hasField(YkaProtocol.ProtobufParseResult p, int number) {
        BigInteger fieldNumber = BigInteger.valueOf(number);
        for(YkaProtocol.ProtobufField field : p.getFields())
            if(fieldNumber.equals(field.getNumber()))
                return true;
        return false;
    }

    private static boolean hasWrongWireType(YkaProtocol.ProtobufParseResult p,
                                            int number, int wireType) {
        BigInteger fieldNumber = BigInteger.valueOf(number);
        for(YkaProtocol.ProtobufField field : p.getFields())
            if(fieldNumber.equals(field.getNumber()) && field.getWireType() != wireType)
                return true;
        return false;
    }

    private static boolean isShot(YkaProtocol.ProtobufParseResult p,
                                  int minimumValueCount) {
        if(!isSuccessfulSnapshot(p))
            return false;
        List<BigInteger> numbers = YkaProtocol.protobufVarints(p, 6);
        List<byte[]> packedValues = YkaProtocol.protobufBytes(p, 6);
        for(YkaProtocol.ProtobufField field : p.getFields()) {
            checkCancelled();
            if(BigInteger.valueOf(6).equals(field.getNumber())
                    && field.getWireType() != 0 && field.getWireType() != 2)
                return false;
        }
        List<BigInteger> values = new ArrayList<>(numbers);
        for(byte[] packed : packedValues) {
            checkCancelled();
            int position = 0;
            while(position < packed.length) {
                checkCancelled();
                try {
                    YkaProtocol.VarintRead value = YkaProtocol.readProtobufVarint(
                            packed, position);
                    values.add(value.getValue());
                    position = value.getNextOffset();
                } catch(CancellationException cancelled) {
                    throw cancelled;
                } catch(RuntimeException error) {
                    return false;
                }
            }
        }
        if (values.size() < minimumValueCount || values.size() % 3 != 0) return false;
        BigInteger maximum = BigInteger.valueOf(0x7FFFFFFFL);
        Set<BigInteger> ids = new LinkedHashSet<>();
        for(int index = 0; index < values.size(); index += 3) {
            checkCancelled();
            if(values.get(index).signum() <= 0
                    || values.get(index).compareTo(maximum) > 0
                    || !ids.add(values.get(index))
                    || values.get(index + 1).signum() < 0
                    || values.get(index + 1).compareTo(maximum) > 0
                    || values.get(index + 2).signum() < 0
                    || values.get(index + 2).compareTo(maximum) > 0)
                return false;
        }
        return true;
    }
    private static YkaProtocol.ProtobufParseResult parse(byte[] d) {
        if(d == null) return null;
        try {
            YkaProtocol.ProtobufParseCache cache = ACTIVE_CACHE.get();
            YkaProtocol.ProtobufParseResult parsed = cache == null
                    ? YkaProtocol.parseProtobuf(d) : cache.parse(d);
            return parsed.isComplete() ? parsed : null;
        } catch(CancellationException cancelled) {
            throw cancelled;
        } catch(RuntimeException error) {
            return null;
        }
    }
    private static Long first(YkaProtocol.ProtobufParseResult p, long f) { List<BigInteger> v = YkaProtocol.protobufVarints(p, f); return v.isEmpty() ? null : v.get(0).longValue(); }
    private static void checkCancelled() {
        if(Thread.currentThread().isInterrupted())
            throw new CancellationException("YKA content resolution cancelled");
    }
    private static List<YkaProtocol.CompactFrame> concat(List<YkaProtocol.CompactFrame> a, List<YkaProtocol.CompactFrame> b) { List<YkaProtocol.CompactFrame> r = new ArrayList<>(a); r.addAll(b); return r; }
    private static List<ResolvedFrame> concatResolved(List<ResolvedFrame> a,
                                                       List<ResolvedFrame> b) {
        List<ResolvedFrame> result = new ArrayList<>(a); result.addAll(b); return result;
    }
    private static List<ResolvedFrame> preferValidatedProfile(List<ResolvedFrame> frames) {
        Map<Long, Integer> latestValidatedOffset = new LinkedHashMap<>();
        Map<Long, Integer> latestFallbackOffset = new LinkedHashMap<>();
        for(ResolvedFrame frame : frames) {
            long semantic = frame.frame.getTypeId();
            if("profile".equals(frame.mode) && hasStrongSemanticValidator(semantic))
                latestValidatedOffset.merge(semantic, frame.frame.getOffset(), Math::max);
            else if("content_fallback".equals(frame.mode))
                latestFallbackOffset.merge(semantic, frame.frame.getOffset(), Math::max);
        }
        List<ResolvedFrame> result = new ArrayList<>();
        for(ResolvedFrame frame : frames) {
            long semantic = frame.frame.getTypeId();
            Integer latest = latestValidatedOffset.get(semantic);
            if("content_fallback".equals(frame.mode) && latest != null)
                continue;
            if("profile_unvalidated".equals(frame.mode)) {
                Integer fallback = latestFallbackOffset.get(semantic);
                if(latest == null && fallback != null && frame.frame.getOffset() < fallback)
                    continue;
                if(latest != null && frame.frame.getOffset() < latest) {
                    result.add(recoveredProfile(frame));
                    continue;
                }
            }
            result.add(frame);
        }
        return result;
    }

    private static ResolvedFrame recoveredProfile(ResolvedFrame frame) {
        String transport = frame.frame.getTransport().replace(
                "profile_unvalidated:", "profile_recovered:");
        return new ResolvedFrame(YkaProtocol.normalizedFrame(frame.frame.getOffset(),
                frame.frame.getTypeId(), frame.frame.getPayload(), transport),
                frame.observedOpcode, frame.outerOpcode, "profile_recovered");
    }
    private static boolean profilePayloadValidated(long semantic, byte[] payload) {
        if(!hasStrongSemanticValidator(semantic))
            return false;
        YkaProtocol.ProtobufParseResult parsed = parse(payload);
        if(parsed == null)
            return false;
        if(semantic == 143L)
            return parsed.getFields().size() == 1 && first(parsed, 2) != null;
        if(semantic == 576L)
            return isWardrobe(parsed, true);
        if(semantic == 737L)
            return isLotterySnapshot(parsed, true);
        // Game 1074 sends field 7 varints alongside field 6 shot triples.
        // A length-delimited field 7 can carry lottery rows instead.
        if(hasWrongWireType(parsed, 7, 0))
            return false;
        int minimumShotValues = hasField(parsed, 7) ? 3 : 0;
        return isShot(parsed, minimumShotValues);
    }

    private static boolean profilePayloadAccepted(long semantic, byte[] payload) {
        return complete(payload);
    }
    private static String profileMode(long semantic, byte[] payload, boolean sea) {
        if(isExplicitErrorResponse(semantic, payload))
            return "profile_ignored_error";
        if(semantic == 737L || semantic == 740L) {
            YkaProtocol.ProtobufParseResult parsed = parse(payload);
            if(parsed != null && isProfileOperation(semantic, parsed))
                return "profile_operation";
            if(sea && semantic == YkaBusiness.LUCKYDRAW_OPERATE_RE
                    && parsed != null && isSeaPartialDraw(parsed))
                return SEA_PARTIAL_DRAW;
        }
        return hasStrongSemanticValidator(semantic)
                && !profilePayloadValidated(semantic, payload)
                ? "profile_unvalidated" : "profile";
    }
    private static boolean isProfileOperation(long semantic,
                                              YkaProtocol.ProtobufParseResult parsed) {
        List<BigInteger> operations = YkaProtocol.protobufVarints(parsed, 2);
        List<BigInteger> status = YkaProtocol.protobufVarints(parsed, 3);
        if(operations.size() != 1 || operations.get(0).signum() <= 0
                || operations.get(0).bitLength() > 31 || BigInteger.ONE.equals(operations.get(0))
                || status.size() > 1 || hasWrongWireType(parsed, 2, 0)
                || hasWrongWireType(parsed, 3, 0))
            return false;
        if(!status.isEmpty() && status.get(0).signum() != 0)
            return false;
        return semantic == 740L || YkaBusiness.completedDrawResults(parsed) != null;
    }

    private static boolean isExplicitErrorResponse(long semantic, byte[] payload) {
        if(semantic != 737L && semantic != 740L)
            return false;
        YkaProtocol.ProtobufParseResult parsed = parse(payload);
        if(parsed == null)
            return false;
        List<BigInteger> opTypes = YkaProtocol.protobufVarints(parsed, 2);
        List<BigInteger> errorCodes = YkaProtocol.protobufVarints(parsed, 3);
        return opTypes.size() == 1 && opTypes.get(0).signum() > 0
                && opTypes.get(0).bitLength() <= 31
                && errorCodes.size() == 1 && errorCodes.get(0).signum() != 0
                && !hasWrongWireType(parsed, 2, 0) && !hasWrongWireType(parsed, 3, 0);
    }
    private static boolean hasStrongSemanticValidator(long semantic) {
        return semantic == 143L || semantic == 576L
                || semantic == 737L || semantic == 740L;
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
