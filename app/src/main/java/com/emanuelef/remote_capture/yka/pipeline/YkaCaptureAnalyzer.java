/*
 * YKAPhone is free software: you can redistribute it and/or modify it under
 * the terms of the GNU General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or any later version.
 */
package com.emanuelef.remote_capture.yka.pipeline;

import com.emanuelef.remote_capture.yka.business.YkaBusiness;
import com.emanuelef.remote_capture.yka.business.YkaContentResolver;
import com.emanuelef.remote_capture.yka.config.YkaConfigBundle;
import com.emanuelef.remote_capture.yka.pcap.PcapCapture;
import com.emanuelef.remote_capture.yka.pcap.PcapNgException;
import com.emanuelef.remote_capture.yka.pcap.PcapNgReader;
import com.emanuelef.remote_capture.yka.pcap.YkaTcpFlow;
import com.emanuelef.remote_capture.yka.pcap.YkaTcpReassembler;
import com.emanuelef.remote_capture.yka.profile.YkaCompatibilityProfile;
import com.emanuelef.remote_capture.yka.protocol.YkaProtocol;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** End-to-end offline analysis of a YKAPhone PCAPNG capture. */
public final class YkaCaptureAnalyzer {
    public static final int MAX_CAPTURE_BYTES = 64 * 1024 * 1024;
    private static final Pattern ACCOUNT_IDENTITY_PATTERN = Pattern.compile(
            "([1-9][0-9]{5,14})\\$([A-Za-z0-9_-]{1,32})@([1-9][0-9]{0,9})");

    private YkaCaptureAnalyzer() {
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
        try {
            YkaCompatibilityProfile profile = compatibilityProfileJson == null
                    ? YkaCompatibilityProfile.builtIn()
                    : YkaCompatibilityProfile.load(compatibilityProfileJson);
            return analyzeInternal(pcapng, poolCatalogJson, compactCatalogJson,
                    profile, null);
        } catch(PcapNgException | RuntimeException error) {
            return instrumentationUnreadable(error, pcapng);
        }
    }

    /** Analyze with one already verified immutable hot-configuration snapshot. */
    public static JsonObject analyze(byte[] pcapng, YkaConfigBundle bundle) {
        try {
            if(bundle == null)
                throw new IllegalArgumentException("verified configuration is missing");
            return analyzeInternal(pcapng, bundle.poolCatalogJson(),
                    bundle.compactCatalogJson(), bundle.compatibilityProfile(), bundle);
        } catch(PcapNgException | RuntimeException error) {
            return instrumentationUnreadable(error, pcapng);
        }
    }

    private static JsonObject analyzeInternal(byte[] pcapng, String poolCatalogJson,
                                              String compactCatalogJson,
                                              YkaCompatibilityProfile profile,
                                              YkaConfigBundle configBundle)
            throws PcapNgException {
        if(pcapng == null || pcapng.length == 0)
            throw new PcapNgException("capture is empty");
        if(pcapng.length > MAX_CAPTURE_BYTES)
            throw new PcapNgException("capture exceeds 64 MiB");

        PcapCapture capture = PcapNgReader.read(pcapng);
        List<YkaTcpFlow> observedFlows = YkaTcpReassembler.reassembleAll(capture);
        ArrayList<YkaTcpFlow> flows = new ArrayList<>();
        ArrayList<YkaProtocol.CompactFrame> serverFrames = new ArrayList<>();
        ArrayList<YkaProtocol.CompactFrame> clientFrames = new ArrayList<>();
        JsonArray flowEvidence = new JsonArray();
        JsonArray decodeErrors = new JsonArray();
        ArrayList<YkaProtocol.DecodedClientStream> decodedClients = new ArrayList<>();
        ArrayList<YkaProtocol.DecodedServerStream> decodedServers = new ArrayList<>();
        ArrayList<Boolean> flowPartial = new ArrayList<>();
        ArrayList<Boolean> flowDecodeFailed = new ArrayList<>();

        for(YkaTcpFlow observed : observedFlows) {
            YkaProtocol.DecodedClientStream client = YkaProtocol.decodeClientStream(
                    stream(observed.connectionIndex, observed.clientToServer));
            YkaProtocol.DecodedServerStream server = YkaProtocol.decodeServerStream(
                    stream(observed.connectionIndex, observed.serverToClient), profile);
            if(!isCandidate(observed, client, server, profile))
                continue;
            int index = flows.size();
            YkaTcpFlow flow = observed;
            flows.add(flow);
            JsonObject evidence = new JsonObject();
            evidence.addProperty("stream_id", flow.connectionIndex);
            evidence.addProperty("connection_index", flow.connectionIndex);
            evidence.addProperty("client_address", flow.clientAddress);
            evidence.addProperty("client_port", flow.clientPort);
            evidence.addProperty("server_address", flow.serverAddress);
            evidence.addProperty("server_port", flow.serverPort);
            boolean knownPort = profile.isKnownServicePort(flow.serverPort);
            evidence.addProperty("known_service_port", knownPort);
            evidence.addProperty("locator", knownPort ? "profile_port" : "protocol_signature");
            evidence.addProperty("client_bytes", flow.clientToServer.length);
            evidence.addProperty("server_bytes", flow.serverToClient.length);
            evidence.addProperty("client_syn_seen", flow.clientSynSeen);
            evidence.addProperty("server_syn_seen", flow.serverSynSeen);
            evidence.addProperty("handshake_complete", flow.handshakeComplete());
            evidence.addProperty("fin_or_reset_seen", flow.finOrResetSeen);
            decodedClients.add(client);
            decodedServers.add(server);
            boolean partial = !flow.handshakeComplete()
                    || client.getPartialFrame() != null || server.getPartialFrame() != null;
            boolean failed = flow.reassemblyError != null
                    || client.getDecodeError() != null || server.getDecodeError() != null;
            flowPartial.add(partial);
            flowDecodeFailed.add(failed);
            evidence.addProperty("client_frames", client.getFrames().size());
            evidence.addProperty("server_frames", server.getFrames().size());
            evidence.addProperty("client_transport", client.getTransportMode());
            evidence.addProperty("server_transport", server.getTransportMode());
            evidence.addProperty("mppc_blocks", server.getMppcBlocks());

            if(flow.reassemblyError != null) {
                addError(decodeErrors, flow.connectionIndex, "tcp", "reassembly_error",
                        flow.reassemblyError);
            }

            if(client.getPartialFrame() != null) {
                addError(decodeErrors, flow.connectionIndex, "client", "partial_frame",
                        "compact frame is incomplete");
            }
            if(server.getPartialFrame() != null) {
                addError(decodeErrors, flow.connectionIndex, "server", "partial_frame",
                        "compact frame is incomplete");
            }
            if(client.getDecodeError() != null) {
                addError(decodeErrors, flow.connectionIndex, "client", "decode_error",
                        client.getDecodeError());
            }
            if(server.getDecodeError() != null) {
                addError(decodeErrors, flow.connectionIndex, "server", "decode_error",
                        server.getDecodeError());
            }
            flowEvidence.add(evidence);
        }

        // A closed, undecodable connection can be an old game login attempt.  Treat it as
        // a recovery boundary and discard all business frames before the last such flow;
        // an open error or an error in the selected suffix remains fatal.
        int selectionStart = 0;
        int lastClosedDecodeError = -1;
        boolean unclosedDecodeError = false;
        for(int index = 0; index < flows.size(); index++) {
            if(!flowDecodeFailed.get(index))
                continue;
            if(flows.get(index).finOrResetSeen)
                lastClosedDecodeError = index;
            else
                unclosedDecodeError = true;
        }
        if(lastClosedDecodeError >= 0)
            selectionStart = lastClosedDecodeError + 1;
        boolean decoderFailed = unclosedDecodeError;
        boolean transportPartial = false;
        boolean selectedEvidence = false;
        for(int index = 0; index < flows.size(); index++) {
            JsonObject evidence = flowEvidence.get(index).getAsJsonObject();
            boolean selected = index >= selectionStart;
            evidence.addProperty("selected_for_analysis", selected);
            if(!selected)
                continue;
            if(flowDecodeFailed.get(index))
                decoderFailed = true;
            if(flowPartial.get(index))
                transportPartial = true;
            YkaProtocol.DecodedClientStream client = decodedClients.get(index);
            YkaProtocol.DecodedServerStream server = decodedServers.get(index);
            clientFrames.addAll(client.getFrames());
            serverFrames.addAll(server.getFrames());
            selectedEvidence |= !client.getFrames().isEmpty() || !server.getFrames().isEmpty();
        }
        if(lastClosedDecodeError >= 0 && !selectedEvidence)
            decoderFailed = true;
        JsonObject selection = new JsonObject();
        selection.addProperty("stream_start_index", selectionStart);
        selection.addProperty("discarded_stream_count", selectionStart);
        selection.addProperty("recovered_after_closed_decode_error", lastClosedDecodeError >= 0);
        selection.addProperty("selected_evidence_present", selectedEvidence);
        selection.addProperty("boundary_rule", "last_closed_decode_error_suffix");

        YkaContentResolver.Result resolved = YkaContentResolver.resolve(serverFrames, clientFrames, profile);
        JsonObject report = YkaBusiness.analyze(resolved.serverFrames, resolved.clientFrames);
        report.addProperty("opcode_resolution", resolved.mode);
        JsonArray observedOpcodes = new JsonArray();
        List<Long> sortedObservedOpcodes = new ArrayList<>(resolved.observedOpcodes);
        Collections.sort(sortedObservedOpcodes);
        for(Long opcode : sortedObservedOpcodes) observedOpcodes.add(opcode);
        report.add("observed_opcodes", observedOpcodes);
        JsonArray ambiguousOpcodes = new JsonArray();
        List<Long> sortedAmbiguousOpcodes =
                new ArrayList<>(resolved.ambiguousObservedOpcodes);
        Collections.sort(sortedAmbiguousOpcodes);
        for(Long opcode : sortedAmbiguousOpcodes) ambiguousOpcodes.add(opcode);
        report.add("ambiguous_observed_opcodes", ambiguousOpcodes);
        JsonArray opcodeMap = new JsonArray();
        for(YkaContentResolver.ResolutionEvidence resolution : resolved.resolutions) {
            JsonObject entry = new JsonObject();
            entry.addProperty("semantic", resolution.semanticOpcode);
            entry.addProperty("outer_opcode", resolution.observedOuterOpcode);
            entry.addProperty("inner_opcode", resolution.observedInnerOpcode);
            entry.addProperty("resolution_mode", resolution.mode);
            opcodeMap.add(entry);
        }
        report.add("observed_opcode_map", opcodeMap);
        JsonObject captureEvidence = captureEvidence(pcapng, capture, observedFlows, flows,
                serverFrames, clientFrames, flowEvidence, decodeErrors);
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
        report.add("capture", captureEvidence);
        JsonObject accountIdentity = accountIdentityEvidence(clientFrames);
        report.add("account_identity", accountIdentity);

        if(flows.isEmpty()) {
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
                YkaCatalogBundle catalogs = configBundle == null
                        ? YkaCatalogBundle.load(poolCatalogJson, compactCatalogJson)
                        : YkaCatalogBundle.load(configBundle);
                if(!profile.catalogBundleId.equals(catalogs.catalogId()))
                    throw new IllegalArgumentException(
                            "compatibility profile catalog bundle does not match loaded catalog");
                catalogs.enrich(report);
                normalizeWardrobeCounts(report);
                catalogLoaded = true;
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
        boolean accountIdentityConsistent = "observed_present".equals(
                stringValue(accountIdentity, "status"));
        boolean opcodeMappingUnambiguous = resolved.ambiguousObservedOpcodes.isEmpty();

        ArrayList<String> blockers = new ArrayList<>();
        if(!transportComplete)
            blockers.add("transport_capture_incomplete");
        if(!wardrobeSnapshotComplete || !wardrobeStatusUsable)
            blockers.add("wardrobe_snapshot_incomplete");
        if(!standardWardrobeComplete)
            blockers.add("standard_wardrobe_incomplete");
        if(!shotComplete)
            blockers.add("shot_src_snapshot_incomplete");
        if(!catalogCompatible)
            blockers.add("catalog_metadata_unavailable_or_incompatible");
        if(!drawEvidenceNonConflicting)
            blockers.add("draw_evidence_conflicted_or_incomplete");
        if(!accountIdentityConsistent)
            blockers.add("account_identity_missing_or_conflicted");
        if(!opcodeMappingUnambiguous)
            blockers.add("opcode_mapping_ambiguous");

        String status = blockers.isEmpty() ? "readable" : "partial";
        addVerdict(report, status, transportComplete, wardrobeSnapshotComplete,
                standardWardrobeComplete, photoComplete, shotComplete, catalogCompatible,
                drawEvidenceNonConflicting, blockers);
        object(object(report, "verdict"), "requirements").addProperty(
                "account_identity_consistent", accountIdentityConsistent);
        object(object(report, "verdict"), "requirements").addProperty(
                "opcode_mapping_unambiguous", opcodeMappingUnambiguous);
        object(object(report, "verdict"), "requirements").addProperty(
                "photo_snapshot_required", false);
        return report;
    }

    /** Produce an auditable error report without turning unreadable input into absence. */
    public static JsonObject instrumentationUnreadable(Throwable error) {
        return instrumentationUnreadable(error, null);
    }

    private static JsonObject instrumentationUnreadable(Throwable error, byte[] captureBytes) {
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
        if(captureBytes != null) {
            JsonObject capture = new JsonObject();
            capture.addProperty("format", "unknown_or_invalid");
            capture.addProperty("size_bytes", captureBytes.length);
            capture.addProperty("sha256", sha256(captureBytes));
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
        report.addProperty("analysis_status", status);
        report.addProperty("export_allowed", "readable".equals(status));
        JsonObject verdict = new JsonObject();
        verdict.addProperty("status", status);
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
        for(String blocker : blockers)
            blockerArray.add(blocker);
        verdict.add("blockers", blockerArray);
        report.add("verdict", verdict);
    }

    private static JsonObject captureEvidence(byte[] pcapng, PcapCapture capture,
                                              List<YkaTcpFlow> observedFlows,
                                              List<YkaTcpFlow> candidateFlows,
                                              List<YkaProtocol.CompactFrame> serverFrames,
                                              List<YkaProtocol.CompactFrame> clientFrames,
                                              JsonArray flowEvidence,
                                              JsonArray decodeErrors) {
        JsonObject evidence = new JsonObject();
        evidence.addProperty("format", "pcapng");
        evidence.addProperty("link_type", "DLT_RAW");
        evidence.addProperty("size_bytes", pcapng.length);
        evidence.addProperty("sha256", sha256(pcapng));
        evidence.addProperty("packet_count", capture.packets.size());
        int legacyPortFlows = 0;
        for(YkaTcpFlow flow : candidateFlows) {
            if(flow.serverPort == YkaProtocol.GAME_SERVICE_PORT)
                legacyPortFlows++;
        }
        evidence.addProperty("observed_tcp_flow_count", observedFlows.size());
        evidence.addProperty("candidate_flow_count", candidateFlows.size());
        evidence.addProperty("target_traffic_observed", !candidateFlows.isEmpty());
        evidence.addProperty("port_9227_flow_count", legacyPortFlows);
        evidence.addProperty("server_frame_count", serverFrames.size());
        evidence.addProperty("client_frame_count", clientFrames.size());
        evidence.add("flows", flowEvidence);
        evidence.add("decode_errors", decodeErrors);
        return evidence;
    }

    private static boolean isCandidate(YkaTcpFlow flow,
                                       YkaProtocol.DecodedClientStream client,
                                       YkaProtocol.DecodedServerStream server,
                                       YkaCompatibilityProfile profile) {
        if(profile.isKnownServicePort(flow.serverPort))
            return true;
        if(!flow.handshakeComplete() || flow.reassemblyError != null)
            return false;
        if(client.getPartialFrame() != null || server.getPartialFrame() != null
                || client.getDecodeError() != null || server.getDecodeError() != null)
            return false;
        if(hasFrame(client.getFrames(), profile.clientAuthenticationTypeIds)
                && hasFrame(server.getFrames(), profile.serverHandshakeTypeIds)) return true;
        YkaContentResolver.Result inferred = YkaContentResolver.resolve(server.getFrames(),
                client.getFrames(), profile);
        return !inferred.serverFrames.isEmpty()
                && hasUniqueClientAuthenticationIdentity(client.getFrames());
    }

    private static boolean hasFrame(List<YkaProtocol.CompactFrame> frames,
                                    Set<Long> typeIds) {
        for(YkaProtocol.CompactFrame frame : frames) {
            if(typeIds.contains(frame.getTypeId()))
                return true;
        }
        return false;
    }

    private static JsonObject accountIdentityEvidence(
            List<YkaProtocol.CompactFrame> clientFrames) {
        Set<String> identities = new LinkedHashSet<>();
        Set<Long> frameTypes = new LinkedHashSet<>();
        List<AccountIdentityObservation> observations = clientAuthenticationIdentities(
                clientFrames);
        for(AccountIdentityObservation observation : observations) {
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
        for(Long frameType : frameTypes)
            authenticationFrameTypes.add(frameType);
        evidence.add("authentication_frame_types", authenticationFrameTypes);
        if(frameTypes.size() == 1)
            evidence.addProperty("authentication_frame_type", frameTypes.iterator().next());
        evidence.addProperty("fingerprint_sha256", sha256(
                canonical.getBytes(StandardCharsets.US_ASCII)));
        return evidence;
    }

    private static boolean hasUniqueClientAuthenticationIdentity(
            List<YkaProtocol.CompactFrame> frames) {
        Set<String> identities = new LinkedHashSet<>();
        for(AccountIdentityObservation observation : clientAuthenticationIdentities(frames))
            identities.add(observation.identity);
        return identities.size() == 1;
    }

    private static List<AccountIdentityObservation> clientAuthenticationIdentities(
            List<YkaProtocol.CompactFrame> frames) {
        List<AccountIdentityObservation> observations = new ArrayList<>();
        for(YkaProtocol.CompactFrame frame : frames) {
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
        return !booleanValue(draw, "snapshot_observed")
                || booleanValue(draw, "snapshot_complete");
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

    private static YkaProtocol.TcpReassembly stream(int id, byte[] payload) {
        return new YkaProtocol.TcpReassembly(id, 0, payload,
                payload.length == 0 ? 0 : 1, 0, 0);
    }

    private static void addError(JsonArray errors, int streamId, String direction,
                                 String kind, String message) {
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

    private static String sha256(byte[] bytes) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(bytes);
            StringBuilder output = new StringBuilder(digest.length * 2);
            for(byte value : digest)
                output.append(String.format(Locale.ROOT, "%02X", value & 0xFF));
            return output.toString();
        } catch(NoSuchAlgorithmException error) {
            throw new IllegalStateException("SHA-256 is unavailable", error);
        }
    }
}
