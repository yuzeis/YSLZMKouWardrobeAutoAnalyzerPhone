/*
 * YKAPhone is free software: you can redistribute it and/or modify it under
 * the terms of the GNU General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or any later version.
 */
package com.emanuelef.remote_capture.yka.capture;

import com.emanuelef.remote_capture.yka.config.YkaConfigBundle;
import com.emanuelef.remote_capture.yka.config.YkaConfigDictionaryPairStore;
import com.emanuelef.remote_capture.yka.config.YkaC1Dictionary;
import com.emanuelef.remote_capture.yka.export.YkaCompactCodec;
import com.emanuelef.remote_capture.yka.export.YkaExportCodec;
import com.emanuelef.remote_capture.yka.importer.YkaWechatImport;
import com.emanuelef.remote_capture.yka.pcap.PcapNgException;
import com.emanuelef.remote_capture.yka.pipeline.YkaCaptureAnalyzer;
import com.emanuelef.remote_capture.yka.pipeline.YkaCompatibilityMode;
import com.emanuelef.remote_capture.yka.profile.YkaCompatibilityProfile;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CancellationException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.atomic.AtomicReference;

/** Pure pipeline used by the live-capture controller and JVM tests. */
public final class YkaAutoCaptureProcessor {
    public static final String SOURCE_BUILT_IN = "built_in";
    public static final String SOURCE_CONFIGURATION = "configuration";
    public static final String BINDING_FRAMED_ACCOUNT = "framed_account_identity";
    public static final String BINDING_WARDROBE_ONLY = "wardrobe_payload_only";

    private YkaAutoCaptureProcessor() {
    }

    public static Result process(byte[] pcapng, String poolCatalogJson,
                                 String compactCatalogJson) {
        return process(pcapng, poolCatalogJson, compactCatalogJson, null);
    }

    public static Result process(byte[] pcapng, String poolCatalogJson,
                                 String compactCatalogJson,
                                 String compatibilityProfileJson) {
        JsonObject report = YkaCaptureAnalyzer.analyze(pcapng, poolCatalogJson,
                compactCatalogJson, compatibilityProfileJson);
        String source = isBlank(compatibilityProfileJson)
                ? SOURCE_BUILT_IN : SOURCE_CONFIGURATION;
        YkaCompactCodec.Catalog catalog = isBlank(compactCatalogJson) ? null
                : YkaCompactCodec.loadCatalog(compactCatalogJson, null);
        return finish(report, poolCatalogJson, "", 0,
                "", "", 0, "", source, source, catalog);
    }

    public static Result process(byte[] pcapng, YkaConfigBundle bundle) {
        return process(pcapng, pcapng == null ? 0 : pcapng.length,
                bundle, null);
    }

    private static Result process(byte[] pcapng, int captureLength,
                                  YkaConfigBundle bundle,
                                  String captureSha256) {
        if(bundle == null)
            throw new IllegalArgumentException("verified configuration is missing");
        JsonObject report = YkaCaptureAnalyzer.analyze(
                pcapng, captureLength, bundle, captureSha256);
        return finish(report, bundle.poolCatalogJson(), bundle.configId(),
                bundle.configVersion(), bundle.signedPayloadSha256(), "", 0, "",
                SOURCE_CONFIGURATION, SOURCE_CONFIGURATION,
                catalog(bundle));
    }

    public static Result process(byte[] pcapng,
                                 YkaConfigDictionaryPairStore.Snapshot pair) {
        return process(pcapng, pcapng == null ? 0 : pcapng.length,
                pair, null);
    }

    private static Result process(byte[] pcapng, int captureLength,
                                  YkaConfigDictionaryPairStore.Snapshot pair,
                                  String captureSha256) {
        if(pair == null) throw new IllegalArgumentException("verified pair is missing");
        YkaConfigBundle bundle = pair.config();
        JsonObject report = YkaCaptureAnalyzer.analyze(
                pcapng, captureLength, bundle, captureSha256);
        YkaC1Dictionary dictionary = pair.dictionary();
        return finish(report, bundle.poolCatalogJson(), bundle.configId(),
                bundle.configVersion(), bundle.signedPayloadSha256(),
                dictionary.dictionaryId(), dictionary.dictionaryVersion(),
                dictionary.payloadSha(), SOURCE_CONFIGURATION,
                SOURCE_CONFIGURATION, pair.catalog(), dictionary.exportFormatVersion(), true, null);
    }

    private static Result finish(JsonObject report, String poolCatalogJson,
                                 String configId, long configVersion,
                                 String configPayloadSha, String dictionaryId,
                                 long dictionaryVersion, String dictionaryPayloadSha,
                                 String assetProvenance, String analysisSource,
                                 YkaCompactCodec.Catalog catalog) {
        return finish(report, poolCatalogJson, configId, configVersion,
                configPayloadSha, dictionaryId, dictionaryVersion,
                dictionaryPayloadSha, assetProvenance, analysisSource, catalog,
                YkaCompactCodec.FORMAT_VERSION, true, null);
    }

    private static Result finish(JsonObject report, String poolCatalogJson,
                                 String configId, long configVersion,
                                 String configPayloadSha, String dictionaryId,
                                 long dictionaryVersion, String dictionaryPayloadSha,
                                 String assetProvenance, String analysisSource,
                                 YkaCompactCodec.Catalog catalog,
                                 int formatVersion, boolean compatibilityMode,
                                 AtomicReference<String> configuredRejection) {
        checkCancelled();
        if(compatibilityMode)
            report = YkaCompatibilityMode.apply(report, true);
        if(!report.has("export_allowed")
                || !report.get("export_allowed").getAsBoolean()) {
            AccountIdentityFailure identityFailure = identityFailure(report);
            if(identityFailure != null)
                throw identityFailure;
            if(configuredRejection != null)
                configuredRejection.set(configuredRejectionReason(report));
            return null;
        }

        checkCancelled();
        YkaWechatImport.ImportResult imported = compatibilityMode
                ? YkaWechatImport.generateImportCodeFromProjectedCompatibilityReport(
                        report, poolCatalogJson)
                : YkaWechatImport.generateImportCodeFromReport(report, poolCatalogJson);
        checkCancelled();
        String canonical = YkaExportCodec.canonicalizeJsonText(imported.code, false);
        checkCancelled();
        JsonArray rows = YkaWechatImport.parseImportRows(canonical);
        checkCancelled();
        String c2Base64 = "";
        int c2FormatVersion = 0;
        if(catalog != null) {
            try {
                // Projection belongs inside the fallback: a catalog that cannot represent
                // this JSON must leave the JSON result intact (C2 is optional).
                YkaCompactCodec.Projection projected = YkaCompactCodec.projectRows(rows, catalog);
                byte[] wire = projected.encode(formatVersion);
                checkCancelled();
                if(!projected.canonicalJson().equals(YkaCompactCodec.decode(wire, catalog)))
                    throw new IllegalStateException("automatic C2 self-check failed");
                c2Base64 = YkaExportCodec.encodeBase64(wire);
                if(!Arrays.equals(wire, YkaExportCodec.decodeBase64(c2Base64)))
                    throw new IllegalStateException("automatic C2 Base64 self-check failed");
                c2FormatVersion = wire[0] & 0xff;
            } catch(CancellationException cancelled) {
                throw cancelled;
            } catch(RuntimeException compactFailure) {
                imported.warnings.add("C2 导入码生成失败；已保留可用的原始 JSON："
                        + safeMessage(compactFailure));
                c2Base64 = "";
            }
        }
        checkCancelled();
        JsonObject identity = report.has("account_identity")
                && report.get("account_identity").isJsonObject()
                ? report.getAsJsonObject("account_identity") : null;
        String identityStatus = identity == null ? null : string(identity, "status");
        boolean framedIdentity = "observed_present".equals(identityStatus)
                && "framed_client_authentication".equals(
                        string(identity, "evidence_strength"));
        boolean wardrobeOnly = "observed_absent".equals(identityStatus);
        if(!framedIdentity && !wardrobeOnly)
            throw new IllegalStateException("automatic export account identity is invalid");
        String accountId = framedIdentity ? string(identity, "account_id") : "";
        String accountFingerprint = framedIdentity ? string(identity, "fingerprint_sha256") : "";
        if(framedIdentity && (accountId == null || !accountId.matches("[1-9][0-9]{5,14}")
                || accountFingerprint == null
                || !accountFingerprint.matches("[0-9A-F]{64}")))
            throw new IllegalStateException("automatic export account identity is invalid");
        if(wardrobeOnly && (identity == null || !isUnboundIdentity(identity)))
            throw new IllegalStateException("automatic export unbound identity is invalid");
        checkCancelled();
        String canonicalSha256 = YkaExportCodec.sha256Utf8(canonical);
        String c2Base64Sha256 = c2Base64.isEmpty() ? ""
                : YkaExportCodec.sha256Utf8(c2Base64);
        checkCancelled();
        String parserMode = string(report, "opcode_resolution");
        if(isBlank(parserMode))
            parserMode = "unknown";
        if(!SOURCE_BUILT_IN.equals(assetProvenance)
                && !SOURCE_CONFIGURATION.equals(assetProvenance))
            throw new IllegalArgumentException("invalid analysis asset provenance");
        if(!SOURCE_BUILT_IN.equals(analysisSource)
                && !SOURCE_CONFIGURATION.equals(analysisSource))
            throw new IllegalArgumentException("invalid analysis source");
        report.addProperty("parser_mode", parserMode);
        report.addProperty("asset_provenance", assetProvenance);
        report.addProperty("analysis_source", analysisSource);
        report.addProperty("c2_format_version", c2FormatVersion);
        String bindingMode = framedIdentity ? BINDING_FRAMED_ACCOUNT : BINDING_WARDROBE_ONLY;
        String binding = framedIdentity
                ? accountBindingSha256(accountFingerprint, canonicalSha256,
                        c2Base64Sha256)
                : wardrobeBindingSha256(canonicalSha256, c2Base64Sha256);
        if(wardrobeOnly)
            imported.warnings.add("未捕获登录身份帧；已按同一连接内的完整衣柜数据导出，账号显示为未绑定。");
        report.addProperty("account_binding_mode", bindingMode);
        return new Result(report, canonical, c2Base64, imported.warnings,
                accountId, accountFingerprint, canonicalSha256, c2Base64Sha256,
                binding,
                parserMode, assetProvenance, analysisSource,
                configId, configVersion, configPayloadSha, dictionaryId,
                dictionaryVersion, dictionaryPayloadSha, c2FormatVersion,
                catalog == null ? 0 : catalog.catalogIdValue(),
                catalog == null ? "" : catalog.contentSha256());
    }

    private static void checkCancelled() {
        if(Thread.currentThread().isInterrupted())
            throw new CancellationException("automatic export cancelled");
    }

    private static AccountIdentityFailure identityFailure(JsonObject report) {
        if(report == null || !report.has("verdict")
                || !report.get("verdict").isJsonObject())
            return null;
        JsonObject verdict = report.getAsJsonObject("verdict");
        if(!verdict.has("blockers") || !verdict.get("blockers").isJsonArray())
            return null;
        String status = report.has("account_identity")
                && report.get("account_identity").isJsonObject()
                ? string(report.getAsJsonObject("account_identity"), "status") : null;
        boolean missing = "observed_absent".equals(status);
        boolean conflict = "conflict".equals(status);
        boolean hasIdentityBlocker = false;
        for(com.google.gson.JsonElement blocker : verdict.getAsJsonArray("blockers")) {
            if(!blocker.isJsonPrimitive())
                continue;
            String value = blocker.getAsString();
            if("account_identity_missing".equals(value)
                    || "account_identity_missing_or_conflicted".equals(value)) {
                hasIdentityBlocker = true;
                missing = true;
            } else if("account_identity_conflicted".equals(value)) {
                hasIdentityBlocker = true;
                conflict = true;
            }
        }
        if(!hasIdentityBlocker)
            return null;
        // A conflict vetoes export even when another part of the capture is incomplete.
        if(conflict)
            return new AccountIdentityFailure(false);
        // Missing identity remains a dedicated state only for otherwise complete evidence.
        int blockerCount = verdict.getAsJsonArray("blockers").size();
        if(blockerCount != 1)
            return null;
        return missing ? new AccountIdentityFailure(true) : null;
    }

    static boolean isAccountIdentityMissing(Throwable failure) {
        return failure instanceof AccountIdentityFailure
                && ((AccountIdentityFailure)failure).missing;
    }

    static boolean isAccountIdentityConflicted(Throwable failure) {
        return failure instanceof AccountIdentityFailure
                && !((AccountIdentityFailure)failure).missing;
    }

    static final class AccountIdentityFailure extends IllegalStateException {
        final boolean missing;

        AccountIdentityFailure(boolean missing) {
            super(missing ? "account identity frame is missing"
                    : "account identity frames conflict");
            this.missing = missing;
        }
    }

    public static Result processFastest(byte[] pcapng, String poolCatalogJson,
                                        String compactCatalogJson,
                                        String compatibilityProfileJson,
                                        ExecutorService candidateExecutor) {
        if(isBlank(compatibilityProfileJson))
            return process(pcapng, poolCatalogJson, compactCatalogJson, null);

        String captureSha256 = YkaCaptureAnalyzer.captureSha256(pcapng);
        Set<Integer> servicePorts = new LinkedHashSet<>(
                YkaCompatibilityProfile.builtIn().servicePorts);
        YkaCompatibilityProfile parsedProfile = null;
        try {
            parsedProfile = YkaCompatibilityProfile.load(compatibilityProfileJson);
            servicePorts.addAll(parsedProfile.servicePorts);
        } catch(RuntimeException ignoredInvalidPreferredProfile) {
            // The configured candidate remains fail-closed while the built-in candidate runs.
        }
        YkaCaptureAnalyzer.PreparedCapture prepared;
        try {
            prepared = YkaCaptureAnalyzer.prepare(pcapng, pcapng.length,
                    servicePorts, captureSha256);
        } catch(PcapNgException | RuntimeException unreadableCapture) {
            return null;
        }
        YkaCompactCodec.Catalog catalog = YkaCompactCodec.loadCatalog(
                compactCatalogJson, null);
        return YkaFirstSuccessRace.firstNonNull(candidateExecutor,
                () -> finish(YkaCaptureAnalyzer.analyze(prepared, poolCatalogJson,
                                compactCatalogJson, compatibilityProfileJson),
                        poolCatalogJson, "", 0,
                        "", "", 0, "", SOURCE_CONFIGURATION,
                        SOURCE_CONFIGURATION, catalog),
                () -> finish(YkaCaptureAnalyzer.analyze(prepared, poolCatalogJson,
                                compactCatalogJson, null),
                        poolCatalogJson, "", 0,
                        "", "", 0, "", SOURCE_CONFIGURATION,
                        SOURCE_BUILT_IN, catalog), requiresConfiguredIdentity(parsedProfile));
    }

    public static Result processFastest(byte[] pcapng, YkaConfigBundle bundle,
                                        ExecutorService candidateExecutor) {
        if(bundle == null)
            throw new IllegalArgumentException("verified configuration is missing");

        // Keep the verified configuration as the preferred candidate, but race it
        // with the content-only path so a broken profile can still produce a
        // conservative content_fallback report.
        YkaCaptureAnalyzer.PreparedCapture prepared;
        try {
            prepared = prepareCapture(pcapng, pcapng == null ? 0 : pcapng.length,
                    bundle);
        } catch(PcapNgException | RuntimeException unreadableCapture) {
            return null;
        }
        YkaCompactCodec.Catalog catalog = catalog(bundle);
        return YkaFirstSuccessRace.firstNonNull(candidateExecutor,
                () -> finish(YkaCaptureAnalyzer.analyze(prepared, bundle),
                        bundle.poolCatalogJson(), bundle.configId(),
                        bundle.configVersion(), bundle.signedPayloadSha256(),
                        "", 0, "", SOURCE_CONFIGURATION,
                        SOURCE_CONFIGURATION, catalog),
                () -> finish(YkaCaptureAnalyzer.analyze(prepared,
                                bundle.poolCatalogJson(),
                                bundle.compactCatalogJson(), null),
                        bundle.poolCatalogJson(),
                        bundle.configId(), bundle.configVersion(), bundle.signedPayloadSha256(),
                        "", 0, "", SOURCE_CONFIGURATION,
                        SOURCE_BUILT_IN, catalog),
                requiresConfiguredIdentity(bundle.compatibilityProfile()));
    }

    public static Result processFastest(byte[] pcapng,
                                        YkaConfigDictionaryPairStore.Snapshot pair,
                                        ExecutorService candidateExecutor) {
        return processFastest(pcapng, pcapng == null ? 0 : pcapng.length,
                pair, candidateExecutor);
    }

    static Result processFastest(byte[] pcapng, int captureLength,
                                 YkaConfigDictionaryPairStore.Snapshot pair,
                                 ExecutorService candidateExecutor) {
        if(pair == null) throw new IllegalArgumentException("verified pair is missing");
        YkaCaptureAnalyzer.PreparedCapture prepared;
        try {
            prepared = prepareCapture(pcapng, captureLength, pair);
        } catch(PcapNgException | RuntimeException unreadableCapture) {
            return null;
        }
        return processFastest(prepared, pair, candidateExecutor);
    }

    static YkaCaptureAnalyzer.PreparedCapture prepareCapture(
            byte[] pcapng, int captureLength,
            YkaConfigDictionaryPairStore.Snapshot pair) throws PcapNgException {
        if(pair == null)
            throw new IllegalArgumentException("verified pair is missing");
        return prepareCapture(pcapng, captureLength, pair.config(), null, false);
    }

    /**
     * @param captureSha256 upper-case SHA-256 of the first {@code captureLength} bytes
     *                      when the caller already has it, otherwise {@code null}
     * @param seaTarget     whether this live capture admits only the SEA package
     */
    static YkaCaptureAnalyzer.PreparedCapture prepareCapture(
            byte[] pcapng, int captureLength,
            YkaConfigDictionaryPairStore.Snapshot pair, String captureSha256,
            boolean seaTarget)
            throws PcapNgException {
        if(pair == null)
            throw new IllegalArgumentException("verified pair is missing");
        return prepareCapture(pcapng, captureLength, pair.config(), captureSha256, seaTarget);
    }

    private static YkaCaptureAnalyzer.PreparedCapture prepareCapture(
            byte[] pcapng, int captureLength, YkaConfigBundle bundle)
            throws PcapNgException {
        return prepareCapture(pcapng, captureLength, bundle, null, false);
    }

    private static YkaCaptureAnalyzer.PreparedCapture prepareCapture(
            byte[] pcapng, int captureLength, YkaConfigBundle bundle,
            String precomputedSha256, boolean seaTarget)
            throws PcapNgException {
        Set<Integer> servicePorts = new LinkedHashSet<>(
                YkaCompatibilityProfile.builtIn().servicePorts);
        if(bundle != null && bundle.compatibilityProfile() != null)
            servicePorts.addAll(bundle.compatibilityProfile().servicePorts);
        String captureSha256 = precomputedSha256 != null ? precomputedSha256
                : YkaCaptureAnalyzer.captureSha256(pcapng, captureLength);
        return YkaCaptureAnalyzer.prepare(pcapng, captureLength,
                servicePorts, captureSha256, seaTarget);
    }

    static Result processFastest(YkaCaptureAnalyzer.PreparedCapture prepared,
                                 YkaConfigDictionaryPairStore.Snapshot pair,
                                 ExecutorService candidateExecutor) {
        return processFastest(prepared, pair, candidateExecutor, true, null);
    }

    static Result processFastest(YkaCaptureAnalyzer.PreparedCapture prepared,
                                 YkaConfigDictionaryPairStore.Snapshot pair,
                                 ExecutorService candidateExecutor,
                                 boolean compatibilityMode,
                                 AtomicReference<String> configuredRejection) {
        if(prepared == null)
            throw new IllegalArgumentException("prepared capture is missing");
        if(pair == null)
            throw new IllegalArgumentException("verified pair is missing");
        return YkaFirstSuccessRace.firstNonNull(candidateExecutor,
                () -> finish(YkaCaptureAnalyzer.analyze(prepared, pair.config()),
                        pair.config().poolCatalogJson(), pair.config().configId(),
                        pair.config().configVersion(),
                        pair.config().signedPayloadSha256(),
                        pair.dictionary().dictionaryId(),
                        pair.dictionary().dictionaryVersion(),
                        pair.dictionary().payloadSha(), SOURCE_CONFIGURATION,
                        SOURCE_CONFIGURATION, pair.catalog(),
                        pair.dictionary().exportFormatVersion(), compatibilityMode,
                        configuredRejection),
                () -> finish(YkaCaptureAnalyzer.analyzeWithBuiltInProfile(prepared,
                                pair.config()),
                        pair.config().poolCatalogJson(), pair.config().configId(),
                        pair.config().configVersion(), pair.config().signedPayloadSha256(),
                        pair.dictionary().dictionaryId(), pair.dictionary().dictionaryVersion(),
                        pair.dictionary().payloadSha(), SOURCE_CONFIGURATION,
                        SOURCE_BUILT_IN, pair.catalog(),
                        pair.dictionary().exportFormatVersion(), compatibilityMode, null),
                requiresConfiguredIdentity(pair.config().compatibilityProfile()));
    }

    private static boolean requiresConfiguredIdentity(YkaCompatibilityProfile profile) {
        if(profile == null)
            return false;
        YkaCompatibilityProfile builtIn = YkaCompatibilityProfile.builtIn();
        return !profile.servicePorts.equals(builtIn.servicePorts)
                || !profile.clientAuthenticationTypeIds.equals(builtIn.clientAuthenticationTypeIds)
                || !profile.serverHandshakeTypeIds.equals(builtIn.serverHandshakeTypeIds);
    }

    /** Classify a rejected configured candidate without retaining report contents. */
    static String configuredRejectionReason(JsonObject report) {
        String status = string(report, "analysis_status");
        if("not_triggered".equals(status))
            return "configured_target_not_observed";
        if("unreadable".equals(status))
            return "configured_protocol_unreadable";
        if("instrumentation_unreadable".equals(status))
            return "configured_analysis_unreadable";
        if(report.has("verdict") && report.get("verdict").isJsonObject()) {
            JsonElement blockers = report.getAsJsonObject("verdict").get("blockers");
            if(blockers != null && blockers.isJsonArray()) {
                for(JsonElement blocker : blockers.getAsJsonArray()) {
                    if(!blocker.isJsonPrimitive())
                        continue;
                    switch(blocker.getAsString()) {
                        case "opcode_mapping_ambiguous":
                            return "configured_mapping_ambiguous";
                        case "opcode_mapping_unvalidated":
                            return "configured_mapping_unvalidated";
                        case "catalog_metadata_unavailable_or_incompatible":
                            return "configured_catalog_unavailable";
                    }
                }
            }
        }
        return YkaCompatibilityMode.hasWardrobeEvidence(report)
                ? "configured_wardrobe_export_blocked" : "configured_wardrobe_unobserved";
    }

    public static String accountBindingSha256(String accountFingerprintSha256,
                                              String canonicalSha256,
                                              String c2Base64Sha256) {
        return YkaExportCodec.sha256Utf8("YKA-ACCOUNT-BINDING-V1\n"
                + accountFingerprintSha256 + "\n" + canonicalSha256 + "\n"
                + c2Base64Sha256);
    }

    public static String wardrobeBindingSha256(String canonicalSha256,
                                               String c2Base64Sha256) {
        return YkaExportCodec.sha256Utf8("YKA-WARDROBE-EXPORT-BINDING-V1\n"
                + canonicalSha256 + "\n" + c2Base64Sha256);
    }

    private static boolean isUnboundIdentity(JsonObject identity) {
        if(identity.has("account_id") || identity.has("fingerprint_sha256")
                || identity.has("authentication_frame_types")
                || identity.has("authentication_frame_type")
                || identity.has("evidence_strength") || identity.has("channel")
                || identity.has("server_id"))
            return false;
        return "observed_absent".equals(string(identity, "status"))
                && "0".equals(string(identity, "observation_count"))
                && "0".equals(string(identity, "unique_identity_count"));
    }

    public static String clipboardPayload(Result result) {
        if(result == null || result.canonicalJson == null)
            throw new IllegalArgumentException("automatic export result is missing");
        return result.canonicalJson;
    }

    private static String string(JsonObject object, String key) {
        return object.has(key) && object.get(key).isJsonPrimitive()
                ? object.get(key).getAsString() : null;
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }

    private static YkaCompactCodec.Catalog catalog(YkaConfigBundle bundle) {
        return bundle.compactCatalog();
    }

    private static String safeMessage(Throwable error) {
        String message = error.getMessage();
        return message == null || message.isBlank()
                ? error.getClass().getSimpleName() : message;
    }

    public static final class Result {
        public final JsonObject report;
        public final String canonicalJson;
        public final String c2Base64;
        public final List<String> warnings;
        public final String accountId;
        public final String accountFingerprintSha256;
        public final String canonicalSha256;
        public final String c2Base64Sha256;
        public final String accountBindingSha256;
        public final String accountBindingMode;
        public final String parserMode;
        public final String assetProvenance;
        /** Candidate implementation that won the configured-vs-built-in race. */
        public final String analysisSource;
        public final String configId;
        public final long configVersion;
        public final String configPayloadSha256;
        public final String dictionaryId;
        public final long dictionaryVersion;
        public final String dictionaryPayloadSha256;
        public final int c2FormatVersion;
        public final int catalogId;
        public final String catalogContentSha256;

        private Result(JsonObject report, String canonicalJson, String c2Base64,
                       List<String> warnings, String accountId,
                       String accountFingerprintSha256, String canonicalSha256,
                       String c2Base64Sha256, String accountBindingSha256,
                       String parserMode, String assetProvenance,
                       String analysisSource, String configId,
                       long configVersion, String configPayloadSha256,
                       String dictionaryId, long dictionaryVersion,
                       String dictionaryPayloadSha256, int c2FormatVersion, int catalogId,
                       String catalogContentSha256) {
            this.report = report;
            this.canonicalJson = canonicalJson;
            this.c2Base64 = c2Base64;
            this.warnings = Collections.unmodifiableList(new ArrayList<>(warnings));
            this.accountId = accountId;
            this.accountFingerprintSha256 = accountFingerprintSha256;
            this.canonicalSha256 = canonicalSha256;
            this.c2Base64Sha256 = c2Base64Sha256;
            this.accountBindingSha256 = accountBindingSha256;
            this.accountBindingMode = accountId == null || accountId.isEmpty()
                    ? BINDING_WARDROBE_ONLY : BINDING_FRAMED_ACCOUNT;
            this.parserMode = parserMode;
            this.assetProvenance = assetProvenance;
            this.analysisSource = analysisSource;
            this.configId = configId == null ? "" : configId;
            this.configVersion = configVersion;
            this.configPayloadSha256 = configPayloadSha256 == null ? "" : configPayloadSha256;
            this.dictionaryId = dictionaryId == null ? "" : dictionaryId;
            this.dictionaryVersion = dictionaryVersion;
            this.dictionaryPayloadSha256 = dictionaryPayloadSha256 == null ? "" : dictionaryPayloadSha256;
            this.c2FormatVersion = c2FormatVersion;
            this.catalogId = catalogId;
            this.catalogContentSha256 = catalogContentSha256 == null
                    ? "" : catalogContentSha256;
        }
    }
}
