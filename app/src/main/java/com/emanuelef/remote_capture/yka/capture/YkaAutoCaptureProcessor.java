/*
 * YKAPhone is free software: you can redistribute it and/or modify it under
 * the terms of the GNU General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or any later version.
 */
package com.emanuelef.remote_capture.yka.capture;

import com.emanuelef.remote_capture.yka.config.YkaConfigBundle;
import com.emanuelef.remote_capture.yka.export.YkaExportCodec;
import com.emanuelef.remote_capture.yka.importer.YkaWechatImport;
import com.emanuelef.remote_capture.yka.pipeline.YkaCaptureAnalyzer;
import com.google.gson.JsonObject;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.ExecutorService;

/** Pure pipeline used by the live-capture controller and JVM tests. */
public final class YkaAutoCaptureProcessor {
    public static final String SOURCE_BUILT_IN = "built_in";
    public static final String SOURCE_CONFIGURATION = "configuration";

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
        return finish(report, poolCatalogJson, compatibilityProfileJson, "", 0);
    }

    public static Result process(byte[] pcapng, YkaConfigBundle bundle) {
        if(bundle == null)
            throw new IllegalArgumentException("verified configuration is missing");
        JsonObject report = YkaCaptureAnalyzer.analyze(pcapng, bundle);
        return finish(report, bundle.poolCatalogJson(),
                bundle.compatibilityProfilesJson(), bundle.configId(),
                bundle.configVersion());
    }

    private static Result finish(JsonObject report, String poolCatalogJson,
                                 String compatibilityProfileJson,
                                 String configId, long configVersion) {
        if(!report.has("export_allowed")
                || !report.get("export_allowed").getAsBoolean())
            return null;

        YkaWechatImport.ImportResult imported =
                YkaWechatImport.generateImportCodeFromReport(report, poolCatalogJson);
        String canonical = YkaExportCodec.canonicalizeJsonText(imported.code, false);
        YkaWechatImport.validateImportCode(canonical);
        String j1 = YkaExportCodec.encodeJ1(canonical);
        if(!canonical.equals(YkaExportCodec.decodeJ1(j1)))
            throw new IllegalStateException("automatic J1 self-check failed");
        JsonObject identity = report.has("account_identity")
                && report.get("account_identity").isJsonObject()
                ? report.getAsJsonObject("account_identity") : null;
        if(identity == null || !"observed_present".equals(string(identity, "status"))
                || !"framed_client_authentication".equals(
                        string(identity, "evidence_strength")))
            throw new IllegalStateException("automatic export has no account identity");
        String accountId = string(identity, "account_id");
        String accountFingerprint = string(identity, "fingerprint_sha256");
        if(accountId == null || !accountId.matches("[1-9][0-9]{5,14}")
                || accountFingerprint == null
                || !accountFingerprint.matches("[0-9A-F]{64}"))
            throw new IllegalStateException("automatic export account identity is invalid");
        String canonicalSha256 = YkaExportCodec.sha256Utf8(canonical);
        String j1Sha256 = YkaExportCodec.sha256Utf8(j1);
        return new Result(report, canonical, j1, imported.warnings,
                accountId, accountFingerprint, canonicalSha256, j1Sha256,
                accountBindingSha256(accountFingerprint, canonicalSha256, j1Sha256),
                isBlank(compatibilityProfileJson)
                        ? SOURCE_BUILT_IN : SOURCE_CONFIGURATION,
                configId, configVersion);
    }

    public static Result processFastest(byte[] pcapng, String poolCatalogJson,
                                        String compactCatalogJson,
                                        String compatibilityProfileJson,
                                        ExecutorService candidateExecutor) {
        if(isBlank(compatibilityProfileJson))
            return process(pcapng, poolCatalogJson, compactCatalogJson, null);

        return YkaFirstSuccessRace.firstNonNull(candidateExecutor,
                () -> process(pcapng, poolCatalogJson, compactCatalogJson,
                        compatibilityProfileJson),
                () -> process(pcapng, poolCatalogJson, compactCatalogJson, null));
    }

    public static Result processFastest(byte[] pcapng, YkaConfigBundle bundle,
                                        ExecutorService candidateExecutor) {
        if(bundle == null)
            throw new IllegalArgumentException("verified configuration is missing");

        // Keep the verified configuration as the preferred candidate, but race it
        // with the content-only path so a broken profile can still produce a
        // conservative content_fallback report.
        return YkaFirstSuccessRace.firstNonNull(candidateExecutor,
                () -> process(pcapng, bundle),
                () -> process(pcapng, bundle.poolCatalogJson(),
                        bundle.compactCatalogJson(), null));
    }

    public static String accountBindingSha256(String accountFingerprintSha256,
                                              String canonicalSha256,
                                              String j1Sha256) {
        return YkaExportCodec.sha256Utf8("YKA-ACCOUNT-BINDING-V1\n"
                + accountFingerprintSha256 + "\n" + canonicalSha256 + "\n" + j1Sha256);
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

    public static final class Result {
        public final JsonObject report;
        public final String canonicalJson;
        public final String j1;
        public final List<String> warnings;
        public final String accountId;
        public final String accountFingerprintSha256;
        public final String canonicalSha256;
        public final String j1Sha256;
        public final String accountBindingSha256;
        public final String analysisSource;
        public final String configId;
        public final long configVersion;

        private Result(JsonObject report, String canonicalJson, String j1,
                       List<String> warnings, String accountId,
                       String accountFingerprintSha256, String canonicalSha256,
                       String j1Sha256, String accountBindingSha256,
                       String analysisSource, String configId,
                       long configVersion) {
            this.report = report;
            this.canonicalJson = canonicalJson;
            this.j1 = j1;
            this.warnings = Collections.unmodifiableList(new ArrayList<>(warnings));
            this.accountId = accountId;
            this.accountFingerprintSha256 = accountFingerprintSha256;
            this.canonicalSha256 = canonicalSha256;
            this.j1Sha256 = j1Sha256;
            this.accountBindingSha256 = accountBindingSha256;
            this.analysisSource = analysisSource;
            this.configId = configId == null ? "" : configId;
            this.configVersion = configVersion;
        }
    }
}
