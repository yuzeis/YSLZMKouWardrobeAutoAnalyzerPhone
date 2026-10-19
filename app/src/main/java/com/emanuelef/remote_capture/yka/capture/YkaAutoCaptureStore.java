/*
 * YKAPhone is free software: you can redistribute it and/or modify it under
 * the terms of the GNU General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or any later version.
 */
package com.emanuelef.remote_capture.yka.capture;

import android.content.Context;
import android.content.SharedPreferences;

import androidx.preference.PreferenceManager;

import com.emanuelef.remote_capture.yka.config.YkaConfigDictionaryPairStore;
import com.emanuelef.remote_capture.yka.export.YkaCompactCodec;
import com.emanuelef.remote_capture.yka.export.YkaExportCodec;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.io.ByteArrayOutputStream;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/** Small persistent handoff between the foreground service and MainActivity. */
public final class YkaAutoCaptureStore {
    private static final String PREF_PENDING = "yka_auto_capture_pending";
    private static final String PREF_SUPPRESS_PCAP_DIALOG =
            "yka_auto_capture_suppress_pcap_dialog";
    private static final String PREF_CAPTURE_NAME = "yka_auto_capture_name";
    private static final String PREF_COMPLETED_AT = "yka_auto_capture_completed_at";
    private static final String FILE_CANONICAL = "yka-auto-import.json";
    private static final String FILE_C2_BASE64 = "yka-auto-c2-base64.txt";
    private static final String FILE_REPORT = "yka-auto-report.json";
    private static final String FILE_WARNINGS = "yka-auto-warnings.json";
    private static final String FILE_METADATA = "yka-auto-metadata.json";

    private YkaAutoCaptureStore() {
    }

    public static void saveArtifacts(Context context,
                                     YkaAutoCaptureProcessor.Result result)
            throws IOException {
        write(context, FILE_CANONICAL, result.canonicalJson);
        write(context, FILE_C2_BASE64, result.c2Base64);
        write(context, FILE_REPORT, result.report.toString());
        write(context, FILE_WARNINGS, encodeWarnings(result.warnings));
        JsonObject metadata = new JsonObject();
        metadata.addProperty("schema_version", 4);
        metadata.addProperty("account_id", result.accountId);
        metadata.addProperty("canonical_json_sha256", result.canonicalSha256);
        metadata.addProperty("c2_base64_sha256", result.c2Base64Sha256);
        metadata.addProperty("account_binding_sha256", result.accountBindingSha256);
        metadata.addProperty("binding_mode", result.accountBindingMode);
        metadata.addProperty("export_binding_sha256", result.accountBindingSha256);
        metadata.addProperty("warning_count", result.warnings.size());
        metadata.addProperty("parser_mode", result.parserMode);
        metadata.addProperty("asset_provenance", result.assetProvenance);
        metadata.addProperty("config_id", result.configId);
        metadata.addProperty("config_version", result.configVersion);
        metadata.addProperty("config_payload_sha256", result.configPayloadSha256);
        metadata.addProperty("dictionary_id", result.dictionaryId);
        metadata.addProperty("dictionary_version", result.dictionaryVersion);
        metadata.addProperty("dictionary_payload_sha256", result.dictionaryPayloadSha256);
        metadata.addProperty("catalog_id", result.catalogId);
        metadata.addProperty("catalog_content_sha256", result.catalogContentSha256);
        if(result.report.has("account_identity")
                && result.report.get("account_identity").isJsonObject())
            metadata.add("account_identity",
                    result.report.getAsJsonObject("account_identity").deepCopy());
        if(result.report.has("catalogs") && result.report.get("catalogs").isJsonObject())
            metadata.add("catalogs", result.report.getAsJsonObject("catalogs").deepCopy());
        write(context, FILE_METADATA, metadata.toString());
    }

    public static void markSuccess(Context context, String captureName) throws IOException {
        boolean committed = prefs(context).edit()
                .putBoolean(PREF_PENDING, true)
                .putBoolean(PREF_SUPPRESS_PCAP_DIALOG, true)
                .putString(PREF_CAPTURE_NAME, captureName == null ? "" : captureName)
                .putLong(PREF_COMPLETED_AT, System.currentTimeMillis())
                .commit();
        if(!committed)
            throw new IOException("could not commit automatic capture state");
    }

    public static boolean isPending(Context context) {
        return prefs(context).getBoolean(PREF_PENDING, false);
    }

    public static void acknowledge(Context context) {
        prefs(context).edit().putBoolean(PREF_PENDING, false).apply();
    }

    public static boolean consumePcapDialogSuppression(Context context) {
        SharedPreferences preferences = prefs(context);
        boolean suppress = preferences.getBoolean(PREF_SUPPRESS_PCAP_DIALOG, false);
        if(suppress)
            preferences.edit().putBoolean(PREF_SUPPRESS_PCAP_DIALOG, false).apply();
        return suppress;
    }

    public static String readCanonical(Context context) throws IOException {
        return read(context, FILE_CANONICAL);
    }

    public static ArrayList<String> readWarnings(Context context) throws IOException {
        return decodeWarnings(read(context, FILE_WARNINGS));
    }

    public static JsonObject readMetadata(Context context) throws IOException {
        try {
            return JsonParser.parseString(read(context, FILE_METADATA)).getAsJsonObject();
        } catch(RuntimeException error) {
            throw new IOException("automatic capture metadata is invalid", error);
        }
    }

    /** Read and fail-closed verify the complete private handoff before showing success. */
    public static VerifiedArtifacts readVerifiedArtifacts(Context context) throws IOException {
        String canonical = readCanonical(context);
        String c2Base64 = read(context, FILE_C2_BASE64);
        ArrayList<String> warnings = readWarnings(context);
        JsonObject metadata = readMetadata(context);
        YkaConfigDictionaryPairStore.Snapshot pair;
        try {
            pair = YkaConfigDictionaryPairStore.open(context).findExact(
                    requiredString(metadata, "config_id"),
                    requiredPositiveLong(metadata.get("config_version"), "config_version"),
                    requiredString(metadata, "config_payload_sha256"),
                    requiredString(metadata, "dictionary_id"),
                    requiredPositiveLong(metadata.get("dictionary_version"),
                            "dictionary_version"),
                    requiredString(metadata, "dictionary_payload_sha256"));
        } catch(RuntimeException error) {
            throw new IOException("automatic capture generation is invalid", error);
        }
        if(pair == null)
            throw new IOException("automatic capture generation is no longer available");
        return verifyArtifacts(canonical, c2Base64, warnings, metadata, pair.catalog());
    }

    static VerifiedArtifacts verifyArtifacts(String canonical, String c2Base64,
                                             ArrayList<String> warnings,
                                             JsonObject metadata,
                                             YkaCompactCodec.Catalog catalog) throws IOException {
        try {
            if(!canonical.equals(YkaExportCodec.canonicalizeJsonText(canonical)))
                throw new IllegalArgumentException("canonical JSON changed during verification");

            String canonicalSha256 = YkaExportCodec.sha256Utf8(canonical);
            String c2Base64Sha256 = c2Base64.isEmpty() ? ""
                    : YkaExportCodec.sha256Utf8(c2Base64);
            if(!canonicalSha256.equals(requiredString(metadata,
                    "canonical_json_sha256")))
                throw new IllegalArgumentException("canonical JSON SHA-256 mismatch");
            if(!c2Base64Sha256.equals(requiredString(metadata,
                    "c2_base64_sha256")))
                throw new IllegalArgumentException("C2 Base64 SHA-256 mismatch");

            int catalogId = requiredPositiveInt(metadata, "catalog_id");
            String catalogContentSha256 = requiredString(metadata,
                    "catalog_content_sha256");
            if(catalog == null || catalog.catalogIdValue() != catalogId
                    || !catalog.contentSha256().equals(catalogContentSha256))
                throw new IllegalArgumentException("C2 catalog metadata mismatch");
            if(!c2Base64.isEmpty()) {
                byte[] wire = YkaExportCodec.decodeBase64(c2Base64);
                String projected = YkaCompactCodec.projectCanonicalJson(canonical, catalog);
                if(!projected.equals(YkaCompactCodec.decode(wire, catalog)))
                    throw new IllegalArgumentException(
                            "C2 Base64 does not decode to the projected canonical JSON");
            }

            long schema = requiredPositiveLong(metadata.get("schema_version"),
                    "schema_version");
            String accountId = requiredString(metadata, "account_id");
            JsonObject identity = metadata.getAsJsonObject("account_identity");
            String bindingMode;
            String expectedBinding;
            if(schema == 4) {
                bindingMode = requiredString(metadata, "binding_mode");
                String exportBinding = requiredString(metadata, "export_binding_sha256");
                if(!exportBinding.equals(requiredString(metadata, "account_binding_sha256")))
                    throw new IllegalArgumentException("export binding metadata mismatch");
                if(YkaAutoCaptureProcessor.BINDING_FRAMED_ACCOUNT.equals(bindingMode)) {
                    if(identity == null || !"observed_present".equals(
                            requiredString(identity, "status"))
                            || !"framed_client_authentication".equals(
                            requiredString(identity, "evidence_strength"))
                            || !accountId.equals(requiredString(identity, "account_id")))
                        throw new IllegalArgumentException("account identity metadata mismatch");
                    String fingerprint = requiredString(identity, "fingerprint_sha256");
                    if(!accountId.matches("[1-9][0-9]{5,14}")
                            || !fingerprint.matches("[0-9A-F]{64}")
                            || requiredPositiveInt(identity, "observation_count") < 1)
                        throw new IllegalArgumentException("account identity evidence is invalid");
                    requireAuthenticationFrameTypes(identity);
                    expectedBinding = YkaAutoCaptureProcessor.accountBindingSha256(
                            fingerprint, canonicalSha256, c2Base64Sha256);
                } else if(YkaAutoCaptureProcessor.BINDING_WARDROBE_ONLY.equals(bindingMode)) {
                    if(!accountId.isEmpty() || identity == null
                            || !"observed_absent".equals(requiredString(identity, "status"))
                            || requiredPositiveInt(identity, "observation_count") != 0
                            || requiredPositiveInt(identity, "unique_identity_count") != 0
                            || identity.has("account_id") || identity.has("fingerprint_sha256")
                            || identity.has("authentication_frame_types")
                            || identity.has("authentication_frame_type")
                            || identity.has("evidence_strength") || identity.has("channel")
                            || identity.has("server_id"))
                        throw new IllegalArgumentException("unbound account metadata is invalid");
                    expectedBinding = YkaAutoCaptureProcessor.wardrobeBindingSha256(
                            canonicalSha256, c2Base64Sha256);
                } else {
                    throw new IllegalArgumentException("binding mode is invalid");
                }
                if(!expectedBinding.equals(exportBinding))
                    throw new IllegalArgumentException("account/export binding mismatch");
            } else {
                throw new IllegalArgumentException(
                        "unsupported automatic-capture metadata schema");
            }
            if(!metadata.has("warning_count")
                    || metadata.get("warning_count").getAsInt() != warnings.size())
                throw new IllegalArgumentException("warning metadata mismatch");
            String parserMode = requiredString(metadata, "parser_mode");
            String assetProvenance = requiredString(metadata, "asset_provenance");
            if(!"profile".equals(parserMode)
                    && !"content_fallback".equals(parserMode))
                throw new IllegalArgumentException("parser mode is invalid");
            if(!YkaAutoCaptureProcessor.SOURCE_BUILT_IN.equals(assetProvenance)
                    && !YkaAutoCaptureProcessor.SOURCE_CONFIGURATION.equals(
                            assetProvenance))
                throw new IllegalArgumentException("asset provenance is invalid");
            String configId = requiredString(metadata, "config_id");
            long configVersion = requiredPositiveLong(
                    metadata.get("config_version"), "config_version");
            String configPayloadSha = requiredString(metadata,
                    "config_payload_sha256");
            String dictionaryId = requiredString(metadata, "dictionary_id");
            long dictionaryVersion = requiredPositiveLong(
                    metadata.get("dictionary_version"), "dictionary_version");
            String dictionaryPayloadSha = requiredString(metadata,
                    "dictionary_payload_sha256");
            if(!configPayloadSha.matches("[0-9A-F]{64}")
                    || !dictionaryPayloadSha.matches("[0-9A-F]{64}")
                    || !catalogContentSha256.matches("[0-9A-Fa-f]{64}"))
                throw new IllegalArgumentException("generation payload SHA is invalid");
            return new VerifiedArtifacts(canonical, c2Base64, warnings, accountId,
                    canonicalSha256, c2Base64Sha256, expectedBinding, configId,
                    configVersion, configPayloadSha, dictionaryId, dictionaryVersion,
                    dictionaryPayloadSha, parserMode, assetProvenance, bindingMode,
                    catalogId, catalogContentSha256);
        } catch(RuntimeException error) {
            throw new IOException("automatic capture artifacts failed verification: "
                    + error.getMessage(), error);
        }
    }

    public static void clearSessionFlags(Context context) {
        prefs(context).edit()
                .putBoolean(PREF_PENDING, false)
                .putBoolean(PREF_SUPPRESS_PCAP_DIALOG, false)
                .apply();
    }

    private static SharedPreferences prefs(Context context) {
        return PreferenceManager.getDefaultSharedPreferences(context);
    }

    private static void write(Context context, String name, String value) throws IOException {
        try(FileOutputStream output = context.openFileOutput(name, Context.MODE_PRIVATE)) {
            output.write(value.getBytes(StandardCharsets.UTF_8));
        }
    }

    private static String read(Context context, String name) throws IOException {
        try(FileInputStream input = context.openFileInput(name)) {
            byte[] buffer = new byte[8192];
            ByteArrayOutputStream output = new ByteArrayOutputStream();
            int count;
            while((count = input.read(buffer)) >= 0)
                output.write(buffer, 0, count);
            return new String(output.toByteArray(), StandardCharsets.UTF_8);
        }
    }

    static String encodeWarnings(List<String> warnings) {
        if(warnings == null)
            throw new IllegalArgumentException("warnings are missing");
        JsonArray encoded = new JsonArray();
        for(String warning : warnings) {
            if(warning == null)
                throw new IllegalArgumentException("warning is null");
            encoded.add(warning);
        }
        return encoded.toString();
    }

    static ArrayList<String> decodeWarnings(String json) throws IOException {
        try {
            JsonElement root = JsonParser.parseString(json);
            if(!root.isJsonArray())
                throw new IllegalArgumentException("warnings must be a JSON array");
            ArrayList<String> warnings = new ArrayList<>();
            for(JsonElement element : root.getAsJsonArray()) {
                if(!element.isJsonPrimitive()
                        || !element.getAsJsonPrimitive().isString())
                    throw new IllegalArgumentException("warning must be a string");
                warnings.add(element.getAsString());
            }
            return warnings;
        } catch(RuntimeException error) {
            throw new IOException("automatic capture warnings are invalid", error);
        }
    }

    private static String requiredString(JsonObject object, String key) {
        if(object == null || !object.has(key) || !object.get(key).isJsonPrimitive())
            throw new IllegalArgumentException("missing metadata field: " + key);
        return object.get(key).getAsString();
    }

    private static int requiredPositiveInt(JsonObject object, String key) {
        if(object == null || !object.has(key) || !object.get(key).isJsonPrimitive())
            throw new IllegalArgumentException("missing metadata field: " + key);
        return object.get(key).getAsInt();
    }

    private static void requireAuthenticationFrameTypes(JsonObject identity) {
        JsonElement typesElement = identity.get("authentication_frame_types");
        if(identity.has("authentication_frame_type"))
            throw new IllegalArgumentException("legacy authentication frame type is forbidden");
        if(typesElement == null)
            throw new IllegalArgumentException("authentication frame types are required");
        if(!typesElement.isJsonArray())
            throw new IllegalArgumentException(
                    "authentication frame types must be an array");

        JsonArray types = typesElement.getAsJsonArray();
        if(types.isEmpty())
            throw new IllegalArgumentException(
                    "authentication frame types must not be empty");
        Set<Long> seen = new HashSet<>();
        for(JsonElement type : types) {
            long value = requiredPositiveLong(type, "authentication_frame_types");
            if(!seen.add(value))
                throw new IllegalArgumentException(
                        "authentication frame types must be unique");
        }

    }

    private static long requiredPositiveLong(JsonElement element, String key) {
        if(element == null || !element.isJsonPrimitive())
            throw new IllegalArgumentException("missing metadata field: " + key);
        String value = element.getAsString();
        if(!value.matches("[1-9][0-9]*"))
            throw new IllegalArgumentException("invalid metadata field: " + key);
        try {
            return Long.parseLong(value);
        } catch(NumberFormatException error) {
            throw new IllegalArgumentException("invalid metadata field: " + key, error);
        }
    }

    public static final class VerifiedArtifacts {
        public final String canonicalJson;
        public final String c2Base64;
        public final ArrayList<String> warnings;
        public final String accountId;
        public final String canonicalSha256;
        public final String c2Base64Sha256;
        public final String accountBindingSha256;
        public final String configId;
        public final long configVersion;
        public final String configPayloadSha256;
        public final String dictionaryId;
        public final long dictionaryVersion;
        public final String dictionaryPayloadSha256;
        public final String parserMode;
        public final String assetProvenance;
        public final String bindingMode;
        public final int catalogId;
        public final String catalogContentSha256;

        private VerifiedArtifacts(String canonicalJson, String c2Base64,
                                  ArrayList<String> warnings, String accountId,
                                  String canonicalSha256, String c2Base64Sha256,
                                  String accountBindingSha256, String configId,
                                  long configVersion, String configPayloadSha256,
                                  String dictionaryId, long dictionaryVersion,
                                  String dictionaryPayloadSha256,
                                  String parserMode, String assetProvenance,
                                  String bindingMode, int catalogId,
                                  String catalogContentSha256) {
            this.canonicalJson = canonicalJson;
            this.c2Base64 = c2Base64;
            this.warnings = new ArrayList<>(warnings);
            this.accountId = accountId;
            this.canonicalSha256 = canonicalSha256;
            this.c2Base64Sha256 = c2Base64Sha256;
            this.accountBindingSha256 = accountBindingSha256;
            this.configId = configId;
            this.configVersion = configVersion;
            this.configPayloadSha256 = configPayloadSha256;
            this.dictionaryId = dictionaryId;
            this.dictionaryVersion = dictionaryVersion;
            this.dictionaryPayloadSha256 = dictionaryPayloadSha256;
            this.parserMode = parserMode;
            this.assetProvenance = assetProvenance;
            this.bindingMode = bindingMode;
            this.catalogId = catalogId;
            this.catalogContentSha256 = catalogContentSha256;
        }
    }

}
