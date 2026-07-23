/*
 * YKAPhone is free software: you can redistribute it and/or modify it under
 * the terms of the GNU General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or any later version.
 */
package com.emanuelef.remote_capture.yka.capture;

import android.content.Context;
import android.content.SharedPreferences;

import androidx.preference.PreferenceManager;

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
import java.util.Arrays;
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
    private static final String FILE_J1 = "yka-auto-J1.txt";
    private static final String FILE_REPORT = "yka-auto-report.json";
    private static final String FILE_WARNINGS = "yka-auto-warnings.txt";
    private static final String FILE_METADATA = "yka-auto-metadata.json";

    private YkaAutoCaptureStore() {
    }

    public static void saveArtifacts(Context context,
                                     YkaAutoCaptureProcessor.Result result)
            throws IOException {
        write(context, FILE_CANONICAL, result.canonicalJson);
        write(context, FILE_J1, result.j1);
        write(context, FILE_REPORT, result.report.toString());
        write(context, FILE_WARNINGS, String.join("\n", result.warnings));
        JsonObject metadata = new JsonObject();
        metadata.addProperty("schema_version", 1);
        metadata.addProperty("account_id", result.accountId);
        metadata.addProperty("canonical_json_sha256", result.canonicalSha256);
        metadata.addProperty("j1_sha256", result.j1Sha256);
        metadata.addProperty("account_binding_sha256", result.accountBindingSha256);
        metadata.addProperty("warning_count", result.warnings.size());
        metadata.addProperty("config_id", result.configId);
        metadata.addProperty("config_version", result.configVersion);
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
        String value = read(context, FILE_WARNINGS).trim();
        if(value.isEmpty())
            return new ArrayList<>();
        List<String> lines = Arrays.asList(value.split("\\r?\\n"));
        return new ArrayList<>(lines);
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
        String j1 = read(context, FILE_J1);
        ArrayList<String> warnings = readWarnings(context);
        JsonObject metadata = readMetadata(context);
        return verifyArtifacts(canonical, j1, warnings, metadata);
    }

    static VerifiedArtifacts verifyArtifacts(String canonical, String j1,
                                             ArrayList<String> warnings,
                                             JsonObject metadata) throws IOException {
        try {
            if(!canonical.equals(YkaExportCodec.canonicalizeJsonText(canonical)))
                throw new IllegalArgumentException("canonical JSON changed during verification");
            if(!canonical.equals(YkaExportCodec.decodeJ1(j1)))
                throw new IllegalArgumentException("J1 does not decode to canonical JSON");

            String canonicalSha256 = YkaExportCodec.sha256Utf8(canonical);
            String j1Sha256 = YkaExportCodec.sha256Utf8(j1);
            if(!canonicalSha256.equals(requiredString(metadata,
                    "canonical_json_sha256")))
                throw new IllegalArgumentException("canonical JSON SHA-256 mismatch");
            if(!j1Sha256.equals(requiredString(metadata, "j1_sha256")))
                throw new IllegalArgumentException("J1 SHA-256 mismatch");

            String accountId = requiredString(metadata, "account_id");
            JsonObject identity = metadata.getAsJsonObject("account_identity");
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
            String expectedBinding = YkaAutoCaptureProcessor.accountBindingSha256(
                    fingerprint, canonicalSha256, j1Sha256);
            if(!expectedBinding.equals(requiredString(metadata,
                    "account_binding_sha256")))
                throw new IllegalArgumentException("account/export binding mismatch");
            if(!metadata.has("warning_count")
                    || metadata.get("warning_count").getAsInt() != warnings.size())
                throw new IllegalArgumentException("warning metadata mismatch");
            String configId = metadata.has("config_id")
                    ? requiredString(metadata, "config_id") : "";
            long configVersion = metadata.has("config_version")
                    ? requiredNonNegativeLong(metadata.get("config_version"),
                    "config_version") : 0;
            if((configId.isEmpty()) != (configVersion == 0))
                throw new IllegalArgumentException("configuration metadata is incomplete");
            return new VerifiedArtifacts(canonical, j1, warnings, accountId,
                    canonicalSha256, j1Sha256, expectedBinding, configId,
                    configVersion);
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
        if(typesElement == null) {
            requiredPositiveLong(identity.get("authentication_frame_type"),
                    "authentication_frame_type");
            return;
        }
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

        JsonElement legacyType = identity.get("authentication_frame_type");
        if(legacyType != null) {
            long value = requiredPositiveLong(legacyType,
                    "authentication_frame_type");
            if(!seen.contains(value))
                throw new IllegalArgumentException(
                        "authentication frame type metadata is inconsistent");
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

    private static long requiredNonNegativeLong(JsonElement element, String key) {
        if(element == null || !element.isJsonPrimitive())
            throw new IllegalArgumentException("missing metadata field: " + key);
        String value = element.getAsString();
        if(!value.matches("(?:0|[1-9][0-9]*)"))
            throw new IllegalArgumentException("invalid metadata field: " + key);
        try {
            return Long.parseLong(value);
        } catch(NumberFormatException error) {
            throw new IllegalArgumentException("invalid metadata field: " + key, error);
        }
    }

    public static final class VerifiedArtifacts {
        public final String canonicalJson;
        public final String j1;
        public final ArrayList<String> warnings;
        public final String accountId;
        public final String canonicalSha256;
        public final String j1Sha256;
        public final String accountBindingSha256;
        public final String configId;
        public final long configVersion;

        private VerifiedArtifacts(String canonicalJson, String j1,
                                  ArrayList<String> warnings, String accountId,
                                  String canonicalSha256, String j1Sha256,
                                  String accountBindingSha256, String configId,
                                  long configVersion) {
            this.canonicalJson = canonicalJson;
            this.j1 = j1;
            this.warnings = new ArrayList<>(warnings);
            this.accountId = accountId;
            this.canonicalSha256 = canonicalSha256;
            this.j1Sha256 = j1Sha256;
            this.accountBindingSha256 = accountBindingSha256;
            this.configId = configId;
            this.configVersion = configVersion;
        }
    }

}
