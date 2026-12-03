/*
 * YKAPhone is free software: you can redistribute it and/or modify it under
 * the terms of the GNU General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or any later version.
 */
package com.emanuelef.remote_capture.yka.capture;

import android.content.Context;
import android.content.SharedPreferences;
import android.system.ErrnoException;
import android.system.Os;

import androidx.preference.PreferenceManager;

import com.emanuelef.remote_capture.yka.config.YkaConfigDictionaryPairStore;
import com.emanuelef.remote_capture.yka.export.YkaCompactCodec;
import com.emanuelef.remote_capture.yka.export.YkaExportCodec;
import com.emanuelef.remote_capture.yka.importer.YkaWechatImport;
import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileNotFoundException;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.io.Reader;
import java.io.Writer;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.DigestOutputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/** Small persistent handoff between the foreground service and MainActivity. */
public final class YkaAutoCaptureStore {
    private static final String PREF_PENDING = "yka_auto_capture_pending";
    private static final String PREF_SUPPRESS_PCAP_DIALOG =
            "yka_auto_capture_suppress_pcap_dialog";
    private static final String PREF_CAPTURE_NAME = "yka_auto_capture_name";
    private static final String PREF_COMPLETED_AT = "yka_auto_capture_completed_at";
    private static final String PREF_PENDING_BINDING = "yka_auto_capture_pending_binding";
    private static final String FILE_COMMITTED = "yka-auto-result.json";
    private static final String STAGING_PREFIX = "yka-auto-result-";
    private static final String STAGING_SUFFIX = ".pending";
    private static final String REPORT_SHA256 = "report_sha256";
    private static final String CAPTURED_AT = "captured_at_epoch_ms";
    private static final String GAME_VERSION = "game_version_code";
    private static final Gson GSON = new GsonBuilder().serializeNulls().create();
    private static File sCleanedStagingDirectory;

    // Legacy schema 4 artifacts still remain readable until the first new commit.
    private static final String FILE_CANONICAL = "yka-auto-import.json";
    private static final String FILE_C2_BASE64 = "yka-auto-c2-base64.txt";
    private static final String FILE_WARNINGS = "yka-auto-warnings.json";
    private static final String FILE_METADATA = "yka-auto-metadata.json";

    private YkaAutoCaptureStore() {
    }

    /** Prepares and verifies a private result without changing the latest committed result. */
    public static PreparedArtifacts prepareArtifacts(Context context,
            YkaAutoCaptureProcessor.Result result,
            YkaConfigDictionaryPairStore.Snapshot capturePair, long selectedGameVersion) throws IOException {
        if(capturePair == null || capturePair.catalog() == null
                || !capturePair.config().configId().equals(result.configId)
                || capturePair.config().configVersion() != result.configVersion
                || !capturePair.config().signedPayloadSha256().equals(result.configPayloadSha256)
                || !capturePair.dictionary().dictionaryId().equals(result.dictionaryId)
                || capturePair.dictionary().dictionaryVersion() != result.dictionaryVersion
                || !capturePair.dictionary().payloadSha().equals(result.dictionaryPayloadSha256))
            throw new IOException("automatic capture does not match its verified configuration");

        JsonObject metadata = new JsonObject();
        metadata.addProperty("schema_version", 4);
        metadata.addProperty("account_id", result.accountId);
        metadata.addProperty("canonical_json_sha256", result.canonicalSha256);
        metadata.addProperty("c2_base64_sha256", result.c2Base64Sha256);
        metadata.addProperty("c2_format_version", result.c2FormatVersion);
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
        metadata.addProperty(CAPTURED_AT, System.currentTimeMillis());
        if(selectedGameVersion > 0)
            metadata.addProperty(GAME_VERSION, selectedGameVersion);
        metadata.addProperty(REPORT_SHA256, reportSha256(result.report));
        if(result.report.has("account_identity")
                && result.report.get("account_identity").isJsonObject())
            metadata.add("account_identity",
                    result.report.getAsJsonObject("account_identity").deepCopy());
        if(result.report.has("catalogs") && result.report.get("catalogs").isJsonObject())
            metadata.add("catalogs", result.report.getAsJsonObject("catalogs").deepCopy());
        JsonObject envelope = new JsonObject();
        envelope.addProperty("canonical_json", result.canonicalJson);
        envelope.addProperty("c2_base64", result.c2Base64);
        envelope.add("warnings", encodeWarnings(result.warnings));
        envelope.add("report", result.report);
        envelope.add("metadata", metadata);

        File directory = context.getFilesDir();
        File staging = createStagingFile(directory);
        boolean prepared = false;
        try {
            try(FileOutputStream output = new FileOutputStream(staging);
                Writer writer = new OutputStreamWriter(output, StandardCharsets.UTF_8)) {
                GSON.toJson(envelope, writer);
                writer.flush();
                output.getFD().sync();
            }
            JsonObject stored = readEnvelope(staging);
            if(!envelope.equals(stored))
                throw new IOException("automatic capture changed during staging");
            VerifiedArtifacts verified = verifyArtifacts(
                    requiredString(stored, "canonical_json"),
                    requiredString(stored, "c2_base64"), decodeWarnings(stored.get("warnings")),
                    stored.getAsJsonObject("metadata"), capturePair.catalog(),
                    requiredString(metadata, REPORT_SHA256));
            PreparedArtifacts artifacts = new PreparedArtifacts(staging,
                    new File(directory, FILE_COMMITTED), verified);
            prepared = true;
            return artifacts;
        } finally {
            if(!prepared) staging.delete();
        }
    }

    private static synchronized File createStagingFile(File directory) throws IOException {
        if(!directory.equals(sCleanedStagingDirectory)) {
            // The service and Activity share a process. Entries present at its first
            // write could only be left over from a previous interrupted prepare.
            File[] leftovers = directory.listFiles((parent, name) ->
                    name.startsWith(STAGING_PREFIX) && name.endsWith(STAGING_SUFFIX));
            if(leftovers != null) {
                for(File file : leftovers) file.delete();
            }
            sCleanedStagingDirectory = directory;
        }
        return File.createTempFile(STAGING_PREFIX, STAGING_SUFFIX, directory);
    }

    public static final class PreparedArtifacts implements AutoCloseable {
        private final File destination;
        private final VerifiedArtifacts verified;
        private File staging;

        private PreparedArtifacts(File staging, File destination, VerifiedArtifacts verified) {
            this.staging = staging;
            this.destination = destination;
            this.verified = verified;
        }

        /** Publishes the result after the caller has checked the current capture generation. */
        public synchronized VerifiedArtifacts commit() throws IOException {
            if(staging == null) throw new IOException("automatic capture staging is closed");
            try {
                // Rename within one private directory: the previous result stays in place
                // until the OS replaces it with the complete, verified staging file.
                Os.rename(staging.getAbsolutePath(), destination.getAbsolutePath());
            } catch(ErrnoException error) {
                throw new IOException("could not commit automatic capture result", error);
            }
            staging = null;
            return verified;
        }

        @Override public synchronized void close() {
            if(staging != null) {
                staging.delete();
                staging = null;
            }
        }
    }

    /**
     * Records that {@code result} is waiting to be shown as a new success. The prompt is
     * tied to that result's export binding: the result file and these preferences reach
     * storage separately, and after a power cut the file may still be the previous one.
     */
    public static void markSuccess(Context context, String captureName,
                                   VerifiedArtifacts result) throws IOException {
        if(result == null)
            throw new IOException("automatic capture result is missing");
        boolean committed = prefs(context).edit()
                .putBoolean(PREF_PENDING, true)
                .putBoolean(PREF_SUPPRESS_PCAP_DIALOG, true)
                .putString(PREF_CAPTURE_NAME, captureName == null ? "" : captureName)
                .putLong(PREF_COMPLETED_AT, System.currentTimeMillis())
                .putString(PREF_PENDING_BINDING, result.accountBindingSha256)
                .commit();
        if(!committed)
            throw new IOException("could not commit automatic capture state");
    }

    /**
     * Whether the pending success prompt was recorded for exactly this result. A prompt
     * recorded by a release that did not store a binding is accepted as it is.
     */
    public static boolean isPendingFor(Context context, VerifiedArtifacts result) {
        SharedPreferences preferences = prefs(context);
        if(result == null || !preferences.getBoolean(PREF_PENDING, false))
            return false;
        String binding = preferences.getString(PREF_PENDING_BINDING, null);
        return binding == null || binding.equals(result.accountBindingSha256);
    }

    public static boolean isPending(Context context) {
        return prefs(context).getBoolean(PREF_PENDING, false);
    }

    public static long completedAt(Context context) {
        return prefs(context).getLong(PREF_COMPLETED_AT, 0);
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

    /** Returns verified JSON. C2 is exposed only when its exact signed catalog still exists. */
    public static VerifiedArtifacts readVerifiedArtifacts(Context context) throws IOException {
        return readCapture(context, false).artifacts;
    }

    /** Reads the verified export and its local report from the same opened result file. */
    public static SavedCapture readCaptureForAssets(Context context) throws IOException {
        return readCapture(context, true);
    }

    private static SavedCapture readCapture(Context context, boolean forAssets) throws IOException {
        File directory = context.getFilesDir();
        File file = new File(directory, FILE_COMMITTED);
        try {
            JsonObject envelope = readEnvelope(file);
            JsonObject metadata = envelope.getAsJsonObject("metadata");
            JsonObject report = envelope.getAsJsonObject("report");
            String storedReportSha = metadata.has(REPORT_SHA256)
                    ? requiredString(metadata, REPORT_SHA256) : null;
            String reportSha = storedReportSha == null || forAssets
                    ? reportSha256(report) : storedReportSha;
            VerifiedArtifacts artifacts = verifySavedArtifacts(context,
                    requiredString(envelope, "canonical_json"),
                    requiredString(envelope, "c2_base64"),
                    decodeWarnings(envelope.get("warnings")), metadata, reportSha);
            if(!forAssets) return new SavedCapture(artifacts, null, null, null, "");

            if(storedReportSha != null && !storedReportSha.equals(reportSha))
                throw new IOException("automatic capture report SHA-256 mismatch");
            JsonObject identity = metadata.getAsJsonObject("account_identity");
            if(!identity.equals(report.get("account_identity")))
                throw new IOException("automatic capture report identity mismatch");
            Long capturedAt = metadata.has(CAPTURED_AT) && storedReportSha != null
                    ? requiredPositiveLong(metadata.get(CAPTURED_AT), CAPTURED_AT) : null;
            Long gameVersion = metadata.has(GAME_VERSION) && storedReportSha != null
                    ? requiredPositiveLong(metadata.get(GAME_VERSION), GAME_VERSION) : null;
            // The framed identity fingerprint has already been verified against the export.
            String ownerKey = YkaAutoCaptureProcessor.BINDING_FRAMED_ACCOUNT.equals(
                    artifacts.bindingMode) ? requiredString(identity, "fingerprint_sha256") : "";
            return new SavedCapture(artifacts, report, capturedAt, gameVersion, ownerKey);
        } catch(FileNotFoundException missing) {
            if(file.exists()) throw missing;
            if(forAssets && !new File(directory, FILE_CANONICAL).exists()
                    && !new File(directory, FILE_C2_BASE64).exists()
                    && !new File(directory, FILE_WARNINGS).exists()
                    && !new File(directory, FILE_METADATA).exists())
                return null;
            try {
                VerifiedArtifacts artifacts = verifySavedArtifacts(context,
                        read(context, FILE_CANONICAL),
                        read(context, FILE_C2_BASE64),
                        decodeWarnings(JsonParser.parseString(read(context, FILE_WARNINGS))),
                        JsonParser.parseString(read(context, FILE_METADATA)).getAsJsonObject(), "");
                return new SavedCapture(artifacts, null, null, null, "");
            } catch(RuntimeException error) {
                throw new IOException("legacy automatic capture artifacts are invalid", error);
            }
        } catch(RuntimeException error) {
            throw new IOException("automatic capture artifacts are invalid", error);
        }
    }

    private static VerifiedArtifacts verifySavedArtifacts(Context context, String canonical,
            String c2Base64, ArrayList<String> warnings, JsonObject metadata,
            String reportSha256) throws IOException {
        String configId = requiredString(metadata, "config_id");
        long configVersion = requiredPositiveLong(metadata.get("config_version"), "config_version");
        String configSha = requiredString(metadata, "config_payload_sha256");
        String dictionaryId = requiredString(metadata, "dictionary_id");
        long dictionaryVersion = requiredPositiveLong(metadata.get("dictionary_version"),
                "dictionary_version");
        String dictionarySha = requiredString(metadata, "dictionary_payload_sha256");
        YkaConfigDictionaryPairStore.Snapshot pair;
        try {
            pair = YkaConfigDictionaryPairStore.open(context).findExact(configId, configVersion,
                    configSha, dictionaryId, dictionaryVersion, dictionarySha);
        } catch(IllegalArgumentException | IllegalStateException unavailable) {
            // The selected game can be outside the bundled pair's installed-version range.
            // JSON is verified independently below and C2 stays unavailable.
            pair = null;
        }
        return verifyArtifacts(canonical, c2Base64, warnings, metadata,
                pair == null ? null : pair.catalog(), reportSha256);
    }

    static VerifiedArtifacts verifyArtifacts(String canonical, String c2Base64,
                                             ArrayList<String> warnings,
                                             JsonObject metadata,
                                             YkaCompactCodec.Catalog catalog,
                                             String reportSha256) throws IOException {
        try {
            if(!canonical.equals(YkaExportCodec.canonicalizeJsonText(canonical)))
                throw new IllegalArgumentException("canonical JSON changed during verification");
            YkaWechatImport.validateImportCode(canonical);

            String canonicalSha256 = YkaExportCodec.sha256Utf8(canonical);
            String c2Base64Sha256 = c2Base64.isEmpty() ? ""
                    : YkaExportCodec.sha256Utf8(c2Base64);
            if(!canonicalSha256.equals(requiredString(metadata,
                    "canonical_json_sha256")))
                throw new IllegalArgumentException("canonical JSON SHA-256 mismatch");
            if(!c2Base64Sha256.equals(requiredString(metadata,
                    "c2_base64_sha256")))
                throw new IllegalArgumentException("C2 Base64 SHA-256 mismatch");

            int catalogId = requiredInt(metadata, "catalog_id");
            if(catalogId < 1)
                throw new IllegalArgumentException("invalid C2 catalog ID");
            String catalogContentSha256 = requiredString(metadata,
                    "catalog_content_sha256");
            if(catalog != null && (catalog.catalogIdValue() != catalogId
                    || !catalog.contentSha256().equals(catalogContentSha256)))
                throw new IllegalArgumentException("C2 catalog metadata mismatch");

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
                            || requiredInt(identity, "observation_count") < 1)
                        throw new IllegalArgumentException("account identity evidence is invalid");
                    requireAuthenticationFrameTypes(identity);
                    expectedBinding = YkaAutoCaptureProcessor.accountBindingSha256(
                            fingerprint, canonicalSha256, c2Base64Sha256);
                } else if(YkaAutoCaptureProcessor.BINDING_WARDROBE_ONLY.equals(bindingMode)) {
                    if(!accountId.isEmpty() || identity == null
                            || !"observed_absent".equals(requiredString(identity, "status"))
                            || requiredInt(identity, "observation_count") != 0
                            || requiredInt(identity, "unique_identity_count") != 0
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
            boolean exposeC2 = catalog != null && !c2Base64.isEmpty();
            if(c2Base64.isEmpty() && metadata.has("c2_format_version")
                    && requiredInt(metadata, "c2_format_version") != 0)
                throw new IllegalArgumentException("unexpected C2 format for JSON-only export");
            if(exposeC2) {
                byte[] wire = YkaExportCodec.decodeBase64(c2Base64);
                if(metadata.has("c2_format_version") && (wire.length == 0
                        || requiredInt(metadata, "c2_format_version") != (wire[0] & 0xff)))
                    throw new IllegalArgumentException("C2 wire version does not match stored metadata");
                String projected = YkaCompactCodec.projectCanonicalJson(canonical, catalog);
                if(!projected.equals(YkaCompactCodec.decode(wire, catalog)))
                    throw new IllegalArgumentException(
                            "C2 Base64 does not decode to the projected canonical JSON");
            }
            return new VerifiedArtifacts(canonical, exposeC2 ? c2Base64 : "", warnings, accountId,
                    canonicalSha256, exposeC2 ? c2Base64Sha256 : "", expectedBinding, configId,
                    configVersion, configPayloadSha, dictionaryId, dictionaryVersion,
                    dictionaryPayloadSha, parserMode, assetProvenance, bindingMode,
                    catalogId, catalogContentSha256, reportSha256);
        } catch(RuntimeException error) {
            throw new IOException("automatic capture artifacts failed verification: "
                    + error.getMessage(), error);
        }
    }

    public static void clearSessionFlags(Context context) {
        prefs(context).edit()
                .putBoolean(PREF_PENDING, false)
                .putBoolean(PREF_SUPPRESS_PCAP_DIALOG, false)
                .remove(PREF_PENDING_BINDING)
                .apply();
    }

    private static SharedPreferences prefs(Context context) {
        return PreferenceManager.getDefaultSharedPreferences(context);
    }

    private static JsonObject readEnvelope(File file) throws IOException {
        try(Reader reader = new InputStreamReader(new FileInputStream(file),
                StandardCharsets.UTF_8)) {
            JsonObject envelope = JsonParser.parseReader(reader).getAsJsonObject();
            if(!envelope.has("report") || !envelope.get("report").isJsonObject())
                throw new IOException("automatic capture report is missing");
            return envelope;
        }
    }

    private static String reportSha256(JsonObject report) throws IOException {
        final MessageDigest digest;
        try {
            digest = MessageDigest.getInstance("SHA-256");
        } catch(NoSuchAlgorithmException error) {
            throw new IllegalStateException("SHA-256 is unavailable", error);
        }
        // Stream directly into the digest to avoid materializing another copy of a full report.
        OutputStream sink = new OutputStream() {
            @Override public void write(int value) {}
            @Override public void write(byte[] buffer, int offset, int length) {}
        };
        try(Writer writer = new OutputStreamWriter(new DigestOutputStream(sink, digest),
                StandardCharsets.UTF_8)) {
            GSON.toJson(report, writer);
        }
        return String.format(Locale.ROOT, "%064X", new BigInteger(1, digest.digest()));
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

    private static JsonArray encodeWarnings(List<String> warnings) {
        if(warnings == null)
            throw new IllegalArgumentException("warnings are missing");
        JsonArray encoded = new JsonArray();
        for(String warning : warnings) {
            if(warning == null)
                throw new IllegalArgumentException("warning is null");
            encoded.add(warning);
        }
        return encoded;
    }

    private static ArrayList<String> decodeWarnings(JsonElement root) throws IOException {
        try {
            if(root == null || !root.isJsonArray())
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

    private static int requiredInt(JsonObject object, String key) {
        return Integer.parseInt(requiredString(object, key));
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
        public final String reportSha256;

        private VerifiedArtifacts(String canonicalJson, String c2Base64,
                                  ArrayList<String> warnings, String accountId,
                                  String canonicalSha256, String c2Base64Sha256,
                                  String accountBindingSha256, String configId,
                                  long configVersion, String configPayloadSha256,
                                  String dictionaryId, long dictionaryVersion,
                                  String dictionaryPayloadSha256,
                                  String parserMode, String assetProvenance,
                                  String bindingMode, int catalogId,
                                  String catalogContentSha256, String reportSha256) {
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
            this.reportSha256 = reportSha256;
        }
    }

    public static final class SavedCapture {
        public final VerifiedArtifacts artifacts;
        public final JsonObject report;
        public final Long capturedAt;
        public final Long gameVersion;
        public final String localOwnerKey;

        private SavedCapture(VerifiedArtifacts artifacts, JsonObject report, Long capturedAt,
                             Long gameVersion, String localOwnerKey) {
            this.artifacts = artifacts;
            this.report = report;
            this.capturedAt = capturedAt;
            this.gameVersion = gameVersion;
            this.localOwnerKey = localOwnerKey;
        }
    }

}
