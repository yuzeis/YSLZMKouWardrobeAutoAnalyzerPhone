package com.emanuelef.remote_capture.yka.upload;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.annotations.SerializedName;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;

/** Versioned manifest for a raw, user-approved diagnostic bundle. */
public final class YkaUploadManifest {
    public static final int SCHEMA_VERSION = 1;
    public static final String ANALYSIS_STATUS_SUCCESS = "success";
    public static final String ANALYSIS_STATUS_FAILED = "failed";
    private static final Gson GSON = new GsonBuilder().disableHtmlEscaping().create();

    public final int schemaVersion = SCHEMA_VERSION;
    public final String sessionId;
    public final long createdAtEpochMillis;
    public final List<Entry> files;
    @SerializedName("analysis_status") public final String analysisStatus;
    @SerializedName("failure_reason") public final String failureReason;

    public YkaUploadManifest(String sessionId, long createdAtEpochMillis, List<Entry> files) {
        this(sessionId, createdAtEpochMillis, files, ANALYSIS_STATUS_SUCCESS, null);
    }

    public YkaUploadManifest(String sessionId, long createdAtEpochMillis, List<Entry> files,
                             String analysisStatus, String failureReason) {
        this.sessionId = Objects.requireNonNull(sessionId, "sessionId");
        this.createdAtEpochMillis = createdAtEpochMillis;
        this.files = Collections.unmodifiableList(new ArrayList<>(files));
        if(!ANALYSIS_STATUS_SUCCESS.equals(analysisStatus)
                && !ANALYSIS_STATUS_FAILED.equals(analysisStatus))
            throw new IllegalArgumentException("unsupported analysis status");
        if(ANALYSIS_STATUS_FAILED.equals(analysisStatus)
                && (failureReason == null || failureReason.trim().isEmpty()))
            throw new IllegalArgumentException("failed analysis requires a failure reason");
        this.analysisStatus = analysisStatus;
        this.failureReason = failureReason;
    }

    public String toJson() { return GSON.toJson(this); }
    public String sha256() { return YkaUploadBundleBuilder.sha256(toJson().getBytes(java.nio.charset.StandardCharsets.UTF_8)); }

    public static YkaUploadManifest fromJson(String json) throws IOException {
        try {
            JsonElement parsed = JsonParser.parseString(json);
            if(!parsed.isJsonObject()) throw new IOException("upload manifest must be a JSON object");
            JsonObject object = parsed.getAsJsonObject();
            int schema = requiredInt(object, "schemaVersion");
            if(schema != SCHEMA_VERSION) throw new IOException("unsupported upload manifest schema");
            String sessionId = requiredString(object, "sessionId");
            long createdAt = requiredLong(object, "createdAtEpochMillis");
            JsonElement filesValue = object.get("files");
            if(filesValue == null || !filesValue.isJsonArray())
                throw new IOException("upload manifest files are missing");
            List<Entry> entries = new ArrayList<>();
            JsonArray files = filesValue.getAsJsonArray();
            for(JsonElement value : files) {
                if(!value.isJsonObject()) throw new IOException("invalid upload manifest file entry");
                JsonObject entry = value.getAsJsonObject();
                String path = requiredString(entry, "path");
                long size = requiredLong(entry, "sizeBytes");
                String sha256 = requiredString(entry, "sha256");
                if(size < 0 || !sha256.matches("[0-9a-fA-F]{64}"))
                    throw new IOException("invalid upload manifest file entry");
                entries.add(new Entry(path, size, sha256));
            }
            if(entries.isEmpty()) throw new IOException("upload manifest is empty");
            String analysisStatus = optionalString(object, "analysis_status",
                    ANALYSIS_STATUS_SUCCESS);
            String failureReason = optionalString(object, "failure_reason", null);
            return new YkaUploadManifest(sessionId, createdAt, entries, analysisStatus,
                    failureReason);
        } catch(IOException error) {
            throw error;
        } catch(RuntimeException error) {
            throw new IOException("invalid upload manifest JSON", error);
        }
    }

    private static String requiredString(JsonObject object, String name) throws IOException {
        JsonElement value = object.get(name);
        if(value == null || value.isJsonNull() || !value.isJsonPrimitive()
                || value.getAsString().trim().isEmpty())
            throw new IOException("upload manifest is missing " + name);
        return value.getAsString();
    }

    private static String optionalString(JsonObject object, String name, String defaultValue)
            throws IOException {
        JsonElement value = object.get(name);
        if(value == null || value.isJsonNull()) return defaultValue;
        if(!value.isJsonPrimitive() || value.getAsString().trim().isEmpty())
            throw new IOException("upload manifest has invalid " + name);
        return value.getAsString();
    }

    private static int requiredInt(JsonObject object, String name) throws IOException {
        try { return object.get(name).getAsInt(); }
        catch(RuntimeException error) { throw new IOException("upload manifest is missing " + name, error); }
    }

    private static long requiredLong(JsonObject object, String name) throws IOException {
        try { return object.get(name).getAsLong(); }
        catch(RuntimeException error) { throw new IOException("upload manifest is missing " + name, error); }
    }

    public static final class Entry {
        public final String path;
        public final long sizeBytes;
        public final String sha256;

        public Entry(String path, long sizeBytes, String sha256) {
            this.path = Objects.requireNonNull(path, "path");
            this.sizeBytes = sizeBytes;
            this.sha256 = Objects.requireNonNull(sha256, "sha256");
        }
    }
}
