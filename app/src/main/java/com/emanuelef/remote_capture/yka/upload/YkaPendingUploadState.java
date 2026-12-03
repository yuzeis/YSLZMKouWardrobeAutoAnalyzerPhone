package com.emanuelef.remote_capture.yka.upload;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

/** Durable description of an app-private upload that can be replayed after process death. */
public final class YkaPendingUploadState {
    public static final String FILE_NAME = "upload-pending.json";
    private static final int SCHEMA_VERSION = 2;
    private static final int MAX_STATE_BYTES = 1024 * 1024;
    private static final int MAX_CONSECUTIVE_FAILURES = 5;
    private static final long MIN_RETRY_DELAY_SECONDS = 60L;
    private static final Gson GSON = new GsonBuilder().setPrettyPrinting().create();

    private final File directory;
    private final File stateFile;
    private JsonObject value;

    private YkaPendingUploadState(File directory, File stateFile, JsonObject value) {
        this.directory = directory;
        this.stateFile = stateFile;
        this.value = value;
    }

    public static YkaPendingUploadState prepare(File directory,
                                                YkaUploadBundle bundle,
                                                YkaCollectorEndpoint primary,
                                                YkaCollectorEndpoint fallback,
                                                String diagnosticSessionId) throws IOException {
        File root = canonicalSession(directory);
        File stateFile = new File(root, FILE_NAME).getCanonicalFile();
        if(stateFile.isFile()) throw new IOException("upload session is already prepared");
        File archive = bundle.archive().getCanonicalFile();
        if(!isInside(root, archive) || !archive.isFile())
            throw new IOException("prepared upload archive is outside the private session");
        if(primary.isFallback() || (fallback != null && !fallback.isFallback()))
            throw new IOException("invalid collector roles");
        if(diagnosticSessionId == null
                || !diagnosticSessionId.matches("[A-Za-z0-9_-]{8,128}")
                || !diagnosticSessionId.equals(bundle.manifest().sessionId))
            throw new IOException("upload diagnostic session identity is invalid");

        JsonObject state = new JsonObject();
        long now = System.currentTimeMillis();
        state.addProperty("schema_version", SCHEMA_VERSION);
        state.addProperty("upload_disclosure_version", YkaUploadConsent.DISCLOSURE_VERSION);
        state.addProperty("status", "pending");
        state.addProperty("session_id", bundle.manifest().sessionId);
        state.addProperty("diagnostic_session_id", diagnosticSessionId);
        state.addProperty("created_at_epoch_ms", now);
        state.addProperty("updated_at_epoch_ms", now);
        state.addProperty("idempotency_key", UUID.randomUUID().toString());
        state.addProperty("archive_file", archive.getName());
        state.addProperty("archive_size_bytes", bundle.sizeBytes());
        state.addProperty("archive_sha256", bundle.archiveSha256());
        state.addProperty("manifest_json", bundle.manifest().toJson());
        state.addProperty("manifest_sha256", bundle.manifest().sha256());
        state.addProperty("primary_host", primary.hostname());
        state.addProperty("primary_port", primary.port());
        if(fallback != null) {
            state.addProperty("fallback_host", fallback.hostname());
            state.addProperty("fallback_port", fallback.port());
        }
        state.addProperty("attempt_count", 0);
        state.addProperty("retryable", true);
        YkaPendingUploadState pending = new YkaPendingUploadState(root, stateFile, state);
        pending.validate();
        pending.write();
        return pending;
    }

    public static YkaPendingUploadState load(File directory) throws IOException {
        File root = canonicalSession(directory);
        File state = new File(root, FILE_NAME).getCanonicalFile();
        File backup = new File(root, FILE_NAME + ".bak").getCanonicalFile();
        if(!state.isFile() && backup.isFile()) state = backup;
        if(!state.isFile()) throw new IOException("pending upload state is missing");
        JsonElement parsed;
        try {
            parsed = JsonParser.parseString(readBounded(state));
        } catch(RuntimeException error) {
            throw new IOException("pending upload state is invalid JSON", error);
        }
        if(!parsed.isJsonObject()) throw new IOException("pending upload state must be a JSON object");
        YkaPendingUploadState pending = new YkaPendingUploadState(root,
                new File(root, FILE_NAME).getCanonicalFile(), parsed.getAsJsonObject());
        pending.validate();
        return pending;
    }

    public synchronized YkaUploadBundle bundle() throws IOException {
        validate();
        String archiveName = requiredString("archive_file");
        if(archiveName.contains("/") || archiveName.contains("\\") || archiveName.contains(".."))
            throw new IOException("pending archive name is unsafe");
        File archive = new File(directory, archiveName).getCanonicalFile();
        if(!isInside(directory, archive) || !archive.isFile())
            throw new IOException("pending upload archive is missing");
        long expectedSize = requiredLong("archive_size_bytes");
        if(expectedSize < 1 || archive.length() != expectedSize)
            throw new IOException("pending upload archive size changed");
        String expectedSha256 = requiredSha256("archive_sha256");
        if(!expectedSha256.equalsIgnoreCase(YkaUploadBundleBuilder.sha256(archive)))
            throw new IOException("pending upload archive hash changed");
        String manifestJson = requiredString("manifest_json");
        YkaUploadManifest manifest = YkaUploadManifest.fromJson(manifestJson);
        if(!requiredSha256("manifest_sha256").equalsIgnoreCase(manifest.sha256()))
            throw new IOException("pending upload manifest hash changed");
        if(!manifest.sessionId.equals(requiredString("session_id")))
            throw new IOException("pending upload session identity changed");
        return new YkaUploadBundle(archive, manifest, expectedSha256);
    }

    public synchronized String idempotencyKey() throws IOException {
        String key = requiredString("idempotency_key");
        if(!key.matches("[A-Za-z0-9_-]{8,128}"))
            throw new IOException("pending upload idempotency key is invalid");
        return key;
    }

    public synchronized String diagnosticSessionId() throws IOException {
        String sessionId = requiredString("diagnostic_session_id");
        if(!sessionId.matches("[A-Za-z0-9_-]{8,128}")
                || !sessionId.equals(requiredString("session_id")))
            throw new IOException("pending diagnostic session identity changed");
        return sessionId;
    }

    public synchronized YkaCollectorEndpoint primary() throws IOException {
        return new YkaCollectorEndpoint(requiredString("primary_host"), requiredPort("primary_port"), false);
    }

    public synchronized YkaCollectorEndpoint fallback() throws IOException {
        JsonElement host = value.get("fallback_host");
        JsonElement port = value.get("fallback_port");
        if((host == null || host.isJsonNull()) && (port == null || port.isJsonNull()))
            return null;
        if(host == null || host.isJsonNull() || port == null || port.isJsonNull())
            throw new IOException("pending fallback collector is incomplete");
        return new YkaCollectorEndpoint(requiredString("fallback_host"),
                requiredPort("fallback_port"), true);
    }

    public synchronized YkaCollectorEndpoint boundEndpoint() throws IOException {
        JsonElement host = value.get("bound_host");
        if(host == null || host.isJsonNull()) return null;
        String hostname = requiredString("bound_host");
        int port = requiredPort("bound_port");
        YkaCollectorEndpoint primary = primary();
        if(sameEndpoint(primary, hostname, port)) return primary;
        YkaCollectorEndpoint fallback = fallback();
        if(fallback != null && sameEndpoint(fallback, hostname, port)) return fallback;
        throw new IOException("pending upload is bound to an unknown collector");
    }

    public synchronized void markUploading() throws IOException {
        value.addProperty("status", "uploading");
        value.addProperty("attempt_count", Math.addExact(requiredLong("attempt_count"), 1));
        value.addProperty("retryable", true);
        value.remove("last_error_type");
        value.remove("last_error_message");
        value.remove("retry_after_seconds");
        value.remove("retry_after_epoch_ms");
        touchAndWrite();
    }

    public synchronized void markEndpointCommitted(YkaCollectorEndpoint endpoint) throws IOException {
        YkaCollectorEndpoint primary = primary();
        YkaCollectorEndpoint fallback = fallback();
        if(!sameEndpoint(endpoint, primary)
                && (fallback == null || !sameEndpoint(endpoint, fallback)))
            throw new IOException("refusing to bind an unknown collector");
        value.addProperty("bound_host", endpoint.hostname());
        value.addProperty("bound_port", endpoint.port());
        value.addProperty("bound_is_fallback", endpoint.isFallback());
        touchAndWrite();
    }

    public synchronized void clearBoundEndpoint() throws IOException {
        value.remove("bound_host");
        value.remove("bound_port");
        value.remove("bound_is_fallback");
        touchAndWrite();
    }

    public synchronized void markFailed(Throwable error) throws IOException {
        int failures = Math.min(consecutiveFailures() + 1, MAX_CONSECUTIVE_FAILURES);
        boolean retryable = failures < MAX_CONSECUTIVE_FAILURES
                && (!(error instanceof YkaUploadHttpException)
                || ((YkaUploadHttpException) error).canRetry());
        value.addProperty("status", "failed");
        value.addProperty("consecutive_failures", failures);
        value.addProperty("retryable", retryable);
        value.addProperty("last_error_type", error.getClass().getName());
        value.addProperty("last_error_message", safeMessage(error));
        if(retryable) setRetryDelay(MIN_RETRY_DELAY_SECONDS << (failures - 1));
        else {
            value.remove("retry_after_seconds");
            value.remove("retry_after_epoch_ms");
        }
        touchAndWrite();
    }

    public synchronized long markRateLimited(YkaUploadProtocol.DailyLimit limit) throws IOException {
        value.addProperty("status", "rate_limited");
        value.addProperty("retryable", true);
        value.remove("consecutive_failures");
        value.addProperty("remaining_daily_uploads", limit.remainingDailyUploads);
        long retryAfter = limit.retryAfterSeconds < 0
                ? MIN_RETRY_DELAY_SECONDS : limit.retryAfterSeconds;
        setRetryDelay(retryAfter);
        touchAndWrite();
        return retryAfter;
    }

    private void setRetryDelay(long seconds) {
        long now = System.currentTimeMillis();
        long delayMs = TimeUnit.SECONDS.toMillis(seconds);
        long retryAt = delayMs > Long.MAX_VALUE - now ? Long.MAX_VALUE : now + delayMs;
        value.addProperty("retry_after_seconds", seconds);
        value.addProperty("retry_after_epoch_ms", retryAt);
    }

    public synchronized boolean retryAllowed(long nowEpochMillis) throws IOException {
        JsonElement retry = value.get("retry_after_epoch_ms");
        return isRetryable() && (retry == null || retry.isJsonNull()
                || nowEpochMillis >= requiredLong("retry_after_epoch_ms"));
    }

    synchronized boolean isRetryable() {
        JsonElement retryable = value.get("retryable");
        return retryable == null || retryable.isJsonNull() || retryable.getAsBoolean();
    }

    private int consecutiveFailures() throws IOException {
        if(!value.has("consecutive_failures")) return 0;
        int failures = requiredInt("consecutive_failures");
        if(failures < 0 || failures > MAX_CONSECUTIVE_FAILURES)
            throw new IOException("invalid consecutive upload failures");
        return failures;
    }

    public synchronized boolean usesCurrentDisclosure() {
        try {
            JsonElement version = value.get("upload_disclosure_version");
            return version != null && !version.isJsonNull()
                    && version.getAsInt() == YkaUploadConsent.DISCLOSURE_VERSION;
        } catch(RuntimeException invalidVersion) {
            return false;
        }
    }

    public synchronized long attemptCount() throws IOException {
        return requiredLong("attempt_count");
    }

    public File directory() { return directory; }

    private void validate() throws IOException {
        if(requiredInt("schema_version") != SCHEMA_VERSION)
            throw new IOException("unsupported pending upload state schema");
        String status = requiredString("status");
        if(!status.equals("pending") && !status.equals("uploading")
                && !status.equals("failed") && !status.equals("rate_limited"))
            throw new IOException("invalid pending upload state");
        idempotencyKey();
        diagnosticSessionId();
        primary();
        fallback();
        long createdAt = requiredLong("created_at_epoch_ms");
        long updatedAt = requiredLong("updated_at_epoch_ms");
        if(createdAt <= 0 || updatedAt < createdAt)
            throw new IOException("invalid pending upload timestamps");
        if(requiredLong("attempt_count") < 0)
            throw new IOException("invalid pending upload attempt count");
        consecutiveFailures();
        JsonElement retryable = value.get("retryable");
        if(retryable != null && (!retryable.isJsonPrimitive()
                || !retryable.getAsJsonPrimitive().isBoolean()))
            throw new IOException("invalid pending upload retry eligibility");
    }

    private void touchAndWrite() throws IOException {
        value.addProperty("updated_at_epoch_ms",
                Math.max(System.currentTimeMillis(), requiredLong("created_at_epoch_ms")));
        write();
    }

    private void write() throws IOException {
        File temp = new File(directory, FILE_NAME + ".tmp");
        File backup = new File(directory, FILE_NAME + ".bak");
        byte[] encoded = GSON.toJson(value).getBytes(StandardCharsets.UTF_8);
        try(FileOutputStream output = new FileOutputStream(temp, false)) {
            output.write(encoded);
            output.flush();
            output.getFD().sync();
        }
        if(backup.exists() && !backup.delete())
            throw new IOException("could not replace pending upload state backup");
        if(stateFile.exists() && !stateFile.renameTo(backup))
            throw new IOException("could not back up pending upload state");
        if(!temp.renameTo(stateFile)) {
            if(backup.isFile()) backup.renameTo(stateFile);
            throw new IOException("could not commit pending upload state");
        }
        if(backup.exists() && !backup.delete()) backup.deleteOnExit();
    }

    private int requiredPort(String name) throws IOException {
        long port = requiredLong(name);
        if(port < 1 || port > 65535) throw new IOException("invalid pending collector port");
        return (int) port;
    }

    private int requiredInt(String name) throws IOException {
        long value = requiredLong(name);
        if(value < Integer.MIN_VALUE || value > Integer.MAX_VALUE)
            throw new IOException("pending upload field is out of range: " + name);
        return (int) value;
    }

    private long requiredLong(String name) throws IOException {
        try {
            JsonElement field = value.get(name);
            if(field == null || field.isJsonNull()) throw new IOException("missing " + name);
            return field.getAsLong();
        } catch(IOException error) {
            throw error;
        } catch(RuntimeException error) {
            throw new IOException("invalid pending upload field: " + name, error);
        }
    }

    private String requiredString(String name) throws IOException {
        try {
            JsonElement field = value.get(name);
            if(field == null || field.isJsonNull()) throw new IOException("missing " + name);
            String result = field.getAsString();
            if(result.trim().isEmpty()) throw new IOException("empty " + name);
            return result;
        } catch(IOException error) {
            throw error;
        } catch(RuntimeException error) {
            throw new IOException("invalid pending upload field: " + name, error);
        }
    }

    private String requiredSha256(String name) throws IOException {
        String hash = requiredString(name);
        if(!hash.matches("[0-9a-fA-F]{64}"))
            throw new IOException("invalid pending upload hash: " + name);
        return hash;
    }

    private static File canonicalSession(File directory) throws IOException {
        if(directory == null) throw new IOException("upload session directory is missing");
        File root = directory.getCanonicalFile();
        if(!root.isDirectory()) throw new IOException("upload session directory is missing");
        return root;
    }

    private static String readBounded(File source) throws IOException {
        if(source.length() < 1 || source.length() > MAX_STATE_BYTES)
            throw new IOException("pending upload state size is invalid");
        try(InputStream input = new FileInputStream(source);
            ByteArrayOutputStream output = new ByteArrayOutputStream((int) source.length())) {
            byte[] buffer = new byte[8192];
            int total = 0;
            for(int read; (read = input.read(buffer)) >= 0;) {
                total += read;
                if(total > MAX_STATE_BYTES) throw new IOException("pending upload state is too large");
                output.write(buffer, 0, read);
            }
            return output.toString(StandardCharsets.UTF_8.name());
        }
    }

    private static boolean isInside(File root, File child) {
        return child.getPath().startsWith(root.getPath() + File.separator);
    }

    private static boolean sameEndpoint(YkaCollectorEndpoint left, YkaCollectorEndpoint right) {
        return sameEndpoint(left, right.hostname(), right.port());
    }

    private static boolean sameEndpoint(YkaCollectorEndpoint left, String hostname, int port) {
        return left.hostname().equalsIgnoreCase(hostname) && left.port() == port;
    }

    private static String safeMessage(Throwable error) {
        String message = error.getMessage();
        return message == null || message.trim().isEmpty()
                ? error.getClass().getSimpleName() : message;
    }
}
