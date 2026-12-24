package com.emanuelef.remote_capture.yka.upload;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.io.BufferedInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import java.util.zip.ZipOutputStream;

/** Builds one bounded, streaming ZIP with all raw diagnostics named by the upload contract. */
public final class YkaUploadBundleBuilder {
    public static final long DEFAULT_MAX_INPUT_BYTES = 128L * 1024L * 1024L;
    public static final long DEFAULT_MAX_ARCHIVE_BYTES = 128L * 1024L * 1024L;
    public static final long MAX_CAPTURE_INPUT_BYTES = 112L * 1024L * 1024L;
    public static final long MAX_AUXILIARY_INPUT_BYTES = 16L * 1024L * 1024L;
    private static final List<String> CORE_REQUIRED_PATHS = Collections.unmodifiableList(Arrays.asList(
            "capture.pcapng", "device.json", "app.json", "game.json", "config/effective.json",
            "streams/index.json", "frames.ndjson", "analysis-report.json", "runtime.log",
            "exceptions.log", "consent.json"));
    public static final List<String> REQUIRED_PATHS = Collections.unmodifiableList(Arrays.asList(
            "capture.pcapng", "device.json", "app.json", "game.json", "config/effective.json",
            "streams/index.json", "frames.ndjson", "analysis-report.json", "runtime.log",
            "exceptions.log", "consent.json", "canonical.json", "import-code.json"));
    public static final List<String> FAILED_REQUIRED_PATHS = CORE_REQUIRED_PATHS;
    private static final int BUFFER_SIZE = 64 * 1024;
    private static final int MAX_CONSENT_BYTES = 1024 * 1024;
    private static final String CONSENT_PATH = "consent.json";
    private static final String MANIFEST_PATH = "manifest.json";

    private final String sessionId;
    private final long createdAtEpochMillis;
    private final YkaPrivateUploadStore store;
    private final long maxInputBytes;
    private final long maxArchiveBytes;
    private final String analysisStatus;
    private final String failureReason;
    private final Map<String, File> sources = new LinkedHashMap<>();

    public YkaUploadBundleBuilder(String sessionId, long createdAtEpochMillis, YkaPrivateUploadStore store) {
        this(sessionId, createdAtEpochMillis, store, DEFAULT_MAX_INPUT_BYTES);
    }

    public YkaUploadBundleBuilder(String sessionId, long createdAtEpochMillis, YkaPrivateUploadStore store,
                                  long maxInputBytes) {
        this(sessionId, createdAtEpochMillis, store, maxInputBytes,
                DEFAULT_MAX_ARCHIVE_BYTES,
                YkaUploadManifest.ANALYSIS_STATUS_SUCCESS, null);
    }

    YkaUploadBundleBuilder(String sessionId, long createdAtEpochMillis,
                           YkaPrivateUploadStore store, long maxInputBytes,
                           long maxArchiveBytes) {
        this(sessionId, createdAtEpochMillis, store, maxInputBytes, maxArchiveBytes,
                YkaUploadManifest.ANALYSIS_STATUS_SUCCESS, null);
    }

    public YkaUploadBundleBuilder(String sessionId, long createdAtEpochMillis,
                                  YkaPrivateUploadStore store, String analysisStatus,
                                  String failureReason) {
        this(sessionId, createdAtEpochMillis, store, DEFAULT_MAX_INPUT_BYTES,
                DEFAULT_MAX_ARCHIVE_BYTES,
                analysisStatus, failureReason);
    }

    private YkaUploadBundleBuilder(String sessionId, long createdAtEpochMillis,
                                   YkaPrivateUploadStore store, long maxInputBytes,
                                   long maxArchiveBytes,
                                   String analysisStatus, String failureReason) {
        this.sessionId = Objects.requireNonNull(sessionId, "sessionId");
        this.createdAtEpochMillis = createdAtEpochMillis;
        this.store = Objects.requireNonNull(store, "store");
        if (maxInputBytes < 1) throw new IllegalArgumentException("maxInputBytes must be positive");
        if (maxInputBytes > DEFAULT_MAX_INPUT_BYTES)
            throw new IllegalArgumentException("maxInputBytes exceeds the hard 128 MiB limit");
        if (maxArchiveBytes < 1) throw new IllegalArgumentException("maxArchiveBytes must be positive");
        if (maxArchiveBytes > DEFAULT_MAX_ARCHIVE_BYTES)
            throw new IllegalArgumentException("maxArchiveBytes exceeds the hard 128 MiB limit");
        this.maxInputBytes = maxInputBytes;
        this.maxArchiveBytes = maxArchiveBytes;
        if(!YkaUploadManifest.ANALYSIS_STATUS_SUCCESS.equals(analysisStatus)
                && !YkaUploadManifest.ANALYSIS_STATUS_FAILED.equals(analysisStatus))
            throw new IllegalArgumentException("unsupported analysis status");
        if(YkaUploadManifest.ANALYSIS_STATUS_FAILED.equals(analysisStatus)
                && (failureReason == null || failureReason.trim().isEmpty()))
            throw new IllegalArgumentException("failed analysis requires a failure reason");
        this.analysisStatus = analysisStatus;
        this.failureReason = failureReason;
    }

    public List<String> requiredPaths() {
        return YkaUploadManifest.ANALYSIS_STATUS_FAILED.equals(analysisStatus)
                ? FAILED_REQUIRED_PATHS : REQUIRED_PATHS;
    }

    public YkaUploadBundleBuilder add(String archivePath, File source) {
        validatePath(archivePath);
        if (sources.put(archivePath, Objects.requireNonNull(source, "source")) != null)
            throw new IllegalArgumentException("duplicate upload path: " + archivePath);
        return this;
    }

    public YkaUploadBundle build() throws IOException {
        Set<String> missing = new LinkedHashSet<>(requiredPaths());
        missing.removeAll(sources.keySet());
        if (!missing.isEmpty()) throw new IOException("missing required raw upload files: " + missing);

        long declaredTotal = 0;
        long declaredCapture = 0;
        long declaredAuxiliary = 0;
        for (Map.Entry<String, File> source : sources.entrySet()) {
            File file = source.getValue();
            if (!file.isFile()) throw new IOException("upload source is not a regular file: " + source.getKey());
            long length = file.length();
            if (length > maxInputBytes - declaredTotal)
                throw new YkaUploadTooLargeException("raw upload exceeds configured input limit of "
                        + maxInputBytes + " bytes");
            if ("capture.pcapng".equals(source.getKey())) {
                if (length > MAX_CAPTURE_INPUT_BYTES - declaredCapture)
                    throw new YkaUploadTooLargeException("capture.pcapng exceeds the hard 112 MiB limit");
                declaredCapture += length;
            } else {
                if (length > MAX_AUXILIARY_INPUT_BYTES - declaredAuxiliary)
                    throw new YkaUploadTooLargeException("upload auxiliary files exceed the hard 16 MiB limit");
                declaredAuxiliary += length;
            }
            declaredTotal += length;
        }

        File archive = store.createArchive(sessionId);
        boolean complete = false;
        Throwable failure = null;
        try {
            List<YkaUploadManifest.Entry> entries = new ArrayList<>();
            long writtenTotal = 0;
            YkaUploadManifest manifest;
            try (ZipOutputStream zip = new ZipOutputStream(new FileOutputStream(archive))) {
                long writtenCapture = 0;
                long writtenAuxiliary = 0;
                for (Map.Entry<String, File> source : sources.entrySet()) {
                    boolean capture = "capture.pcapng".equals(source.getKey());
                    long categoryWritten = capture ? writtenCapture : writtenAuxiliary;
                    long categoryLimit = capture
                            ? MAX_CAPTURE_INPUT_BYTES : MAX_AUXILIARY_INPUT_BYTES;
                    YkaUploadManifest.Entry entry = writeFile(zip, source.getKey(),
                            source.getValue(), maxInputBytes - writtenTotal, maxInputBytes,
                            categoryLimit - categoryWritten, capture);
                    entries.add(entry);
                    writtenTotal += entry.sizeBytes;
                    if(capture) writtenCapture += entry.sizeBytes;
                    else writtenAuxiliary += entry.sizeBytes;
                }
                manifest = new YkaUploadManifest(sessionId, createdAtEpochMillis,
                        entries, analysisStatus, failureReason);
                byte[] manifestBytes = manifest.toJson().getBytes(StandardCharsets.UTF_8);
                if (manifestBytes.length > maxInputBytes - writtenTotal)
                    throw new YkaUploadTooLargeException("raw upload exceeds configured input limit of "
                            + maxInputBytes + " bytes while snapshotting manifest.json");
                if (manifestBytes.length > MAX_AUXILIARY_INPUT_BYTES - writtenAuxiliary)
                    throw new YkaUploadTooLargeException("upload auxiliary files exceed the hard 16 MiB limit");
                writeBytes(zip, MANIFEST_PATH, manifestBytes);
            }
            long archiveBytes = archive.length();
            if (archiveBytes > maxArchiveBytes)
                throw new YkaUploadTooLargeException("upload ZIP exceeds configured archive limit: actual "
                        + archiveBytes + " bytes, limit " + maxArchiveBytes + " bytes");
            YkaUploadBundle bundle = new YkaUploadBundle(archive, manifest,
                    sha256(archive), archiveBytes);
            complete = true;
            return bundle;
        } catch (IOException | RuntimeException | Error error) {
            failure = error;
            throw error;
        } finally {
            if (!complete) {
                IOException cleanupFailure = discardRejectedArchive(archive);
                if (cleanupFailure != null) {
                    if (failure != null) failure.addSuppressed(cleanupFailure);
                    else throw cleanupFailure;
                }
            }
        }
    }

    static YkaUploadBundle resealCollectorConsent(YkaUploadBundle original, File replacement,
                                                  YkaCollectorEndpoint oldPrimary,
                                                  YkaCollectorEndpoint oldFallback,
                                                  YkaCollectorEndpoint official,
                                                  long acceptedAtEpochMillis) throws IOException {
        if(original.sizeBytes() > DEFAULT_MAX_ARCHIVE_BYTES)
            throw new IOException("pending upload ZIP exceeds the hard archive limit");
        YkaUploadManifest originalManifest = original.manifest();
        YkaUploadManifest manifest;
        List<YkaUploadManifest.Entry> entries = new ArrayList<>();
        Set<String> paths = new LinkedHashSet<>();
        long originalAuxiliary = 0;
        long renewedAuxiliary = 0;
        try(ZipInputStream input = new ZipInputStream(new BufferedInputStream(
                    new FileInputStream(original.archive())));
                FileOutputStream rawOutput = new FileOutputStream(replacement);
                ZipOutputStream output = new ZipOutputStream(rawOutput)) {
            for(YkaUploadManifest.Entry entry : originalManifest.files) {
                try {
                    validatePath(entry.path);
                } catch(IllegalArgumentException error) {
                    throw new IOException("pending upload manifest contains an unsafe path", error);
                }
                if(MANIFEST_PATH.equals(entry.path) || !paths.add(entry.path))
                    throw new IOException("pending upload manifest contains a duplicate entry");
                requireZipEntry(input, entry.path);
                boolean capture = "capture.pcapng".equals(entry.path);
                long originalRemaining = capture ? MAX_CAPTURE_INPUT_BYTES
                        : MAX_AUXILIARY_INPUT_BYTES - originalAuxiliary;
                if(entry.sizeBytes > originalRemaining)
                    throw new IOException("pending upload exceeds a hard input capacity limit");
                if(!capture) originalAuxiliary += entry.sizeBytes;

                YkaUploadManifest.Entry renewed;
                long renewedRemaining = capture ? MAX_CAPTURE_INPUT_BYTES
                        : MAX_AUXILIARY_INPUT_BYTES - renewedAuxiliary;
                if(CONSENT_PATH.equals(entry.path)) {
                    if(entry.sizeBytes > MAX_CONSENT_BYTES)
                        throw new IOException("pending consent record is too large");
                    byte[] originalConsent = verifiedBytes(input, (int) entry.sizeBytes,
                            entry.sha256, entry.path);
                    byte[] renewedConsent = renewConsent(originalConsent, oldPrimary, oldFallback,
                            official, acceptedAtEpochMillis);
                    if(renewedConsent.length > renewedRemaining)
                        throw new IOException("renewed consent exceeds the hard auxiliary limit");
                    writeBytes(output, entry.path, renewedConsent);
                    renewed = new YkaUploadManifest.Entry(entry.path, renewedConsent.length,
                            sha256(renewedConsent));
                } else {
                    if(entry.sizeBytes > renewedRemaining)
                        throw new IOException("pending upload exceeds a hard input capacity limit");
                    YkaUploadManifest.Entry copied = writeStream(output, entry.path, input,
                            entry.sizeBytes, DEFAULT_MAX_INPUT_BYTES, renewedRemaining, capture);
                    if(copied.sizeBytes != entry.sizeBytes
                            || !entry.sha256.equalsIgnoreCase(copied.sha256))
                        throw new IOException("pending upload entry does not match its manifest: "
                                + entry.path);
                    renewed = entry;
                }
                entries.add(renewed);
                if(!capture) renewedAuxiliary += renewed.sizeBytes;
            }
            List<String> required = YkaUploadManifest.ANALYSIS_STATUS_FAILED.equals(
                    originalManifest.analysisStatus) ? FAILED_REQUIRED_PATHS : REQUIRED_PATHS;
            if(!paths.containsAll(required))
                throw new IOException("pending upload ZIP is missing required diagnostics");

            requireZipEntry(input, MANIFEST_PATH);
            byte[] originalManifestBytes = originalManifest.toJson().getBytes(StandardCharsets.UTF_8);
            if(originalManifestBytes.length > MAX_AUXILIARY_INPUT_BYTES - originalAuxiliary)
                throw new IOException("pending upload manifest exceeds the hard auxiliary limit");
            verifiedBytes(input, originalManifestBytes.length, sha256(originalManifestBytes), MANIFEST_PATH);
            if(input.getNextEntry() != null)
                throw new IOException("pending upload ZIP contains an unlisted entry");

            manifest = new YkaUploadManifest(originalManifest.sessionId,
                    originalManifest.createdAtEpochMillis, entries, originalManifest.analysisStatus,
                    originalManifest.failureReason);
            byte[] manifestBytes = manifest.toJson().getBytes(StandardCharsets.UTF_8);
            if(manifestBytes.length > MAX_AUXILIARY_INPUT_BYTES - renewedAuxiliary)
                throw new IOException("renewed manifest exceeds the hard auxiliary limit");
            writeBytes(output, MANIFEST_PATH, manifestBytes);
            output.finish();
            output.flush();
            rawOutput.getFD().sync();
        }
        long archiveBytes = replacement.length();
        if(archiveBytes > DEFAULT_MAX_ARCHIVE_BYTES)
            throw new IOException("renewed upload ZIP exceeds the hard archive limit");
        return new YkaUploadBundle(replacement, manifest, sha256(replacement), archiveBytes);
    }

    private static void requireZipEntry(ZipInputStream input, String path) throws IOException {
        ZipEntry entry = input.getNextEntry();
        if(entry == null || entry.isDirectory() || !path.equals(entry.getName()))
            throw new IOException("pending upload ZIP does not match its manifest: " + path);
    }

    private static byte[] verifiedBytes(InputStream input, int size, String digest, String path)
            throws IOException {
        byte[] bytes = new byte[size];
        int offset = 0;
        while(offset < size) {
            int read = input.read(bytes, offset, size - offset);
            if(read < 0) break;
            offset += read;
        }
        if(offset != size || input.read() != -1 || !digest.equalsIgnoreCase(sha256(bytes)))
            throw new IOException("pending upload entry does not match its manifest: " + path);
        return bytes;
    }

    private static byte[] renewConsent(byte[] bytes, YkaCollectorEndpoint oldPrimary,
                                       YkaCollectorEndpoint oldFallback,
                                       YkaCollectorEndpoint official,
                                       long acceptedAtEpochMillis) throws IOException {
        try {
            JsonObject consent = JsonParser.parseString(new String(bytes, StandardCharsets.UTF_8))
                    .getAsJsonObject();
            JsonElement fallbackHost = consent.get("consented_fallback_host");
            String expectedScope = "complete_unredacted_yka_diagnostic_upload_v"
                    + YkaUploadConsent.DISCLOSURE_VERSION;
            String expectedVersion = Integer.toString(YkaUploadConsent.DISCLOSURE_VERSION);
            String expectedFallbackHost = oldFallback == null ? "" : oldFallback.hostname();
            int expectedFallbackPort = oldFallback == null ? 0 : oldFallback.port();
            String actualFallback = fallbackHost == null || fallbackHost.isJsonNull()
                    ? "" : fallbackHost.getAsString();
            if(!expectedScope.equals(consent.get("consent_scope").getAsString())
                    || !consent.getAsJsonPrimitive("disclosure_version").isNumber()
                    || !expectedVersion.equals(consent.get("disclosure_version").getAsString())
                    || !consent.getAsJsonPrimitive("accepted").isBoolean()
                    || !consent.get("accepted").getAsBoolean()
                    || consent.get("accepted_at_epoch_ms").getAsLong() <= 0
                    || !oldPrimary.hostname().equalsIgnoreCase(
                            consent.get("consented_primary_host").getAsString())
                    || !Integer.toString(oldPrimary.port()).equals(
                            consent.get("consented_primary_port").getAsString())
                    || !expectedFallbackHost.equalsIgnoreCase(actualFallback)
                    || !Integer.toString(expectedFallbackPort).equals(
                            consent.get("consented_fallback_port").getAsString()))
                throw new IOException("pending consent record does not match the retained routes");

            consent.addProperty("accepted_at_epoch_ms", acceptedAtEpochMillis);
            consent.addProperty("consented_primary_host", official.hostname());
            consent.addProperty("consented_primary_port", official.port());
            consent.addProperty("consented_fallback_host", "");
            consent.addProperty("consented_fallback_port", 0);
            return consent.toString().getBytes(StandardCharsets.UTF_8);
        } catch(RuntimeException error) {
            throw new IOException("pending consent record is invalid", error);
        }
    }

    private static YkaUploadManifest.Entry writeFile(ZipOutputStream zip, String archivePath,
                                                     File source, long remainingBytes,
                                                     long maxInputBytes, long categoryRemaining,
                                                     boolean capture)
            throws IOException {
        try(InputStream in = new BufferedInputStream(new FileInputStream(source))) {
            return writeStream(zip, archivePath, in, remainingBytes, maxInputBytes,
                    categoryRemaining, capture);
        }
    }

    private static YkaUploadManifest.Entry writeStream(ZipOutputStream zip, String archivePath,
                                                       InputStream in, long remainingBytes,
                                                       long maxInputBytes, long categoryRemaining,
                                                       boolean capture) throws IOException {
        zip.putNextEntry(new ZipEntry(archivePath));
        MessageDigest digest = sha256Digest();
        long written = 0;
        byte[] buffer = new byte[BUFFER_SIZE];
        for (int read; (read = in.read(buffer)) >= 0;) {
            if (read > remainingBytes - written)
                throw new YkaUploadTooLargeException("raw upload exceeds configured input limit of "
                        + maxInputBytes + " bytes while snapshotting " + archivePath);
            if (read > categoryRemaining - written)
                throw new YkaUploadTooLargeException(capture
                        ? "capture.pcapng exceeds the hard 112 MiB limit"
                        : "upload auxiliary files exceed the hard 16 MiB limit");
            zip.write(buffer, 0, read);
            digest.update(buffer, 0, read);
            written += read;
        }
        zip.closeEntry();
        return new YkaUploadManifest.Entry(archivePath, written, hex(digest.digest()));
    }

    private static void writeBytes(ZipOutputStream zip, String archivePath, byte[] bytes) throws IOException {
        zip.putNextEntry(new ZipEntry(archivePath));
        zip.write(bytes);
        zip.closeEntry();
    }

    private static IOException discardRejectedArchive(File archive) {
        if (!archive.exists() || archive.delete()) return null;
        IOException truncateFailure = null;
        try (FileOutputStream output = new FileOutputStream(archive, false)) {
            output.flush();
            output.getFD().sync();
        } catch (IOException error) {
            truncateFailure = error;
        }
        if (archive.delete()) return null;
        archive.deleteOnExit();
        IOException cleanupFailure = new IOException(
                "could not immediately remove rejected upload ZIP: " + archive.getName());
        if (truncateFailure != null) cleanupFailure.addSuppressed(truncateFailure);
        return cleanupFailure;
    }

    private static void validatePath(String path) {
        if (path == null || path.isEmpty() || path.startsWith("/") || path.contains("\\") || path.contains(".."))
            throw new IllegalArgumentException("unsafe archive path");
    }

    static String sha256(File file) throws IOException {
        try (InputStream in = new BufferedInputStream(new FileInputStream(file))) {
            MessageDigest digest = sha256Digest();
            byte[] buffer = new byte[BUFFER_SIZE];
            for (int read; (read = in.read(buffer)) >= 0;) digest.update(buffer, 0, read);
            return hex(digest.digest());
        }
    }

    static String sha256(byte[] bytes) {
        return hex(sha256Digest().digest(bytes));
    }

    private static MessageDigest sha256Digest() {
        try { return MessageDigest.getInstance("SHA-256"); }
        catch (NoSuchAlgorithmException error) { throw new AssertionError(error); }
    }

    private static String hex(byte[] bytes) {
        StringBuilder value = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) value.append(String.format(java.util.Locale.ROOT, "%02x", b & 0xff));
        return value.toString();
    }
}
