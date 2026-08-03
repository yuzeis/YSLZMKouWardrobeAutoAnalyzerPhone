package com.emanuelef.remote_capture.yka.upload;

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
                throw new IOException("raw upload exceeds configured input limit of "
                        + maxInputBytes + " bytes");
            if ("capture.pcapng".equals(source.getKey())) {
                if (length > MAX_CAPTURE_INPUT_BYTES - declaredCapture)
                    throw new IOException("capture.pcapng exceeds the hard 112 MiB limit");
                declaredCapture += length;
            } else {
                if (length > MAX_AUXILIARY_INPUT_BYTES - declaredAuxiliary)
                    throw new IOException("upload auxiliary files exceed the hard 16 MiB limit");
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
                    throw new IOException("raw upload exceeds configured input limit of "
                            + maxInputBytes + " bytes while snapshotting manifest.json");
                if (manifestBytes.length > MAX_AUXILIARY_INPUT_BYTES - writtenAuxiliary)
                    throw new IOException("upload auxiliary files exceed the hard 16 MiB limit");
                writeBytes(zip, "manifest.json", manifestBytes);
            }
            long archiveBytes = archive.length();
            if (archiveBytes > maxArchiveBytes)
                throw new IOException("upload ZIP exceeds configured archive limit: actual "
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

    private static YkaUploadManifest.Entry writeFile(ZipOutputStream zip, String archivePath,
                                                     File source, long remainingBytes,
                                                     long maxInputBytes, long categoryRemaining,
                                                     boolean capture)
            throws IOException {
        zip.putNextEntry(new ZipEntry(archivePath));
        MessageDigest digest = sha256Digest();
        long written = 0;
        try (InputStream in = new BufferedInputStream(new FileInputStream(source))) {
            byte[] buffer = new byte[BUFFER_SIZE];
            for (int read; (read = in.read(buffer)) >= 0;) {
                if (read > remainingBytes - written)
                    throw new IOException("raw upload exceeds configured input limit of "
                            + maxInputBytes + " bytes while snapshotting " + archivePath);
                if (read > categoryRemaining - written)
                    throw new IOException(capture
                            ? "capture.pcapng exceeds the hard 112 MiB limit"
                            : "upload auxiliary files exceed the hard 16 MiB limit");
                zip.write(buffer, 0, read);
                digest.update(buffer, 0, read);
                written += read;
            }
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
