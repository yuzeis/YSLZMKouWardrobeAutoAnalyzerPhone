package com.emanuelef.remote_capture.yka.upload;

import java.util.Objects;
import java.util.regex.Pattern;

/** Protocol value objects kept independent from the HTTPS implementation for deterministic tests. */
public final class YkaUploadProtocol {
    public static final int MIN_CHUNK_SIZE_BYTES = 16 * 1024;
    public static final int MAX_CHUNK_SIZE_BYTES = 1024 * 1024;
    private static final Pattern CASE_CODE = Pattern.compile(
            "^YKA-[0-9A-F]{24}$");

    private YkaUploadProtocol() {}

    public static final class InitializeRequest {
        public final String idempotencyKey;
        public final String sessionId;
        public final long archiveSizeBytes;
        public final String archiveSha256;
        public final String manifestSha256;

        public InitializeRequest(String idempotencyKey, YkaUploadBundle bundle) {
            this.idempotencyKey = Objects.requireNonNull(idempotencyKey, "idempotencyKey");
            this.sessionId = bundle.manifest().sessionId;
            this.archiveSizeBytes = bundle.sizeBytes();
            this.archiveSha256 = bundle.archiveSha256();
            this.manifestSha256 = bundle.manifest().sha256();
        }
    }

    public static final class InitializeResponse {
        public final String uploadId;
        public final int chunkSizeBytes;
        public final long remainingDailyUploads;
        public final boolean completed;
        public final FinalizeResponse commitAck;
        public final long receivedBytes;
        public final int nextPart;
        private final boolean hasResumePosition;

        public InitializeResponse(String uploadId, int chunkSizeBytes, long remainingDailyUploads) {
            this(uploadId, chunkSizeBytes, remainingDailyUploads, false, null);
        }

        public InitializeResponse(String uploadId, int chunkSizeBytes, long remainingDailyUploads,
                                   boolean completed, FinalizeResponse commitAck) {
            this(uploadId, chunkSizeBytes, remainingDailyUploads, completed, commitAck, 0, 0, false);
        }

        public InitializeResponse(String uploadId, int chunkSizeBytes, long remainingDailyUploads,
                                  long receivedBytes, int nextPart) {
            this(uploadId, chunkSizeBytes, remainingDailyUploads, false, null, receivedBytes, nextPart);
        }

        public InitializeResponse(String uploadId, int chunkSizeBytes, long remainingDailyUploads,
                                  boolean completed, FinalizeResponse commitAck,
                                  long receivedBytes, int nextPart) {
            this(uploadId, chunkSizeBytes, remainingDailyUploads, completed, commitAck,
                    receivedBytes, nextPart, true);
        }

        private InitializeResponse(String uploadId, int chunkSizeBytes, long remainingDailyUploads,
                                   boolean completed, FinalizeResponse commitAck,
                                   long receivedBytes, int nextPart, boolean hasResumePosition) {
            this.uploadId = nonEmpty(uploadId, "uploadId");
            this.chunkSizeBytes = requireChunkSizeBytes(chunkSizeBytes);
            this.remainingDailyUploads = remainingDailyUploads;
            if(completed != (commitAck != null))
                throw new IllegalArgumentException("completed initialize response requires commit ACK");
            this.completed = completed;
            this.commitAck = commitAck;
            if(receivedBytes < 0 || nextPart < 0 || (receivedBytes == 0) != (nextPart == 0)
                    || nextPart > receivedBytes
                    || receivedBytes > (long) nextPart * MAX_CHUNK_SIZE_BYTES)
                throw new IllegalArgumentException("invalid initialize resume position");
            this.receivedBytes = receivedBytes;
            this.nextPart = nextPart;
            this.hasResumePosition = hasResumePosition;
        }

        void requireResumePositionForArchive(long archiveSizeBytes) {
            if(receivedBytes > archiveSizeBytes
                    || (completed && hasResumePosition && receivedBytes != archiveSizeBytes))
                throw new IllegalArgumentException("initialize resume position does not match archive bounds");
        }
    }

    public static final class ChunkRequest {
        public final String uploadId;
        public final int partIndex;
        public final long offsetBytes;
        public final byte[] bytes;
        public final String sha256;

        public ChunkRequest(String uploadId, int partIndex, long offsetBytes, byte[] bytes, String sha256) {
            this.uploadId = nonEmpty(uploadId, "uploadId");
            if (partIndex < 0 || offsetBytes < 0) throw new IllegalArgumentException("invalid chunk position");
            this.partIndex = partIndex;
            this.offsetBytes = offsetBytes;
            this.bytes = Objects.requireNonNull(bytes, "bytes");
            if (bytes.length == 0 || bytes.length > MAX_CHUNK_SIZE_BYTES)
                throw new IllegalArgumentException("invalid upload chunk payload size: "
                        + bytes.length);
            this.sha256 = nonEmpty(sha256, "sha256");
        }
    }

    public static final class FinalizeRequest {
        public final String uploadId;
        public final String archiveSha256;
        public final String manifestSha256;

        public FinalizeRequest(String uploadId, YkaUploadBundle bundle) {
            this.uploadId = nonEmpty(uploadId, "uploadId");
            this.archiveSha256 = bundle.archiveSha256();
            this.manifestSha256 = bundle.manifest().sha256();
        }
    }

    public static final class FinalizeResponse {
        public final String caseCode;
        public final String acknowledgedArchiveSha256;
        public final long expiresAtEpochMillis;

        public FinalizeResponse(String caseCode, String acknowledgedArchiveSha256, long expiresAtEpochMillis) {
            if(!isValidCaseCode(caseCode))
                throw new IllegalArgumentException("invalid YKA case code");
            this.caseCode = caseCode;
            this.acknowledgedArchiveSha256 = nonEmpty(acknowledgedArchiveSha256, "acknowledgedArchiveSha256");
            this.expiresAtEpochMillis = expiresAtEpochMillis;
        }
    }

    static boolean isValidCaseCode(String value) {
        return value != null && CASE_CODE.matcher(value).matches();
    }

    public static final class DailyLimit {
        public final long retryAfterSeconds;
        public final long remainingDailyUploads;

        public DailyLimit(long retryAfterSeconds, long remainingDailyUploads) {
            this.retryAfterSeconds = retryAfterSeconds;
            this.remainingDailyUploads = remainingDailyUploads;
        }
    }

    private static String nonEmpty(String value, String name) {
        if (value == null || value.trim().isEmpty()) throw new IllegalArgumentException(name + " must not be empty");
        return value;
    }

    static int requireChunkSizeBytes(int value) {
        if (value < MIN_CHUNK_SIZE_BYTES || value > MAX_CHUNK_SIZE_BYTES)
            throw new IllegalArgumentException("upload chunk size must be between "
                    + MIN_CHUNK_SIZE_BYTES + " and " + MAX_CHUNK_SIZE_BYTES
                    + " bytes: " + value);
        return value;
    }
}
