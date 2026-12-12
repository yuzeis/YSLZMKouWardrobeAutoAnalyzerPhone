package com.emanuelef.remote_capture.yka.upload;

import java.io.BufferedInputStream;
import java.io.DataInputStream;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InterruptedIOException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.Objects;

/** Upload state machine. Fallback is allowed only for an explicit pre-body endpoint failure. */
public final class YkaUploadClient {
    public enum State { NEW, INITIALIZING, UPLOADING, FINALIZING, COMPLETE, RATE_LIMITED, FAILED }

    private final YkaUploadTransport transport;
    private final YkaCollectorEndpoint primary;
    private final YkaCollectorEndpoint fallback;
    private final String idempotencyKey;
    private final YkaCollectorEndpoint boundEndpoint;
    private final InitializationObserver initializationObserver;
    private State state = State.NEW;

    public interface InitializationObserver {
        /** Durable pre-request binding; invoked before any request body can be submitted. */
        default void onInitializeAttempt(YkaCollectorEndpoint endpoint) throws IOException { }
        void onInitializeCommitted(YkaCollectorEndpoint endpoint) throws IOException;
        default void onNoEndpointCommitted() throws IOException { }
        /** Reports durable bytes at initialization and after each successful chunk. */
        default void onUploadProgress(long confirmedBytes, long totalBytes, int nextPart) { }
        /** Invoked immediately before requesting finalization of a verified archive. */
        default void onFinalizing() { }
    }

    public YkaUploadClient(YkaUploadTransport transport, YkaCollectorEndpoint primary,
                           YkaCollectorEndpoint fallback, String idempotencyKey) {
        this(transport, primary, fallback, idempotencyKey, null, endpoint -> { });
    }

    public YkaUploadClient(YkaUploadTransport transport, YkaCollectorEndpoint primary,
                           YkaCollectorEndpoint fallback, String idempotencyKey,
                           YkaCollectorEndpoint boundEndpoint,
                           InitializationObserver initializationObserver) {
        this.transport = Objects.requireNonNull(transport, "transport");
        this.primary = Objects.requireNonNull(primary, "primary");
        this.fallback = fallback;
        this.idempotencyKey = requireIdempotencyKey(idempotencyKey);
        this.initializationObserver = Objects.requireNonNull(initializationObserver,
                "initializationObserver");
        if (fallback != null && !fallback.isFallback())
            throw new IllegalArgumentException("secondary collector must be marked fallback");
        if(primary.isFallback()) throw new IllegalArgumentException("primary collector must not be marked fallback");
        if(boundEndpoint != null && !sameEndpoint(boundEndpoint, primary)
                && (fallback == null || !sameEndpoint(boundEndpoint, fallback)))
            throw new IllegalArgumentException("bound collector is not a configured endpoint");
        this.boundEndpoint = boundEndpoint;
    }

    public synchronized State state() { return state; }

    public synchronized Result upload(YkaUploadBundle bundle) throws IOException {
        if (state != State.NEW) throw new IllegalStateException("upload client is single-use");
        try {
            validateArchiveSnapshot(bundle);
        } catch (IOException invalidBundle) {
            state = State.FAILED;
            throw invalidBundle;
        }
        YkaUploadProtocol.InitializeRequest init = new YkaUploadProtocol.InitializeRequest(idempotencyKey, bundle);
        state = State.INITIALIZING;
        YkaCollectorEndpoint selected = boundEndpoint == null ? primary : boundEndpoint;
        YkaUploadProtocol.InitializeResponse accepted;
        try {
            // Bind before the request can submit. A process death after the server accepts
            // init must never allow a later retry to switch collectors.
            initializationObserver.onInitializeAttempt(selected);
            accepted = initialize(selected, init);
        } catch (MalformedInitializeResponseException malformedResponse) {
            // A response, even a malformed one, means the initialize request body may already
            // have committed server state. Bind retries to this endpoint so the idempotency key
            // can never be replayed against the other collector.
            commitEndpoint(selected, malformedResponse);
            state = State.FAILED;
            throw malformedResponse;
        } catch (YkaUploadRateLimitException limited) {
            commitEndpoint(selected, limited);
            state = State.RATE_LIMITED;
            return Result.rateLimited(limited.limit());
        } catch (YkaUploadEndpointUnavailableException primaryFailure) {
            if(boundEndpoint != null) {
                state = State.FAILED;
                throw primaryFailure;
            }
            if(fallback == null) {
                clearCommittedEndpoint(primaryFailure);
                state = State.FAILED;
                throw primaryFailure;
            }
            try {
                selected = fallback;
                initializationObserver.onInitializeAttempt(selected);
                accepted = initialize(fallback, init);
            } catch (MalformedInitializeResponseException malformedResponse) {
                malformedResponse.addSuppressed(primaryFailure);
                commitEndpoint(selected, malformedResponse);
                state = State.FAILED;
                throw malformedResponse;
            } catch (YkaUploadRateLimitException limited) {
                commitEndpoint(selected, limited);
                state = State.RATE_LIMITED;
                return Result.rateLimited(limited.limit());
            } catch (YkaUploadEndpointUnavailableException fallbackFailure) {
                fallbackFailure.addSuppressed(primaryFailure);
                clearCommittedEndpoint(fallbackFailure);
                state = State.FAILED;
                throw fallbackFailure;
            } catch (IOException fallbackFailure) {
                fallbackFailure.addSuppressed(primaryFailure);
                state = State.FAILED;
                throw fallbackFailure;
            }
        } catch (IOException ambiguousFailure) {
            commitEndpoint(selected, ambiguousFailure);
            state = State.FAILED;
            throw ambiguousFailure;
        }
        try {
            initializationObserver.onInitializeCommitted(selected);
        } catch(IOException persistenceFailure) {
            state = State.FAILED;
            throw persistenceFailure;
        }
        if(accepted.completed) {
            try {
                requireMatchingAck(bundle, accepted.commitAck);
            } catch(IOException mismatch) {
                state = State.FAILED;
                throw mismatch;
            }
        }

        state = State.UPLOADING;
        try (DataInputStream in = new DataInputStream(
                new BufferedInputStream(new FileInputStream(bundle.archive())))) {
            byte[] buffer = new byte[accepted.chunkSizeBytes];
            MessageDigest archiveDigest = sha256Digest();
            long expectedBytes = bundle.sizeBytes();
            long confirmedBytes = accepted.completed ? expectedBytes : accepted.receivedBytes;
            long offset = 0;
            int part = accepted.nextPart;
            initializationObserver.onUploadProgress(confirmedBytes, expectedBytes, part);
            while(offset < expectedBytes) {
                checkInterrupted();
                boolean confirmed = offset < confirmedBytes;
                long boundary = confirmed ? confirmedBytes : expectedBytes;
                int read = (int) Math.min(buffer.length, boundary - offset);
                in.readFully(buffer, 0, read);
                archiveDigest.update(buffer, 0, read);
                if(!confirmed) {
                    byte[] payload = Arrays.copyOf(buffer, read);
                    transport.uploadChunk(selected, new YkaUploadProtocol.ChunkRequest(
                            accepted.uploadId, part, offset, payload,
                            YkaUploadBundleBuilder.sha256(payload)));
                    part++;
                    initializationObserver.onUploadProgress(offset + read, expectedBytes, part);
                }
                offset += read;
            }
            if(in.read() != -1)
                throw new IOException("upload archive grew after it was validated");
            if (!bundle.archiveSha256().equalsIgnoreCase(hex(archiveDigest.digest())))
                throw new IOException("upload archive hash changed after it was validated");
        } catch (YkaUploadRateLimitException limited) {
            state = State.RATE_LIMITED;
            return Result.rateLimited(limited.limit());
        } catch (IOException failure) {
            state = State.FAILED;
            throw failure;
        }

        if(accepted.completed) {
            state = State.COMPLETE;
            return Result.complete(selected, accepted.commitAck, accepted.remainingDailyUploads);
        }

        state = State.FINALIZING;
        try {
            checkInterrupted();
            initializationObserver.onFinalizing();
            YkaUploadProtocol.FinalizeResponse result = transport.finalizeUpload(selected,
                    new YkaUploadProtocol.FinalizeRequest(accepted.uploadId, bundle));
            requireMatchingAck(bundle, result);
            state = State.COMPLETE;
            return Result.complete(selected, result, accepted.remainingDailyUploads);
        } catch (YkaUploadRateLimitException limited) {
            state = State.RATE_LIMITED;
            return Result.rateLimited(limited.limit());
        } catch (IOException failure) {
            state = State.FAILED;
            throw failure;
        }
    }

    private void commitEndpoint(YkaCollectorEndpoint endpoint, Throwable failure) {
        try { initializationObserver.onInitializeCommitted(endpoint); }
        catch(IOException persistenceFailure) { failure.addSuppressed(persistenceFailure); }
    }

    private YkaUploadProtocol.InitializeResponse initialize(
            YkaCollectorEndpoint endpoint,
            YkaUploadProtocol.InitializeRequest request) throws IOException {
        checkInterrupted();
        try {
            YkaUploadProtocol.InitializeResponse response = transport.initialize(endpoint, request);
            if (response == null) throw new IllegalArgumentException("missing initialize response");
            YkaUploadProtocol.requireChunkSizeBytes(response.chunkSizeBytes);
            response.requireResumePositionForArchive(request.archiveSizeBytes);
            return response;
        } catch (IllegalArgumentException malformedResponse) {
            throw new MalformedInitializeResponseException(
                    "collector returned an invalid initialize response",
                    malformedResponse);
        }
    }

    private static void requireMatchingAck(YkaUploadBundle bundle,
                                           YkaUploadProtocol.FinalizeResponse ack)
            throws IOException {
        if(ack == null || !bundle.archiveSha256().equalsIgnoreCase(ack.acknowledgedArchiveSha256))
            throw new IOException("collector ACK archive hash mismatch");
    }

    private static void checkInterrupted() throws InterruptedIOException {
        if(Thread.currentThread().isInterrupted())
            throw new InterruptedIOException("upload was interrupted");
    }

    private static void validateArchiveSnapshot(YkaUploadBundle bundle) throws IOException {
        Objects.requireNonNull(bundle, "bundle");
        if (!bundle.archive().isFile()) throw new IOException("upload archive is missing");
        if (bundle.sizeBytes() > YkaUploadBundleBuilder.DEFAULT_MAX_ARCHIVE_BYTES)
            throw new IOException("upload archive exceeds the hard 128 MiB limit");
        if (bundle.archive().length() != bundle.sizeBytes())
            throw new IOException("upload archive size changed after it was built");
    }

    private static MessageDigest sha256Digest() {
        try { return MessageDigest.getInstance("SHA-256"); }
        catch (NoSuchAlgorithmException error) { throw new AssertionError(error); }
    }

    private static String hex(byte[] bytes) {
        StringBuilder value = new StringBuilder(bytes.length * 2);
        for (byte b : bytes)
            value.append(String.format(java.util.Locale.ROOT, "%02x", b & 0xff));
        return value.toString();
    }

    private void clearCommittedEndpoint(Throwable failure) {
        try { initializationObserver.onNoEndpointCommitted(); }
        catch(IOException persistenceFailure) { failure.addSuppressed(persistenceFailure); }
    }

    private static boolean sameEndpoint(YkaCollectorEndpoint left, YkaCollectorEndpoint right) {
        return left.hostname().equalsIgnoreCase(right.hostname()) && left.port() == right.port();
    }

    private static final class MalformedInitializeResponseException extends IOException {
        MalformedInitializeResponseException(String message, Throwable cause) {
            super(message, cause);
        }
    }

    private static String requireIdempotencyKey(String value) {
        if(value == null || !value.matches("[A-Za-z0-9_-]{8,128}"))
            throw new IllegalArgumentException("invalid idempotency key");
        return value;
    }

    public static final class Result {
        public final boolean complete;
        public final YkaCollectorEndpoint endpoint;
        public final String caseCode;
        public final long expiresAtEpochMillis;
        public final long remainingDailyUploads;
        public final YkaUploadProtocol.DailyLimit dailyLimit;

        private Result(boolean complete, YkaCollectorEndpoint endpoint, String caseCode,
                       long expiresAtEpochMillis, long remainingDailyUploads,
                       YkaUploadProtocol.DailyLimit dailyLimit) {
            this.complete = complete;
            this.endpoint = endpoint;
            this.caseCode = caseCode;
            this.expiresAtEpochMillis = expiresAtEpochMillis;
            this.remainingDailyUploads = remainingDailyUploads;
            this.dailyLimit = dailyLimit;
        }

        static Result complete(YkaCollectorEndpoint endpoint, YkaUploadProtocol.FinalizeResponse response,
                               long remainingDailyUploads) {
            return new Result(true, endpoint, response.caseCode, response.expiresAtEpochMillis,
                    remainingDailyUploads, null);
        }

        static Result rateLimited(YkaUploadProtocol.DailyLimit limit) {
            return new Result(false, null, null, 0, limit.remainingDailyUploads, limit);
        }
    }
}
