/*
 * YKAPhone is free software: you can redistribute it and/or modify it under
 * the terms of the GNU General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or any later version.
 */
package com.emanuelef.remote_capture.yka.capture;

import android.content.Context;

import com.emanuelef.remote_capture.CaptureService;
import com.emanuelef.remote_capture.Log;
import com.emanuelef.remote_capture.yka.config.YkaConfigBundle;
import com.emanuelef.remote_capture.yka.config.YkaConfigStore;
import com.emanuelef.remote_capture.yka.pcap.YkaPcapNgPortFilter;
import com.emanuelef.remote_capture.yka.pipeline.YkaCaptureAnalyzer;
import com.emanuelef.remote_capture.yka.profile.YkaCompatibilityProfile;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;

/** Mirrors bounded PCAPNG chunks and completes the export pipeline exactly once. */
public final class YkaAutoCaptureController implements AutoCloseable {
    private static final String TAG = "YkaAutoCapture";
    private static final long ANALYSIS_COALESCE_MS = 75;
    private static final long COMPLETE_STABILITY_PERIOD_MS = 1200;
    private static final int MAX_AUTO_CAPTURE_BYTES = 8 * 1024 * 1024;
    public static final int MAX_SESSION_CAPTURE_BYTES = 256 * 1024 * 1024;

    public interface Listener {
        void onSuccess(YkaAutoCaptureProcessor.Result result);
    }

    private final Object mLock = new Object();
    private final List<byte[]> mCaptureChunks = new ArrayList<>();
    private final ScheduledExecutorService mCoordinator =
            Executors.newSingleThreadScheduledExecutor();
    private final ExecutorService mCandidateWorkers = Executors.newFixedThreadPool(2);
    private final YkaConfigBundle mConfigBundle;
    private final Set<Integer> mServicePorts;
    private final int mPrimaryServicePort;
    private final Listener mListener;
    private int mCaptureBytes;
    private boolean mHeaderAdded;
    private boolean mAnalysisRunning;
    private boolean mCompleted;
    private boolean mClosed;
    private boolean mTruncated;
    private String mLastError;
    private String mCandidateFingerprint;
    private long mCandidateSinceNanos;
    private YkaAutoCaptureProcessor.Result mCandidateResult;
    private ScheduledFuture<?> mPendingTask;
    private boolean mPendingTaskIsAnalysis;
    private long mTaskGeneration;

    public YkaAutoCaptureController(Context context, Listener listener) throws IOException {
        try {
            mConfigBundle = YkaConfigStore.open(context).snapshot();
        } catch(RuntimeException error) {
            throw new IOException("verified YKA configuration is unavailable", error);
        }
        YkaCompatibilityProfile parsedProfile = mConfigBundle.compatibilityProfile();
        mServicePorts = new LinkedHashSet<>(parsedProfile.servicePorts);
        mPrimaryServicePort = mServicePorts.iterator().next();
        mListener = listener;
    }

    public int primaryServicePort() {
        return mPrimaryServicePort;
    }

    static int primaryServicePort(String compatibilityProfileJson) {
        YkaCompatibilityProfile profile =
                YkaCompatibilityProfile.load(compatibilityProfileJson);
        return profile.servicePorts.iterator().next();
    }

    public boolean offer(byte[] chunk) {
        if(chunk == null || chunk.length == 0)
            return false;
        synchronized(mLock) {
            if(mClosed || mCompleted)
                return false;
            if(mTruncated)
                return true;
        }
        byte[] analysisChunk;
        try {
            analysisChunk = YkaPcapNgPortFilter.retainTcpPorts(chunk, mServicePorts);
        } catch(IllegalArgumentException error) {
            Log.w(TAG, "Ignoring malformed live PCAPNG chunk: " + safeMessage(error));
            return true;
        }
        if(analysisChunk.length == 0)
            return true;
        synchronized(mLock) {
            if(mClosed || mCompleted)
                return false;
            if(mTruncated)
                return true;
            if(!mHeaderAdded) {
                byte[] header = CaptureService.getPcapHeader();
                if(header == null || header.length == 0)
                    return true;
                if(wouldExceedCaptureLimit(mCaptureBytes, header.length)) {
                    truncateLocked();
                    return true;
                }
                byte[] immutableHeader = Arrays.copyOf(header, header.length);
                mCaptureChunks.add(immutableHeader);
                mCaptureBytes += immutableHeader.length;
                mHeaderAdded = true;
            }
            if(wouldExceedCaptureLimit(mCaptureBytes, analysisChunk.length)) {
                truncateLocked();
                return true;
            }
            mCaptureChunks.add(analysisChunk);
            mCaptureBytes += analysisChunk.length;
            if(!mAnalysisRunning)
                scheduleAnalysisLocked(ANALYSIS_COALESCE_MS);
            return true;
        }
    }

    private void analyzeLatest(long taskGeneration) {
        List<byte[]> chunks;
        int snapshotLength;
        synchronized(mLock) {
            if(taskGeneration != mTaskGeneration)
                return;
            mPendingTask = null;
            mPendingTaskIsAnalysis = false;
            if(mClosed || mCompleted || mTruncated || !mHeaderAdded)
                return;
            chunks = new ArrayList<>(mCaptureChunks);
            snapshotLength = mCaptureBytes;
            mAnalysisRunning = true;
        }

        byte[] snapshot = assembleSnapshot(chunks, snapshotLength);
        long startedNanos = System.nanoTime();
        analyzeSnapshot(snapshot, snapshotLength, startedNanos);
    }

    private void scheduleAnalysisLocked(long delayMillis) {
        if(mClosed || mCompleted || mTruncated)
            return;
        if(mPendingTask != null && !mPendingTask.isDone()) {
            if(mPendingTaskIsAnalysis)
                return;
            mPendingTask.cancel(false);
        }
        mPendingTaskIsAnalysis = true;
        long taskGeneration = ++mTaskGeneration;
        mPendingTask = mCoordinator.schedule(() -> analyzeLatest(taskGeneration),
                Math.max(0, delayMillis), TimeUnit.MILLISECONDS);
    }

    private void scheduleCompletionCheckLocked(long delayMillis,
                                               String expectedFingerprint,
                                               int expectedLength) {
        if(mClosed || mCompleted || mTruncated)
            return;
        if(mPendingTask != null && !mPendingTask.isDone())
            mPendingTask.cancel(false);
        mPendingTaskIsAnalysis = false;
        long taskGeneration = ++mTaskGeneration;
        mPendingTask = mCoordinator.schedule(
                () -> completeCandidateIfStable(taskGeneration, expectedFingerprint,
                        expectedLength),
                Math.max(1, delayMillis), TimeUnit.MILLISECONDS);
    }

    private void completeCandidateIfStable(long taskGeneration,
                                           String expectedFingerprint,
                                           int expectedLength) {
        Listener listener = null;
        YkaAutoCaptureProcessor.Result result = null;
        long stableMillis = 0;
        synchronized(mLock) {
            if(taskGeneration != mTaskGeneration)
                return;
            mPendingTask = null;
            if(mClosed || mCompleted || mTruncated)
                return;
            if(mCaptureBytes > expectedLength) {
                scheduleAnalysisLocked(ANALYSIS_COALESCE_MS);
                return;
            }
            if(mCandidateResult == null
                    || !expectedFingerprint.equals(mCandidateFingerprint))
                return;
            stableMillis = elapsedMillis(mCandidateSinceNanos);
            long remaining = COMPLETE_STABILITY_PERIOD_MS - stableMillis;
            if(remaining > 0) {
                scheduleCompletionCheckLocked(remaining, expectedFingerprint,
                        expectedLength);
                return;
            }
            mCompleted = true;
            listener = mListener;
            result = mCandidateResult;
        }
        deliverSuccess(listener, result, stableMillis);
    }

    private void analyzeSnapshot(byte[] snapshot, int snapshotLength, long startedNanos) {
        YkaAutoCaptureProcessor.Result result = null;
        try {
            result = YkaAutoCaptureProcessor.processFastest(snapshot, mConfigBundle,
                    mCandidateWorkers);
        } catch(RuntimeException error) {
            String message = error.getClass().getSimpleName() + ": " + safeMessage(error);
            synchronized(mLock) {
                if(!message.equals(mLastError)) {
                    Log.w(TAG, "Automatic export gate not ready: " + message);
                    mLastError = message;
                }
            }
        } catch(Error error) {
            synchronized(mLock) {
                mAnalysisRunning = false;
                clearCandidateLocked();
            }
            throw error;
        }

        long analysisMillis = elapsedMillis(startedNanos);
        Listener listener = null;
        YkaAutoCaptureProcessor.Result completedResult = null;
        long stableMillis = 0;
        synchronized(mLock) {
            mAnalysisRunning = false;
            if(mClosed)
                return;
            if(mTruncated) {
                clearCandidateLocked();
                return;
            }
            boolean hasNewCaptureData = mCaptureBytes > snapshotLength;
            if(result != null) {
                mLastError = null;
                String fingerprint = candidateFingerprint(
                        result.accountBindingSha256,
                        result.canonicalSha256,
                        result.j1Sha256,
                        result.warnings);
                if(!fingerprint.equals(mCandidateFingerprint)) {
                    mCandidateFingerprint = fingerprint;
                    mCandidateSinceNanos = System.nanoTime();
                }
                mCandidateResult = result;
                stableMillis = elapsedMillis(mCandidateSinceNanos);
                if(hasNewCaptureData) {
                    scheduleAnalysisLocked(ANALYSIS_COALESCE_MS);
                } else {
                    long remaining = COMPLETE_STABILITY_PERIOD_MS - stableMillis;
                    if(remaining > 0) {
                        scheduleCompletionCheckLocked(remaining, fingerprint,
                                snapshotLength);
                    } else {
                        mCompleted = true;
                        listener = mListener;
                        completedResult = mCandidateResult;
                    }
                }
            } else {
                clearCandidateLocked();
                if(hasNewCaptureData)
                    scheduleAnalysisLocked(ANALYSIS_COALESCE_MS);
            }
        }

        if(result != null) {
            Log.i(TAG, "Validated " + result.analysisSource + " candidate from "
                    + snapshotLength + " bytes in " + analysisMillis + " ms");
        }
        if(listener != null)
            deliverSuccess(listener, completedResult, stableMillis);
    }

    private void truncateLocked() {
        Log.e(TAG, "Automatic capture exceeded the analysis safety limit");
        mTruncated = true;
        clearCandidateLocked();
        if(mPendingTask != null)
            mPendingTask.cancel(false);
        mPendingTask = null;
        mTaskGeneration++;
    }

    private void clearCandidateLocked() {
        mCandidateFingerprint = null;
        mCandidateSinceNanos = 0;
        mCandidateResult = null;
    }

    private void deliverSuccess(Listener listener,
                                YkaAutoCaptureProcessor.Result result,
                                long stableMillis) {
        synchronized(mLock) {
            if(mClosed || listener == null || result == null)
                return;
        }
        Log.i(TAG, "Automatic export accepted from " + result.analysisSource
                + " after " + stableMillis + " ms stable");
        listener.onSuccess(result);
    }

    static byte[] assembleSnapshot(List<byte[]> chunks, int expectedLength) {
        if(chunks == null || expectedLength < 0)
            throw new IllegalArgumentException("invalid capture snapshot");
        byte[] snapshot = new byte[expectedLength];
        int offset = 0;
        for(byte[] chunk : chunks) {
            if(chunk == null || chunk.length > expectedLength - offset)
                throw new IllegalArgumentException("capture snapshot length mismatch");
            System.arraycopy(chunk, 0, snapshot, offset, chunk.length);
            offset += chunk.length;
        }
        if(offset != expectedLength)
            throw new IllegalArgumentException("capture snapshot length mismatch");
        return snapshot;
    }

    private static long elapsedMillis(long startedNanos) {
        return (System.nanoTime() - startedNanos) / 1_000_000L;
    }

    @Override
    public void close() {
        ScheduledFuture<?> pending;
        synchronized(mLock) {
            mClosed = true;
            pending = mPendingTask;
            mPendingTask = null;
            mTaskGeneration++;
            clearCandidateLocked();
            mCaptureChunks.clear();
            mCaptureBytes = 0;
        }
        if(pending != null)
            pending.cancel(true);
        mCoordinator.shutdownNow();
        mCandidateWorkers.shutdownNow();
    }

    private static String safeMessage(Throwable error) {
        String message = error.getMessage();
        return message == null || message.isBlank() ? "unknown error" : message;
    }

    static String candidateFingerprint(String accountBindingSha256,
                                       String canonicalSha256,
                                       String j1Sha256,
                                       List<String> warnings) {
        return "YKA-CAPTURE-CANDIDATE-V2\n"
                + accountBindingSha256 + "\n"
                + canonicalSha256 + "\n"
                + j1Sha256 + "\n"
                + String.join("\n", warnings);
    }

    static boolean wouldExceedCaptureLimit(int currentBytes, int incomingBytes) {
        return currentBytes < 0 || incomingBytes < 0
                || (long)currentBytes + incomingBytes
                > Math.min(YkaCaptureAnalyzer.MAX_CAPTURE_BYTES, MAX_AUTO_CAPTURE_BYTES);
    }
}
