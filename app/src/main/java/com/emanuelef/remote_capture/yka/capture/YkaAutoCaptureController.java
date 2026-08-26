/*
 * YKAPhone is free software: you can redistribute it and/or modify it under
 * the terms of the GNU General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or any later version.
 */
package com.emanuelef.remote_capture.yka.capture;

import android.content.Context;

import androidx.preference.PreferenceManager;

import com.emanuelef.remote_capture.CaptureService;
import com.emanuelef.remote_capture.Log;
import com.emanuelef.remote_capture.model.Prefs;
import com.emanuelef.remote_capture.yka.config.YkaConfigBundle;
import com.emanuelef.remote_capture.yka.config.YkaConfigDictionaryPairStore;
import com.emanuelef.remote_capture.yka.pcap.PcapNgException;
import com.emanuelef.remote_capture.yka.pcap.YkaPcapNgPortFilter;
import com.emanuelef.remote_capture.yka.pipeline.YkaCaptureAnalyzer;
import com.emanuelef.remote_capture.yka.profile.YkaCompatibilityProfile;

import java.io.File;
import java.io.IOException;
import java.util.LinkedHashSet;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;

/** Streams bounded PCAPNG analysis windows and completes the export pipeline exactly once. */
public final class YkaAutoCaptureController implements AutoCloseable {
    private static final String TAG = "YkaAutoCapture";
    public static final String FAILURE_ACCOUNT_IDENTITY_MISSING =
            "ACCOUNT_IDENTITY_MISSING";
    public static final String FAILURE_ACCOUNT_IDENTITY_CONFLICT =
            "ACCOUNT_IDENTITY_CONFLICT";
    public static final String FAILURE_ANALYSIS_CAPACITY =
            "ANALYSIS_CAPACITY_EXHAUSTED";
    private static final long ANALYSIS_COALESCE_MS = 75;
    private static final long ANALYSIS_MAX_WAIT_MS = 500;
    private static final long COMPLETE_STABILITY_PERIOD_MS = 1200;
    private static final int CAPACITY_RETRY_LIMIT = 8;
    static final int ANALYSIS_TIMEOUT_RETRY_LIMIT = 1;
    private static final long CAPACITY_RETRY_BASE_MS = 75;
    private static final long CAPACITY_RETRY_MAX_MS = 1200;
    private static final int MIN_ANALYSIS_GROWTH_BYTES = 64 * 1024;
    public static final int MAX_ANALYSIS_WINDOW_BYTES = 8 * 1024 * 1024;
    public static final int MAX_SESSION_CAPTURE_BYTES = 512 * 1024 * 1024;

    public interface Listener {
        default void onFirstYkaFrame() { }
        void onSuccess(YkaAutoCaptureProcessor.Result result);
        void onFailure(String reason);
    }

    private final Object mLock = new Object();
    private final Object mCallbackLock = new Object();
    private final ScheduledExecutorService mCoordinator =
            Executors.newSingleThreadScheduledExecutor();
    private final ExecutorService mCandidateWorkers =
            YkaFirstSuccessRace.newCandidateExecutor();
    private final YkaConfigBundle mConfigBundle;
    private final YkaConfigDictionaryPairStore.Snapshot mConfigPair;
    private final boolean mCompatibilityMode;
    private final Set<Integer> mServicePorts;
    private final int mPrimaryServicePort;
    private final Listener mListener;
    private final YkaPcapNgRollingSpool mSpool;
    private final byte[] mAnalysisBuffer = new byte[MAX_ANALYSIS_WINDOW_BYTES];
    private long mSessionCaptureBytes;
    private int mLastAnalysisBytes;
    private boolean mHeaderAdded;
    private boolean mAnalysisRunning;
    private boolean mCompleted;
    private boolean mClosed;
    private boolean mFirstYkaFrameReported;
    private boolean mSessionLimitReached;
    private boolean mFinalizingCandidate;
    private boolean mTerminalCallbackDelivered;
    private String mLastError;
    private String mCandidateFingerprint;
    private long mCandidateSinceNanos;
    private long mCandidateCaptureGeneration;
    private int mCandidateConfirmations;
    private YkaAutoCaptureProcessor.Result mCandidateResult;
    private ScheduledFuture<?> mPendingTask;
    private boolean mPendingTaskIsAnalysis;
    private long mTaskGeneration;
    private long mCaptureGeneration;
    private long mLastAnalyzedCaptureGeneration;
    private int mNextAnalysisBytes;
    private int mCapacityRetries;
    private int mAnalysisTimeoutRetries;

    public YkaAutoCaptureController(Context context, Listener listener) throws IOException {
        mCompatibilityMode = Prefs.isYkaCompatibilityMode(
                PreferenceManager.getDefaultSharedPreferences(context));
        try {
            mConfigPair = YkaConfigDictionaryPairStore.open(context).snapshot();
            mConfigBundle = mConfigPair.config();
        } catch(RuntimeException error) {
            throw new IOException(
                    "verified YKA configuration/dictionary pair is unavailable",
                    error);
        }
        YkaCompatibilityProfile parsedProfile = mConfigBundle.compatibilityProfile();
        mServicePorts = new LinkedHashSet<>(parsedProfile.servicePorts);
        mPrimaryServicePort = mServicePorts.iterator().next();
        mListener = listener;
        File cacheDirectory = context == null ? null : context.getCacheDir();
        if(cacheDirectory == null)
            throw new IOException("automatic-capture cache directory is unavailable");
        mSpool = new YkaPcapNgRollingSpool(
                new File(cacheDirectory, "yka-auto-capture"), null,
                MAX_ANALYSIS_WINDOW_BYTES);
    }

    public int primaryServicePort() {
        return mPrimaryServicePort;
    }

    /** Uses the same versioned service-port set as live analysis. */
    public boolean containsRelevantPacket(byte[] chunk) {
        return YkaPcapNgPortFilter.containsTcpPortPacket(chunk, mServicePorts);
    }

    static int primaryServicePort(String compatibilityProfileJson) {
        YkaCompatibilityProfile profile =
                YkaCompatibilityProfile.load(compatibilityProfileJson);
        return profile.servicePorts.iterator().next();
    }

    public boolean offer(byte[] chunk) {
        try {
            return offerInternal(chunk);
        } catch(OutOfMemoryError | StackOverflowError error) {
            handleAnalysisError(error);
            return true;
        }
    }

    private boolean offerInternal(byte[] chunk) {
        if(chunk == null || chunk.length == 0)
            return false;
        boolean discardAtSessionLimit;
        synchronized(mLock) {
            if(mClosed || mCompleted)
                return false;
            if(mFinalizingCandidate)
                return true;
            if(mSessionLimitReached)
                return true;
            discardAtSessionLimit = !fitsSessionLimit(mSessionCaptureBytes, chunk.length);
            mSessionCaptureBytes = advanceSessionBytes(mSessionCaptureBytes, chunk.length);
            mSessionLimitReached = sessionLimitReached(mSessionCaptureBytes);
        }
        if(discardAtSessionLimit) {
            finishIfLimitReachedWithoutData();
            return true;
        }
        byte[] analysisChunk;
        try {
            analysisChunk = YkaPcapNgPortFilter.retainTcpPorts(chunk, mServicePorts);
        } catch(IllegalArgumentException error) {
            Log.w(TAG, "Ignoring malformed live PCAPNG chunk: " + safeMessage(error));
            return true;
        }
        if(analysisChunk.length == 0) {
            finishIfLimitReachedWithoutData();
            return true;
        }
        synchronized(mLock) {
            if(mClosed || mCompleted)
                return false;
            // The append lock is the finalization linearization point. A chunk
            // filtered concurrently with the freeze belongs after the frozen watermark.
            if(mFinalizingCandidate)
                return true;
            if(!mHeaderAdded) {
                byte[] header = CaptureService.getPcapHeader();
                if(header != null && header.length > 0) {
                    try {
                        mSpool.setHeader(header);
                        mHeaderAdded = true;
                    } catch(IOException error) {
                        stopLocked("automatic analysis header is unavailable: "
                                + safeMessage(error));
                        return true;
                    }
                }
            }
            try {
                mSpool.append(analysisChunk);
                mCaptureGeneration++;
            } catch(IOException error) {
                Log.w(TAG, "Ignoring automatic-capture PCAPNG window: "
                        + safeMessage(error));
            } finally {
                for(String warning : mSpool.drainWarnings())
                    Log.w(TAG, warning);
            }
            if(mHeaderAdded && !mAnalysisRunning)
                scheduleAnalysisLocked(analysisDelayLocked());
            return true;
        }
    }

    /** Native PCAP output stopped exactly at its disk/session limit. */
    public void onNativeSessionLimitReached() {
        synchronized(mLock) {
            if(mClosed || mCompleted)
                return;
            mSessionCaptureBytes = MAX_SESSION_CAPTURE_BYTES;
            mSessionLimitReached = true;
            if(shouldScheduleLimitAnalysis(mSpool.hasPendingData(), mAnalysisRunning))
                scheduleAnalysisLocked(0L);
            else if(!mAnalysisRunning)
                finishIfLimitReachedWithoutData();
        }
    }

    /** Native output failed before a complete capture could be delivered. */
    public void onNativeDumpFailure() {
        synchronized(mLock) {
            stopLocked("automatic capture stopped after a native dump error");
        }
    }

    private void analyzeLatest(long taskGeneration) {
        YkaPcapNgRollingSpool.Segment segment;
        int snapshotLength;
        long snapshotCaptureGeneration;
        synchronized(mLock) {
            if(taskGeneration != mTaskGeneration)
                return;
            mPendingTask = null;
            mPendingTaskIsAnalysis = false;
            if(mClosed || mCompleted || !mHeaderAdded)
                return;
            try {
                segment = mSpool.takeForAnalysis();
            } catch(IOException error) {
                stopLocked("automatic analysis spool failed: " + safeMessage(error));
                return;
            }
            if(segment == null) {
                if(mCandidateResult == null || mLastAnalysisBytes == 0) {
                    finishIfLimitReachedLocked();
                    return;
                }
                snapshotLength = mLastAnalysisBytes;
            } else {
                snapshotLength = segment.length;
            }
            snapshotCaptureGeneration = mCaptureGeneration;
            mNextAnalysisBytes = nextAnalysisThreshold(snapshotLength);
            mAnalysisRunning = true;
        }

        if(segment != null) {
            try {
                mSpool.readInto(segment, mAnalysisBuffer);
                mLastAnalysisBytes = snapshotLength;
            } catch(IOException error) {
                mSpool.release(segment);
                analysisReadFailed(error);
                return;
            }
            mSpool.release(segment);
        }
        long startedNanos = System.nanoTime();
        analyzeSnapshot(mAnalysisBuffer, snapshotLength, startedNanos,
                snapshotCaptureGeneration);
    }

    private void scheduleAnalysisLocked(long delayMillis) {
        if(mClosed || mCompleted || mAnalysisRunning)
            return;
        if(mPendingTask != null && !mPendingTask.isDone()) {
            if(mPendingTaskIsAnalysis
                    && mPendingTask.getDelay(TimeUnit.MILLISECONDS) <= delayMillis)
                return;
            mPendingTask.cancel(false);
        }
        mPendingTaskIsAnalysis = true;
        long taskGeneration = ++mTaskGeneration;
        mPendingTask = mCoordinator.schedule(() -> analyzeLatest(taskGeneration),
                Math.max(0, delayMillis), TimeUnit.MILLISECONDS);
    }

    static boolean shouldScheduleLimitAnalysis(boolean hasPendingData,
                                               boolean analysisRunning) {
        return hasPendingData && !analysisRunning;
    }

    private void scheduleCompletionCheckLocked(long delayMillis,
                                               String expectedFingerprint,
                                               long expectedCaptureGeneration) {
        if(mClosed || mCompleted)
            return;
        if(mPendingTask != null && !mPendingTask.isDone())
            mPendingTask.cancel(false);
        mPendingTaskIsAnalysis = false;
        long taskGeneration = ++mTaskGeneration;
        mPendingTask = mCoordinator.schedule(
                () -> completeCandidateIfStable(taskGeneration, expectedFingerprint,
                        expectedCaptureGeneration),
                Math.max(1, delayMillis), TimeUnit.MILLISECONDS);
    }

    private void completeCandidateIfStable(long taskGeneration,
                                           String expectedFingerprint,
                                           long expectedCaptureGeneration) {
        Listener listener = null;
        YkaAutoCaptureProcessor.Result result = null;
        long stableMillis = 0;
        synchronized(mLock) {
            if(taskGeneration != mTaskGeneration)
                return;
            mPendingTask = null;
            if(mClosed || mCompleted)
                return;
            if(mCandidateResult == null
                    || !expectedFingerprint.equals(mCandidateFingerprint))
                return;
            if(mCandidateCaptureGeneration < expectedCaptureGeneration)
                return;
            if(mCandidateConfirmations < 2) {
                scheduleAnalysisLocked(0);
                return;
            }
            if(!candidateCanCompleteFromTimer(true, mCandidateConfirmations,
                    mLastAnalyzedCaptureGeneration, mCaptureGeneration,
                    mSpool.hasPendingData(), mAnalysisRunning)) {
                scheduleAnalysisLocked(0);
                return;
            }
            stableMillis = elapsedMillis(mCandidateSinceNanos);
            long remaining = COMPLETE_STABILITY_PERIOD_MS - stableMillis;
            if(remaining > 0) {
                scheduleCompletionCheckLocked(remaining, expectedFingerprint,
                        expectedCaptureGeneration);
                return;
            }
            mCompleted = true;
            listener = mListener;
            result = mCandidateResult;
        }
        deliverSuccess(listener, result, stableMillis);
    }

    private void analyzeSnapshot(byte[] snapshot, int snapshotLength, long startedNanos,
                                 long snapshotCaptureGeneration) {
        long prepareStartedNanos = System.nanoTime();
        Listener firstFrameListener = null;
        boolean shouldProbeFirstFrame;
        synchronized(mLock) {
            shouldProbeFirstFrame = !mClosed && !mFirstYkaFrameReported;
        }
        YkaCaptureAnalyzer.PreparedCapture prepared = null;
        RuntimeException preparationFailure = null;
        try {
            prepared = YkaAutoCaptureProcessor.prepareCapture(
                    snapshot, snapshotLength, mConfigPair);
        } catch(PcapNgException | RuntimeException error) {
            preparationFailure = new IllegalArgumentException(
                    "capture preparation failed: " + safeMessage(error), error);
        } catch(Error error) {
            if(handleAnalysisError(error))
                return;
            throw error;
        }
        boolean recognizedYkaFrame = false;
        if(prepared != null && shouldProbeFirstFrame) {
            try {
                recognizedYkaFrame = YkaCaptureAnalyzer.hasRecognizedYkaFrame(
                        prepared, mConfigBundle.compatibilityProfile());
            } catch(Error error) {
                if(handleAnalysisError(error))
                    return;
                throw error;
            }
        }
        if(recognizedYkaFrame) {
            synchronized(mLock) {
                if(!mClosed && !mFirstYkaFrameReported) {
                    mFirstYkaFrameReported = true;
                    firstFrameListener = mListener;
                }
            }
        }
        if(firstFrameListener != null)
            deliverFirstFrame(firstFrameListener);

        long prepareMillis = elapsedMillis(prepareStartedNanos);
        YkaAutoCaptureProcessor.Result result = null;
        String terminalFailureReason = null;
        boolean retryAfterCapacity = false;
        boolean analysisTimedOut = false;
        long capacityRetryDelayMillis = 0;
        long raceStartedNanos = System.nanoTime();
        try {
            if(preparationFailure != null)
                throw preparationFailure;
            result = YkaAutoCaptureProcessor.processFastest(
                    prepared, mConfigPair, mCandidateWorkers,
                    mCompatibilityMode);
        } catch(RuntimeException error) {
            String message = error.getClass().getSimpleName() + ": " + safeMessage(error);
            if(YkaFirstSuccessRace.isCapacityExhausted(error)) {
                // A previous candidate may still be unwinding after cancellation. This is
                // transient capacity pressure, not a deadline failure or terminal state.
                retryAfterCapacity = true;
            } else if(YkaAutoCaptureProcessor.isAccountIdentityConflicted(error)) {
                terminalFailureReason = FAILURE_ACCOUNT_IDENTITY_CONFLICT
                        + ": multiple account identities were observed";
            } else if(YkaFirstSuccessRace.isTimeout(error)) {
                analysisTimedOut = true;
            } else {
                synchronized(mLock) {
                    if(!message.equals(mLastError)) {
                        Log.w(TAG, "Automatic export gate not ready: " + message);
                        mLastError = message;
                    }
                }
            }
        } catch(Error error) {
            if(handleAnalysisError(error))
                return;
            throw error;
        }

        long raceMillis = elapsedMillis(raceStartedNanos);
        long analysisMillis = elapsedMillis(startedNanos);
        Listener listener = null;
        YkaAutoCaptureProcessor.Result completedResult = null;
        long stableMillis = 0;
        long currentCaptureGeneration = snapshotCaptureGeneration;
        boolean hasNewCaptureData = false;
        int timeoutRetryIndex = 0;
        synchronized(mLock) {
            mAnalysisRunning = false;
            if(mClosed || mCompleted)
                return;
            currentCaptureGeneration = mCaptureGeneration;
            hasNewCaptureData = mSpool.hasPendingData()
                    || mCaptureGeneration != snapshotCaptureGeneration;
            timeoutRetryIndex = mAnalysisTimeoutRetries;
            if(terminalFailureReason != null) {
                stopLocked(terminalFailureReason);
            } else {
                // Any non-capacity outcome means the previous candidate leases are no
                // longer blocking the executor. Start a fresh recovery budget.
                mCapacityRetries = capacityRetryStateAfterOutcome(
                        retryAfterCapacity, mCapacityRetries);
                if(retryAfterCapacity) {
                    mCapacityRetries++;
                    if(mCapacityRetries > CAPACITY_RETRY_LIMIT) {
                        stopLocked(FAILURE_ANALYSIS_CAPACITY
                                + ": candidate workers remained occupied after bounded recovery");
                    } else {
                        capacityRetryDelayMillis = capacityRetryDelayMillis(mCapacityRetries);
                        scheduleAnalysisLocked(capacityRetryDelayMillis);
                    }
                } else {
                    mLastAnalyzedCaptureGeneration = Math.max(
                            mLastAnalyzedCaptureGeneration, snapshotCaptureGeneration);
                    if(analysisTimedOut) {
                        if(analysisTimeoutRetryAllowed(hasNewCaptureData,
                                mAnalysisTimeoutRetries)) {
                            mAnalysisTimeoutRetries++;
                            scheduleAnalysisLocked(0);
                        } else {
                            stopLocked("automatic analysis candidates timed out");
                        }
                    } else if(result != null) {
                        mLastError = null;
                        YkaAutoCaptureProcessor.Result selected = sameImportIdentity(
                                mCandidateResult, result)
                                ? preferredCandidate(mCandidateResult, result) : result;
                        String fingerprint = candidateFingerprint(
                                selected.accountBindingSha256,
                                selected.canonicalSha256,
                                selected.j1Sha256,
                                selected.parserMode,
                                selected.analysisSource);
                        if(!fingerprint.equals(mCandidateFingerprint)) {
                            mCandidateFingerprint = fingerprint;
                            mCandidateSinceNanos = System.nanoTime();
                            mCandidateCaptureGeneration = snapshotCaptureGeneration;
                            mCandidateConfirmations = 1;
                        } else {
                            mCandidateConfirmations++;
                            mCandidateCaptureGeneration = snapshotCaptureGeneration;
                        }
                        mCandidateResult = selected;
                        stableMillis = elapsedMillis(mCandidateSinceNanos);
                        long remaining = COMPLETE_STABILITY_PERIOD_MS - stableMillis;
                        if(shouldFreezeForFinalAnalysis(stableMillis,
                                mCandidateConfirmations, hasNewCaptureData)) {
                            mFinalizingCandidate = true;
                            scheduleAnalysisLocked(0);
                        } else if(candidateCanComplete(true, stableMillis,
                                mCandidateConfirmations,
                                mCandidateCaptureGeneration, mCaptureGeneration,
                                mSpool.hasPendingData())) {
                            mCompleted = true;
                            listener = mListener;
                            completedResult = mCandidateResult;
                        } else if(hasNewCaptureData) {
                            scheduleAnalysisLocked(0);
                        } else {
                            scheduleCompletionCheckLocked(remaining, fingerprint,
                                    mCandidateCaptureGeneration);
                        }
                    } else {
                        if(mCandidateResult != null)
                            scheduleRetainedCandidateLocked(hasNewCaptureData);
                        else if(hasNewCaptureData)
                            scheduleAnalysisLocked(analysisDelayLocked());
                        else
                            finishIfLimitReachedLocked();
                    }
                }
            }
        }

        Log.i(TAG, "Automatic analysis attempt: prepareElapsedMs=" + prepareMillis
                + ", raceElapsedMs=" + raceMillis + ", snapshotBytes=" + snapshotLength
                + ", snapshotGeneration=" + snapshotCaptureGeneration
                + ", currentGeneration=" + currentCaptureGeneration
                + ", newData=" + hasNewCaptureData
                + ", timeoutRetryIndex=" + timeoutRetryIndex);
        if(result != null) {
            Log.i(TAG, "Validated " + result.analysisSource + " candidate from "
                    + snapshotLength + " bytes in " + analysisMillis + " ms");
        }
        if(listener != null)
            deliverSuccess(listener, completedResult, stableMillis);
    }

    private void clearCandidateLocked() {
        mCandidateFingerprint = null;
        mCandidateSinceNanos = 0;
        mCandidateCaptureGeneration = 0;
        mCandidateConfirmations = 0;
        mCandidateResult = null;
    }

    /** A transient unreadable tail is not evidence that a validated result became false. */
    private void scheduleRetainedCandidateLocked(boolean hasNewCaptureData) {
        if(mCandidateResult == null)
            return;
        if(shouldFreezeForFinalAnalysis(elapsedMillis(mCandidateSinceNanos),
                mCandidateConfirmations, hasNewCaptureData)) {
            mFinalizingCandidate = true;
            scheduleAnalysisLocked(0);
            return;
        }
        if(hasNewCaptureData || mCandidateConfirmations < 2) {
            scheduleAnalysisLocked(hasNewCaptureData
                    ? ANALYSIS_COALESCE_MS : ANALYSIS_MAX_WAIT_MS);
            return;
        }
        long remaining = COMPLETE_STABILITY_PERIOD_MS
                - elapsedMillis(mCandidateSinceNanos);
        scheduleCompletionCheckLocked(Math.max(1, remaining),
                mCandidateFingerprint, mCandidateCaptureGeneration);
    }

    private void finishIfLimitReachedWithoutData() {
        synchronized(mLock) {
            if(!mSessionLimitReached || mClosed || mCompleted)
                return;
            if(!mHeaderAdded) {
                stopLocked("automatic session reached " + MAX_SESSION_CAPTURE_BYTES
                        + " bytes before a PCAPNG header was available");
                return;
            }
            if((mSpool.hasPendingData() || mCandidateResult != null)
                    && !mAnalysisRunning) {
                scheduleAnalysisLocked(0L);
                return;
            }
            finishIfLimitReachedLocked();
        }
    }

    private void finishIfLimitReachedLocked() {
        if(mSessionLimitReached && !mAnalysisRunning && !mSpool.hasPendingData()
                && mCandidateResult == null) {
            stopLocked("automatic session reached " + MAX_SESSION_CAPTURE_BYTES
                    + " bytes without a stable export candidate");
        }
    }

    private void analysisReadFailed(IOException error) {
        synchronized(mLock) {
            mAnalysisRunning = false;
            clearCandidateLocked();
            Log.w(TAG, "Automatic analysis window read failed: " + safeMessage(error));
            if(mSpool.hasPendingData())
                scheduleAnalysisLocked(ANALYSIS_COALESCE_MS);
            else
                finishIfLimitReachedLocked();
        }
    }

    private boolean handleAnalysisError(Error error) {
        synchronized(mLock) {
            mAnalysisRunning = false;
            clearCandidateLocked();
            boolean stopped = shouldStopForAnalysisError(error);
            if(stopped)
                stopLocked("automatic analysis stopped after "
                        + error.getClass().getSimpleName());
            return stopped;
        }
    }

    private void stopLocked(String reason) {
        if(mClosed || mCompleted)
            return;
        mCompleted = true;
        mAnalysisRunning = false;
        clearCandidateLocked();
        if(mPendingTask != null)
            mPendingTask.cancel(false);
        mPendingTask = null;
        mTaskGeneration++;
        mSpool.close();
        mCandidateWorkers.shutdownNow();
        YkaFirstSuccessRace.forgetExecutor(mCandidateWorkers);
        try {
            mCoordinator.execute(() -> deliverFailure(reason));
        } catch(RejectedExecutionException ignoredClosedCoordinator) {
            // close() already owns terminal callback suppression.
        }
    }

    private void deliverSuccess(Listener listener,
                                YkaAutoCaptureProcessor.Result result,
                                long stableMillis) {
        synchronized(mCallbackLock) {
            synchronized(mLock) {
                if(mClosed || listener == null || result == null
                        || mTerminalCallbackDelivered)
                    return;
                mTerminalCallbackDelivered = true;
            }
            Log.i(TAG, "Automatic export accepted from " + result.analysisSource
                    + " after " + stableMillis + " ms stable");
            listener.onSuccess(result);
        }
    }

    private void deliverFirstFrame(Listener listener) {
        synchronized(mCallbackLock) {
            synchronized(mLock) {
                if(mClosed || listener == null)
                    return;
            }
            listener.onFirstYkaFrame();
        }
    }

    static boolean candidateReady(long stableMillis, int confirmations) {
        return stableMillis >= COMPLETE_STABILITY_PERIOD_MS && confirmations >= 2;
    }

    static boolean candidateCanBePublished(boolean candidatePresent,
                                           long stableMillis,
                                           int confirmations) {
        return candidatePresent && candidateReady(stableMillis, confirmations);
    }

    static boolean candidateCanComplete(boolean candidatePresent,
                                        long stableMillis,
                                        int confirmations,
                                        long candidateCaptureGeneration,
                                        long currentCaptureGeneration,
                                        boolean pendingCaptureData) {
        return candidateCanBePublished(candidatePresent, stableMillis, confirmations)
                && candidateCaptureGeneration >= currentCaptureGeneration
                && !pendingCaptureData;
    }

    static boolean shouldFreezeForFinalAnalysis(long stableMillis,
                                                int confirmations,
                                                boolean hasNewCaptureData) {
        return hasNewCaptureData && candidateReady(stableMillis, confirmations);
    }

    static boolean candidateCanCompleteFromTimer(boolean candidatePresent,
                                                 int confirmations,
                                                 long lastAnalyzedCaptureGeneration,
                                                 long currentCaptureGeneration,
                                                 boolean pendingCaptureData,
                                                 boolean analysisRunning) {
        return candidatePresent && confirmations >= 2 && !pendingCaptureData
                && !analysisRunning
                && lastAnalyzedCaptureGeneration >= currentCaptureGeneration;
    }

    static boolean shouldStopForAnalysisError(Error error) {
        return error instanceof OutOfMemoryError || error instanceof StackOverflowError;
    }

    private long analysisDelayLocked() {
        return mSpool.currentWindowBytes() >= mNextAnalysisBytes
                ? ANALYSIS_COALESCE_MS : ANALYSIS_MAX_WAIT_MS;
    }

    static int nextAnalysisThreshold(int analyzedBytes) {
        if(analyzedBytes < 0)
            throw new IllegalArgumentException("analyzed capture length is negative");
        long growth = Math.max(MIN_ANALYSIS_GROWTH_BYTES, analyzedBytes / 2L);
        return (int)Math.min(MAX_ANALYSIS_WINDOW_BYTES, analyzedBytes + growth);
    }

    /** Returns the bounded exponential backoff used while candidate leases unwind. */
    static long capacityRetryDelayMillis(int retryNumber) {
        if(retryNumber <= 0 || retryNumber > CAPACITY_RETRY_LIMIT)
            throw new IllegalArgumentException("capacity retry number is outside the bounded window");
        int shift = Math.min(retryNumber - 1, 4);
        return Math.min(CAPACITY_RETRY_MAX_MS, CAPACITY_RETRY_BASE_MS << shift);
    }

    static boolean capacityRetryAllowed(int retryNumber) {
        return retryNumber > 0 && retryNumber <= CAPACITY_RETRY_LIMIT;
    }

    static boolean analysisTimeoutRetryAllowed(boolean hasNewCaptureData,
                                               int retryCount) {
        return hasNewCaptureData && retryCount >= 0
                && retryCount < ANALYSIS_TIMEOUT_RETRY_LIMIT;
    }

    static int capacityRetryStateAfterOutcome(boolean capacityExhausted,
                                              int previousRetryCount) {
        if(previousRetryCount < 0)
            throw new IllegalArgumentException("capacity retry count is negative");
        return capacityExhausted ? previousRetryCount : 0;
    }

    private void deliverFailure(String reason) {
        synchronized(mCallbackLock) {
            synchronized(mLock) {
                if(mClosed || mListener == null || mTerminalCallbackDelivered)
                    return;
                mTerminalCallbackDelivered = true;
            }
            Log.e(TAG, "Automatic export stopped: " + reason);
            mListener.onFailure(reason);
        }
    }

    static int appendCaptureBytes(byte[] target, int usedBytes, byte[] source) {
        if(target == null || source == null || usedBytes < 0
                || usedBytes > target.length - source.length)
            throw new IllegalArgumentException("capture buffer is too small");
        System.arraycopy(source, 0, target, usedBytes, source.length);
        return usedBytes + source.length;
    }

    static int prependCaptureBytes(byte[] target, int usedBytes, byte[] header) {
        if(target == null || header == null || header.length == 0
                || usedBytes < 0 || usedBytes > target.length - header.length)
            throw new IllegalArgumentException("capture buffer is too small");
        System.arraycopy(target, 0, target, header.length, usedBytes);
        System.arraycopy(header, 0, target, 0, header.length);
        return usedBytes + header.length;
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
            mSpool.close();
            mLastAnalysisBytes = 0;
        }
        if(pending != null)
            pending.cancel(true);
        mCoordinator.shutdownNow();
        mCandidateWorkers.shutdownNow();
        YkaFirstSuccessRace.forgetExecutor(mCandidateWorkers);
        synchronized(mCallbackLock) {
            // Wait for an in-flight callback so none can escape after close returns.
        }
    }

    private static String safeMessage(Throwable error) {
        String message = error.getMessage();
        return message == null || message.isBlank() ? "unknown error" : message;
    }

    static String candidateFingerprint(String accountBindingSha256,
                                       String canonicalSha256,
                                       String j1Sha256) {
        return "YKA-CAPTURE-IMPORT-IDENTITY-V1\n"
                + accountBindingSha256 + "\n"
                + canonicalSha256 + "\n"
                + j1Sha256;
    }

    static String candidateFingerprint(String accountBindingSha256,
                                       String canonicalSha256,
                                       String j1Sha256,
                                       String parserMode,
                                       String analysisSource) {
        return "YKA-CAPTURE-CANDIDATE-V4\n"
                + candidateFingerprint(accountBindingSha256, canonicalSha256, j1Sha256)
                + "\n" + parserMode + "\n" + analysisSource;
    }

    static int candidatePriority(String parserMode, String analysisSource) {
        int priority;
        if("profile".equals(parserMode))
            priority = 4;
        else if("content_fallback".equals(parserMode))
            priority = 2;
        else
            priority = 0;
        if(YkaAutoCaptureProcessor.SOURCE_CONFIGURATION.equals(analysisSource))
            priority++;
        return priority;
    }

    private static YkaAutoCaptureProcessor.Result preferredCandidate(
            YkaAutoCaptureProcessor.Result current,
            YkaAutoCaptureProcessor.Result incoming) {
        if(current == null)
            return incoming;
        return candidatePriority(incoming.parserMode, incoming.analysisSource)
                >= candidatePriority(current.parserMode, current.analysisSource)
                ? incoming : current;
    }

    private static boolean sameImportIdentity(YkaAutoCaptureProcessor.Result first,
                                              YkaAutoCaptureProcessor.Result second) {
        return first != null && second != null
                && candidateFingerprint(first.accountBindingSha256,
                        first.canonicalSha256, first.j1Sha256).equals(
                        candidateFingerprint(second.accountBindingSha256,
                                second.canonicalSha256, second.j1Sha256));
    }

    static long advanceSessionBytes(long currentBytes, int incomingBytes) {
        if(currentBytes < 0 || incomingBytes < 0)
            throw new IllegalArgumentException("invalid automatic-capture byte count");
        return Math.min((long)MAX_SESSION_CAPTURE_BYTES, currentBytes + incomingBytes);
    }

    static boolean sessionLimitReached(long sessionBytes) {
        return sessionBytes >= MAX_SESSION_CAPTURE_BYTES;
    }

    static boolean fitsSessionLimit(long currentBytes, int incomingBytes) {
        return currentBytes >= 0 && currentBytes <= MAX_SESSION_CAPTURE_BYTES
                && incomingBytes >= 0
                && incomingBytes <= MAX_SESSION_CAPTURE_BYTES - currentBytes;
    }

    static boolean wouldExceedCaptureLimit(int currentBytes, int incomingBytes) {
        return currentBytes < 0 || incomingBytes < 0
                || (long)currentBytes + incomingBytes > MAX_ANALYSIS_WINDOW_BYTES;
    }
}
