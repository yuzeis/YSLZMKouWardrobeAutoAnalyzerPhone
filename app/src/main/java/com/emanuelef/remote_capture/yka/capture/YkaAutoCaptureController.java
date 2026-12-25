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
import com.emanuelef.remote_capture.yka.business.YkaAccountFacts;
import com.emanuelef.remote_capture.yka.config.YkaConfigBundle;
import com.emanuelef.remote_capture.yka.config.YkaConfigDictionaryPairStore;
import com.emanuelef.remote_capture.yka.pcap.PcapNgException;
import com.emanuelef.remote_capture.yka.pcap.YkaPcapNgPortFilter;
import com.emanuelef.remote_capture.yka.pipeline.YkaCaptureAnalyzer;
import com.emanuelef.remote_capture.yka.profile.YkaCompatibilityProfile;

import java.io.File;
import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

/** Streams bounded PCAPNG analysis windows and completes the export pipeline exactly once. */
public final class YkaAutoCaptureController implements AutoCloseable {
    private static final String TAG = "YkaAutoCapture";
    public static final String FAILURE_ACCOUNT_IDENTITY_MISSING =
            "ACCOUNT_IDENTITY_MISSING";
    public static final String FAILURE_ACCOUNT_IDENTITY_CONFLICT =
            "ACCOUNT_IDENTITY_CONFLICT";
    public static final String FAILURE_ANALYSIS_CAPACITY =
            "ANALYSIS_CAPACITY_EXHAUSTED";
    public static final String FAILURE_SESSION_LIMIT = "SESSION_SIZE_LIMIT";
    public static final String FAILURE_ANALYSIS_INPUT_LOST =
            "ANALYSIS_INPUT_LOST";
    private static final long ANALYSIS_COALESCE_MS = 75;
    private static final long ANALYSIS_MAX_WAIT_MS = 500;
    /** Maximum wait for retained chunks with no TCP payload or connection change. */
    static final long ANALYSIS_IDLE_WAIT_MS = 2_000;
    private static final long COMPLETE_STABILITY_PERIOD_MS = 1200;
    /** While waiting for the home, the whole window is read again at most this often. */
    private static final long HOME_ANALYSIS_WAIT_MS = 1_500;
    private static final int CAPACITY_RETRY_LIMIT = 8;
    static final int ANALYSIS_TIMEOUT_RETRY_LIMIT = 1;
    private static final long CAPACITY_RETRY_BASE_MS = 75;
    private static final long CAPACITY_RETRY_MAX_MS = 1200;
    private static final int MIN_ANALYSIS_GROWTH_BYTES = 64 * 1024;
    public static final int MAX_ANALYSIS_WINDOW_BYTES = 8 * 1024 * 1024;
    public static final int MAX_SESSION_CAPTURE_BYTES = 512 * 1024 * 1024;

    public interface Listener {
        default void onFirstYkaFrame() { }
        /** Last completed analysis pass. A validated candidate still awaits stable export. */
        default void onAnalysisOutcome(String outcome) { }
        /** Final input counters, delivered immediately before the terminal callback. */
        default void onAnalysisFinished(Map<String, Object> diagnostics) { }
        /**
         * Every service connection seen so far began before the oldest data that analysis
         * can still read, and no export candidate exists. Capture keeps running: only a
         * connection opened from now on can still produce a result.
         */
        default void onDecodableRangeExceeded() { }
        /** The result is ready, but the furniture was asked for and has not arrived. */
        default void onWaitingForHome() { }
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
    private final boolean mSeaTarget;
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
    private String mLastReportedOutcome;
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
    private boolean mReplayLastSnapshot;
    /** Session offset just past the chunk that last opened a service connection. */
    private long mLastServiceOpenOffset;
    private boolean mRangeExceededReported;
    /** The user wants the furniture, which the game sends only in the own home. */
    private boolean mWaitForHome;
    private boolean mWaitingForHomeReported;
    /** A packet on a service port has reached the analysis spool in this session. */
    private boolean mTargetDataAppended;
    // Touched only by the single coordinator thread that runs analysis passes.
    private final YkaWindowDigest mWindowDigest = new YkaWindowDigest();
    private String mLastSnapshotSha256;

    public YkaAutoCaptureController(Context context, Listener listener) throws IOException {
        this(context, listener, snapshot(context));
    }

    public YkaAutoCaptureController(Context context, Listener listener,
                                    YkaConfigDictionaryPairStore.Snapshot configPair)
            throws IOException {
        this(context, listener, configPair, false);
    }

    /** @param seaTarget whether the capture's only target application is the SEA channel */
    public YkaAutoCaptureController(Context context, Listener listener,
                                    YkaConfigDictionaryPairStore.Snapshot configPair,
                                    boolean seaTarget) throws IOException {
        mSeaTarget = seaTarget;
        mCompatibilityMode = Prefs.isYkaCompatibilityMode(
                PreferenceManager.getDefaultSharedPreferences(context));
        mWaitForHome = Prefs.isYkaCaptureFurniture(
                PreferenceManager.getDefaultSharedPreferences(context));
        if(configPair == null)
            throw new IOException("verified YKA configuration/dictionary pair is unavailable");
        mConfigPair = configPair;
        mConfigBundle = mConfigPair.config();
        YkaCompatibilityProfile parsedProfile = mConfigBundle.compatibilityProfile();
        mServicePorts = new LinkedHashSet<>(parsedProfile.servicePorts);
        mPrimaryServicePort = mServicePorts.iterator().next();
        mListener = listener;
        File cacheDirectory = context == null ? null : context.getCacheDir();
        if(cacheDirectory == null)
            throw new IOException("automatic-capture cache directory is unavailable");
        File spoolDirectory = new File(cacheDirectory, "yka-auto-capture");
        deleteStaleSpoolFiles(spoolDirectory);
        mSpool = new YkaPcapNgRollingSpool(spoolDirectory, null,
                MAX_ANALYSIS_WINDOW_BYTES);
    }

    /**
     * Only one controller exists at a time (CaptureService closes the previous one first),
     * so any spool file present now was left by a killed process; deleteOnExit never ran.
     */
    static int deleteStaleSpoolFiles(File directory) {
        File[] stale = directory.listFiles((parent, name) ->
                name.startsWith("yka-auto-") && name.endsWith(".pcapng"));
        if(stale == null)
            return 0;
        int deleted = 0;
        for(File file : stale) {
            if(file.delete())
                deleted++;
            else
                Log.w(TAG, "Could not delete stale automatic-capture spool file "
                        + file.getName());
        }
        return deleted;
    }

    private static YkaConfigDictionaryPairStore.Snapshot snapshot(Context context)
            throws IOException {
        try {
            return YkaConfigDictionaryPairStore.open(context).snapshot();
        } catch(RuntimeException error) {
            throw new IOException(
                    "verified YKA configuration/dictionary pair is unavailable", error);
        }
    }

    public int primaryServicePort() {
        return mPrimaryServicePort;
    }

    public static final class OfferResult {
        public final boolean accepted;
        public final boolean matchedTarget;

        private OfferResult(boolean accepted, boolean matchedTarget) {
            this.accepted = accepted;
            this.matchedTarget = matchedTarget;
        }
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
        return offerResult(chunk).accepted;
    }

    public OfferResult offerResult(byte[] chunk) {
        try {
            return offerInternal(chunk);
        } catch(OutOfMemoryError | StackOverflowError error) {
            handleAnalysisError(error);
            return new OfferResult(true, false);
        }
    }

    private OfferResult offerInternal(byte[] chunk) {
        if(chunk == null || chunk.length == 0)
            return new OfferResult(false, false);
        synchronized(mLock) {
            if(mClosed || mCompleted)
                return new OfferResult(false, false);
            if(mFinalizingCandidate)
                return new OfferResult(true, false);
            if(mSessionLimitReached)
                return new OfferResult(true, false);
        }
        YkaPcapNgPortFilter.FilterResult filtered;
        try {
            filtered = YkaPcapNgPortFilter.retainTcpPortsWithMatch(chunk, mServicePorts);
        } catch(YkaPcapNgPortFilter.MalformedChunkException error) {
            synchronized(mLock) {
                // Block framing is lost from the damaged block on, so target packets
                // after it cannot be seen. Once this session holds target data or a
                // candidate, the chunk counts as lost input, not as unrelated traffic.
                boolean targetDataAtRisk = error.matchedTarget || mTargetDataAppended
                        || mCandidateResult != null;
                if(mClosed || mCompleted || mFinalizingCandidate || !targetDataAtRisk)
                    Log.w(TAG, "Ignoring malformed live PCAPNG chunk: "
                            + safeMessage(error));
                else
                    stopForInputLossLocked("filter target packets", error);
            }
            return new OfferResult(true, error.matchedTarget);
        } catch(IllegalArgumentException error) {
            Log.w(TAG, "Ignoring malformed live PCAPNG chunk: " + safeMessage(error));
            return new OfferResult(true, false);
        }
        byte[] analysisChunk = filtered.retainedBytes;
        if(analysisChunk.length == 0)
            return new OfferResult(true, filtered.matchedTarget);
        synchronized(mLock) {
            if(mClosed || mCompleted)
                return new OfferResult(false, filtered.matchedTarget);
            // The append lock is the finalization linearization point. A chunk
            // filtered concurrently with the freeze belongs after the frozen watermark.
            if(mFinalizingCandidate)
                return new OfferResult(true, filtered.matchedTarget);
            // Only what analysis keeps counts here. A resource download passes through without
            // using up the session; the native dumper limits the size of a capture file.
            boolean fits = fitsSessionLimit(mSessionCaptureBytes, analysisChunk.length);
            mSessionCaptureBytes = advanceSessionBytes(mSessionCaptureBytes, analysisChunk.length);
            mSessionLimitReached = mSessionLimitReached || sessionLimitReached(mSessionCaptureBytes);
            if(!fits) {
                finishIfLimitReachedWithoutData();
                return new OfferResult(true, filtered.matchedTarget);
            }
            if(!mHeaderAdded) {
                byte[] header = CaptureService.getPcapHeader();
                if(header != null && header.length > 0) {
                    try {
                        mSpool.setHeader(header);
                        mHeaderAdded = true;
                    } catch(IOException error) {
                        stopForInputLossLocked("write PCAPNG header", error);
                        return new OfferResult(true, filtered.matchedTarget);
                    }
                }
            }
            try {
                mSpool.append(analysisChunk);
                mCaptureGeneration++;
            } catch(IOException error) {
                stopForInputLossLocked("append PCAPNG analysis data", error);
                return new OfferResult(true, filtered.matchedTarget);
            } finally {
                for(String warning : mSpool.drainWarnings())
                    Log.w(TAG, warning);
            }
            if(filtered.matchedTarget)
                mTargetDataAppended = true;
            if(filtered.serviceConnectionOpened)
                mLastServiceOpenOffset = mSpool.appendedBytes();
            if(mHeaderAdded && !mAnalysisRunning) {
                if(shouldStartAnalysis(filtered.tcpPayload, filtered.connectionControl))
                    scheduleAnalysisLocked(analysisDelayLocked());
                else if(mPendingTask == null || mPendingTask.isDone())
                    // Bare acknowledgements can be read on the next analysis pass,
                    // or when the idle timer expires.
                    scheduleAnalysisLocked(ANALYSIS_IDLE_WAIT_MS);
            }
            return new OfferResult(true, filtered.matchedTarget);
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
                stopForInputLossLocked("seal PCAPNG analysis window", error);
                return;
            }
            if(segment == null) {
                if(!canAnalyzeWithoutSegment(mReplayLastSnapshot, mLastAnalysisBytes)) {
                    // Re-reading an unchanged snapshot cannot change its result. A
                    // retained candidate is settled by the completion timer instead.
                    if(mCandidateResult != null)
                        scheduleRetainedCompletionCheckLocked();
                    else
                        finishIfLimitReachedLocked();
                    return;
                }
                snapshotLength = mLastAnalysisBytes;
            } else {
                snapshotLength = segment.length;
            }
            mReplayLastSnapshot = false;
            snapshotCaptureGeneration = mCaptureGeneration;
            mNextAnalysisBytes = nextAnalysisThreshold(snapshotLength);
            mAnalysisRunning = true;
        }

        if(segment != null) {
            try {
                mSpool.readInto(segment, mAnalysisBuffer);
                synchronized(mLock) {
                    if(mClosed || mCompleted) {
                        mSpool.release(segment);
                        return;
                    }
                    mLastAnalysisBytes = snapshotLength;
                }
                // A window file only grows, so only the bytes added since the previous
                // pass are hashed.
                mLastSnapshotSha256 = mWindowDigest.sha256(segment.file, mAnalysisBuffer,
                        snapshotLength);
            } catch(IOException error) {
                mSpool.release(segment);
                synchronized(mLock) {
                    stopForInputLossLocked("read PCAPNG analysis window", error);
                }
                return;
            }
            mSpool.release(segment);
        }
        long startedNanos = System.nanoTime();
        analyzeSnapshot(mAnalysisBuffer, snapshotLength, startedNanos,
                snapshotCaptureGeneration, mLastSnapshotSha256);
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
        Map<String, Object> diagnostics;
        synchronized(mLock) {
            if(taskGeneration != mTaskGeneration)
                return;
            mPendingTask = null;
            if(mClosed || mCompleted)
                return;
            if(mCandidateResult == null
                    || !expectedFingerprint.equals(mCandidateFingerprint))
                return;
            if(mCandidateCaptureGeneration != expectedCaptureGeneration) {
                scheduleAnalysisLocked(0);
                return;
            }
            // Newer capture data that was fully analyzed without producing a different
            // candidate does not invalidate the retained one (see
            // scheduleRetainedCandidateLocked). Only unanalyzed data forces another pass.
            boolean retainedAfterNewerData = mCaptureGeneration != expectedCaptureGeneration;
            if(retainedAfterNewerData && !retainedCandidateSettled(
                    mLastAnalyzedCaptureGeneration, mCaptureGeneration,
                    mSpool.hasPendingData(), mAnalysisRunning)) {
                scheduleAnalysisLocked(0);
                return;
            }
            if(mCandidateConfirmations < 2 && retainedAfterNewerData) {
                mCandidateConfirmations = 2;
            } else if(mCandidateConfirmations < 2) {
                if(!candidateCanConfirmFromTimer(
                        expectedFingerprint.equals(mCandidateFingerprint),
                        mCandidateConfirmations, mCandidateCaptureGeneration,
                        expectedCaptureGeneration, mLastAnalyzedCaptureGeneration,
                        mCaptureGeneration, mSpool.hasPendingData(), mAnalysisRunning)) {
                    scheduleAnalysisLocked(0);
                    return;
                }
                mCandidateConfirmations = 2;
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
            if(waitsForHomeLocked()) {
                // Nothing is scheduled: the next packet of the game starts an analysis.
                listener = firstHomeWaitLocked();
                diagnostics = null;
            } else {
                mCompleted = true;
                listener = mListener;
                result = mCandidateResult;
                diagnostics = terminalDiagnosticsLocked(retainedAfterNewerData
                        ? "retained_after_newer_input" : "stable_candidate");
            }
        }
        if(diagnostics == null)
            deliverWaitingForHome(listener);
        else
            deliverSuccess(listener, result, stableMillis, diagnostics);
    }

    private void analyzeSnapshot(byte[] snapshot, int snapshotLength, long startedNanos,
                                 long snapshotCaptureGeneration, String snapshotSha256) {
        long prepareStartedNanos = System.nanoTime();
        Listener firstFrameListener = null;
        boolean shouldProbeFirstFrame;
        synchronized(mLock) {
            if(mClosed || mCompleted)
                return;
            shouldProbeFirstFrame = !mFirstYkaFrameReported;
        }
        YkaCaptureAnalyzer.PreparedCapture prepared = null;
        RuntimeException preparationFailure = null;
        try {
            prepared = YkaAutoCaptureProcessor.prepareCapture(
                    snapshot, snapshotLength, mConfigPair, snapshotSha256, mSeaTarget);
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
                if(!mClosed && !mCompleted && !mFirstYkaFrameReported) {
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
        AtomicReference<String> rejection = new AtomicReference<>("no_export_candidate");
        String outcome;
        try {
            if(preparationFailure != null)
                throw preparationFailure;
            result = YkaAutoCaptureProcessor.processFastest(
                    prepared, mConfigPair, mCandidateWorkers,
                    mCompatibilityMode, rejection);
            outcome = result == null ? rejection.get() : "candidate_validated";
        } catch(RuntimeException error) {
            String message = error.getClass().getSimpleName() + ": " + safeMessage(error);
            if(YkaFirstSuccessRace.isCapacityExhausted(error)) {
                // A previous candidate may still be unwinding after cancellation. This is
                // transient capacity pressure, not a deadline failure or terminal state.
                retryAfterCapacity = true;
                outcome = "worker_capacity_pending";
            } else if(YkaAutoCaptureProcessor.isAccountIdentityConflicted(error)) {
                outcome = "account_identity_conflicted";
                terminalFailureReason = FAILURE_ACCOUNT_IDENTITY_CONFLICT
                        + ": multiple account identities were observed";
            } else if(YkaFirstSuccessRace.isTimeout(error)) {
                analysisTimedOut = true;
                outcome = "analysis_timeout";
            } else {
                if(preparationFailure != null)
                    outcome = "capture_input_unreadable";
                else if(YkaAutoCaptureProcessor.isAccountIdentityMissing(error))
                    outcome = "account_identity_missing";
                else
                    outcome = "analysis_error";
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
        reportAnalysisOutcome(outcome);
        Listener listener = null;
        Listener rangeListener = null;
        Listener homeListener = null;
        YkaAutoCaptureProcessor.Result completedResult = null;
        Map<String, Object> diagnostics = null;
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
            // A capacity result right after a timeout is the cancelled worker still
            // unwinding; it must not reset the consecutive-timeout budget.
            mAnalysisTimeoutRetries = analysisTimeoutRetryStateAfterOutcome(
                    analysisTimedOut || retryAfterCapacity, mAnalysisTimeoutRetries);
            if(!analysisTimedOut)
                mReplayLastSnapshot = false;
            if(terminalFailureReason != null) {
                stopLocked(terminalFailureReason, "identity_conflict");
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
                        mReplayLastSnapshot = !hasNewCaptureData
                                && mLastAnalysisBytes > 0;
                        scheduleAnalysisLocked(capacityRetryDelayMillis);
                    }
                } else {
                    mLastAnalyzedCaptureGeneration = Math.max(
                            mLastAnalyzedCaptureGeneration, snapshotCaptureGeneration);
                    if(analysisTimedOut) {
                        if(analysisTimeoutRetryAllowed(mLastAnalysisBytes > 0,
                                mAnalysisTimeoutRetries)) {
                            mAnalysisTimeoutRetries++;
                            mReplayLastSnapshot = !hasNewCaptureData;
                            scheduleAnalysisLocked(analysisTimeoutRetryDelayMillis(
                                    hasNewCaptureData));
                        } else if(mCandidateResult != null && candidateReady(
                                elapsedMillis(mCandidateSinceNanos),
                                mCandidateConfirmations)) {
                            // A slow final window must not discard an export that was
                            // already validated and stable.
                            stableMillis = elapsedMillis(mCandidateSinceNanos);
                            mCompleted = true;
                            listener = mListener;
                            completedResult = mCandidateResult;
                            diagnostics = terminalDiagnosticsLocked("retained_after_timeout");
                        } else {
                            stopLocked("automatic analysis candidates timed out", "timeout");
                        }
                    } else if(result != null) {
                        mLastError = null;
                        YkaAutoCaptureProcessor.Result selected = sameImportIdentity(
                                mCandidateResult, result)
                                ? preferredCandidate(mCandidateResult, result) : result;
                        String fingerprint = candidateFingerprint(
                                selected.accountBindingSha256,
                                selected.canonicalSha256,
                                selected.c2Base64Sha256,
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
                        if(waitsForHomeLocked() && candidateReady(stableMillis,
                                mCandidateConfirmations)) {
                            homeListener = firstHomeWaitLocked();
                            if(hasNewCaptureData)
                                scheduleAnalysisLocked(HOME_ANALYSIS_WAIT_MS);
                        } else if(shouldFreezeForFinalAnalysis(stableMillis,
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
                            diagnostics = terminalDiagnosticsLocked("stable_candidate");
                        } else if(hasNewCaptureData) {
                            scheduleAnalysisLocked(0);
                        } else {
                            scheduleCompletionCheckLocked(remaining, fingerprint,
                                    mCandidateCaptureGeneration);
                        }
                    } else {
                        if(mCandidateResult == null && !mRangeExceededReported
                                && decodableRangeExceeded(mSpool.analysisStartOffset(),
                                mLastServiceOpenOffset)) {
                            mRangeExceededReported = true;
                            rangeListener = mListener;
                        }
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
        if(rangeListener != null)
            deliverRangeExceeded(rangeListener);
        deliverWaitingForHome(homeListener);
        if(listener != null)
            deliverSuccess(listener, completedResult, stableMillis, diagnostics);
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
        boolean waitsForHome = waitsForHomeLocked();
        if(!waitsForHome && shouldFreezeForFinalAnalysis(elapsedMillis(mCandidateSinceNanos),
                mCandidateConfirmations, hasNewCaptureData)) {
            mFinalizingCandidate = true;
            scheduleAnalysisLocked(0);
            return;
        }
        if(hasNewCaptureData) {
            scheduleAnalysisLocked(waitsForHome
                    ? HOME_ANALYSIS_WAIT_MS : ANALYSIS_COALESCE_MS);
            return;
        }
        scheduleRetainedCompletionCheckLocked();
    }

    /**
     * After a window that did not validate, wait one full stability period of quiet
     * before exporting the retained candidate, so the rest of a frame that was still
     * in flight gets a chance to arrive and be analyzed first.
     */
    private void scheduleRetainedCompletionCheckLocked() {
        if(mCandidateResult == null)
            return;
        long remaining = COMPLETE_STABILITY_PERIOD_MS
                - elapsedMillis(mCandidateSinceNanos);
        scheduleCompletionCheckLocked(Math.max(COMPLETE_STABILITY_PERIOD_MS, remaining),
                mCandidateFingerprint, mCandidateCaptureGeneration);
    }

    /** Whether a finished candidate is held back until the furniture arrives. */
    private boolean waitsForHomeLocked() {
        return waitsForHome(mWaitForHome, mSessionLimitReached, mCandidateResult != null,
                mCandidateResult != null
                        && YkaAccountFacts.hasFurniture(mCandidateResult.report));
    }

    static boolean waitsForHome(boolean wanted, boolean sessionLimitReached,
                                boolean candidatePresent, boolean furniturePresent) {
        return wanted && !sessionLimitReached && candidatePresent && !furniturePresent;
    }

    private Listener firstHomeWaitLocked() {
        if(mWaitingForHomeReported)
            return null;
        mWaitingForHomeReported = true;
        return mListener;
    }

    /**
     * Ends the wait for the home and delivers the result without the furniture.
     *
     * @return false when no finished result was waiting, so that nothing will be delivered
     */
    public boolean finishWithoutHome() {
        synchronized(mLock) {
            if(mClosed || mCompleted || !mWaitingForHomeReported || mCandidateResult == null)
                return false;
            mCompleted = true;
            if(mPendingTask != null)
                mPendingTask.cancel(false);
            Listener listener = mListener;
            YkaAutoCaptureProcessor.Result result = mCandidateResult;
            long stableMillis = elapsedMillis(mCandidateSinceNanos);
            Map<String, Object> diagnostics = terminalDiagnosticsLocked("home_wait_ended");
            mCoordinator.execute(() -> deliverSuccess(listener, result, stableMillis,
                    diagnostics));
            return true;
        }
    }

    private void deliverWaitingForHome(Listener listener) {
        synchronized(mCallbackLock) {
            synchronized(mLock) {
                if(mClosed || mCompleted || listener == null)
                    return;
            }
            listener.onWaitingForHome();
        }
    }

    private void finishIfLimitReachedWithoutData() {
        synchronized(mLock) {
            if(!mSessionLimitReached || mClosed || mCompleted)
                return;
            if(!mHeaderAdded) {
                stopLocked(FAILURE_SESSION_LIMIT + ": automatic session reached " + MAX_SESSION_CAPTURE_BYTES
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
            stopLocked(FAILURE_SESSION_LIMIT + ": automatic session reached " + MAX_SESSION_CAPTURE_BYTES
                    + " bytes without a stable export candidate");
        }
    }

    private void stopForInputLossLocked(String operation, Exception error) {
        stopLocked(FAILURE_ANALYSIS_INPUT_LOST + ": could not " + operation
                + ": " + safeMessage(error), "input_lost");
    }

    private boolean handleAnalysisError(Error error) {
        synchronized(mLock) {
            mAnalysisRunning = false;
            boolean stopped = shouldStopForAnalysisError(error);
            if(stopped && finishWithoutHome())
                return true;
            clearCandidateLocked();
            if(stopped)
                stopLocked("automatic analysis stopped after "
                        + error.getClass().getSimpleName());
            return stopped;
        }
    }

    private void stopLocked(String reason) {
        stopLocked(reason, "analysis_stopped");
    }

    private void stopLocked(String reason, String terminalPath) {
        if(mClosed || mCompleted)
            return;
        // A result that was only waiting for the furniture outlives the end of the capture.
        // Two accounts in one capture are the exception: it is not clear whose it is.
        if(!"identity_conflict".equals(terminalPath) && finishWithoutHome())
            return;
        Map<String, Object> diagnostics = terminalDiagnosticsLocked(terminalPath);
        mCompleted = true;
        mAnalysisRunning = false;
        mReplayLastSnapshot = false;
        clearCandidateLocked();
        if(mPendingTask != null)
            mPendingTask.cancel(false);
        mPendingTask = null;
        mTaskGeneration++;
        mSpool.close();
        mCandidateWorkers.shutdownNow();
        YkaFirstSuccessRace.forgetExecutor(mCandidateWorkers);
        try {
            mCoordinator.execute(() -> deliverFailure(reason, diagnostics));
        } catch(RejectedExecutionException ignoredClosedCoordinator) {
            // close() already owns terminal callback suppression.
        }
    }

    private Map<String, Object> terminalDiagnosticsLocked(String path) {
        Map<String, Object> diagnostics = new LinkedHashMap<>();
        diagnostics.put("terminal_path", path);
        diagnostics.put("capture_generation", mCaptureGeneration);
        // This watermark covers attempted windows, including one that timed out.
        diagnostics.put("last_analysis_generation", mLastAnalyzedCaptureGeneration);
        diagnostics.put("last_analysis_window_bytes", mLastAnalysisBytes);
        diagnostics.put("spooled_input_bytes", mSpool.appendedBytes());
        if(mCandidateResult != null) {
            diagnostics.put("candidate_generation", mCandidateCaptureGeneration);
            diagnostics.put("candidate_confirmations", mCandidateConfirmations);
        }
        diagnostics.put("analysis_in_progress", mAnalysisRunning);
        diagnostics.put("pending_input", mSpool.hasPendingData());
        diagnostics.put("pending_input_bytes", mSpool.pendingInputBytes());
        diagnostics.put("consecutive_timeout_retries", mAnalysisTimeoutRetries);
        diagnostics.put("consecutive_capacity_retries", mCapacityRetries);
        return diagnostics;
    }

    private void deliverSuccess(Listener listener,
                                YkaAutoCaptureProcessor.Result result,
                                long stableMillis,
                                Map<String, Object> diagnostics) {
        synchronized(mCallbackLock) {
            synchronized(mLock) {
                if(mClosed || listener == null || result == null
                        || mTerminalCallbackDelivered)
                    return;
                mTerminalCallbackDelivered = true;
            }
            Log.i(TAG, "Automatic export accepted from " + result.analysisSource
                    + " after " + stableMillis + " ms stable");
            listener.onAnalysisFinished(diagnostics);
            listener.onSuccess(result);
        }
    }

    private void deliverRangeExceeded(Listener listener) {
        synchronized(mCallbackLock) {
            synchronized(mLock) {
                if(mClosed || mCompleted || listener == null)
                    return;
            }
            Log.w(TAG, "Every service connection began before the analyzable range");
            listener.onDecodableRangeExceeded();
        }
    }

    private void deliverFirstFrame(Listener listener) {
        synchronized(mCallbackLock) {
            synchronized(mLock) {
                if(mClosed || mCompleted || listener == null)
                    return;
            }
            listener.onFirstYkaFrame();
        }
    }

    private void reportAnalysisOutcome(String outcome) {
        synchronized(mCallbackLock) {
            synchronized(mLock) {
                if(mClosed || mCompleted || mListener == null
                        || outcome.equals(mLastReportedOutcome))
                    return;
                mLastReportedOutcome = outcome;
            }
            mListener.onAnalysisOutcome(outcome);
        }
    }

    /** Whether a chunk appended while idle should start an analysis pass by itself. */
    static boolean shouldStartAnalysis(boolean tcpPayload, boolean connectionControl) {
        return tcpPayload || connectionControl;
    }

    /**
     * True once the oldest block that analysis can still read lies after the chunk that
     * last opened a service connection. A stream cannot be decoded without its first
     * bytes, so nothing captured so far can still yield a result.
     */
    static boolean decodableRangeExceeded(long analysisStartOffset,
                                          long lastServiceOpenOffset) {
        return analysisStartOffset > lastServiceOpenOffset;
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

    static boolean candidateCanConfirmFromTimer(boolean candidateSame,
                                                int confirmations,
                                                long candidateCaptureGeneration,
                                                long expectedCaptureGeneration,
                                                long lastAnalyzedCaptureGeneration,
                                                long currentCaptureGeneration,
                                                boolean pendingCaptureData,
                                                boolean analysisRunning) {
        return candidateSame && confirmations == 1
                && candidateCaptureGeneration == expectedCaptureGeneration
                && currentCaptureGeneration == expectedCaptureGeneration
                && !pendingCaptureData && !analysisRunning
                && lastAnalyzedCaptureGeneration >= currentCaptureGeneration;
    }

    /** Only capacity/timeout recovery replays the previous window. */
    static boolean canAnalyzeWithoutSegment(boolean replayRequested,
                                            int lastAnalysisBytes) {
        return lastAnalysisBytes > 0 && replayRequested;
    }

    static boolean retainedCandidateSettled(long lastAnalyzedCaptureGeneration,
                                            long currentCaptureGeneration,
                                            boolean pendingCaptureData,
                                            boolean analysisRunning) {
        return !pendingCaptureData && !analysisRunning
                && lastAnalyzedCaptureGeneration >= currentCaptureGeneration;
    }

    static boolean shouldStopForAnalysisError(Error error) {
        return error instanceof OutOfMemoryError || error instanceof StackOverflowError;
    }

    private long analysisDelayLocked() {
        if(mWaitingForHomeReported)
            return HOME_ANALYSIS_WAIT_MS;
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

    static boolean analysisTimeoutRetryAllowed(boolean hasReplayableSnapshot,
                                               int retryCount) {
        return hasReplayableSnapshot && retryCount >= 0
                && retryCount < ANALYSIS_TIMEOUT_RETRY_LIMIT;
    }

    static long analysisTimeoutRetryDelayMillis(boolean hasNewCaptureData) {
        return hasNewCaptureData ? 0L : ANALYSIS_COALESCE_MS;
    }

    static int analysisTimeoutRetryStateAfterOutcome(boolean timedOut,
                                                     int previousRetryCount) {
        if(previousRetryCount < 0)
            throw new IllegalArgumentException("analysis timeout retry count is negative");
        return timedOut ? previousRetryCount : 0;
    }

    static int capacityRetryStateAfterOutcome(boolean capacityExhausted,
                                              int previousRetryCount) {
        if(previousRetryCount < 0)
            throw new IllegalArgumentException("capacity retry count is negative");
        return capacityExhausted ? previousRetryCount : 0;
    }

    private void deliverFailure(String reason, Map<String, Object> diagnostics) {
        synchronized(mCallbackLock) {
            synchronized(mLock) {
                if(mClosed || mListener == null || mTerminalCallbackDelivered)
                    return;
                mTerminalCallbackDelivered = true;
            }
            Log.e(TAG, "Automatic export stopped: " + reason);
            mListener.onAnalysisFinished(diagnostics);
            mListener.onFailure(reason);
        }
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
                                       String c2Base64Sha256) {
        return "YKA-CAPTURE-IMPORT-IDENTITY-V2\n"
                + accountBindingSha256 + "\n"
                + canonicalSha256 + "\n"
                + c2Base64Sha256;
    }

    static String candidateFingerprint(String accountBindingSha256,
                                       String canonicalSha256,
                                       String c2Base64Sha256,
                                       String parserMode,
                                       String analysisSource) {
        return "YKA-CAPTURE-CANDIDATE-V5\n"
                + candidateFingerprint(accountBindingSha256, canonicalSha256,
                c2Base64Sha256)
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
                        first.canonicalSha256, first.c2Base64Sha256).equals(
                        candidateFingerprint(second.accountBindingSha256,
                                second.canonicalSha256, second.c2Base64Sha256));
    }

    /** Native limit for the capture in {@code mode}. Zero, no limit, when nothing is stored. */
    public static int maxDumpBytes(Prefs.DumpMode mode) {
        return mode == Prefs.DumpMode.NONE ? 0 : MAX_SESSION_CAPTURE_BYTES;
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
}
