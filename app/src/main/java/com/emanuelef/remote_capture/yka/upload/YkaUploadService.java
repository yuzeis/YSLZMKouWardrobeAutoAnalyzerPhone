package com.emanuelef.remote_capture.yka.upload;

import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.os.IBinder;
import android.util.AtomicFile;

import androidx.annotation.Nullable;
import androidx.core.app.NotificationCompat;
import androidx.core.app.ServiceCompat;
import androidx.core.content.ContextCompat;

import com.emanuelef.remote_capture.Log;
import com.emanuelef.remote_capture.R;
import com.emanuelef.remote_capture.Utils;
import com.emanuelef.remote_capture.model.Prefs;
import com.emanuelef.remote_capture.yka.diagnostics.YkaDiagnosticManager;
import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonObject;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.text.DateFormat;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/** Separate foreground uploader so the VPN can stop immediately after analysis. */
public final class YkaUploadService extends Service {
    public static final String ACTION_UPLOAD_RESULT_AVAILABLE =
            "com.emanuelef.remote_capture.action.YKA_UPLOAD_RESULT_AVAILABLE";
    private static final String TAG = "YkaUploadService";
    private static final String CHANNEL = "YKA_UPLOAD";
    private static final int FOREGROUND_NOTIFICATION_ID = 7;
    private static final int RESULT_NOTIFICATION_ID = 8;
    private static final String EXTRA_DIRECTORY = "directory";
    private static final String EXTRA_DIAGNOSTIC_SESSION_ID = "diagnostic_session_id";
    private static final String SESSION_ROOT = "yka-upload-sessions";
    private static final String LAST_RESULT_FILE_NAME = "yka-upload-last-result.json";
    // A pending session temporarily contains both the uncompressed source tree and its ZIP.
    static final long MAX_RETAINED_SESSION_BYTES =
            YkaUploadBundleBuilder.DEFAULT_MAX_INPUT_BYTES
                    + YkaUploadBundleBuilder.DEFAULT_MAX_ARCHIVE_BYTES
                    + 24L * 1024L * 1024L;
    private static final Gson GSON = new GsonBuilder().setPrettyPrinting().create();
    private static final Object RETENTION_LOCK = new Object();
    private static final Set<String> STARTING_SESSION_PATHS = new HashSet<>();
    private static final Set<String> ACTIVE_SESSION_PATHS = new HashSet<>();
    private static final Set<String> PREPARING_SESSION_PATHS = new HashSet<>();

    private final ExecutorService executor = Executors.newSingleThreadExecutor();
    // Guard start IDs and task count with the same lock used for session ownership.
    private int latestStartId;
    private int pendingJobs;
    private volatile boolean stopping;
    private boolean foregroundStarted;

    public static void enqueue(Context context, File directory, String primaryHost,
                               String fallbackHost, int port,
                               String diagnosticSessionId) throws IOException {
        enqueue(context, directory, primaryHost, fallbackHost, port, diagnosticSessionId,
                YkaUploadManifest.ANALYSIS_STATUS_SUCCESS, null);
    }

    public static void enqueue(Context context, File directory, String primaryHost,
                               String fallbackHost, int port, String diagnosticSessionId,
                               String analysisStatus, String failureReason) throws IOException {
        File session = requirePrivateSession(context, directory);
        YkaCollectorEndpoint primary = new YkaCollectorEndpoint(primaryHost, port, false);
        YkaCollectorEndpoint fallback = fallbackHost == null || fallbackHost.trim().isEmpty()
                ? null : new YkaCollectorEndpoint(fallbackHost, port, true);
        if(YkaCollectorEndpoint.isRetiredHostname(primary.hostname()) || fallback != null)
            throw new IOException("upload requires consent to a current collector");
        YkaUploadSession.PackagingRequest request = new YkaUploadSession.PackagingRequest();
        request.host = primaryHost;
        request.port = port;
        request.diagnosticSessionId = diagnosticSessionId;
        request.analysisStatus = analysisStatus;
        request.failureReason = failureReason;
        YkaUploadSession.writePackagingRequest(session, request);
        YkaUploadBundleBuilder builder = new YkaUploadBundleBuilder(
                session.getName(), System.currentTimeMillis(), new YkaPrivateUploadStore(session),
                analysisStatus, failureReason);
        for(String name : builder.requiredPaths())
            builder.add(name, new File(session, name));
        YkaPendingUploadState pending = YkaPendingUploadState.prepare(session,
                builder.build(), primary, fallback, diagnosticSessionId);
        cleanupRetainedSessions(context, session);
        startPending(context, session, pending.diagnosticSessionId());
    }

    /** Re-queues a retained app-private session after an explicit retry action. */
    public static void retry(Context context, File directory) throws IOException {
        File session = requirePrivateSession(context, directory);
        YkaPendingUploadState pending = YkaPendingUploadState.load(session);
        requireCurrentDisclosure(pending);
        if(!pending.retryAllowed(System.currentTimeMillis()))
            throw new IOException("upload retry is unavailable or deferred");
        cleanupRetainedSessions(context, session);
        startPending(context, session, pending.diagnosticSessionId());
    }

    /** Re-queues retained sessions prepared under the current disclosure. */
    public static int retryAllPending(Context context) {
        cleanupRetainedSessions(context, null);
        File root = new File(context.getNoBackupFilesDir(), SESSION_ROOT);
        File[] sessions = root.listFiles(File::isDirectory);
        if(sessions == null) return 0;
        int queued = 0;
        for(File entry : sessions) {
            try {
                File session = requirePrivateSession(context, entry);
                YkaUploadSession.PackagingRequest request =
                        YkaUploadSession.packagingRequest(session);
                if(request != null) {
                    if(packageAgain(context, session, request)) queued++;
                    continue;
                }
                YkaPendingUploadState pending = YkaPendingUploadState.load(session);
                if(!mayResume(pending))
                    continue;
                if(startPending(context, session, pending.diagnosticSessionId())) queued++;
            } catch(IOException | RuntimeException error) {
                Log.w(TAG, "Skipping invalid retained upload session: " + entry.getName());
            }
        }
        return queued;
    }

    private static boolean packageAgain(Context context, File session,
                                        YkaUploadSession.PackagingRequest request)
            throws IOException {
        String path = normalizedSessionPath(session);
        synchronized(RETENTION_LOCK) {
            // The capture that owns this session may still be packaging it.
            if(!PREPARING_SESSION_PATHS.add(path)) return false;
        }
        try {
            // An attempt that was cut short can leave its archive behind.
            File[] archives = session.listFiles((directory, name) -> name.endsWith(".zip"));
            if(archives != null) for(File archive : archives) deleteTree(archive);
            enqueue(context, session, request.host, "", request.port,
                    request.diagnosticSessionId, request.analysisStatus, request.failureReason);
            return true;
        } catch(YkaUploadTooLargeException error) {
            YkaUploadSession.deleteIfNotPending(session);
            throw error;
        } finally {
            releasePreparingSession(session);
        }
    }

    /**
     * Ends an upload whose bundle could not be created: keeps it when a later start can
     * package it again, otherwise deletes its data. Tells the user which of the two happened.
     */
    public static void abandonPreparation(Context context, File session, @Nullable Throwable error) {
        if(new File(session, YkaPendingUploadState.FILE_NAME).isFile()) return;
        boolean tooLarge = error instanceof YkaUploadTooLargeException;
        boolean keep = !tooLarge && YkaUploadSession.packagingRequest(session) != null;
        if(!keep) YkaUploadSession.deleteIfNotPending(session);
        postNotice(context, tooLarge ? R.string.yka_upload_too_large
                : keep ? R.string.yka_upload_not_packaged_kept
                : R.string.yka_upload_not_packaged);
    }

    /** A disclosure applies to the one retained archive shown on screen. */
    public static final class RetainedUpload {
        public final String sessionId;
        public final boolean migrating;
        public final YkaCollectorEndpoint receiver;
        private final long attempt;
        private final String archiveSha256;
        private final File directory;

        private RetainedUpload(YkaPendingUploadState pending) throws IOException {
            sessionId = pending.diagnosticSessionId();
            attempt = pending.attemptCount();
            migrating = pending.needsCollectorMigration();
            YkaCollectorEndpoint bound = pending.boundEndpoint();
            receiver = migrating ? new YkaCollectorEndpoint(
                    Prefs.YKA_REMOTE_COLLECTOR_HOST, Prefs.YKA_REMOTE_COLLECTOR_PORT, false)
                    : bound != null ? bound : pending.primary();
            archiveSha256 = pending.recordedArchiveSha256();
            directory = pending.directory();
        }
    }

    @Nullable
    public static RetainedUpload nextUploadForReview(Context context) {
        File root = new File(context.getNoBackupFilesDir(), SESSION_ROOT);
        File[] sessions = root.listFiles(File::isDirectory);
        if(sessions == null) return null;
        for(File entry : sessions) {
            try {
                File directory = requirePrivateSession(context, entry);
                YkaPendingUploadState pending = YkaPendingUploadState.load(directory);
                if(pending.usesCurrentDisclosure() && (pending.needsCollectorMigration()
                        ? Prefs.isYkaOfficialCollectorConfigured() : pending.pausedForConfirmation()))
                    return new RetainedUpload(pending);
            } catch(IOException | RuntimeException invalid) {
                Log.w(TAG, "Skipping invalid retained diagnostic bundle");
            }
        }
        return null;
    }

    /** Called on the diagnostic viewer's worker after confirmation for the displayed archive. */
    public static boolean authorizeRetainedUpload(Context context, RetainedUpload shown,
                                                 long acceptedAt) throws IOException {
        if(shown.migrating && !Prefs.isYkaOfficialCollectorConfigured())
            throw new IOException("Official diagnostic receiver is not configured");
        File directory = requirePrivateSession(context, shown.directory);
        String path = normalizedSessionPath(directory);
        synchronized(RETENTION_LOCK) {
            if(ACTIVE_SESSION_PATHS.contains(path) || STARTING_SESSION_PATHS.contains(path)
                    || !PREPARING_SESSION_PATHS.add(path)) return false;
        }
        try {
            YkaPendingUploadState pending = YkaPendingUploadState.load(directory);
            if(!pending.usesCurrentDisclosure() || shown.migrating != pending.needsCollectorMigration()
                    || shown.attempt != pending.attemptCount()
                    || !shown.sessionId.equals(pending.diagnosticSessionId())
                    || !shown.archiveSha256.equals(pending.recordedArchiveSha256())) return false;
            if(shown.migrating) {
                if(!pending.renewCollectorConsent(shown.receiver, acceptedAt)) return false;
            } else {
                if(!pending.pausedForConfirmation()) return false;
                YkaCollectorEndpoint current = new RetainedUpload(pending).receiver;
                if(!current.hostname().equals(shown.receiver.hostname())
                        || current.port() != shown.receiver.port()) return false;
                pending.bundle();
                pending.resumeConfirmedUpload();
            }
            startPending(context, directory, shown.sessionId);
            return true;
        } finally {
            releasePreparingSession(directory);
        }
    }

    static boolean startPending(Context context, File directory,
                                String diagnosticSessionId) {
        String normalizedPath = normalizedSessionPath(directory);
        synchronized(RETENTION_LOCK) {
            // Protect the durable bundle before the asynchronous service callback.
            // Otherwise a concurrent retry/cleanup can delete it in this hand-off window.
            if(ACTIVE_SESSION_PATHS.contains(normalizedPath)
                    || !STARTING_SESSION_PATHS.add(normalizedPath)) return false;
        }
        try {
            Intent intent = new Intent(context, YkaUploadService.class)
                    .putExtra(EXTRA_DIRECTORY, directory.getAbsolutePath())
                    .putExtra(EXTRA_DIAGNOSTIC_SESSION_ID, diagnosticSessionId);
            ContextCompat.startForegroundService(context, intent);
            return true;
        } catch(RuntimeException error) {
            releaseStartingSession(normalizedPath);
            // The pending bundle is already durable. Any framework/OEM failure
            // to start this optional service must leave it queued instead of
            // escaping back into the capture/UI path.
            Log.w(TAG, "Upload retained for foreground retry after start failure: "
                    + error.getClass().getName());
            postNotice(context, R.string.yka_upload_notification_deferred);
            return false;
        }
    }

    /** Protects a capture-owned PCAP while its dumper or bundle builder can still touch it. */
    public static void protectPreparingSession(File directory) {
        String path = normalizedSessionPath(directory);
        if(path.isEmpty()) return;
        synchronized(RETENTION_LOCK) {
            PREPARING_SESSION_PATHS.add(path);
        }
    }

    /** Releases capture-side protection after the PCAP is sealed and packaging has finished. */
    public static void releasePreparingSession(File directory) {
        String path = normalizedSessionPath(directory);
        if(path.isEmpty()) return;
        synchronized(RETENTION_LOCK) {
            PREPARING_SESSION_PATHS.remove(path);
        }
    }

    static boolean isForegroundStartRestriction(Throwable error) {
        for(Throwable current = error; current != null; current = current.getCause()) {
            if(isForegroundStartRestrictionClassName(current.getClass().getName(),
                    Build.VERSION.SDK_INT)) return true;
        }
        return false;
    }

    static boolean isForegroundStartRestrictionClassName(String className, int sdkInt) {
        return sdkInt >= Build.VERSION_CODES.S
                && "android.app.ForegroundServiceStartNotAllowedException".equals(className);
    }

    private static void postNotice(Context context, int text) {
        try {
            context = Utils.localizedContext(context);
            NotificationManager manager = (NotificationManager) context.getSystemService(
                    Context.NOTIFICATION_SERVICE);
            if(manager == null) return;
            if(Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                manager.createNotificationChannel(new NotificationChannel(CHANNEL,
                        context.getString(R.string.yka_upload_notification_channel),
                        NotificationManager.IMPORTANCE_DEFAULT));
            }
            PendingIntent action = launchPendingIntent(context);
            if(action == null) return;
            NotificationCompat.Builder notification = new NotificationCompat.Builder(
                    context, CHANNEL)
                    .setSmallIcon(R.drawable.ic_logo)
                    .setContentTitle(context.getString(
                            R.string.yka_upload_notification_title))
                    .setContentText(context.getString(text))
                    .setStyle(new NotificationCompat.BigTextStyle().bigText(
                            context.getString(text)))
                    .setOnlyAlertOnce(false).setAutoCancel(true)
                    .setContentIntent(action);
            Utils.postNotification(context, RESULT_NOTIFICATION_ID, notification.build());
        } catch(RuntimeException error) {
            Log.w(TAG, "Could not publish upload notice: " + error);
        }
    }

    @Override protected void attachBaseContext(Context base) {
        super.attachBaseContext(Utils.localizedContext(base));
    }

    @Override public void onCreate() {
        super.onCreate();
        NotificationManager manager = (NotificationManager) getSystemService(
                Context.NOTIFICATION_SERVICE);
        if(manager != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationChannel channel = new NotificationChannel(CHANNEL,
                    getString(R.string.yka_upload_notification_channel),
                    NotificationManager.IMPORTANCE_DEFAULT);
            try {
                manager.createNotificationChannel(channel);
            } catch(RuntimeException error) {
                Log.e(TAG, "Could not create upload notification channel: " + error);
            }
        }
    }

    @Override public int onStartCommand(@Nullable Intent intent, int flags, int startId) {
        try {
            return startUpload(intent, startId);
        } finally {
            synchronized(RETENTION_LOCK) {
                latestStartId = startId;
            }
            stopIfIdle();
        }
    }

    private int startUpload(@Nullable Intent intent, int startId) {
        String path = intent == null ? null : intent.getStringExtra(EXTRA_DIRECTORY);
        if(stopping) {
            releaseStartingSession(path);
            stopSelf(startId);
            return START_NOT_STICKY;
        }
        try {
            if(!foregroundStarted) {
                NotificationCompat.Builder notification = notification(
                        getString(R.string.yka_upload_notification_running)).setProgress(0, 0, true);
                if(Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q)
                    startForeground(FOREGROUND_NOTIFICATION_ID, notification.build(),
                            ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC);
                else
                    startForeground(FOREGROUND_NOTIFICATION_ID, notification.build());
                foregroundStarted = true;
            }
        } catch(RuntimeException error) {
            // The pending bundle is already durable. OEM/background FGS policy must
            // leave it queued for an explicit retry instead of crashing the process.
            Log.e(TAG, "Could not enter foreground upload state: " + error);
            releaseStartingSession(path);
            postNotice(this, R.string.yka_upload_notification_deferred);
            return START_NOT_STICKY;
        }

        String diagnosticSessionId = intent == null ? null
                : intent.getStringExtra(EXTRA_DIAGNOSTIC_SESSION_ID);
        if(path == null) {
            File retained = firstPendingSession();
            if(retained == null) {
                return START_NOT_STICKY;
            }
            path = retained.getAbsolutePath();
            try {
                diagnosticSessionId = YkaPendingUploadState.load(retained)
                        .diagnosticSessionId();
            } catch(IOException invalidPending) {
                return START_NOT_STICKY;
            }
        }
        if(diagnosticSessionId == null || diagnosticSessionId.trim().isEmpty()) {
            releaseStartingSession(path);
            return START_NOT_STICKY;
        }
        queue(path, diagnosticSessionId);
        return START_REDELIVER_INTENT;
    }

    private void queue(String path, String diagnosticSessionId) {
        String normalizedPath = normalizedSessionPath(new File(path));
        synchronized(RETENTION_LOCK) {
            STARTING_SESSION_PATHS.remove(normalizedPath);
            if(stopping || !ACTIVE_SESSION_PATHS.add(normalizedPath)) return;
            pendingJobs++;
            executor.execute(new UploadTask(normalizedPath, diagnosticSessionId));
        }
    }

    private final class UploadTask implements Runnable {
        private final String path;
        private final String diagnosticSessionId;

        private UploadTask(String path, String diagnosticSessionId) {
            this.path = path;
            this.diagnosticSessionId = diagnosticSessionId;
        }

        @Override public void run() {
            try {
                if(!stopping) upload(path, diagnosticSessionId);
            } finally {
                finish();
            }
        }

        private void finish() {
            synchronized(RETENTION_LOCK) {
                ACTIVE_SESSION_PATHS.remove(path);
                pendingJobs--;
            }
            stopIfIdle();
        }
    }

    private void stopIfIdle() {
        int startId;
        synchronized(RETENTION_LOCK) {
            if(stopping || pendingJobs != 0 || latestStartId == 0) return;
            startId = latestStartId;
        }
        stopSelf(startId);
    }

    private void upload(String path, String expectedDiagnosticSessionId) {
        File directory = new File(path);
        YkaPendingUploadState pending = null;
        try {
            directory = requirePrivateSession(this, directory);
            YkaPendingUploadState loaded = YkaPendingUploadState.load(directory);
            if(!expectedDiagnosticSessionId.equals(loaded.diagnosticSessionId()))
                throw new IOException("upload intent diagnostic session identity mismatch");
            requireCurrentDisclosure(loaded);
            if(!loaded.retryAllowed(System.currentTimeMillis())) {
                if(loaded.isRetryable()) notifyRetryTime(loaded);
                return;
            }
            pending = loaded;
            YkaUploadBundle bundle = pending.bundle();
            YkaCollectorEndpoint primary = pending.primary();
            YkaCollectorEndpoint fallback = pending.fallback();
            YkaCollectorEndpoint bound = pending.boundEndpoint();
            if(stopping) return;
            pending.markUploading();
            persistPending(pending, "uploading");

            String installationToken = YkaInstallationIdentity.getOrCreate(this);
            YkaPendingUploadState durableState = pending;
            YkaUploadClient.InitializationObserver observer =
                    new YkaUploadClient.InitializationObserver() {
                        @Override public void onInitializeAttempt(
                                YkaCollectorEndpoint endpoint) throws IOException {
                            durableState.markEndpointCommitted(endpoint);
                            updateUploadNotification(getString(R.string.yka_upload_connecting), -1);
                        }

                        @Override public void onInitializeCommitted(
                                YkaCollectorEndpoint endpoint) throws IOException {
                            durableState.markEndpointCommitted(endpoint);
                        }

                        @Override public void onNoEndpointCommitted() throws IOException {
                            durableState.clearBoundEndpoint();
                        }

                        @Override public void onUploadProgress(long confirmedBytes, long totalBytes,
                                                               int nextPart) {
                            long now = System.currentTimeMillis();
                            durableState.noteProgress(confirmedBytes, now);
                            if(confirmedBytes == totalBytes) {
                                onFinalizing();
                                return;
                            }
                            int percent = (int)(100L * confirmedBytes / totalBytes);
                            String progress = getString(R.string.yka_upload_confirmed_progress,
                                    percent, Utils.formatBytes(confirmedBytes), Utils.formatBytes(totalBytes));
                            updateUploadNotification(getString(R.string.yka_upload_sending_part,
                                    nextPart + 1L, progress,
                                    DateFormat.getTimeInstance(DateFormat.MEDIUM).format(new Date(now))), percent);
                        }

                        @Override public void onFinalizing() {
                            updateUploadNotification(getString(R.string.yka_upload_waiting_receipt), -1);
                        }
                    };
            YkaUploadClient.Result result = new YkaUploadClient(
                    new HttpsYkaUploadTransport(this, installationToken), primary, fallback,
                    pending.idempotencyKey(), bound, observer)
                    .upload(bundle);
            if(stopping) return;
            if(!result.complete) {
                if(result.dailyLimit == null)
                    throw new IOException("collector did not acknowledge the upload");
                YkaUploadProtocol.DailyLimit limit = new YkaUploadProtocol.DailyLimit(
                        pending.markRateLimited(result.dailyLimit),
                        result.dailyLimit.remainingDailyUploads);
                persistRateLimit(pending, limit);
                recordRateLimitedDiagnostics(pending, limit);
                notifyRetryTime(pending);
                return;
            }

            // A user-visible success and cleanup are permitted only after the final hash ACK.
            persistResult(result, bundle, pending);
            recordCompletedDiagnostics(result, bundle, pending);
            try {
                sendBroadcast(new Intent(ACTION_UPLOAD_RESULT_AVAILABLE)
                        .setPackage(getPackageName()));
            } catch(RuntimeException error) {
                Log.w(TAG, "Could not signal completed upload receipt: " + error);
            }
            tryNotifyFinished(getString(R.string.yka_upload_notification_complete,
                    result.caseCode), true, null);
            deleteSession(directory);
        } catch(Exception error) {
            if(stopping) return;
            Log.e(TAG, "Online diagnostic upload failed: " + error);
            boolean retryable = false;
            boolean paused = false;
            long retryAt = 0;
            if(pending != null) {
                try {
                    pending.markFailed(error);
                    retryAt = pending.retryAtEpochMillis();
                    retryable = pending.isRetryable();
                    paused = pending.pausedForConfirmation();
                }
                catch(IOException stateError) {
                    error.addSuppressed(stateError);
                    Log.e(TAG, "Could not persist pending upload failure: " + stateError);
                }
            }
            try {
                recordFailedDiagnostics(error, pending);
            } catch(RuntimeException diagnosticError) {
                Log.e(TAG, "Could not record upload failure diagnostics: " + diagnosticError);
            }
            persistFailure(error, pending, retryable);
            String detail = error instanceof YkaUploadHttpException
                    ? "HTTP " + ((YkaUploadHttpException) error).status
                    : error.getClass().getSimpleName();
            String message = retryable
                    ? getString(R.string.yka_upload_interrupted, detail,
                            retryTime(retryAt))
                    : getString(paused ? R.string.yka_upload_paused
                            : R.string.yka_upload_notification_failed, detail);
            tryNotifyFinished(message, false, retryable ? pending.directory() : null);
        }
    }

    private static String retryTime(long at) {
        return DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.MEDIUM).format(new Date(at));
    }

    private void notifyRetryTime(YkaPendingUploadState pending) throws IOException {
        tryNotifyFinished(getString(pending.isRateLimited() ? R.string.yka_upload_quota_wait
                        : R.string.yka_upload_retry_later,
                retryTime(pending.retryAtEpochMillis())), false, pending.directory());
    }

    private void recordFailedDiagnostics(Throwable error, YkaPendingUploadState pending) {
        if(pending == null) return;
        // Upload is an optional follow-up to a completed local export. Never let an
        // asynchronous network failure overwrite the capture's EXPORTED state.
        Map<String, Object> values = new LinkedHashMap<>();
        values.put("state", "failed");
        values.put("error_code", "ONLINE_UPLOAD_FAILED");
        values.put("error_message", safeMessage(error));
        values.put("error_type", error == null ? "unknown" : error.getClass().getName());
        try {
            pending.addProgressTo(values);
            values.put("paused_for_confirmation", pending.pausedForConfirmation());
            values.put("attempt_count", pending.attemptCount());
            YkaDiagnosticManager.putAllForSession(this, pending.diagnosticSessionId(),
                    "upload", values);
        } catch(IOException invalidState) {
            Log.e(TAG, "Could not resolve upload diagnostic session: " + invalidState);
        }
    }

    private void persistResult(YkaUploadClient.Result result,
                               YkaUploadBundle bundle,
                               YkaPendingUploadState pending) throws IOException {
        JsonObject value = new JsonObject();
        value.addProperty("status", "complete");
        value.addProperty("session_id", pending.diagnosticSessionId());
        value.addProperty("case_code", result.caseCode);
        value.addProperty("expires_at_epoch_ms", result.expiresAtEpochMillis);
        value.addProperty("remaining_daily_uploads", result.remainingDailyUploads);
        value.addProperty("collector_host", result.endpoint.hostname());
        value.addProperty("collector_port", result.endpoint.port());
        value.addProperty("archive_sha256", bundle.archiveSha256());
        value.addProperty("archive_size_bytes", bundle.sizeBytes());
        value.addProperty("completed_at_epoch_ms", System.currentTimeMillis());
        writeResult(value);
        YkaUploadReceiptStore.writeCompleted(this, value);
    }

    private void recordCompletedDiagnostics(YkaUploadClient.Result result,
                                            YkaUploadBundle bundle,
                                            YkaPendingUploadState pending) {
        try {
            Map<String, Object> values = new LinkedHashMap<>();
            values.put("state", "complete");
            values.put("case_code", result.caseCode);
            values.put("collector_host", result.endpoint.hostname());
            values.put("archive_sha256", bundle.archiveSha256());
            YkaDiagnosticManager.putAllForSession(this, pending.diagnosticSessionId(),
                    "upload", values);
        } catch(IOException | RuntimeException error) {
            Log.e(TAG, "Could not record completed upload diagnostics: " + error);
        }
    }

    private void recordRateLimitedDiagnostics(YkaPendingUploadState pending,
                                               YkaUploadProtocol.DailyLimit limit) {
        try {
            Map<String, Object> values = new LinkedHashMap<>();
            values.put("state", "rate_limited");
            values.put("retry_after_seconds", limit.retryAfterSeconds);
            pending.addProgressTo(values);
            values.put("retry_after_epoch_ms", pending.retryAtEpochMillis());
            values.put("remaining_daily_uploads", limit.remainingDailyUploads);
            YkaDiagnosticManager.putAllForSession(this, pending.diagnosticSessionId(),
                    "upload", values);
        } catch(IOException | RuntimeException error) {
            Log.e(TAG, "Could not record upload rate-limit diagnostics: " + error);
        }
    }

    private void persistPending(YkaPendingUploadState pending, String status) {
        JsonObject value = new JsonObject();
        value.addProperty("status", status);
        value.addProperty("session_id", pending.directory().getName());
        value.addProperty("retryable", true);
        try {
            value.addProperty("attempt_count", pending.attemptCount());
            writeResult(value);
        } catch(IOException writeError) {
            Log.e(TAG, "Could not persist upload pending state: " + writeError);
        }
    }

    private void persistRateLimit(YkaPendingUploadState pending,
                                  YkaUploadProtocol.DailyLimit limit) {
        JsonObject value = new JsonObject();
        value.addProperty("status", "rate_limited");
        value.addProperty("session_id", pending.directory().getName());
        value.addProperty("retryable", true);
        value.addProperty("retry_after_seconds", limit.retryAfterSeconds);
        value.addProperty("remaining_daily_uploads", limit.remainingDailyUploads);
        try { writeResult(value); }
        catch(IOException writeError) {
            Log.e(TAG, "Could not persist upload rate limit: " + writeError);
        }
    }

    private void persistFailure(Exception error, YkaPendingUploadState pending,
                                boolean retryable) {
        JsonObject value = new JsonObject();
        value.addProperty("status", "failed");
        value.addProperty("retryable", retryable);
        if(pending != null) {
            value.addProperty("session_id", pending.directory().getName());
            try { value.addProperty("attempt_count", pending.attemptCount()); }
            catch(IOException ignored) { }
        }
        value.addProperty("error_type", error.getClass().getName());
        value.addProperty("error_message", safeMessage(error));
        try { writeResult(value); }
        catch(IOException writeError) {
            Log.e(TAG, "Could not persist upload failure: " + writeError);
        }
    }

    private void writeResult(JsonObject value) throws IOException {
        File destination = new File(getFilesDir(), LAST_RESULT_FILE_NAME);
        AtomicFile atomic = new AtomicFile(destination);
        byte[] encoded = GSON.toJson(value).getBytes(StandardCharsets.UTF_8);
        FileOutputStream output = null;
        try {
            output = atomic.startWrite();
            output.write(encoded);
            output.flush();
            output.getFD().sync();
            atomic.finishWrite(output);
        } catch(IOException error) {
            if(output != null) atomic.failWrite(output);
            throw error;
        }
    }

    private NotificationCompat.Builder notification(String text) {
        return new NotificationCompat.Builder(this, CHANNEL)
                .setSmallIcon(R.drawable.ic_logo)
                .setContentTitle(getString(R.string.yka_upload_notification_title))
                .setContentText(text)
                .setStyle(new NotificationCompat.BigTextStyle().bigText(text))
                .setOnlyAlertOnce(true)
                .setOngoing(true);
    }

    private void updateUploadNotification(String text, int percent) {
        if(stopping) return;
        NotificationCompat.Builder builder = notification(text)
                .setProgress(100, Math.max(0, percent), percent < 0);
        Utils.postNotification(this, FOREGROUND_NOTIFICATION_ID, builder.build());
    }

    private void notifyFinished(String text, boolean success, @Nullable File retryDirectory) {
        NotificationManager manager = (NotificationManager) getSystemService(
                Context.NOTIFICATION_SERVICE);
        if(manager == null) return;
        NotificationCompat.Builder notification = notification(text)
                .setOngoing(false)
                .setAutoCancel(retryDirectory == null)
                .setOnlyAlertOnce(false)
                .setPriority(success ? NotificationCompat.PRIORITY_HIGH
                        : NotificationCompat.PRIORITY_DEFAULT);
        if(success || retryDirectory == null) {
            PendingIntent action = launchPendingIntent(this);
            if(action != null) notification.setContentIntent(action);
        } else {
            Intent retry = new Intent(this, YkaUploadService.class)
                    .putExtra(EXTRA_DIRECTORY, retryDirectory.getAbsolutePath());
            try {
                retry.putExtra(EXTRA_DIAGNOSTIC_SESSION_ID,
                        YkaPendingUploadState.load(retryDirectory).diagnosticSessionId());
            } catch(IOException invalidPending) {
                Log.e(TAG, "Could not bind retry action to diagnostic session: "
                        + invalidPending);
                return;
            }
            int flags = PendingIntent.FLAG_UPDATE_CURRENT;
            if(Build.VERSION.SDK_INT >= Build.VERSION_CODES.M)
                flags |= PendingIntent.FLAG_IMMUTABLE;
            PendingIntent action = Build.VERSION.SDK_INT >= Build.VERSION_CODES.O
                    ? PendingIntent.getForegroundService(this,
                    retryDirectory.getName().hashCode(), retry, flags)
                    : PendingIntent.getService(this,
                    retryDirectory.getName().hashCode(), retry, flags);
            notification.setContentIntent(action);
        }
        Utils.postNotification(this, RESULT_NOTIFICATION_ID, notification.build());
    }

    @Nullable
    private static PendingIntent launchPendingIntent(Context context) {
        Intent launch = context.getPackageManager().getLaunchIntentForPackage(
                context.getPackageName());
        if(launch == null) return null;
        launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        int flags = PendingIntent.FLAG_UPDATE_CURRENT;
        if(Build.VERSION.SDK_INT >= Build.VERSION_CODES.M)
            flags |= PendingIntent.FLAG_IMMUTABLE;
        return PendingIntent.getActivity(context, RESULT_NOTIFICATION_ID, launch, flags);
    }

    private void tryNotifyFinished(String text, boolean success,
                                   @Nullable File retryDirectory) {
        try { notifyFinished(text, success, retryDirectory); }
        catch(RuntimeException error) {
            Log.e(TAG, "Could not publish upload notification: " + error);
        }
    }

    private void deleteSession(File directory) {
        try {
            File root = new File(getNoBackupFilesDir(), SESSION_ROOT).getCanonicalFile();
            File target = directory.getCanonicalFile();
            if(!target.getPath().startsWith(root.getPath() + File.separator))
                return;
            deleteTree(target);
        } catch(IOException | RuntimeException error) {
            Log.e(TAG, "Could not verify upload cleanup path: " + error);
        }
    }

    private static void deleteTree(File value) {
        File[] children = value.listFiles();
        if(children != null)
            for(File child : children)
                deleteTree(child);
        if(!value.delete())
            Log.w(TAG, "Could not delete private upload artifact: " + value.getName());
    }

    private File firstPendingSession() {
        File root = new File(getNoBackupFilesDir(), SESSION_ROOT);
        File[] sessions = root.listFiles(File::isDirectory);
        if(sessions == null) return null;
        for(File session : sessions) {
            try {
                YkaPendingUploadState pending = YkaPendingUploadState.load(session);
                if(mayResume(pending)) return session;
            } catch(IOException ignored) { }
        }
        return null;
    }

    private static void requireCurrentDisclosure(YkaPendingUploadState pending)
            throws IOException {
        if(!pending.usesCurrentDisclosure() || pending.needsCollectorMigration())
            throw new IOException("pending upload requires renewed diagnostic disclosure");
    }

    private static boolean mayResume(YkaPendingUploadState pending) throws IOException {
        return pending.usesCurrentDisclosure() && !pending.needsCollectorMigration()
                && pending.retryAllowed(System.currentTimeMillis());
    }

    /** Cleans crash leftovers and enforces the app-private retry quota at process start. */
    static int cleanupRetainedSessions(Context context, File protectedSession) {
        synchronized(RETENTION_LOCK) {
            return cleanupRetainedSessionsLocked(context,
                    protectedSession == null ? null
                            : normalizedSessionPath(protectedSession));
        }
    }

    private static int cleanupRetainedSessionsLocked(Context context, String protectedPath) {
        File root = new File(context.getNoBackupFilesDir(), SESSION_ROOT);
        File[] entries = root.listFiles(File::isDirectory);
        if(entries == null) return 0;
        List<File> removable = new ArrayList<>();
        List<File> pending = new ArrayList<>();
        List<File> awaitingPackaging = new ArrayList<>();
        long total = 0L;
        for(File session : entries) {
            total += treeSize(session);
            String sessionPath = normalizedSessionPath(session);
            if(sessionPath.equals(protectedPath)
                    || STARTING_SESSION_PATHS.contains(sessionPath)
                    || ACTIVE_SESSION_PATHS.contains(sessionPath)
                    || PREPARING_SESSION_PATHS.contains(sessionPath)) {
                pending.add(session);
                continue;
            }
            try {
                YkaPendingUploadState.load(session);
                pending.add(session);
            } catch(IOException invalid) {
                // A session waiting to be packaged again is retained without a time-based
                // expiry. The private storage quota below remains the only retention fence.
                // Anything else without a pending state can never be sent.
                if(YkaUploadSession.packagingRequest(session) != null)
                    awaitingPackaging.add(session);
                else
                    removable.add(session);
            }
        }
        int deleted = 0;
        removable.sort(Comparator.comparingLong(File::lastModified));
        for(File session : removable) {
            long size = treeSize(session);
            if(deleteSessionTree(context, session)) { total = Math.max(0L, total - size); deleted++; }
        }
        if(total > MAX_RETAINED_SESSION_BYTES) {
            awaitingPackaging.sort(Comparator.comparingLong(File::lastModified));
            for(File session : awaitingPackaging) {
                if(total <= MAX_RETAINED_SESSION_BYTES) break;
                String sessionPath = normalizedSessionPath(session);
                if(sessionPath.equals(protectedPath)
                        || STARTING_SESSION_PATHS.contains(sessionPath)
                        || ACTIVE_SESSION_PATHS.contains(sessionPath)
                        || PREPARING_SESSION_PATHS.contains(sessionPath))
                    continue;
                long size = treeSize(session);
                if(deleteSessionTree(context, session)) {
                    total -= size;
                    deleted++;
                }
            }
            pending.sort(Comparator.comparingLong(File::lastModified));
            int pendingRemaining = pending.size();
            for(File session : pending) {
                if(total <= MAX_RETAINED_SESSION_BYTES || pendingRemaining <= 1) break;
                String sessionPath = normalizedSessionPath(session);
                if(sessionPath.equals(protectedPath)
                        || STARTING_SESSION_PATHS.contains(sessionPath)
                        || ACTIVE_SESSION_PATHS.contains(sessionPath)
                        || PREPARING_SESSION_PATHS.contains(sessionPath)) continue;
                long size = treeSize(session);
                if(deleteSessionTree(context, session)) {
                    total -= size;
                    deleted++;
                    pendingRemaining--;
                }
            }
        }
        return deleted;
    }

    private static String normalizedSessionPath(File directory) {
        if(directory == null) return "";
        try {
            return directory.getCanonicalPath();
        } catch(IOException | RuntimeException error) {
            return directory.getAbsolutePath();
        }
    }

    private static void releaseStartingSession(String path) {
        if(path == null || path.trim().isEmpty()) return;
        String normalizedPath = normalizedSessionPath(new File(path));
        synchronized(RETENTION_LOCK) {
            STARTING_SESSION_PATHS.remove(normalizedPath);
        }
    }

    private static boolean deleteSessionTree(Context context, File directory) {
        try {
            File root = new File(context.getNoBackupFilesDir(), SESSION_ROOT).getCanonicalFile();
            File target = directory.getCanonicalFile();
            if(!target.getPath().startsWith(root.getPath() + File.separator)) return false;
            deleteTree(target);
            return !target.exists();
        } catch(IOException | RuntimeException error) {
            Log.w(TAG, "Could not clean retained upload session: " + error);
            return false;
        }
    }

    private static long treeSize(File value) {
        if(value == null || !value.exists()) return 0L;
        if(value.isFile()) return value.length();
        long total = 0L;
        File[] children = value.listFiles();
        if(children != null) for(File child : children) {
            long childSize = treeSize(child);
            total = childSize > Long.MAX_VALUE - total ? Long.MAX_VALUE : total + childSize;
        }
        return total;
    }

    private static File requirePrivateSession(Context context, File directory) throws IOException {
        if(directory == null) throw new IOException("upload session directory is missing");
        File root = new File(context.getNoBackupFilesDir(), SESSION_ROOT).getCanonicalFile();
        File session = directory.getCanonicalFile();
        if(!session.getPath().startsWith(root.getPath() + File.separator)
                || !session.isDirectory())
            throw new IOException("upload session directory is outside app-private storage");
        return session;
    }

    private static String safeMessage(Throwable error) {
        String message = error.getMessage();
        return message == null || message.trim().isEmpty()
                ? error.getClass().getSimpleName() : message;
    }

    @Override public void onTimeout(int startId, int fgsType) {
        if((fgsType & ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC) == 0) return;
        stopUploads();
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE);
        stopSelf();
    }

    private void stopUploads() {
        List<Runnable> unstarted;
        synchronized(RETENTION_LOCK) {
            if(stopping) return;
            stopping = true;
            unstarted = executor.shutdownNow();
        }
        for(Runnable task : unstarted) ((UploadTask) task).finish();
    }

    @Override public void onDestroy() {
        stopUploads();
        super.onDestroy();
    }

    @Nullable @Override public IBinder onBind(Intent intent) { return null; }
}
