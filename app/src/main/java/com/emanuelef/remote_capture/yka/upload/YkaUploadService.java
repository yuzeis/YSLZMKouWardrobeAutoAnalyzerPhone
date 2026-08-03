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
import androidx.core.content.ContextCompat;

import com.emanuelef.remote_capture.Log;
import com.emanuelef.remote_capture.R;
import com.emanuelef.remote_capture.Utils;
import com.emanuelef.remote_capture.yka.diagnostics.YkaDiagnosticManager;
import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonObject;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.ArrayList;
import java.util.Comparator;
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
    private static final int NOTIFICATION_ID = 7;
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
    private static final Set<String> ACTIVE_SESSION_PATHS = new HashSet<>();
    private static final Set<String> PREPARING_SESSION_PATHS = new HashSet<>();

    private final ExecutorService executor = Executors.newSingleThreadExecutor();
    private final Set<String> queuedDirectories = Collections.synchronizedSet(new HashSet<>());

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
        YkaUploadBundleBuilder builder = new YkaUploadBundleBuilder(
                session.getName(), System.currentTimeMillis(), new YkaPrivateUploadStore(session),
                analysisStatus, failureReason);
        for(String name : builder.requiredPaths())
            builder.add(name, new File(session, name));
        YkaPendingUploadState pending = YkaPendingUploadState.prepare(session,
                builder.build(), primary, fallback, diagnosticSessionId);
        cleanupRetainedSessions(context, System.currentTimeMillis(), session);
        startPending(context, session, pending.diagnosticSessionId());
    }

    /** Re-queues a retained app-private session after an explicit retry action. */
    public static void retry(Context context, File directory) throws IOException {
        File session = requirePrivateSession(context, directory);
        YkaPendingUploadState pending = YkaPendingUploadState.load(session);
        requireCurrentDisclosure(pending);
        if(!pending.retryAllowed(System.currentTimeMillis()))
            throw new IOException("upload retry is deferred by collector retry_after");
        cleanupRetainedSessions(context, System.currentTimeMillis(), session);
        startPending(context, session, pending.diagnosticSessionId());
    }

    /** Re-queues retained sessions prepared under the current disclosure. */
    public static int retryAllPending(Context context) {
        cleanupRetainedSessions(context);
        File root = new File(context.getNoBackupFilesDir(), SESSION_ROOT);
        File[] sessions = root.listFiles(File::isDirectory);
        if(sessions == null) return 0;
        int queued = 0;
        for(File session : sessions) {
            try {
                if(!YkaPendingUploadState.load(session).usesCurrentDisclosure())
                    continue;
                retry(context, session);
                queued++;
            } catch(IOException | RuntimeException error) {
                Log.w(TAG, "Skipping invalid retained upload session: " + session.getName());
            }
        }
        return queued;
    }

    static void startPending(Context context, File directory,
                             String diagnosticSessionId) {
        String normalizedPath = normalizedSessionPath(directory);
        synchronized(RETENTION_LOCK) {
            // Protect the durable bundle before the asynchronous service callback.
            // Otherwise a concurrent retry/cleanup can delete it in this hand-off window.
            ACTIVE_SESSION_PATHS.add(normalizedPath);
        }
        try {
            Intent intent = new Intent(context, YkaUploadService.class)
                    .putExtra(EXTRA_DIRECTORY, directory.getAbsolutePath())
                    .putExtra(EXTRA_DIAGNOSTIC_SESSION_ID, diagnosticSessionId);
            ContextCompat.startForegroundService(context, intent);
        } catch(RuntimeException error) {
            releaseActiveSession(normalizedPath);
            // The pending bundle is already durable. Any framework/OEM failure
            // to start this optional service must leave it queued instead of
            // escaping back into the capture/UI path.
            Log.w(TAG, "Upload retained for foreground retry after start failure: "
                    + error.getClass().getName());
            postDeferredNotification(context);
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

    private static void postDeferredNotification(Context context) {
        try {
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
                    .setContentText(context.getString(
                            R.string.yka_upload_notification_deferred))
                    .setStyle(new NotificationCompat.BigTextStyle().bigText(
                            context.getString(R.string.yka_upload_notification_deferred)))
                    .setOnlyAlertOnce(false).setAutoCancel(true)
                    .setContentIntent(action);
            Utils.postNotification(context, NOTIFICATION_ID, notification.build());
        } catch(RuntimeException error) {
            Log.w(TAG, "Could not publish deferred-upload notification: " + error);
        }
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
        NotificationCompat.Builder notification = notification(
                getString(R.string.yka_upload_notification_running));
        try {
            if(Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q)
                startForeground(NOTIFICATION_ID, notification.build(),
                        ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC);
            else
                startForeground(NOTIFICATION_ID, notification.build());
        } catch(RuntimeException error) {
            // The pending bundle is already durable. OEM/background FGS policy must
            // leave it queued for an explicit retry instead of crashing the process.
            Log.e(TAG, "Could not enter foreground upload state: " + error);
            releaseActiveSession(intent == null ? null
                    : intent.getStringExtra(EXTRA_DIRECTORY));
            postDeferredNotification(this);
            stopSelf(startId);
            return START_NOT_STICKY;
        }

        String path = intent == null ? null : intent.getStringExtra(EXTRA_DIRECTORY);
        String diagnosticSessionId = intent == null ? null
                : intent.getStringExtra(EXTRA_DIAGNOSTIC_SESSION_ID);
        if(path == null) {
            File retained = firstPendingSession();
            if(retained == null) {
                stopSelf(startId);
                return START_NOT_STICKY;
            }
            path = retained.getAbsolutePath();
            try {
                diagnosticSessionId = YkaPendingUploadState.load(retained)
                        .diagnosticSessionId();
            } catch(IOException invalidPending) {
                releaseActiveSession(path);
                stopSelf(startId);
                return START_NOT_STICKY;
            }
        }
        if(diagnosticSessionId == null || diagnosticSessionId.trim().isEmpty()) {
            releaseActiveSession(path);
            stopSelf(startId);
            return START_NOT_STICKY;
        }
        queue(startId, path, diagnosticSessionId);
        return START_REDELIVER_INTENT;
    }

    private void queue(int startId, String path, String diagnosticSessionId) {
        String normalizedPath = normalizedSessionPath(new File(path));
        synchronized(RETENTION_LOCK) {
            if(!queuedDirectories.add(path)) {
                executor.execute(() -> stopSelf(startId));
                return;
            }
            ACTIVE_SESSION_PATHS.add(normalizedPath);
        }
        executor.execute(() -> {
            try { upload(startId, path, diagnosticSessionId); }
            finally {
                synchronized(RETENTION_LOCK) {
                    ACTIVE_SESSION_PATHS.remove(normalizedPath);
                    queuedDirectories.remove(path);
                }
            }
        });
    }

    private void upload(int startId, String path, String expectedDiagnosticSessionId) {
        File directory = path == null ? null : new File(path);
        YkaPendingUploadState pending = null;
        try {
            directory = requirePrivateSession(this, directory);
            YkaPendingUploadState loaded = YkaPendingUploadState.load(directory);
            if(!expectedDiagnosticSessionId.equals(loaded.diagnosticSessionId()))
                throw new IOException("upload intent diagnostic session identity mismatch");
            requireCurrentDisclosure(loaded);
            pending = loaded;
            YkaUploadBundle bundle = pending.bundle();
            YkaCollectorEndpoint primary = pending.primary();
            YkaCollectorEndpoint fallback = pending.fallback();
            YkaCollectorEndpoint bound = pending.boundEndpoint();
            pending.markUploading();
            persistPending(pending, "uploading");

            String installationToken = YkaInstallationIdentity.getOrCreate(this);
            YkaPendingUploadState durableState = pending;
            YkaUploadClient.InitializationObserver observer =
                    new YkaUploadClient.InitializationObserver() {
                        @Override public void onInitializeAttempt(
                                YkaCollectorEndpoint endpoint) throws IOException {
                            durableState.markEndpointCommitted(endpoint);
                        }

                        @Override public void onInitializeCommitted(
                                YkaCollectorEndpoint endpoint) throws IOException {
                            durableState.markEndpointCommitted(endpoint);
                        }

                        @Override public void onNoEndpointCommitted() throws IOException {
                            durableState.clearBoundEndpoint();
                        }
                    };
            YkaUploadClient.Result result = new YkaUploadClient(
                    new HttpsYkaUploadTransport(this, installationToken), primary, fallback,
                    pending.idempotencyKey(), bound, observer)
                    .upload(bundle);
            if(!result.complete) {
                if(result.dailyLimit == null)
                    throw new IOException("collector did not acknowledge the upload");
                pending.markRateLimited(result.dailyLimit);
                persistRateLimit(pending, result.dailyLimit);
                recordRateLimitedDiagnostics(pending, result.dailyLimit);
                String detail = "daily upload limit reached; retry_after_seconds="
                        + result.dailyLimit.retryAfterSeconds;
                tryNotifyFinished(getString(R.string.yka_upload_notification_failed, detail),
                        false, pending.directory());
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
            Log.e(TAG, "Online diagnostic upload failed: " + error);
            if(pending != null) {
                try { pending.markFailed(error); }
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
            persistFailure(error, pending);
            tryNotifyFinished(getString(R.string.yka_upload_notification_failed,
                    safeMessage(error)), false,
                    pending == null ? null : pending.directory());
        } finally {
            stopSelf(startId);
        }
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

    private void persistFailure(Exception error, YkaPendingUploadState pending) {
        JsonObject value = new JsonObject();
        value.addProperty("status", "failed");
        value.addProperty("retryable", pending != null);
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

    private void notifyFinished(String text, boolean success, @Nullable File retryDirectory) {
        NotificationManager manager = (NotificationManager) getSystemService(
                Context.NOTIFICATION_SERVICE);
        if(manager == null) return;
        NotificationCompat.Builder notification = notification(text)
                .setOngoing(false)
                .setAutoCancel(true)
                .setOnlyAlertOnce(false)
                .setPriority(success ? NotificationCompat.PRIORITY_HIGH
                        : NotificationCompat.PRIORITY_DEFAULT);
        if(success) {
            PendingIntent action = launchPendingIntent(this);
            if(action != null) notification.setContentIntent(action);
        } else if(retryDirectory != null) {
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
        Utils.postNotification(this, NOTIFICATION_ID, notification.build());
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
        return PendingIntent.getActivity(context, NOTIFICATION_ID, launch, flags);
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
                if(pending.usesCurrentDisclosure()
                        && pending.retryAllowed(System.currentTimeMillis())) return session;
            } catch(IOException ignored) { }
        }
        return null;
    }

    private static void requireCurrentDisclosure(YkaPendingUploadState pending)
            throws IOException {
        if(!pending.usesCurrentDisclosure())
            throw new IOException("pending upload requires renewed diagnostic disclosure");
    }

    /** Cleans crash leftovers and enforces the app-private retry quota at process start. */
    static int cleanupRetainedSessions(Context context) {
        return cleanupRetainedSessions(context, System.currentTimeMillis());
    }

    static int cleanupRetainedSessions(Context context, long nowEpochMillis) {
        return cleanupRetainedSessions(context, nowEpochMillis, null);
    }

    static int cleanupRetainedSessions(Context context, long nowEpochMillis,
                                       File protectedSession) {
        synchronized(RETENTION_LOCK) {
            return cleanupRetainedSessionsLocked(context, nowEpochMillis,
                    protectedSession == null ? null
                            : normalizedSessionPath(protectedSession));
        }
    }

    private static int cleanupRetainedSessionsLocked(Context context,
                                                      long nowEpochMillis,
                                                      String protectedPath) {
        File root = new File(context.getNoBackupFilesDir(), SESSION_ROOT);
        File[] entries = root.listFiles(File::isDirectory);
        if(entries == null) return 0;
        List<File> removable = new ArrayList<>();
        List<File> pending = new ArrayList<>();
        List<File> preparationOnly = new ArrayList<>();
        long total = 0L;
        for(File session : entries) {
            total += treeSize(session);
            String sessionPath = normalizedSessionPath(session);
            if(sessionPath.equals(protectedPath)
                    || ACTIVE_SESSION_PATHS.contains(sessionPath)
                    || PREPARING_SESSION_PATHS.contains(sessionPath)) {
                pending.add(session);
                continue;
            }
            try {
                YkaPendingUploadState.load(session);
                pending.add(session);
            } catch(IOException invalid) {
                // A marked preparation failure is retained without a time-based expiry. The
                // private storage quota below remains the only automatic retention fence.
                if(YkaUploadSession.hasPreparationFailure(session))
                    preparationOnly.add(session);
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
            preparationOnly.sort(Comparator.comparingLong(File::lastModified));
            for(File session : preparationOnly) {
                if(total <= MAX_RETAINED_SESSION_BYTES) break;
                String sessionPath = normalizedSessionPath(session);
                if(sessionPath.equals(protectedPath)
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

    private static void releaseActiveSession(String path) {
        if(path == null || path.trim().isEmpty()) return;
        synchronized(RETENTION_LOCK) {
            ACTIVE_SESSION_PATHS.remove(normalizedSessionPath(new File(path)));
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

    @Override public void onDestroy() {
        executor.shutdownNow();
        super.onDestroy();
    }

    @Nullable @Override public IBinder onBind(Intent intent) { return null; }
}
