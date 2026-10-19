package com.emanuelef.remote_capture.yka.diagnostics;

import android.Manifest;
import android.app.ActivityManager;
import android.content.Context;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.PowerManager;
import android.os.StatFs;
import android.system.Os;
import android.system.OsConstants;

import androidx.core.content.ContextCompat;

import com.emanuelef.remote_capture.BuildConfig;
import com.emanuelef.remote_capture.Log;
import com.emanuelef.remote_capture.Utils;
import com.emanuelef.remote_capture.model.CaptureStats;
import com.emanuelef.remote_capture.model.CaptureSettings;
import com.emanuelef.remote_capture.yka.compat.YkaCompatDiagnosis;
import com.emanuelef.remote_capture.yka.compat.YkaCompatFailure;
import com.emanuelef.remote_capture.yka.compat.YkaCompatSnapshot;
import com.emanuelef.remote_capture.yka.compat.YkaCompatStage;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.util.Map;

/** Process-wide capture diagnostic recorder with bounded durable history. */
public final class YkaDiagnosticManager {
    private static final String TAG = "YkaDiagnosticManager";
    private static final Object LOCK = new Object();
    private static final int MAX_LOG_TAIL_BYTES = 256 * 1024;
    private static YkaDiagnosticRepository repository;
    private static YkaDiagnosticSession current;
    private static YkaCompatSnapshot currentCompat;
    private static Context application;

    private YkaDiagnosticManager() { }

    public static String start(Context context, CaptureSettings settings) {
        synchronized(LOCK) {
            try {
                application = context.getApplicationContext();
            } catch(RuntimeException error) {
                Log.w(TAG, "Could not resolve application context: " + error);
                application = context;
            }
            if(application == null) application = context;
            try {
                repository = YkaDiagnosticRepository.shared(application);
            } catch(RuntimeException error) {
                Log.w(TAG, "Could not open durable diagnostics: " + error);
                repository = new YkaDiagnosticRepository();
            }
            current = new YkaDiagnosticSession();
            try {
                currentCompat = createCompatSnapshot(application);
            } catch(RuntimeException error) {
                Log.w(TAG, "Could not create compatibility snapshot: " + error);
                currentCompat = fallbackCompatSnapshot();
                current.put("diagnostics", "compat_snapshot_error",
                        error.getClass().getName());
            }
            try {
                putEnvironment(current, application, settings);
            } catch(RuntimeException error) {
                Log.w(TAG, "Could not collect complete diagnostics: " + error);
                current.put("diagnostics", "environment_error",
                        error.getClass().getName());
            }
            persistCompatibilityLocked("capture_session_started");
            repository.add(current);
            return current.getSessionId();
        }
    }

    public static void transition(Context context, YkaDiagnosticState state, String detail) {
        synchronized(LOCK) {
            ensure(context);
            if(current == null) return;
            try {
                current.transition(state, detail);
            } catch(IllegalStateException ignored) {
                return;
            }
            updateCompatForStateLocked(state);
            persistCompatibilityLocked(detail);
            repository.add(current);
        }
    }

    public static void setVpnPermission(Context context, boolean prepared, boolean prepareFailed) {
        synchronized(LOCK) {
            ensure(context);
            if(current == null || currentCompat == null) return;
            currentCompat = new YkaCompatSnapshot.Builder(currentCompat)
                    .vpnPrepared(prepared)
                    .vpnPrepareFailed(prepareFailed)
                    .build();
            persistCompatibilityLocked(prepareFailed
                    ? "vpn_prepare_failed" : (prepared ? "vpn_prepared" : "vpn_permission_pending"));
            repository.add(current);
        }
    }

    public static void setAlwaysOn(Context context, boolean enabled, boolean lockdown) {
        synchronized(LOCK) {
            ensure(context);
            if(current == null || currentCompat == null) return;
            currentCompat = new YkaCompatSnapshot.Builder(currentCompat)
                    .alwaysOn(enabled, lockdown)
                    .build();
            persistCompatibilityLocked(enabled ? "always_on_detected" : "always_on_disabled");
            repository.add(current);
        }
    }

    public static void setNativeLoaded(Context context, boolean loaded) {
        synchronized(LOCK) {
            ensure(context);
            if(current == null || currentCompat == null) return;
            currentCompat = new YkaCompatSnapshot.Builder(currentCompat)
                    .nativeLoaded(loaded)
                    .build();
            persistCompatibilityLocked(loaded ? "native_library_loaded" : "native_library_missing");
            repository.add(current);
        }
    }

    public static void setTargetUid(Context context, int uid, String[] packagesForUid) {
        synchronized(LOCK) {
            ensure(context);
            if(current == null || currentCompat == null) return;
            currentCompat = new YkaCompatSnapshot.Builder(currentCompat)
                    .targetUid(uid)
                    .build();
            current.put("capture", "selected_uid", uid);
            current.put("capture", "packages_for_selected_uid",
                    packagesForUid == null ? new String[0] : packagesForUid);
            persistCompatibilityLocked(uid >= 0 ? "target_uid_resolved" : "target_uid_missing");
            repository.add(current);
        }
    }

    public static void setTargetIdentity(Context context, String source, String packageName,
                                         String label, long versionCode) {
        synchronized (LOCK) {
            ensure(context);
            if(current == null) return;
            current.put("target", "source", source == null ? "unknown" : source);
            current.put("target", "package", packageName == null ? "" : packageName);
            current.put("target", "label", label == null ? "" : label);
            current.put("target", "version_code", versionCode);
            repository.add(current);
        }
    }

    public static void refreshCompatibility(Context context, String detail) {
        synchronized(LOCK) {
            ensure(context);
            if(current == null || currentCompat == null) return;
            persistCompatibilityLocked(detail);
            repository.add(current);
        }
    }

    public static boolean refreshCompatibilityForSession(Context context, String sessionId,
                                                         String detail) {
        synchronized(LOCK) {
            ensure(context);
            if(current == null || sessionId == null
                    || !sessionId.equals(current.getSessionId())
                    || currentCompat == null)
                return false;
            persistCompatibilityLocked(detail);
            repository.add(current);
            return true;
        }
    }

    public static void recordTrafficStats(Context context, CaptureStats stats,
                                          boolean finalSample) {
        if(stats == null) return;
        synchronized(LOCK) {
            ensure(context);
            if(current == null) return;
            recordTrafficStatsLocked(current, stats, finalSample);
        }
    }

    public static boolean recordTrafficStatsForSession(Context context, String sessionId,
                                                       CaptureStats stats,
                                                       boolean finalSample) {
        if(stats == null) return false;
        synchronized(LOCK) {
            ensure(context);
            YkaDiagnosticSession target = findSessionLocked(sessionId);
            if(target == null) return false;
            recordTrafficStatsLocked(target, stats, finalSample);
            return true;
        }
    }

    public static void put(Context context, String section, String field, Object value) {
        synchronized(LOCK) {
            ensure(context);
            if(current == null) return;
            current.put(section, field, value);
            repository.add(current);
        }
    }

    public static boolean putForSession(Context context, String sessionId,
                                        String section, String field, Object value) {
        synchronized(LOCK) {
            ensure(context);
            YkaDiagnosticSession target = findSessionLocked(sessionId);
            if(target == null) return false;
            target.put(section, field, value);
            persistSessionLocked(target);
            return true;
        }
    }

    /** Updates only the capture session that scheduled asynchronous follow-up work. */
    public static boolean putAllForSession(Context context, String sessionId,
                                           String section, Map<String, ?> values) {
        synchronized(LOCK) {
            ensure(context);
            YkaDiagnosticSession target = findSessionLocked(sessionId);
            if(target == null) return false;
            for(Map.Entry<String, ?> entry : values.entrySet())
                target.put(section, entry.getKey(), entry.getValue());
            persistSessionLocked(target);
            return true;
        }
    }

    /** Advances only the session that owns an asynchronous terminal callback. */
    public static boolean transitionForSession(Context context, String sessionId,
                                               YkaDiagnosticState state, String detail) {
        synchronized(LOCK) {
            ensure(context);
            YkaDiagnosticSession target = findSessionLocked(sessionId);
            if(target == null) return false;
            try {
                target.transition(state, detail);
            } catch(IllegalStateException ignored) {
                return false;
            }
            if(target == current) {
                updateCompatForStateLocked(state);
                persistCompatibilityLocked(detail);
            }
            persistSessionLocked(target);
            return true;
        }
    }

    /** Records a failure against its originating capture, never the latest unrelated session. */
    public static boolean failForSession(Context context, String sessionId, String type,
                                         String message, Throwable error) {
        synchronized(LOCK) {
            ensure(context);
            YkaDiagnosticSession target = findSessionLocked(sessionId);
            if(target == null) return false;
            recordFailureLocked(target, type, message, error);
            return true;
        }
    }

    public static void fail(Context context, String type, String message, Throwable error) {
        synchronized(LOCK) {
            ensure(context);
            if(current == null) return;
            recordFailureLocked(current, type, message, error);
        }
    }

    public static String currentJson(Context context) {
        synchronized(LOCK) {
            ensure(context);
            return current == null ? "" : current.toJson();
        }
    }

    public static String currentJsonForSession(Context context, String sessionId) {
        synchronized(LOCK) {
            ensure(context);
            YkaDiagnosticSession target = findSessionLocked(sessionId);
            return target == null ? "" : target.toJson();
        }
    }

    private static YkaDiagnosticSession findSessionLocked(String sessionId) {
        if(sessionId == null || sessionId.trim().isEmpty()) return null;
        if(current != null && sessionId.equals(current.getSessionId())) return current;
        if(repository == null) return null;
        for(YkaDiagnosticSession candidate : repository.snapshot()) {
            if(sessionId.equals(candidate.getSessionId())) return candidate;
        }
        return null;
    }

    private static void recordFailureLocked(YkaDiagnosticSession target, String type,
                                            String message, Throwable error) {
        if(target == current && target.getState() != YkaDiagnosticState.EXPORTED
                && currentCompat != null
                && currentCompat.stage != YkaCompatStage.FAILED) {
            currentCompat = markFailedSnapshot(currentCompat, type);
        }
        String stack = error == null ? "" : stackTrace(error);
        if(target.getState() == YkaDiagnosticState.EXPORTED) {
            target.put("errors", "type", type);
            target.put("errors", "message", message);
            target.put("errors", "stack_trace", stack);
        } else if(target.getState() == YkaDiagnosticState.FAILED) {
            target.put("errors", "latest_secondary_type", type);
            target.put("errors", "latest_secondary_message", message);
            target.put("errors", "latest_secondary_stack_trace", stack);
        } else {
            target.recordError(type, message, stack);
        }
        if(target == current) persistCompatibilityLocked(type);
        target.put("runtime", "app_log_tail", readLogTail(application));
        persistSessionLocked(target);
    }

    private static void recordTrafficStatsLocked(YkaDiagnosticSession target,
                                                 CaptureStats stats,
                                                 boolean finalSample) {
        target.put("traffic", "bytes_sent", stats.bytes_sent);
        target.put("traffic", "bytes_received", stats.bytes_rcvd);
        target.put("traffic", "packets_sent", stats.pkts_sent);
        target.put("traffic", "packets_received", stats.pkts_rcvd);
        target.put("traffic", "packets_dropped", stats.pkts_dropped);
        target.put("traffic", "pcap_dump_bytes", stats.pcap_dump_size);
        target.put("traffic", "connections_total", stats.tot_conns);
        target.put("traffic", "connections_active", stats.active_conns);
        target.put("traffic", "final_sample", finalSample);
        persistSessionLocked(target);
    }

    private static void persistSessionLocked(YkaDiagnosticSession target) {
        if(target == current) repository.add(target);
        else repository.update(target);
    }

    private static void ensure(Context context) {
        if(application == null && context != null) {
            try {
                application = context.getApplicationContext();
            } catch(RuntimeException error) {
                Log.w(TAG, "Could not resolve diagnostics context: " + error);
                application = context;
            }
            if(application == null) application = context;
        }
        if(repository == null && application != null) {
            try {
                repository = YkaDiagnosticRepository.shared(application);
            } catch(RuntimeException error) {
                Log.w(TAG, "Could not open diagnostics repository: " + error);
                repository = new YkaDiagnosticRepository();
            }
        }
    }

    private static void updateCompatForStateLocked(YkaDiagnosticState state) {
        if(currentCompat == null || state == YkaDiagnosticState.FAILED)
            return;
        YkaCompatSnapshot.Builder builder = new YkaCompatSnapshot.Builder(currentCompat)
                .stage(YkaCompatStage.valueOf(state.name()));
        switch(state) {
            case TUN_ESTABLISHED:
                builder.tunEstablished(true);
                break;
            case NATIVE_LOOP:
                builder.nativeLoopRunning(true);
                break;
            case FIRST_PACKET:
                builder.firstPacketSeen(true);
                break;
            case FIRST_TARGET_PACKET:
                builder.firstPacketSeen(true);
                break;
            case FIRST_YKA_FRAME:
                builder.firstPacketSeen(true).firstYkaFrameSeen(true);
                break;
            default:
                break;
        }
        currentCompat = builder.build();
    }

    static YkaCompatSnapshot markFailedSnapshot(YkaCompatSnapshot snapshot, String type) {
        if(snapshot == null)
            return null;
        YkaCompatStage fromStage = snapshot.stage == YkaCompatStage.FAILED
                ? snapshot.failureFromStage : snapshot.stage;
        return new YkaCompatSnapshot.Builder(snapshot)
                .failure(type, fromStage)
                .build();
    }

    private static void persistCompatibilityLocked(String detail) {
        if(current == null || currentCompat == null)
            return;
        YkaCompatFailure diagnosis = YkaCompatDiagnosis.classify(currentCompat);
        current.put("compatibility", "snapshot", currentCompat.asMap());
        current.put("compatibility", "diagnosis", diagnosis.name());
        if(detail != null && !detail.isEmpty())
            current.put("compatibility", "diagnosis_context", detail);
    }

    private static YkaCompatSnapshot createCompatSnapshot(Context context) {
        long availableMemory = safeAvailableMemory(context);
        boolean backgroundRestricted = safeBackgroundRestricted(context);
        boolean batteryOptimizationIgnored = safeBatteryOptimizationIgnored(context);
        boolean notificationPermissionKnown = Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU;
        boolean notificationPermissionGranted = !notificationPermissionKnown
                || safeNotificationPermissionGranted(context);
        String primaryAbi = Build.SUPPORTED_ABIS == null || Build.SUPPORTED_ABIS.length == 0
                ? "unknown" : Build.SUPPORTED_ABIS[0];
        long pageSize = safePageSize();
        return new YkaCompatSnapshot.Builder()
                .sdkInt(Build.VERSION.SDK_INT)
                .manufacturer(Build.MANUFACTURER)
                .model(Build.MODEL)
                .buildFingerprint(Build.FINGERPRINT)
                .primaryAbi(primaryAbi)
                .pageSizeBytes((int)Math.max(0L, Math.min(Integer.MAX_VALUE, pageSize)))
                .notificationPermission(notificationPermissionKnown,
                        notificationPermissionGranted)
                .backgroundRestricted(backgroundRestricted)
                .batteryOptimizationIgnored(batteryOptimizationIgnored)
                .availableMemoryBytes(availableMemory)
                .availableStorageBytes(safeAvailableStorage(context))
                .stage(YkaCompatStage.START_REQUESTED)
                .build();
    }

    private static YkaCompatSnapshot fallbackCompatSnapshot() {
        String primaryAbi = Build.SUPPORTED_ABIS == null || Build.SUPPORTED_ABIS.length == 0
                ? "unknown" : Build.SUPPORTED_ABIS[0];
        return new YkaCompatSnapshot.Builder()
                .sdkInt(Build.VERSION.SDK_INT)
                .manufacturer(Build.MANUFACTURER)
                .model(Build.MODEL)
                .buildFingerprint(Build.FINGERPRINT)
                .primaryAbi(primaryAbi)
                .stage(YkaCompatStage.START_REQUESTED)
                .build();
    }

    private static void putEnvironment(YkaDiagnosticSession session, Context context,
                                       CaptureSettings settings) {
        session.put("device", "manufacturer", Build.MANUFACTURER);
        session.put("device", "brand", Build.BRAND);
        session.put("device", "model", Build.MODEL);
        session.put("device", "fingerprint", Build.FINGERPRINT);
        session.put("device", "sdk_int", Build.VERSION.SDK_INT);
        session.put("device", "release", Build.VERSION.RELEASE);
        session.put("device", "security_patch",
                Build.VERSION.SDK_INT >= Build.VERSION_CODES.M
                        ? Build.VERSION.SECURITY_PATCH : "unavailable");
        session.put("device", "supported_abis", Build.SUPPORTED_ABIS);
        session.put("device", "page_size_bytes", safePageSize());
        Runtime runtime = Runtime.getRuntime();
        session.put("resources", "heap_max_bytes", runtime.maxMemory());
        session.put("resources", "heap_free_bytes", runtime.freeMemory());
        session.put("resources", "private_storage_available_bytes",
                safeAvailableStorage(context));
        session.put("resources", "system_available_memory_bytes",
                safeAvailableMemory(context));
        session.put("compatibility", "background_restricted",
                safeBackgroundRestricted(context));
        session.put("compatibility", "battery_optimization_ignored",
                safeBatteryOptimizationIgnored(context));
        session.put("compatibility", "notifications_enabled",
                Utils.areNotificationsEnabledSafe(context));
        session.put("app", "package_name", context.getPackageName());
        session.put("app", "version_name", BuildConfig.VERSION_NAME);
        session.put("app", "version_code", BuildConfig.VERSION_CODE);
        if(settings != null) {
            session.put("capture", "dump_mode", settings.dump_mode.name());
            session.put("capture", "selected_packages", settings.app_filter);
            session.put("capture", "collector_host", settings.collector_address);
            session.put("capture", "collector_port", settings.collector_port);
            session.put("capture", "max_dump_size", settings.max_dump_size);
            session.put("privacy", "capture_scope", "selected_android_uid");
            session.put("privacy", "shared_uid_traffic_possible", true);
            session.put("privacy", "upload_consented", settings.yka_upload_consented);
            session.put("privacy", "upload_consented_at", settings.yka_upload_consented_at);
            session.put("privacy", "redacted", false);
        }
    }

    private static long safePageSize() {
        try {
            return Os.sysconf(OsConstants._SC_PAGE_SIZE);
        } catch(RuntimeException error) {
            Log.w(TAG, "Could not read native page size: " + error);
            return 0L;
        }
    }

    private static long safeAvailableStorage(Context context) {
        try {
            return new StatFs(context.getFilesDir().getAbsolutePath()).getAvailableBytes();
        } catch(RuntimeException error) {
            Log.w(TAG, "Could not read private storage: " + error);
            return -1L;
        }
    }

    private static long safeAvailableMemory(Context context) {
        try {
            ActivityManager activity = ContextCompat.getSystemService(
                    context, ActivityManager.class);
            if(activity == null) return -1L;
            ActivityManager.MemoryInfo memory = new ActivityManager.MemoryInfo();
            activity.getMemoryInfo(memory);
            return memory.availMem;
        } catch(RuntimeException error) {
            Log.w(TAG, "Could not read available memory: " + error);
            return -1L;
        }
    }

    private static boolean safeBackgroundRestricted(Context context) {
        if(Build.VERSION.SDK_INT < Build.VERSION_CODES.P) return false;
        try {
            ActivityManager activity = ContextCompat.getSystemService(
                    context, ActivityManager.class);
            return activity != null && activity.isBackgroundRestricted();
        } catch(RuntimeException error) {
            Log.w(TAG, "Could not read background restriction: " + error);
            return false;
        }
    }

    private static boolean safeBatteryOptimizationIgnored(Context context) {
        if(Build.VERSION.SDK_INT < Build.VERSION_CODES.M) return true;
        try {
            PowerManager power = ContextCompat.getSystemService(context, PowerManager.class);
            return power != null
                    && power.isIgnoringBatteryOptimizations(context.getPackageName());
        } catch(RuntimeException error) {
            Log.w(TAG, "Could not read battery optimization state: " + error);
            return false;
        }
    }

    private static boolean safeNotificationPermissionGranted(Context context) {
        try {
            return ContextCompat.checkSelfPermission(context,
                    Manifest.permission.POST_NOTIFICATIONS)
                    == PackageManager.PERMISSION_GRANTED;
        } catch(RuntimeException error) {
            Log.w(TAG, "Could not read notification permission: " + error);
            return false;
        }
    }

    private static String stackTrace(Throwable error) {
        StringWriter value = new StringWriter();
        error.printStackTrace(new PrintWriter(value));
        return value.toString();
    }

    private static String readLogTail(Context context) {
        if(context == null) return "";
        File source = new File(context.getCacheDir(), Log.DEFAULT_LOGGER_PATH);
        if(!source.isFile()) return "";
        long skip = Math.max(0L, source.length() - MAX_LOG_TAIL_BYTES);
        try(BufferedInputStream input = new BufferedInputStream(new FileInputStream(source));
            ByteArrayOutputStream output = new ByteArrayOutputStream()) {
            while(skip > 0) {
                long skipped = input.skip(skip);
                if(skipped <= 0) break;
                skip -= skipped;
            }
            byte[] buffer = new byte[8192];
            for(int read; (read = input.read(buffer)) >= 0;)
                output.write(buffer, 0, read);
            return output.toString(StandardCharsets.UTF_8.name());
        } catch(IOException error) {
            return "log read failed: " + error.getMessage();
        }
    }
}
