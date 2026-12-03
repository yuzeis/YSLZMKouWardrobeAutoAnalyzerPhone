package com.emanuelef.remote_capture.yka.compat;

import com.emanuelef.remote_capture.yka.diagnostics.YkaDiagnosticState;

/** Deterministic classifier for iQOO/Android startup failures. */
public final class YkaCompatDiagnosis {
    private YkaCompatDiagnosis() { }

    public static YkaCompatFailure classify(YkaCompatSnapshot s) {
        if (s == null) return YkaCompatFailure.UNKNOWN;
        if (s.lockdownEnabled) return YkaCompatFailure.ALWAYS_ON_LOCKDOWN;
        if (s.alwaysOnEnabled) return YkaCompatFailure.ALWAYS_ON_CONFLICT;
        if (s.vpnPrepareFailed) return YkaCompatFailure.VPN_PREPARE_FAILED;
        YkaCompatFailure explicitFailure = classifyExplicitFailure(s);
        if(explicitFailure != null)
            return explicitFailure;
        if (!s.vpnPrepared) return YkaCompatFailure.VPN_PERMISSION_REQUIRED;
        if (reached(s, YkaDiagnosticState.FGS_STARTED)) {
            if (!s.nativeLoaded) {
                if (s.pageSizeBytes >= 16 * 1024)
                    return YkaCompatFailure.NATIVE_PAGE_SIZE_INCOMPATIBLE;
                return YkaCompatFailure.NATIVE_LOAD_FAILED;
            }
            if (s.targetUid < 0) return YkaCompatFailure.TARGET_UID_MISSING;
            if (!s.tunEstablished) return YkaCompatFailure.TUN_ESTABLISH_FAILED;
        }
        if (reached(s, YkaDiagnosticState.TUN_ESTABLISHED) && !s.nativeLoopRunning)
            return YkaCompatFailure.NATIVE_LOOP_FAILED;
        if (reached(s, YkaDiagnosticState.NATIVE_LOOP) && !s.firstPacketSeen)
            return YkaCompatFailure.NO_FIRST_PACKET;
        if (reached(s, YkaDiagnosticState.FIRST_PACKET) && !s.firstYkaFrameSeen)
            return YkaCompatFailure.NO_YKA_FRAME;

        if(s.stage == YkaDiagnosticState.FAILED
                && s.failureType != null && !s.failureType.isEmpty())
            return YkaCompatFailure.UNKNOWN;
        if(s.stage == YkaDiagnosticState.EXPORTED)
            return YkaCompatFailure.NONE;

        // Resource hints are secondary: never let them obscure the failed startup link.
        if (s.notificationPermissionKnown && !s.notificationPermissionGranted)
            return YkaCompatFailure.NOTIFICATION_PERMISSION;
        if (s.backgroundRestricted) return YkaCompatFailure.BACKGROUND_RESTRICTED;
        if (!s.batteryOptimizationIgnored) return YkaCompatFailure.BATTERY_OPTIMIZATION;
        if (s.availableMemoryBytes >= 0 && s.availableMemoryBytes < 32L * 1024L * 1024L)
            return YkaCompatFailure.LOW_MEMORY;
        if (s.availableStorageBytes >= 0 && s.availableStorageBytes < 16L * 1024L * 1024L)
            return YkaCompatFailure.LOW_STORAGE;
        return YkaCompatFailure.NONE;
    }

    private static boolean reached(YkaCompatSnapshot snapshot, YkaDiagnosticState expected) {
        YkaDiagnosticState stage = snapshot.stage == YkaDiagnosticState.FAILED
                ? snapshot.failureFromStage : snapshot.stage;
        return stage != null && stage.ordinal() >= expected.ordinal();
    }

    private static YkaCompatFailure classifyExplicitFailure(YkaCompatSnapshot snapshot) {
        String type = snapshot.failureType == null ? "" : snapshot.failureType;
        if(type.contains("ALWAYS_ON"))
            return snapshot.lockdownEnabled ? YkaCompatFailure.ALWAYS_ON_LOCKDOWN
                    : YkaCompatFailure.ALWAYS_ON_CONFLICT;
        if(type.contains("VPN_PREPARE")) return YkaCompatFailure.VPN_PREPARE_FAILED;
        if(type.contains("VPN_PERMISSION")) return YkaCompatFailure.VPN_PERMISSION_REQUIRED;
        if(type.contains("FGS_START")) return YkaCompatFailure.FGS_START_FAILED;
        if(type.contains("NATIVE_LOAD"))
            return snapshot.pageSizeBytes >= 16 * 1024
                    ? YkaCompatFailure.NATIVE_PAGE_SIZE_INCOMPATIBLE
                    : YkaCompatFailure.NATIVE_LOAD_FAILED;
        if(type.contains("TARGET_VALIDATION")) return YkaCompatFailure.TARGET_IDENTITY_INVALID;
        if(type.contains("TARGET_UID")) return YkaCompatFailure.TARGET_UID_MISSING;
        if(type.contains("TUN_ESTABLISH")) return YkaCompatFailure.TUN_ESTABLISH_FAILED;
        if(type.contains("NATIVE_LOOP")) return YkaCompatFailure.NATIVE_LOOP_FAILED;
        if(type.contains("NO_FIRST_PACKET")) return YkaCompatFailure.NO_FIRST_PACKET;
        return null;
    }

    public static boolean isReady(YkaCompatSnapshot s) {
        return classify(s) == YkaCompatFailure.NONE;
    }
}
