package com.emanuelef.remote_capture.yka.compat;

import com.emanuelef.remote_capture.yka.diagnostics.YkaDiagnosticState;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Immutable, vendor-neutral snapshot of the capture prerequisites and runtime milestones.
 * Android integrations populate it; the classifier itself stays JVM-testable.
 */
public final class YkaCompatSnapshot {
    public final int sdkInt;
    public final String manufacturer;
    public final String model;
    public final String buildFingerprint;
    public final String primaryAbi;
    public final int pageSizeBytes;
    public final boolean notificationPermissionKnown;
    public final boolean notificationPermissionGranted;
    public final boolean backgroundRestricted;
    public final boolean batteryOptimizationIgnored;
    public final boolean vpnPrepared;
    public final boolean vpnPrepareFailed;
    public final boolean alwaysOnEnabled;
    public final boolean lockdownEnabled;
    public final boolean tunEstablished;
    public final boolean nativeLoaded;
    public final boolean nativeLoopRunning;
    public final boolean firstPacketSeen;
    public final boolean firstYkaFrameSeen;
    public final int targetUid;
    public final long availableMemoryBytes;
    public final long availableStorageBytes;
    public final YkaDiagnosticState stage;
    public final String failureType;
    public final YkaDiagnosticState failureFromStage;

    private YkaCompatSnapshot(Builder b) {
        sdkInt = b.sdkInt;
        manufacturer = b.manufacturer;
        model = b.model;
        buildFingerprint = b.buildFingerprint;
        primaryAbi = b.primaryAbi;
        pageSizeBytes = b.pageSizeBytes;
        notificationPermissionKnown = b.notificationPermissionKnown;
        notificationPermissionGranted = b.notificationPermissionGranted;
        backgroundRestricted = b.backgroundRestricted;
        batteryOptimizationIgnored = b.batteryOptimizationIgnored;
        vpnPrepared = b.vpnPrepared;
        vpnPrepareFailed = b.vpnPrepareFailed;
        alwaysOnEnabled = b.alwaysOnEnabled;
        lockdownEnabled = b.lockdownEnabled;
        tunEstablished = b.tunEstablished;
        nativeLoaded = b.nativeLoaded;
        nativeLoopRunning = b.nativeLoopRunning;
        firstPacketSeen = b.firstPacketSeen;
        firstYkaFrameSeen = b.firstYkaFrameSeen;
        targetUid = b.targetUid;
        availableMemoryBytes = b.availableMemoryBytes;
        availableStorageBytes = b.availableStorageBytes;
        stage = b.stage;
        failureType = b.failureType;
        failureFromStage = b.failureFromStage;
    }

    public Map<String, Object> asMap() {
        Map<String, Object> values = new LinkedHashMap<>();
        values.put("sdk_int", sdkInt);
        values.put("manufacturer", manufacturer);
        values.put("model", model);
        values.put("build_fingerprint", buildFingerprint);
        values.put("primary_abi", primaryAbi);
        values.put("page_size_bytes", pageSizeBytes);
        values.put("notification_permission_known", notificationPermissionKnown);
        values.put("notification_permission_granted", notificationPermissionGranted);
        values.put("background_restricted", backgroundRestricted);
        values.put("battery_optimization_ignored", batteryOptimizationIgnored);
        values.put("vpn_prepared", vpnPrepared);
        values.put("vpn_prepare_failed", vpnPrepareFailed);
        values.put("always_on_enabled", alwaysOnEnabled);
        values.put("lockdown_enabled", lockdownEnabled);
        values.put("tun_established", tunEstablished);
        values.put("native_loaded", nativeLoaded);
        values.put("native_loop_running", nativeLoopRunning);
        values.put("first_packet_seen", firstPacketSeen);
        values.put("first_yka_frame_seen", firstYkaFrameSeen);
        values.put("target_uid", targetUid);
        values.put("available_memory_bytes", availableMemoryBytes);
        values.put("available_storage_bytes", availableStorageBytes);
        values.put("stage", stage.name());
        values.put("failure_type", failureType);
        values.put("failure_from_stage",
                failureFromStage == null ? null : failureFromStage.name());
        return Collections.unmodifiableMap(values);
    }

    public static final class Builder {
        private int sdkInt;
        private String manufacturer = "unknown";
        private String model = "unknown";
        private String buildFingerprint = "unknown";
        private String primaryAbi = "unknown";
        private int pageSizeBytes;
        private boolean notificationPermissionKnown;
        private boolean notificationPermissionGranted;
        private boolean backgroundRestricted;
        private boolean batteryOptimizationIgnored = true;
        private boolean vpnPrepared;
        private boolean vpnPrepareFailed;
        private boolean alwaysOnEnabled;
        private boolean lockdownEnabled;
        private boolean tunEstablished;
        private boolean nativeLoaded;
        private boolean nativeLoopRunning;
        private boolean firstPacketSeen;
        private boolean firstYkaFrameSeen;
        private int targetUid = -1;
        private long availableMemoryBytes = -1L;
        private long availableStorageBytes = -1L;
        private YkaDiagnosticState stage = YkaDiagnosticState.START_REQUESTED;
        private String failureType = "";
        private YkaDiagnosticState failureFromStage;

        public Builder() { }

        public Builder(YkaCompatSnapshot source) {
            if(source == null)
                return;
            sdkInt = source.sdkInt;
            manufacturer = source.manufacturer;
            model = source.model;
            buildFingerprint = source.buildFingerprint;
            primaryAbi = source.primaryAbi;
            pageSizeBytes = source.pageSizeBytes;
            notificationPermissionKnown = source.notificationPermissionKnown;
            notificationPermissionGranted = source.notificationPermissionGranted;
            backgroundRestricted = source.backgroundRestricted;
            batteryOptimizationIgnored = source.batteryOptimizationIgnored;
            vpnPrepared = source.vpnPrepared;
            vpnPrepareFailed = source.vpnPrepareFailed;
            alwaysOnEnabled = source.alwaysOnEnabled;
            lockdownEnabled = source.lockdownEnabled;
            tunEstablished = source.tunEstablished;
            nativeLoaded = source.nativeLoaded;
            nativeLoopRunning = source.nativeLoopRunning;
            firstPacketSeen = source.firstPacketSeen;
            firstYkaFrameSeen = source.firstYkaFrameSeen;
            targetUid = source.targetUid;
            availableMemoryBytes = source.availableMemoryBytes;
            availableStorageBytes = source.availableStorageBytes;
            stage = source.stage;
            failureType = source.failureType;
            failureFromStage = source.failureFromStage;
        }

        public Builder sdkInt(int value) { sdkInt = value; return this; }
        public Builder manufacturer(String value) { manufacturer = value; return this; }
        public Builder model(String value) { model = value; return this; }
        public Builder buildFingerprint(String value) { buildFingerprint = value; return this; }
        public Builder primaryAbi(String value) { primaryAbi = value; return this; }
        public Builder pageSizeBytes(int value) { pageSizeBytes = value; return this; }
        public Builder notificationPermission(boolean known, boolean granted) { notificationPermissionKnown = known; notificationPermissionGranted = granted; return this; }
        public Builder backgroundRestricted(boolean value) { backgroundRestricted = value; return this; }
        public Builder batteryOptimizationIgnored(boolean value) { batteryOptimizationIgnored = value; return this; }
        public Builder vpnPrepared(boolean value) { vpnPrepared = value; return this; }
        public Builder vpnPrepareFailed(boolean value) { vpnPrepareFailed = value; return this; }
        public Builder alwaysOn(boolean enabled, boolean lockdown) { alwaysOnEnabled = enabled; lockdownEnabled = lockdown; return this; }
        public Builder tunEstablished(boolean value) { tunEstablished = value; return this; }
        public Builder nativeLoaded(boolean value) { nativeLoaded = value; return this; }
        public Builder nativeLoopRunning(boolean value) { nativeLoopRunning = value; return this; }
        public Builder firstPacketSeen(boolean value) { firstPacketSeen = value; return this; }
        public Builder firstYkaFrameSeen(boolean value) { firstYkaFrameSeen = value; return this; }
        public Builder targetUid(int value) { targetUid = value; return this; }
        public Builder availableMemoryBytes(long value) { availableMemoryBytes = value; return this; }
        public Builder availableStorageBytes(long value) { availableStorageBytes = value; return this; }
        public Builder stage(YkaDiagnosticState value) { stage = value == null ? YkaDiagnosticState.START_REQUESTED : value; return this; }
        public Builder failure(String type, YkaDiagnosticState fromStage) {
            failureType = type == null ? "" : type;
            failureFromStage = fromStage;
            stage = YkaDiagnosticState.FAILED;
            return this;
        }
        public YkaCompatSnapshot build() { return new YkaCompatSnapshot(this); }
    }
}
