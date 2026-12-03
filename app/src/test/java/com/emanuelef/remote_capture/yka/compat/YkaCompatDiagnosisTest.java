package com.emanuelef.remote_capture.yka.compat;

import com.emanuelef.remote_capture.yka.diagnostics.YkaDiagnosticState;

import org.junit.Assert;
import org.junit.Test;

public class YkaCompatDiagnosisTest {
    private static YkaCompatSnapshot.Builder ready() {
        return new YkaCompatSnapshot.Builder()
                .sdkInt(35).manufacturer("vivo").model("V2407")
                .buildFingerprint("vivo/test").primaryAbi("arm64-v8a")
                .pageSizeBytes(16384).notificationPermission(true, true)
                .batteryOptimizationIgnored(true).vpnPrepared(true)
                .alwaysOn(false, false).tunEstablished(true).nativeLoaded(true)
                .nativeLoopRunning(true).targetUid(12345).firstPacketSeen(true)
                .firstYkaFrameSeen(true).stage(YkaDiagnosticState.FIRST_YKA_FRAME);
    }

    @Test public void readySnapshotHasNoFailure() {
        YkaCompatSnapshot snapshot = ready().build();
        Assert.assertEquals(YkaCompatFailure.NONE, YkaCompatDiagnosis.classify(snapshot));
        Assert.assertTrue(YkaCompatDiagnosis.isReady(snapshot));
        Assert.assertEquals(16384, snapshot.asMap().get("page_size_bytes"));
    }

    @Test public void failuresArePreciseAndOrdered() {
        Assert.assertEquals(YkaCompatFailure.BACKGROUND_RESTRICTED,
                YkaCompatDiagnosis.classify(ready().backgroundRestricted(true).build()));
        Assert.assertEquals(YkaCompatFailure.ALWAYS_ON_LOCKDOWN,
                YkaCompatDiagnosis.classify(ready().alwaysOn(true, true).build()));
        Assert.assertEquals(YkaCompatFailure.ALWAYS_ON_CONFLICT,
                YkaCompatDiagnosis.classify(ready().alwaysOn(true, false).build()));
        Assert.assertEquals(YkaCompatFailure.VPN_PREPARE_FAILED,
                YkaCompatDiagnosis.classify(ready().vpnPrepareFailed(true).build()));
        Assert.assertEquals(YkaCompatFailure.TUN_ESTABLISH_FAILED,
                YkaCompatDiagnosis.classify(ready().tunEstablished(false).build()));
        Assert.assertEquals(YkaCompatFailure.NO_FIRST_PACKET,
                YkaCompatDiagnosis.classify(ready().firstPacketSeen(false).firstYkaFrameSeen(false).build()));
    }

    @Test public void lowResourcesAreReportedBeforeGenericStartupFailure() {
        Assert.assertEquals(YkaCompatFailure.LOW_MEMORY,
                YkaCompatDiagnosis.classify(ready().availableMemoryBytes(1024).build()));
        Assert.assertEquals(YkaCompatFailure.LOW_STORAGE,
                YkaCompatDiagnosis.classify(ready().availableStorageBytes(1024).build()));
    }

    @Test public void startupLinkFailureWinsOverResourceHints() {
        YkaCompatSnapshot snapshot = ready()
                .tunEstablished(false)
                .nativeLoopRunning(false)
                .firstPacketSeen(false)
                .firstYkaFrameSeen(false)
                .availableMemoryBytes(1024)
                .backgroundRestricted(true)
                .stage(YkaDiagnosticState.FGS_STARTED)
                .build();

        Assert.assertEquals(YkaCompatFailure.TUN_ESTABLISH_FAILED,
                YkaCompatDiagnosis.classify(snapshot));
    }

    @Test public void sixteenKiBPageSizeIsOnlyBlamedWhenNativeLoadFails() {
        Assert.assertEquals(YkaCompatFailure.NONE,
                YkaCompatDiagnosis.classify(ready().pageSizeBytes(16384).build()));
        Assert.assertEquals(YkaCompatFailure.NATIVE_PAGE_SIZE_INCOMPATIBLE,
                YkaCompatDiagnosis.classify(ready()
                        .nativeLoaded(false)
                        .stage(YkaDiagnosticState.FGS_STARTED)
                        .build()));
        Assert.assertEquals(YkaCompatFailure.NATIVE_LOAD_FAILED,
                YkaCompatDiagnosis.classify(ready()
                        .pageSizeBytes(4096)
                        .nativeLoaded(false)
                        .stage(YkaDiagnosticState.FGS_STARTED)
                        .build()));
    }

    @Test public void builderCopyPreservesObservedRuntimeState() {
        YkaCompatSnapshot original = ready().build();
        YkaCompatSnapshot updated = new YkaCompatSnapshot.Builder(original)
                .firstYkaFrameSeen(false)
                .build();
        Assert.assertEquals(original.targetUid, updated.targetUid);
        Assert.assertEquals(original.pageSizeBytes, updated.pageSizeBytes);
        Assert.assertFalse(updated.firstYkaFrameSeen);
    }

    @Test public void failedSnapshotPreservesFailureStageAndRootCause() {
        YkaCompatSnapshot failed = new YkaCompatSnapshot.Builder(ready()
                .stage(YkaDiagnosticState.VPN_PERMISSION)
                .build())
                .failure("FGS_START_REJECTED", YkaDiagnosticState.VPN_PERMISSION)
                .build();

        Assert.assertEquals(YkaDiagnosticState.FAILED, failed.stage);
        Assert.assertEquals(YkaDiagnosticState.VPN_PERMISSION, failed.failureFromStage);
        Assert.assertEquals("FGS_START_REJECTED", failed.asMap().get("failure_type"));
        Assert.assertEquals(YkaCompatFailure.FGS_START_FAILED,
                YkaCompatDiagnosis.classify(failed));
    }

    @Test public void failedTargetIdentityDoesNotMasqueradeAsMissingUid() {
        YkaCompatSnapshot failed = new YkaCompatSnapshot.Builder(ready().build())
                .failure("TARGET_VALIDATION_FAILED", YkaDiagnosticState.FGS_STARTED)
                .build();
        Assert.assertEquals(YkaCompatFailure.TARGET_IDENTITY_INVALID,
                YkaCompatDiagnosis.classify(failed));
    }

    @Test public void completedExportIsNotRelabeledByResourceHints() {
        YkaCompatSnapshot exported = ready()
                .stage(YkaDiagnosticState.EXPORTED)
                .backgroundRestricted(true)
                .availableMemoryBytes(1024)
                .build();
        Assert.assertEquals(YkaCompatFailure.NONE,
                YkaCompatDiagnosis.classify(exported));
    }
}
