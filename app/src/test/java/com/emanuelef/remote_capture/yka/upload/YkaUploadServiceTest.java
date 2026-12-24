package com.emanuelef.remote_capture.yka.upload;

import android.app.Notification;
import android.app.NotificationManager;
import android.app.Service;
import android.content.pm.ServiceInfo;
import android.content.ComponentName;
import android.content.Context;
import android.content.ContextWrapper;
import android.content.Intent;

import androidx.test.core.app.ApplicationProvider;

import com.emanuelef.remote_capture.R;
import com.emanuelef.remote_capture.Utils;
import com.emanuelef.remote_capture.model.Prefs;
import com.emanuelef.remote_capture.yka.diagnostics.YkaDiagnosticManager;
import com.emanuelef.remote_capture.yka.diagnostics.YkaDiagnosticState;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import org.junit.Assert;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.Robolectric;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.Shadows;
import org.robolectric.android.controller.ServiceController;
import org.robolectric.annotation.Config;
import org.robolectric.annotation.Implementation;
import org.robolectric.annotation.Implements;
import org.robolectric.shadows.ShadowNotificationManager;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Semaphore;
import java.util.concurrent.SynchronousQueue;
import java.util.concurrent.TimeUnit;

@RunWith(RobolectricTestRunner.class)
public class YkaUploadServiceTest {
    @Test
    @Config(sdk = 27)
    public void failedUploadRetainsPrivateSessionAndPersistsRetryableState()
            throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        File root = new File(context.getNoBackupFilesDir(), "yka-upload-sessions");
        Assert.assertTrue(root.isDirectory() || root.mkdirs());
        String diagnosticSessionId = YkaDiagnosticManager.start(context, null);
        File session = new File(root, diagnosticSessionId);
        Assert.assertTrue(session.mkdir());
        ServiceController<YkaUploadService> controller = null;
        try {
            YkaUploadBundleBuilder builder = new YkaUploadBundleBuilder(session.getName(), 1,
                    new YkaPrivateUploadStore(session));
            for(String path : YkaUploadBundleBuilder.REQUIRED_PATHS) {
                File source = new File(session, path.replace('/', '_') + ".source");
                try(FileOutputStream output = new FileOutputStream(source)) {
                    output.write(path.getBytes(StandardCharsets.UTF_8));
                }
                builder.add(path, source);
            }
            YkaUploadBundle bundle = builder.build();
            YkaPendingUploadState.prepare(session, bundle,
                    collectorEndpoint(), null,
                    diagnosticSessionId);
            Assert.assertTrue(bundle.archive().delete());

            controller = Robolectric.buildService(YkaUploadService.class).create();
            YkaUploadService service = controller.get();
            Intent intent = new Intent(context, YkaUploadService.class)
                    .putExtra("directory", session.getAbsolutePath())
                    .putExtra("diagnostic_session_id", diagnosticSessionId);
            Assert.assertEquals(Service.START_REDELIVER_INTENT,
                    service.onStartCommand(intent, 0, 1));

            File resultFile = new File(context.getFilesDir(),
                    "yka-upload-last-result.json");
            JsonObject result = awaitResult(resultFile, session.getName());
            Assert.assertEquals("failed", result.get("status").getAsString());
            Assert.assertTrue(result.get("retryable").getAsBoolean());
            Assert.assertTrue(session.isDirectory());
            Assert.assertTrue(new File(session, YkaPendingUploadState.FILE_NAME).isFile());
            Assert.assertEquals(0, YkaPendingUploadState.load(session).attemptCount());
            uploadExecutor(service).submit(() -> { }).get(5, TimeUnit.SECONDS);
            Notification interrupted = findNotification(service,
                    service.getString(R.string.yka_upload_interrupted, "IOException",
                            java.text.DateFormat.getDateTimeInstance(
                                    java.text.DateFormat.SHORT, java.text.DateFormat.MEDIUM).format(
                                    new java.util.Date(YkaPendingUploadState.load(session).retryAtEpochMillis()))));
            Assert.assertNotNull(interrupted);
            Assert.assertNotNull(interrupted.contentIntent);
            Intent retry = Shadows.shadowOf(interrupted.contentIntent).getSavedIntent();
            Assert.assertEquals(diagnosticSessionId, retry.getStringExtra("diagnostic_session_id"));
            Assert.assertNull(YkaUploadReceiptStore.readPending(service));

            JsonObject diagnostics = JsonParser.parseString(
                    YkaDiagnosticManager.currentJson(context)).getAsJsonObject();
            Assert.assertEquals("START_REQUESTED", diagnostics.get("state").getAsString());
            Assert.assertEquals("failed", diagnostics.getAsJsonObject("upload")
                    .get("state").getAsString());
            YkaDiagnosticManager.transition(context, YkaDiagnosticState.EXPORTED,
                    "local_export_completed_after_upload_failure");
            diagnostics = JsonParser.parseString(
                    YkaDiagnosticManager.currentJson(context)).getAsJsonObject();
            Assert.assertEquals("EXPORTED", diagnostics.get("state").getAsString());
        } finally {
            if(controller != null) controller.destroy();
            deleteTree(session);
        }
    }

    @Test
    @Config(sdk = 27, shadows = ScriptedUploadTransport.class,
            instrumentedPackages = "com.emanuelef.remote_capture.yka.upload")
    public void duplicateStartPreservesConfirmedProgressAndOnlyFinalAckCreatesReceipt()
            throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        File session = createPendingSession(context, "upload-notification-test");
        YkaUploadBundle bundle = YkaPendingUploadState.load(session).bundle();
        long archiveSize = bundle.sizeBytes();
        long confirmed = (archiveSize + 1) / 2;
        Assert.assertTrue(archiveSize > 100 && archiveSize < YkaUploadProtocol.MIN_CHUNK_SIZE_BYTES);
        UploadScript script = new UploadScript();
        ScriptedUploadTransport.script = script;
        ServiceController<YkaUploadService> controller =
                Robolectric.buildService(YkaUploadService.class).create();
        YkaUploadService service = controller.get();
        ExecutorService worker = uploadExecutor(service);
        try {
            Intent intent = retainedIntent(context, session);
            Assert.assertEquals(Service.START_REDELIVER_INTENT,
                    service.onStartCommand(intent, 0, 1));
            script.await(Stage.CONNECTING);
            int foregroundId = Shadows.shadowOf(service).getLastForegroundNotificationId();
            Assert.assertEquals(service.getString(R.string.yka_upload_connecting),
                    notificationText(notifications(service).getNotification(foregroundId)));

            script.proceed();
            script.await(Stage.CHUNK);
            String progressText = service.getString(R.string.yka_upload_confirmed_progress,
                    50, Utils.formatBytes(confirmed), Utils.formatBytes(archiveSize));
            Notification active = notifications(service).getNotification(foregroundId);
            String prefix = service.getString(R.string.yka_upload_sending_part, 2, progressText, "");
            Assert.assertTrue(notificationText(active).startsWith(prefix));
            Assert.assertTrue(notificationText(active).length() > prefix.length());
            Assert.assertEquals(50, active.extras.getInt(Notification.EXTRA_PROGRESS));

            Assert.assertEquals(Service.START_REDELIVER_INTENT,
                    service.onStartCommand(intent, 0, 2));
            Notification afterRestart = notifications(service).getNotification(foregroundId);
            Assert.assertEquals(notificationText(active), notificationText(afterRestart));
            Assert.assertEquals(50, afterRestart.extras.getInt(Notification.EXTRA_PROGRESS));

            script.proceed();
            script.await(Stage.FINALIZING);
            String successText = service.getString(R.string.yka_upload_notification_complete,
                    ScriptedUploadTransport.CASE_CODE);
            Assert.assertEquals(service.getString(R.string.yka_upload_waiting_receipt),
                    notificationText(notifications(service).getNotification(foregroundId)));
            Assert.assertNull(findNotification(service, successText));
            Assert.assertNull(YkaUploadReceiptStore.readPending(service));
            Assert.assertTrue(session.isDirectory());

            script.proceed();
            worker.submit(() -> { }).get(5, TimeUnit.SECONDS);
            YkaUploadReceiptStore.Receipt receipt = YkaUploadReceiptStore.readPending(service);
            Assert.assertNotNull(receipt);
            Assert.assertEquals(session.getName(), receipt.sessionId);
            Assert.assertEquals(ScriptedUploadTransport.CASE_CODE, receipt.caseCode);
            Assert.assertEquals(bundle.archiveSha256(), receipt.archiveSha256);
            Assert.assertNotNull(findNotification(service, successText));
            Assert.assertFalse(session.exists());
        } finally {
            controller.destroy();
            try {
                Assert.assertTrue(worker.awaitTermination(5, TimeUnit.SECONDS));
            } finally {
                ScriptedUploadTransport.script = null;
                deleteTree(session);
            }
        }
    }

    @Test public void staleUploadCannotPolluteNewCaptureDiagnostics() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        File root = new File(context.getNoBackupFilesDir(), "yka-upload-sessions");
        Assert.assertTrue(root.isDirectory() || root.mkdirs());
        String oldSessionId = YkaDiagnosticManager.start(context, null);
        File oldSession = new File(root, oldSessionId);
        Assert.assertTrue(oldSession.mkdir());
        ServiceController<YkaUploadService> controller = null;
        try {
            YkaUploadBundle bundle = buildBundle(oldSession, oldSessionId);
            YkaPendingUploadState.prepare(oldSession, bundle,
                    collectorEndpoint(), null, oldSessionId);
            Assert.assertTrue(bundle.archive().delete());

            String newSessionId = YkaDiagnosticManager.start(context, null);
            YkaDiagnosticManager.transition(context, YkaDiagnosticState.NATIVE_LOOP,
                    "new_capture_running");
            controller = Robolectric.buildService(YkaUploadService.class).create();
            YkaUploadService service = controller.get();
            Intent intent = new Intent(context, YkaUploadService.class)
                    .putExtra("directory", oldSession.getAbsolutePath())
                    .putExtra("diagnostic_session_id", oldSessionId);
            Assert.assertEquals(Service.START_REDELIVER_INTENT,
                    service.onStartCommand(intent, 0, 2));

            JsonObject result = awaitResult(new File(context.getFilesDir(),
                    "yka-upload-last-result.json"), oldSessionId);
            Assert.assertEquals("failed", result.get("status").getAsString());
            JsonObject diagnostics = JsonParser.parseString(
                    YkaDiagnosticManager.currentJson(context)).getAsJsonObject();
            Assert.assertEquals(newSessionId, diagnostics.get("session_id").getAsString());
            Assert.assertEquals("NATIVE_LOOP", diagnostics.get("state").getAsString());
            Assert.assertFalse(diagnostics.has("upload"));
        } finally {
            if(controller != null) controller.destroy();
            deleteTree(oldSession);
        }
    }

    @Test public void nullRestartWithoutPendingWorkIsNotSticky() {
        Context context = ApplicationProvider.getApplicationContext();
        ServiceController<YkaUploadService> controller =
                Robolectric.buildService(YkaUploadService.class).create();
        try {
            Assert.assertEquals(Service.START_NOT_STICKY,
                    controller.get().onStartCommand(null, 0, 3));
        } finally {
            controller.destroy();
        }
    }

    @Test
    @Config(sdk = 35)
    public void oldV4UploadWaitsForNewConsentInsteadOfResumingOrRetrying() throws Exception {
        Context base = ApplicationProvider.getApplicationContext();
        Context noOutbound = new ContextWrapper(base) {
            @Override public ComponentName startForegroundService(Intent service) {
                throw new AssertionError("upload service started before renewed consent");
            }
        };
        String sessionId = "retired-upload-" + System.nanoTime();
        File session = new File(new File(base.getNoBackupFilesDir(), "yka-upload-sessions"),
                sessionId);
        Assert.assertTrue(session.mkdirs());
        try {
            YkaCollectorEndpoint oldPrimary = new YkaCollectorEndpoint("m5.ctymc.cn", 23406, false);
            YkaCollectorEndpoint oldFallback = new YkaCollectorEndpoint("by.ctymc.cn", 23406, true);
            YkaPendingUploadState.prepare(session, buildBundle(session, sessionId),
                    oldPrimary, oldFallback, sessionId);
            File stateFile = new File(session, YkaPendingUploadState.FILE_NAME);
            byte[] originalState = Files.readAllBytes(stateFile.toPath());
            JsonObject state = JsonParser.parseString(new String(originalState,
                    StandardCharsets.UTF_8)).getAsJsonObject();
            Assert.assertEquals(4, state.get("upload_disclosure_version").getAsInt());

            Assert.assertEquals(0, YkaUploadService.retryAllPending(noOutbound));
            IOException retryError = Assert.assertThrows(IOException.class,
                    () -> YkaUploadService.retry(noOutbound, session));
            Assert.assertTrue(retryError.getMessage().contains("requires renewed diagnostic disclosure"));

            YkaUploadService.RetainedUpload shown = YkaUploadService.nextUploadForReview(noOutbound);
            if(Prefs.isYkaOfficialCollectorConfigured()) {
                Assert.assertNotNull(shown);
                Assert.assertEquals(sessionId, shown.sessionId);
            } else {
                Assert.assertNull(shown);
            }

            // Opening the disclosure without accepting leaves both recovery paths idle.
            Assert.assertEquals(0, YkaUploadService.retryAllPending(noOutbound));
            ServiceController<YkaUploadService> controller =
                    Robolectric.buildService(YkaUploadService.class).create();
            try {
                Assert.assertEquals(Service.START_NOT_STICKY,
                        controller.get().onStartCommand(null, 0, 1));
            } finally {
                controller.destroy();
            }
            Assert.assertArrayEquals(originalState, Files.readAllBytes(stateFile.toPath()));
            Assert.assertTrue(YkaPendingUploadState.load(session).bundle().archive().isFile());
        } finally {
            deleteTree(session);
        }
    }

    @Test public void startupCleanupRemovesUnrecoverableOrphanSession() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        File root = new File(context.getNoBackupFilesDir(), "yka-upload-sessions");
        Assert.assertTrue(root.isDirectory() || root.mkdirs());
        File orphan = new File(root, "orphan-cleanup-test");
        Assert.assertTrue(orphan.mkdirs());
        try(FileOutputStream output = new FileOutputStream(new File(orphan, "capture.pcapng"))) {
            output.write(new byte[4096]);
        }
        Assert.assertTrue(YkaUploadService.cleanupRetainedSessions(context, null) >= 1);
        Assert.assertFalse(orphan.exists());
    }

    @Test
    @Config(sdk = 27)
    public void bundleThatCouldNotBeCreatedIsKeptAndPackagedOnTheNextStart()
            throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        String sessionId = "failed-preparation-" + System.nanoTime();
        File session = createSources(context, sessionId);
        File missing = new File(session, "import-code.json");
        try {
            Assert.assertTrue(missing.delete());
            IOException failure = Assert.assertThrows(IOException.class,
                    () -> enqueue(context, session));
            YkaUploadService.abandonPreparation(context, session, failure);
            Assert.assertNotNull(findNotification(context,
                    context.getString(R.string.yka_upload_not_packaged_kept)));
            setTreeLastModified(session,
                    System.currentTimeMillis() - TimeUnit.DAYS.toMillis(30));

            YkaUploadService.cleanupRetainedSessions(context, null);
            Assert.assertTrue(session.isDirectory());
            Assert.assertNull(YkaUploadService.nextUploadForReview(context));

            Files.write(missing.toPath(), new byte[] { 1 });
            Files.write(new File(session, "yka-upload-cut-short.zip").toPath(), new byte[] { 1 });
            YkaUploadService.protectPreparingSession(session);
            Assert.assertEquals("a capture still owns the session",
                    0, YkaUploadService.retryAllPending(acceptingForegroundStart(context)));
            YkaUploadService.releasePreparingSession(session);
            Assert.assertEquals(1,
                    YkaUploadService.retryAllPending(acceptingForegroundStart(context)));
            YkaPendingUploadState pending = YkaPendingUploadState.load(session);
            Assert.assertEquals(sessionId, pending.diagnosticSessionId());
            File[] archives = session.listFiles((directory, name) -> name.endsWith(".zip"));
            Assert.assertNotNull(archives);
            Assert.assertEquals(1, archives.length);
            Assert.assertEquals(archives[0], pending.bundle().archive());
        } finally {
            deleteTree(session);
        }
    }

    @Test
    @Config(sdk = 27)
    public void captureOverTheUploadLimitIsDeletedAndReported() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        File session = createSources(context, "too-large-" + System.nanoTime());
        try(RandomAccessFile capture = new RandomAccessFile(
                new File(session, "capture.pcapng"), "rw")) {
            capture.setLength(YkaUploadBundleBuilder.MAX_CAPTURE_INPUT_BYTES + 1L);
        }
        YkaUploadTooLargeException failure = Assert.assertThrows(
                YkaUploadTooLargeException.class, () -> enqueue(context, session));
        YkaUploadService.abandonPreparation(context, session, failure);
        Assert.assertFalse(session.exists());
        Assert.assertNotNull(findNotification(context,
                context.getString(R.string.yka_upload_too_large)));
    }

    @Test
    @Config(sdk = 27)
    public void failureBeforePackagingLeavesNothingBehind() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        File session = createSources(context, "no-inputs-" + System.nanoTime());
        YkaUploadService.abandonPreparation(context, session, new IOException("synthetic"));
        Assert.assertFalse(session.exists());
        Assert.assertNotNull(findNotification(context,
                context.getString(R.string.yka_upload_not_packaged)));

        File queued = createPendingSession(context, "already-queued-");
        try {
            YkaUploadService.abandonPreparation(context, queued, new IOException("synthetic"));
            Assert.assertNotNull(YkaPendingUploadState.load(queued).bundle());
        } finally {
            deleteTree(queued);
        }
    }

    private static File createSources(Context context, String sessionId) throws Exception {
        File session = new File(new File(context.getNoBackupFilesDir(), "yka-upload-sessions"),
                sessionId);
        Assert.assertTrue(session.mkdirs());
        for(String path : YkaUploadBundleBuilder.REQUIRED_PATHS) {
            File source = new File(session, path);
            File parent = source.getParentFile();
            Assert.assertTrue(parent.isDirectory() || parent.mkdirs());
            Files.write(source.toPath(), path.getBytes(StandardCharsets.UTF_8));
        }
        return session;
    }

    private static void enqueue(Context context, File session) throws IOException {
        YkaUploadService.enqueue(acceptingForegroundStart(context), session,
                "collector.example.test", "", 443, session.getName());
    }

    @Test public void startupCleanupRetainsLocalPendingSessionWithoutTimeExpiry()
            throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        File root = new File(context.getNoBackupFilesDir(), "yka-upload-sessions");
        Assert.assertTrue(root.isDirectory() || root.mkdirs());
        String sessionId = "retention-test-" + System.nanoTime();
        File session = new File(root, sessionId);
        Assert.assertTrue(session.mkdir());
        try {
            YkaUploadBundle bundle = buildBundle(session, sessionId);
            YkaPendingUploadState.prepare(session, bundle,
                    collectorEndpoint(), null, sessionId);
            File state = new File(session, YkaPendingUploadState.FILE_NAME);
            ageRetentionFixture(session, state, "created_at_epoch_ms", "updated_at_epoch_ms");

            YkaUploadService.cleanupRetainedSessions(context, null);

            Assert.assertTrue(state.isFile());
        } finally {
            deleteTree(session);
        }
    }

    @Test public void cleanupRetainsOnlyValidPendingSessionEvenAboveQuota()
            throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        File root = new File(context.getNoBackupFilesDir(), "yka-upload-sessions");
        Assert.assertTrue(root.isDirectory() || root.mkdirs());
        String sessionId = "oversized-retention-test-" + System.nanoTime();
        File session = new File(root, sessionId);
        Assert.assertTrue(session.mkdir());
        try {
            YkaUploadBundle bundle = buildBundle(session, sessionId);
            YkaPendingUploadState.prepare(session, bundle,
                    collectorEndpoint(), null, sessionId);
            try(RandomAccessFile oversized = new RandomAccessFile(
                    new File(session, "oversized.raw"), "rw")) {
                oversized.setLength(YkaUploadService.MAX_RETAINED_SESSION_BYTES + 1L);
            }

            YkaUploadService.cleanupRetainedSessions(context, null);

            Assert.assertTrue(session.isDirectory());
            Assert.assertTrue(new File(session, YkaPendingUploadState.FILE_NAME).isFile());
        } finally {
            deleteTree(session);
        }
    }

    @Test public void protectedPendingSessionSurvivesQuotaCleanup()
            throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        File root = new File(context.getNoBackupFilesDir(), "yka-upload-sessions");
        Assert.assertTrue(root.isDirectory() || root.mkdirs());
        String sessionId = "protected-retention-test-" + System.nanoTime();
        File session = new File(root, sessionId);
        Assert.assertTrue(session.mkdir());
        try {
            YkaUploadBundle bundle = buildBundle(session, sessionId);
            YkaPendingUploadState.prepare(session, bundle,
                    collectorEndpoint(), null, sessionId);
            try(RandomAccessFile oversized = new RandomAccessFile(
                    new File(session, "oversized.raw"), "rw")) {
                oversized.setLength(YkaUploadService.MAX_RETAINED_SESSION_BYTES + 1L);
            }

            YkaUploadService.cleanupRetainedSessions(context, session);

            Assert.assertTrue(session.isDirectory());
        } finally {
            deleteTree(session);
        }
    }

    @Test public void preparingPcapSessionCannotBeDeletedByRetentionOrQuotaCleanup()
            throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        File root = new File(context.getNoBackupFilesDir(), "yka-upload-sessions");
        Assert.assertTrue(root.isDirectory() || root.mkdirs());
        File session = new File(root, "preparing-retention-test-" + System.nanoTime());
        Assert.assertTrue(session.mkdir());
        try {
            try(RandomAccessFile activePcap = new RandomAccessFile(
                    new File(session, "capture.pcapng"), "rw")) {
                activePcap.setLength(YkaUploadService.MAX_RETAINED_SESSION_BYTES + 1L);
            }
            YkaUploadService.protectPreparingSession(session);

            YkaUploadService.cleanupRetainedSessions(context, null);

            Assert.assertTrue(session.isDirectory());
            Assert.assertTrue(new File(session, "capture.pcapng").isFile());
        } finally {
            YkaUploadService.releasePreparingSession(session);
            deleteTree(session);
        }
    }

    @Test
    @Config(sdk = 35)
    public void pendingServiceHandoffIsProtectedBeforeAsyncCallback()
            throws Exception {
        Context base = ApplicationProvider.getApplicationContext();
        File root = new File(base.getNoBackupFilesDir(), "yka-upload-sessions");
        Assert.assertTrue(root.isDirectory() || root.mkdirs());
        String sessionId = "handoff-retention-test-" + System.nanoTime();
        File session = new File(root, sessionId);
        Assert.assertTrue(session.mkdir());
        Context accepting = new ContextWrapper(base) {
            @Override public ComponentName startForegroundService(Intent service) {
                return new ComponentName(base, YkaUploadService.class);
            }
        };
        try {
            YkaUploadBundle bundle = buildBundle(session, sessionId);
            YkaPendingUploadState.prepare(session, bundle,
                    collectorEndpoint(), null, sessionId);
            try(RandomAccessFile oversized = new RandomAccessFile(
                    new File(session, "oversized.raw"), "rw")) {
                oversized.setLength(YkaUploadService.MAX_RETAINED_SESSION_BYTES + 1L);
            }

            YkaUploadService.startPending(accepting, session, sessionId);
            Assert.assertFalse(YkaUploadService.startPending(accepting, session, sessionId));
            YkaUploadService.cleanupRetainedSessions(base, null);

            Assert.assertTrue(session.isDirectory());
        } finally {
            clearStartingSession(session);
            deleteTree(session);
        }
    }

    @Test
    @Config(sdk = 35)
    public void oemForegroundStartFailureLeavesDurableUploadForRetry() throws Exception {
        Context base = ApplicationProvider.getApplicationContext();
        Context hostile = new ContextWrapper(base) {
            @Override public ComponentName startForegroundService(Intent service) {
                throw new SecurityException("simulated OEM FGS rejection");
            }

            @Override public Object getSystemService(String name) {
                if(Context.NOTIFICATION_SERVICE.equals(name)) return null;
                return super.getSystemService(name);
            }
        };

        File session = createPendingSession(base, "durable-upload-test");
        YkaPendingUploadState original = YkaPendingUploadState.load(session);
        try {
            Assert.assertFalse(YkaUploadService.startPending(hostile, session, session.getName()));
            YkaPendingUploadState retained = YkaPendingUploadState.load(session);
            Assert.assertEquals(original.idempotencyKey(), retained.idempotencyKey());
            Assert.assertEquals(original.bundle().archiveSha256(), retained.bundle().archiveSha256());
            Assert.assertEquals(0, retained.attemptCount());
            Assert.assertTrue(retained.retryAllowed(System.currentTimeMillis()));
            Assert.assertTrue(YkaUploadService.startPending(
                    acceptingForegroundStart(base), session, session.getName()));
        } finally {
            clearStartingSession(session);
            deleteTree(session);
        }
    }

    @Test
    @Config(sdk = 35)
    public void dataSyncTimeoutStopsForegroundAndReleasesQueuedSessionForLaterRetry()
            throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        File session = createPendingSession(context, "timeout-retention-test");
        ServiceController<YkaUploadService> controller =
                Robolectric.buildService(YkaUploadService.class).create();
        CountDownLatch entered = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        try {
            YkaUploadService service = controller.get();
            uploadExecutor(service).execute(() -> {
                entered.countDown();
                try { release.await(); }
                catch(InterruptedException stopped) { Thread.currentThread().interrupt(); }
            });
            Assert.assertTrue(entered.await(5, TimeUnit.SECONDS));
            Assert.assertEquals(Service.START_REDELIVER_INTENT,
                    service.onStartCommand(retainedIntent(context, session), 0, 1));
            Context accepting = acceptingForegroundStart(context);
            Assert.assertFalse(YkaUploadService.startPending(accepting,
                    session, session.getName()));

            service.onTimeout(1, ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC);

            Assert.assertTrue(Shadows.shadowOf(service).isForegroundStopped());
            Assert.assertTrue(Shadows.shadowOf(service).isStoppedBySelf());
            YkaPendingUploadState retained = YkaPendingUploadState.load(session);
            Assert.assertEquals(0, retained.attemptCount());
            Assert.assertTrue(retained.bundle().archive().isFile());
            Assert.assertTrue(YkaUploadService.startPending(accepting, session, session.getName()));
        } finally {
            release.countDown();
            controller.destroy();
            clearStartingSession(session);
            deleteTree(session);
        }
    }

    @Test public void pausedUploadRequiresFreshConfirmationAndKeepsTheSameArchive() throws Exception {
        Context context = acceptingForegroundStart(ApplicationProvider.getApplicationContext());
        File session = createPendingSession(context, "paused-upload");
        try {
            YkaPendingUploadState state = YkaPendingUploadState.load(session);
            String key = state.idempotencyKey();
            for(int i = 0; i < 5; i++) {
                state.markUploading();
                state.noteProgress(123L, 456L);
                state.markFailed(new java.net.SocketTimeoutException());
            }
            Assert.assertFalse(state.retryAllowed(Long.MAX_VALUE));
            java.util.Map<String, Object> checkpoint = new java.util.HashMap<>();
            YkaPendingUploadState.load(session).addProgressTo(checkpoint);
            Assert.assertEquals(123L, checkpoint.get("confirmed_bytes"));
            Assert.assertEquals(456L, checkpoint.get("confirmation_epoch_ms"));
            YkaUploadService.RetainedUpload shown = YkaUploadService.nextUploadForReview(context);
            Assert.assertNotNull(shown);
            Assert.assertFalse(shown.migrating);
            Assert.assertEquals(session.getName(), shown.sessionId);
            Assert.assertTrue(YkaUploadService.authorizeRetainedUpload(context, shown, System.currentTimeMillis()));
            clearStartingSession(session);
            state = YkaPendingUploadState.load(session);
            Assert.assertEquals(key, state.idempotencyKey());
            Assert.assertTrue(state.retryAllowed(System.currentTimeMillis()));
            state.markUploading();
            state.markFailed(new IOException("interrupted"));
            Assert.assertTrue(state.pausedForConfirmation());
            Assert.assertFalse(YkaUploadService.authorizeRetainedUpload(context, shown, System.currentTimeMillis()));
            state.markFailed(new YkaUploadHttpException(403, "denied"));
            Assert.assertFalse(state.pausedForConfirmation());
            Assert.assertFalse(state.retryAllowed(Long.MAX_VALUE));
        } finally {
            clearStartingSession(session);
            deleteTree(session);
        }
    }

    @Test public void notificationRetryCannotBypassCollectorDelay() throws Exception {
        android.app.Application context = ApplicationProvider.getApplicationContext();
        if(android.os.Build.VERSION.SDK_INT >= 33)
            Shadows.shadowOf(context).grantPermissions(android.Manifest.permission.POST_NOTIFICATIONS);
        File session = createPendingSession(context, "notification-rate-limit-test");
        ServiceController<YkaUploadService> controller =
                Robolectric.buildService(YkaUploadService.class).create();
        try {
            YkaPendingUploadState state = YkaPendingUploadState.load(session);
            Assert.assertTrue(state.bundle().archive().delete());
            long beforeWindow = System.currentTimeMillis() + TimeUnit.MINUTES.toMillis(10);
            state.markRateLimited(new YkaUploadProtocol.DailyLimit(3600, 0));
            Assert.assertFalse(state.pausedForConfirmation());

            YkaUploadService service = controller.get();
            service.onStartCommand(retainedIntent(context, session), 0, 1);
            uploadExecutor(service).submit(() -> { }).get(5, TimeUnit.SECONDS);

            YkaPendingUploadState retained = YkaPendingUploadState.load(session);
            Assert.assertFalse(retained.retryAllowed(beforeWindow));
            Assert.assertEquals(0, retained.attemptCount());
            String when = java.text.DateFormat.getDateTimeInstance(java.text.DateFormat.SHORT,
                    java.text.DateFormat.MEDIUM).format(new java.util.Date(retained.retryAtEpochMillis()));
            Assert.assertNotNull(findNotification(service, service.getString(R.string.yka_upload_quota_wait, when)));
        } finally {
            controller.destroy();
            deleteTree(session);
        }
    }

    @Test public void api31ForegroundStartRestrictionIsRecognized() {
        Assert.assertTrue(YkaUploadService.isForegroundStartRestrictionClassName(
                "android.app.ForegroundServiceStartNotAllowedException", 31));
        Assert.assertFalse(YkaUploadService.isForegroundStartRestrictionClassName(
                IllegalStateException.class.getName(), 31));
        Assert.assertFalse(YkaUploadService.isForegroundStartRestrictionClassName(
                "android.app.ForegroundServiceStartNotAllowedException", 30));
    }

    private static YkaUploadBundle buildBundle(File session, String sessionId)
            throws Exception {
        YkaUploadBundleBuilder builder = new YkaUploadBundleBuilder(sessionId, 1,
                new YkaPrivateUploadStore(session));
        for(String path : YkaUploadBundleBuilder.REQUIRED_PATHS) {
            File source = new File(session, path.replace('/', '_') + ".source");
            try(FileOutputStream output = new FileOutputStream(source)) {
                output.write(path.getBytes(StandardCharsets.UTF_8));
            }
            builder.add(path, source);
        }
        return builder.build();
    }

    private static File createPendingSession(Context context, String prefix) throws Exception {
        String sessionId = prefix + "-" + System.nanoTime();
        File session = new File(new File(context.getNoBackupFilesDir(), "yka-upload-sessions"),
                sessionId);
        Assert.assertTrue(session.mkdirs());
        YkaPendingUploadState.prepare(session, buildBundle(session, sessionId),
                collectorEndpoint(), null, sessionId);
        return session;
    }

    private static YkaCollectorEndpoint collectorEndpoint() {
        return new YkaCollectorEndpoint("collector.example.test", 443, false);
    }

    private static Context acceptingForegroundStart(Context base) {
        return new ContextWrapper(base) {
            @Override public ComponentName startForegroundService(Intent service) {
                return new ComponentName(base, YkaUploadService.class);
            }
        };
    }

    private static Intent retainedIntent(Context context, File session) {
        return new Intent(context, YkaUploadService.class)
                .putExtra("directory", session.getAbsolutePath())
                .putExtra("diagnostic_session_id", session.getName());
    }

    private static ExecutorService uploadExecutor(YkaUploadService service) throws Exception {
        Field field = YkaUploadService.class.getDeclaredField("executor");
        field.setAccessible(true);
        return (ExecutorService) field.get(service);
    }

    private static ShadowNotificationManager notifications(Context context) {
        return Shadows.shadowOf(context.getSystemService(NotificationManager.class));
    }

    private static String notificationText(Notification notification) {
        Assert.assertNotNull(notification);
        return String.valueOf(notification.extras.getCharSequence(Notification.EXTRA_TEXT));
    }

    private static Notification findNotification(Context context, String text) {
        for(Notification notification : notifications(context).getAllNotifications())
            if(text.equals(notificationText(notification))) return notification;
        return null;
    }

    private enum Stage { CONNECTING, CHUNK, FINALIZING }

    private static final class UploadScript {
        private final SynchronousQueue<Stage> entered = new SynchronousQueue<>();
        private final Semaphore proceed = new Semaphore(0);

        void await(Stage stage) throws InterruptedException {
            Assert.assertEquals(stage, entered.poll(5, TimeUnit.SECONDS));
        }

        void proceed() { proceed.release(); }

        void pauseAt(Stage stage) throws IOException {
            try {
                if(!entered.offer(stage, 5, TimeUnit.SECONDS)
                        || !proceed.tryAcquire(5, TimeUnit.SECONDS)) {
                    throw new IOException("timed out waiting at " + stage);
                }
            } catch(InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                throw new IOException("interrupted at " + stage, interrupted);
            }
        }
    }

    @Implements(value = HttpsYkaUploadTransport.class, isInAndroidSdk = false)
    public static final class ScriptedUploadTransport {
        private static final String CASE_CODE = "YKA-12345678901234567890ABCD";
        private static volatile UploadScript script;

        @Implementation protected void __constructor__(Context context, String token) { }

        @Implementation protected YkaUploadProtocol.InitializeResponse initialize(
                YkaCollectorEndpoint endpoint, YkaUploadProtocol.InitializeRequest request) throws IOException {
            script.pauseAt(Stage.CONNECTING);
            return new YkaUploadProtocol.InitializeResponse("UP-1", YkaUploadProtocol.MIN_CHUNK_SIZE_BYTES,
                    1, (request.archiveSizeBytes + 1) / 2, 1);
        }

        @Implementation protected void uploadChunk(
                YkaCollectorEndpoint endpoint, YkaUploadProtocol.ChunkRequest request) throws IOException {
            script.pauseAt(Stage.CHUNK);
        }

        @Implementation protected YkaUploadProtocol.FinalizeResponse finalizeUpload(
                YkaCollectorEndpoint endpoint, YkaUploadProtocol.FinalizeRequest request) throws IOException {
            script.pauseAt(Stage.FINALIZING);
            return new YkaUploadProtocol.FinalizeResponse(CASE_CODE, request.archiveSha256, 1);
        }
    }

    @SuppressWarnings("unchecked")
    private static void clearStartingSession(File session) throws Exception {
        Field field = YkaUploadService.class.getDeclaredField("STARTING_SESSION_PATHS");
        field.setAccessible(true);
        ((Set<String>) field.get(null)).remove(session.getCanonicalPath());
    }

    private static JsonObject awaitResult(File resultFile, String sessionId) throws Exception {
        long deadline = System.nanoTime() + java.util.concurrent.TimeUnit.SECONDS.toNanos(5);
        while(System.nanoTime() < deadline) {
            if(resultFile.isFile()) {
                JsonObject value = JsonParser.parseString(
                        new String(java.nio.file.Files.readAllBytes(resultFile.toPath()),
                                StandardCharsets.UTF_8)).getAsJsonObject();
                if(value.has("session_id")
                        && sessionId.equals(value.get("session_id").getAsString()))
                    return value;
            }
            Thread.sleep(25);
        }
        throw new AssertionError("timed out waiting for retained upload failure state");
    }

    private static void ageRetentionFixture(File session, File state, String... timestampKeys)
            throws Exception {
        long oldEpochMillis = System.currentTimeMillis() - TimeUnit.DAYS.toMillis(30);
        JsonObject value = JsonParser.parseString(new String(Files.readAllBytes(state.toPath()),
                StandardCharsets.UTF_8)).getAsJsonObject();
        for(String key : timestampKeys) {
            Assert.assertTrue(value.has(key));
            value.addProperty(key, oldEpochMillis);
        }
        Files.write(state.toPath(), value.toString().getBytes(StandardCharsets.UTF_8));
        setTreeLastModified(session, oldEpochMillis);
    }

    private static void setTreeLastModified(File file, long timestamp) {
        if(file.isDirectory()) {
            File[] children = file.listFiles();
            Assert.assertNotNull(children);
            for(File child : children) setTreeLastModified(child, timestamp);
        }
        Assert.assertTrue(file.setLastModified(timestamp));
    }

    private static void deleteTree(File value) {
        if(value == null || !value.exists()) return;
        File[] children = value.listFiles();
        if(children != null)
            for(File child : children) deleteTree(child);
        Assert.assertTrue(value.delete());
    }
}
