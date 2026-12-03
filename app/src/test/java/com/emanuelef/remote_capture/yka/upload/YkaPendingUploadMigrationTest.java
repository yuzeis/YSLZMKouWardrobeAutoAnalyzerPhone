package com.emanuelef.remote_capture.yka.upload;

import android.app.Application;

import com.emanuelef.remote_capture.model.Prefs;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;
import static org.junit.Assume.assumeFalse;
import static org.junit.Assume.assumeTrue;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 35, application = Application.class, manifest = Config.NONE)
public class YkaPendingUploadMigrationTest {
    private static final YkaCollectorEndpoint OLD = new YkaCollectorEndpoint("m5.ctymc.cn", 23406, false);
    private static final YkaCollectorEndpoint FALLBACK = new YkaCollectorEndpoint("by.ctymc.cn", 23406, true);
    private static final long RENEWED_AT = 1_800_000_000_000L;
    private static final String SESSION_ID = "retained-session";

    @Rule public final TemporaryFolder temporary = new TemporaryFolder();

    @Test public void renewsV4SnapshotAndResetsOldRetryAndCollectorBinding() throws Exception {
        YkaCollectorEndpoint official = officialEndpoint();
        YkaPendingUploadState pending = prepare(OLD, FALLBACK, 4, null);
        pending.markUploading();
        pending.markEndpointCommitted(FALLBACK);
        pending.markRateLimited(new YkaUploadProtocol.DailyLimit(600L, 0L));
        pending.markFailed(new IOException("old route"));

        YkaUploadBundle original = pending.bundle();
        Map<String, byte[]> originalFiles = snapshot(original.archive());
        String oldIdempotency = pending.idempotencyKey();
        YkaPendingUploadState stale = YkaPendingUploadState.load(pending.directory());
        assertTrue(pending.needsCollectorMigration());
        assertTrue(pending.renewCollectorConsent(official, RENEWED_AT));

        YkaPendingUploadState renewed = YkaPendingUploadState.load(pending.directory());
        YkaUploadBundle newBundle = renewed.bundle();
        assertEquals(SESSION_ID, renewed.diagnosticSessionId());
        assertTrue(official.hostname().equals(renewed.primary().hostname()));
        assertEquals(443, renewed.primary().port());
        assertFalse(renewed.needsCollectorMigration());
        assertNull(renewed.fallback());
        assertNull(renewed.boundEndpoint());
        assertEquals(0L, renewed.attemptCount());
        assertTrue(renewed.retryAllowed(0L));
        assertNotEquals(oldIdempotency, renewed.idempotencyKey());
        assertNotEquals(original.archiveSha256(), renewed.recordedArchiveSha256());
        assertEquals(YkaUploadBundleBuilder.sha256(newBundle.archive()), renewed.recordedArchiveSha256());
        assertNotEquals(original.manifest().sha256(), newBundle.manifest().sha256());
        assertFalse(original.archive().exists());
        assertEquals(1, zipCount(pending.directory()));

        Map<String, byte[]> newFiles = snapshot(newBundle.archive());
        assertEquals(originalFiles.keySet(), newFiles.keySet());
        for(String path : originalFiles.keySet()) {
            if(!"consent.json".equals(path) && !"manifest.json".equals(path))
                assertArrayEquals(path, originalFiles.get(path), newFiles.get(path));
        }
        JsonObject expectedConsent = json(originalFiles.get("consent.json"));
        expectedConsent.addProperty("accepted_at_epoch_ms", RENEWED_AT);
        expectedConsent.addProperty("consented_primary_host", official.hostname());
        expectedConsent.addProperty("consented_primary_port", 443);
        expectedConsent.addProperty("consented_fallback_host", "");
        expectedConsent.addProperty("consented_fallback_port", 0);
        assertTrue("renewed consent must record the exact official receiver and remain otherwise consistent",
                expectedConsent.equals(json(newFiles.get("consent.json"))));

        assertEquals(newBundle.manifest().toJson(), new String(newFiles.get("manifest.json"),
                StandardCharsets.UTF_8));
        assertEquals(original.manifest().createdAtEpochMillis, newBundle.manifest().createdAtEpochMillis);
        for(YkaUploadManifest.Entry entry : newBundle.manifest().files) {
            assertEquals(newFiles.get(entry.path).length, entry.sizeBytes);
            assertEquals(YkaUploadBundleBuilder.sha256(newFiles.get(entry.path)), entry.sha256);
        }
        assertFalse(renewed.renewCollectorConsent(official, RENEWED_AT + 1L));
        assertFalse(stale.renewCollectorConsent(official, RENEWED_AT + 1L));
        assertEquals(renewed.idempotencyKey(), YkaPendingUploadState.load(pending.directory()).idempotencyKey());
        assertEquals(1, zipCount(pending.directory()));
    }

    @Test public void migratesRetiredFallbackAndPreservesFailedAnalysis() throws Exception {
        YkaCollectorEndpoint official = officialEndpoint();
        YkaPendingUploadState pending = prepare(official, FALLBACK, 4, "no valid frames");
        assertTrue(pending.needsCollectorMigration());
        assertTrue(pending.renewCollectorConsent(official, RENEWED_AT));
        YkaUploadManifest manifest = YkaPendingUploadState.load(pending.directory()).bundle().manifest();
        assertEquals(YkaUploadManifest.ANALYSIS_STATUS_FAILED, manifest.analysisStatus);
        assertEquals("no valid frames", manifest.failureReason);
        assertEquals(YkaUploadBundleBuilder.FAILED_REQUIRED_PATHS.size(), manifest.files.size());
    }

    @Test public void damagedArchiveAndUnapprovedTargetLeaveStateAndArchiveInPlace() throws Exception {
        YkaCollectorEndpoint official = officialEndpoint();
        YkaPendingUploadState pending = prepare(OLD, null, 4, null);
        File archive = pending.bundle().archive();
        File state = new File(pending.directory(), YkaPendingUploadState.FILE_NAME);
        byte[] oldState = Files.readAllBytes(state.toPath());
        assertThrows(IOException.class, () -> pending.renewCollectorConsent(OLD, RENEWED_AT));
        assertThrows(IOException.class, () -> pending.renewCollectorConsent(official, 0));
        try(RandomAccessFile edit = new RandomAccessFile(archive, "rw")) {
            int firstByte = edit.readUnsignedByte();
            edit.seek(0L);
            edit.write(firstByte ^ 1);
        }
        byte[] damaged = Files.readAllBytes(archive.toPath());
        assertThrows(IOException.class, () -> pending.renewCollectorConsent(official, RENEWED_AT));
        assertArrayEquals(oldState, Files.readAllBytes(state.toPath()));
        assertArrayEquals(damaged, Files.readAllBytes(archive.toPath()));
        assertEquals(1, zipCount(pending.directory()));
    }

    @Test public void invalidEmbeddedDisclosureDiscardsReplacementAndKeepsOldBundle() throws Exception {
        YkaCollectorEndpoint official = officialEndpoint();
        YkaPendingUploadState pending = prepare(OLD, null, 3, null);
        YkaUploadBundle original = pending.bundle();
        String oldIdempotency = pending.idempotencyKey();
        assertThrows(IOException.class, () -> pending.renewCollectorConsent(official, RENEWED_AT));
        YkaPendingUploadState loaded = YkaPendingUploadState.load(pending.directory());
        assertEquals(oldIdempotency, loaded.idempotencyKey());
        assertEquals(original.archive(), loaded.bundle().archive());
        assertEquals(original.archiveSha256(), loaded.bundle().archiveSha256());
        assertEquals(1, zipCount(pending.directory()));
    }

    @Test public void unconfiguredOfficialReceiverKeepsRetiredBundleUnchanged() throws Exception {
        assumeFalse(Prefs.isYkaOfficialCollectorConfigured());
        YkaPendingUploadState pending = prepare(OLD, null, 4, null);
        File state = new File(pending.directory(), YkaPendingUploadState.FILE_NAME);
        byte[] originalState = Files.readAllBytes(state.toPath());
        YkaUploadBundle original = pending.bundle();

        assertTrue(pending.needsCollectorMigration());
        YkaCollectorEndpoint other = new YkaCollectorEndpoint("collector.example.test", 443, false);
        assertThrows(IOException.class, () -> pending.renewCollectorConsent(other, RENEWED_AT));
        assertArrayEquals(originalState, Files.readAllBytes(state.toPath()));
        assertEquals(original.archiveSha256(), pending.bundle().archiveSha256());
        assertEquals(1, zipCount(pending.directory()));
    }

    private static YkaCollectorEndpoint officialEndpoint() {
        assumeTrue("this test requires a configured official receiver", Prefs.isYkaOfficialCollectorConfigured());
        return new YkaCollectorEndpoint(Prefs.YKA_REMOTE_COLLECTOR_HOST,
                Prefs.YKA_REMOTE_COLLECTOR_PORT, false);
    }

    private YkaPendingUploadState prepare(YkaCollectorEndpoint primary, YkaCollectorEndpoint fallback,
                                          int embeddedDisclosure, String failureReason) throws Exception {
        File session = temporary.newFolder();
        YkaUploadBundleBuilder builder = new YkaUploadBundleBuilder(SESSION_ID, 1234L,
                new YkaPrivateUploadStore(session), failureReason == null
                ? YkaUploadManifest.ANALYSIS_STATUS_SUCCESS : YkaUploadManifest.ANALYSIS_STATUS_FAILED,
                failureReason);
        JsonObject oldConsent = new JsonObject();
        oldConsent.addProperty("consent_scope", "complete_unredacted_yka_diagnostic_upload_v"
                + embeddedDisclosure);
        oldConsent.addProperty("disclosure_version", embeddedDisclosure);
        oldConsent.addProperty("accepted", true);
        oldConsent.addProperty("accepted_at_epoch_ms", 1000L);
        oldConsent.addProperty("consented_primary_host", primary.hostname());
        oldConsent.addProperty("consented_primary_port", primary.port());
        oldConsent.addProperty("consented_fallback_host", fallback == null ? "" : fallback.hostname());
        oldConsent.addProperty("consented_fallback_port", fallback == null ? 0 : fallback.port());
        oldConsent.add("capture_scope", JsonParser.parseString("{\"scope\":\"selected_android_uid\","
                + "\"selected_packages\":[\"example.game\"]}"));
        oldConsent.addProperty("analysis_succeeded", failureReason == null);
        for(String path : builder.requiredPaths()) {
            File source = new File(session, path.replace('/', '_'));
            Files.write(source.toPath(), ("consent.json".equals(path) ? oldConsent.toString()
                    : "original private data for " + path).getBytes(StandardCharsets.UTF_8));
            builder.add(path, source);
        }
        YkaUploadBundle bundle = builder.build();
        // Standalone source files can differ by the time the diagnostic is retried.
        Files.write(new File(session, "capture.pcapng").toPath(), new byte[]{0});
        return YkaPendingUploadState.prepare(session, bundle, primary, fallback, SESSION_ID);
    }

    private static Map<String, byte[]> snapshot(File archive) throws IOException {
        Map<String, byte[]> entries = new LinkedHashMap<>();
        try(ZipFile zip = new ZipFile(archive)) {
            for(ZipEntry entry : java.util.Collections.list(zip.entries())) {
                try(InputStream input = zip.getInputStream(entry)) {
                    entries.put(entry.getName(), input.readAllBytes());
                }
            }
        }
        return entries;
    }

    private static int zipCount(File directory) {
        return directory.listFiles((file, name) -> name.endsWith(".zip")).length;
    }

    private static JsonObject json(byte[] bytes) {
        return JsonParser.parseString(new String(bytes, StandardCharsets.UTF_8)).getAsJsonObject();
    }
}
