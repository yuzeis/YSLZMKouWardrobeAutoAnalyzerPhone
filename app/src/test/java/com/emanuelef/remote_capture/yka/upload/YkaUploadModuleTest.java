package com.emanuelef.remote_capture.yka.upload;

import com.emanuelef.remote_capture.model.Prefs;

import org.junit.Assert;
import org.junit.Test;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.ByteArrayOutputStream;
import java.io.RandomAccessFile;
import java.net.ConnectException;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Random;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

public class YkaUploadModuleTest {
    @Test public void collectorRequiresDnsHostnameAndValidPort() throws Exception {
        YkaCollectorEndpoint endpoint = new YkaCollectorEndpoint("M5.CTYMC.CN", 23406, false);
        Assert.assertEquals("m5.ctymc.cn", endpoint.hostname());
        Assert.assertEquals("https://m5.ctymc.cn:23406/v1/uploads/init", endpoint.httpsUrl("/v1/uploads/init").toString());
        assertIllegalArgument(() -> new YkaCollectorEndpoint("127.0.0.1", 23406, false));
        assertIllegalArgument(() -> new YkaCollectorEndpoint("m5.ctymc.cn", 0, false));
        assertIllegalArgument(() -> endpoint.httpsUrl("//not-local"));
    }

    @Test public void bundleContainsEveryRequiredRawArtifactAndVersionedManifest() throws Exception {
        File root = Files.createTempDirectory("yka-upload-test").toFile();
        YkaUploadBundle bundle = buildBundle(root, "session-a");
        Assert.assertTrue(bundle.archive().isFile());
        Assert.assertEquals(root.getCanonicalFile(), bundle.archive().getParentFile().getCanonicalFile());
        Assert.assertEquals(YkaUploadManifest.SCHEMA_VERSION, bundle.manifest().schemaVersion);
        Assert.assertEquals(YkaUploadBundleBuilder.REQUIRED_PATHS.size(), bundle.manifest().files.size());
        Assert.assertEquals(64, bundle.archiveSha256().length());
        Set<String> names = new HashSet<>();
        try (ZipFile zip = new ZipFile(bundle.archive())) {
            java.util.Enumeration<? extends ZipEntry> entries = zip.entries();
            while (entries.hasMoreElements()) names.add(entries.nextElement().getName());
            for (YkaUploadManifest.Entry entry : bundle.manifest().files) {
                byte[] archived = readZip(zip, entry.path);
                Assert.assertEquals(entry.sizeBytes, archived.length);
                Assert.assertEquals(entry.sha256,
                        YkaUploadBundleBuilder.sha256(archived));
            }
        }
        Assert.assertTrue(names.containsAll(YkaUploadBundleBuilder.REQUIRED_PATHS));
        Assert.assertTrue(names.contains("manifest.json"));
    }

    @Test public void pcapLargerThanOneMibIsPackagedAndUploadedWithoutTruncation()
            throws Exception {
        File root = Files.createTempDirectory("yka-upload-large-pcap").toFile();
        File capture = new File(root, "large-capture.pcapng");
        byte[] captureBytes = new byte[1024 * 1024 + 256 * 1024 + 17];
        new Random(0x594b41L).nextBytes(captureBytes);
        try(FileOutputStream output = new FileOutputStream(capture)) {
            output.write(captureBytes);
        }
        YkaUploadBundleBuilder builder = new YkaUploadBundleBuilder(
                "session-large-pcap", 1L, new YkaPrivateUploadStore(root));
        for(String path : builder.requiredPaths())
            builder.add(path, "capture.pcapng".equals(path)
                    ? capture
                    : write(root, path.replace('/', '_'), "raw:" + path));

        YkaUploadBundle bundle = builder.build();
        YkaUploadManifest.Entry captureEntry = null;
        for(YkaUploadManifest.Entry entry : bundle.manifest().files)
            if("capture.pcapng".equals(entry.path)) captureEntry = entry;
        Assert.assertNotNull(captureEntry);
        Assert.assertEquals(captureBytes.length, captureEntry.sizeBytes);
        try(ZipFile zip = new ZipFile(bundle.archive())) {
            Assert.assertEquals(captureBytes.length,
                    zip.getEntry("capture.pcapng").getSize());
            Assert.assertArrayEquals(captureBytes,
                    readZip(zip, "capture.pcapng"));
        }

        RecordingTransport transport = new RecordingTransport(
                bundle.archiveSha256());
        transport.chunkSizeBytes = 512 * 1024;
        YkaUploadClient.Result result = new YkaUploadClient(transport,
                new YkaCollectorEndpoint("m5.ctymc.cn", 23406, false), null,
                "idem_large_pcap_12345678").upload(bundle);
        Assert.assertTrue(result.complete);
        Assert.assertTrue(transport.chunks.size() > 2);
        long uploaded = 0;
        ByteArrayOutputStream reconstructed = new ByteArrayOutputStream();
        for(YkaUploadProtocol.ChunkRequest chunk : transport.chunks) {
            Assert.assertEquals(uploaded, chunk.offsetBytes);
            reconstructed.write(chunk.bytes);
            uploaded += chunk.bytes.length;
        }
        Assert.assertEquals(bundle.sizeBytes(), uploaded);
        byte[] archiveBytes = Files.readAllBytes(bundle.archive().toPath());
        Assert.assertArrayEquals(archiveBytes, reconstructed.toByteArray());
        Assert.assertEquals(bundle.archiveSha256(),
                YkaUploadBundleBuilder.sha256(reconstructed.toByteArray()));
        Assert.assertEquals(bundle.archiveSha256(),
                transport.finalizedArchiveSha256);
    }

    @Test public void bundleRejectsMissingRequiredArtifactAndUnsafePath() throws Exception {
        File root = Files.createTempDirectory("yka-upload-missing").toFile();
        YkaPrivateUploadStore store = new YkaPrivateUploadStore(root);
        File source = write(root, "one", "x");
        YkaUploadBundleBuilder builder = new YkaUploadBundleBuilder("session-b", 1, store);
        assertIllegalArgument(() -> builder.add("../capture.pcapng", source));
        builder.add("capture.pcapng", source);
        try {
            builder.build();
            Assert.fail("expected missing artifacts failure");
        } catch (IOException expected) {
            Assert.assertTrue(expected.getMessage().contains("device.json"));
        }
    }

    @Test public void bundleEnforcesSeparateInputAndArchiveLimits() throws Exception {
        Assert.assertEquals(128L * 1024L * 1024L,
                YkaUploadBundleBuilder.DEFAULT_MAX_INPUT_BYTES);
        Assert.assertEquals(128L * 1024L * 1024L,
                YkaUploadBundleBuilder.DEFAULT_MAX_ARCHIVE_BYTES);
        Assert.assertEquals(112L * 1024L * 1024L,
                YkaUploadBundleBuilder.MAX_CAPTURE_INPUT_BYTES);
        Assert.assertEquals(16L * 1024L * 1024L,
                YkaUploadBundleBuilder.MAX_AUXILIARY_INPUT_BYTES);

        File inputRoot = Files.createTempDirectory("yka-upload-input-limit").toFile();
        YkaUploadBundleBuilder inputLimited = new YkaUploadBundleBuilder(
                "session-input-limit", 1L, new YkaPrivateUploadStore(inputRoot), 10L);
        for (String path : inputLimited.requiredPaths())
            inputLimited.add(path, write(inputRoot, path.replace('/', '_'), "x"));
        try {
            inputLimited.build();
            Assert.fail("expected input limit failure");
        } catch (IOException expected) {
            Assert.assertTrue(expected.getMessage().contains("input limit of 10 bytes"));
        }

        File archiveRoot = Files.createTempDirectory("yka-upload-archive-limit").toFile();
        YkaUploadBundleBuilder archiveLimited = new YkaUploadBundleBuilder(
                "session-archive-limit", 1L, new YkaPrivateUploadStore(archiveRoot),
                1024L * 1024L, 128L);
        for (String path : archiveLimited.requiredPaths())
            archiveLimited.add(path, write(archiveRoot, path.replace('/', '_'),
                    "raw:" + path));
        try {
            archiveLimited.build();
            Assert.fail("expected archive limit failure");
        } catch (IOException expected) {
            Assert.assertTrue(expected.getMessage().contains("archive limit"));
            Assert.assertTrue(expected.getMessage().contains("limit 128 bytes"));
        }
        File[] leftoverArchives = archiveRoot.listFiles((directory, name) ->
                name.endsWith(".zip"));
        Assert.assertNotNull(leftoverArchives);
        Assert.assertEquals(0, leftoverArchives.length);

        assertIllegalArgument(() -> new YkaUploadBundleBuilder(
                "session-over-hard-input", 1L, new YkaPrivateUploadStore(inputRoot),
                YkaUploadBundleBuilder.DEFAULT_MAX_INPUT_BYTES + 1));
        assertIllegalArgument(() -> new YkaUploadBundleBuilder(
                "session-over-hard-archive", 1L, new YkaPrivateUploadStore(inputRoot),
                1L, YkaUploadBundleBuilder.DEFAULT_MAX_ARCHIVE_BYTES + 1));
        try {
            YkaUploadBundleBuilder.REQUIRED_PATHS.set(0, "replacement");
            Assert.fail("required upload paths must be immutable");
        } catch (UnsupportedOperationException expected) { }
    }

    @Test public void failedAnalysisBundleOmitsSuccessArtifactsAndCarriesFailureManifest()
            throws Exception {
        File root = Files.createTempDirectory("yka-upload-failed-analysis").toFile();
        YkaUploadBundleBuilder builder = new YkaUploadBundleBuilder("session-failed", 123L,
                new YkaPrivateUploadStore(root), YkaUploadManifest.ANALYSIS_STATUS_FAILED,
                "automatic YKA parser did not find a valid result");
        for(String path : builder.requiredPaths())
            builder.add(path, write(root, path.replace('/', '_'), "raw:" + path));

        YkaUploadBundle bundle = builder.build();

        Assert.assertEquals(YkaUploadManifest.ANALYSIS_STATUS_FAILED,
                bundle.manifest().analysisStatus);
        Assert.assertEquals("automatic YKA parser did not find a valid result",
                bundle.manifest().failureReason);
        Assert.assertEquals(YkaUploadBundleBuilder.FAILED_REQUIRED_PATHS.size(),
                bundle.manifest().files.size());
        Assert.assertFalse(YkaUploadBundleBuilder.FAILED_REQUIRED_PATHS.contains("canonical.json"));
        Assert.assertFalse(YkaUploadBundleBuilder.FAILED_REQUIRED_PATHS.contains("import-code.json"));
        YkaUploadManifest parsed = YkaUploadManifest.fromJson(bundle.manifest().toJson());
        Assert.assertEquals(YkaUploadManifest.ANALYSIS_STATUS_FAILED, parsed.analysisStatus);
        Assert.assertEquals(bundle.manifest().failureReason, parsed.failureReason);
    }

    @Test public void bundleReservesSixteenMibOutsideThePcap() throws Exception {
        File captureRoot = Files.createTempDirectory("yka-upload-capture-budget").toFile();
        YkaUploadBundleBuilder captureBuilder = new YkaUploadBundleBuilder(
                "session-capture-budget", 1L, new YkaPrivateUploadStore(captureRoot));
        for(String path : captureBuilder.requiredPaths()) {
            File source = write(captureRoot, path.replace('/', '_'), "raw:" + path);
            if("capture.pcapng".equals(path)) {
                try(RandomAccessFile sparse = new RandomAccessFile(source, "rw")) {
                    sparse.setLength(YkaUploadBundleBuilder.MAX_CAPTURE_INPUT_BYTES + 1L);
                }
            }
            captureBuilder.add(path, source);
        }
        try {
            captureBuilder.build();
            Assert.fail("expected PCAP budget failure");
        } catch(IOException expected) {
            Assert.assertTrue(expected.getMessage().contains("hard 112 MiB"));
        }

        File auxiliaryRoot = Files.createTempDirectory("yka-upload-aux-budget").toFile();
        YkaUploadBundleBuilder auxiliaryBuilder = new YkaUploadBundleBuilder(
                "session-aux-budget", 1L, new YkaPrivateUploadStore(auxiliaryRoot));
        for(String path : auxiliaryBuilder.requiredPaths()) {
            File source = write(auxiliaryRoot, path.replace('/', '_'), "raw:" + path);
            if("config/effective.json".equals(path)) {
                try(RandomAccessFile sparse = new RandomAccessFile(source, "rw")) {
                    sparse.setLength(YkaUploadBundleBuilder.MAX_AUXILIARY_INPUT_BYTES + 1L);
                }
            }
            auxiliaryBuilder.add(path, source);
        }
        try {
            auxiliaryBuilder.build();
            Assert.fail("expected auxiliary budget failure");
        } catch(IOException expected) {
            Assert.assertTrue(expected.getMessage().contains("hard 16 MiB"));
        }
    }

    @Test public void uploadUsesOneIdempotencyKeyAndFinalAckHash() throws Exception {
        File root = Files.createTempDirectory("yka-upload-client").toFile();
        YkaUploadBundle bundle = buildBundle(root, "session-c");
        RecordingTransport transport = new RecordingTransport(bundle.archiveSha256());
        YkaCollectorEndpoint primary = new YkaCollectorEndpoint("m5.ctymc.cn", 23406, false);
        YkaCollectorEndpoint fallback = new YkaCollectorEndpoint("by.ctymc.cn", 23406, true);
        String stableKey = "idem_session_c_12345678";
        YkaUploadClient client = new YkaUploadClient(transport, primary, fallback, stableKey);

        YkaUploadClient.Result result = client.upload(bundle);

        Assert.assertTrue(result.complete);
        Assert.assertEquals(YkaUploadClient.State.COMPLETE, client.state());
        Assert.assertEquals("YKA-0123456789ABCDEF01234567", result.caseCode);
        Assert.assertEquals("m5.ctymc.cn", result.endpoint.hostname());
        Assert.assertEquals(1, transport.initializations.size());
        Assert.assertTrue(transport.chunks.size() > 0);
        Assert.assertEquals(stableKey, transport.initializations.get(0).idempotencyKey);
        Assert.assertEquals(stableKey, transport.idempotencyKey);
        Assert.assertEquals(bundle.archiveSha256(), transport.finalizedArchiveSha256);
    }

    @Test public void protocolAcceptsOnlyBoundedUploadChunkSizes() {
        Assert.assertEquals(YkaUploadProtocol.MIN_CHUNK_SIZE_BYTES,
                new YkaUploadProtocol.InitializeResponse("UP-MIN",
                        YkaUploadProtocol.MIN_CHUNK_SIZE_BYTES, 1).chunkSizeBytes);
        Assert.assertEquals(YkaUploadProtocol.MAX_CHUNK_SIZE_BYTES,
                new YkaUploadProtocol.InitializeResponse("UP-MAX",
                        YkaUploadProtocol.MAX_CHUNK_SIZE_BYTES, 1).chunkSizeBytes);
        assertIllegalArgument(() -> new YkaUploadProtocol.InitializeResponse(
                "UP-ZERO", 0, 1));
        assertIllegalArgument(() -> new YkaUploadProtocol.InitializeResponse(
                "UP-SMALL", YkaUploadProtocol.MIN_CHUNK_SIZE_BYTES - 1, 1));
        assertIllegalArgument(() -> new YkaUploadProtocol.InitializeResponse(
                "UP-LARGE", YkaUploadProtocol.MAX_CHUNK_SIZE_BYTES + 1, 1));
        assertIllegalArgument(() -> new YkaUploadProtocol.ChunkRequest(
                "UP-1", 0, 0, new byte[0], "sha"));
        assertIllegalArgument(() -> new YkaUploadProtocol.ChunkRequest(
                "UP-1", 0, 0,
                new byte[YkaUploadProtocol.MAX_CHUNK_SIZE_BYTES + 1], "sha"));
        Assert.assertEquals(1, new YkaUploadProtocol.ChunkRequest(
                "UP-1", 0, 0, new byte[]{1}, "sha").bytes.length);
    }

    @Test public void malformedInitializeResponseFailsBeforeChunkAllocation() throws Exception {
        File root = Files.createTempDirectory("yka-upload-bad-chunk").toFile();
        YkaUploadBundle bundle = buildBundle(root, "session-bad-chunk");
        RecordingTransport transport = new RecordingTransport(bundle.archiveSha256());
        transport.malformedInitializeResponse = true;
        List<YkaCollectorEndpoint> committed = new ArrayList<>();
        boolean[] cleared = {false};
        YkaUploadClient.InitializationObserver observer =
                new YkaUploadClient.InitializationObserver() {
                    @Override public void onInitializeCommitted(YkaCollectorEndpoint endpoint) {
                        committed.add(endpoint);
                    }

                    @Override public void onNoEndpointCommitted() {
                        cleared[0] = true;
                    }
                };
        YkaUploadClient client = new YkaUploadClient(transport,
                new YkaCollectorEndpoint("m5.ctymc.cn", 23406, false), null,
                "idem_bad_chunk_12345678", null, observer);

        try {
            client.upload(bundle);
            Assert.fail("expected malformed initialize response failure");
        } catch (IOException expected) {
            Assert.assertTrue(expected.getMessage().contains("invalid initialize response"));
            Assert.assertTrue(expected.getCause() instanceof IllegalArgumentException);
        }
        Assert.assertEquals(YkaUploadClient.State.FAILED, client.state());
        Assert.assertTrue(transport.chunks.isEmpty());
        Assert.assertEquals(1, committed.size());
        Assert.assertEquals("m5.ctymc.cn", committed.get(0).hostname());
        Assert.assertFalse(cleared[0]);

        RecordingTransport boundTransport = new RecordingTransport(bundle.archiveSha256());
        boundTransport.malformedInitializeResponse = true;
        boolean[] boundCleared = {false};
        YkaCollectorEndpoint primary = new YkaCollectorEndpoint(
                "m5.ctymc.cn", 23406, false);
        YkaUploadClient.InitializationObserver boundObserver =
                new YkaUploadClient.InitializationObserver() {
                    @Override public void onInitializeCommitted(YkaCollectorEndpoint endpoint) { }

                    @Override public void onNoEndpointCommitted() {
                        boundCleared[0] = true;
                    }
                };
        try {
            new YkaUploadClient(boundTransport, primary, null,
                    "idem_bound_bad_chunk_12345678", primary, boundObserver)
                    .upload(bundle);
            Assert.fail("expected malformed bound initialize response failure");
        } catch (IOException expected) {
            Assert.assertTrue(expected.getMessage().contains("invalid initialize response"));
        }
        Assert.assertFalse(boundCleared[0]);

        RecordingTransport fallbackTransport = new RecordingTransport(bundle.archiveSha256());
        fallbackTransport.failPrimaryBeforeBody = true;
        fallbackTransport.malformedInitializeResponse = true;
        YkaCollectorEndpoint fallback = new YkaCollectorEndpoint(
                "by.ctymc.cn", 23406, true);
        List<YkaCollectorEndpoint> fallbackCommitted = new ArrayList<>();
        boolean[] fallbackCleared = {false};
        try {
            new YkaUploadClient(fallbackTransport, primary, fallback,
                    "idem_fallback_bad_chunk_12345678", null,
                    new YkaUploadClient.InitializationObserver() {
                        @Override public void onInitializeCommitted(
                                YkaCollectorEndpoint endpoint) {
                            fallbackCommitted.add(endpoint);
                        }

                        @Override public void onNoEndpointCommitted() {
                            fallbackCleared[0] = true;
                        }
                    }).upload(bundle);
            Assert.fail("expected malformed fallback initialize response failure");
        } catch(IOException expected) {
            Assert.assertTrue(expected.getMessage().contains("invalid initialize response"));
        }
        Assert.assertEquals(2, fallbackTransport.initializationEndpoints.size());
        Assert.assertEquals(1, fallbackCommitted.size());
        Assert.assertEquals("by.ctymc.cn", fallbackCommitted.get(0).hostname());
        Assert.assertFalse(fallbackCleared[0]);
    }

    @Test public void clientRejectsArchiveMutationBeforeFinalize() throws Exception {
        File root = Files.createTempDirectory("yka-upload-mutated-archive").toFile();
        YkaUploadBundle grown = buildBundle(root, "session-grown-archive");
        try (FileOutputStream output = new FileOutputStream(grown.archive(), true)) {
            output.write(1);
        }
        RecordingTransport beforeInit = new RecordingTransport(grown.archiveSha256());
        YkaUploadClient sizeClient = new YkaUploadClient(beforeInit,
                new YkaCollectorEndpoint("m5.ctymc.cn", 23406, false), null,
                "idem_grown_archive_12345678");
        try {
            sizeClient.upload(grown);
            Assert.fail("expected archive size mutation failure");
        } catch (IOException expected) {
            Assert.assertTrue(expected.getMessage().contains("size changed"));
        }
        Assert.assertTrue(beforeInit.initializations.isEmpty());
        Assert.assertEquals(YkaUploadClient.State.FAILED, sizeClient.state());

        File secondRoot = Files.createTempDirectory("yka-upload-mutated-hash").toFile();
        YkaUploadBundle changed = buildBundle(secondRoot, "session-changed-archive");
        try (RandomAccessFile file = new RandomAccessFile(changed.archive(), "rw")) {
            int first = file.read();
            Assert.assertTrue(first >= 0);
            file.seek(0);
            file.write(first ^ 0xff);
        }
        RecordingTransport beforeFinalize = new RecordingTransport(changed.archiveSha256());
        YkaUploadClient hashClient = new YkaUploadClient(beforeFinalize,
                new YkaCollectorEndpoint("m5.ctymc.cn", 23406, false), null,
                "idem_changed_hash_12345678");
        try {
            hashClient.upload(changed);
            Assert.fail("expected archive hash mutation failure");
        } catch (IOException expected) {
            Assert.assertTrue(expected.getMessage().contains("hash changed"));
        }
        Assert.assertFalse(beforeFinalize.chunks.isEmpty());
        Assert.assertNull(beforeFinalize.finalizedArchiveSha256);
        Assert.assertEquals(YkaUploadClient.State.FAILED, hashClient.state());

        YkaUploadBundle impossibleSize = new YkaUploadBundle(changed.archive(),
                changed.manifest(), changed.archiveSha256(),
                YkaUploadBundleBuilder.DEFAULT_MAX_ARCHIVE_BYTES + 1);
        RecordingTransport hardLimitTransport = new RecordingTransport(
                impossibleSize.archiveSha256());
        try {
            new YkaUploadClient(hardLimitTransport,
                    new YkaCollectorEndpoint("m5.ctymc.cn", 23406, false), null,
                    "idem_hard_limit_12345678").upload(impossibleSize);
            Assert.fail("expected hard archive limit failure");
        } catch (IOException expected) {
            Assert.assertTrue(expected.getMessage().contains("hard 128 MiB"));
        }
        Assert.assertTrue(hardLimitTransport.initializations.isEmpty());
    }

    @Test public void maximumChunkSizeKeepsOffsetsAndAllowsShortFinalChunk()
            throws Exception {
        File root = Files.createTempDirectory("yka-upload-max-chunk").toFile();
        YkaUploadBundle template = buildBundle(root, "session-max-chunk-template");
        File archive = new File(root, "max-chunk-payload.bin");
        byte[] bytes = new byte[YkaUploadProtocol.MAX_CHUNK_SIZE_BYTES + 17];
        for (int i = 0; i < bytes.length; i++) bytes[i] = (byte)(i * 31);
        try (FileOutputStream output = new FileOutputStream(archive)) {
            output.write(bytes);
        }
        YkaUploadBundle bundle = new YkaUploadBundle(archive, template.manifest(),
                YkaUploadBundleBuilder.sha256(archive), archive.length());
        RecordingTransport transport = new RecordingTransport(bundle.archiveSha256());
        transport.chunkSizeBytes = YkaUploadProtocol.MAX_CHUNK_SIZE_BYTES;

        YkaUploadClient.Result result = new YkaUploadClient(transport,
                new YkaCollectorEndpoint("m5.ctymc.cn", 23406, false), null,
                "idem_max_chunk_12345678").upload(bundle);

        Assert.assertTrue(result.complete);
        Assert.assertEquals(2, transport.chunks.size());
        Assert.assertEquals(YkaUploadProtocol.MAX_CHUNK_SIZE_BYTES,
                transport.chunks.get(0).bytes.length);
        Assert.assertEquals(0L, transport.chunks.get(0).offsetBytes);
        Assert.assertEquals(17, transport.chunks.get(1).bytes.length);
        Assert.assertEquals(YkaUploadProtocol.MAX_CHUNK_SIZE_BYTES,
                transport.chunks.get(1).offsetBytes);
    }

    @Test public void fallbackIsOnlyUsedBeforeUploadIdAndDailyLimitIsReported() throws Exception {
        File root = Files.createTempDirectory("yka-upload-fallback").toFile();
        YkaUploadBundle bundle = buildBundle(root, "session-d");
        YkaCollectorEndpoint primary = new YkaCollectorEndpoint("m5.ctymc.cn", 23406, false);
        YkaCollectorEndpoint fallback = new YkaCollectorEndpoint("by.ctymc.cn", 23406, true);

        RecordingTransport fallbackTransport = new RecordingTransport(bundle.archiveSha256());
        fallbackTransport.failPrimaryBeforeBody = true;
        YkaUploadClient.Result completed = new YkaUploadClient(fallbackTransport, primary, fallback,
                "idem_session_d_12345678").upload(bundle);
        Assert.assertTrue(completed.complete);
        Assert.assertEquals("by.ctymc.cn", completed.endpoint.hostname());
        Assert.assertEquals(2, fallbackTransport.initializationEndpoints.size());
        Assert.assertEquals(0, fallbackTransport.primaryChunkAttempts);

        RecordingTransport limitedTransport = new RecordingTransport(bundle.archiveSha256());
        limitedTransport.limitOnInitialize = true;
        YkaUploadClient limitedClient = new YkaUploadClient(limitedTransport, primary, fallback,
                "idem_session_limit_1234");
        YkaUploadClient.Result limited = limitedClient.upload(bundle);
        Assert.assertFalse(limited.complete);
        Assert.assertEquals(YkaUploadClient.State.RATE_LIMITED, limitedClient.state());
        Assert.assertEquals(99, limited.dailyLimit.retryAfterSeconds);
    }

    @Test public void completedInitializeReplayReturnsCommitAckWithoutResendingChunks() throws Exception {
        File root = Files.createTempDirectory("yka-upload-completed-replay").toFile();
        YkaUploadBundle bundle = buildBundle(root, "session-completed-replay");
        RecordingTransport transport = new RecordingTransport(bundle.archiveSha256());
        transport.initializeCompleted = true;
        YkaUploadClient.Result result = new YkaUploadClient(transport,
                new YkaCollectorEndpoint("m5.ctymc.cn", 23406, false), null,
                "idem_completed_replay_12345678").upload(bundle);
        Assert.assertTrue(result.complete);
        Assert.assertEquals("YKA-0123456789ABCDEF01234567", result.caseCode);
        Assert.assertTrue(transport.chunks.isEmpty());
        Assert.assertNull(transport.finalizedArchiveSha256);
    }

    @Test public void completedInitializeReplayWithDifferentArchiveHashIsRejected() throws Exception {
        File root = Files.createTempDirectory("yka-upload-mismatched-replay").toFile();
        YkaUploadBundle bundle = buildBundle(root, "session-mismatched-replay");
        RecordingTransport transport = new RecordingTransport(
                YkaUploadBundleBuilder.sha256("other archive".getBytes(StandardCharsets.UTF_8)));
        transport.initializeCompleted = true;
        YkaUploadClient client = new YkaUploadClient(transport,
                new YkaCollectorEndpoint("m5.ctymc.cn", 23406, false), null,
                "idem_mismatched_replay_12345678");
        try {
            client.upload(bundle);
            Assert.fail("expected mismatched replay acknowledgement to fail");
        } catch(IOException expected) {
            Assert.assertEquals("collector ACK archive hash mismatch", expected.getMessage());
        }
        Assert.assertEquals(YkaUploadClient.State.FAILED, client.state());
        Assert.assertTrue(transport.chunks.isEmpty());
    }

    @Test public void ambiguousInitializeFailureNeverSwitchesCollector() throws Exception {
        File root = Files.createTempDirectory("yka-upload-ambiguous").toFile();
        YkaUploadBundle bundle = buildBundle(root, "session-ambiguous");
        RecordingTransport transport = new RecordingTransport(bundle.archiveSha256());
        transport.failPrimaryAmbiguously = true;
        YkaCollectorEndpoint primary = new YkaCollectorEndpoint("m5.ctymc.cn", 23406, false);
        YkaCollectorEndpoint fallback = new YkaCollectorEndpoint("by.ctymc.cn", 23406, true);

        try {
            new YkaUploadClient(transport, primary, fallback,
                    "idem_ambiguous_12345678").upload(bundle);
            Assert.fail("expected ambiguous initialization failure");
        } catch(IOException expected) {
            Assert.assertEquals("response lost", expected.getMessage());
        }
        Assert.assertEquals(1, transport.initializationEndpoints.size());
        Assert.assertEquals("m5.ctymc.cn", transport.initializationEndpoints.get(0).hostname());
    }

    @Test public void retryReusesStableKeyAndBoundCollector() throws Exception {
        File root = Files.createTempDirectory("yka-upload-retry").toFile();
        YkaUploadBundle bundle = buildBundle(root, "session-retry");
        YkaCollectorEndpoint primary = new YkaCollectorEndpoint("m5.ctymc.cn", 23406, false);
        YkaCollectorEndpoint fallback = new YkaCollectorEndpoint("by.ctymc.cn", 23406, true);
        String stableKey = "idem_stable_retry_12345678";
        List<YkaCollectorEndpoint> attempted = new ArrayList<>();

        RecordingTransport first = new RecordingTransport(bundle.archiveSha256());
        first.failPrimaryAmbiguously = true;
        try {
            new YkaUploadClient(first, primary, fallback, stableKey, null, attempted::add)
                    .upload(bundle);
            Assert.fail("expected first attempt to fail");
        } catch(IOException expected) { }

        RecordingTransport second = new RecordingTransport(bundle.archiveSha256());
        YkaUploadClient.Result result = new YkaUploadClient(second, primary, fallback,
                stableKey, attempted.get(0), attempted::add).upload(bundle);
        Assert.assertTrue(result.complete);
        Assert.assertEquals(stableKey, first.initializations.get(0).idempotencyKey);
        Assert.assertEquals(stableKey, second.initializations.get(0).idempotencyKey);
        Assert.assertEquals(2, attempted.size());
        Assert.assertEquals("m5.ctymc.cn", attempted.get(1).hostname());
        Assert.assertEquals(1, second.initializationEndpoints.size());
    }

    @Test public void twoPreBodyFailuresLeaveNextRetryUnbound() throws Exception {
        File root = Files.createTempDirectory("yka-upload-two-offline").toFile();
        YkaUploadBundle bundle = buildBundle(root, "session-two-offline");
        YkaCollectorEndpoint primary = new YkaCollectorEndpoint("m5.ctymc.cn", 23406, false);
        YkaCollectorEndpoint fallback = new YkaCollectorEndpoint("by.ctymc.cn", 23406, true);
        List<YkaCollectorEndpoint> committed = new ArrayList<>();
        boolean[] cleared = {false};
        YkaUploadClient.InitializationObserver observer =
                new YkaUploadClient.InitializationObserver() {
                    @Override public void onInitializeCommitted(YkaCollectorEndpoint endpoint) {
                        committed.add(endpoint);
                    }

                    @Override public void onNoEndpointCommitted() {
                        cleared[0] = true;
                    }
                };

        RecordingTransport offline = new RecordingTransport(bundle.archiveSha256());
        offline.failEveryEndpointBeforeBody = true;
        try {
            new YkaUploadClient(offline, primary, fallback,
                    "idem_two_offline_12345678", null, observer).upload(bundle);
            Assert.fail("expected both collectors to be unavailable");
        } catch(YkaUploadEndpointUnavailableException expected) { }
        Assert.assertEquals(2, offline.initializationEndpoints.size());
        Assert.assertTrue(committed.isEmpty());
        Assert.assertTrue(cleared[0]);

        RecordingTransport recovered = new RecordingTransport(bundle.archiveSha256());
        YkaUploadClient.Result result = new YkaUploadClient(recovered, primary, fallback,
                "idem_two_offline_12345678", null, observer).upload(bundle);
        Assert.assertTrue(result.complete);
        Assert.assertEquals("m5.ctymc.cn", recovered.initializationEndpoints.get(0).hostname());
        Assert.assertEquals("m5.ctymc.cn", committed.get(0).hostname());
    }

    @Test public void previouslyCommittedCollectorNeverSwitchesOnOutage() throws Exception {
        File root = Files.createTempDirectory("yka-upload-bound-offline").toFile();
        YkaUploadBundle bundle = buildBundle(root, "session-bound-offline");
        YkaCollectorEndpoint primary = new YkaCollectorEndpoint("m5.ctymc.cn", 23406, false);
        YkaCollectorEndpoint fallback = new YkaCollectorEndpoint("by.ctymc.cn", 23406, true);
        boolean[] cleared = {false};
        YkaUploadClient.InitializationObserver observer =
                new YkaUploadClient.InitializationObserver() {
                    @Override public void onInitializeCommitted(YkaCollectorEndpoint endpoint) { }
                    @Override public void onNoEndpointCommitted() { cleared[0] = true; }
                };
        RecordingTransport offline = new RecordingTransport(bundle.archiveSha256());
        offline.failEveryEndpointBeforeBody = true;

        try {
            new YkaUploadClient(offline, primary, fallback,
                    "idem_bound_offline_12345678", fallback, observer).upload(bundle);
            Assert.fail("expected committed collector outage");
        } catch(YkaUploadEndpointUnavailableException expected) { }
        Assert.assertEquals(1, offline.initializationEndpoints.size());
        Assert.assertEquals("by.ctymc.cn", offline.initializationEndpoints.get(0).hostname());
        Assert.assertFalse(cleared[0]);
    }

    @Test public void pendingStateRetainsBundleKeyEndpointAndFailureForRetry() throws Exception {
        File root = Files.createTempDirectory("yka-upload-pending").toFile();
        YkaUploadBundle bundle = buildBundle(root, "session-pending");
        YkaCollectorEndpoint official = officialEndpoint();
        YkaPendingUploadState state = YkaPendingUploadState.prepare(root, bundle, official,
                null, "session-pending");
        String stableKey = state.idempotencyKey();
        state.markUploading();
        state.markEndpointCommitted(official);
        state.markFailed(new IOException("offline"));

        YkaPendingUploadState restored = YkaPendingUploadState.load(root);
        Assert.assertEquals(stableKey, restored.idempotencyKey());
        Assert.assertEquals(1, restored.attemptCount());
        Assert.assertEquals("diag.yslzm.nyarot.com", restored.boundEndpoint().hostname());
        Assert.assertEquals(443, restored.boundEndpoint().port());
        Assert.assertFalse(restored.boundEndpoint().isFallback());
        Assert.assertEquals(bundle.archiveSha256(), restored.bundle().archiveSha256());
        Assert.assertTrue(restored.usesCurrentDisclosure());
        Assert.assertTrue(new File(root, YkaPendingUploadState.FILE_NAME).isFile());
        restored.clearBoundEndpoint();
        Assert.assertNull(YkaPendingUploadState.load(root).boundEndpoint());

        File stateFile = new File(root, YkaPendingUploadState.FILE_NAME);
        com.google.gson.JsonObject legacy = com.google.gson.JsonParser.parseString(
                new String(Files.readAllBytes(stateFile.toPath()), StandardCharsets.UTF_8))
                .getAsJsonObject();
        legacy.remove("upload_disclosure_version");
        Files.write(stateFile.toPath(), legacy.toString().getBytes(StandardCharsets.UTF_8));
        Assert.assertFalse(YkaPendingUploadState.load(root).usesCurrentDisclosure());
    }

    @Test public void rateLimitDefersRetryUntilRetryWindow() throws Exception {
        File root = Files.createTempDirectory("yka-upload-retry-after").toFile();
        YkaUploadBundle bundle = buildBundle(root, "session-retry-after");
        YkaPendingUploadState state = YkaPendingUploadState.prepare(root, bundle,
                officialEndpoint(), null,
                "session-retry-after");
        state.markRateLimited(new YkaUploadProtocol.DailyLimit(3600, 0));
        long now = System.currentTimeMillis();
        Assert.assertFalse(state.retryAllowed(now));
        Assert.assertTrue(state.retryAllowed(now + 2L * 60L * 60L * 1000L));
    }

    @Test public void permanentRejectionRetainsBundleAndStopsRetries() throws Exception {
        File root = Files.createTempDirectory("yka-upload-permanent-rejection").toFile();
        YkaUploadBundle bundle = buildBundle(root, "session-permanent-rejection");
        YkaPendingUploadState state = YkaPendingUploadState.prepare(root, bundle,
                officialEndpoint(), null,
                "session-permanent-rejection");
        state.markUploading();
        state.markFailed(new YkaUploadHttpException(422, "archive rejected"));

        YkaPendingUploadState restored = YkaPendingUploadState.load(root);
        Assert.assertEquals(1, restored.attemptCount());
        Assert.assertEquals(bundle.archiveSha256(), restored.bundle().archiveSha256());
        Assert.assertFalse(restored.isRetryable());
        Assert.assertFalse(restored.retryAllowed(Long.MAX_VALUE));
    }

    @Test public void transientFailuresBackOffAndStopAfterFiveAttempts() throws Exception {
        File root = Files.createTempDirectory("yka-upload-transient-failures").toFile();
        String id = "session-transient-failures";
        YkaPendingUploadState state = YkaPendingUploadState.prepare(root, buildBundle(root, id),
                officialEndpoint(), null, id);
        int[] recoverableStatuses = {409, 503, 408, 404, 507};
        for(int httpStatus : recoverableStatuses) {
            Assert.assertTrue(state.retryAllowed(Long.MAX_VALUE));
            state.markUploading();
            state.markFailed(new YkaUploadHttpException(httpStatus, "temporarily unavailable"));
            state = YkaPendingUploadState.load(root);
            Assert.assertFalse(state.retryAllowed(System.currentTimeMillis()));
        }
        Assert.assertEquals(5, state.attemptCount());
        Assert.assertFalse(state.retryAllowed(Long.MAX_VALUE));
    }

    private static YkaCollectorEndpoint officialEndpoint() {
        return new YkaCollectorEndpoint(Prefs.YKA_REMOTE_COLLECTOR_HOST,
                Prefs.YKA_REMOTE_COLLECTOR_PORT, false);
    }

    @Test public void customCollectorWithoutFallbackNeverSwitchesServer() throws Exception {
        File root = Files.createTempDirectory("yka-upload-no-fallback").toFile();
        YkaUploadBundle bundle = buildBundle(root, "session-no-fallback");
        YkaCollectorEndpoint primary = new YkaCollectorEndpoint(
                "collector.example.com", 24443, false);
        RecordingTransport offline = new RecordingTransport(bundle.archiveSha256());
        offline.failEveryEndpointBeforeBody = true;
        boolean[] cleared = {false};
        YkaUploadClient.InitializationObserver observer =
                new YkaUploadClient.InitializationObserver() {
                    @Override public void onInitializeCommitted(YkaCollectorEndpoint endpoint) { }
                    @Override public void onNoEndpointCommitted() { cleared[0] = true; }
                };

        try {
            new YkaUploadClient(offline, primary, null,
                    "idem_no_fallback_12345678", null, observer).upload(bundle);
            Assert.fail("expected custom collector outage");
        } catch(YkaUploadEndpointUnavailableException expected) { }
        Assert.assertEquals(1, offline.initializationEndpoints.size());
        Assert.assertEquals("collector.example.com",
                offline.initializationEndpoints.get(0).hostname());
        Assert.assertTrue(cleared[0]);

        YkaPendingUploadState state = YkaPendingUploadState.prepare(root, bundle, primary,
                null, "session-no-fallback");
        Assert.assertNull(YkaPendingUploadState.load(root).fallback());
        Assert.assertEquals("session-no-fallback", state.diagnosticSessionId());
    }

    @Test public void supportedAbisAreAJsonArray() {
        com.google.gson.JsonArray value = YkaUploadSession.supportedAbisJson(
                new String[] {"arm64-v8a", "armeabi-v7a"});
        Assert.assertEquals(2, value.size());
        Assert.assertEquals("arm64-v8a", value.get(0).getAsString());
        Assert.assertTrue(value.isJsonArray());
    }

    @Test public void onlyExplicitConnectDnsOrTlsFailuresAreFallbackEligible() {
        Assert.assertTrue(HttpsYkaUploadTransport.isExplicitEndpointFailure(
                new UnknownHostException("dns")));
        Assert.assertTrue(HttpsYkaUploadTransport.isExplicitEndpointFailure(
                new IOException("wrapped", new ConnectException("connect"))));
        Assert.assertFalse(HttpsYkaUploadTransport.isExplicitEndpointFailure(
                new IOException("response lost")));
    }

    private static YkaUploadBundle buildBundle(File root, String session) throws Exception {
        YkaUploadBundleBuilder builder = new YkaUploadBundleBuilder(session, 123456789L,
                new YkaPrivateUploadStore(root));
        for (String path : YkaUploadBundleBuilder.REQUIRED_PATHS)
            builder.add(path, write(root, path.replace('/', '_'), "raw:" + path));
        return builder.build();
    }

    private static File write(File root, String name, String value) throws IOException {
        File file = new File(root, name + ".source");
        File parent = file.getParentFile();
        if (!parent.isDirectory() && !parent.mkdirs()) throw new IOException("could not create source parent");
        try (FileOutputStream output = new FileOutputStream(file)) { output.write(value.getBytes(StandardCharsets.UTF_8)); }
        return file;
    }

    private static byte[] readZip(ZipFile zip, String path) throws IOException {
        ZipEntry entry = zip.getEntry(path);
        Assert.assertNotNull(entry);
        try (InputStream input = zip.getInputStream(entry);
             ByteArrayOutputStream output = new ByteArrayOutputStream()) {
            byte[] buffer = new byte[4096];
            for (int read; (read = input.read(buffer)) >= 0;)
                output.write(buffer, 0, read);
            return output.toByteArray();
        }
    }

    private static void assertIllegalArgument(ThrowingRunnable task) {
        try { task.run(); Assert.fail("expected IllegalArgumentException"); }
        catch (IllegalArgumentException expected) { }
        catch (Exception other) { throw new AssertionError(other); }
    }

    private interface ThrowingRunnable { void run() throws Exception; }

    private static final class RecordingTransport implements YkaUploadTransport {
        final String archiveSha256;
        final List<YkaUploadProtocol.InitializeRequest> initializations = new ArrayList<>();
        final List<YkaCollectorEndpoint> initializationEndpoints = new ArrayList<>();
        final List<YkaUploadProtocol.ChunkRequest> chunks = new ArrayList<>();
        boolean failPrimaryBeforeBody;
        boolean failEveryEndpointBeforeBody;
        boolean failPrimaryAmbiguously;
        boolean malformedInitializeResponse;
        boolean limitOnInitialize;
        boolean initializeCompleted;
        int chunkSizeBytes = YkaUploadProtocol.MIN_CHUNK_SIZE_BYTES;
        int primaryChunkAttempts;
        String idempotencyKey;
        String finalizedArchiveSha256;

        RecordingTransport(String archiveSha256) { this.archiveSha256 = archiveSha256; }

        @Override public YkaUploadProtocol.InitializeResponse initialize(YkaCollectorEndpoint endpoint,
                                                                           YkaUploadProtocol.InitializeRequest request) throws IOException {
            initializations.add(request);
            initializationEndpoints.add(endpoint);
            if (limitOnInitialize) throw new YkaUploadRateLimitException(new YkaUploadProtocol.DailyLimit(99, 0));
            if (failEveryEndpointBeforeBody)
                throw new YkaUploadEndpointUnavailableException("collector unavailable",
                        new ConnectException("connect failed"));
            if (failPrimaryBeforeBody && !endpoint.isFallback())
                throw new YkaUploadEndpointUnavailableException("primary unavailable",
                        new ConnectException("connect failed"));
            if (failPrimaryAmbiguously && !endpoint.isFallback())
                throw new IOException("response lost");
            if (malformedInitializeResponse)
                throw new IllegalArgumentException("upload chunk size 0 is unsafe");
            idempotencyKey = request.idempotencyKey;
            if(initializeCompleted) {
                return new YkaUploadProtocol.InitializeResponse("UP-1", chunkSizeBytes, 3, true,
                        new YkaUploadProtocol.FinalizeResponse(
                                "YKA-0123456789ABCDEF01234567", archiveSha256, 123L));
            }
            return new YkaUploadProtocol.InitializeResponse("UP-1", chunkSizeBytes, 3);
        }

        @Override public void uploadChunk(YkaCollectorEndpoint endpoint, YkaUploadProtocol.ChunkRequest request) {
            if (!endpoint.isFallback()) primaryChunkAttempts++;
            chunks.add(request);
            Assert.assertEquals(YkaUploadBundleBuilder.sha256(request.bytes), request.sha256);
        }

        @Override public YkaUploadProtocol.FinalizeResponse finalizeUpload(YkaCollectorEndpoint endpoint,
                                                                             YkaUploadProtocol.FinalizeRequest request) {
            finalizedArchiveSha256 = request.archiveSha256;
            return new YkaUploadProtocol.FinalizeResponse(
                    "YKA-0123456789ABCDEF01234567", archiveSha256, 123L);
        }
    }
}
