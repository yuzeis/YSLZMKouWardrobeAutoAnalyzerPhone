package com.emanuelef.remote_capture.yka.upload;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Random;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

public class YkaUploadResumeTest {
    private static final int CHUNK = 16 * 1024;
    private static final YkaCollectorEndpoint PRIMARY =
            new YkaCollectorEndpoint("collector.example.test", 443, false);
    private static final YkaCollectorEndpoint FALLBACK =
            new YkaCollectorEndpoint("backup.example.test", 443, true);
    private static final String CASE = "YKA-12345678901234567890ABCD";

    @Rule public final TemporaryFolder temporary = new TemporaryFolder();

    @Test public void resumesAfterFiveShortPartsAndReportsOnlyAcknowledgedBytes()
            throws Exception {
        int archiveSize = 7 * CHUNK + 19;
        int durable = 5 * CHUNK - 17;
        YkaUploadBundle bundle = bundle(archiveSize);
        byte[] original = Files.readAllBytes(bundle.archive().toPath());
        RecordingTransport transport = new RecordingTransport(bundle,
                new YkaUploadProtocol.InitializeResponse("UP-1", CHUNK, 2, durable, 5));
        YkaUploadClient client = client(transport);
        assertTrue(client.upload(bundle).complete);

        assertEquals(3, transport.chunks.size());
        for(int i = 0; i < 3; i++) {
            YkaUploadProtocol.ChunkRequest chunk = transport.chunks.get(i);
            int start = durable + i * CHUNK;
            int end = Math.min(start + CHUNK, archiveSize);
            assertEquals(5 + i, chunk.partIndex);
            assertEquals(start, chunk.offsetBytes);
            assertArrayEquals(Arrays.copyOfRange(original, start, end), chunk.bytes);
            assertEquals(YkaUploadBundleBuilder.sha256(chunk.bytes), chunk.sha256);
        }
        assertEquals(List.of("init", "progress:" + durable, "put:5", "progress:" + (durable + CHUNK),
                "put:6", "progress:" + (durable + 2 * CHUNK), "put:7", "progress:" + archiveSize,
                "finalizing", "finalize"), transport.events);
    }

    @Test public void finalizeOnlyWhenAllBytesAreAlreadyDurable() throws Exception {
        YkaUploadBundle bundle = bundle(CHUNK + 21);
        RecordingTransport transport = new RecordingTransport(bundle,
                new YkaUploadProtocol.InitializeResponse("UP-1", CHUNK, 2, bundle.sizeBytes(), 5));
        assertTrue(client(transport).upload(bundle).complete);
        assertTrue(transport.chunks.isEmpty());
        assertEquals(List.of("init", "progress:" + bundle.sizeBytes(), "finalizing", "finalize"),
                transport.events);
    }

    @Test public void legacyInitializeStartsAtPartAndOffsetZero() throws Exception {
        YkaUploadBundle bundle = bundle(CHUNK + 21);
        RecordingTransport transport = new RecordingTransport(bundle,
                new YkaUploadProtocol.InitializeResponse("UP-1", CHUNK, 2));
        assertTrue(client(transport).upload(bundle).complete);
        assertEquals(0, transport.chunks.get(0).partIndex);
        assertEquals(0, transport.chunks.get(0).offsetBytes);
        assertEquals(List.of("init", "progress:0", "put:0", "progress:" + CHUNK, "put:1",
                "progress:" + bundle.sizeBytes(), "finalizing", "finalize"), transport.events);
    }

    @Test public void rejectsImpossiblePositionsBeforeUploadingOrFallingBack() throws Exception {
        YkaUploadBundle bundle = bundle(CHUNK);
        assertThrows(IllegalArgumentException.class,
                () -> new YkaUploadProtocol.InitializeResponse("UP-1", CHUNK, 2, 0, 1));
        assertThrows(IllegalArgumentException.class,
                () -> new YkaUploadProtocol.InitializeResponse("UP-1", CHUNK, 2, 2, 3));
        assertThrows(IllegalArgumentException.class,
                () -> new YkaUploadProtocol.InitializeResponse("UP-1", CHUNK, 2,
                        YkaUploadProtocol.MAX_CHUNK_SIZE_BYTES + 1L, 1));
        RecordingTransport transport = new RecordingTransport(bundle,
                new YkaUploadProtocol.InitializeResponse("UP-1", CHUNK, 2, bundle.sizeBytes() + 1, 2));
        YkaUploadClient client = client(transport);
        assertThrows(IOException.class, () -> client.upload(bundle));
        assertEquals(YkaUploadClient.State.FAILED, client.state());
        assertEquals(List.of("init"), transport.events);
    }

    @Test public void verifiesDurablePrefixBeforeAcceptingFinalizeOrACompletedReplay()
            throws Exception {
        YkaUploadBundle bundle = bundle(CHUNK + 21);
        byte[] changed = Files.readAllBytes(bundle.archive().toPath());
        changed[0] ^= 1;
        Files.write(bundle.archive().toPath(), changed);
        YkaUploadProtocol.InitializeResponse[] responses = {
                new YkaUploadProtocol.InitializeResponse("UP-1", CHUNK, 2, bundle.sizeBytes(), 5),
                new YkaUploadProtocol.InitializeResponse("UP-1", CHUNK, 2, true,
                        new YkaUploadProtocol.FinalizeResponse(CASE, bundle.archiveSha256(), 0))
        };
        for(YkaUploadProtocol.InitializeResponse response : responses) {
            RecordingTransport transport = new RecordingTransport(bundle, response);
            YkaUploadClient client = client(transport);
            IOException failure = assertThrows(IOException.class, () -> client.upload(bundle));
            assertTrue(failure.getMessage().contains("hash changed"));
            assertEquals(YkaUploadClient.State.FAILED, client.state());
            assertEquals(List.of("init", "progress:" + bundle.sizeBytes()), transport.events);
        }
    }

    @Test public void requiresMatchingAckOnCompletedAndFinalizePaths() throws Exception {
        YkaUploadBundle bundle = bundle(CHUNK + 21);
        YkaUploadProtocol.FinalizeResponse wrongAck = new YkaUploadProtocol.FinalizeResponse(
                CASE, "0".repeat(64), 0);
        RecordingTransport replay = new RecordingTransport(bundle,
                new YkaUploadProtocol.InitializeResponse("UP-1", CHUNK, 2, true,
                        wrongAck, bundle.sizeBytes(), 5));
        IOException badReplay = assertThrows(IOException.class, () -> client(replay).upload(bundle));
        assertTrue(badReplay.getMessage().contains("ACK archive hash mismatch"));
        assertEquals(List.of("init"), replay.events);

        RecordingTransport finalize = new RecordingTransport(bundle,
                new YkaUploadProtocol.InitializeResponse("UP-1", CHUNK, 2, bundle.sizeBytes(), 5));
        finalize.ack = wrongAck;
        IOException badFinalize = assertThrows(IOException.class, () -> client(finalize).upload(bundle));
        assertTrue(badFinalize.getMessage().contains("ACK archive hash mismatch"));
        assertEquals(List.of("init", "progress:" + bundle.sizeBytes(), "finalizing", "finalize"),
                finalize.events);
    }

    @Test public void uploadChunkFailureDoesNotAdvanceConfirmedProgress() throws Exception {
        YkaUploadBundle bundle = bundle(CHUNK + 1);
        RecordingTransport transport = new RecordingTransport(bundle,
                new YkaUploadProtocol.InitializeResponse("UP-1", CHUNK, 2, 4, 2));
        transport.failPart = 2;
        assertThrows(IOException.class, () -> client(transport).upload(bundle));
        assertEquals(List.of("init", "progress:4", "put:2"), transport.events);
    }

    private YkaUploadBundle bundle(int size) throws IOException {
        byte[] bytes = new byte[size];
        new Random(14049).nextBytes(bytes);
        File archive = temporary.newFile();
        Files.write(archive.toPath(), bytes);
        return new YkaUploadBundle(archive, new YkaUploadManifest("resume-session", 1234L, List.of()),
                YkaUploadBundleBuilder.sha256(bytes));
    }

    private static YkaUploadClient client(RecordingTransport transport) {
        return new YkaUploadClient(transport, PRIMARY, FALLBACK, "resume-request", null,
                new YkaUploadClient.InitializationObserver() {
                    @Override public void onInitializeCommitted(YkaCollectorEndpoint endpoint) {}
                    @Override public void onUploadProgress(long confirmedBytes, long totalBytes, int nextPart) {
                        assertEquals(transport.bundle.sizeBytes(), totalBytes);
                        assertEquals(transport.response.nextPart + transport.chunks.size(), nextPart);
                        transport.events.add("progress:" + confirmedBytes);
                    }
                    @Override public void onFinalizing() {
                        transport.events.add("finalizing");
                    }
                });
    }

    private static final class RecordingTransport implements YkaUploadTransport {
        final YkaUploadBundle bundle;
        final YkaUploadProtocol.InitializeResponse response;
        final List<String> events = new ArrayList<>();
        final List<YkaUploadProtocol.ChunkRequest> chunks = new ArrayList<>();
        YkaUploadProtocol.FinalizeResponse ack;
        int failPart = -1;

        RecordingTransport(YkaUploadBundle bundle, YkaUploadProtocol.InitializeResponse response) {
            this.bundle = bundle;
            this.response = response;
            ack = new YkaUploadProtocol.FinalizeResponse(CASE, bundle.archiveSha256(), 0);
        }

        @Override public YkaUploadProtocol.InitializeResponse initialize(YkaCollectorEndpoint endpoint,
                YkaUploadProtocol.InitializeRequest request) {
            assertEquals(PRIMARY, endpoint);
            events.add("init");
            return response;
        }

        @Override public void uploadChunk(YkaCollectorEndpoint endpoint,
                YkaUploadProtocol.ChunkRequest request) throws IOException {
            assertEquals(PRIMARY, endpoint);
            events.add("put:" + request.partIndex);
            if(request.partIndex == failPart) throw new IOException("chunk not acknowledged");
            chunks.add(request);
        }

        @Override public YkaUploadProtocol.FinalizeResponse finalizeUpload(YkaCollectorEndpoint endpoint,
                YkaUploadProtocol.FinalizeRequest request) {
            assertEquals(PRIMARY, endpoint);
            events.add("finalize");
            return ack;
        }
    }
}
