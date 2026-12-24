package com.emanuelef.remote_capture.yka.pipeline;

import com.emanuelef.remote_capture.yka.HistoricalCaptureGolden;
import com.emanuelef.remote_capture.yka.export.YkaCompactCodec;
import com.emanuelef.remote_capture.yka.export.YkaExportCodec;
import com.emanuelef.remote_capture.yka.capture.YkaAutoCaptureProcessor;
import com.emanuelef.remote_capture.yka.importer.YkaWechatImport;
import com.emanuelef.remote_capture.yka.pcap.PcapNgReader;
import com.emanuelef.remote_capture.yka.pcap.YkaPcapNgPortFilter;
import com.emanuelef.remote_capture.yka.pcap.YkaTcpFlow;
import com.emanuelef.remote_capture.yka.pcap.YkaTcpReassembler;
import com.emanuelef.remote_capture.yka.profile.YkaCompatibilityProfile;
import com.emanuelef.remote_capture.yka.protocol.YkaProtocol;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonPrimitive;

import org.junit.Assert;
import org.junit.Test;

import java.io.ByteArrayOutputStream;
import java.lang.reflect.Field;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Collections;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.locks.ReentrantLock;

public class YkaCaptureAnalyzerTest {
    @Test public void logicalCaptureHashIgnoresReusableBufferTail() {
        Assert.assertEquals(
                YkaCaptureAnalyzer.captureSha256(new byte[]{1, 2}),
                YkaCaptureAnalyzer.captureSha256(
                        new byte[]{1, 2, 99, 100}, 2));
    }

    @Test public void invalidPrecomputedHashReturnsAuditableFailure() {
        byte[] invalidCapture = new byte[]{1, 2, 3};
        JsonObject report = YkaCaptureAnalyzer.analyze(invalidCapture,
                null, null, null, "not-a-sha256");

        Assert.assertEquals("instrumentation_unreadable",
                string(report, "analysis_status"));
        Assert.assertEquals(YkaCaptureAnalyzer.captureSha256(invalidCapture),
                report.getAsJsonObject("capture").get("sha256").getAsString());
        Assert.assertFalse(report.get("export_allowed").getAsBoolean());
    }

    @Test public void emptyPcapAndNon9227AreNotTriggered() {
        JsonObject empty = YkaCaptureAnalyzer.analyze(pcap());
        Assert.assertEquals("not_triggered", string(empty, "analysis_status"));
        Assert.assertFalse(empty.get("export_allowed").getAsBoolean());
        Assert.assertEquals(0, empty.getAsJsonObject("capture")
                .get("port_9227_flow_count").getAsInt());

        JsonObject unrelated = YkaCaptureAnalyzer.analyze(pcap(tcp(true, 1,
                0x18, 9000, new byte[]{1, 2, 3})));
        Assert.assertEquals("not_triggered", string(unrelated, "analysis_status"));
        Assert.assertFalse(unrelated.get("export_allowed").getAsBoolean());
    }

    @Test public void firstFrameProbeRejectsHandshakeAndIncompletePayload() {
        YkaCompatibilityProfile profile = YkaCompatibilityProfile.builtIn();
        byte[] handshakeOnly = pcap(
                tcp(true, 100, 0x02, 9227, new byte[0]),
                tcp(false, 200, 0x12, 9227, new byte[0]),
                tcp(true, 101, 0x10, 9227, new byte[0]));
        byte[] incompleteFrame = gameCaptureRaw(new byte[]{1}, new byte[0]);

        Assert.assertFalse(YkaCaptureAnalyzer.hasRecognizedYkaFrame(
                handshakeOnly, handshakeOnly.length, profile));
        Assert.assertFalse(YkaCaptureAnalyzer.hasRecognizedYkaFrame(
                incompleteFrame, incompleteFrame.length, profile));
    }

    @Test public void preparedCaptureReusesDecodedStreamsAcrossAnalyses() throws Exception {
        YkaCompatibilityProfile profile = YkaCompatibilityProfile.builtIn();
        byte[] capture = gameCaptureRaw(frame(1, new byte[0]), frame(3,
                concat(compact("100000000000001$fixture@1".length()),
                        "100000000000001$fixture@1".getBytes(StandardCharsets.US_ASCII))));
        YkaCaptureAnalyzer.PreparedCapture prepared = YkaCaptureAnalyzer.prepare(
                capture, capture.length, profile.servicePorts);
        YkaCaptureAnalyzer.analyze(prepared, null, null, null);
        int afterFirst = prepared.decodeCacheSize();
        YkaCaptureAnalyzer.analyze(prepared, null, null, null);
        Assert.assertEquals(afterFirst, prepared.decodeCacheSize());
        Assert.assertEquals(1, afterFirst);
        Assert.assertTrue(prepared.decodeCacheHits() > 0);
    }

    @Test public void preparedCaptureReusesBusinessBaseWithoutCrossCandidateMutation()
            throws Exception {
        YkaCompatibilityProfile profile = YkaCompatibilityProfile.builtIn();
        byte[] capture = gameCaptureRaw(frame(1, new byte[0]), frame(3,
                concat(compact("100000000000001$fixture@1".length()),
                        "100000000000001$fixture@1".getBytes(StandardCharsets.US_ASCII))));
        YkaCaptureAnalyzer.PreparedCapture prepared = YkaCaptureAnalyzer.prepare(
                capture, capture.length, profile.servicePorts);
        JsonObject first = YkaCaptureAnalyzer.analyze(prepared, null, null, null);
        JsonObject second = YkaCaptureAnalyzer.analyze(prepared, null, null, null);
        JsonObject captureStats = first.getAsJsonObject("capture");
        Assert.assertTrue(captureStats.has("business_cache_entries"));
        Assert.assertTrue(captureStats.has("business_cache_hits"));
        Assert.assertTrue(captureStats.has("business_cache_builds"));
        Assert.assertTrue(captureStats.has("protobuf_cache_retained_bytes"));
        Assert.assertEquals(1, prepared.businessCacheBuilds());
        Assert.assertTrue(prepared.businessCacheHits() > 0);
        first.addProperty("candidate_only", true);
        first.getAsJsonObject("wardrobe_presence").addProperty("candidate_count", 1);
        Assert.assertFalse(second.has("candidate_only"));
        Assert.assertFalse(second.getAsJsonObject("wardrobe_presence")
                .has("candidate_count"));
    }

    @Test public void businessCacheKeyIncludesFrameOffsetAndTransport() throws Exception {
        YkaCompatibilityProfile profile = YkaCompatibilityProfile.builtIn();
        byte[] capture = gameCaptureRaw(frame(1, new byte[0]), new byte[0]);
        YkaCaptureAnalyzer.PreparedCapture prepared = YkaCaptureAnalyzer.prepare(
                capture, capture.length, profile.servicePorts);
        YkaProtocol.CompactFrame first = YkaProtocol.normalizedFrame(
                10, 576, new byte[0], "direct");
        YkaProtocol.CompactFrame second = YkaProtocol.normalizedFrame(
                11, 576, new byte[0], "direct");
        prepared.businessReport(Collections.singletonList(first), Collections.emptyList());
        prepared.businessReport(Collections.singletonList(second), Collections.emptyList());
        Assert.assertEquals(2, prepared.businessCacheBuilds());
        Assert.assertEquals(2, prepared.businessCacheSize());
        Assert.assertNotEquals(YkaCaptureAnalyzer.businessContentKey(
                Collections.singletonList(first), Collections.emptyList()),
                YkaCaptureAnalyzer.businessContentKey(
                        Collections.singletonList(second), Collections.emptyList()));
    }

    @Test public void preparedCaptureBusinessCacheInterruptsQueuedWaiter() throws Exception {
        YkaCompatibilityProfile profile = YkaCompatibilityProfile.builtIn();
        byte[] capture = gameCaptureRaw(frame(1, new byte[0]), new byte[0]);
        YkaCaptureAnalyzer.PreparedCapture prepared = YkaCaptureAnalyzer.prepare(
                capture, capture.length, profile.servicePorts);
        Field lockField = YkaCaptureAnalyzer.PreparedCapture.class
                .getDeclaredField("businessCacheLock");
        lockField.setAccessible(true);
        ReentrantLock lock = (ReentrantLock) lockField.get(prepared);
        CountDownLatch started = new CountDownLatch(1);
        AtomicReference<Throwable> failure = new AtomicReference<>();
        AtomicReference<Boolean> interrupted = new AtomicReference<>();
        Thread waiter = new Thread(() -> {
            started.countDown();
            try {
                prepared.businessReport(Collections.emptyList(), Collections.emptyList());
                failure.set(new AssertionError("business cache unexpectedly completed"));
            } catch (CancellationException expected) {
                interrupted.set(Thread.currentThread().isInterrupted());
            } catch (Throwable unexpected) {
                failure.set(unexpected);
            }
        }, "business-cache-waiter");

        boolean completedBeforeUnlock = false;
        lock.lock();
        try {
            waiter.start();
            Assert.assertTrue(started.await(5, TimeUnit.SECONDS));
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
            while (!lock.hasQueuedThread(waiter) && System.nanoTime() < deadline)
                Thread.yield();
            Assert.assertTrue("waiter did not queue on business cache lock",
                    lock.hasQueuedThread(waiter));
            waiter.interrupt();
            waiter.join(5000L);
            completedBeforeUnlock = !waiter.isAlive();
        } finally {
            lock.unlock();
            if (waiter.isAlive()) {
                waiter.interrupt();
                waiter.join(5000L);
            }
        }
        Assert.assertTrue("waiter did not cancel before lock release", completedBeforeUnlock);
        Assert.assertNull(failure.get());
        Assert.assertEquals(Boolean.TRUE, interrupted.get());
    }

    @Test public void frameEvidenceIsBoundedWithoutChangingFrameCounts() throws Exception {
        ByteArrayOutputStream client = new ByteArrayOutputStream();
        byte[] small = frame(143, proto(field(2, 0)));
        for(int i = 0; i < 4100; i++)
            client.write(small);
        JsonObject report = YkaCaptureAnalyzer.analyze(
                gameCaptureRaw(frame(1, new byte[0]), client.toByteArray()),
                (String) null, (String) null);
        JsonObject capture = report.getAsJsonObject("capture");
        Assert.assertEquals(4100, capture.get("client_frame_count").getAsInt());
        Assert.assertEquals(4101, capture.get("frame_evidence_total_count").getAsInt());
        Assert.assertEquals(4096, capture.get("frame_evidence_included_count").getAsInt());
        Assert.assertEquals(5, capture.get("frame_evidence_truncated_count").getAsInt());
        Assert.assertTrue(capture.get("frame_evidence_truncated").getAsBoolean());
        Assert.assertEquals(4096, capture.getAsJsonArray("frames").size());
    }

    @Test public void opcodeResolutionEvidenceIsBoundedWithoutChangingResolvedFrames()
            throws Exception {
        ByteArrayOutputStream client = new ByteArrayOutputStream();
        byte[] ack = frame(143, proto(field(2, 0)));
        for(int i = 0; i < 4100; i++)
            client.write(ack);
        byte[] wardrobe = frame(576, proto(
                bytesField(2, proto(field(1, 7), field(5, 1))), field(32, 0)));
        JsonObject report = YkaCaptureAnalyzer.analyze(gameCaptureRaw(
                concat(frame(1, new byte[0]), wardrobe), client.toByteArray()),
                (String) null, (String) null);
        Assert.assertEquals(4101,
                report.get("observed_opcode_map_total_count").getAsInt());
        Assert.assertEquals(4096,
                report.get("observed_opcode_map_included_count").getAsInt());
        Assert.assertEquals(5,
                report.get("observed_opcode_map_truncated_count").getAsInt());
        Assert.assertTrue(report.get("observed_opcode_map_truncated").getAsBoolean());
        Assert.assertEquals(4096, report.getAsJsonArray("observed_opcode_map").size());
    }

    @Test public void firstFrameProbeRejectsArbitraryCompactLikeTraffic() {
        byte[] arbitrary = gameCaptureRaw(frame(1, new byte[0]), new byte[0]);
        byte[] malformedWrapper = gameCaptureRaw(frame(34, new byte[]{1}), new byte[0]);

        Assert.assertFalse(YkaCaptureAnalyzer.hasRecognizedYkaFrame(
                arbitrary, arbitrary.length, YkaCompatibilityProfile.builtIn()));
        Assert.assertFalse(YkaCaptureAnalyzer.hasRecognizedYkaFrame(
                malformedWrapper, malformedWrapper.length,
                YkaCompatibilityProfile.builtIn()));
    }

    @Test public void firstFrameProbeAcceptsOpcodeAgnosticBusinessWrapper() {
        byte[] capture = gameCaptureRaw(concat(
                frame(1, new byte[0]),
                frame(34, wrapped(65530, new byte[0]))), new byte[0]);

        Assert.assertTrue(YkaCaptureAnalyzer.hasRecognizedYkaFrame(
                capture, capture.length, YkaCompatibilityProfile.builtIn()));
    }

    @Test public void protocolSignatureFindsGameFlowAfterServicePortMoves()
            throws Exception {
        int movedPort = 44333;
        byte[] identity = "100000000000001$fixture@1".getBytes(StandardCharsets.US_ASCII);
        byte[] authentication = frame(3, concat(compact(identity.length), identity));
        byte[] capture = gameCaptureRaw(movedPort, frame(1, new byte[0]), authentication);

        JsonObject report = YkaCaptureAnalyzer.analyze(capture,
                asset("YKAPoolCatalog.json"), asset("YKACompactCatalog.json"),
                asset("YKACompatibilityProfiles.json"));
        JsonObject evidence = report.getAsJsonObject("capture");

        Assert.assertNotEquals("not_triggered", string(report, "analysis_status"));
        Assert.assertEquals(1, evidence.get("observed_tcp_flow_count").getAsInt());
        Assert.assertEquals(1, evidence.get("candidate_flow_count").getAsInt());
        Assert.assertEquals(0, evidence.get("port_9227_flow_count").getAsInt());
        Assert.assertTrue(evidence.get("target_traffic_observed").getAsBoolean());
        JsonObject flow = evidence.getAsJsonArray("flows").get(0).getAsJsonObject();
        Assert.assertEquals(movedPort, flow.get("server_port").getAsInt());
        Assert.assertEquals("protocol_signature", flow.get("locator").getAsString());
    }

    @Test public void tcpGapCountsReachAnalyzerDiagnostics() throws Exception {
        byte[] capture = pcap(
                tcp(true, 100, 0x02, 9227, new byte[0]),
                tcp(false, 200, 0x12, 9227, new byte[0]),
                tcp(true, 101, 0x10, 9227, new byte[0]),
                tcp(false, 201, 0x18, 9227, new byte[]{1}),
                tcp(false, 203, 0x18, 9227, new byte[]{3}));
        JsonObject report = YkaCaptureAnalyzer.analyze(capture,
                asset("YKAPoolCatalog.json"), asset("YKACompactCatalog.json"),
                asset("YKACompatibilityProfiles.json"));
        JsonObject flow = report.getAsJsonObject("capture")
                .getAsJsonArray("flows").get(0).getAsJsonObject();
        Assert.assertEquals(1, flow.get("server_gap_bytes").getAsLong());
        Assert.assertEquals(1, flow.get("gap_bytes").getAsLong());
        Assert.assertTrue(report.getAsJsonObject("capture")
                .getAsJsonArray("decode_errors").toString()
                .contains("missing bytes"));
    }

    @Test public void unrelatedTlsFlowOnUnknownPortIsNotAProtocolCandidate()
            throws Exception {
        int httpsPort = 443;
        byte[] capture = pcap(
                tcp(true, 100, 0x02, httpsPort, new byte[0]),
                tcp(false, 200, 0x12, httpsPort, new byte[0]),
                tcp(true, 101, 0x18, httpsPort,
                        new byte[]{0x16, 0x03, 0x03, 0x00, 0x01, 0x00}),
                tcp(false, 201, 0x18, httpsPort,
                        new byte[]{0x16, 0x03, 0x03, 0x00, 0x01, 0x00}));

        JsonObject report = YkaCaptureAnalyzer.analyze(capture, null, null,
                asset("YKACompatibilityProfiles.json"));
        JsonObject evidence = report.getAsJsonObject("capture");

        Assert.assertEquals("not_triggered", string(report, "analysis_status"));
        Assert.assertEquals(1, evidence.get("observed_tcp_flow_count").getAsInt());
        Assert.assertEquals(0, evidence.get("candidate_flow_count").getAsInt());
        Assert.assertFalse(evidence.get("target_traffic_observed").getAsBoolean());
    }

    @Test public void compactLikeUnknownPortFlowWithoutWardrobeIsNotCandidate()
            throws Exception {
        byte[] server = concat(frame(9002, proto(field(1, 7))),
                frame(9003, proto(field(4, 9))));
        JsonObject report = YkaCaptureAnalyzer.analyze(
                gameCaptureRaw(44333, server, frame(9001, proto(field(3, 1)))),
                asset("YKAPoolCatalog.json"), asset("YKACompactCatalog.json"),
                asset("YKACompatibilityProfiles.json"));

        Assert.assertEquals("not_triggered", string(report, "analysis_status"));
        Assert.assertEquals(0, report.getAsJsonObject("capture")
                .get("candidate_flow_count").getAsInt());
    }

    @Test public void contentFallbackHandlesFullyShiftedLoginOpcodes()
            throws Exception {
        int movedPort = 44333;
        int shiftedAuth = 900;
        int shiftedAck = 901;
        int shiftedHandshake = 902;
        int shiftedWrapper = 903;
        int shiftedKeyExchange = 904;
        byte[] identity = "100000000000001$fixture@1".getBytes(StandardCharsets.US_ASCII);
        byte[] wardrobe = proto(bytesField(2, proto(field(1, 42), field(5, 1))),
                field(32, 0));
        byte[] lottery = proto(field(2, 1),
                bytesField(7, proto(field(1, 82), field(5, 0))));
        byte[] shot = proto(field(2, 1), bytesField(6,
                packed(7361, 0, 0, 68994, 0, 0)));
        byte[] compressedBusiness = concat(
                frame(shiftedWrapper, wrapped(1600, wardrobe)),
                frame(shiftedWrapper, wrapped(1601, lottery)),
                frame(shiftedWrapper, wrapped(1602, shot)));
        byte[] server = concat(
                frame(shiftedHandshake, new byte[0]),
                frame(shiftedKeyExchange, new byte[0]),
                mppcLiterals(compressedBusiness));
        byte[] client = concat(
                frame(shiftedAuth, concat(compact(identity.length), identity, field(1, 1))),
                frame(shiftedAck, proto(field(2, 0))));

        byte[] capture = gameCaptureRaw(movedPort, server, client);
        YkaCompatibilityProfile profile = YkaCompatibilityProfile.load(
                asset("YKACompatibilityProfiles.json"));
        List<YkaTcpFlow> transportFlows = YkaTcpReassembler.reassembleAll(
                PcapNgReader.read(capture), profile.servicePorts);
        Assert.assertEquals(1, transportFlows.size());
        YkaProtocol.DecodedServerStream decodedServer = YkaProtocol.decodeServerStream(
                new YkaProtocol.TcpReassembly(0, 0,
                        transportFlows.get(0).serverToClient, 1, 0, 0), profile);
        Assert.assertEquals(decodedServer.getDecodeError(), "plaintext+mppc",
                decodedServer.getTransportMode());
        JsonObject report = YkaCaptureAnalyzer.analyze(
                capture,
                asset("YKAPoolCatalog.json"), asset("YKACompactCatalog.json"),
                asset("YKACompatibilityProfiles.json"));

        Assert.assertTrue(report.toString(), report.get("export_allowed").getAsBoolean());
        Assert.assertEquals("content_fallback", string(report, "opcode_resolution"));
        Assert.assertEquals(1, report.getAsJsonObject("capture")
                .get("candidate_flow_count").getAsInt());
        Assert.assertEquals("observed_absent", string(
                report.getAsJsonObject("account_identity"), "status"));
        Assert.assertTrue(report.getAsJsonObject("data_coverage")
                .getAsJsonObject("wardrobe_presence")
                .get("standard_wardrobe_complete").getAsBoolean());
        Assert.assertTrue(report.getAsJsonObject("data_coverage")
                .getAsJsonObject("draw_count").get("snapshot_complete").getAsBoolean());
        Assert.assertTrue(report.getAsJsonObject("data_coverage")
                .getAsJsonObject("shot_src_unlocks")
                .get("snapshot_complete").getAsBoolean());
        YkaAutoCaptureProcessor.Result automatic = YkaAutoCaptureProcessor.process(
                capture, asset("YKAPoolCatalog.json"),
                asset("YKACompactCatalog.json"),
                asset("YKACompatibilityProfiles.json"));
        Assert.assertNotNull(automatic);
        Assert.assertEquals("content_fallback", automatic.parserMode);
        Assert.assertEquals(YkaAutoCaptureProcessor.BINDING_WARDROBE_ONLY,
                automatic.accountBindingMode);
        Assert.assertEquals(YkaAutoCaptureProcessor.SOURCE_CONFIGURATION,
                automatic.assetProvenance);
    }

    @Test public void contentFallbackAcceptsWardrobeWithoutAccountIdentityAsCandidate()
            throws Exception {
        byte[] wardrobe = proto(bytesField(2, proto(field(1, 42), field(5, 1))),
                field(32, 0));
        byte[] server = concat(frame(902, new byte[0]), frame(904, new byte[0]),
                mppcLiterals(frame(903, wrapped(1600, wardrobe))));
        byte[] capture = gameCaptureRaw(44333, server,
                frame(901, proto(field(2, 0))));
        JsonObject report = YkaCaptureAnalyzer.analyze(
                capture,
                asset("YKAPoolCatalog.json"), asset("YKACompactCatalog.json"),
                asset("YKACompatibilityProfiles.json"));
        Assert.assertEquals("partial", string(report, "analysis_status"));
        Assert.assertEquals(1, report.getAsJsonObject("capture")
                .get("candidate_flow_count").getAsInt());
        Assert.assertEquals("observed_absent", string(
                report.getAsJsonObject("account_identity"), "status"));
        Assert.assertFalse(report.getAsJsonObject("verdict").getAsJsonArray("blockers")
                .toString().contains("account_identity_missing"));
    }

    @Test public void contentFallbackExportsCompleteWardrobeWithoutAccountIdentity()
            throws Exception {
        byte[] wardrobe = proto(bytesField(2,
                proto(field(1, 42), field(5, 1))), field(32, 0));
        byte[] lottery = proto(field(2, 1), field(3, 0),
                bytesField(7, proto(field(1, 81), field(5, 7))));
        byte[] shot = proto(field(2, 1), bytesField(6,
                packed(7361, 0, 0, 68994, 0, 0)));
        byte[] compressedBusiness = concat(
                frame(903, wrapped(1600, wardrobe)),
                frame(903, wrapped(1601, lottery)),
                frame(903, wrapped(1602, shot)));
        byte[] server = concat(frame(902, new byte[0]), frame(904, new byte[0]),
                mppcLiterals(compressedBusiness));
        byte[] capture = gameCaptureRaw(44333, server,
                frame(901, proto(field(2, 0))));

        JsonObject report = YkaCaptureAnalyzer.analyze(capture,
                asset("YKAPoolCatalog.json"), asset("YKACompactCatalog.json"),
                asset("YKACompatibilityProfiles.json"));

        Assert.assertEquals(report.toString(), "readable",
                string(report, "analysis_status"));
        Assert.assertTrue(report.toString(), report.get("export_allowed").getAsBoolean());
        Assert.assertEquals("content_fallback", string(report, "opcode_resolution"));
        Assert.assertEquals("observed_absent", string(
                report.getAsJsonObject("account_identity"), "status"));
        Assert.assertEquals("wardrobe_flow_quality", string(report
                .getAsJsonObject("capture").getAsJsonObject("analysis_selection"),
                "selection_basis"));
        YkaAutoCaptureProcessor.Result automatic = YkaAutoCaptureProcessor.process(
                capture, asset("YKAPoolCatalog.json"), asset("YKACompactCatalog.json"),
                asset("YKACompatibilityProfiles.json"));
        Assert.assertNotNull(automatic);
        Assert.assertEquals("", automatic.accountId);
        Assert.assertEquals(YkaAutoCaptureProcessor.BINDING_WARDROBE_ONLY,
                automatic.accountBindingMode);
    }

    @Test public void truncatedMppcTailAfterCompleteBusinessCanExport()
            throws Exception {
        byte[] wardrobe = proto(bytesField(2,
                proto(field(1, 42), field(5, 1))), field(32, 0));
        byte[] lottery = proto(field(2, 1), field(3, 0),
                bytesField(7, proto(field(1, 81), field(5, 7))));
        byte[] shot = proto(field(2, 1), bytesField(6,
                packed(7361, 0, 0, 68994, 0, 0)));
        byte[] compressed = mppcLiterals(concat(
                frame(903, wrapped(1600, wardrobe)),
                frame(903, wrapped(1601, lottery)),
                frame(903, wrapped(1602, shot))));
        byte[] server = concat(frame(902, new byte[0]), frame(904, new byte[0]),
                compressed, new byte[]{(byte)0x80});
        byte[] capture = gameCaptureRaw(44333, server,
                frame(901, proto(field(2, 0))));

        JsonObject report = YkaCaptureAnalyzer.analyze(capture,
                asset("YKAPoolCatalog.json"), asset("YKACompactCatalog.json"),
                asset("YKACompatibilityProfiles.json"));

        Assert.assertEquals(report.toString(), "readable",
                string(report, "analysis_status"));
        Assert.assertTrue(report.get("export_allowed").getAsBoolean());
        JsonObject selection = report.getAsJsonObject("capture")
                .getAsJsonObject("analysis_selection");
        Assert.assertTrue(selection.get("recoverable_trailing_truncation")
                .getAsBoolean());
        Assert.assertTrue(report.getAsJsonObject("verdict")
                .getAsJsonArray("limitations").toString()
                .contains("capture_ended_mid_mppc_tail_after_complete_frames"));
    }

    @Test public void largeWardrobeAsFirstUnknownPortFrameExportsWithoutIdentity()
            throws Exception {
        byte[] wardrobe = proto(bytesField(2,
                proto(field(1, 42), field(5, 1))), field(32, 0),
                bytesField(50, new byte[8192]));
        byte[] lottery = proto(field(2, 1), field(3, 0),
                bytesField(7, proto(field(1, 81), field(5, 7))));
        byte[] shot = proto(field(2, 1), field(6, 25571),
                field(6, 0), field(6, 0));
        byte[] capture = gameCaptureRaw(44333,
                concat(frame(576, wardrobe), frame(737, lottery), frame(740, shot)),
                frame(143, proto(field(2, 0))));

        JsonObject report = YkaCaptureAnalyzer.analyze(capture,
                asset("YKAPoolCatalog.json"), asset("YKACompactCatalog.json"),
                asset("YKACompatibilityProfiles.json"));

        Assert.assertEquals(report.toString(), "readable",
                string(report, "analysis_status"));
        Assert.assertTrue(report.toString(), report.get("export_allowed").getAsBoolean());
        Assert.assertEquals("observed_absent", string(
                report.getAsJsonObject("account_identity"), "status"));
        Assert.assertEquals("plaintext-content-probe", report.getAsJsonObject("capture")
                .getAsJsonArray("flows").get(0).getAsJsonObject()
                .get("server_transport").getAsString());
    }

    @Test public void identityFromEarlierFlowCannotBindLaterWardrobeFlow()
            throws Exception {
        byte[] identity = "100000000000001$fixture@1"
                .getBytes(StandardCharsets.US_ASCII);
        byte[] identityClient = frame(3, concat(compact(identity.length), identity));
        byte[] wardrobeServer = concat(
                frame(1, new byte[0]),
                frame(576, proto(bytesField(2,
                        proto(field(1, 42), field(5, 1))), field(32, 0))),
                frame(737, proto(field(2, 1), field(3, 0),
                        bytesField(7, proto(field(1, 81), field(5, 7))))),
                frame(740, proto(field(2, 1), field(6, 25571),
                        field(6, 0), field(6, 0))));
        byte[] capture = pcap(
                tcp(true, 100, 0x02, 40000, 9227, new byte[0]),
                tcp(false, 200, 0x12, 40000, 9227, new byte[0]),
                tcp(true, 101, 0x18, 40000, 9227, identityClient),
                tcp(false, 201, 0x18, 40000, 9227, frame(1, new byte[0])),
                tcp(true, 300, 0x02, 40001, 9227, new byte[0]),
                tcp(false, 400, 0x12, 40001, 9227, new byte[0]),
                tcp(true, 301, 0x18, 40001, 9227, frame(143, proto(field(2, 0)))),
                tcp(false, 401, 0x18, 40001, 9227, wardrobeServer));

        JsonObject report = YkaCaptureAnalyzer.analyze(capture,
                asset("YKAPoolCatalog.json"), asset("YKACompactCatalog.json"));

        Assert.assertEquals(report.toString(), "readable",
                string(report, "analysis_status"));
        Assert.assertEquals("observed_absent", string(
                report.getAsJsonObject("account_identity"), "status"));
        JsonObject selection = report.getAsJsonObject("capture")
                .getAsJsonObject("analysis_selection");
        Assert.assertEquals("wardrobe_flow_quality", string(selection, "selection_basis"));
        Assert.assertEquals(1, selection.get("selected_flow_count").getAsInt());
        JsonArray flows = report.getAsJsonObject("capture").getAsJsonArray("flows");
        Assert.assertFalse(flows.get(0).getAsJsonObject()
                .get("selected_for_analysis").getAsBoolean());
        Assert.assertTrue(flows.get(1).getAsJsonObject()
                .get("selected_for_analysis").getAsBoolean());
    }

    @Test public void laterNonWardrobeFlowCannotCompleteEarlierWardrobeFlow()
            throws Exception {
        byte[] identity = "100000000000001$fixture@1"
                .getBytes(StandardCharsets.US_ASCII);
        byte[] firstClient = frame(3, concat(compact(identity.length), identity));
        byte[] firstServer = concat(frame(1, new byte[0]),
                frame(576, proto(bytesField(2,
                        proto(field(1, 42), field(5, 1))), field(32, 0))));
        byte[] secondServer = concat(frame(1, new byte[0]),
                frame(737, proto(field(2, 1), field(3, 0),
                        bytesField(7, proto(field(1, 81), field(5, 7))))),
                frame(740, proto(field(2, 1), field(6, 25571),
                        field(6, 0), field(6, 0))));
        byte[] capture = pcap(
                tcp(true, 100, 0x02, 40000, 9227, new byte[0]),
                tcp(false, 200, 0x12, 40000, 9227, new byte[0]),
                tcp(true, 101, 0x18, 40000, 9227, firstClient),
                tcp(false, 201, 0x18, 40000, 9227, firstServer),
                tcp(true, 300, 0x02, 40001, 9227, new byte[0]),
                tcp(false, 400, 0x12, 40001, 9227, new byte[0]),
                tcp(true, 301, 0x18, 40001, 9227, new byte[0]),
                tcp(false, 401, 0x18, 40001, 9227, secondServer));

        JsonObject report = YkaCaptureAnalyzer.analyze(capture,
                asset("YKAPoolCatalog.json"), asset("YKACompactCatalog.json"));

        Assert.assertEquals("partial", string(report, "analysis_status"));
        Assert.assertFalse(report.get("export_allowed").getAsBoolean());
        Assert.assertEquals("observed_present", string(
                report.getAsJsonObject("account_identity"), "status"));
        JsonArray flows = report.getAsJsonObject("capture").getAsJsonArray("flows");
        Assert.assertTrue(flows.get(0).getAsJsonObject()
                .get("selected_for_analysis").getAsBoolean());
        Assert.assertFalse(flows.get(1).getAsJsonObject()
                .get("selected_for_analysis").getAsBoolean());
    }

    @Test public void wardrobeSelectionUsesLastPayloadPacketNotFlowCreationOrder()
            throws Exception {
        byte[] wardrobe = frame(576, proto(bytesField(2,
                proto(field(1, 42), field(5, 1))), field(32, 0)));
        byte[] complete = concat(frame(1, new byte[0]), wardrobe,
                frame(737, proto(field(2, 1), field(3, 0),
                        bytesField(7, proto(field(1, 81), field(5, 7))))),
                frame(740, proto(field(2, 1), field(6, 25571),
                        field(6, 0), field(6, 0))));
        byte[] olderPayload = concat(frame(1, new byte[0]), wardrobe);
        byte[] capture = pcap(
                tcp(true, 100, 0x02, 40000, 9227, new byte[0]),
                tcp(false, 200, 0x12, 40000, 9227, new byte[0]),
                tcp(true, 300, 0x02, 40001, 9227, new byte[0]),
                tcp(false, 400, 0x12, 40001, 9227, new byte[0]),
                tcp(true, 301, 0x18, 40001, 9227, frame(143, proto(field(2, 0)))),
                tcp(false, 401, 0x18, 40001, 9227, olderPayload),
                tcp(true, 101, 0x18, 40000, 9227, frame(143, proto(field(2, 0)))),
                tcp(false, 201, 0x18, 40000, 9227, complete));

        JsonObject report = YkaCaptureAnalyzer.analyze(capture,
                asset("YKAPoolCatalog.json"), asset("YKACompactCatalog.json"));

        Assert.assertEquals(report.toString(), "readable",
                string(report, "analysis_status"));
        JsonObject selection = report.getAsJsonObject("capture")
                .getAsJsonObject("analysis_selection");
        Assert.assertEquals("quality_then_last_payload_packet_index",
                string(selection, "selection_order"));
        JsonArray flows = report.getAsJsonObject("capture").getAsJsonArray("flows");
        Assert.assertTrue(flows.get(0).getAsJsonObject()
                .get("selected_for_analysis").getAsBoolean());
        Assert.assertFalse(flows.get(1).getAsJsonObject()
                .get("selected_for_analysis").getAsBoolean());
    }

    @Test public void earlierCompleteWardrobeBeatsLaterIncompleteWardrobe()
            throws Exception {
        byte[] wardrobe = frame(576, proto(bytesField(2,
                proto(field(1, 42), field(5, 1))), field(32, 0)));
        byte[] complete = concat(frame(1, new byte[0]), wardrobe,
                frame(737, proto(field(2, 1), field(3, 0),
                        bytesField(7, proto(field(1, 81), field(5, 7))))),
                frame(740, proto(field(2, 1), field(6, 25571),
                        field(6, 0), field(6, 0))));
        byte[] incomplete = concat(frame(1, new byte[0]), wardrobe,
                new byte[]{(byte)0x80});
        byte[] ack = frame(143, proto(field(2, 0)));
        byte[] capture = pcap(
                tcp(true, 100, 0x02, 40000, 9227, new byte[0]),
                tcp(false, 200, 0x12, 40000, 9227, new byte[0]),
                tcp(true, 101, 0x18, 40000, 9227, ack),
                tcp(false, 201, 0x18, 40000, 9227, complete),
                tcp(true, 300, 0x02, 40001, 9227, new byte[0]),
                tcp(false, 400, 0x12, 40001, 9227, new byte[0]),
                tcp(true, 301, 0x18, 40001, 9227, ack),
                tcp(false, 401, 0x18, 40001, 9227, incomplete));

        JsonObject report = YkaCaptureAnalyzer.analyze(capture,
                asset("YKAPoolCatalog.json"), asset("YKACompactCatalog.json"));

        Assert.assertEquals(report.toString(), "readable",
                string(report, "analysis_status"));
        JsonArray flows = report.getAsJsonObject("capture").getAsJsonArray("flows");
        Assert.assertTrue(flows.get(0).getAsJsonObject()
                .get("selected_for_analysis").getAsBoolean());
        Assert.assertFalse(flows.get(1).getAsJsonObject()
                .get("selected_for_analysis").getAsBoolean());
        JsonObject selection = report.getAsJsonObject("capture")
                .getAsJsonObject("analysis_selection");
        Assert.assertTrue(selection.get("selected_wardrobe_quality").getAsInt()
                > flows.get(1).getAsJsonObject()
                .get("wardrobe_selection_quality").getAsInt());
    }

    @Test public void completeKnownPortCaptureWithoutSynCanExport()
            throws Exception {
        byte[] server = concat(frame(1, new byte[0]),
                frame(576, proto(bytesField(2,
                        proto(field(1, 42), field(5, 1))), field(32, 0))),
                frame(737, proto(field(2, 1), field(3, 0),
                        bytesField(7, proto(field(1, 81), field(5, 7))))),
                frame(740, proto(field(2, 1), field(6, 25571),
                        field(6, 0), field(6, 0))));
        byte[] capture = pcap(
                tcp(false, 201, 0x18, 40000, 9227, server),
                tcp(true, 101, 0x18, 40000, 9227,
                        frame(143, proto(field(2, 0)))));

        JsonObject report = YkaCaptureAnalyzer.analyze(capture,
                asset("YKAPoolCatalog.json"), asset("YKACompactCatalog.json"));

        Assert.assertEquals(report.toString(), "readable",
                string(report, "analysis_status"));
        Assert.assertTrue(report.get("export_allowed").getAsBoolean());
        JsonObject flow = report.getAsJsonObject("capture")
                .getAsJsonArray("flows").get(0).getAsJsonObject();
        Assert.assertFalse(flow.get("handshake_complete").getAsBoolean());
        Assert.assertTrue(flow.get("selected_for_analysis").getAsBoolean());
    }

    @Test public void newestUnknownPortWardrobeSurvivesProbeFlowBudget()
            throws Exception {
        java.util.ArrayList<byte[]> packets = new java.util.ArrayList<>();
        for(int index = 0; index < 33; index++) {
            int clientPort = 30000 + index;
            int serverPort = 50000 + index;
            packets.add(tcp(true, 100, 0x02, clientPort, serverPort, new byte[0]));
            packets.add(tcp(false, 200, 0x12, clientPort, serverPort, new byte[0]));
            packets.add(tcp(false, 201, 0x18, clientPort, serverPort,
                    new byte[]{(byte)0xFF}));
        }
        byte[] server = concat(frame(1, new byte[0]),
                frame(576, proto(bytesField(2,
                        proto(field(1, 42), field(5, 1))), field(32, 0))),
                frame(737, proto(field(2, 1), field(3, 0),
                        bytesField(7, proto(field(1, 81), field(5, 7))))),
                frame(740, proto(field(2, 1), field(6, 25571),
                        field(6, 0), field(6, 0))));
        packets.add(tcp(true, 100, 0x02, 40000, 44333, new byte[0]));
        packets.add(tcp(false, 200, 0x12, 40000, 44333, new byte[0]));
        packets.add(tcp(true, 101, 0x18, 40000, 44333,
                frame(143, proto(field(2, 0)))));
        packets.add(tcp(false, 201, 0x18, 40000, 44333, server));
        byte[] capture = pcap(packets.toArray(new byte[packets.size()][]));

        JsonObject report = YkaCaptureAnalyzer.analyze(capture,
                asset("YKAPoolCatalog.json"), asset("YKACompactCatalog.json"),
                asset("YKACompatibilityProfiles.json"));

        Assert.assertEquals(report.toString(), "readable",
                string(report, "analysis_status"));
        Assert.assertTrue(report.get("export_allowed").getAsBoolean());
        Assert.assertEquals(1, report.getAsJsonObject("capture")
                .get("candidate_flow_count").getAsInt());
    }

    @Test public void unknownAckCannotBorrowWardrobeEvidenceFromAnotherTcpFlow()
            throws Exception {
        byte[] identity = "100000000000001$fixture@1"
                .getBytes(StandardCharsets.US_ASCII);
        byte[] wardrobe = proto(bytesField(2,
                proto(field(1, 42), field(5, 1))), field(32, 0));
        byte[] flowAServer = concat(
                frame(1, new byte[0]), frame(9000, wardrobe));
        byte[] flowAClient = frame(3,
                concat(compact(identity.length), identity));
        byte[] flowBServer = frame(1, new byte[0]);
        byte[] flowBClient = frame(9001, proto(field(2, 0)));
        byte[] capture = pcap(
                tcp(true, 100, 0x02, 40000, 9227, new byte[0]),
                tcp(false, 200, 0x12, 40000, 9227, new byte[0]),
                tcp(true, 101, 0x10, 40000, 9227, new byte[0]),
                tcp(false, 201, 0x18, 40000, 9227, flowAServer),
                tcp(true, 101, 0x18, 40000, 9227, flowAClient),
                tcp(true, 1000, 0x02, 40001, 9227, new byte[0]),
                tcp(false, 2000, 0x12, 40001, 9227, new byte[0]),
                tcp(true, 1001, 0x10, 40001, 9227, new byte[0]),
                tcp(false, 2001, 0x18, 40001, 9227, flowBServer),
                tcp(true, 1001, 0x18, 40001, 9227, flowBClient));

        JsonObject report = YkaCaptureAnalyzer.analyze(
                capture,
                asset("YKAPoolCatalog.json"), asset("YKACompactCatalog.json"),
                asset("YKACompatibilityProfiles.json"));
        JsonObject wardrobeCoverage = report.getAsJsonObject("data_coverage")
                .getAsJsonObject("wardrobe_presence");

        Assert.assertEquals(2, report.getAsJsonObject("capture")
                .get("candidate_flow_count").getAsInt());
        Assert.assertTrue(wardrobeCoverage.get("terminal_cursor_seen").getAsBoolean());
        Assert.assertFalse(wardrobeCoverage.get("terminal_ack_seen").getAsBoolean());
        Assert.assertFalse(wardrobeCoverage.get("standard_wardrobe_complete").getAsBoolean());
    }

    @Test public void malformedCaptureIsInstrumentationUnreadable() {
        JsonObject report = YkaCaptureAnalyzer.analyze(new byte[]{1, 2, 3});
        Assert.assertEquals("instrumentation_unreadable",
                string(report, "analysis_status"));
        Assert.assertFalse(report.get("export_allowed").getAsBoolean());
        Assert.assertTrue(report.has("failure"));
    }

    @Test public void cancellationIsPropagatedInsteadOfSerializedAsFailure() {
        Thread.currentThread().interrupt();
        try {
            YkaCaptureAnalyzer.analyze(pcap());
            Assert.fail("expected cancellation");
        } catch(CancellationException expected) {
            Assert.assertTrue(expected.getMessage().contains("cancelled"));
        } finally {
            Thread.interrupted();
        }
    }

    @Test public void automaticProcessorWaitsUntilExportGatePasses() throws Exception {
        Assert.assertNull(YkaAutoCaptureProcessor.process(pcap(),
                asset("YKAPoolCatalog.json"), asset("YKACompactCatalog.json")));
    }

    @Test public void validCaptureWithUndecodableGameProtocolIsUnreadable()
            throws Exception {
        JsonObject report = analyzeGameCapture(new byte[0],
                new byte[]{(byte)0xFF});
        Assert.assertEquals("unreadable", string(report, "analysis_status"));
        Assert.assertFalse(report.get("export_allowed").getAsBoolean());
        Assert.assertEquals("protocol_unreadable", report.getAsJsonObject("verdict")
                .getAsJsonArray("blockers").get(0).getAsString());
        Assert.assertFalse(report.getAsJsonObject("capture")
                .getAsJsonArray("decode_errors").isEmpty());
    }

    @Test public void malformedBusinessPayloadIsPartialEvidence() throws Exception {
        byte[] server = concat(frame(1, new byte[0]),
                frame(576, new byte[]{(byte)0x80}));
        JsonObject report = analyzeGameCapture(server, new byte[0]);
        Assert.assertEquals("partial", string(report, "analysis_status"));
        Assert.assertFalse(report.get("export_allowed").getAsBoolean());
        Assert.assertTrue(report.getAsJsonObject("capture")
                .getAsJsonArray("decode_errors").isEmpty());
    }

    @Test public void brokenDiyIsPartialButKeepsStandardGate() throws Exception {
        byte[] wardrobe = frame(576, proto(
                bytesField(2, proto(field(1, 42), field(5, 1))), field(32, 0)));
        byte[] brokenDiy = frame(722, proto(bytesField(2, new byte[]{(byte)0x80})));
        byte[] photo = frame(637, proto(bytesField(2, proto(field(1, 123)))));
        JsonObject report = analyzeGameCapture(
                concat(frame(1, new byte[0]), wardrobe, brokenDiy, photo),
                frame(143, proto(field(2, 0))));
        Assert.assertEquals("partial", string(report, "analysis_status"));
        JsonObject requirements = report.getAsJsonObject("verdict")
                .getAsJsonObject("requirements");
        Assert.assertFalse(requirements.get("wardrobe_snapshot_complete").getAsBoolean());
        Assert.assertTrue(requirements.get("standard_wardrobe_complete").getAsBoolean());
    }

    @Test public void malformedAckIsPartialInsteadOfInstrumentationFailure()
            throws Exception {
        byte[] wardrobe = frame(576, proto(
                bytesField(2, proto(field(1, 42), field(5, 1))), field(32, 0)));
        byte[] photo = frame(637, proto(bytesField(2, proto(field(1, 123)))));
        JsonObject report = analyzeGameCapture(
                concat(frame(1, new byte[0]), wardrobe, photo),
                frame(143, new byte[]{(byte)0x80}));
        Assert.assertEquals("partial", string(report, "analysis_status"));
        Assert.assertFalse(report.get("export_allowed").getAsBoolean());
        Assert.assertFalse(report.getAsJsonObject("verdict")
                .getAsJsonObject("requirements")
                .get("standard_wardrobe_complete").getAsBoolean());
    }

    @Test public void laterCompleteWardrobeSnapshotRecoversEarlierBadBatch()
            throws Exception {
        byte[] bad = frame(576, proto(bytesField(2, new byte[]{(byte)0x80}),
                field(32, 0)));
        byte[] good = frame(576, proto(
                bytesField(2, proto(field(1, 42), field(5, 1))), field(32, 0)));
        byte[] photo = frame(637, proto(bytesField(2, proto(field(1, 123)))));
        byte[] lottery = frame(737, proto(field(2, 1), field(3, 0),
                bytesField(7, proto(field(1, 81), field(5, 7)))));
        JsonObject report = analyzeGameCapture(
                concat(frame(1, new byte[0]), bad, good, photo, lottery),
                frame(143, proto(field(2, 0))));
        Assert.assertEquals("readable", string(report, "analysis_status"));
        Assert.assertTrue(report.get("export_allowed").getAsBoolean());
        Assert.assertFalse(report.getAsJsonObject("data_coverage")
                .getAsJsonObject("wardrobe_presence")
                .getAsJsonArray("parse_errors").isEmpty());
    }

    @Test public void badBatchAfterSelectedSnapshotKeepsReportPartial() throws Exception {
        byte[] good = frame(576, proto(
                bytesField(2, proto(field(1, 42), field(5, 1))), field(32, 0)));
        byte[] bad = frame(576, proto(bytesField(2, new byte[]{(byte)0x80}),
                field(32, 0)));
        byte[] photo = frame(637, proto(bytesField(2, proto(field(1, 123)))));
        JsonObject report = analyzeGameCapture(
                concat(frame(1, new byte[0]), good, bad, photo),
                frame(143, proto(field(2, 0))));
        Assert.assertEquals("partial", string(report, "analysis_status"));
        Assert.assertFalse(report.getAsJsonObject("verdict")
                .getAsJsonObject("requirements")
                .get("standard_wardrobe_complete").getAsBoolean());
    }

    @Test public void closedUndecodableFlowIsDiscardedBeforeCleanSuffix() throws Exception {
        byte[] bad = new byte[]{(byte)0xFF};
        byte[] identity = "100000000000001$fixture@1".getBytes(StandardCharsets.US_ASCII);
        byte[] lottery = frame(737, proto(field(2, 1), field(3, 0),
                bytesField(7, proto(field(1, 81), field(5, 7)))));
        byte[] good = concat(frame(1, new byte[0]),
                frame(576, proto(bytesField(2, proto(field(1, 42), field(5, 1))), field(32, 0))),
                frame(637, proto(bytesField(2, proto(field(1, 123))))),
                lottery,
                frame(740, proto(field(2, 1), field(6, 25571), field(6, 0), field(6, 0))));
        byte[] client = concat(frame(3, concat(compact(identity.length), identity)),
                frame(143, proto(field(2, 0))));
        byte[] pcap = pcap(
                tcp(true, 100, 0x02, 9227, new byte[0]),
                tcp(false, 200, 0x12, 9227, new byte[0]),
                tcp(true, 101, 0x10, 9227, new byte[0]),
                tcp(false, 201, 0x18, 9227, bad),
                tcp(false, 202, 0x11, 9227, new byte[0]),
                tcp(true, 300, 0x02, 9227, new byte[0]),
                tcp(false, 400, 0x12, 9227, new byte[0]),
                tcp(true, 301, 0x18, 9227, client),
                tcp(false, 401, 0x18, 9227, good));
        JsonObject report = YkaCaptureAnalyzer.analyze(pcap,
                asset("YKAPoolCatalog.json"), asset("YKACompactCatalog.json"));
        Assert.assertEquals("readable", string(report, "analysis_status"));
        JsonObject selection = report.getAsJsonObject("capture")
                .getAsJsonObject("analysis_selection");
        Assert.assertEquals(1, selection.get("stream_start_index").getAsInt());
        Assert.assertFalse(selection.get("recovered_after_closed_decode_error").getAsBoolean());
        Assert.assertEquals(1,
                selection.get("ignored_non_identity_decode_error_count").getAsInt());
        Assert.assertFalse(report.getAsJsonObject("capture")
                .getAsJsonArray("decode_errors").isEmpty());
    }

    @Test public void undecodableFlowAfterGoodEvidenceRemainsUnreadable() throws Exception {
        byte[] good = frame(1, new byte[0]);
        byte[] bad = new byte[]{(byte)0xFF};
        byte[] pcap = pcap(
                tcp(true, 100, 0x02, 9227, new byte[0]),
                tcp(false, 200, 0x12, 9227, new byte[0]),
                tcp(true, 101, 0x10, 9227, new byte[0]),
                tcp(false, 201, 0x18, 9227, good),
                tcp(true, 300, 0x02, 9227, new byte[0]),
                tcp(false, 400, 0x12, 9227, new byte[0]),
                tcp(true, 301, 0x18, 9227, new byte[0]),
                tcp(false, 401, 0x18, 9227, bad));
        JsonObject report = YkaCaptureAnalyzer.analyze(pcap,
                asset("YKAPoolCatalog.json"), asset("YKACompactCatalog.json"));
        Assert.assertEquals("unreadable", string(report, "analysis_status"));
        Assert.assertFalse(report.get("export_allowed").getAsBoolean());
    }

    @Test public void openUndecodableFlowRemainsFatalAcrossLaterRecoveryBoundary()
            throws Exception {
        byte[] bad = new byte[]{(byte)0xFF};
        byte[] pcap = pcap(
                tcp(true, 100, 0x02, 9227, new byte[0]),
                tcp(false, 200, 0x12, 9227, new byte[0]),
                tcp(true, 101, 0x18, 9227, new byte[0]),
                tcp(false, 201, 0x18, 9227, bad),
                tcp(true, 300, 0x02, 9227, new byte[0]),
                tcp(false, 400, 0x12, 9227, new byte[0]),
                tcp(true, 301, 0x18, 9227, new byte[0]),
                tcp(false, 401, 0x18, 9227, bad),
                tcp(false, 402, 0x11, 9227, new byte[0]),
                tcp(true, 500, 0x02, 9227, new byte[0]),
                tcp(false, 600, 0x12, 9227, new byte[0]),
                tcp(true, 501, 0x18, 9227, new byte[0]),
                tcp(false, 601, 0x18, 9227, frame(1, new byte[0])));
        JsonObject report = YkaCaptureAnalyzer.analyze(pcap,
                asset("YKAPoolCatalog.json"), asset("YKACompactCatalog.json"));
        Assert.assertEquals("unreadable", string(report, "analysis_status"));
        Assert.assertFalse(report.get("export_allowed").getAsBoolean());
    }

    @Test public void openNonIdentityDecodeFailureDoesNotPoisonValidLogin()
            throws Exception {
        byte[] identity = "100000000000001$fixture@1"
                .getBytes(StandardCharsets.US_ASCII);
        byte[] client = concat(frame(3, concat(compact(identity.length), identity)),
                frame(143, proto(field(2, 0))));
        byte[] server = concat(
                frame(1, new byte[0]),
                frame(576, proto(bytesField(2,
                        proto(field(1, 42), field(5, 1))), field(32, 0))),
                frame(637, proto(bytesField(2, proto(field(1, 123))))),
                frame(737, proto(field(2, 1), field(3, 0),
                        bytesField(7, proto(field(1, 81), field(5, 7))))),
                frame(740, proto(field(2, 1), field(3, 0),
                        field(6, 25571), field(6, 1), field(6, 0))));
        byte[] pcap = pcap(
                tcp(true, 100, 0x02, 9227, new byte[0]),
                tcp(false, 200, 0x12, 9227, new byte[0]),
                tcp(true, 101, 0x18, 9227, client),
                tcp(false, 201, 0x18, 9227, server),
                tcp(true, 300, 0x02, 9227, new byte[0]),
                tcp(false, 400, 0x12, 9227, new byte[0]),
                tcp(true, 301, 0x18, 9227, new byte[0]),
                tcp(false, 401, 0x18, 9227, new byte[]{(byte)0xFF}));
        JsonObject report = YkaCaptureAnalyzer.analyze(pcap,
                asset("YKAPoolCatalog.json"), asset("YKACompactCatalog.json"));
        Assert.assertEquals("readable", string(report, "analysis_status"));
        JsonObject selection = report.getAsJsonObject("capture")
                .getAsJsonObject("analysis_selection");
        Assert.assertEquals(1,
                selection.get("ignored_non_identity_decode_error_count").getAsInt());
        Assert.assertFalse(report.getAsJsonObject("capture").getAsJsonArray("flows")
                .get(1).getAsJsonObject().get("selected_for_analysis").getAsBoolean());
    }

    @Test public void openBadFlowDoesNotPoisonLaterUnboundWardrobeFlow()
            throws Exception {
        byte[] server = concat(
                frame(1, new byte[0]),
                frame(576, proto(bytesField(2,
                        proto(field(1, 42), field(5, 1))), field(32, 0))),
                frame(737, proto(field(2, 1), field(3, 0),
                        bytesField(7, proto(field(1, 81), field(5, 7))))),
                frame(740, proto(field(2, 1), field(6, 25571),
                        field(6, 0), field(6, 0))));
        byte[] pcap = pcap(
                tcp(true, 100, 0x02, 40000, 9227, new byte[0]),
                tcp(false, 200, 0x12, 40000, 9227, new byte[0]),
                tcp(true, 101, 0x18, 40000, 9227, new byte[0]),
                tcp(false, 201, 0x18, 40000, 9227, new byte[]{(byte)0xFF}),
                tcp(true, 300, 0x02, 40001, 9227, new byte[0]),
                tcp(false, 400, 0x12, 40001, 9227, new byte[0]),
                tcp(true, 301, 0x18, 40001, 9227, frame(143, proto(field(2, 0)))),
                tcp(false, 401, 0x18, 40001, 9227, server));

        JsonObject report = YkaCaptureAnalyzer.analyze(pcap,
                asset("YKAPoolCatalog.json"), asset("YKACompactCatalog.json"));

        Assert.assertEquals("readable", string(report, "analysis_status"));
        Assert.assertTrue(report.get("export_allowed").getAsBoolean());
        JsonObject selection = report.getAsJsonObject("capture")
                .getAsJsonObject("analysis_selection");
        Assert.assertEquals("wardrobe_flow_quality", string(selection, "selection_basis"));
        Assert.assertEquals(1, selection.get("selected_flow_count").getAsInt());
        Assert.assertFalse(report.getAsJsonObject("capture").getAsJsonArray("flows")
                .get(0).getAsJsonObject().get("selected_for_analysis").getAsBoolean());
    }

    @Test public void unboundFlowsNeverCombineWardrobeWithOtherBusinessData()
            throws Exception {
        byte[] wardrobeServer = concat(frame(1, new byte[0]),
                frame(576, proto(bytesField(2,
                        proto(field(1, 42), field(5, 1))), field(32, 0))));
        byte[] otherServer = concat(frame(1, new byte[0]),
                frame(737, proto(field(2, 1), field(3, 0),
                        bytesField(7, proto(field(1, 81), field(5, 7))))),
                frame(740, proto(field(2, 1), field(6, 25571),
                        field(6, 0), field(6, 0))));
        byte[] pcap = pcap(
                tcp(true, 100, 0x02, 40000, 9227, new byte[0]),
                tcp(false, 200, 0x12, 40000, 9227, new byte[0]),
                tcp(true, 101, 0x18, 40000, 9227, frame(143, proto(field(2, 0)))),
                tcp(false, 201, 0x18, 40000, 9227, wardrobeServer),
                tcp(true, 300, 0x02, 40001, 9227, new byte[0]),
                tcp(false, 400, 0x12, 40001, 9227, new byte[0]),
                tcp(true, 301, 0x18, 40001, 9227, new byte[0]),
                tcp(false, 401, 0x18, 40001, 9227, otherServer));

        JsonObject report = YkaCaptureAnalyzer.analyze(pcap,
                asset("YKAPoolCatalog.json"), asset("YKACompactCatalog.json"));

        Assert.assertEquals("partial", string(report, "analysis_status"));
        Assert.assertFalse(report.get("export_allowed").getAsBoolean());
        JsonObject selection = report.getAsJsonObject("capture")
                .getAsJsonObject("analysis_selection");
        Assert.assertEquals(1, selection.get("selected_flow_count").getAsInt());
        Assert.assertFalse(report.getAsJsonObject("capture").getAsJsonArray("flows")
                .get(1).getAsJsonObject().get("selected_for_analysis").getAsBoolean());
        String blockers = report.getAsJsonObject("verdict").getAsJsonArray("blockers")
                .toString();
        Assert.assertTrue(blockers.contains("draw_count_unobserved"));
        Assert.assertTrue(blockers.contains("shot_src_snapshot_incomplete"));
    }

    @Test public void incompleteBusinessEvidenceIsPartial() throws Exception {
        byte[] wardrobe = frame(576, proto(
                bytesField(2, proto(field(1, 42), field(5, 1))), field(32, 0)));
        byte[] server = concat(frame(1, new byte[0]), wardrobe);
        JsonObject report = analyzeGameCapture(server, new byte[0]);
        Assert.assertEquals("partial", string(report, "analysis_status"));
        Assert.assertFalse(report.get("export_allowed").getAsBoolean());
        JsonObject requirements = report.getAsJsonObject("verdict")
                .getAsJsonObject("requirements");
        Assert.assertTrue(requirements.get("wardrobe_snapshot_complete").getAsBoolean());
        Assert.assertFalse(requirements.get("standard_wardrobe_complete").getAsBoolean());
        Assert.assertTrue(requirements.get("shot_src_snapshot_complete").getAsBoolean());
        Assert.assertTrue(requirements.get("catalog_metadata_compatible").getAsBoolean());
    }

    @Test public void command637AloneDoesNotSatisfyShotSnapshotGate()
            throws Exception {
        byte[] wardrobe = frame(576, proto(
                bytesField(2, proto(field(1, 42), field(5, 1))), field(32, 0)));
        byte[] photo = frame(637, proto(bytesField(2, proto(field(1, 123)))));
        JsonObject report = YkaCaptureAnalyzer.analyze(gameCaptureRaw(
                        concat(frame(1, new byte[0]), wardrobe, photo),
                        frame(143, proto(field(2, 0)))),
                asset("YKAPoolCatalog.json"), asset("YKACompactCatalog.json"));
        Assert.assertEquals("partial", string(report, "analysis_status"));
        Assert.assertFalse(report.getAsJsonObject("verdict")
                .getAsJsonObject("requirements")
                .get("shot_src_snapshot_complete").getAsBoolean());
        Assert.assertTrue(report.getAsJsonObject("verdict")
                .getAsJsonArray("blockers").toString()
                .contains("shot_src_snapshot_incomplete"));
        Assert.assertEquals("REPORT_ONLY", string(report.getAsJsonObject("verdict"),
                "data_quality"));
        Assert.assertFalse(report.get("export_allowed").getAsBoolean());
    }

    @Test public void completeBusinessEvidenceWithoutCatalogCannotExport() {
        byte[] wardrobe = frame(576, proto(
                bytesField(2, proto(field(1, 42), field(5, 1))), field(32, 0)));
        byte[] photo = frame(637, proto(bytesField(2, proto(field(1, 123)))));
        JsonObject report = YkaCaptureAnalyzer.analyze(gameCapture(
                concat(frame(1, new byte[0]), wardrobe, photo),
                frame(143, proto(field(2, 0)))));
        Assert.assertEquals("partial", string(report, "analysis_status"));
        Assert.assertFalse(report.get("export_allowed").getAsBoolean());
        Assert.assertFalse(report.getAsJsonObject("verdict")
                .getAsJsonObject("requirements")
                .get("catalog_metadata_compatible").getAsBoolean());
        Assert.assertEquals("REPORT_ONLY", string(report.getAsJsonObject("verdict"),
                "data_quality"));
    }

    @Test public void completeCaptureIsReadableAndCompatibilityCatalogAudited() throws Exception {
        byte[] wardrobe = frame(576, proto(
                bytesField(2, proto(field(1, 42), field(5, 1))), field(32, 0)));
        byte[] photo = frame(637, proto(bytesField(2, proto(field(1, 123)))));
        byte[] pool = proto(field(1, 81), field(5, 7));
        byte[] lottery = frame(737, proto(field(2, 1), field(3, 0),
                bytesField(7, pool)));
        byte[] server = concat(frame(1, new byte[0]), wardrobe, photo, lottery);
        byte[] client = frame(143, proto(field(2, 0)));

        JsonObject report = analyzeGameCapture(server, client);
        Assert.assertEquals("readable", string(report, "analysis_status"));
        Assert.assertTrue(report.get("export_allowed").getAsBoolean());
        Assert.assertEquals("COMPLETE", string(report.getAsJsonObject("verdict"),
                "data_quality"));
        Assert.assertEquals("FULL", string(report.getAsJsonObject("verdict"),
                "export_policy"));
        JsonObject identity = report.getAsJsonObject("account_identity");
        Assert.assertEquals("observed_present", string(identity, "status"));
        Assert.assertEquals("100000000000001", string(identity, "account_id"));
        Assert.assertEquals("fixture", string(identity, "channel"));
        Assert.assertEquals("1", string(identity, "server_id"));
        Assert.assertEquals("framed_client_authentication",
                string(identity, "evidence_strength"));
        Assert.assertTrue(identity.get("observation_count").getAsInt() > 0);
        Assert.assertEquals(3, identity.getAsJsonArray("authentication_frame_types")
                .get(0).getAsInt());
        Assert.assertTrue(report.getAsJsonObject("verdict")
                .getAsJsonObject("requirements")
                .get("account_identity_consistent").getAsBoolean());
        Assert.assertTrue(report.getAsJsonObject("verdict")
                .getAsJsonObject("requirements")
                .get("photo_snapshot_complete").getAsBoolean());

        JsonObject wardrobeReport = report.getAsJsonObject("data_coverage")
                .getAsJsonObject("wardrobe_presence");
        Assert.assertEquals("observed_present", string(wardrobeReport, "status"));
        JsonObject catalog = wardrobeReport.getAsJsonObject("catalog");
        Assert.assertEquals("loaded", string(catalog, "status"));
        Assert.assertEquals("bundled_pool_catalog", string(catalog, "source"));
        Assert.assertEquals("B80AC4EADAD3E04F9BAC93E0FB3BBA189BD35226D56DC2D42C7FA4A68B541A65",
                string(catalog, "sha256"));
        Assert.assertEquals(10304, catalog.get("fashion_catalog_count").getAsInt());
        Assert.assertEquals("004B23BE4454685E237FB7859DA71703E2126F1268B367D58E9FEAA87B13019D",
                string(catalog, "pool_catalog_sha256"));

        JsonObject draw = report.getAsJsonObject("data_coverage")
                .getAsJsonObject("draw_count");
        Assert.assertTrue(draw.get("snapshot_observed").getAsBoolean());
        Assert.assertTrue(draw.get("snapshot_complete").getAsBoolean());
        Assert.assertEquals(7, draw.getAsJsonObject("by_pool_id").get("81").getAsInt());
        Assert.assertEquals(7, draw.getAsJsonObject("by_pool_key").get("wxz29").getAsInt());
        Assert.assertEquals(7, draw.getAsJsonObject("by_pool_key").get("wxf29").getAsInt());
        JsonObject mapping = draw.getAsJsonObject("pool_id_to_key_catalog");
        Assert.assertEquals("loaded", string(mapping, "status"));
        Assert.assertEquals(draw.getAsJsonObject("by_pool_key").size(),
                mapping.get("mapped_pool_count").getAsInt());
        Assert.assertEquals(0, mapping.get("unmapped_pool_count").getAsInt());

        YkaWechatImport.ImportResult imported =
                YkaWechatImport.generateImportCodeFromReport(report,
                        asset("YKAPoolCatalog.json"), true);
        YkaWechatImport.validateImportCode(imported.code);
        Assert.assertEquals(sourcePoolCount(), imported.records.size());

        String canonical = YkaExportCodec.canonicalizeJsonText(imported.code, false);

        YkaCompactCodec.Catalog compactCatalog = YkaCompactCodec.loadCatalog(
                asset("YKACompactCatalog.json"), asset("YKACompactRegistry.json"));
        String projected = YkaCompactCodec.projectCanonicalJson(canonical, compactCatalog);
        byte[] wire = YkaCompactCodec.encode(projected, compactCatalog, null);
        Assert.assertEquals(projected, YkaCompactCodec.decode(wire, compactCatalog));
        Assert.assertArrayEquals(wire,
                YkaExportCodec.decodeBase64(YkaExportCodec.encodeBase64(wire)));

        YkaAutoCaptureProcessor.Result automatic = YkaAutoCaptureProcessor.process(
                gameCapture(concat(server, frame(740, proto(field(2, 1),
                        field(6, 25571), field(6, 0), field(6, 0)))), client),
                asset("YKAPoolCatalog.json"),
                asset("YKACompactCatalog.json"));
        Assert.assertNotNull(automatic);
        YkaWechatImport.validateImportCode(automatic.canonicalJson);
        Assert.assertEquals(sourcePoolCount(),
                com.google.gson.JsonParser.parseString(automatic.canonicalJson)
                        .getAsJsonArray().size());
        Assert.assertEquals(YkaCompactCodec.projectCanonicalJson(
                        automatic.canonicalJson, compactCatalog),
                YkaCompactCodec.decode(YkaExportCodec.decodeBase64(
                        automatic.c2Base64), compactCatalog));
        Assert.assertEquals(automatic.canonicalJson,
                YkaAutoCaptureProcessor.clipboardPayload(automatic));
        Assert.assertTrue(YkaAutoCaptureProcessor.clipboardPayload(automatic)
                .startsWith("["));
        Assert.assertEquals(automatic.accountBindingSha256,
                YkaAutoCaptureProcessor.accountBindingSha256(
                        automatic.accountFingerprintSha256,
                        automatic.canonicalSha256, automatic.c2Base64Sha256));
        Assert.assertEquals("profile", automatic.parserMode);
        Assert.assertEquals(YkaAutoCaptureProcessor.SOURCE_BUILT_IN,
                automatic.assetProvenance);
    }

    @Test public void missingPhotoIsSafeDegradedAndAutomaticExportSucceeds()
            throws Exception {
        byte[] wardrobe = frame(576, proto(
                bytesField(2, proto(field(1, 42), field(5, 1))), field(32, 0)));
        byte[] pool = proto(field(1, 81), field(5, 7));
        byte[] lottery = frame(737, proto(field(2, 1), field(3, 0),
                bytesField(7, pool)));
        byte[] shot = frame(740, proto(field(2, 1), field(6, 25571),
                field(6, 0), field(6, 0)));
        byte[] client = frame(143, proto(field(2, 0)));
        byte[] capture = gameCapture(concat(frame(1, new byte[0]), wardrobe,
                lottery, shot), client);

        JsonObject report = YkaCaptureAnalyzer.analyze(capture,
                asset("YKAPoolCatalog.json"), asset("YKACompactCatalog.json"));
        JsonObject verdict = report.getAsJsonObject("verdict");
        Assert.assertEquals("readable", string(report, "analysis_status"));
        Assert.assertTrue(report.get("export_allowed").getAsBoolean());
        Assert.assertEquals("DEGRADED_SAFE", string(verdict, "data_quality"));
        Assert.assertEquals("SAFE_DEGRADED", string(verdict, "export_policy"));
        Assert.assertTrue(verdict.getAsJsonArray("limitations").toString()
                .contains("photo_snapshot_incomplete"));
        YkaWechatImport.validateImportCode(YkaWechatImport.generateImportCodeFromReport(
                report, asset("YKAPoolCatalog.json"), true).code);
        Assert.assertNotNull(YkaAutoCaptureProcessor.process(capture,
                asset("YKAPoolCatalog.json"), asset("YKACompactCatalog.json")));
    }

    @Test public void selectedShotSnapshotKeepsAnalyzerAndImporterConsistent()
            throws Exception {
        byte[] wardrobe = frame(576, proto(
                bytesField(2, proto(field(1, 42), field(5, 1))), field(32, 0)));
        byte[] lottery = frame(737, proto(field(2, 1), field(3, 0),
                bytesField(7, proto(field(1, 81), field(5, 7)))));
        byte[] validShot = frame(740, proto(field(2, 1), field(6, 25571),
                field(6, 1), field(6, 0)));
        byte[] errorShot = frame(740, proto(field(2, 1), field(3, 12)));
        byte[] client = frame(143, proto(field(2, 0)));
        byte[] validThenError = gameCapture(concat(frame(1, new byte[0]),
                wardrobe, lottery, validShot, errorShot), client);

        JsonObject report = YkaCaptureAnalyzer.analyze(validThenError,
                asset("YKAPoolCatalog.json"), asset("YKACompactCatalog.json"));
        JsonObject shot = report.getAsJsonObject("data_coverage")
                .getAsJsonObject("shot_src_unlocks");
        Assert.assertTrue(report.get("export_allowed").getAsBoolean());
        Assert.assertEquals(2, shot.get("observed_frames").getAsInt());
        Assert.assertEquals(1, shot.get("complete_frames").getAsInt());
        Assert.assertEquals(1, shot.get("ignored_frames").getAsInt());
        Assert.assertNotNull(YkaAutoCaptureProcessor.process(validThenError,
                asset("YKAPoolCatalog.json"), asset("YKACompactCatalog.json")));

        byte[] earlierShot = frame(740, proto(field(2, 1), field(6, 25571),
                field(6, 0), field(6, 0)));
        byte[] twoComplete = gameCapture(concat(frame(1, new byte[0]), wardrobe,
                lottery, earlierShot, validShot), client);
        JsonObject twoCompleteReport = YkaCaptureAnalyzer.analyze(twoComplete,
                asset("YKAPoolCatalog.json"), asset("YKACompactCatalog.json"));
        JsonObject twoCompleteEvidence = twoCompleteReport
                .getAsJsonObject("data_coverage")
                .getAsJsonObject("shot_src_unlocks");
        Assert.assertEquals(2, twoCompleteEvidence.get("complete_frames").getAsInt());
        Assert.assertEquals(1, twoCompleteEvidence.getAsJsonArray("records").size());
        Assert.assertNotNull(YkaAutoCaptureProcessor.process(twoComplete,
                asset("YKAPoolCatalog.json"), asset("YKACompactCatalog.json")));
    }

    @Test public void unobservedDrawCountIsStrictReportOnlyButCompatibilityCanExport()
            throws Exception {
        byte[] wardrobe = frame(576, proto(
                bytesField(2, proto(field(1, 42), field(5, 1))), field(32, 0)));
        byte[] photo = frame(637, proto(bytesField(2, proto(field(1, 123)))));
        byte[] shot = frame(740, proto(field(2, 1), field(6, 25571),
                field(6, 0), field(6, 0)));
        byte[] capture = gameCapture(concat(frame(1, new byte[0]), wardrobe,
                photo, shot), frame(143, proto(field(2, 0))));
        JsonObject report = YkaCaptureAnalyzer.analyze(capture,
                asset("YKAPoolCatalog.json"), asset("YKACompactCatalog.json"));
        JsonObject verdict = report.getAsJsonObject("verdict");
        Assert.assertEquals("partial", string(report, "analysis_status"));
        Assert.assertFalse(report.get("export_allowed").getAsBoolean());
        Assert.assertEquals("REPORT_ONLY", string(verdict, "data_quality"));
        Assert.assertTrue(verdict.getAsJsonArray("limitations").toString()
                .contains("draw_count_unobserved"));
        Assert.assertTrue(verdict.getAsJsonArray("blockers").toString()
                .contains("draw_count_unobserved"));
        Assert.assertFalse(verdict.getAsJsonObject("requirements")
                .get("draw_snapshot_observed").getAsBoolean());
        YkaAutoCaptureProcessor.Result compatible = YkaAutoCaptureProcessor.process(capture,
                asset("YKAPoolCatalog.json"), asset("YKACompactCatalog.json"));
        Assert.assertNotNull(compatible);
        Assert.assertTrue(compatible.warnings.stream().anyMatch(value ->
                value.contains("抽数") && value.contains("0")));
        try {
            YkaWechatImport.generateImportCodeFromReport(report,
                    asset("YKAPoolCatalog.json"));
            Assert.fail("unobserved draw count must not reach the importer");
        } catch(IllegalArgumentException expected) {
            Assert.assertTrue(expected.getMessage().contains("导出门槛"));
        }
    }

    @Test public void realCapture4_3FinalGameLoginAutoIsReadableAndDeterministic()
            throws Exception {
        byte[] pcapng = Files.readAllBytes(evidence("4.3-final-game-login-auto.pcapng"));
        JsonObject analyzed = YkaCaptureAnalyzer.analyze(pcapng,
                asset("YKAPoolCatalog.json"), asset("YKACompactCatalog.json"));
        Assert.assertTrue(analyzed.toString(), analyzed.get("export_allowed").getAsBoolean());
        Assert.assertEquals(analyzed.getAsJsonArray("observed_opcode_map").toString(),
                "profile", string(analyzed, "opcode_resolution"));
        YkaAutoCaptureProcessor.Result automatic = YkaAutoCaptureProcessor.process(
                pcapng, asset("YKAPoolCatalog.json"),
                asset("YKACompactCatalog.json"));
        Assert.assertNotNull(automatic);
        Assert.assertNotNull(automatic.canonicalJson);
        Assert.assertEquals("readable", string(automatic.report, "analysis_status"));
        Assert.assertEquals(sourcePoolCount(), automatic.report.getAsJsonObject("catalogs")
                .getAsJsonObject("pool_catalog").get("pool_count").getAsInt());
        Assert.assertEquals(compactBackgroundCount(), automatic.report.getAsJsonObject("catalogs")
                .getAsJsonObject("compact_catalog")
                .get("background_count").getAsInt());
        JsonObject shot = automatic.report.getAsJsonObject("data_coverage")
                .getAsJsonObject("shot_src_unlocks");
        Assert.assertEquals(1558, shot.get("record_count").getAsInt());
        Assert.assertEquals(740, shot.get("source_command").getAsInt());
        Assert.assertEquals(1558, shot.getAsJsonArray("owned_tmp_ids").size());
        int backgroundRows = 0;
        int ownedBackgroundRows = 0;
        JsonArray rows = com.google.gson.JsonParser.parseString(
                automatic.canonicalJson).getAsJsonArray();
        for(JsonElement rowElement : rows) {
            JsonArray row = rowElement.getAsJsonArray();
            if(row.size() == 2) {
                backgroundRows++;
                if(row.get(1).getAsInt() == 1)
                    ownedBackgroundRows++;
            }
        }
        Assert.assertEquals(compactBackgroundCount(), backgroundRows);
        Assert.assertEquals(0, ownedBackgroundRows);
        HistoricalCaptureGolden.assertAutomaticLogin(automatic);
    }

    @Test public void finalRuntimeCaptureMatchesDesktopCanonicalGolden()
            throws Exception {
        byte[] pcapng = Files.readAllBytes(finalRuntimeEvidence());
        YkaAutoCaptureProcessor.Result automatic = YkaAutoCaptureProcessor.process(
                pcapng, asset("YKAPoolCatalog.json"), asset("YKACompactCatalog.json"));
        Assert.assertNotNull(automatic);
        Assert.assertEquals("profile", string(automatic.report, "opcode_resolution"));
        JsonArray runtimeRows = com.google.gson.JsonParser.parseString(
                automatic.canonicalJson).getAsJsonArray();
        JsonArray lx29 = null;
        JsonArray pp29 = null;
        for(JsonElement rowElement : runtimeRows) {
            JsonArray row = rowElement.getAsJsonArray();
            String key = row.get(0).getAsString();
            if("lx29".equals(key))
                lx29 = row;
            else if("pp29".equals(key))
                pp29 = row;
        }
        Assert.assertEquals(com.google.gson.JsonParser.parseString(
                "[\"lx29\",40,0,\"\",[73,92,73,173,73,255]]"), lx29);
        Assert.assertEquals(com.google.gson.JsonParser.parseString(
                "[\"pp29\",40,1,\"\",[8,9,73,9,8,90]]"), pp29);
        HistoricalCaptureGolden.assertFinalLogin(automatic);
    }

    @Test public void missingIdentityDoesNotReplaceOtherContentBlockers() throws Exception {
        byte[] wardrobe = frame(576, proto(
                bytesField(2, proto(field(1, 42), field(5, 1))), field(32, 0)));
        byte[] photo = frame(637, proto(bytesField(2, proto(field(1, 123)))));
        byte[] server = concat(frame(1, new byte[0]), wardrobe, photo);
        byte[] client = frame(143, proto(field(2, 0)));
        JsonObject report = YkaCaptureAnalyzer.analyze(gameCaptureRaw(server, client),
                asset("YKAPoolCatalog.json"), asset("YKACompactCatalog.json"));
        Assert.assertEquals("partial", string(report, "analysis_status"));
        Assert.assertFalse(report.get("export_allowed").getAsBoolean());
        Assert.assertEquals("observed_absent", string(
                report.getAsJsonObject("account_identity"), "status"));
        Assert.assertTrue(report.getAsJsonObject("verdict")
                .getAsJsonObject("requirements")
                .get("account_identity_consistent").getAsBoolean());
        Assert.assertFalse(report.getAsJsonObject("verdict")
                .getAsJsonObject("requirements")
                .get("account_identity_required").getAsBoolean());
        Assert.assertEquals("REPORT_ONLY", string(report.getAsJsonObject("verdict"),
                "data_quality"));
        Assert.assertFalse(report.getAsJsonObject("verdict").getAsJsonArray("blockers")
                .toString().contains("account_identity_missing"));
        Assert.assertTrue(report.getAsJsonObject("verdict").getAsJsonArray("limitations")
                .toString().contains("account_identity_unobserved"));
    }

    @Test public void completeCaptureWithoutAccountIdentityExportsAsUnbound()
            throws Exception {
        byte[] wardrobe = frame(576, proto(
                bytesField(2, proto(field(1, 42), field(5, 1))), field(32, 0)));
        byte[] lottery = frame(737, proto(field(2, 1), field(3, 0),
                bytesField(7, proto(field(1, 81), field(5, 7)))));
        byte[] shot = frame(740, proto(field(2, 1), field(6, 25571),
                field(6, 0), field(6, 0)));
        byte[] capture = gameCaptureRaw(concat(frame(1, new byte[0]), wardrobe,
                lottery, shot), frame(143, proto(field(2, 0))));

        JsonObject report = YkaCaptureAnalyzer.analyze(capture,
                asset("YKAPoolCatalog.json"), asset("YKACompactCatalog.json"));

        Assert.assertEquals("readable", string(report, "analysis_status"));
        Assert.assertTrue(report.get("export_allowed").getAsBoolean());
        Assert.assertEquals("observed_absent", string(
                report.getAsJsonObject("account_identity"), "status"));
        Assert.assertEquals("DEGRADED_SAFE", string(report.getAsJsonObject("verdict"),
                "data_quality"));
        YkaAutoCaptureProcessor.Result automatic = YkaAutoCaptureProcessor.process(
                capture, asset("YKAPoolCatalog.json"), asset("YKACompactCatalog.json"));
        Assert.assertNotNull(automatic);
        Assert.assertEquals("", automatic.accountId);
        Assert.assertEquals("", automatic.accountFingerprintSha256);
        Assert.assertEquals(YkaAutoCaptureProcessor.BINDING_WARDROBE_ONLY,
                automatic.accountBindingMode);
        Assert.assertEquals(automatic.accountBindingSha256,
                YkaAutoCaptureProcessor.wardrobeBindingSha256(
                        automatic.canonicalSha256, automatic.c2Base64Sha256));
    }

    @Test public void conflictingAccountIdentitiesUseDedicatedBlocker() throws Exception {
        byte[] first = "100000000000001$fixture@1".getBytes(StandardCharsets.US_ASCII);
        byte[] second = "100000000000002$fixture@1".getBytes(StandardCharsets.US_ASCII);
        byte[] client = concat(frame(3, concat(compact(first.length), first)),
                frame(3, concat(compact(second.length), second)));
        JsonObject report = YkaCaptureAnalyzer.analyze(
                gameCaptureRaw(frame(1, new byte[0]), client),
                asset("YKAPoolCatalog.json"), asset("YKACompactCatalog.json"));
        Assert.assertEquals("conflict", string(report.getAsJsonObject("account_identity"),
                "status"));
        String blockers = report.getAsJsonObject("verdict").getAsJsonArray("blockers")
                .toString();
        Assert.assertTrue(blockers.contains("account_identity_conflicted"));
        Assert.assertFalse(blockers.contains("account_identity_missing\""));
    }

    @Test public void unframedAccountTextCannotBindExport() throws Exception {
        byte[] wardrobe = frame(576, proto(
                bytesField(2, proto(field(1, 42), field(5, 1))), field(32, 0)));
        byte[] photo = frame(637, proto(bytesField(2, proto(field(1, 123)))));
        byte[] account = frame(1,
                "100000000000001$fixture@1".getBytes(StandardCharsets.US_ASCII));
        JsonObject report = YkaCaptureAnalyzer.analyze(gameCaptureRaw(
                        concat(frame(1, new byte[0]), wardrobe, photo), account),
                asset("YKAPoolCatalog.json"), asset("YKACompactCatalog.json"));
        Assert.assertEquals("partial", string(report, "analysis_status"));
        Assert.assertFalse(report.get("export_allowed").getAsBoolean());
        Assert.assertEquals("observed_absent", string(
                report.getAsJsonObject("account_identity"), "status"));
    }

    @Test public void observedButIncompleteDrawSnapshotBlocksExport() throws Exception {
        byte[] wardrobe = frame(576, proto(
                bytesField(2, proto(field(1, 42), field(5, 1))), field(32, 0)));
        byte[] photo = frame(637, proto(bytesField(2, proto(field(1, 123)))));
        byte[] incompletePool = proto(field(1, 81));
        byte[] lottery = frame(737, proto(field(2, 1), field(3, 0),
                bytesField(7, incompletePool)));
        JsonObject report = analyzeGameCapture(
                concat(frame(1, new byte[0]), wardrobe, photo, lottery),
                frame(143, proto(field(2, 0))));
        Assert.assertEquals("partial", string(report, "analysis_status"));
        Assert.assertFalse(report.get("export_allowed").getAsBoolean());
        Assert.assertFalse(report.getAsJsonObject("verdict")
                .getAsJsonObject("requirements")
                .get("draw_evidence_non_conflicting").getAsBoolean());
        Assert.assertEquals("REPORT_ONLY", string(report.getAsJsonObject("verdict"),
                "data_quality"));
    }

    @Test public void invalidBundledCatalogIsInstrumentationUnreadable() throws Exception {
        String compact = asset("YKACompactCatalog.json");
        String invalid = compact.replaceFirst(
                "\"content_sha256\":\"[0-9a-fA-F]{64}\"",
                "\"content_sha256\":\"0000000000000000000000000000000000000000000000000000000000000000\"");
        Assert.assertFalse(compact.equals(invalid));
        byte[] server = concat(frame(1, new byte[0]),
                frame(576, proto(bytesField(2, proto(field(1, 42), field(5, 1))),
                        field(32, 0))),
                frame(637, proto(bytesField(2, proto(field(1, 123))))));
        JsonObject report = YkaCaptureAnalyzer.analyze(gameCapture(server,
                frame(143, proto(field(2, 0)))), asset("YKAPoolCatalog.json"), invalid);
        Assert.assertEquals("instrumentation_unreadable",
                string(report, "analysis_status"));
        Assert.assertFalse(report.get("export_allowed").getAsBoolean());
    }

    @Test public void seaDrawSnapshotRetainsObservedCountInCompatibilityC2() throws Exception {
        byte[] direct = drawSnapshot(shortDrawPool(4), countedDrawPool(81, 7),
                shortDrawPool(5));
        byte[] reordered = drawSnapshot(shortDrawPool(5), shortDrawPool(4),
                countedDrawPool(81, 7));
        String poolCatalog = asset("YKAPoolCatalog.json");
        String compactCatalog = asset("YKACompactCatalog.json");
        YkaCompactCodec.Catalog c2Catalog = YkaCompactCodec.loadCatalog(
                compactCatalog, asset("YKACompactRegistry.json"));
        for(byte[] lottery : List.of(frame(737, direct), frame(34, wrapped(737, reordered)))) {
            // Do not reuse a complete, older snapshot when the new one is partial.
            byte[] previous = frame(737, drawSnapshot(countedDrawPool(4, 11),
                    countedDrawPool(81, 12)));
            byte[] capture = drawSnapshotCapture(concat(previous, lottery),
                    "com.archosaur.sea.yslzm.gp");
            JsonObject report = YkaCaptureAnalyzer.analyze(capture, poolCatalog, compactCatalog);
            Assert.assertEquals("profile", string(report, "opcode_resolution"));
            Assert.assertFalse(report.get("export_allowed").getAsBoolean());
            JsonObject draw = drawEvidence(report);
            Assert.assertEquals("partial", string(draw, "status"));
            Assert.assertTrue(draw.get("snapshot_observed").getAsBoolean());
            Assert.assertFalse(draw.get("snapshot_complete").getAsBoolean());
            JsonObject knownCounts = draw.getAsJsonObject("by_pool_id");
            Assert.assertEquals(1, knownCounts.size());
            Assert.assertEquals(7, knownCounts.get("81").getAsInt());
            JsonArray missing = draw.getAsJsonArray("missing_amount_pool_ids");
            Assert.assertEquals(2, missing.size());
            Assert.assertTrue(missing.contains(new JsonPrimitive(4)));
            Assert.assertTrue(missing.contains(new JsonPrimitive(5)));

            byte[] liveCapture = YkaPcapNgPortFilter.retainTcpPorts(capture,
                    Collections.singleton(9227));
            YkaAutoCaptureProcessor.Result result =
                    YkaAutoCaptureProcessor.process(liveCapture, poolCatalog, compactCatalog);
            Assert.assertNotNull(result);
            Assert.assertTrue(YkaCompatibilityMode.isApplied(result.report));
            Assert.assertTrue(result.warnings.stream().anyMatch(warning -> warning.contains("SEA")));
            Assert.assertFalse(result.c2Base64.isEmpty());
            String decoded = YkaCompactCodec.decode(YkaExportCodec.decodeBase64(
                    result.c2Base64), c2Catalog);
            JsonArray row = YkaWechatImport.parseImportRows(decoded).asList().stream()
                    .map(JsonElement::getAsJsonArray)
                    .filter(value -> "wxz29".equals(value.get(0).getAsString()))
                    .findFirst().orElseThrow();
            Assert.assertEquals(7, row.get(1).getAsInt());
        }
    }

    @Test public void completeSessionBeforeACutOffBlockStillExports() throws Exception {
        byte[] whole = drawSnapshotCapture(frame(737, drawSnapshot(
                countedDrawPool(4, 3), countedDrawPool(81, 7))), "com.zulong.yslzm");
        // The first five bytes of another enhanced packet block.
        byte[] cut = concat(whole, new byte[]{6, 0, 0, 0, (byte)0x84});
        int length = YkaPcapNgPortFilter.lengthWithoutCutOffBlock(cut);
        Assert.assertEquals(whole.length, length);
        JsonObject report = YkaCaptureAnalyzer.analyze(cut, length,
                asset("YKAPoolCatalog.json"), asset("YKACompactCatalog.json"), null, null);
        Assert.assertTrue(report.get("export_allowed").getAsBoolean());
        Assert.assertEquals(YkaCaptureAnalyzer.captureSha256(whole),
                report.getAsJsonObject("capture").get("sha256").getAsString());
    }

    @Test public void seaDrawShapeRequiresSeaPacketAttribution() throws Exception {
        byte[] lottery = frame(737, drawSnapshot(
                shortDrawPool(4), countedDrawPool(81, 7), shortDrawPool(5)));
        String poolCatalog = asset("YKAPoolCatalog.json");
        String compactCatalog = asset("YKACompactCatalog.json");
        byte[] mixedUid = drawSnapshotCapture(lottery, "com.archosaur.sea.yslzm.gp");
        // Last EPB carries client data. Change its UID comment, leaving the server
        // data and the SEA mapping untouched, to exercise mixed attribution.
        int lastUidDigit = mixedUid.length - 6; // one padding byte, then block length
        Assert.assertEquals('5', mixedUid[lastUidDigit]);
        mixedUid[lastUidDigit] = '6';
        for(byte[] capture : List.of(drawSnapshotCapture(lottery, null),
                drawSnapshotCapture(lottery, "com.zulong.yslzm"), mixedUid)) {
            JsonObject report = YkaCaptureAnalyzer.analyze(capture, poolCatalog, compactCatalog);
            assertDrawSnapshotUnvalidated(report);
            Assert.assertNull(YkaAutoCaptureProcessor.process(capture, poolCatalog, compactCatalog));
        }
    }

    @Test public void seaDrawShapeDoesNotValidateMalformedOrUnknownCommands() throws Exception {
        byte[] four = shortDrawPool(4);
        byte[] five = shortDrawPool(5);
        byte[] countedPool = countedDrawPool(81, 7);
        String poolCatalog = asset("YKAPoolCatalog.json");
        String compactCatalog = asset("YKACompactCatalog.json");
        for(byte[] invalid : List.of(
                drawSnapshot(four, countedPool),
                drawSnapshot(four, five),
                drawSnapshot(four, proto(field(1, 5), field(2, 0)), countedPool),
                drawSnapshot(four, five, countedPool, countedDrawPool(4, 0)),
                drawSnapshot(four, five, concat(countedPool, field(5, 99))),
                drawSnapshot(four, five, countedPool, new byte[]{0x08}))) {
            byte[] capture = drawSnapshotCapture(frame(737, invalid), "com.archosaur.sea.yslzm.gp");
            assertDrawSnapshotUnvalidated(YkaCaptureAnalyzer.analyze(
                    capture, poolCatalog, compactCatalog));
        }
        byte[] unknown = drawSnapshotCapture(frame(1601, drawSnapshot(four, five, countedPool)),
                "com.archosaur.sea.yslzm.gp");
        JsonObject draw = drawEvidence(YkaCaptureAnalyzer.analyze(
                unknown, poolCatalog, compactCatalog));
        Assert.assertFalse(draw.get("snapshot_observed").getAsBoolean());
        Assert.assertEquals(0, draw.getAsJsonObject("by_pool_id").size());
    }

    private static JsonObject drawEvidence(JsonObject report) {
        return report.getAsJsonObject("data_coverage").getAsJsonObject("draw_count");
    }

    private static void assertDrawSnapshotUnvalidated(JsonObject report) {
        Assert.assertEquals("profile_unvalidated", string(report, "opcode_resolution"));
        JsonArray blockers = report.getAsJsonObject("verdict").getAsJsonArray("blockers");
        Assert.assertTrue(blockers.contains(new JsonPrimitive("opcode_mapping_unvalidated")));
        Assert.assertFalse(YkaCompatibilityMode.apply(report, true)
                .get("export_allowed").getAsBoolean());
    }

    private static byte[] drawSnapshotCapture(byte[] lotteryFrame, String packageName) {
        byte[] wardrobe = frame(576, proto(
                bytesField(2, proto(field(1, 42), field(5, 1))), field(32, 0)));
        byte[] photo = frame(637, proto(bytesField(2, proto(field(1, 123)))));
        byte[] shot = frame(740, proto(field(2, 1), field(6, 25571),
                field(6, 0), field(6, 0)));
        return gameCapture(concat(frame(1, new byte[0]), wardrobe, photo, lotteryFrame, shot),
                frame(143, proto(field(2, 0))), packageName);
    }

    private static byte[] drawSnapshot(byte[]... poolRows) {
        byte[][] fields = new byte[2 + poolRows.length][];
        fields[0] = field(2, 1);
        fields[1] = field(3, 0);
        for(int i = 0; i < poolRows.length; i++)
            fields[2 + i] = bytesField(7, poolRows[i]);
        return proto(fields);
    }

    private static byte[] shortDrawPool(int poolId) {
        return proto(field(1, poolId), field(2, 1));
    }

    private static byte[] countedDrawPool(int poolId, int count) {
        return proto(field(1, poolId), field(2, 1), field(3, 0), field(4, 0), field(5, count));
    }

    @Test public void profileCannotBindDifferentCatalogBundle() throws Exception {
        String profile = asset("YKACompatibilityProfiles.json")
                .replace("\"catalog_bundle_id\":\"00000007\"",
                        "\"catalog_bundle_id\":\"00000008\"");
        JsonObject report = YkaCaptureAnalyzer.analyze(
                gameCapture(frame(1, new byte[0]), new byte[0]),
                asset("YKAPoolCatalog.json"), asset("YKACompactCatalog.json"), profile);

        Assert.assertEquals("instrumentation_unreadable",
                string(report, "analysis_status"));
        Assert.assertFalse(report.get("export_allowed").getAsBoolean());
    }

    @Test public void drawAfterSnapshotIsStaleDrawEvidenceNotAnUnvalidatedMapping()
            throws Exception {
        byte[] snapshot = proto(field(2, 1), field(3, 0),
                bytesField(7, proto(field(1, 81), field(5, 7))));
        byte[] draw = proto(field(2, 2), field(3, 0), field(4, 81), field(5, 1),
                bytesField(6, packed(1, 42)));
        byte[] server = concat(frame(1, new byte[0]),
                frame(576, proto(bytesField(2, proto(field(1, 42), field(5, 1))),
                        field(32, 0))),
                frame(737, snapshot), frame(737, draw));
        JsonObject report = analyzeGameCapture(server, frame(143, proto(field(2, 0))));

        // Drawing while capturing used to block export as "opcode_mapping_unvalidated",
        // which compatibility mode cannot relax.
        Assert.assertEquals("profile", string(report, "opcode_resolution"));
        String blockers = report.getAsJsonObject("verdict").getAsJsonArray("blockers")
                .toString();
        Assert.assertFalse(blockers, blockers.contains("opcode_mapping_unvalidated"));
        Assert.assertTrue(blockers, blockers.contains("draw_evidence_conflicted_or_incomplete"));
        Assert.assertEquals(1, report.getAsJsonObject("data_coverage")
                .getAsJsonObject("draw_count").get("draws_after_snapshot").getAsLong());
        JsonObject compat = YkaCompatibilityMode.apply(report, true);
        Assert.assertTrue(compat.get("export_allowed").getAsBoolean());
    }

    @Test public void malformedWardrobeFragmentMakesTheSnapshotIncomplete() throws Exception {
        byte[] first = proto(bytesField(2, proto(field(1, 101), field(5, 1))), field(32, 1));
        // Wire type 3 is unsupported: the middle fragment's protobuf is incomplete.
        byte[] middle = concat(proto(bytesField(2, proto(field(1, 102), field(5, 1))),
                field(32, 2)), new byte[]{0x0b});
        byte[] last = proto(bytesField(2, proto(field(1, 103), field(5, 1))), field(32, 0));
        byte[] server = concat(frame(1, new byte[0]), frame(576, first),
                frame(576, middle), frame(576, last));
        JsonObject report = analyzeGameCapture(server, frame(143, proto(field(2, 0))));

        // The resolver used to drop the malformed fragment silently, so the remaining
        // two fragments were reported as a complete wardrobe.
        JsonObject wardrobe = report.getAsJsonObject("data_coverage")
                .getAsJsonObject("wardrobe_presence");
        Assert.assertFalse(wardrobe.get("snapshot_complete").getAsBoolean());
        Assert.assertFalse(report.get("export_allowed").getAsBoolean());
    }

    private static JsonObject analyzeGameCapture(byte[] server, byte[] client)
            throws Exception {
        server = concat(server, frame(740, proto(field(2, 1), field(6, 25571),
                field(6, 0), field(6, 0))));
        return YkaCaptureAnalyzer.analyze(gameCapture(server, client),
                asset("YKAPoolCatalog.json"), asset("YKACompactCatalog.json"));
    }

    private static byte[] gameCapture(byte[] server, byte[] client) {
        return gameCapture(server, client, null);
    }

    private static byte[] gameCapture(byte[] server, byte[] client, String packageName) {
        byte[] identity = "100000000000001$fixture@1".getBytes(StandardCharsets.US_ASCII);
        byte[] authentication = frame(3, concat(compact(identity.length), identity));
        return gameCaptureRaw(9227, server, concat(authentication, client), packageName);
    }

    private static byte[] gameCaptureRaw(byte[] server, byte[] client) {
        return gameCaptureRaw(9227, server, client);
    }

    private static byte[] gameCaptureRaw(int serverPort, byte[] server, byte[] client) {
        return gameCaptureRaw(serverPort, server, client, null);
    }

    private static byte[] gameCaptureRaw(int serverPort, byte[] server, byte[] client,
                                         String packageName) {
        return pcap(packageName,
                tcp(true, 100, 0x02, serverPort, new byte[0]),
                tcp(false, 200, 0x12, serverPort, new byte[0]),
                tcp(true, 101, 0x10, serverPort, new byte[0]),
                tcp(false, 201, 0x18, serverPort, server),
                tcp(true, 101, 0x18, serverPort, client));
    }

    private static String asset(String name) throws Exception {
        return new String(Files.readAllBytes(Path.of("src/main/assets/yka", name)),
                StandardCharsets.UTF_8);
    }

    private static int sourcePoolCount() throws Exception {
        return com.google.gson.JsonParser.parseString(asset("YKAPoolCatalog.json"))
                .getAsJsonObject().getAsJsonArray("pools").size();
    }

    private static int compactBackgroundCount() throws Exception {
        return com.google.gson.JsonParser.parseString(asset("YKACompactCatalog.json"))
                .getAsJsonObject().getAsJsonArray("background").size();
    }

    private static Path evidence(String name) {
        Path cwd = Path.of(System.getProperty("user.dir")).toAbsolutePath().normalize();
        Path local = cwd.resolve("evidence").resolve("mumu")
                .resolve("instance9-yslzm-20260721").resolve(name);
        Path selected = local;
        if(!Files.isRegularFile(selected) && cwd.getParent() != null)
            selected = cwd.getParent().resolve("evidence").resolve("mumu")
                    .resolve("instance9-yslzm-20260721").resolve(name);
        if(!Files.isRegularFile(selected) && cwd.getParent() != null)
            selected = cwd.getParent().resolve("YKAPhone-ver1.0-Preview")
                    .resolve("evidence").resolve("mumu")
                    .resolve("instance9-yslzm-20260721").resolve(name);
        if(!Files.isRegularFile(selected) && cwd.getParent() != null
                && cwd.getParent().getParent() != null)
            selected = cwd.getParent().getParent()
                    .resolve("YKAPhone-ver1.0-Preview")
                    .resolve("evidence").resolve("mumu")
                    .resolve("instance9-yslzm-20260721").resolve(name);
        return HistoricalCaptureGolden.requireAvailable(selected);
    }

    private static Path finalRuntimeEvidence() {
        Path cwd = Path.of(System.getProperty("user.dir")).toAbsolutePath().normalize();
        Path local = cwd.resolve("evidence").resolve("mumu")
                .resolve("instance9-yslzm-20260722-beta3-final")
                .resolve("archive").resolve("superseded-runtime-runs")
                .resolve("runtime-final").resolve("YKAPhone-live-final.pcapng");
        Path selected = local;
        if(!Files.isRegularFile(selected) && cwd.getParent() != null)
            selected = cwd.getParent().resolve("evidence")
                    .resolve("mumu")
                    .resolve("instance9-yslzm-20260722-beta3-final")
                    .resolve("archive").resolve("superseded-runtime-runs")
                    .resolve("runtime-final").resolve(
                            "YKAPhone-live-final.pcapng");
        if(!Files.isRegularFile(selected) && cwd.getParent() != null)
            selected = cwd.getParent().resolve("YKAPhone-ver1.0-Preview")
                    .resolve("evidence").resolve("mumu")
                    .resolve("instance9-yslzm-20260722-beta3-final")
                    .resolve("archive").resolve("superseded-runtime-runs")
                    .resolve("runtime-final").resolve(
                            "YKAPhone-live-final.pcapng");
        if(!Files.isRegularFile(selected) && cwd.getParent() != null
                && cwd.getParent().getParent() != null)
            selected = cwd.getParent().getParent()
                    .resolve("YKAPhone-ver1.0-Preview")
                    .resolve("evidence").resolve("mumu")
                    .resolve("instance9-yslzm-20260722-beta3-final")
                    .resolve("archive").resolve("superseded-runtime-runs")
                    .resolve("runtime-final").resolve(
                            "YKAPhone-live-final.pcapng");
        return HistoricalCaptureGolden.requireAvailable(selected);
    }

    private static String string(JsonObject object, String key) {
        return object.get(key).getAsString();
    }

    private static byte[] pcap(byte[]... packets) {
        return pcap(null, packets);
    }

    private static byte[] pcap(String packageName, byte[]... packets) {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        writeInt(output, 0x0A0D0D0A);
        writeInt(output, 28);
        writeInt(output, 0x1A2B3C4D);
        writeInt(output, 1);
        writeInt(output, -1);
        writeInt(output, -1);
        writeInt(output, 28);
        writeInt(output, 1);
        writeInt(output, 20);
        writeInt(output, 101);
        writeInt(output, 0);
        writeInt(output, 20);
        byte[] packetOptions = new byte[0];
        if(packageName != null) {
            int uid = 12345;
            byte[] packageBytes = packageName.getBytes(StandardCharsets.US_ASCII);
            // PCAPdroid custom UID mapping block as defined in pcap_dump.h.
            int mapLength = (26 + packageBytes.length + 3) & ~3;
            writeInt(output, 0xBAD);
            writeInt(output, mapLength);
            writeInt(output, 62652);
            writeInt(output, 0x00010001); // version 1, UID map type 1, reserved byte 0
            writeInt(output, uid);
            output.write(packageBytes.length);
            output.write(0); // no app display name
            output.write(packageBytes, 0, packageBytes.length);
            for(int index = 26 + packageBytes.length; index < mapLength; index++)
                output.write(0);
            writeInt(output, mapLength);
            byte[] comment = ("u-" + uid).getBytes(StandardCharsets.US_ASCII);
            int optionLength = (4 + comment.length + 3) & ~3;
            packetOptions = ByteBuffer.allocate(optionLength).order(ByteOrder.LITTLE_ENDIAN)
                    .putShort((short)1).putShort((short)comment.length).put(comment).array();
        }
        for(byte[] packet : packets) {
            int paddedLength = (packet.length + 3) & ~3;
            int blockLength = 32 + paddedLength + packetOptions.length;
            writeInt(output, 6);
            writeInt(output, blockLength);
            writeInt(output, 0);
            writeInt(output, 0);
            writeInt(output, 0);
            writeInt(output, packet.length);
            writeInt(output, packet.length);
            output.write(packet, 0, packet.length);
            for(int index = packet.length; index < paddedLength; index++)
                output.write(0);
            output.write(packetOptions, 0, packetOptions.length);
            writeInt(output, blockLength);
        }
        return output.toByteArray();
    }

    private static byte[] tcp(boolean fromClient, int sequence, int flags,
                              int serverPort, byte[] body) {
        return tcp(fromClient, sequence, flags, 40000, serverPort, body);
    }

    private static byte[] tcp(boolean fromClient, int sequence, int flags,
                              int clientPort, int serverPort, byte[] body) {
        byte[] packet = new byte[20 + 20 + body.length];
        packet[0] = 0x45;
        packet[2] = (byte)(packet.length >>> 8);
        packet[3] = (byte)packet.length;
        packet[8] = 64;
        packet[9] = 6;
        byte[] source = fromClient ? new byte[]{10, 0, 0, 1} : new byte[]{10, 0, 0, 2};
        byte[] destination = fromClient ? new byte[]{10, 0, 0, 2} : new byte[]{10, 0, 0, 1};
        System.arraycopy(source, 0, packet, 12, 4);
        System.arraycopy(destination, 0, packet, 16, 4);
        int tcp = 20;
        int sourcePort = fromClient ? clientPort : serverPort;
        int destinationPort = fromClient ? serverPort : clientPort;
        packet[tcp] = (byte)(sourcePort >>> 8);
        packet[tcp + 1] = (byte)sourcePort;
        packet[tcp + 2] = (byte)(destinationPort >>> 8);
        packet[tcp + 3] = (byte)destinationPort;
        packet[tcp + 4] = (byte)(sequence >>> 24);
        packet[tcp + 5] = (byte)(sequence >>> 16);
        packet[tcp + 6] = (byte)(sequence >>> 8);
        packet[tcp + 7] = (byte)sequence;
        packet[tcp + 12] = 0x50;
        packet[tcp + 13] = (byte)flags;
        System.arraycopy(body, 0, packet, 40, body.length);
        return packet;
    }

    private static byte[] frame(int type, byte[] payload) {
        return concat(compact(type), compact(payload.length), payload);
    }

    private static byte[] proto(byte[]... fields) {
        return concat(fields);
    }

    private static byte[] field(int number, long value) {
        return protoVarint((long)number << 3, value);
    }

    private static byte[] bytesField(int number, byte[] value) {
        return concat(protoVarint((long)number << 3 | 2, value.length), value);
    }

    private static byte[] wrapped(int command, byte[] payload) {
        byte[] inner = concat(new byte[]{(byte)command, (byte)(command >>> 8)}, payload);
        return concat(compact(inner.length), inner);
    }

    private static byte[] packed(long... values) {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        for(long value : values)
            writeVarint(output, value);
        return output.toByteArray();
    }

    private static byte[] mppcLiterals(byte[] input) {
        StringBuilder bits = new StringBuilder();
        for(byte raw : input) {
            int value = raw & 0xff;
            if(value < 0x80) {
                bits.append('0');
                appendBits(bits, value, 7);
            } else {
                bits.append("10");
                appendBits(bits, value & 0x7f, 7);
            }
        }
        bits.append("1111000000");
        while((bits.length() & 7) != 0) bits.append('0');
        byte[] output = new byte[bits.length() / 8];
        for(int index = 0; index < output.length; index++)
            output[index] = (byte)Integer.parseInt(
                    bits.substring(index * 8, index * 8 + 8), 2);
        return output;
    }

    private static void appendBits(StringBuilder output, int value, int count) {
        for(int bit = count - 1; bit >= 0; bit--)
            output.append(((value >>> bit) & 1) == 0 ? '0' : '1');
    }

    private static byte[] compact(long value) {
        if(value < 128)
            return new byte[]{(byte)value};
        if(value < 16384)
            return new byte[]{(byte)(0x80 | (value >> 8)), (byte)value};
        throw new IllegalArgumentException("test compact value is too large");
    }

    private static byte[] protoVarint(long key, long value) {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        writeVarint(output, key);
        writeVarint(output, value);
        return output.toByteArray();
    }

    private static void writeVarint(ByteArrayOutputStream output, long value) {
        while(value >= 128) {
            output.write((byte)(value | 0x80));
            value >>>= 7;
        }
        output.write((byte)value);
    }

    private static byte[] concat(byte[]... values) {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        for(byte[] value : values)
            output.write(value, 0, value.length);
        return output.toByteArray();
    }

    private static void writeInt(ByteArrayOutputStream output, int value) {
        byte[] bytes = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN)
                .putInt(value).array();
        output.write(bytes, 0, bytes.length);
    }
}
