package com.emanuelef.remote_capture.yka.pipeline;

import com.emanuelef.remote_capture.yka.export.YkaCompactCodec;
import com.emanuelef.remote_capture.yka.export.YkaExportCodec;
import com.emanuelef.remote_capture.yka.capture.YkaAutoCaptureProcessor;
import com.emanuelef.remote_capture.yka.importer.YkaWechatImport;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import org.junit.Assert;
import org.junit.Assume;
import org.junit.Test;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

public class YkaCaptureAnalyzerTest {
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

        JsonObject report = YkaCaptureAnalyzer.analyze(
                gameCaptureRaw(movedPort, server, client),
                asset("YKAPoolCatalog.json"), asset("YKACompactCatalog.json"),
                asset("YKACompatibilityProfiles.json"));

        Assert.assertTrue(report.toString(), report.get("export_allowed").getAsBoolean());
        Assert.assertEquals("content_fallback", string(report, "opcode_resolution"));
        Assert.assertEquals(1, report.getAsJsonObject("capture")
                .get("candidate_flow_count").getAsInt());
        Assert.assertEquals(shiftedAuth, report.getAsJsonObject("account_identity")
                .get("authentication_frame_type").getAsInt());
        Assert.assertTrue(report.getAsJsonObject("data_coverage")
                .getAsJsonObject("wardrobe_presence")
                .get("standard_wardrobe_complete").getAsBoolean());
        Assert.assertTrue(report.getAsJsonObject("data_coverage")
                .getAsJsonObject("draw_count").get("snapshot_complete").getAsBoolean());
        Assert.assertTrue(report.getAsJsonObject("data_coverage")
                .getAsJsonObject("shot_src_unlocks")
                .get("snapshot_complete").getAsBoolean());
    }

    @Test public void contentFallbackRejectsBusinessWithoutAccountIdentity()
            throws Exception {
        byte[] wardrobe = proto(bytesField(2, proto(field(1, 42), field(5, 1))),
                field(32, 0));
        byte[] server = concat(frame(902, new byte[0]),
                frame(903, wrapped(1600, wardrobe)));
        JsonObject report = YkaCaptureAnalyzer.analyze(
                gameCaptureRaw(44333, server, frame(901, proto(field(2, 0)))),
                asset("YKAPoolCatalog.json"), asset("YKACompactCatalog.json"),
                asset("YKACompatibilityProfiles.json"));
        Assert.assertEquals("not_triggered", string(report, "analysis_status"));
        Assert.assertEquals(0, report.getAsJsonObject("capture")
                .get("candidate_flow_count").getAsInt());
    }

    @Test public void malformedCaptureIsInstrumentationUnreadable() {
        JsonObject report = YkaCaptureAnalyzer.analyze(new byte[]{1, 2, 3});
        Assert.assertEquals("instrumentation_unreadable",
                string(report, "analysis_status"));
        Assert.assertFalse(report.get("export_allowed").getAsBoolean());
        Assert.assertTrue(report.has("failure"));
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
        JsonObject report = analyzeGameCapture(
                concat(frame(1, new byte[0]), bad, good, photo),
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
        Assert.assertTrue(selection.get("recovered_after_closed_decode_error").getAsBoolean());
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
    }

    @Test public void completeCaptureIsReadableAndCatalogAudited() throws Exception {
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
        JsonObject identity = report.getAsJsonObject("account_identity");
        Assert.assertEquals("observed_present", string(identity, "status"));
        Assert.assertEquals("100000000000001", string(identity, "account_id"));
        Assert.assertEquals("fixture", string(identity, "channel"));
        Assert.assertEquals("1", string(identity, "server_id"));
        Assert.assertEquals("framed_client_authentication",
                string(identity, "evidence_strength"));
        Assert.assertTrue(identity.get("observation_count").getAsInt() > 0);
        Assert.assertEquals(3, identity.get("authentication_frame_type").getAsInt());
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
        Assert.assertEquals("01577A460786FB65978EAA9A11B9511726CF659BEFE3F937D2CD8FF17D536F18",
                string(catalog, "sha256"));
        Assert.assertEquals(9530, catalog.get("fashion_catalog_count").getAsInt());
        Assert.assertEquals("96B541485183E2E8DB6F80D799F3749336481AD2FEB765B115D1190C5E342D12",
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
                        asset("YKAPoolCatalog.json"));
        YkaWechatImport.validateImportCode(imported.code);
        Assert.assertEquals(YkaWechatImport.POOL_COUNT, imported.records.size());

        String canonical = YkaExportCodec.canonicalizeJsonText(imported.code, false);
        String j1 = YkaExportCodec.encodeJ1(canonical);
        Assert.assertEquals(canonical, YkaExportCodec.decodeJ1(j1));

        YkaCompactCodec.Catalog compactCatalog = YkaCompactCodec.loadCatalog(
                asset("YKACompactCatalog.json"), asset("YKACompactRegistry.json"));
        byte[] wire = YkaCompactCodec.encode(canonical, compactCatalog, null);
        Assert.assertEquals(canonical, YkaCompactCodec.decode(wire, compactCatalog));
        Assert.assertArrayEquals(wire,
                YkaExportCodec.decodeBase64(YkaExportCodec.encodeBase64(wire)));
        Assert.assertArrayEquals(wire,
                YkaExportCodec.decodeBase4096(YkaExportCodec.encodeBase4096(wire)));

        YkaAutoCaptureProcessor.Result automatic = YkaAutoCaptureProcessor.process(
                gameCapture(concat(server, frame(740, proto(field(2, 1),
                        field(6, 25571), field(6, 0), field(6, 0)))), client),
                asset("YKAPoolCatalog.json"),
                asset("YKACompactCatalog.json"));
        Assert.assertNotNull(automatic);
        YkaWechatImport.validateImportCode(automatic.canonicalJson);
        Assert.assertEquals(YkaWechatImport.POOL_COUNT,
                com.google.gson.JsonParser.parseString(automatic.canonicalJson)
                        .getAsJsonArray().size());
        Assert.assertEquals(automatic.canonicalJson,
                YkaExportCodec.decodeJ1(automatic.j1));
        Assert.assertEquals(automatic.canonicalJson,
                YkaAutoCaptureProcessor.clipboardPayload(automatic));
        Assert.assertFalse(YkaAutoCaptureProcessor.clipboardPayload(automatic)
                .startsWith("J1:"));
        Assert.assertEquals(automatic.accountBindingSha256,
                YkaAutoCaptureProcessor.accountBindingSha256(
                        automatic.accountFingerprintSha256,
                        automatic.canonicalSha256, automatic.j1Sha256));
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
        Assert.assertEquals(329, automatic.report.getAsJsonObject("catalogs")
                .getAsJsonObject("pool_catalog").get("pool_count").getAsInt());
        Assert.assertEquals(126, automatic.report.getAsJsonObject("catalogs")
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
        Assert.assertEquals(126, backgroundRows);
        Assert.assertEquals(0, ownedBackgroundRows);
        Assert.assertEquals(9539,
                automatic.canonicalJson.getBytes(StandardCharsets.UTF_8).length);
        Assert.assertEquals(
                "8705F1447D2290807A50119FCE0CE28B284C295A692B3976FEE768BF0864AECA",
                automatic.canonicalSha256);
    }

    @Test public void finalRuntimeCaptureMatchesDesktopCanonicalGolden()
            throws Exception {
        byte[] pcapng = Files.readAllBytes(finalRuntimeEvidence());
        YkaAutoCaptureProcessor.Result automatic = YkaAutoCaptureProcessor.process(
                pcapng, asset("YKAPoolCatalog.json"), asset("YKACompactCatalog.json"));
        Assert.assertNotNull(automatic);
        Assert.assertEquals("profile", string(automatic.report, "opcode_resolution"));
        Assert.assertEquals(9541,
                automatic.canonicalJson.getBytes(StandardCharsets.UTF_8).length);
        Assert.assertEquals(
                "F3EB41A084FDBE4B294E46896FF58ABBE90081A6316FC7BF079655CAC0A93A90",
                automatic.canonicalSha256);
    }

    @Test public void completeCaptureWithoutAccountIdentityCannotExport() throws Exception {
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
        Assert.assertFalse(report.getAsJsonObject("verdict")
                .getAsJsonObject("requirements")
                .get("account_identity_consistent").getAsBoolean());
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
    }

    @Test public void invalidBundledCatalogIsInstrumentationUnreadable() throws Exception {
        String compact = asset("YKACompactCatalog.json");
        String invalid = compact.replace(
                "1bb7c176273646800933c686e8a3c57ca021b981a03cad3030f0c547203a0ec3",
                "0000000000000000000000000000000000000000000000000000000000000000");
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

    @Test public void profileCannotBindDifferentCatalogBundle() throws Exception {
        String profile = asset("YKACompatibilityProfiles.json")
                .replace("00000102", "00000101");
        JsonObject report = YkaCaptureAnalyzer.analyze(
                gameCapture(frame(1, new byte[0]), new byte[0]),
                asset("YKAPoolCatalog.json"), asset("YKACompactCatalog.json"), profile);

        Assert.assertEquals("instrumentation_unreadable",
                string(report, "analysis_status"));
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
        byte[] identity = "100000000000001$fixture@1".getBytes(StandardCharsets.US_ASCII);
        byte[] authentication = frame(3, concat(compact(identity.length), identity));
        return gameCaptureRaw(server, concat(authentication, client));
    }

    private static byte[] gameCaptureRaw(byte[] server, byte[] client) {
        return gameCaptureRaw(9227, server, client);
    }

    private static byte[] gameCaptureRaw(int serverPort, byte[] server, byte[] client) {
        return pcap(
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

    private static Path evidence(String name) {
        Path cwd = Path.of(System.getProperty("user.dir")).toAbsolutePath().normalize();
        Path local = cwd.resolve("evidence").resolve("mumu")
                .resolve("instance9-yslzm-20260721").resolve(name);
        Path selected = Files.isRegularFile(local) ? local
                : cwd.getParent() == null ? local
                : cwd.getParent().resolve("evidence").resolve("mumu")
                        .resolve("instance9-yslzm-20260721").resolve(name);
        Assume.assumeTrue("private integration evidence is not in the source repository",
                Files.isRegularFile(selected));
        return selected;
    }

    private static Path finalRuntimeEvidence() {
        Path cwd = Path.of(System.getProperty("user.dir")).toAbsolutePath().normalize();
        Path local = cwd.resolve("evidence").resolve("mumu")
                .resolve("instance9-yslzm-20260722-beta3-final")
                .resolve("archive").resolve("superseded-runtime-runs")
                .resolve("runtime-final").resolve("YKAPhone-live-final.pcapng");
        Path selected = Files.isRegularFile(local) ? local
                : cwd.getParent() == null ? local : cwd.getParent().resolve("evidence")
                .resolve("mumu").resolve("instance9-yslzm-20260722-beta3-final")
                .resolve("archive").resolve("superseded-runtime-runs")
                .resolve("runtime-final").resolve("YKAPhone-live-final.pcapng");
        Assume.assumeTrue("private integration evidence is not in the source repository",
                Files.isRegularFile(selected));
        return selected;
    }

    private static String string(JsonObject object, String key) {
        return object.get(key).getAsString();
    }

    private static byte[] pcap(byte[]... packets) {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        writeInt(output, 0x0A0D0D0A);
        writeInt(output, 28);
        writeInt(output, 0x1A2B3C4D);
        writeInt(output, 0x00010000);
        writeInt(output, -1);
        writeInt(output, -1);
        writeInt(output, 28);
        writeInt(output, 1);
        writeInt(output, 20);
        writeInt(output, 101);
        writeInt(output, 0);
        writeInt(output, 20);
        for(byte[] packet : packets) {
            int paddedLength = (packet.length + 3) & ~3;
            writeInt(output, 6);
            writeInt(output, 32 + paddedLength);
            writeInt(output, 0);
            writeInt(output, 0);
            writeInt(output, 0);
            writeInt(output, packet.length);
            writeInt(output, packet.length);
            output.write(packet, 0, packet.length);
            for(int index = packet.length; index < paddedLength; index++)
                output.write(0);
            writeInt(output, 32 + paddedLength);
        }
        return output.toByteArray();
    }

    private static byte[] tcp(boolean fromClient, int sequence, int flags,
                              int serverPort, byte[] body) {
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
        int sourcePort = fromClient ? 40000 : serverPort;
        int destinationPort = fromClient ? serverPort : 40000;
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
