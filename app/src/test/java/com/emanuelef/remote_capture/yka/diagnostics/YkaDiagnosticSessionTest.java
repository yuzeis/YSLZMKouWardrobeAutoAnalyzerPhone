package com.emanuelef.remote_capture.yka.diagnostics;

import com.emanuelef.remote_capture.yka.compat.YkaCompatSnapshot;
import com.google.gson.JsonParser;

import org.junit.Assert;
import org.junit.Test;

import java.util.Arrays;

public class YkaDiagnosticSessionTest {
    @Test public void diagnosticStateNamesAndOrderMatchPersistedMilestones() {
        Assert.assertArrayEquals(new String[]{
                "START_REQUESTED", "VPN_PERMISSION", "FGS_STARTED", "TUN_ESTABLISHED",
                "NATIVE_LOOP", "FIRST_PACKET", "FIRST_TARGET_PACKET", "FIRST_YKA_FRAME",
                "EXPORTED", "FAILED"
        }, Arrays.stream(YkaDiagnosticState.values()).map(Enum::name).toArray(String[]::new));
    }

    @Test public void legacyFailedHistoryRoundTripsWithCompatibilitySnapshot() {
        String legacy = """
                {
                  "schema": "yka-diagnostic.v1",
                  "session_id": "legacy-session",
                  "started_at": "2026-08-02T00:00:00Z",
                  "state": "FAILED",
                  "timeline": [
                    {"state": "START_REQUESTED", "at": "2026-08-02T00:00:00Z"},
                    {"state": "TUN_ESTABLISHED", "at": "2026-08-02T00:00:01Z"},
                    {"state": "FAILED", "at": "2026-08-02T00:00:02Z",
                     "detail": "NATIVE_LOOP_FD_INVALID"}
                  ],
                  "compatibility": {
                    "snapshot": {
                      "stage": "FAILED",
                      "failure_from_stage": "TUN_ESTABLISHED",
                      "failure_type": "NATIVE_LOOP_FD_INVALID",
                      "tun_established": true,
                      "native_loop_running": false,
                      "first_packet_seen": false,
                      "first_yka_frame_seen": false
                    },
                    "diagnosis": "NATIVE_LOOP_FAILED"
                  }
                }
                """;

        YkaDiagnosticSession restored = YkaDiagnosticSession.fromJson(legacy);

        Assert.assertEquals(YkaDiagnosticState.FAILED, restored.getState());
        Assert.assertEquals(JsonParser.parseString(legacy),
                JsonParser.parseString(restored.toJson()));
    }

    @Test public void publicJsonRoundTripsForPersistentHistory() {
        YkaDiagnosticSession original = new YkaDiagnosticSession(
                "session-roundtrip", "2026-08-02T00:00:00Z");
        original.put("traffic", "bytes", 123L);
        original.transition(YkaDiagnosticState.FIRST_PACKET, "packet");

        YkaDiagnosticSession restored = YkaDiagnosticSession.fromJson(original.toJson());

        Assert.assertEquals("session-roundtrip", restored.getSessionId());
        Assert.assertEquals(YkaDiagnosticState.FIRST_PACKET, restored.getState());
        Assert.assertTrue(restored.toJson().contains("\"bytes\": 123"));
    }

    @Test public void reservedSectionsCannotOverwriteDiagnosticEnvelope() {
        YkaDiagnosticSession session = new YkaDiagnosticSession(
                "session-reserved", "2026-08-02T00:00:00Z");
        for(String section : new String[]{"schema", "session_id", "started_at",
                "state", "timeline"}) {
            try {
                session.put(section, "value", "attacker-controlled");
                Assert.fail("expected reserved section rejection: " + section);
            } catch(IllegalArgumentException expected) {
                Assert.assertTrue(expected.getMessage().contains("reserved"));
            }
        }
        Assert.assertEquals("session-reserved", session.toMap().get("session_id"));
        Assert.assertEquals(YkaDiagnosticState.START_REQUESTED.name(),
                session.toMap().get("state"));
    }
    @Test public void recordsMilestonesAndAllRequiredSections() {
        YkaDiagnosticSession session = new YkaDiagnosticSession("s-1", "2026-08-02T00:00:00Z");
        session.transition(YkaDiagnosticState.VPN_PERMISSION);
        session.transition(YkaDiagnosticState.FGS_STARTED);
        session.transition(YkaDiagnosticState.TUN_ESTABLISHED);
        session.transition(YkaDiagnosticState.NATIVE_LOOP);
        session.transition(YkaDiagnosticState.FIRST_PACKET);
        session.transition(YkaDiagnosticState.FIRST_TARGET_PACKET);
        session.transition(YkaDiagnosticState.FIRST_YKA_FRAME);
        session.put("app", "version", "Ver1.2");
        session.put("game", "package", "com.zulong.yslzm");
        session.put("device", "model", "test");
        session.put("config", "sha256", "abc");
        session.put("traffic", "bytes", 1234);
        session.put("analysis", "status", "complete");
        session.put("clipboard", "readback_ok", true);
        session.put("cleanup", "temporary_files", 0);
        session.transition(YkaDiagnosticState.EXPORTED);

        String json = session.toJson();
        Assert.assertTrue(json.contains("\"schema\": \"yka-diagnostic.v1\""));
        Assert.assertTrue(json.contains("FIRST_YKA_FRAME"));
        Assert.assertTrue(json.contains("FIRST_TARGET_PACKET"));
        Assert.assertTrue(json.contains("\"traffic\""));
        Assert.assertTrue(session.summary().contains("1234"));
    }

    @Test public void errorMovesSessionToFailedAndKeepsStackTrace() {
        YkaDiagnosticSession session = new YkaDiagnosticSession("s-2", null);
        session.recordError("DecodeException", "bad frame", "at parser(Test.java:1)");
        Assert.assertEquals(YkaDiagnosticState.FAILED, session.getState());
        Assert.assertTrue(session.toJson().contains("parser(Test.java:1)"));
        Assert.assertTrue(session.toJson().contains("bad frame"));
        Assert.assertFalse(session.summary().contains("bad frame"));
    }

    @Test public void summarySharesOnlyTypedCountsKnownCodesAndRelativeTimes() {
        YkaDiagnosticSession session = new YkaDiagnosticSession("private-id", "2026-12-01T01:00:00Z");
        session.put("traffic", "packets_received", 28);
        session.put("traffic", "bytes_sent", "private-data");
        session.put("analysis", "terminal_path", "retained_after_timeout");
        session.put("analysis", "pending_input_bytes", 1536L);
        session.put("upload", "state", "private-host");
        session.put("device", "id", "private-device");
        session.put("upload", "case_code", "private-case");
        session.transition(YkaDiagnosticState.FIRST_PACKET, "private-detail");
        com.google.gson.JsonObject saved = JsonParser.parseString(session.toJson()).getAsJsonObject();
        for(com.google.gson.JsonElement row : saved.getAsJsonArray("timeline"))
            row.getAsJsonObject().addProperty("at", "2026-12-01T01:00:02.350Z");
        String summary = YkaDiagnosticSession.fromJson(saved.toString()).summary();
        com.google.gson.JsonObject result = JsonParser.parseString(summary).getAsJsonObject();
        Assert.assertEquals(2350, result.getAsJsonObject("elapsed_ms").get("FIRST_PACKET").getAsInt());
        Assert.assertEquals(28, result.getAsJsonObject("traffic").get("packets_received").getAsInt());
        Assert.assertEquals(1536, result.getAsJsonObject("analysis").get("pending_input_bytes").getAsInt());
        Assert.assertEquals("retained_after_timeout",
                result.getAsJsonObject("analysis").get("terminal_path").getAsString());
        Assert.assertFalse(result.has("upload"));
        Assert.assertFalse(summary.contains("private-"));
        Assert.assertFalse(summary.contains("2026-12-01"));
    }

    @Test public void exportedSessionIsTerminal() {
        YkaDiagnosticSession session = new YkaDiagnosticSession("s-3", null);
        session.transition(YkaDiagnosticState.EXPORTED);
        try {
            session.transition(YkaDiagnosticState.FAILED);
            Assert.fail("expected terminal state rejection");
        } catch (IllegalStateException expected) {
            // expected
        }
    }

    @Test public void milestonesCannotMoveBackwards() {
        YkaDiagnosticSession session = new YkaDiagnosticSession("s-4", null);
        session.transition(YkaDiagnosticState.NATIVE_LOOP);
        try {
            session.transition(YkaDiagnosticState.TUN_ESTABLISHED);
            Assert.fail("expected monotonic state rejection");
        } catch(IllegalStateException expected) {
            // expected
        }
        Assert.assertEquals(YkaDiagnosticState.NATIVE_LOOP, session.getState());
    }

    @Test public void failedSessionIsTerminal() {
        YkaDiagnosticSession session = new YkaDiagnosticSession("s-5", null);
        session.transition(YkaDiagnosticState.FAILED, "startup_failed");
        try {
            session.transition(YkaDiagnosticState.EXPORTED);
            Assert.fail("expected terminal state rejection");
        } catch(IllegalStateException expected) {
            // expected
        }
        Assert.assertEquals(YkaDiagnosticState.FAILED, session.getState());
    }

    @Test public void managerFailureSnapshotRecordsActualFailureBoundary() {
        YkaCompatSnapshot running = new YkaCompatSnapshot.Builder()
                .stage(YkaDiagnosticState.TUN_ESTABLISHED)
                .tunEstablished(true)
                .build();

        YkaCompatSnapshot failed = YkaDiagnosticManager.markFailedSnapshot(
                running, "NATIVE_LOOP_FD_INVALID");

        Assert.assertEquals(YkaDiagnosticState.FAILED, failed.stage);
        Assert.assertEquals(YkaDiagnosticState.TUN_ESTABLISHED, failed.failureFromStage);
        Assert.assertEquals("NATIVE_LOOP_FD_INVALID", failed.failureType);
        Assert.assertTrue(failed.tunEstablished);
        Assert.assertFalse(failed.nativeLoopRunning);
        Assert.assertEquals("FAILED", failed.asMap().get("stage"));
        Assert.assertEquals("TUN_ESTABLISHED", failed.asMap().get("failure_from_stage"));
    }
}
