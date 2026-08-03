package com.emanuelef.remote_capture.yka.diagnostics;

import com.emanuelef.remote_capture.yka.compat.YkaCompatSnapshot;
import com.emanuelef.remote_capture.yka.compat.YkaCompatStage;

import org.junit.Assert;
import org.junit.Test;

import java.util.List;
import java.util.Map;

public class YkaDiagnosticSessionTest {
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
        Assert.assertTrue(session.summary().contains("bad frame"));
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
                .stage(YkaCompatStage.TUN_ESTABLISHED)
                .build();

        YkaCompatSnapshot failed = YkaDiagnosticManager.markFailedSnapshot(
                running, "NATIVE_LOOP_FD_INVALID");

        Assert.assertEquals(YkaCompatStage.FAILED, failed.stage);
        Assert.assertEquals(YkaCompatStage.TUN_ESTABLISHED, failed.failureFromStage);
        Assert.assertEquals("NATIVE_LOOP_FD_INVALID", failed.failureType);
    }
}
