package com.emanuelef.remote_capture.yka.pipeline;

import com.google.gson.*;
import org.junit.Test;
import static org.junit.Assert.*;

public class YkaCompatibilityModeTest {
    @Test public void disabledReturnsDeepCopyAndKeepsStrictEvidence() {
        JsonObject report = new JsonObject(); report.addProperty("analysis_status", "partial");
        JsonObject out = YkaCompatibilityMode.apply(report, false);
        assertFalse(YkaCompatibilityMode.isApplied(out));
        assertFalse(out == report);
        assertEquals("partial", out.get("analysis_status").getAsString());
    }

    @Test public void projectionSharesLargeEvidenceButCopiesVerdictAndBlockers() {
        JsonObject report = reportWithWardrobe(true);
        JsonObject evidence = new JsonObject();
        evidence.addProperty("payload", "large");
        report.add("large_evidence", evidence);
        JsonObject verdict = report.getAsJsonObject("verdict");
        JsonArray blockers = verdict.getAsJsonArray("blockers");
        blockers.add("wardrobe_snapshot_incomplete");

        JsonObject out = YkaCompatibilityMode.apply(report, true);

        assertSame(evidence, out.get("large_evidence"));
        assertNotSame(verdict, out.get("verdict"));
        assertNotSame(blockers, out.getAsJsonObject("verdict").get("blockers"));
        out.getAsJsonObject("verdict").getAsJsonArray("blockers")
                .add("changed_after_projection");
        assertEquals(1, blockers.size());
    }
    @Test public void wardrobeEvidenceRelaxesOnlyKnownBlockers() {
        JsonObject report = new JsonObject(); report.addProperty("analysis_status", "partial"); report.addProperty("export_allowed", false);
        JsonObject cov = new JsonObject(); JsonObject w = new JsonObject(); w.addProperty("status", "observed_present"); w.addProperty("snapshot_observed", true); w.add("fashions", new JsonArray()); cov.add("wardrobe_presence", w); report.add("data_coverage", cov);
        JsonObject verdict = new JsonObject(); JsonArray blockers = new JsonArray(); blockers.add("wardrobe_snapshot_incomplete"); blockers.add("catalog_metadata_unavailable_or_incompatible"); verdict.add("blockers", blockers); report.add("verdict", verdict);
        JsonObject out = YkaCompatibilityMode.apply(report, true);
        assertFalse(YkaCompatibilityMode.isApplied(out));
        assertEquals(1, out.getAsJsonObject("verdict").getAsJsonArray("blockers").size());
        assertEquals("catalog_metadata_unavailable_or_incompatible", out.getAsJsonObject("verdict").getAsJsonArray("blockers").get(0).getAsString());
    }

    @Test public void observedEmptyWardrobeCanUseCompatibilityProjection() {
        JsonObject report = reportWithWardrobe(true);
        JsonArray blockers = report.getAsJsonObject("verdict")
                .getAsJsonArray("blockers");
        blockers.add("transport_capture_incomplete");
        blockers.add("wardrobe_snapshot_incomplete");
        blockers.add("standard_wardrobe_incomplete");
        blockers.add("draw_count_unobserved");
        blockers.add("shot_src_snapshot_incomplete");
        blockers.add("background_ownership_unknown");

        JsonObject out = YkaCompatibilityMode.apply(report, true);

        assertTrue(YkaCompatibilityMode.isApplied(out));
        assertTrue(out.get("export_allowed").getAsBoolean());
        assertEquals("readable", out.get("analysis_status").getAsString());
        assertEquals("COMPATIBILITY_ZERO_FILL", out.getAsJsonObject("verdict")
                .get("export_policy").getAsString());
        assertTrue(out.getAsJsonObject("verdict").getAsJsonArray("blockers").isEmpty());
        assertFalse("strict source report must stay unchanged",
                report.get("export_allowed").getAsBoolean());
    }

    @Test public void noWardrobeEvidenceNeverCreatesAnAllZeroAccount() {
        JsonObject report = reportWithWardrobe(false);
        report.getAsJsonObject("verdict").getAsJsonArray("blockers")
                .add("wardrobe_snapshot_incomplete");

        JsonObject out = YkaCompatibilityMode.apply(report, true);

        assertFalse(YkaCompatibilityMode.isApplied(out));
        assertFalse(out.get("export_allowed").getAsBoolean());
        assertEquals(1, out.getAsJsonObject("verdict")
                .getAsJsonArray("blockers").size());
    }

    @Test public void statusWithoutDecodedWardrobeEvidenceCannotCreateAllZeroExport() {
        JsonObject report = reportWithWardrobe(false);
        JsonObject wardrobe = report.getAsJsonObject("data_coverage")
                .getAsJsonObject("wardrobe_presence");
        wardrobe.addProperty("status", "observed_present");
        wardrobe.addProperty("snapshot_messages", 1);
        report.getAsJsonObject("verdict").getAsJsonArray("blockers")
                .add("wardrobe_snapshot_incomplete");

        JsonObject out = YkaCompatibilityMode.apply(report, true);

        assertFalse(YkaCompatibilityMode.isApplied(out));
        assertFalse(out.get("export_allowed").getAsBoolean());
    }

    @Test public void accountAndOpcodeConflictsRemainHardBlockers() {
        JsonObject report = reportWithWardrobe(true);
        JsonArray blockers = report.getAsJsonObject("verdict")
                .getAsJsonArray("blockers");
        blockers.add("wardrobe_snapshot_incomplete");
        blockers.add("account_identity_conflicted");
        blockers.add("opcode_mapping_ambiguous");

        JsonObject out = YkaCompatibilityMode.apply(report, true);

        assertFalse(YkaCompatibilityMode.isApplied(out));
        assertFalse(out.get("export_allowed").getAsBoolean());
        assertEquals(2, out.getAsJsonObject("verdict")
                .getAsJsonArray("blockers").size());
        assertEquals("blocked", out.getAsJsonObject("compatibility_mode")
                .get("account_identity_guard").getAsString());
    }

    @Test public void protocolAndInstrumentationBlockersRemainHard() {
        JsonObject report = reportWithWardrobe(true);
        JsonArray blockers = report.getAsJsonObject("verdict")
                .getAsJsonArray("blockers");
        blockers.add("wardrobe_snapshot_incomplete");
        blockers.add("protocol_stream_unreadable");
        blockers.add("instrumentation_unreadable");

        JsonObject out = YkaCompatibilityMode.apply(report, true);

        assertFalse(YkaCompatibilityMode.isApplied(out));
        assertFalse(out.get("export_allowed").getAsBoolean());
        assertEquals(2, out.getAsJsonObject("verdict")
                .getAsJsonArray("blockers").size());
    }

    private static JsonObject reportWithWardrobe(boolean observed) {
        JsonObject report = new JsonObject();
        report.addProperty("analysis_status", "partial");
        report.addProperty("export_allowed", false);
        JsonObject wardrobe = new JsonObject();
        wardrobe.addProperty("status", observed ? "observed_absent" : "unobserved");
        wardrobe.addProperty("snapshot_observed", observed);
        wardrobe.addProperty("snapshot_messages", observed ? 1 : 0);
        wardrobe.add("fashions", new JsonArray());
        JsonObject coverage = new JsonObject();
        coverage.add("wardrobe_presence", wardrobe);
        report.add("data_coverage", coverage);
        JsonObject verdict = new JsonObject();
        verdict.add("blockers", new JsonArray());
        verdict.add("limitations", new JsonArray());
        report.add("verdict", verdict);
        return report;
    }
}
