package com.emanuelef.remote_capture.yka.pipeline;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;

/** Export-layer projection for incomplete wardrobe captures. Strict evidence remains untouched. */
public final class YkaCompatibilityMode {
    private static final Set<String> RELAXABLE = new LinkedHashSet<>(Arrays.asList(
            "transport_capture_incomplete", "wardrobe_snapshot_incomplete",
            "standard_wardrobe_incomplete", "draw_evidence_conflicted_or_incomplete",
            "draw_count_unobserved", "shot_src_snapshot_incomplete",
            "background_ownership_unknown"));
    private YkaCompatibilityMode() {}

    public static JsonObject apply(JsonObject strictReport, boolean enabled) {
        if (strictReport == null) throw new IllegalArgumentException("report must not be null");
        JsonObject out = shallowCopy(strictReport);
        if (strictReport.has("verdict") && strictReport.get("verdict").isJsonObject())
            out.add("verdict", strictReport.getAsJsonObject("verdict").deepCopy());
        JsonObject marker = new JsonObject();
        marker.addProperty("enabled", enabled);
        marker.addProperty("applied", false);
        marker.addProperty("zero_fill_missing", true);
        marker.addProperty("missing_value", 0);
        marker.addProperty("conflict_resolution",
                "last_successfully_decoded_value_with_canonical_source_priority");
        marker.addProperty("strict_requirements_preserved", true);
        marker.addProperty("account_identity_guard", "unchanged");
        JsonArray relaxed = new JsonArray();
        marker.add("relaxed_blockers", relaxed);
        out.add("compatibility_mode", marker);
        if (!enabled || !hasWardrobeEvidence(out)) return out;

        JsonObject verdict = out.has("verdict") && out.get("verdict").isJsonObject()
                ? out.getAsJsonObject("verdict") : new JsonObject();
        JsonArray blockers = verdict.has("blockers") && verdict.get("blockers").isJsonArray()
                ? verdict.getAsJsonArray("blockers") : new JsonArray();
        JsonArray kept = new JsonArray();
        for (JsonElement e : blockers) {
            String value = e.isJsonPrimitive() ? e.getAsString() : e.toString();
            if (RELAXABLE.contains(value)) relaxed.add(value); else kept.add(e.deepCopy());
        }
        verdict.add("blockers", kept);
        marker.addProperty("account_identity_guard", contains(blockers, "account_identity_conflicted") ? "blocked" : "unchanged");
        boolean applied = relaxed.size() > 0 && kept.size() == 0;
        if (applied) {
            out.addProperty("analysis_status", "readable");
            out.addProperty("export_allowed", true);
            verdict.addProperty("status", "readable");
            verdict.addProperty("data_quality", "DEGRADED_COMPATIBILITY");
            verdict.addProperty("export_policy", "COMPATIBILITY_ZERO_FILL");
            JsonArray limitations = verdict.has("limitations") && verdict.get("limitations").isJsonArray()
                    ? verdict.getAsJsonArray("limitations") : new JsonArray();
            if (!contains(limitations, "compatibility_zero_fill_enabled")) limitations.add("compatibility_zero_fill_enabled");
            verdict.add("limitations", limitations);
            marker.addProperty("applied", true);
        }
        out.add("verdict", verdict);
        return out;
    }

    private static JsonObject shallowCopy(JsonObject source) {
        JsonObject copy = new JsonObject();
        for (Map.Entry<String, JsonElement> entry : source.entrySet())
            copy.add(entry.getKey(), entry.getValue());
        return copy;
    }

    public static boolean isCompatibilityReport(JsonObject report) {
        return report != null && report.has("compatibility_mode")
                && report.get("compatibility_mode").isJsonObject()
                && report.getAsJsonObject("compatibility_mode").get("applied") != null
                && report.getAsJsonObject("compatibility_mode").get("applied").getAsBoolean();
    }
    public static boolean isApplied(JsonObject report) { return isCompatibilityReport(report); }

    private static boolean hasWardrobeEvidence(JsonObject report) {
        if (!report.has("data_coverage") || !report.get("data_coverage").isJsonObject()) return false;
        JsonObject cov = report.getAsJsonObject("data_coverage");
        if (!cov.has("wardrobe_presence") || !cov.get("wardrobe_presence").isJsonObject()) return false;
        JsonObject w = cov.getAsJsonObject("wardrobe_presence");
        if (booleanValue(w, "snapshot_observed")) return true;
        return w.has("fashions") && w.get("fashions").isJsonArray() && w.getAsJsonArray("fashions").size() > 0;
    }
    private static boolean contains(JsonArray array, String target) {
        for (JsonElement element : array) {
            if (element.isJsonPrimitive() && target.equals(element.getAsString()))
                return true;
        }
        return false;
    }

    private static boolean booleanValue(JsonObject object, String key) {
        return object.has(key) && object.get(key).isJsonPrimitive()
                && object.getAsJsonPrimitive(key).isBoolean()
                && object.get(key).getAsBoolean();
    }

}
