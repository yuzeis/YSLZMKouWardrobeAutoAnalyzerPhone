package com.emanuelef.remote_capture.yka.diagnostics;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * In-memory, structured diagnostics for one capture. This class does not read
 * device state itself; callers explicitly provide the fields they are allowed
 * to collect, which keeps unrelated personal data out of the report.
 */
public final class YkaDiagnosticSession {
    private static final Gson GSON = new GsonBuilder().setPrettyPrinting().create();
    private static final String SCHEMA = "yka-diagnostic.v1";
    private static final Set<String> RESERVED_SECTIONS = Collections.unmodifiableSet(
            new HashSet<>(Arrays.asList("schema", "session_id", "started_at",
                    "state", "timeline")));

    private final String sessionId;
    private final String startedAt;
    private final List<Map<String, Object>> timeline = new ArrayList<>();
    private final Map<String, Map<String, Object>> sections = new LinkedHashMap<>();
    private YkaDiagnosticState state = YkaDiagnosticState.START_REQUESTED;

    public YkaDiagnosticSession() {
        this(UUID.randomUUID().toString(), Instant.now().toString());
    }

    public YkaDiagnosticSession(String sessionId, String startedAt) {
        if (sessionId == null || sessionId.trim().isEmpty()) {
            throw new IllegalArgumentException("sessionId must not be empty");
        }
        this.sessionId = sessionId;
        this.startedAt = startedAt == null ? Instant.now().toString() : startedAt;
        transition(YkaDiagnosticState.START_REQUESTED, null);
    }

    public synchronized String getSessionId() {
        return sessionId;
    }

    public synchronized YkaDiagnosticState getState() {
        return state;
    }

    public synchronized void transition(YkaDiagnosticState next) {
        transition(next, null);
    }

    public synchronized void transition(YkaDiagnosticState next, String detail) {
        if (next == null) {
            throw new IllegalArgumentException("state must not be null");
        }
        if (isTerminal(state) && next != state)
            throw new IllegalStateException("a completed diagnostic session is terminal");
        if (next != YkaDiagnosticState.FAILED && next.ordinal() < state.ordinal())
            throw new IllegalStateException("diagnostic states must be monotonic");
        state = next;
        Map<String, Object> event = new LinkedHashMap<>();
        event.put("state", next.name());
        event.put("at", Instant.now().toString());
        if (detail != null && !detail.isEmpty()) event.put("detail", detail);
        timeline.add(event);
    }

    private static boolean isTerminal(YkaDiagnosticState value) {
        return value == YkaDiagnosticState.EXPORTED || value == YkaDiagnosticState.FAILED;
    }

    public synchronized void put(String section, String field, Object value) {
        if (section == null || section.trim().isEmpty() || field == null || field.trim().isEmpty()) {
            throw new IllegalArgumentException("section and field must not be empty");
        }
        if(RESERVED_SECTIONS.contains(section))
            throw new IllegalArgumentException("reserved diagnostic section: " + section);
        Map<String, Object> values = sections.get(section);
        if (values == null) {
            values = new LinkedHashMap<>();
            sections.put(section, values);
        }
        values.put(field, value);
    }

    public synchronized void recordError(String type, String message, String stackTrace) {
        put("errors", "type", type);
        put("errors", "message", message);
        put("errors", "stack_trace", stackTrace);
        if (state != YkaDiagnosticState.EXPORTED) transition(YkaDiagnosticState.FAILED, type);
    }

    public String toJson() {
        return GSON.toJson(toMap());
    }

    public static YkaDiagnosticSession fromJson(String json) {
        try {
            JsonElement parsed = JsonParser.parseString(json);
            if(!parsed.isJsonObject())
                throw new IllegalArgumentException("diagnostic JSON must be an object");
            JsonObject root = parsed.getAsJsonObject();
            String sessionId = root.get("session_id").getAsString();
            String startedAt = root.has("started_at")
                    ? root.get("started_at").getAsString() : null;
            YkaDiagnosticSession session = new YkaDiagnosticSession(sessionId, startedAt);
            session.timeline.clear();
            session.sections.clear();
            session.state = YkaDiagnosticState.valueOf(root.get("state").getAsString());
            if(root.has("timeline") && root.get("timeline").isJsonArray()) {
                for(JsonElement event : root.getAsJsonArray("timeline")) {
                    @SuppressWarnings("unchecked")
                    Map<String, Object> value = GSON.fromJson(event, Map.class);
                    session.timeline.add(new LinkedHashMap<>(value));
                }
            }
            for(Map.Entry<String, JsonElement> entry : root.entrySet()) {
                String key = entry.getKey();
                if("schema".equals(key) || "session_id".equals(key)
                        || "started_at".equals(key) || "state".equals(key)
                        || "timeline".equals(key) || !entry.getValue().isJsonObject())
                    continue;
                @SuppressWarnings("unchecked")
                Map<String, Object> value = GSON.fromJson(entry.getValue(), Map.class);
                session.sections.put(key, new LinkedHashMap<>(value));
            }
            return session;
        } catch(RuntimeException error) {
            throw new IllegalArgumentException("invalid diagnostic JSON", error);
        }
    }

    /** Shared separately from full history. Never copy free text, identifiers or timestamps. */
    public synchronized String summary() {
        JsonObject result = new JsonObject();
        result.addProperty("schema", "yka-summary.v1");
        result.addProperty("state", state.name());
        JsonObject elapsed = new JsonObject();
        for(Map<String, Object> event : timeline) {
            try {
                String step = YkaDiagnosticState.valueOf(String.valueOf(event.get("state"))).name();
                long ms = Instant.parse(String.valueOf(event.get("at"))).toEpochMilli()
                        - Instant.parse(startedAt).toEpochMilli();
                if(ms >= 0 && !elapsed.has(step)) elapsed.addProperty(step, ms);
            } catch(IllegalArgumentException | java.time.DateTimeException | ArithmeticException ignored) {
                // Historical entries may lack a usable milestone or timestamp.
            }
        }
        if(elapsed.size() > 0) result.add("elapsed_ms", elapsed);
        copyCounts(result, "traffic", "bytes", "packets", "bytes_sent", "bytes_received",
                "packets_sent", "packets_received", "packets_dropped", "pcap_dump_bytes");
        copyCounts(result, "analysis", "capture_generation", "last_analysis_generation",
                "last_analysis_window_bytes", "spooled_input_bytes", "candidate_generation",
                "candidate_confirmations", "pending_input_bytes", "consecutive_timeout_retries",
                "consecutive_capacity_retries");
        copyCounts(result, "upload", "attempt_count", "confirmed_bytes", "retry_after_seconds");
        copyCode(result, "analysis", "terminal_path", "stable_candidate", "retained_after_newer_input",
                "retained_after_timeout", "input_lost", "identity_conflict", "timeout", "analysis_stopped");
        copyCode(result, "upload", "state", "uploading", "failed", "rate_limited", "complete");
        return GSON.toJson(result);
    }

    private void copyCounts(JsonObject result, String section, String... names) {
        Map<String, Object> fields = sections.get(section);
        if(fields == null) return;
        JsonObject counts = new JsonObject();
        for(String name : names) {
            Object raw = fields.get(name);
            if(!(raw instanceof Number)) continue;
            Number value = (Number) raw;
            long count = value.longValue();
            if(count >= 0 && value.doubleValue() == count) counts.addProperty(name, count);
        }
        if(counts.size() > 0) result.add(section, counts);
    }

    private void copyCode(JsonObject result, String section, String field, String... allowed) {
        Map<String, Object> fields = sections.get(section);
        if(fields == null) return;
        for(String code : allowed) {
            if(!code.equals(fields.get(field))) continue;
            if(!result.has(section)) result.add(section, new JsonObject());
            result.getAsJsonObject(section).addProperty(field, code);
            return;
        }
    }

    public synchronized Map<String, Object> toMap() {
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("schema", SCHEMA);
        root.put("session_id", sessionId);
        root.put("started_at", startedAt);
        root.put("state", state.name());
        root.put("timeline", new ArrayList<>(timeline));
        for (Map.Entry<String, Map<String, Object>> entry : sections.entrySet()) {
            root.put(entry.getKey(), new LinkedHashMap<>(entry.getValue()));
        }
        return root;
    }

    public synchronized List<Map<String, Object>> timeline() {
        return Collections.unmodifiableList(new ArrayList<>(timeline));
    }
}
