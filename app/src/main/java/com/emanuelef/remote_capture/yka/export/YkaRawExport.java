/*
 * YKAPhone is free software: you can redistribute it and/or modify it under
 * the terms of the GNU General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or any later version.
 */
package com.emanuelef.remote_capture.yka.export;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import java.util.List;
import java.util.ArrayList;
import java.util.Calendar;
import java.util.Locale;
import java.util.Map;
import java.util.TimeZone;
import java.util.TreeMap;

/**
 * Builds the plain, game-fact-only export document ({@code yka.raw}, version 1).
 * The document intentionally contains no site/mini-program identifiers or
 * derived status codes; adapters turn it into destination-specific formats.
 * It is made to be passed on, so it names neither the account nor its server.
 */
public final class YkaRawExport {
    public static final String SCHEMA = "yka.raw";
    public static final int VERSION = 1;
    static final String SECTION_WARDROBE = "wardrobe";
    static final String SECTION_GACHA = "gacha";
    static final String SECTION_PHOTO = "photo";
    static final String SECTION_SHOT_SRC = "shot_src";
    private static final Gson GSON = new GsonBuilder()
            .serializeNulls().disableHtmlEscaping().create();

    private YkaRawExport() { }

    public static String buildJson(JsonObject report) {
        return toJson(build(report, nowIso()));
    }

    public static JsonObject build(JsonObject report) {
        return build(report, nowIso());
    }

    public static JsonObject build(JsonObject report, String generatedAt) {
        if(report == null)
            throw new IllegalArgumentException("report must not be null");
        JsonObject dataCoverage = object(report, "data_coverage");
        JsonObject wardrobePresence = object(dataCoverage, "wardrobe_presence");
        JsonObject lottery = object(report, "lottery");
        JsonObject shot = object(report, "shot_src_unlocks");
        JsonObject capture = object(report, "capture");
        JsonObject catalog = object(wardrobePresence, "catalog");

        JsonArray fashions = new JsonArray();
        JsonArray diyInstances = new JsonArray();
        JsonArray wardrobeArray = array(wardrobePresence, "fashions");
        for(JsonElement element : wardrobeArray) {
            if(!element.isJsonObject())
                continue;
            JsonObject item = element.getAsJsonObject();
            String kind = string(item, "kind");
            boolean isDiy = "diy_instance".equals(kind);
            if(!isDiy && !"standard".equals(kind))
                continue;
            JsonObject out = new JsonObject();
            add(out, isDiy ? "id" : "fashion_id", item.get("fashion_index"));
            out.addProperty("owned", bool(item, "owned"));
            out.addProperty("ui_owned", bool(item, "ui_owned"));
            add(out, "count", item.get("count"));
            add(out, "source_command", item.get("source_command"));
            if(!isDiy)
                addIfPresent(out, "evolution", item.get("evolution"));
            addIfPresent(out, "unlocked_plate_count", item.get("unlocked_plate_count"));
            addIfPresent(out, "unlocked_plate_mask", item.get("unlocked_plate_mask"));
            addIfPresent(out, "modeling_unlock_mask", item.get("modeling_unlock_mask"));
            if(isDiy)
                diyInstances.add(out);
            else
                fashions.add(out);
        }

        JsonObject drawCount = object(lottery, "draw_count");
        JsonObject poolPresence = object(lottery, "pool_presence");
        JsonArray draws = new JsonArray();
        boolean drawObserved = "observed_present".equals(string(drawCount, "status"))
                && bool(drawCount, "snapshot_complete");
        if(drawObserved) {
            TreeMap<Long, Long> ordered = new TreeMap<>();
            JsonObject byPool = object(drawCount, "by_pool_id");
            for(Map.Entry<String, JsonElement> entry : byPool.entrySet()) {
                long poolId = parseLong(entry.getKey(), Long.MIN_VALUE);
                long amount = safeLong(entry.getValue(), 0);
                if(poolId != Long.MIN_VALUE)
                    ordered.put(poolId, amount);
            }
            for(Map.Entry<Long, Long> entry : ordered.entrySet()) {
                JsonObject out = new JsonObject();
                out.addProperty("lottery_pool_id", entry.getKey());
                out.addProperty("amount", entry.getValue());
                draws.add(out);
            }
        } else if("observed_present".equals(string(poolPresence, "status"))) {
            for(JsonElement element : array(poolPresence, "pools")) {
                if(!element.isJsonObject())
                    continue;
                JsonObject item = element.getAsJsonObject();
                JsonObject out = new JsonObject();
                out.addProperty("lottery_pool_id", safeLong(item.get("id"), 0));
                out.addProperty("amount", safeLong(item.get("amount"), 0));
                draws.add(out);
            }
        }

        JsonArray photoRecords = array(object(report, "photo_info"), "records");
        JsonArray photoIds = new JsonArray();
        JsonArray photoDecos = new JsonArray();
        boolean photoComplete = false;
        if(photoRecords.size() > 0 && photoRecords.get(0).isJsonObject()) {
            JsonObject first = photoRecords.get(0).getAsJsonObject();
            JsonArray ids = first.has("photo_ids")
                    ? array(first, "photo_ids") : array(first, "ids");
            photoIds.addAll(ids.deepCopy());
            photoDecos.addAll(array(first, "photo_decos").deepCopy());
            photoComplete = bool(first, "complete");
        }

        JsonArray shotIds = array(shot, "owned_tmp_ids").deepCopy();

        JsonObject out = new JsonObject();
        out.addProperty("schema", SCHEMA);
        out.addProperty("version", VERSION);
        out.addProperty("generated_at", generatedAt);

        JsonObject source = new JsonObject();
        source.addProperty("app", "YKAPhone");
        addIfPresent(source, "capture_sha256", capture.get("sha256"));
        addIfPresent(source, "packet_count", capture.get("packet_count"));
        source.add("observed_opcodes", array(report, "observed_opcodes").deepCopy());
        out.add("source", source);

        JsonObject catalogOut = new JsonObject();
        addIfPresent(catalogOut, "fashion_catalog_count",
                firstPresent(catalog, "fashion_catalog_count", "catalog_fashion_count"));
        addIfPresent(catalogOut, "fashion_catalog_sha256",
                firstPresent(catalog, "sha256", "catalog_sha256"));
        addIfPresent(catalogOut, "pool_catalog_sha256", catalog.get("pool_catalog_sha256"));
        addIfPresent(catalogOut, "pool_catalog_schema_version",
                catalog.get("pool_catalog_schema_version"));
        addIfPresent(catalogOut, "compact_catalog_id", catalog.get("compact_catalog_id"));
        out.add("catalog", catalogOut);

        JsonObject wardrobeOut = new JsonObject();
        wardrobeOut.addProperty("snapshot_complete", bool(wardrobePresence, "snapshot_complete"));
        wardrobeOut.addProperty("standard_complete",
                bool(wardrobePresence, "standard_wardrobe_complete"));
        wardrobeOut.addProperty("full_complete",
                bool(wardrobePresence, "full_wardrobe_complete"));
        addIfPresent(wardrobeOut, "diy_status", wardrobePresence.get("diy_status"));
        addIfPresent(wardrobeOut, "standard_count",
                wardrobePresence.get("standard_fashion_count"));
        addIfPresent(wardrobeOut, "diy_count",
                wardrobePresence.get("fashion_diy_count") != null
                        ? wardrobePresence.get("fashion_diy_count")
                        : wardrobePresence.get("diy_fashion_count"));
        wardrobeOut.add("fashions", fashions);
        wardrobeOut.add("diy_instances", diyInstances);
        out.add("wardrobe", wardrobeOut);

        JsonObject gachaOut = new JsonObject();
        gachaOut.addProperty("draw_observed", drawObserved);
        addIfPresent(gachaOut, "scope", drawCount.get("scope"));
        gachaOut.add("draws", draws);
        out.add("gacha", gachaOut);

        JsonObject photoOut = new JsonObject();
        photoOut.addProperty("complete", photoComplete);
        photoOut.add("photo_ids", photoIds);
        photoOut.add("photo_decos", photoDecos);
        out.add("photo", photoOut);

        JsonObject shotOut = new JsonObject();
        shotOut.addProperty("complete", bool(shot, "snapshot_complete"));
        shotOut.add("owned_lock_ids", shotIds);
        out.add("shot_src", shotOut);
        return out;
    }

    /** Sections without a complete snapshot: an entry missing there is unknown, not unowned. */
    static List<String> incompleteSections(JsonObject raw) {
        List<String> out = new ArrayList<>();
        JsonObject wardrobe = object(raw, "wardrobe");
        if(!bool(wardrobe, "snapshot_complete") || !bool(wardrobe, "standard_complete"))
            out.add(SECTION_WARDROBE);
        if(!bool(object(raw, "gacha"), "draw_observed")) out.add(SECTION_GACHA);
        if(!bool(object(raw, "photo"), "complete")) out.add(SECTION_PHOTO);
        if(!bool(object(raw, "shot_src"), "complete")) out.add(SECTION_SHOT_SRC);
        return out;
    }

    public static String toJson(JsonObject raw) {
        return GSON.toJson(raw);
    }

    public static String nowIso() {
        Calendar calendar = Calendar.getInstance(TimeZone.getTimeZone("Asia/Shanghai"), Locale.US);
        return String.format(Locale.US, "%04d-%02d-%02dT%02d:%02d:%02d+08:00",
                calendar.get(Calendar.YEAR), calendar.get(Calendar.MONTH) + 1,
                calendar.get(Calendar.DAY_OF_MONTH), calendar.get(Calendar.HOUR_OF_DAY),
                calendar.get(Calendar.MINUTE), calendar.get(Calendar.SECOND));
    }

    private static JsonElement firstPresent(JsonObject object, String first, String second) {
        JsonElement value = object.get(first);
        return value != null && !value.isJsonNull() ? value : object.get(second);
    }

    private static void add(JsonObject target, String name, JsonElement value) {
        target.add(name, value == null ? com.google.gson.JsonNull.INSTANCE : value.deepCopy());
    }

    private static void addIfPresent(JsonObject target, String name, JsonElement value) {
        if(value != null && !value.isJsonNull())
            target.add(name, value.deepCopy());
    }

    private static JsonObject object(JsonObject object, String name) {
        JsonElement value = object == null ? null : object.get(name);
        return value != null && value.isJsonObject() ? value.getAsJsonObject() : new JsonObject();
    }

    private static JsonArray array(JsonObject object, String name) {
        JsonElement value = object == null ? null : object.get(name);
        return value != null && value.isJsonArray() ? value.getAsJsonArray() : new JsonArray();
    }

    private static boolean bool(JsonObject object, String name) {
        JsonElement value = object.get(name);
        return value != null && value.isJsonPrimitive()
                && value.getAsJsonPrimitive().isBoolean() && value.getAsBoolean();
    }

    private static String string(JsonObject object, String name) {
        JsonElement value = object.get(name);
        return value != null && value.isJsonPrimitive() ? value.getAsString() : null;
    }

    private static long safeLong(JsonElement value, long fallback) {
        if(value == null || !value.isJsonPrimitive())
            return fallback;
        try {
            return value.getAsLong();
        } catch(RuntimeException error) {
            return fallback;
        }
    }

    private static long parseLong(String value, long fallback) {
        try {
            return Long.parseLong(value);
        } catch(RuntimeException error) {
            return fallback;
        }
    }
}