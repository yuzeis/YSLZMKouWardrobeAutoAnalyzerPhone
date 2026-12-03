/*
 * SPDX-License-Identifier: AGPL-3.0-only
 */
package com.emanuelef.remote_capture.yka.assets;

import android.content.Context;

import com.emanuelef.remote_capture.yka.capture.YkaAutoCaptureStore;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import java.io.IOException;
import java.math.BigInteger;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/** Projects the saved automatic capture into the asset page's public data contract. */
public final class YkaAssetSnapshot {
    private static final long MAX_SAFE_INTEGER = 9_007_199_254_740_991L;
    private static final BigInteger MAX_UINT64 = BigInteger.ONE.shiftLeft(64).subtract(BigInteger.ONE);
    private static final BigInteger UINT32_RANGE = BigInteger.ONE.shiftLeft(32);
    private static final Pattern INTEGER_TEXT = Pattern.compile("-?[0-9]+");

    private YkaAssetSnapshot() {}

    public static Result readLatest(Context context, String assetsCatalogVersion) throws IOException {
        YkaAutoCaptureStore.SavedCapture capture = YkaAutoCaptureStore.readCaptureForAssets(context);
        if(capture == null) return null;

        YkaAutoCaptureStore.VerifiedArtifacts artifacts = capture.artifacts;
        JsonObject coverage = object(capture.report, "data_coverage");
        JsonObject snapshot = coverage == null ? null : buildSnapshot(coverage, capture.capturedAt,
                capture.gameVersion, artifacts.catalogId, artifacts.catalogContentSha256, assetsCatalogVersion);
        return new Result(snapshot, artifacts, capture.localOwnerKey);
    }

    static JsonObject buildSnapshot(JsonObject coverage, Long capturedAt, Long gameVersion, int catalogId,
                                    String catalogSha256, String assetsCatalogVersion) {
        if(assetsCatalogVersion == null || !assetsCatalogVersion.matches("[0-9a-f]{64}"))
            throw new IllegalArgumentException("asset display catalog version is missing or invalid");
        JsonObject snapshot = new JsonObject();
        snapshot.addProperty("schema_version", 1);
        snapshot.addProperty("captured_at_epoch_ms", capturedAt != null && capturedAt > 0
                && capturedAt <= MAX_SAFE_INTEGER ? capturedAt : null);
        snapshot.addProperty("game_version_code", gameVersion != null && gameVersion > 0
                && gameVersion <= MAX_SAFE_INTEGER ? gameVersion : null);
        snapshot.addProperty("catalog_id", catalogId);
        snapshot.addProperty("catalog_content_sha256", catalogSha256.toLowerCase(Locale.ROOT));
        snapshot.addProperty("assets_catalog_version", assetsCatalogVersion);
        snapshot.addProperty("display_label", "");
        snapshot.add("wardrobe", wardrobe(object(coverage, "wardrobe_presence")));
        snapshot.add("pools", pools(object(coverage, "pool_presence"),
                object(coverage, "draw_count")));
        snapshot.add("scenes", scenes(object(coverage, "shot_src_unlocks")));
        JsonObject photo = photoObservations(object(coverage, "photo_info"));
        if(photo != null) snapshot.add("photo_observations", photo);
        JsonObject exports = new JsonObject();
        exports.addProperty("include_import_code", false);
        snapshot.add("exports", exports);
        return snapshot;
    }

    private static JsonObject wardrobe(JsonObject evidence) {
        JsonArray fashions = array(evidence, "fashions");
        JsonArray rows = new JsonArray();
        Set<Long> ids = new HashSet<>();
        boolean rowsValid = fashions != null;
        if(fashions != null) {
            for(JsonElement entry : fashions) {
                if(!entry.isJsonObject()) {
                    rowsValid = false;
                    continue;
                }
                JsonObject fashion = entry.getAsJsonObject();
                Long id = positive(fashion.get("fashion_index"));
                String kind = string(fashion, "kind");
                if(id == null || !("standard".equals(kind) || "diy_instance".equals(kind))
                        || !ids.add(id)) {
                    rowsValid = false;
                    continue;
                }
                JsonArray row = new JsonArray();
                row.add(id);
                row.add(kind);
                row.add(safeCount(fashion.get("count")));
                row.add(safeCount(fashion.get("unlocked_plate_count")));
                row.add(mask(fashion.get("unlocked_plate_mask")));
                row.add(safeCount(fashion.get("evolution")));
                row.add(mask(fashion.get("modeling_unlock_mask")));
                rows.add(row);
            }
        }
        boolean standardComplete = rowsValid && flag(evidence, "standard_wardrobe_complete");
        JsonObject out = new JsonObject();
        out.addProperty("standard_complete", standardComplete);
        out.addProperty("full_complete", standardComplete && flag(evidence, "full_wardrobe_complete"));
        out.addProperty("diy_count", flag(evidence, "diy_snapshot_observed")
                ? safeCount(evidence.get("diy_fashion_count")) : null);
        out.add("items", rows);
        return out;
    }

    private static JsonObject pools(JsonObject evidence, JsonObject draws) {
        JsonArray poolList = array(evidence, "pools");
        JsonArray rows = new JsonArray();
        Set<Long> ids = new HashSet<>();
        boolean amountsComplete = poolList != null;
        if(poolList != null) {
            for(JsonElement entry : poolList) {
                if(!entry.isJsonObject()) {
                    amountsComplete = false;
                    continue;
                }
                JsonObject pool = entry.getAsJsonObject();
                Long id = positive(pool.get("id"));
                Long amount = safeCount(pool.get("amount"));
                if(id == null || !ids.add(id)) {
                    amountsComplete = false;
                    continue;
                }
                if(amount == null) amountsComplete = false;
                JsonArray row = new JsonArray();
                row.add(id);
                row.add(amount);
                rows.add(row);
            }
        }
        JsonObject out = new JsonObject();
        out.addProperty("complete", amountsComplete && flag(evidence, "completeness"));
        out.addProperty("draws_after_snapshot", draws != null
                && positive(draws.get("draws_after_snapshot")) != null);
        out.add("items", rows);
        return out;
    }

    private static JsonObject scenes(JsonObject evidence) {
        JsonArray observedIds = array(evidence, "owned_tmp_ids");
        JsonArray ownedIds = new JsonArray();
        boolean complete = flag(evidence, "snapshot_complete") && observedIds != null;
        if(complete) {
            Set<Long> unique = new HashSet<>();
            for(JsonElement entry : observedIds) {
                Long id = positive(entry);
                if(id == null || !unique.add(id)) {
                    complete = false;
                    break;
                }
                ownedIds.add(id);
            }
        }
        JsonObject out = new JsonObject();
        out.addProperty("complete", complete);
        out.add("owned_ids", complete ? ownedIds : new JsonArray());
        return out;
    }

    /** Aggregate command 637 observations, independent of 740 ownership and catalog categories. */
    private static JsonObject photoObservations(JsonObject evidence) {
        JsonArray records = array(evidence, "records");
        if(records == null) return null;
        String status = string(evidence, "status");
        if(!"observed_present".equals(status) && !"partial".equals(status)
                && !"observed_error".equals(status)) return null;

        Set<Integer> photos = new HashSet<>();
        Set<Integer> decorations = new HashSet<>();
        boolean complete = "observed_present".equals(status) && flag(evidence, "completeness");
        int responseCount = 0;
        for(JsonElement item : records) {
            JsonObject record = item.isJsonObject() ? item.getAsJsonObject() : null;
            JsonArray photoIds = array(record, "photo_ids");
            JsonArray decorationIds = array(record, "photo_decos");
            if(photoIds == null || decorationIds == null) {
                complete = false;
                continue;
            }
            responseCount++;
            boolean validPhotos = addPhotoIds(photoIds, photos);
            boolean validDecorations = addPhotoIds(decorationIds, decorations);
            complete = complete && validPhotos && validDecorations && flag(record, "complete");
        }
        if(responseCount == 0) return null;

        JsonObject out = new JsonObject();
        out.addProperty("complete", complete);
        out.addProperty("response_count", responseCount);
        out.addProperty("distinct_photo_count", photos.size());
        out.addProperty("distinct_decoration_count", decorations.size());
        return out;
    }

    private static boolean addPhotoIds(JsonArray values, Set<Integer> unique) {
        boolean valid = true;
        for(JsonElement value : values) {
            String number = integerText(value);
            if(number == null) {
                valid = false;
                continue;
            }
            try {
                // The parser represents these protocol IDs as signed 32-bit integers.
                unique.add(Integer.parseInt(number));
            } catch(NumberFormatException invalidId) {
                valid = false;
            }
        }
        return valid;
    }

    private static JsonObject object(JsonObject parent, String name) {
        JsonElement value = parent == null ? null : parent.get(name);
        return value != null && value.isJsonObject() ? value.getAsJsonObject() : null;
    }

    private static JsonArray array(JsonObject parent, String name) {
        JsonElement value = parent == null ? null : parent.get(name);
        return value != null && value.isJsonArray() ? value.getAsJsonArray() : null;
    }

    private static boolean flag(JsonObject parent, String name) {
        JsonElement value = parent == null ? null : parent.get(name);
        return value != null && value.isJsonPrimitive()
                && value.getAsJsonPrimitive().isBoolean() && value.getAsBoolean();
    }

    private static String string(JsonObject parent, String name) {
        JsonElement value = parent.get(name);
        return value != null && value.isJsonPrimitive()
                && value.getAsJsonPrimitive().isString() ? value.getAsString() : null;
    }

    private static Long positive(JsonElement value) {
        Long number = safeCount(value);
        return number != null && number > 0 ? number : null;
    }

    private static Long safeCount(JsonElement value) {
        String number = integerText(value);
        if(number == null || number.charAt(0) == '-' || number.length() > 16) return null;
        long count = Long.parseLong(number);
        return count <= MAX_SAFE_INTEGER ? count : null;
    }

    private static String mask(JsonElement value) {
        String number = integerText(value);
        if(number == null) return null;
        BigInteger bits = new BigInteger(number);
        // The wardrobe business parser emits 32-bit protocol varints as signed integers.
        if(bits.signum() < 0 && bits.compareTo(BigInteger.valueOf(Integer.MIN_VALUE)) >= 0)
            bits = bits.add(UINT32_RANGE);
        return bits.signum() >= 0 && bits.compareTo(MAX_UINT64) <= 0 ? bits.toString() : null;
    }

    private static String integerText(JsonElement value) {
        if(value == null || !value.isJsonPrimitive() || !value.getAsJsonPrimitive().isNumber())
            return null;
        String text = value.getAsString();
        return text.length() <= 20 && INTEGER_TEXT.matcher(text).matches() ? text : null;
    }

    public static final class Result {
        private final JsonObject snapshot;
        public final String canonicalJson;
        public final String canonicalSha256;
        public final String reportSha256;
        public final String c2Base64;
        /** Native-only fingerprint for associating the saved result with a local share. */
        public final String localOwnerKey;

        private Result(JsonObject snapshot, YkaAutoCaptureStore.VerifiedArtifacts artifacts,
                       String localOwnerKey) {
            this.snapshot = snapshot;
            canonicalJson = artifacts.canonicalJson;
            canonicalSha256 = artifacts.canonicalSha256;
            reportSha256 = artifacts.reportSha256;
            c2Base64 = artifacts.c2Base64;
            this.localOwnerKey = localOwnerKey;
        }

        /** Independent public-data object, always with C2 opt-in disabled on projection. */
        public JsonObject snapshot() {
            return snapshot == null ? null : snapshot.deepCopy();
        }
    }
}
