/*
 * YKAPhone is free software: you can redistribute it and/or modify it under
 * the terms of the GNU General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or any later version.
 */
package com.emanuelef.remote_capture.yka.pipeline;

import com.emanuelef.remote_capture.yka.config.YkaConfigBundle;
import com.emanuelef.remote_capture.yka.export.YkaCompactCodec;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.CancellationException;
import java.util.concurrent.locks.ReentrantLock;

/** Validated binding between the frozen game/pool catalog and compact-code catalog. */
public final class YkaCatalogBundle {
    private static final long MAX_SAFE_INTEGER = 9_007_199_254_740_991L;
    private static final int MAX_CACHE_ENTRIES = 2;
    private static final ReentrantLock CACHE_LOCK = new ReentrantLock();
    private static final LinkedHashMap<CacheKey, YkaCatalogBundle> CACHE =
            new LinkedHashMap<>(MAX_CACHE_ENTRIES, 0.75f, true);

    private final int poolSchemaVersion;
    private final int poolCount;
    private final int lotteryMappedPoolKeyCount;
    private final String fashionCatalogSha256;
    private final int fashionCatalogCount;
    private final String poolCatalogSha256;
    private final String compactCatalogSha256;
    private final String compactCatalogId;
    private final String compactContentSha256;
    private final int compactOrdinaryCount;
    private final int compactBackgroundCount;
    private final int compactStatusCount;
    private final Map<String, List<String>> poolKeysByLotteryId;

    private YkaCatalogBundle(int poolSchemaVersion, int poolCount,
                             int lotteryMappedPoolKeyCount,
                             String fashionCatalogSha256, int fashionCatalogCount,
                             String poolCatalogSha256, String compactCatalogSha256,
                             String compactCatalogId, String compactContentSha256,
                             int compactOrdinaryCount, int compactBackgroundCount,
                             int compactStatusCount,
                             Map<String, List<String>> poolKeysByLotteryId) {
        this.poolSchemaVersion = poolSchemaVersion;
        this.poolCount = poolCount;
        this.lotteryMappedPoolKeyCount = lotteryMappedPoolKeyCount;
        this.fashionCatalogSha256 = fashionCatalogSha256;
        this.fashionCatalogCount = fashionCatalogCount;
        this.poolCatalogSha256 = poolCatalogSha256;
        this.compactCatalogSha256 = compactCatalogSha256;
        this.compactCatalogId = compactCatalogId;
        this.compactContentSha256 = compactContentSha256;
        this.compactOrdinaryCount = compactOrdinaryCount;
        this.compactBackgroundCount = compactBackgroundCount;
        this.compactStatusCount = compactStatusCount;
        this.poolKeysByLotteryId = immutablePoolKeysByLotteryId(poolKeysByLotteryId);
    }

    static YkaCatalogBundle load(String poolCatalogJson, String compactCatalogJson) {
        if(poolCatalogJson == null || poolCatalogJson.trim().isEmpty())
            throw new IllegalArgumentException("bundled pool catalog is missing");
        if(compactCatalogJson == null || compactCatalogJson.trim().isEmpty())
            throw new IllegalArgumentException("bundled compact catalog is missing");
        return load(poolCatalogJson, compactCatalogJson,
                sha256(poolCatalogJson.getBytes(StandardCharsets.UTF_8)),
                sha256(compactCatalogJson.getBytes(StandardCharsets.UTF_8)));
    }

    static YkaCatalogBundle load(YkaConfigBundle bundle) {
        if(bundle == null)
            throw new IllegalArgumentException("verified configuration is missing");
        return load(bundle.poolCatalogJson(), bundle.compactCatalogJson(),
                bundle.poolCatalogSha256(), bundle.compactCatalogSha256());
    }

    public static void validateSignedConfig(YkaConfigBundle bundle) {
        load(bundle);
    }

    private static YkaCatalogBundle load(String poolCatalogJson,
                                         String compactCatalogJson,
                                         String verifiedPoolCatalogSha256,
                                         String verifiedCompactCatalogSha256) {
        if(poolCatalogJson == null || poolCatalogJson.trim().isEmpty())
            throw new IllegalArgumentException("bundled pool catalog is missing");
        if(compactCatalogJson == null || compactCatalogJson.trim().isEmpty())
            throw new IllegalArgumentException("bundled compact catalog is missing");

        CacheKey cacheKey = new CacheKey(verifiedPoolCatalogSha256,
                verifiedCompactCatalogSha256);
        acquireCacheLockInterruptibly();
        try {
            YkaCatalogBundle cached = CACHE.get(cacheKey);
            if(cached != null)
                return cached;

        JsonObject poolRoot = parseObject(poolCatalogJson, "pool catalog");
        JsonObject compactRoot = parseObject(compactCatalogJson, "compact catalog");
        YkaCompactCodec.Catalog compact = YkaCompactCodec.loadCatalog(
                compactCatalogJson, null);

        int schemaVersion = requiredInt(poolRoot, "schema_version", 1, Integer.MAX_VALUE);
        JsonArray pools = requiredArray(poolRoot, "pools");
        int declaredPoolCount = requiredInt(poolRoot, "pool_count", 1,
                Integer.MAX_VALUE);
        if(declaredPoolCount != pools.size())
            throw new IllegalArgumentException("pool catalog count does not match pools");
        validateBackgroundShotSources(pools, schemaVersion);

        JsonObject gameCatalog = requiredObject(poolRoot, "game_catalog");
        String fashionSha = requiredString(gameCatalog, "sha256").toUpperCase(Locale.ROOT);
        if(!fashionSha.matches("[0-9A-F]{64}"))
            throw new IllegalArgumentException("game fashion catalog SHA-256 is invalid");
        int fashionCount = requiredInt(gameCatalog, "fashion_catalog_count", 1,
                Integer.MAX_VALUE);

        JsonArray ordinary = requiredArray(compactRoot, "ordinary");
        JsonArray background = requiredArray(compactRoot, "background");
        if(ordinary.size() != compact.ordinaryCount()
                || background.size() != compact.backgroundCount())
            throw new IllegalArgumentException("compact catalog counts are inconsistent");

        ArrayList<String> compactKeys = new ArrayList<>(ordinary.size()
                + background.size());
        addCompactKeys(compactKeys, ordinary, "ordinary");
        addCompactKeys(compactKeys, background, "background");
        Set<String> seenPoolKeys = new HashSet<>();
        LinkedHashMap<String, List<String>> keysByLotteryId = new LinkedHashMap<>();
        int mappedPoolKeys = 0;
        int poolOrdinaryCount = 0;
        int poolBackgroundCount = 0;
        int compactIndex = 0;
        for(int index = 0; index < pools.size(); index++) {
            JsonElement element = pools.get(index);
            if(!element.isJsonObject())
                throw new IllegalArgumentException("pool catalog entry must be an object");
            JsonObject pool = element.getAsJsonObject();
            String key = requiredString(pool, "key");
            if(key.isEmpty() || !seenPoolKeys.add(key))
                throw new IllegalArgumentException("pool catalog contains an invalid or duplicate key");
            boolean backgroundPool = isBackgroundPool(pool);
            if(backgroundPool)
                poolBackgroundCount++;
            else
                poolOrdinaryCount++;
            boolean included = compactIndex < compactKeys.size()
                    && key.equals(compactKeys.get(compactIndex));
            String exclusion = c2ExclusionReason(pool);
            if(included) {
                boolean compactBackground = compactIndex >= ordinary.size();
                if(compactBackground != backgroundPool)
                    throw new IllegalArgumentException(
                            "pool and compact catalog categories differ: " + key);
                if(exclusion != null)
                    throw new IllegalArgumentException(
                            "compact pool cannot carry c2_excluded_reason: " + key);
                compactIndex++;
            } else if(exclusion == null) {
                throw new IllegalArgumentException(
                        "pool catalog entry is absent from compact catalog without c2_excluded_reason: "
                                + key);
            }

            JsonElement lotteryId = pool.get("lottery_pool_id");
            if(lotteryId == null || lotteryId.isJsonNull())
                continue;
            if(backgroundPool)
                throw new IllegalArgumentException("background pool has a lottery_pool_id");
            long numericId = requiredLong(lotteryId, 1, MAX_SAFE_INTEGER,
                    "lottery_pool_id");
            String id = Long.toString(numericId);
            keysByLotteryId.computeIfAbsent(id, ignored -> new ArrayList<>()).add(key);
            mappedPoolKeys++;
        }
        if(compactIndex != compactKeys.size())
            throw new IllegalArgumentException(
                    "compact catalog key is not an ordered subset of the pool catalog");

        JsonObject poolCounts = requiredObject(poolRoot, "pool_counts");
        if(requiredInt(poolCounts, "ordinary", 0, Integer.MAX_VALUE) != poolOrdinaryCount
                || requiredInt(poolCounts, "background", 0, Integer.MAX_VALUE)
                != poolBackgroundCount
                || requiredInt(poolCounts, "total", 1, Integer.MAX_VALUE) != pools.size()
                || requiredInt(poolCounts, "lottery_mapped", 0, Integer.MAX_VALUE)
                != mappedPoolKeys)
            throw new IllegalArgumentException("declared pool category counts are inconsistent");

        int statusCount = requiredInt(compactRoot, "status_count", 2, 64);
        YkaCatalogBundle loaded = new YkaCatalogBundle(schemaVersion, pools.size(), mappedPoolKeys,
                fashionSha, fashionCount,
                verifiedPoolCatalogSha256,
                verifiedCompactCatalogSha256,
                compact.catalogId(), compact.contentSha256(), ordinary.size(),
                background.size(), statusCount, keysByLotteryId);
        CACHE.put(cacheKey, loaded);
        while(CACHE.size() > MAX_CACHE_ENTRIES) {
            CACHE.remove(CACHE.keySet().iterator().next());
        }
        return loaded;
        } finally {
            CACHE_LOCK.unlock();
        }
    }

    void enrich(JsonObject report) {
        JsonObject coverage = requiredObject(report, "data_coverage");
        JsonObject wardrobe = requiredObject(coverage, "wardrobe_presence");
        wardrobe.add("catalog", wardrobeCatalogMetadata());
        report.add("wardrobe_presence", wardrobe);

        JsonObject lottery = requiredObject(report, "lottery");
        JsonObject drawCount = requiredObject(lottery, "draw_count");
        enrichDrawCount(drawCount, lottery);
        coverage.add("draw_count", drawCount);

        JsonObject catalogs = new JsonObject();
        catalogs.add("pool_catalog", poolCatalogMetadata());
        catalogs.add("compact_catalog", compactCatalogMetadata());
        report.add("catalogs", catalogs);
    }

    String catalogId() {
        return compactCatalogId;
    }

    int catalogIdValue() {
        return Integer.parseInt(compactCatalogId);
    }

    private void enrichDrawCount(JsonObject drawCount, JsonObject lottery) {
        JsonObject byPoolId = drawCount.has("by_pool_id")
                && drawCount.get("by_pool_id").isJsonObject()
                ? drawCount.getAsJsonObject("by_pool_id") : new JsonObject();
        ArrayList<String> sourceIds = new ArrayList<>(byPoolId.keySet());
        sourceIds.sort((left, right) -> Long.compare(
                parseCanonicalPositiveInteger(left, "draw pool id"),
                parseCanonicalPositiveInteger(right, "draw pool id")));
        JsonObject canonicalByPoolId = new JsonObject();
        JsonObject byPoolKey = new JsonObject();
        JsonObject unmappedByPoolId = new JsonObject();
        int observedPoolCount = 0;
        for(String sourceId : sourceIds) {
            long numericId = parseCanonicalPositiveInteger(sourceId, "draw pool id");
            String canonicalId = Long.toString(numericId);
            long amount = requiredLong(byPoolId.get(sourceId), 0, MAX_SAFE_INTEGER,
                    "draw amount");
            observedPoolCount++;
            canonicalByPoolId.addProperty(canonicalId, amount);
            List<String> keys = poolKeysByLotteryId.get(canonicalId);
            if(keys == null) {
                unmappedByPoolId.addProperty(canonicalId, amount);
                continue;
            }
            for(String key : keys)
                byPoolKey.addProperty(key, amount);
        }
        drawCount.add("by_pool_id", canonicalByPoolId);
        drawCount.add("by_pool_key", byPoolKey);
        drawCount.add("unmapped_by_pool_id", unmappedByPoolId);
        drawCount.addProperty("observed_pool_count", observedPoolCount);
        drawCount.addProperty("snapshot_observed", booleanValue(lottery,
                "snapshot_observed"));
        boolean snapshotComplete = booleanValue(drawCount, "snapshot_complete");
        drawCount.addProperty("completeness", snapshotComplete);
        if(snapshotComplete)
            drawCount.addProperty("source_field",
                    "gp_luckydraw_operate_re.pool_info.amount (protobuf field 5)");

        JsonObject mapping = new JsonObject();
        mapping.addProperty("status", "loaded");
        mapping.addProperty("source", "bundled_pool_catalog");
        mapping.addProperty("mapped_pool_count", byPoolKey.size());
        mapping.addProperty("unmapped_pool_count", unmappedByPoolId.size());
        mapping.addProperty("catalog_mapped_pool_key_count", lotteryMappedPoolKeyCount);
        mapping.addProperty("pool_catalog_sha256", poolCatalogSha256);
        drawCount.add("pool_id_to_key_catalog", mapping);
    }

    private JsonObject wardrobeCatalogMetadata() {
        JsonObject catalog = new JsonObject();
        catalog.addProperty("status", "loaded");
        catalog.addProperty("source", "bundled_pool_catalog");
        catalog.addProperty("sha256", fashionCatalogSha256);
        catalog.addProperty("fashion_catalog_count", fashionCatalogCount);
        catalog.addProperty("pool_catalog_sha256", poolCatalogSha256);
        catalog.addProperty("pool_catalog_schema_version", poolSchemaVersion);
        catalog.addProperty("pool_count", poolCount);
        catalog.addProperty("compact_catalog_id", compactCatalogId);
        catalog.addProperty("compact_content_sha256", compactContentSha256);
        catalog.addProperty("compact_catalog_sha256", compactCatalogSha256);
        return catalog;
    }

    private JsonObject poolCatalogMetadata() {
        JsonObject catalog = new JsonObject();
        catalog.addProperty("status", "loaded");
        catalog.addProperty("source", "bundled_pool_catalog");
        catalog.addProperty("sha256", poolCatalogSha256);
        catalog.addProperty("schema_version", poolSchemaVersion);
        catalog.addProperty("pool_count", poolCount);
        catalog.addProperty("lottery_mapped_pool_key_count", lotteryMappedPoolKeyCount);
        JsonObject game = new JsonObject();
        game.addProperty("sha256", fashionCatalogSha256);
        game.addProperty("fashion_catalog_count", fashionCatalogCount);
        catalog.add("game_catalog", game);
        return catalog;
    }

    private JsonObject compactCatalogMetadata() {
        JsonObject catalog = new JsonObject();
        catalog.addProperty("status", "loaded");
        catalog.addProperty("source", "bundled_compact_catalog");
        catalog.addProperty("sha256", compactCatalogSha256);
        catalog.addProperty("catalog_id", compactCatalogId);
        catalog.addProperty("content_sha256", compactContentSha256);
        catalog.addProperty("ordinary_count", compactOrdinaryCount);
        catalog.addProperty("background_count", compactBackgroundCount);
        catalog.addProperty("status_count", compactStatusCount);
        return catalog;
    }

    private static void addCompactKeys(List<String> output, JsonArray entries,
                                       String name) {
        for(JsonElement element : entries) {
            if(!element.isJsonObject())
                throw new IllegalArgumentException(name + " compact entry must be an object");
            String key = requiredString(element.getAsJsonObject(), "key");
            if(key.isEmpty())
                throw new IllegalArgumentException(name + " compact key is empty");
            output.add(key);
        }
    }

    private static boolean isBackgroundPool(JsonObject item) {
        JsonElement poolType = item.get("pool_type");
        JsonElement attType = item.get("att_type");
        return (poolType != null && poolType.isJsonPrimitive()
                && "background".equalsIgnoreCase(poolType.getAsString()))
                || (attType != null && attType.isJsonPrimitive()
                && "attbg".equalsIgnoreCase(attType.getAsString()));
    }

    private static String c2ExclusionReason(JsonObject item) {
        JsonElement value = item.get("c2_excluded_reason");
        if(value == null)
            return null;
        if(!value.isJsonPrimitive() || !value.getAsJsonPrimitive().isString()
                || value.getAsString().trim().isEmpty())
            throw new IllegalArgumentException(
                    "c2_excluded_reason must be a non-empty string: "
                            + requiredString(item, "key"));
        return value.getAsString();
    }

    private static void validateBackgroundShotSources(JsonArray entries,
                                                      int schemaVersion) {
        Set<Long> all = new HashSet<>();
        for(JsonElement element : entries) {
            if(!element.isJsonObject())
                throw new IllegalArgumentException("pool catalog entry must be an object");
            JsonObject item = element.getAsJsonObject();
            if(!"background".equalsIgnoreCase(item.has("pool_type")
                    ? item.get("pool_type").getAsString() : "")
                    && !"attbg".equalsIgnoreCase(item.has("att_type")
                    ? item.get("att_type").getAsString() : ""))
                continue;
            JsonArray ids = requiredArray(item, "shot_src_ids");
            JsonElement unavailableValue = item.get("unavailable_in_installed_version");
            if(unavailableValue == null || !unavailableValue.isJsonPrimitive()
                    || !unavailableValue.getAsJsonPrimitive().isBoolean())
                throw new IllegalArgumentException(
                        "background availability flag is invalid");
            boolean unavailable = unavailableValue.getAsBoolean();
            if((unavailable && ids.size() != 0) || (!unavailable && ids.size() == 0))
                throw new IllegalArgumentException("background shot source availability is invalid");
            if(schemaVersion >= 5 && !unavailable) {
                JsonObject evidence = requiredObject(item, "mapping_evidence");
                JsonArray sourceLockIds = requiredArray(evidence, "source_lock_ids");
                if(sourceLockIds.size() != ids.size())
                    throw new IllegalArgumentException(
                            "background direct lock evidence count differs");
                for(int index = 0; index < ids.size(); index++) {
                    long source = requiredLong(sourceLockIds.get(index), 1,
                            Integer.MAX_VALUE, "source_lock_id");
                    long mapped = requiredLong(ids.get(index), 1,
                            Integer.MAX_VALUE, "shot_src_id");
                    if(source != mapped)
                        throw new IllegalArgumentException(
                                "background shot_src_id is not the direct scene lock_id");
                }
            }
            Set<Long> local = new HashSet<>();
            for(JsonElement id : ids) {
                long value = requiredLong(id, 1, Integer.MAX_VALUE, "shot_src_id");
                if(!local.add(value) || !all.add(value))
                    throw new IllegalArgumentException(
                            "background shot_src_ids contain duplicates");
            }
        }
    }

    private static JsonObject parseObject(String json, String name) {
        try {
            JsonElement parsed = JsonParser.parseString(json);
            if(!parsed.isJsonObject())
                throw new IllegalArgumentException(name + " root must be an object");
            return parsed.getAsJsonObject();
        } catch(RuntimeException error) {
            if(error instanceof IllegalArgumentException)
                throw (IllegalArgumentException)error;
            throw new IllegalArgumentException(name + " is not valid JSON", error);
        }
    }

    private static JsonObject requiredObject(JsonObject source, String key) {
        JsonElement value = source.get(key);
        if(value == null || !value.isJsonObject())
            throw new IllegalArgumentException(key + " must be an object");
        return value.getAsJsonObject();
    }

    private static JsonArray requiredArray(JsonObject source, String key) {
        JsonElement value = source.get(key);
        if(value == null || !value.isJsonArray())
            throw new IllegalArgumentException(key + " must be an array");
        return value.getAsJsonArray();
    }

    private static String requiredString(JsonObject source, String key) {
        JsonElement value = source.get(key);
        if(value == null || !value.isJsonPrimitive()
                || !value.getAsJsonPrimitive().isString())
            throw new IllegalArgumentException(key + " must be a string");
        return value.getAsString();
    }

    private static int requiredInt(JsonObject source, String key, int minimum,
                                   int maximum) {
        long value = requiredLong(source.get(key), minimum, maximum, key);
        return (int)value;
    }

    private static long requiredLong(JsonElement element, long minimum, long maximum,
                                     String name) {
        if(element == null || !element.isJsonPrimitive()
                || !element.getAsJsonPrimitive().isNumber()
                || !element.toString().matches("-?(0|[1-9][0-9]*)"))
            throw new IllegalArgumentException(name + " must be an integer");
        long value;
        try {
            value = element.getAsLong();
        } catch(RuntimeException error) {
            throw new IllegalArgumentException(name + " is invalid", error);
        }
        if(value < minimum || value > maximum)
            throw new IllegalArgumentException(name + " is out of range");
        return value;
    }

    private static long parseCanonicalPositiveInteger(String value, String name) {
        if(value == null || !value.matches("[1-9][0-9]*"))
            throw new IllegalArgumentException(name + " is invalid");
        try {
            long parsed = Long.parseLong(value);
            if(parsed > MAX_SAFE_INTEGER)
                throw new IllegalArgumentException(name + " is out of range");
            return parsed;
        } catch(NumberFormatException error) {
            throw new IllegalArgumentException(name + " is invalid", error);
        }
    }

    private static boolean booleanValue(JsonObject source, String key) {
        JsonElement value = source.get(key);
        return value != null && value.isJsonPrimitive()
                && value.getAsJsonPrimitive().isBoolean() && value.getAsBoolean();
    }

    private static Map<String, List<String>> immutablePoolKeysByLotteryId(
            Map<String, List<String>> source) {
        LinkedHashMap<String, List<String>> copy = new LinkedHashMap<>();
        for(Map.Entry<String, List<String>> entry : source.entrySet())
            copy.put(entry.getKey(), Collections.unmodifiableList(
                    new ArrayList<>(entry.getValue())));
        return Collections.unmodifiableMap(copy);
    }

    private static void acquireCacheLockInterruptibly() {
        try {
            CACHE_LOCK.lockInterruptibly();
        } catch(InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw new CancellationException("YKA catalog loading cancelled");
        }
    }

    private static final class CacheKey {
        private final String poolCatalogSha256;
        private final String compactCatalogSha256;

        private CacheKey(String poolCatalogSha256, String compactCatalogSha256) {
            this.poolCatalogSha256 = normalizeIdentity(poolCatalogSha256);
            this.compactCatalogSha256 = normalizeIdentity(compactCatalogSha256);
        }

        @Override
        public boolean equals(Object other) {
            if(this == other)
                return true;
            if(!(other instanceof CacheKey))
                return false;
            CacheKey key = (CacheKey)other;
            return Objects.equals(poolCatalogSha256, key.poolCatalogSha256)
                    && Objects.equals(compactCatalogSha256, key.compactCatalogSha256);
        }

        @Override
        public int hashCode() {
            return Objects.hash(poolCatalogSha256, compactCatalogSha256);
        }
    }

    private static String normalizeIdentity(String value) {
        return value == null ? null : value.toUpperCase(Locale.ROOT);
    }

    private static String sha256(byte[] bytes) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(bytes);
            StringBuilder output = new StringBuilder(digest.length * 2);
            for(byte value : digest)
                output.append(String.format(Locale.ROOT, "%02X", value & 0xFF));
            return output.toString();
        } catch(NoSuchAlgorithmException error) {
            throw new IllegalStateException("SHA-256 is unavailable", error);
        }
    }
}
