package com.emanuelef.remote_capture.yka.pipeline;

import com.emanuelef.remote_capture.yka.export.YkaExportCodec;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import org.junit.Test;

import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotSame;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

public class YkaCatalogBundleTest {
    private static final Path ASSET_DIR = Path.of("src/main/assets/yka");

    private static String asset(String name) throws Exception {
        return new String(Files.readAllBytes(ASSET_DIR.resolve(name)), StandardCharsets.UTF_8);
    }

    @Test public void sameCatalogIdentitiesReuseOneBundle() throws Exception {
        String pool = asset("YKAPoolCatalog.json");
        String compact = asset("YKACompactCatalog.json");

        assertSame(YkaCatalogBundle.load(pool, compact),
                YkaCatalogBundle.load(pool, compact));
    }

    @Test public void sharedLruRetainsAtMostTwoEntries() throws Exception {
        String pool = asset("YKAPoolCatalog.json");
        String compact = asset("YKACompactCatalog.json");
        YkaCatalogBundle first = YkaCatalogBundle.load(pool, compact);
        YkaCatalogBundle second = YkaCatalogBundle.load(pool + " ", compact);

        assertSame(first, YkaCatalogBundle.load(pool, compact));
        YkaCatalogBundle third = YkaCatalogBundle.load(pool + "\n", compact);

        assertSame(first, YkaCatalogBundle.load(pool, compact));
        assertNotSame(second, YkaCatalogBundle.load(pool + " ", compact));
        assertNotSame(first, third);
        Field cache = YkaCatalogBundle.class.getDeclaredField("CACHE");
        cache.setAccessible(true);
        assertTrue(((Map<?, ?>)cache.get(null)).size() <= 2);
    }

    @Test public void lotteryKeyMapAndListsAreImmutableCopies() throws Exception {
        YkaCatalogBundle bundle = YkaCatalogBundle.load(
                asset("YKAPoolCatalog.json"), asset("YKACompactCatalog.json"));
        Field field = YkaCatalogBundle.class.getDeclaredField("poolKeysByLotteryId");
        field.setAccessible(true);
        Map<?, ?> mapping = (Map<?, ?>)field.get(bundle);
        assertTrue(!mapping.isEmpty());
        int mappingSize = mapping.size();
        try {
            mapping.clear();
            fail("catalog map must be immutable");
        } catch (UnsupportedOperationException expected) {
            // expected
        }
        List<?> keys = (List<?>)mapping.values().iterator().next();
        try {
            keys.clear();
            fail("catalog map values must be immutable");
        } catch (UnsupportedOperationException expected) {
            // expected
        }
        assertEquals(mappingSize, mapping.size());
    }

    @Test public void c2SourceOrderedSubsetAcceptsXmcl5ExclusionAndRejectsThreeCases()
            throws Exception {
        JsonObject source = JsonParser.parseString(asset("YKAPoolCatalog.json"))
                .getAsJsonObject().deepCopy();
        JsonObject compact = JsonParser.parseString(asset("YKACompactCatalog.json"))
                .getAsJsonObject().deepCopy();
        JsonArray sourcePools = source.getAsJsonArray("pools");
        assertEquals(368, sourcePools.size());
        assertEquals(224, source.getAsJsonObject("pool_counts")
                .get("ordinary").getAsInt());
        assertEquals(144, source.getAsJsonObject("pool_counts")
                .get("background").getAsInt());
        assertEquals(223, compact.getAsJsonArray("ordinary").size());
        assertEquals(144, compact.getAsJsonArray("background").size());
        JsonObject excluded = poolByKey(sourcePools, "xmcl5");
        assertTrue(excluded.has("c2_excluded_reason"));
        assertTrue(excluded.get("c2_excluded_reason").isJsonPrimitive());
        assertTrue(!excluded.get("c2_excluded_reason").getAsString().trim().isEmpty());
        assertEquals("7", YkaCatalogBundle.load(source.toString(), compact.toString()).catalogId());

        JsonObject shuffled = compact.deepCopy();
        JsonArray shuffledOrdinary = shuffled.getAsJsonArray("ordinary");
        JsonElement first = shuffledOrdinary.get(0);
        shuffledOrdinary.set(0, shuffledOrdinary.get(1));
        shuffledOrdinary.set(1, first);
        refreshCompactHash(shuffled);
        assertCatalogRejected(source.toString(), shuffled.toString());

        JsonObject unknown = compact.deepCopy();
        unknown.getAsJsonArray("ordinary").get(0).getAsJsonObject()
                .addProperty("key", "not-in-source");
        refreshCompactHash(unknown);
        assertCatalogRejected(source.toString(), unknown.toString());

        JsonObject unmarked = source.deepCopy();
        poolByKey(unmarked.getAsJsonArray("pools"), "xmcl5")
                .remove("c2_excluded_reason");
        assertCatalogRejected(unmarked.toString(), compact.toString());
    }

    private static void assertCatalogRejected(String pool, String compact) {
        try {
            YkaCatalogBundle.load(pool, compact);
            fail("expected source/C2 relationship rejection");
        } catch (IllegalArgumentException expected) {
            // expected
        }
    }

    private static void refreshCompactHash(JsonObject compact) {
        compact.addProperty("content_sha256", "");
        compact.addProperty("content_sha256", YkaExportCodec.sha256Utf8(compact.toString()));
    }

    private static JsonObject poolByKey(JsonArray pools, String key) {
        for (JsonElement element : pools) {
            JsonObject pool = element.getAsJsonObject();
            if (key.equals(pool.get("key").getAsString()))
                return pool;
        }
        fail("missing pool: " + key);
        return null;
    }
}
