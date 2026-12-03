package com.emanuelef.remote_capture.yka.export;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import org.junit.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

/** Java checks for frozen C2 wires and the two-format Python reference. */
public class YkaC2FreezeTest {
    private static final Path ROOT = Path.of("..", "data");

    @Test
    public void rawJsonTransportLimitsOriginalUtf8BytesIncludingWhitespace() {
        String json = "[\"é衣🌸\"]";
        int padding = YkaExportCodec.MAX_JSON_BYTES - json.getBytes(StandardCharsets.UTF_8).length;
        String spaces = " ".repeat(padding);
        assertEquals(json, YkaExportCodec.decodeTransport(String.join("", json, spaces), null));
        String over = String.join("", " ", json, spaces);
        assertEquals(YkaExportCodec.RAW_JSON_SIZE_ERROR, assertThrows(YkaTransportException.class,
                () -> YkaExportCodec.decodeTransportWithDictionary(over, null)).getMessage());
        assertEquals(YkaExportCodec.RAW_JSON_SIZE_ERROR, assertThrows(YkaTransportException.class,
                () -> YkaExportCodec.canonicalizeJsonText(over, false)).getMessage());
    }

    @Test
    public void rawJsonNormalizationMatchesPythonFixedPointSpelling() {
        assertEquals("[0.0001,0.0009,10000.0,1e-05]",
                YkaExportCodec.canonicalizeJsonText("[1e-4,9e-4,1e4,1e-5]", false));
    }

    @Test
    public void fivePythonVectorsDecodeAndReencodeExactly() throws Exception {
        String catalogJson = readUtf8(ROOT.resolve("YKACompactCatalog.json"));
        YkaCompactCodec.Catalog catalog = YkaCompactCodec.loadCatalog(catalogJson, null);
        JsonObject vectors = JsonParser.parseString(readUtf8(
                ROOT.resolve("vectors/c2_vectors.json")))
                .getAsJsonObject();
        JsonArray samples = vectors.getAsJsonArray("samples");
        assertEquals(5, samples.size());
        for(int index = 0; index < samples.size(); index++) {
            JsonObject sample = samples.get(index).getAsJsonObject();
            String id = sample.get("id").getAsString();
            assertEquals("sample order", "S" + (index + 1), id);
            String canonical = readUtf8(ROOT.resolve(
                    sample.get("canonical_json_file").getAsString()));
            byte[] wire = YkaExportCodec.decodeBase64(
                    sample.get("wire_base64").getAsString());
            assertEquals(id, sample.get("canonical_json_bytes").getAsInt(),
                    canonical.getBytes(StandardCharsets.UTF_8).length);
            assertEquals(id, sample.get("wire_bytes").getAsInt(), wire.length);
            assertEquals(id, canonical, YkaCompactCodec.decode(wire, catalog));
            assertArrayEquals(id, wire, YkaCompactCodec.encode(canonical, catalog, null));
            YkaCompactCodec.Projection projection = YkaCompactCodec.projectRows(
                    JsonParser.parseString(canonical).getAsJsonArray(), catalog);
            assertEquals(id, canonical, projection.canonicalJson());
            assertArrayEquals(id, wire, projection.encode());
            assertEquals(id, sample.get("wire_base64").getAsString(),
                    YkaExportCodec.encodeBase64(wire));
        }
    }

    @Test
    public void syntheticCatalogWithDynamicDimensionsRoundTrips() throws Exception {
        JsonObject synthetic = JsonParser.parseString(readUtf8(
                ROOT.resolve("YKACompactCatalog.json"))).getAsJsonObject().deepCopy();
        JsonArray sourceOrdinary = synthetic.getAsJsonArray("ordinary");
        JsonArray ordinary = new JsonArray();
        for(int index = 0; index < sourceOrdinary.size() && ordinary.size() < 5;
                index++) {
            JsonObject pool = sourceOrdinary.get(index).getAsJsonObject().deepCopy();
            if(pool.get("n").getAsInt() < 6)
                continue;
            int syntheticIndex = ordinary.size() + 1;
            pool.addProperty("key", "synthetic" + syntheticIndex);
            pool.addProperty("name", "synthetic-" + syntheticIndex);
            pool.addProperty("n", 6);
            pool.add("slots", firstEntries(pool.getAsJsonArray("slots"), 6));
            pool.add("center_integer_pairs",
                    firstEntries(pool.getAsJsonArray("center_integer_pairs"), 6));
            ordinary.add(pool);
        }
        assertEquals(5, ordinary.size());
        synthetic.addProperty("catalog_id", 7);
        synthetic.add("ordinary", ordinary);
        synthetic.add("background", firstEntries(synthetic.getAsJsonArray("background"), 3));
        JsonObject params = synthetic.getAsJsonObject("params").deepCopy();
        params.addProperty("max_n", 6);
        synthetic.add("params", params);
        synthetic.remove("priors");
        synthetic.addProperty("content_sha256", "");
        synthetic.addProperty("content_sha256", YkaExportCodec.sha256Utf8(synthetic.toString()));

        YkaCompactCodec.Catalog catalog = YkaCompactCodec.loadCatalog(synthetic.toString(), null);
        assertEquals(7, catalog.catalogIdValue());
        assertEquals(5, catalog.ordinaryCount());
        assertEquals(3, catalog.backgroundCount());
        assertEquals(6, catalog.maxN);

        int[][] selections = {new int[0], {0, 2, 5}, {0, 1, 2, 3, 4, 5},
                new int[0], {1, 4}};
        int[] draws = {0, 17, 42, 0, 99};
        int[] statuses = {0, 1, 2, 3, 4};
        JsonArray rows = new JsonArray();
        for(int index = 0; index < catalog.ordinary.size(); index++) {
            YkaCompactCodec.OrdinaryPool pool = catalog.ordinary.get(index);
            JsonArray row = new JsonArray();
            row.add(pool.key);
            row.add(draws[index]);
            row.add(statuses[index]);
            if(selections[index].length != 0) {
                JsonArray coordinates = new JsonArray();
                List<int[]> points = YkaCompactCodec.slotPoints(
                        pool, catalog.defaultWidth, catalog.scale);
                for(int slot : selections[index]) {
                    coordinates.add(points.get(slot)[0]);
                    coordinates.add(points.get(slot)[1]);
                }
                row.add("");
                row.add(coordinates);
            }
            rows.add(row);
        }
        for(int index = 0; index < catalog.backgrounds.size(); index++) {
            JsonArray row = new JsonArray();
            row.add(catalog.backgrounds.get(index));
            row.add(index == 1 ? 1 : 0);
            rows.add(row);
        }
        String canonical = YkaExportCodec.canonicalJson(rows);
        byte[] wire = YkaCompactCodec.encode(canonical, catalog, null);
        assertEquals(canonical, YkaCompactCodec.decode(wire, catalog));
        assertArrayEquals(wire, YkaCompactCodec.encode(canonical, catalog, null));
    }

    @Test
    public void format2FrozenSamplesDecodeAndReencodeExactly() throws Exception {
        JsonArray samples = format2Vectors().getAsJsonArray("samples");
        assertEquals(6, samples.size());
        for(int index = 0; index < samples.size(); index++) {
            JsonObject sample = samples.get(index).getAsJsonObject();
            String id = sample.get("id").getAsString();
            YkaCompactCodec.Catalog catalog = frozenCatalog(sample.get("catalog_id").getAsInt());
            String canonical = readUtf8(ROOT.resolve(
                    sample.get("canonical_json_file").getAsString()));
            byte[] wire = YkaExportCodec.decodeBase64(
                    sample.get("wire_base64").getAsString());
            assertEquals(id, sample.get("wire_bytes").getAsInt(), wire.length);
            assertEquals(id, 2, YkaCompactCodec.wireFormatVersion(wire));
            assertEquals(id, catalog.catalogIdValue(), YkaCompactCodec.wireCatalogId(wire));
            assertEquals(id, canonical, YkaCompactCodec.decode(wire, catalog));
            assertArrayEquals(id, wire, YkaCompactCodec.encode(canonical, catalog, null,
                    YkaCompactCodec.FORMAT_VERSION_2));
            assertEquals(id, sample.get("format1_wire_bytes").getAsInt(),
                    YkaCompactCodec.encode(canonical, catalog, null).length);
            YkaCompactCodec.Projection projection = YkaCompactCodec.projectRows(
                    JsonParser.parseString(canonical).getAsJsonArray(), catalog);
            assertArrayEquals(id, wire, projection.encode(YkaCompactCodec.FORMAT_VERSION_2));
        }
    }

    /** Accepted rows or rejection must match the Python reference for every wire. */
    @Test
    public void format2DecisionsMatchTheReference() throws Exception {
        JsonArray decisions = format2Vectors().getAsJsonArray("decisions");
        int accepted = 0;
        for(int index = 0; index < decisions.size(); index++) {
            JsonObject item = decisions.get(index).getAsJsonObject();
            String name = item.get("name").getAsString();
            YkaCompactCodec.Catalog catalog = frozenCatalog(item.get("catalog_id").getAsInt());
            byte[] wire = YkaExportCodec.decodeBase64(item.get("wire_base64").getAsString());
            String digest = null;
            try {
                digest = YkaExportCodec.sha256Utf8(YkaCompactCodec.decode(wire, catalog));
                accepted++;
            } catch(IllegalArgumentException rejected) {
                // A rejected wire has no digest.
            }
            String expected = item.get("canonical_sha256").isJsonNull() ? null
                    : item.get("canonical_sha256").getAsString().toUpperCase(java.util.Locale.ROOT);
            assertEquals(name, expected, digest);
        }
        assertEquals(16, accepted);
    }

    /**
     * Optional three-way differential: -Dyka.c2.cases=<file written by
     * tools/make_cross_cases.py>. Wires must match byte for byte.
     */
    @Test
    public void crossCasesMatchTheReferenceWhenProvided() throws Exception {
        String file = System.getProperty("yka.c2.cases");
        if(file == null || file.isEmpty())
            return;
        JsonObject data = JsonParser.parseString(readUtf8(Path.of(file))).getAsJsonObject();
        java.util.HashMap<Integer, YkaCompactCodec.Catalog> catalogs = new java.util.HashMap<>();
        for(java.util.Map.Entry<String, com.google.gson.JsonElement> entry
                : data.getAsJsonObject("catalogs").entrySet())
            catalogs.put(Integer.parseInt(entry.getKey()),
                    YkaCompactCodec.loadCatalog(entry.getValue().toString(), null));
        JsonArray cases = data.getAsJsonArray("cases");
        for(int index = 0; index < cases.size(); index++) {
            JsonObject item = cases.get(index).getAsJsonObject();
            YkaCompactCodec.Catalog catalog = catalogs.get(item.get("catalog_id").getAsInt());
            String text = item.get("text").getAsString();
            Integer width = item.get("width").getAsInt();
            for(int format = 1; format <= 2; format++) {
                String label = index + " format " + format;
                byte[] wire = YkaExportCodec.decodeBase64(item.get("f" + format).getAsString());
                assertArrayEquals(label, wire, YkaCompactCodec.encode(text, catalog, width, format));
                assertEquals(label, text, YkaCompactCodec.decode(wire, catalog));
            }
        }
    }

    private static JsonObject format2Vectors() throws Exception {
        return JsonParser.parseString(readUtf8(
                ROOT.resolve("vectors/c2_f2_vectors.json"))).getAsJsonObject();
    }

    private static YkaCompactCodec.Catalog frozenCatalog(int catalogId) throws Exception {
        return YkaCompactCodec.loadCatalog(readUtf8(ROOT.resolve(catalogId == 1
                ? "YKACompactCatalog.json" : "YKACompactCatalog7.json")), null);
    }

    private static JsonArray firstEntries(JsonArray source, int count) {
        JsonArray result = new JsonArray();
        for(int index = 0; index < count; index++)
            result.add(source.get(index).deepCopy());
        return result;
    }

    private static String readUtf8(Path path) throws Exception {
        return new String(Files.readAllBytes(path), StandardCharsets.UTF_8);
    }
}
