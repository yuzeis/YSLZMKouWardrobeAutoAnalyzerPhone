package com.emanuelef.remote_capture.yka.export;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import org.junit.BeforeClass;
import org.junit.Test;

import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

public class YkaCompactCodecTest {
    private static YkaCompactCodec.Catalog catalog;
    private static JsonArray vectors;

    @BeforeClass
    public static void loadFixtures() throws IOException {
        catalog = YkaCompactCodec.loadCatalog(resource("YKACompactCatalog.json"),
                resource("YKACompactRegistry.json"));
        vectors = JsonParser.parseString(resource("golden_vectors.json"))
                .getAsJsonObject().getAsJsonArray("vectors");
    }

    @Test
    public void matchesEveryDesktopGoldenVector() {
        assertEquals(12, vectors.size());
        for(int index = 0; index < vectors.size(); index++) {
            JsonObject vector = vectors.get(index).getAsJsonObject();
            String raw = vector.get("raw_json").getAsString();
            int width = vector.get("target_width").getAsInt();
            byte[] expected = fromHex(vector.get("c1_wire_hex").getAsString());
            byte[] actual = YkaCompactCodec.encodeLegacy(raw, catalog, width);
            assertArrayEquals(vector.get("id").getAsString(), expected, actual);
            assertEquals(raw, YkaCompactCodec.decode(actual, catalog));
            assertEquals(vector.get("codec_id").getAsInt(),
                    YkaCompactCodec.wireCodecId(actual));
            assertEquals(vector.get("t1_base64").getAsString(),
                    YkaExportCodec.encodeBase64(actual));
            assertEquals(vector.get("t2_base4096").getAsString(),
                    YkaExportCodec.encodeBase4096(actual));
        }
    }

    @Test
    public void rejectsNonCanonicalJsonAndWireCorruption() {
        JsonObject vector = vectors.get(0).getAsJsonObject();
        String raw = vector.get("raw_json").getAsString();
        assertThrows(YkaTransportException.class,
                () -> YkaCompactCodec.encode(raw + "\n", catalog, 120, 5));

        byte[] wire = fromHex(vector.get("c1_wire_hex").getAsString());
        wire[wire.length - 1] ^= 1;
        assertThrows(YkaTransportException.class,
                () -> YkaCompactCodec.decode(wire, catalog));
    }

    @Test
    public void exactBigIntegerConversionsDoNotRequireNewAndroidApis() {
        assertEquals(Integer.MIN_VALUE,
                YkaCompactCodec.intValueExact(BigInteger.valueOf(Integer.MIN_VALUE)));
        assertEquals(Integer.MAX_VALUE,
                YkaCompactCodec.intValueExact(BigInteger.valueOf(Integer.MAX_VALUE)));
        assertEquals(Long.MIN_VALUE,
                YkaCompactCodec.longValueExact(BigInteger.valueOf(Long.MIN_VALUE)));
        assertEquals(Long.MAX_VALUE,
                YkaCompactCodec.longValueExact(BigInteger.valueOf(Long.MAX_VALUE)));
        assertThrows(ArithmeticException.class, () -> YkaCompactCodec.intValueExact(
                BigInteger.valueOf(Integer.MAX_VALUE).add(BigInteger.ONE)));
        assertThrows(ArithmeticException.class, () -> YkaCompactCodec.longValueExact(
                BigInteger.valueOf(Long.MAX_VALUE).add(BigInteger.ONE)));
    }

    @Test
    public void codec4RoundTripsAndRejectsCorruption() {
        JsonObject vector = vectors.get(0).getAsJsonObject();
        String raw = vector.get("raw_json").getAsString();
        int width = vector.get("target_width").getAsInt();
        byte[] wire = YkaCompactCodec4.encode(raw, catalog, width);
        assertEquals(4, YkaCompactCodec.wireCodecId(wire));
        assertEquals(raw, YkaCompactCodec.decode(wire, catalog));
        wire[wire.length - 1] ^= 1;
        assertThrows(YkaTransportException.class,
                () -> YkaCompactCodec.decode(wire, catalog));
    }

    @Test
    public void codec4CatalogBcdRequiresExactlyEightDecimalDigits() {
        assertArrayEquals(fromHex("00000102"),
                YkaCompactCodec4.catalogBytes("00000102"));
        assertThrows(YkaTransportException.class,
                () -> YkaCompactCodec4.catalogBytes("0000102"));
        assertThrows(YkaTransportException.class,
                () -> YkaCompactCodec4.catalogBytes("0000010X"));
    }

    @Test
    public void incompleteCodecCapabilitySetIsRejected() {
        JsonObject vector = vectors.get(0).getAsJsonObject();
        String raw = vector.get("raw_json").getAsString();
        int width = vector.get("target_width").getAsInt();
        byte[] current = YkaCompactCodec.encode(raw, catalog, width, 5);
        assertTrue(YkaCompactCodec.wireCodecId(current) <= 4);
        assertThrows(YkaTransportException.class,
                () -> YkaCompactCodec.encode(raw, catalog, width, 4));
        assertThrows(YkaTransportException.class,
                () -> YkaCompactCodec.encode(raw, catalog, width, 0));
        assertThrows(YkaTransportException.class,
                () -> YkaCompactCodec.encode(raw, catalog, width, 6));
    }

    @Test
    public void codec4MatchesPublicSyntheticGoldenVector() throws Exception {
        JsonArray rows = new JsonArray();
        for(int index = 0; index < catalog.ordinary.size(); index++) {
            YkaCompactCodec.OrdinaryPool pool = catalog.ordinary.get(index);
            long draw = index % 4 == 0 ? 0 : index % 17 + 1;
            if(index % 8 == 0)
                draw = 7;
            else if(index % 8 == 1)
                draw = 11;

            JsonArray row = new JsonArray();
            row.add(pool.key);
            row.add(draw);
            row.add(index % catalog.statusCount);
            if(pool.slotCount > 0 && index % 3 != 0) {
                JsonArray coordinates = new JsonArray();
                java.util.List<int[]> points = YkaCompactCodec.slotPoints(
                        pool, catalog.defaultWidth, catalog.scale);
                int step = index % 3 == 1 ? 1 : 2;
                for(int slot = 0; slot < pool.slotCount; slot += step) {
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
            row.add(index % 2);
            rows.add(row);
        }

        String raw = YkaExportCodec.canonicalJson(rows);
        byte[] wire = YkaCompactCodec4.encode(raw, catalog, catalog.defaultWidth);
        assertEquals(
                "1b1601b580a252ef113e4964c06d28da80c70c1eb5cd688aef4bd63a6a015a60",
                toHex(MessageDigest.getInstance("SHA-256")
                        .digest(raw.getBytes(StandardCharsets.UTF_8))));
        assertEquals(322, wire.length);
        assertEquals(
                "3da4aa0a1d9ab928550c5c68f2389e452f2477aca99592ea969ffa0c2f74c988",
                toHex(MessageDigest.getInstance("SHA-256").digest(wire)));
        assertEquals(raw, YkaCompactCodec4.decode(wire, catalog));
    }

    @Test
    public void codec4MatchesMaxSafeDrawGoldenVector() throws Exception {
        JsonArray rows = new JsonArray();
        for(int index = 0; index < catalog.ordinary.size(); index++) {
            JsonArray row = new JsonArray();
            row.add(catalog.ordinary.get(index).key);
            row.add(index == 0 ? YkaCompactCodec.MAX_SAFE_INTEGER : 0);
            row.add(index % catalog.statusCount);
            rows.add(row);
        }

        String raw = YkaExportCodec.canonicalJson(rows);
        byte[] wire = YkaCompactCodec4.encode(raw, catalog, catalog.defaultWidth);
        assertEquals(
                "a84dfc85abaf397591e62ddfa75c8e312424a0cd8c3b182fb35dafde5764952a",
                toHex(MessageDigest.getInstance("SHA-256")
                        .digest(raw.getBytes(StandardCharsets.UTF_8))));
        assertEquals(128, wire.length);
        assertEquals(
                "27dc276c060846be8765c0179294813e1563cb03f81ae714f4a68a73772f1c74",
                toHex(MessageDigest.getInstance("SHA-256").digest(wire)));
        assertEquals(raw, YkaCompactCodec4.decode(wire, catalog));
    }


    @Test
    public void rejectsUnregisteredOrMutatedCatalog() throws IOException {
        String source = resource("YKACompactCatalog.json");
        assertThrows(YkaTransportException.class,
                () -> YkaCompactCodec.loadCatalog(source,
                        "{\"schema_version\":1,\"catalogs\":{}}"));
        assertThrows(YkaTransportException.class,
                () -> YkaCompactCodec.loadCatalog(source.replaceFirst("珐琅", "改名"), null));
    }

    private static String resource(String name) throws IOException {
        try(InputStream input = YkaCompactCodecTest.class.getResourceAsStream("/yka/" + name)) {
            if(input == null)
                throw new IOException("missing test resource: " + name);
            return new String(input.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    private static byte[] fromHex(String text) {
        byte[] output = new byte[text.length() / 2];
        for(int index = 0; index < output.length; index++)
            output[index] = (byte)Integer.parseInt(text.substring(index * 2, index * 2 + 2), 16);
        return output;
    }

    private static String toHex(byte[] value) {
        StringBuilder output = new StringBuilder(value.length * 2);
        for(byte item : value)
            output.append(String.format("%02x", item & 0xFF));
        return output.toString();
    }

}
