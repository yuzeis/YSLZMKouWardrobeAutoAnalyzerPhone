package com.emanuelef.remote_capture.yka.export;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import org.junit.BeforeClass;
import org.junit.Test;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;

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
            byte[] actual = YkaCompactCodec.encode(raw, catalog, width);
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
                () -> YkaCompactCodec.encode(raw + "\n", catalog, 120));

        byte[] wire = fromHex(vector.get("c1_wire_hex").getAsString());
        wire[wire.length - 1] ^= 1;
        assertThrows(YkaTransportException.class,
                () -> YkaCompactCodec.decode(wire, catalog));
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
}
