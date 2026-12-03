package com.emanuelef.remote_capture.yka;

import com.emanuelef.remote_capture.yka.capture.YkaAutoCaptureProcessor;
import com.emanuelef.remote_capture.yka.export.YkaExportCodec;
import com.google.gson.JsonArray;
import com.google.gson.JsonParser;

import org.junit.Assert;
import org.junit.Assume;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

/** Catalog 7 exports of the two historical login captures with catalog 1 goldens. */
public final class HistoricalCaptureGolden {
    private static final int CATALOG_3_SOURCE_ROW_COUNT = 351;
    private static final int CATALOG_7_SOURCE_ROW_COUNT = 368;
    private static final int CATALOG_3_DEFAULT_ROW_BYTES = 191;
    private static final int CATALOG_7_ADDITIONAL_DEFAULT_ROW_BYTES = 211;

    private HistoricalCaptureGolden() {
    }

    public static Path requireAvailable(Path path) {
        boolean available = Files.isRegularFile(path);
        if(Boolean.getBoolean("yka.integration.requireEvidence"))
            Assert.assertTrue("required historical fixture is missing: " + path, available);
        else
            Assume.assumeTrue("private historical fixture is unavailable", available);
        return path;
    }

    public static void assertAutomaticLogin(YkaAutoCaptureProcessor.Result result) {
        assertCatalog7Capture(result, 9637,
                "2D6EC1C49758E03CDF2A50DB5F159776CE85442D0986D34327C1E3EC68214DF2");
    }

    public static void assertFinalLogin(YkaAutoCaptureProcessor.Result result) {
        assertCatalog7Capture(result, 9683,
                "0D5BA195F0D939D2E3C02625104C2AEEA75323F2CDFC17CBED9912B8C98EA3E7");
    }

    private static void assertCatalog7Capture(YkaAutoCaptureProcessor.Result result,
                                               int historicalBytes, String historicalSha256) {
        Assert.assertNotNull(result);
        Assert.assertEquals(7, result.catalogId);
        String canonical = result.canonicalJson;
        Assert.assertEquals(historicalBytes + CATALOG_3_DEFAULT_ROW_BYTES
                        + CATALOG_7_ADDITIONAL_DEFAULT_ROW_BYTES,
                canonical.getBytes(StandardCharsets.UTF_8).length);
        Assert.assertEquals(YkaExportCodec.sha256Utf8(canonical), result.canonicalSha256);

        JsonArray rows = JsonParser.parseString(canonical).getAsJsonArray();
        Assert.assertTrue("source JSON should be canonical", canonical.equals(rows.toString()));
        Assert.assertEquals(CATALOG_7_SOURCE_ROW_COUNT, rows.size());
        // Reverse the catalog 7 additions before checking the catalog 3 source positions.
        removeDefaultRows(rows, 356, ",0", "bg133", "bg134", "bg135", "bg136", "bg137", "bg138",
                "bg139", "bg140", "bg141", "bg142", "bg143", "bg144");
        removeDefaultRows(rows, 221, ",0,0", "lx32", "pp32", "cl33");
        removeDefaultRows(rows, 0, ",0,0", "wxz32", "wxf32");
        Assert.assertEquals(CATALOG_3_SOURCE_ROW_COUNT, rows.size());
        // Catalog 3 source positions. Remove from the end to preserve every earlier index.
        removeDefaultRows(rows, 345, ",0", "bg127", "bg128", "bg129", "bg130", "bg131", "bg132");
        removeDefaultRows(rows, 216, ",0,0", "mh11", "cl31", "cl32");
        removeDefaultRows(rows, 0, ",0,0", "lx31", "pp31", "wxz31", "wxf31", "lx30", "pp30");

        String historical = rows.toString();
        Assert.assertEquals(historicalBytes, historical.getBytes(StandardCharsets.UTF_8).length);
        Assert.assertEquals(historicalSha256, YkaExportCodec.sha256Utf8(historical));
    }

    private static void removeDefaultRows(JsonArray rows, int firstIndex, String values,
                                          String... keys) {
        for(int offset = keys.length - 1; offset >= 0; offset--) {
            String key = keys[offset];
            String expected = "[\"" + key + "\"" + values + "]";
            Assert.assertTrue("missing, changed or misplaced default row: " + key,
                    expected.equals(rows.remove(firstIndex + offset).toString()));
        }
    }
}
