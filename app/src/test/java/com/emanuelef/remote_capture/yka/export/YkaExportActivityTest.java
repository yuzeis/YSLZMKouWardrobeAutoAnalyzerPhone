package com.emanuelef.remote_capture.yka.export;

import android.content.Context;
import android.content.Intent;
import android.widget.EditText;

import androidx.test.core.app.ApplicationProvider;

import com.emanuelef.remote_capture.R;
import com.emanuelef.remote_capture.yka.config.YkaC1Dictionary;
import com.google.gson.JsonArray;

import org.junit.Assert;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.Robolectric;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.android.controller.ActivityController;
import org.robolectric.annotation.Config;

import java.util.ArrayList;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 27)
public class YkaExportActivityTest {
    @Test public void captureIntentCarriesRawJsonAndIdentity() {
        Context context = ApplicationProvider.getApplicationContext();
        ArrayList<String> warnings = new ArrayList<>();
        warnings.add("compatibility notice");

        Intent intent = YkaExportActivity.createIntent(context, "[[\"lx29\",0,0]]",
                "automatic capture", warnings, "100000000000001",
                "config-v2", 2, "A".repeat(64),
                "dictionary-v3", 3, "B".repeat(64));

        Assert.assertEquals("[[\"lx29\",0,0]]",
                intent.getStringExtra(YkaExportActivity.EXTRA_CANONICAL_JSON));
        Assert.assertEquals("automatic capture",
                intent.getStringExtra(YkaExportActivity.EXTRA_SOURCE_NAME));
        Assert.assertEquals(warnings,
                intent.getStringArrayListExtra(YkaExportActivity.EXTRA_WARNINGS));
        Assert.assertEquals("100000000000001",
                intent.getStringExtra(YkaExportActivity.EXTRA_ACCOUNT_ID));
        Assert.assertEquals("config-v2",
                intent.getStringExtra(YkaExportActivity.EXTRA_CONFIG_ID));
        Assert.assertEquals(2, intent.getLongExtra(
                YkaExportActivity.EXTRA_CONFIG_VERSION, 0));
        Assert.assertEquals("A".repeat(64), intent.getStringExtra(
                YkaExportActivity.EXTRA_CONFIG_PAYLOAD_SHA256));
        Assert.assertEquals("dictionary-v3", intent.getStringExtra(
                YkaExportActivity.EXTRA_DICTIONARY_ID));
        Assert.assertEquals(3, intent.getLongExtra(
                YkaExportActivity.EXTRA_DICTIONARY_VERSION, 0));
        Assert.assertEquals("B".repeat(64), intent.getStringExtra(
                YkaExportActivity.EXTRA_DICTIONARY_PAYLOAD_SHA256));
    }

    @Test public void openingCaptureIntentImmediatelyFillsRawJsonInput() {
        Context context = ApplicationProvider.getApplicationContext();
        String rawJson = "[[\"lx29\",0,0]]";
        Intent intent = YkaExportActivity.createIntent(context, rawJson,
                "automatic capture", new ArrayList<>(), "100000000000001");

        ActivityController<YkaExportActivity> controller =
                Robolectric.buildActivity(YkaExportActivity.class, intent).create();
        EditText input = controller.get().findViewById(R.id.yka_export_input);
        Assert.assertEquals(rawJson, input.getText().toString());
        controller.destroy();
    }

    @Test public void missingDictionaryKeepsRawJsonAndJ1Available()
            throws Exception {
        YkaCompactCodec.Catalog catalog = YkaCompactCodec.loadCatalog(
                resource("YKACompactCatalog.json"), null);
        JsonArray rows = new JsonArray();
        for(YkaCompactCodec.OrdinaryPool pool : catalog.ordinary) {
            JsonArray row = new JsonArray();
            row.add(pool.key);
            row.add(0);
            row.add(0);
            rows.add(row);
        }
        for(String key : catalog.backgrounds) {
            JsonArray row = new JsonArray();
            row.add(key);
            row.add(0);
            rows.add(row);
        }
        String raw = YkaExportCodec.canonicalJson(rows);

        YkaExportActivity.CodeSet codes =
                YkaExportActivity.buildCodes(raw, catalog, null);
        Assert.assertEquals(raw, codes.canonical);
        Assert.assertTrue(codes.j1.startsWith("J1:"));
        Assert.assertEquals("", codes.t1);
        Assert.assertEquals("", codes.t2);
        Assert.assertNotNull(codes.c1Error);
        Assert.assertEquals(raw, YkaExportCodec.decodeJ1(codes.j1));

        YkaExportActivity.CodeSet withoutRetainedPair =
                YkaExportActivity.buildCodes(raw, null, null);
        Assert.assertEquals(raw, withoutRetainedPair.canonical);
        Assert.assertEquals(codes.j1, withoutRetainedPair.j1);
        Assert.assertEquals("", withoutRetainedPair.t1);
        Assert.assertEquals("", withoutRetainedPair.t2);
    }

    @Test public void standaloneDictionaryDecodesC1WithoutGeneralConfig()
            throws Exception {
        byte[] trust = Files.readAllBytes(Path.of(
                "src/main/assets/yka/YKAConfigTrust.json"));
        YkaC1Dictionary dictionary = YkaC1Dictionary.load(
                resource("YKAC1Dictionary.json").getBytes(StandardCharsets.UTF_8),
                trust);
        YkaCompactCodec.Catalog catalog = dictionary.activeCatalog();
        JsonArray rows = new JsonArray();
        for(YkaCompactCodec.OrdinaryPool pool : catalog.ordinary) {
            JsonArray row = new JsonArray();
            row.add(pool.key);
            row.add(0);
            row.add(0);
            rows.add(row);
        }
        for(String key : catalog.backgrounds) {
            JsonArray row = new JsonArray();
            row.add(key);
            row.add(0);
            rows.add(row);
        }
        String raw = YkaExportCodec.canonicalJson(rows);
        byte[] wire = YkaCompactCodec.encode(raw, catalog, null,
                dictionary.supportedCodecCount());

        Assert.assertEquals(raw, YkaExportCodec.decodeTransportWithDictionary(
                YkaExportCodec.encodeBase64(wire), dictionary));
    }

    private static String resource(String name) throws Exception {
        try(InputStream input = YkaExportActivityTest.class.getResourceAsStream(
                "/yka/" + name)) {
            if(input == null)
                throw new IllegalStateException("missing test resource: " + name);
            return new String(input.readAllBytes(), StandardCharsets.UTF_8);
        }
    }
}
