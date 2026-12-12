package com.emanuelef.remote_capture.yka.export;

import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.os.Looper;
import android.widget.EditText;
import android.widget.TextView;

import androidx.test.core.app.ApplicationProvider;

import com.emanuelef.remote_capture.R;
import com.emanuelef.remote_capture.yka.config.YkaConfigDictionaryPairStore;
import com.emanuelef.remote_capture.yka.importer.YkaWechatImport.ImportDataError;
import com.google.android.material.button.MaterialButtonToggleGroup;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import org.junit.Assert;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.Robolectric;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.Shadows;
import org.robolectric.android.controller.ActivityController;
import org.robolectric.annotation.Config;
import org.robolectric.util.ReflectionHelpers;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.nio.file.Files;
import java.time.Duration;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.BooleanSupplier;

import java.util.ArrayList;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;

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

    @Test public void largeCaptureUriIsReadAndSurvivesRecreation() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        String original = "[[\"lx29\",0,0]]";
        String paddedJson = original + " ".repeat(200_001);
        byte[] content = paddedJson.getBytes(StandardCharsets.UTF_8);
        Uri uri = Uri.parse("content://" + context.getPackageName()
                + ".fileprovider/yka_reports/large-handoff.json");
        Shadows.shadowOf(context.getContentResolver()).registerInputStreamSupplier(uri,
                () -> new ByteArrayInputStream(content));
        Intent intent = new Intent(context, YkaExportActivity.class).setData(uri);

        ActivityController<YkaExportActivity> controller =
                Robolectric.buildActivity(YkaExportActivity.class, intent).setup();
        await(() -> original.equals(output(controller.get())));
        controller.recreate();
        await(() -> original.equals(output(controller.get())));
        controller.pause().stop().destroy();
    }

    @Test public void exportFormatCanAdvanceWithoutReencodingRetainedFormatOne() throws Exception {
        YkaCompactCodec.Catalog catalog = YkaCompactCodec.loadCatalog(
                resource("YKACompactCatalog.json"), null);
        String json = fullJson(catalog);
        YkaExportActivity.CodeSet v1 = YkaExportActivity.buildCodes(json, catalog,
                YkaCompactCodec.FORMAT_VERSION, null);
        Assert.assertNull(v1.c2Error);
        Assert.assertEquals(1, YkaExportCodec.decodeBase64(v1.c2Base64)[0] & 0xFF);
        YkaExportActivity.CodeSet v2 = YkaExportActivity.buildCodes(json, catalog,
                YkaCompactCodec.FORMAT_VERSION_2, null);
        Assert.assertNull(v2.c2Error);
        Assert.assertEquals(2, YkaExportCodec.decodeBase64(v2.c2Base64)[0] & 0xFF);
        YkaExportActivity.CodeSet retained = YkaExportActivity.buildCodes(json, catalog,
                YkaCompactCodec.FORMAT_VERSION_2, v1.c2Base64);
        Assert.assertNull(retained.c2Error);
        Assert.assertEquals(v1.c2Base64, retained.c2Base64);
    }

    @Test public void missingCatalogKeepsRawJsonAvailable()
            throws Exception {
        YkaCompactCodec.Catalog catalog = YkaCompactCodec.loadCatalog(
                resource("YKACompactCatalog.json"), null);
        String raw = fullJson(catalog);

        YkaExportActivity.CodeSet codes =
                YkaExportActivity.buildCodes(raw, catalog);
        Assert.assertEquals(raw, codes.canonical);
        Assert.assertFalse(codes.c2Base64.isEmpty());
        Assert.assertNull(codes.c2Error);

        YkaExportActivity.CodeSet withoutRetainedPair =
                YkaExportActivity.buildCodes(raw, null);
        Assert.assertEquals(raw, withoutRetainedPair.canonical);
        Assert.assertEquals("", withoutRetainedPair.c2Base64);
        Assert.assertNotNull(withoutRetainedPair.c2Error);
    }

    @Test public void nonDefaultCatalogWidthPreservesItsCoordinatesAndRawJsonFallback()
            throws Exception {
        JsonObject definition = JsonParser.parseString(resource("YKACompactCatalog.json"))
                .getAsJsonObject();
        definition.addProperty("default_width", 400);
        definition.addProperty("content_sha256", "");
        definition.addProperty("content_sha256", YkaExportCodec.sha256Utf8(definition.toString()));
        YkaCompactCodec.Catalog catalog = YkaCompactCodec.loadCatalog(definition.toString(), null);
        JsonArray rows = JsonParser.parseString(fullJson(catalog)).getAsJsonArray();
        JsonArray first = rows.get(0).getAsJsonArray();
        Assert.assertEquals("wxz30", first.get(0).getAsString());
        // Frozen catalog 1 first slot center (0.125, 0.14), source 983 x 930, marker size 49.
        first.add("");
        first.add(JsonParser.parseString("[26,28]"));
        String at400 = rows.toString();
        YkaExportActivity.CodeSet encoded = YkaExportActivity.buildCodes(at400, catalog);
        Assert.assertNull(encoded.c2Error);
        Assert.assertEquals(at400, encoded.canonical);
        Assert.assertArrayEquals(YkaCompactCodec.encode(at400, catalog, 400),
                YkaExportCodec.decodeBase64(encoded.c2Base64));

        first.set(4, JsonParser.parseString("[8,10]"));
        String at261 = rows.toString();
        Assert.assertEquals(at261, YkaCompactCodec.decode(
                YkaCompactCodec.encode(at261, catalog, 261), catalog));
        YkaExportActivity.CodeSet fallback = YkaExportActivity.buildCodes(at261, catalog);
        Assert.assertEquals(at261, fallback.canonical);
        Assert.assertTrue(fallback.c2Base64.isEmpty());
        Assert.assertTrue(fallback.c2Error.contains("coordinate is not in the compact catalog"));
    }

    @Test public void malformedRowsAreRejectedWithAndWithoutAvailableCatalog() throws Exception {
        YkaCompactCodec.Catalog catalog = YkaCompactCodec.loadCatalog(
                resource("YKACompactCatalog.json"), null);
        for(String input : new String[]{"[1]", "[[\"lx29\",0,0],[\"lx29\",1,0]]"}) {
            Assert.assertThrows(ImportDataError.class,
                    () -> YkaExportActivity.buildCodes(input, catalog));
            Assert.assertThrows(ImportDataError.class,
                    () -> YkaExportActivity.buildCodes(input, null));
        }
        String validPartial = "[[\"lx29\",0,0]]";
        YkaExportActivity.CodeSet result = YkaExportActivity.buildCodes(validPartial, catalog);
        Assert.assertEquals(validPartial, result.canonical);
        Assert.assertTrue(result.c2Base64.isEmpty());
        Assert.assertNotNull(result.c2Error);
    }

    @Test public void restoredManualFileKeepsLatestInputAndSelectedFormat()
            throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        String original = "[[\"lx29\",0,0]]";
        Intent capture = YkaExportActivity.createIntent(context, original,
                "earlier capture", new ArrayList<>(), "100000000000001",
                "missing-config", 2, "A".repeat(64),
                "missing-dictionary", 3, "B".repeat(64));
        String raw = fullJson(YkaConfigDictionaryPairStore.open(context).snapshot().catalog());
        File input = File.createTempFile("wardrobe", ".json", context.getCacheDir());
        Files.write(input.toPath(), raw.getBytes(StandardCharsets.UTF_8));
        ActivityController<YkaExportActivity> first =
                Robolectric.buildActivity(YkaExportActivity.class, capture).setup();

        await(() -> original.equals(output(first.get())));
        Assert.assertFalse(first.get().findViewById(R.id.yka_export_format_c2).isEnabled());
        ReflectionHelpers.callInstanceMethod(first.get(), "loadJson",
                ReflectionHelpers.ClassParameter.from(Uri.class, Uri.fromFile(input)));
        await(() -> raw.equals(output(first.get())));
        MaterialButtonToggleGroup formats = first.get().findViewById(R.id.yka_export_format);
        formats.check(R.id.yka_export_format_c2);
        String expectedC2 = output(first.get());
        Assert.assertFalse(expectedC2.isEmpty());
        Assert.assertNotEquals(raw, expectedC2);
        Assert.assertFalse(first.get().findViewById(R.id.yka_export_input).isSaveEnabled());
        Assert.assertFalse(first.get().findViewById(R.id.yka_export_output).isSaveEnabled());

        String draft = "[[\"lx29\",3,0]]";
        ((EditText)first.get().findViewById(R.id.yka_export_input)).setText(draft);
        first.recreate();
        await(() -> expectedC2.equals(output(first.get())));
        EditText restoredInput = first.get().findViewById(R.id.yka_export_input);
        Assert.assertEquals(draft, restoredInput.getText().toString());

        Bundle state = new Bundle();
        first.pause().stop().saveInstanceState(state);
        // Reopen with a new ViewModelStore and with the original document already gone.
        Files.delete(input.toPath());
        ActivityController<YkaExportActivity> reopened =
                Robolectric.buildActivity(YkaExportActivity.class, capture).setup(state);
        try {
            await(() -> expectedC2.equals(output(reopened.get())));
            TextView source = reopened.get().findViewById(R.id.yka_export_source);
            Assert.assertEquals(input.getName(), source.getText().toString());
            Assert.assertTrue(reopened.get().findViewById(R.id.yka_export_copy).isEnabled());
        } finally {
            reopened.pause().stop().destroy();
            first.destroy();
        }
    }

    @Test public void restoringUncachedDocumentWithoutReadPermissionOffersReselection()
            throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        Intent earlierCapture = YkaExportActivity.createIntent(context, "[[\"lx29\",0,0]]",
                "earlier capture", new ArrayList<>(), "100000000000001");
        Uri document = Uri.parse("content://documents.example/wardrobe.json");
        YkaConfigDictionaryPairStore.Snapshot pair =
                YkaConfigDictionaryPairStore.open(context).snapshot();
        String raw = fullJson(pair.catalog());
        String expectedCode = YkaExportActivity.buildCodes(raw, pair.catalog(),
                pair.dictionary().exportFormatVersion(), null).c2Base64;
        Assert.assertFalse(expectedCode.isEmpty());
        AtomicBoolean canRead = new AtomicBoolean(false);
        Shadows.shadowOf(context.getContentResolver()).registerInputStreamSupplier(document, () -> {
            if(!canRead.get())
                throw new SecurityException("former document grant is unavailable");
            return new ByteArrayInputStream(raw.getBytes(StandardCharsets.UTF_8));
        });

        // Start a new Activity and ViewModel with state saved before the document was cached.
        Bundle pendingSelection = new Bundle();
        pendingSelection.putString("export.import_key", UUID.randomUUID().toString());
        pendingSelection.putString("export.import_uri", document.toString());
        pendingSelection.putString("export.format", "C2");
        ActivityController<YkaExportActivity> controller =
                Robolectric.buildActivity(YkaExportActivity.class, earlierCapture)
                        .setup(pendingSelection);
        YkaExportActivity reopened = controller.get();
        try {
            TextView status = reopened.findViewById(R.id.yka_export_status);
            String reselect = reopened.getString(R.string.yka_export_input_unavailable);
            await(() -> reselect.contentEquals(status.getText()));
            Assert.assertEquals("", output(reopened));
            for(int id : new int[]{R.id.yka_export_copy, R.id.yka_export_save,
                    R.id.yka_export_share, R.id.yka_export_qr}) {
                Assert.assertFalse(reopened.findViewById(id).isEnabled());
            }
            Assert.assertTrue(reopened.findViewById(R.id.yka_export_open).isEnabled());
            Assert.assertTrue(reopened.findViewById(R.id.yka_export_paste).isEnabled());

            canRead.set(true);
            ReflectionHelpers.callInstanceMethod(reopened, "loadJson",
                    ReflectionHelpers.ClassParameter.from(Uri.class, document));
            await(() -> expectedCode.equals(output(reopened)));
            Assert.assertTrue(reopened.findViewById(R.id.yka_export_copy).isEnabled());
        } finally {
            controller.pause().stop().destroy();
        }
    }

    private static String output(YkaExportActivity activity) {
        TextView view = activity.findViewById(R.id.yka_export_output);
        return view.getText().toString();
    }

    private static void await(BooleanSupplier done) throws InterruptedException {
        long stop = System.nanoTime() + TimeUnit.SECONDS.toNanos(12);
        while(!done.getAsBoolean() && System.nanoTime() < stop) {
            Shadows.shadowOf(Looper.getMainLooper()).idleFor(Duration.ofMillis(20));
            Thread.sleep(5);
        }
        Assert.assertTrue("Expected export state was not rendered", done.getAsBoolean());
    }

    private static String fullJson(YkaCompactCodec.Catalog catalog) {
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
        return YkaExportCodec.canonicalJson(rows);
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
