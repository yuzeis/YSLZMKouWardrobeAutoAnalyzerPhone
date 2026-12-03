package com.emanuelef.remote_capture.yka.capture;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;

import androidx.preference.PreferenceManager;
import androidx.test.core.app.ApplicationProvider;

import com.emanuelef.remote_capture.model.Prefs;
import com.emanuelef.remote_capture.yka.assets.YkaAssetSnapshot;
import com.emanuelef.remote_capture.yka.config.YkaConfigDictionaryPairStore;
import com.emanuelef.remote_capture.yka.export.YkaCompactCodec;
import com.emanuelef.remote_capture.yka.export.YkaExportCodec;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonNull;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import org.junit.Assert;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.Shadows;
import org.robolectric.annotation.Config;
import org.robolectric.annotation.Implementation;
import org.robolectric.annotation.Implements;
import org.robolectric.util.ReflectionHelpers;

import java.io.File;
import java.io.IOException;
import java.lang.reflect.Constructor;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 27, shadows = YkaAutoCaptureStoreTest.ShadowRename.class)
public class YkaAutoCaptureStoreTest {
    private static final String FILE_COMMITTED = "yka-auto-result.json";
    private static final String ASSET_CATALOG_VERSION = "a".repeat(64);

    @Test public void stagesAndVerifiesNewResultBeforeReplacingCommittedResult()
            throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        YkaConfigDictionaryPairStore.Snapshot pair =
                YkaConfigDictionaryPairStore.open(context).snapshot();
        YkaAutoCaptureProcessor.Result first = result(pair, 1, true);
        YkaAutoCaptureProcessor.Result second = result(pair, 2, true);

        commit(context, pair, first);
        try(YkaAutoCaptureStore.PreparedArtifacts prepared =
                    YkaAutoCaptureStore.prepareArtifacts(context, second, pair, 0)) {
            Assert.assertEquals(first.canonicalJson,
                    YkaAutoCaptureStore.readVerifiedArtifacts(context).canonicalJson);
            Assert.assertEquals(second.canonicalJson, prepared.commit().canonicalJson);
        }

        YkaAutoCaptureStore.VerifiedArtifacts stored =
                YkaAutoCaptureStore.readVerifiedArtifacts(context);
        Assert.assertEquals(second.canonicalJson, stored.canonicalJson);
        Assert.assertEquals(second.c2Base64, stored.c2Base64);
        Assert.assertEquals(second.accountBindingSha256, stored.accountBindingSha256);
        Assert.assertEquals(second.warnings, stored.warnings);
        Assert.assertTrue(readCommitted(context).getAsJsonObject("report").get("nullable")
                .isJsonNull());
    }

    @Test public void cancelledAndFailedWritesLeaveThePreviousResultAvailable()
            throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        YkaConfigDictionaryPairStore.Snapshot pair =
                YkaConfigDictionaryPairStore.open(context).snapshot();
        YkaAutoCaptureProcessor.Result first = result(pair, 1, false);
        YkaAutoCaptureProcessor.Result second = result(pair, 2, false);
        commit(context, pair, first);

        try(YkaAutoCaptureStore.PreparedArtifacts prepared =
                    YkaAutoCaptureStore.prepareArtifacts(context, second, pair, 0)) {
            Assert.assertEquals(first.canonicalJson,
                    YkaAutoCaptureStore.readVerifiedArtifacts(context).canonicalJson);
        }
        Assert.assertEquals(first.canonicalJson,
                YkaAutoCaptureStore.readVerifiedArtifacts(context).canonicalJson);

        try(YkaAutoCaptureStore.PreparedArtifacts prepared =
                    YkaAutoCaptureStore.prepareArtifacts(context, second, pair, 0)) {
            // An I/O failure at publication must not rename or remove the previous result.
            ShadowRename.failNext = true;
            Assert.assertThrows(IOException.class, prepared::commit);
        } finally {
            ShadowRename.failNext = false;
        }
        Assert.assertEquals(first.canonicalJson,
                YkaAutoCaptureStore.readVerifiedArtifacts(context).canonicalJson);
        Assert.assertEquals(0, context.getFilesDir().listFiles((dir, name) ->
                name.endsWith(".pending")).length);
    }

    @Test public void successPromptIsOnlyValidForTheResultItWasRecordedFor() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        YkaConfigDictionaryPairStore.Snapshot pair =
                YkaConfigDictionaryPairStore.open(context).snapshot();
        YkaAutoCaptureProcessor.Result first = result(pair, 1, true);
        YkaAutoCaptureProcessor.Result second = result(pair, 2, true);

        YkaAutoCaptureStore.VerifiedArtifacts committedFirst;
        try(YkaAutoCaptureStore.PreparedArtifacts prepared =
                    YkaAutoCaptureStore.prepareArtifacts(context, first, pair, 0)) {
            committedFirst = prepared.commit();
        }
        Assert.assertFalse(YkaAutoCaptureStore.isPendingFor(context, committedFirst));
        YkaAutoCaptureStore.markSuccess(context, "first.pcapng", committedFirst);
        Assert.assertTrue(YkaAutoCaptureStore.isPendingFor(context,
                YkaAutoCaptureStore.readVerifiedArtifacts(context)));

        // Power is lost after the prompt for the second capture reached storage and
        // before its result file did: the file on disk is still the first result.
        YkaAutoCaptureStore.VerifiedArtifacts lost;
        try(YkaAutoCaptureStore.PreparedArtifacts prepared =
                    YkaAutoCaptureStore.prepareArtifacts(context, second, pair, 0)) {
            lost = ReflectionHelpers.getField(prepared, "verified");
        }
        YkaAutoCaptureStore.markSuccess(context, "second.pcapng", lost);
        YkaAutoCaptureStore.VerifiedArtifacts onDisk =
                YkaAutoCaptureStore.readVerifiedArtifacts(context);
        Assert.assertEquals(first.canonicalJson, onDisk.canonicalJson);
        Assert.assertTrue(YkaAutoCaptureStore.isPending(context));
        Assert.assertFalse(YkaAutoCaptureStore.isPendingFor(context, onDisk));
        Assert.assertFalse(YkaAutoCaptureStore.isPendingFor(context, null));

        // A prompt left by a release that stored no binding is shown as before.
        YkaAutoCaptureStore.clearSessionFlags(context);
        PreferenceManager.getDefaultSharedPreferences(context).edit()
                .putBoolean("yka_auto_capture_pending", true).commit();
        Assert.assertTrue(YkaAutoCaptureStore.isPendingFor(context, onDisk));
    }

    @Test public void savedFormatTwoIsReadFromTheWireAcrossDictionaryDefaults() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        YkaConfigDictionaryPairStore.Snapshot pair = YkaConfigDictionaryPairStore.open(context).snapshot();
        YkaAutoCaptureProcessor.Result original = result(pair, 2, 2);
        commit(context, pair, original);
        Assert.assertEquals(2, readCommitted(context).getAsJsonObject("metadata")
                .get("c2_format_version").getAsInt());
        Assert.assertEquals(original.c2Base64, YkaAutoCaptureStore.readVerifiedArtifacts(context).c2Base64);
    }

    @Test public void legacyResultWithoutItsCatalogOffersOnlyVerifiedJson() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        YkaConfigDictionaryPairStore.Snapshot pair =
                YkaConfigDictionaryPairStore.open(context).snapshot();
        YkaAutoCaptureProcessor.Result original = result(pair, 1, true);
        commit(context, pair, original);
        JsonObject envelope = readCommitted(context);
        JsonObject metadata = envelope.getAsJsonObject("metadata");
        metadata.remove("c2_format_version");
        // Represents a previously committed remote pair that is no longer retained.
        metadata.addProperty("config_id", "retired-remote-pair");
        writeLegacyFiles(context, envelope, metadata);
        Files.delete(new File(context.getFilesDir(), FILE_COMMITTED).toPath());

        YkaAutoCaptureStore.VerifiedArtifacts stored =
                YkaAutoCaptureStore.readVerifiedArtifacts(context);
        Assert.assertEquals(original.canonicalJson, stored.canonicalJson);
        Assert.assertEquals(original.accountBindingSha256, stored.accountBindingSha256);
        Assert.assertEquals("", stored.c2Base64);
        Assert.assertEquals("", stored.c2Base64Sha256);
        YkaAssetSnapshot.Result assets = YkaAssetSnapshot.readLatest(context, ASSET_CATALOG_VERSION);
        Assert.assertEquals(original.canonicalJson, assets.canonicalJson);
        Assert.assertEquals("", assets.c2Base64);
        Assert.assertEquals("", assets.reportSha256);
        Assert.assertNull(assets.snapshot());

        metadata.addProperty("export_binding_sha256", "0".repeat(64));
        writeLegacyFiles(context, envelope, metadata);
        Assert.assertThrows(IOException.class, () ->
                YkaAutoCaptureStore.readVerifiedArtifacts(context));
    }

    @Test public void assetReportAndExportComeFromTheSameCommit() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        YkaConfigDictionaryPairStore.Snapshot pair =
                YkaConfigDictionaryPairStore.open(context).snapshot();
        // Both captures have the same import rows. The report's scene evidence is different.
        YkaAutoCaptureProcessor.Result first = result(pair, 2, 2);
        YkaAutoCaptureProcessor.Result second = result(pair, 2, 2);
        setSceneEvidence(first.report, 101);
        setSceneEvidence(second.report, 202);

        Assert.assertNull(YkaAssetSnapshot.readLatest(context, ASSET_CATALOG_VERSION));
        commit(context, pair, first);
        try(YkaAutoCaptureStore.PreparedArtifacts prepared =
                    YkaAutoCaptureStore.prepareArtifacts(context, second, pair, 504)) {
            YkaAssetSnapshot.Result before = YkaAssetSnapshot.readLatest(context, ASSET_CATALOG_VERSION);
            Assert.assertEquals(first.canonicalJson, before.canonicalJson);
            Assert.assertEquals(first.c2Base64, before.c2Base64);
            Assert.assertEquals("", before.localOwnerKey);
            Assert.assertEquals(101, firstScene(before.snapshot()));
            Assert.assertTrue(before.snapshot().get("game_version_code").isJsonNull());
            Assert.assertTrue(before.snapshot().get("captured_at_epoch_ms").getAsLong() > 0);
            JsonObject copy = before.snapshot();
            copy.remove("scenes");
            Assert.assertEquals(101, firstScene(before.snapshot()));
            Assert.assertFalse(before.snapshot().getAsJsonObject("exports").has("c2_base64"));

            YkaAutoCaptureStore.VerifiedArtifacts published = prepared.commit();
            YkaAssetSnapshot.Result after = YkaAssetSnapshot.readLatest(context, ASSET_CATALOG_VERSION);
            Assert.assertEquals(before.canonicalSha256, after.canonicalSha256);
            Assert.assertNotEquals(before.reportSha256, after.reportSha256);
            Assert.assertEquals(published.reportSha256, after.reportSha256);
            Assert.assertEquals(202, firstScene(after.snapshot()));
            Assert.assertEquals(504L, after.snapshot().get("game_version_code").getAsLong());
        }
    }

    @Test public void assetReportDigestRejectsChangedReportAndNeverFallsBackToLegacy() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        YkaConfigDictionaryPairStore.Snapshot pair =
                YkaConfigDictionaryPairStore.open(context).snapshot();
        YkaAutoCaptureProcessor.Result original = result(pair, 2, 2);
        setSceneEvidence(original.report, 101);
        commit(context, pair, original);

        JsonObject envelope = readCommitted(context);
        writeLegacyFiles(context, envelope, envelope.getAsJsonObject("metadata"));
        setSceneEvidence(envelope.getAsJsonObject("report"), 202);
        Files.write(new File(context.getFilesDir(), FILE_COMMITTED).toPath(),
                envelope.toString().getBytes(StandardCharsets.UTF_8));
        Assert.assertThrows(IOException.class, () ->
                YkaAssetSnapshot.readLatest(context, ASSET_CATALOG_VERSION));
        // The previous export screen still uses the independently verified JSON and C2.
        Assert.assertEquals(original.canonicalJson,
                YkaAutoCaptureStore.readVerifiedArtifacts(context).canonicalJson);
    }

    @Test public void betaTwoEnvelopeSuppliesItsSameReportWithoutInventingATimestamp()
            throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        YkaConfigDictionaryPairStore.Snapshot pair =
                YkaConfigDictionaryPairStore.open(context).snapshot();
        YkaAutoCaptureProcessor.Result original = result(pair, 2, false);
        setSceneEvidence(original.report, 101);
        commit(context, pair, original);

        JsonObject envelope = readCommitted(context);
        JsonObject metadata = envelope.getAsJsonObject("metadata");
        metadata.remove("report_sha256");
        metadata.remove("captured_at_epoch_ms");
        Path path = new File(context.getFilesDir(), FILE_COMMITTED).toPath();
        Files.write(path, envelope.toString().getBytes(StandardCharsets.UTF_8));

        YkaAssetSnapshot.Result assets = YkaAssetSnapshot.readLatest(context, ASSET_CATALOG_VERSION);
        Assert.assertEquals(original.canonicalJson, assets.canonicalJson);
        Assert.assertEquals(101, firstScene(assets.snapshot()));
        Assert.assertTrue(assets.snapshot().get("captured_at_epoch_ms").isJsonNull());
        Assert.assertTrue(assets.snapshot().get("game_version_code").isJsonNull());
        Assert.assertEquals(YkaAutoCaptureStore.readVerifiedArtifacts(context).reportSha256,
                assets.reportSha256);

        envelope.getAsJsonObject("report").getAsJsonObject("account_identity")
                .addProperty("observation_count", 1);
        Files.write(path, envelope.toString().getBytes(StandardCharsets.UTF_8));
        Assert.assertThrows(IOException.class, () ->
                YkaAssetSnapshot.readLatest(context, ASSET_CATALOG_VERSION));
    }

    private static void setSceneEvidence(JsonObject report, int scene) {
        JsonArray items = new JsonArray();
        items.add(scene);
        JsonObject evidence = new JsonObject();
        evidence.addProperty("snapshot_complete", true);
        evidence.add("owned_tmp_ids", items);
        JsonObject coverage = new JsonObject();
        coverage.add("shot_src_unlocks", evidence);
        report.add("data_coverage", coverage);
    }

    private static int firstScene(JsonObject snapshot) {
        return snapshot.getAsJsonObject("scenes").getAsJsonArray("owned_ids").get(0).getAsInt();
    }

    @SuppressWarnings("deprecation")
    @Test public void incompatibleGameVersionDoesNotHideCommittedJson() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        YkaConfigDictionaryPairStore.Snapshot pair =
                YkaConfigDictionaryPairStore.open(context).snapshot();
        YkaAutoCaptureProcessor.Result original = result(pair, 1, true);
        commit(context, pair, original);

        PackageInfo game = new PackageInfo();
        game.packageName = YkaTargetApps.OFFICIAL_PACKAGE;
        game.versionCode = 1000;
        game.applicationInfo = new ApplicationInfo();
        game.applicationInfo.packageName = game.packageName;
        Shadows.shadowOf(context.getPackageManager()).installPackage(game);
        PreferenceManager.getDefaultSharedPreferences(context).edit()
                .putStringSet(Prefs.PREF_APP_FILTER, Collections.singleton(game.packageName)).apply();
        Assert.assertThrows(IllegalArgumentException.class, () ->
                YkaConfigDictionaryPairStore.open(context).snapshot());

        YkaAutoCaptureStore.VerifiedArtifacts stored =
                YkaAutoCaptureStore.readVerifiedArtifacts(context);
        Assert.assertEquals(original.canonicalJson, stored.canonicalJson);
        Assert.assertEquals(original.accountBindingSha256, stored.accountBindingSha256);
        Assert.assertEquals("", stored.c2Base64);
    }

    private static void commit(Context context, YkaConfigDictionaryPairStore.Snapshot pair,
            YkaAutoCaptureProcessor.Result result) throws IOException {
        try(YkaAutoCaptureStore.PreparedArtifacts prepared =
                    YkaAutoCaptureStore.prepareArtifacts(context, result, pair, 0)) {
            prepared.commit();
        }
    }

    private static JsonObject readCommitted(Context context) throws IOException {
        byte[] bytes = Files.readAllBytes(new File(context.getFilesDir(), FILE_COMMITTED).toPath());
        return JsonParser.parseString(new String(bytes, StandardCharsets.UTF_8)).getAsJsonObject();
    }

    private static void writeLegacyFiles(Context context, JsonObject envelope, JsonObject metadata)
            throws IOException {
        Path directory = context.getFilesDir().toPath();
        Files.write(directory.resolve("yka-auto-import.json"),
                envelope.get("canonical_json").getAsString().getBytes(StandardCharsets.UTF_8));
        Files.write(directory.resolve("yka-auto-c2-base64.txt"),
                envelope.get("c2_base64").getAsString().getBytes(StandardCharsets.UTF_8));
        Files.write(directory.resolve("yka-auto-warnings.json"),
                envelope.get("warnings").toString().getBytes(StandardCharsets.UTF_8));
        Files.write(directory.resolve("yka-auto-metadata.json"),
                metadata.toString().getBytes(StandardCharsets.UTF_8));
    }

    private static YkaAutoCaptureProcessor.Result result(
            YkaConfigDictionaryPairStore.Snapshot pair, int drawCount, boolean c2)
            throws Exception {
        return result(pair, drawCount, c2 ? 1 : 0);
    }

    private static YkaAutoCaptureProcessor.Result result(
            YkaConfigDictionaryPairStore.Snapshot pair, int drawCount, int formatVersion)
            throws Exception {
        boolean c2 = formatVersion != 0;
        JsonArray rows = new JsonArray();
        YkaCompactCodec.Catalog catalog = pair.catalog();
        JsonObject catalogData = JsonParser.parseString(
                pair.config().compactCatalogJson()).getAsJsonObject();
        for(JsonElement pool : catalogData.getAsJsonArray("ordinary")) {
            JsonArray row = new JsonArray();
            row.add(pool.getAsJsonObject().get("key").getAsString());
            row.add(rows.isEmpty() ? drawCount : 0);
            row.add(0);
            rows.add(row);
        }
        for(JsonElement background : catalogData.getAsJsonArray("background")) {
            JsonArray row = new JsonArray();
            row.add(background.getAsJsonObject().get("key").getAsString());
            row.add(0);
            rows.add(row);
        }
        String canonical = rows.toString();
        String canonicalSha = YkaExportCodec.sha256Utf8(canonical);
        String base64 = c2 ? YkaExportCodec.encodeBase64(
                YkaCompactCodec.encode(canonical, catalog, null, formatVersion)) : "";
        String c2Sha = c2 ? YkaExportCodec.sha256Utf8(base64) : "";
        JsonObject identity = new JsonObject();
        identity.addProperty("status", "observed_absent");
        identity.addProperty("observation_count", 0);
        identity.addProperty("unique_identity_count", 0);
        JsonObject report = new JsonObject();
        report.add("account_identity", identity);
        report.add("nullable", JsonNull.INSTANCE);

        Constructor<YkaAutoCaptureProcessor.Result> ctor =
                YkaAutoCaptureProcessor.Result.class.getDeclaredConstructor(
                        JsonObject.class, String.class, String.class, List.class,
                        String.class, String.class, String.class, String.class, String.class,
                        String.class, String.class, String.class, String.class, long.class,
                        String.class, String.class, long.class, String.class, int.class, int.class,
                        String.class);
        ctor.setAccessible(true);
        return ctor.newInstance(report, canonical, base64,
                new ArrayList<>(List.of("test warning")), "", "", canonicalSha, c2Sha,
                YkaAutoCaptureProcessor.wardrobeBindingSha256(canonicalSha, c2Sha), "profile",
                YkaAutoCaptureProcessor.SOURCE_CONFIGURATION,
                YkaAutoCaptureProcessor.SOURCE_CONFIGURATION, pair.config().configId(),
                pair.config().configVersion(), pair.config().signedPayloadSha256(),
                pair.dictionary().dictionaryId(), pair.dictionary().dictionaryVersion(),
                pair.dictionary().payloadSha(), formatVersion, catalog.catalogIdValue(),
                catalog.contentSha256());
    }

    @Implements(Os.class)
    public static class ShadowRename {
        static boolean failNext;

        @Implementation
        protected static void rename(String source, String destination) throws ErrnoException {
            if(failNext) throw new ErrnoException("rename", OsConstants.EIO);
            try {
                Files.move(Path.of(source), Path.of(destination),
                        StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            } catch(IOException error) {
                throw new ErrnoException("rename", OsConstants.EIO, error);
            }
        }
    }
}
