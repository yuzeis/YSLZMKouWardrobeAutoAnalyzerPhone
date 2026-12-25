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

    @Test public void reportIsOnlyReturnedForTheExactCommittedCanonicalJson()
            throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        YkaConfigDictionaryPairStore.Snapshot pair =
                YkaConfigDictionaryPairStore.open(context).snapshot();
        YkaAutoCaptureProcessor.Result result = result(pair, 1, true);
        commit(context, pair, result);

        JsonObject report = YkaAutoCaptureStore.readReportFor(context, result.canonicalJson);
        Assert.assertNotNull(report);
        Assert.assertTrue(report.get("nullable").isJsonNull());
        Assert.assertNull(YkaAutoCaptureStore.readReportFor(context, "{}"));
        Assert.assertNull(YkaAutoCaptureStore.readReportFor(context, null));
    }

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

    @Test public void unreadableResultIsToldApartFromADamagedOne() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        File committed = new File(context.getFilesDir(), FILE_COMMITTED);
        // Opening a directory fails the way a file without read permission does.
        Assert.assertTrue(committed.mkdir());
        try {
            Assert.assertThrows(YkaAutoCaptureStore.ResultUnreadableException.class,
                    () -> YkaAutoCaptureStore.readVerifiedArtifacts(context));
        } finally {
            Assert.assertTrue(committed.delete());
        }

        Files.write(committed.toPath(), new byte[] { '{' });
        IOException damaged = Assert.assertThrows(IOException.class,
                () -> YkaAutoCaptureStore.readVerifiedArtifacts(context));
        Assert.assertFalse(damaged instanceof YkaAutoCaptureStore.ResultUnreadableException);
        Assert.assertTrue(committed.delete());
        IOException missing = Assert.assertThrows(IOException.class,
                () -> YkaAutoCaptureStore.readVerifiedArtifacts(context));
        Assert.assertFalse(missing instanceof YkaAutoCaptureStore.ResultUnreadableException);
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

        metadata.addProperty("export_binding_sha256", "0".repeat(64));
        writeLegacyFiles(context, envelope, metadata);
        Assert.assertThrows(IOException.class, () ->
                YkaAutoCaptureStore.readVerifiedArtifacts(context));
    }

    /** The files were written by the store of Ver1.4-beta1 (93c8b3b) from made-up rows. */
    @Test public void filesWrittenByVer14StayReadable() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        for(String kind : new String[] { "framed", "unbound" }) {
            for(String name : new String[] { "yka-auto-J1.txt", "yka-auto-import.json",
                    "yka-auto-metadata.json", "yka-auto-report.json", "yka-auto-warnings.json" }) {
                try(java.io.InputStream input = getClass().getResourceAsStream(
                        "/yka/saved-result-ver1.4/" + kind + "/" + name)) {
                    Files.copy(input, new File(context.getFilesDir(), name).toPath(),
                            java.nio.file.StandardCopyOption.REPLACE_EXISTING);
                }
            }
            YkaAutoCaptureStore.VerifiedArtifacts stored =
                    YkaAutoCaptureStore.readVerifiedArtifacts(context);
            Assert.assertEquals("[[\"lx29\",40,0,\"\",[73,92]],[\"pp29\",12,3]]",
                    stored.canonicalJson);
            Assert.assertEquals("framed".equals(kind) ? "100000000000001" : "", stored.accountId);
            Assert.assertEquals(List.of("w1\nw2"), stored.warnings);
            Assert.assertEquals("", stored.c2Base64);
        }
    }

    @Test public void j1ResultOfVer14OffersItsVerifiedJson() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        YkaConfigDictionaryPairStore.Snapshot pair =
                YkaConfigDictionaryPairStore.open(context).snapshot();
        YkaAutoCaptureProcessor.Result original = result(pair, 1, true);
        commit(context, pair, original);
        JsonObject envelope = readCommitted(context);
        // Ver1.3 and Ver1.4 wrote schema 3: a J1 code, and no C2 file or catalog fields.
        JsonObject metadata = envelope.getAsJsonObject("metadata");
        for(String field : new String[] { "c2_base64_sha256", "c2_format_version", "catalog_id",
                "catalog_content_sha256", "report_sha256", "captured_at_epoch_ms" })
            metadata.remove(field);
        metadata.addProperty("schema_version", 3);
        String j1Sha256 = "A1".repeat(32);
        metadata.addProperty("j1_sha256", j1Sha256);
        JsonObject identity = metadata.getAsJsonObject("account_identity");
        String binding = identity.has("fingerprint_sha256")
                ? YkaAutoCaptureProcessor.accountBindingSha256(
                        identity.get("fingerprint_sha256").getAsString(),
                        original.canonicalSha256, j1Sha256)
                : YkaAutoCaptureProcessor.wardrobeBindingSha256(
                        original.canonicalSha256, j1Sha256);
        metadata.addProperty("account_binding_sha256", binding);
        metadata.addProperty("export_binding_sha256", binding);
        writeLegacyFiles(context, envelope, metadata);
        Files.delete(context.getFilesDir().toPath().resolve("yka-auto-c2-base64.txt"));
        Files.delete(new File(context.getFilesDir(), FILE_COMMITTED).toPath());

        YkaAutoCaptureStore.VerifiedArtifacts stored =
                YkaAutoCaptureStore.readVerifiedArtifacts(context);
        Assert.assertEquals(original.canonicalJson, stored.canonicalJson);
        Assert.assertEquals(original.accountId, stored.accountId);
        Assert.assertEquals("", stored.c2Base64);

        metadata.addProperty("j1_sha256", "B2".repeat(32));
        writeLegacyFiles(context, envelope, metadata);
        Assert.assertThrows(IOException.class, () ->
                YkaAutoCaptureStore.readVerifiedArtifacts(context));

        // The first capture with the new release replaces it.
        commit(context, pair, original);
        Assert.assertEquals(original.c2Base64,
                YkaAutoCaptureStore.readVerifiedArtifacts(context).c2Base64);
    }

    @Test public void committedFileRecordsTheReportDigestAndCaptureMetadata() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        YkaConfigDictionaryPairStore.Snapshot pair =
                YkaConfigDictionaryPairStore.open(context).snapshot();
        try(YkaAutoCaptureStore.PreparedArtifacts prepared =
                    YkaAutoCaptureStore.prepareArtifacts(context, result(pair, 2, 2), pair, 504)) {
            prepared.commit();
        }
        JsonObject metadata = readCommitted(context).getAsJsonObject("metadata");
        Assert.assertTrue(metadata.get("report_sha256").getAsString().matches("[0-9A-F]{64}"));
        Assert.assertTrue(metadata.get("captured_at_epoch_ms").getAsLong() > 0);
        Assert.assertEquals(504L, metadata.get("game_version_code").getAsLong());
    }

    @Test public void resultSavedBeforeReportDigestsRemainsReadable() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        YkaConfigDictionaryPairStore.Snapshot pair =
                YkaConfigDictionaryPairStore.open(context).snapshot();
        YkaAutoCaptureProcessor.Result original = result(pair, 2, false);
        commit(context, pair, original);
        JsonObject envelope = readCommitted(context);
        envelope.getAsJsonObject("metadata").remove("report_sha256");
        envelope.getAsJsonObject("metadata").remove("captured_at_epoch_ms");
        Files.write(new File(context.getFilesDir(), FILE_COMMITTED).toPath(),
                envelope.toString().getBytes(StandardCharsets.UTF_8));
        Assert.assertEquals(original.canonicalJson,
                YkaAutoCaptureStore.readVerifiedArtifacts(context).canonicalJson);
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
