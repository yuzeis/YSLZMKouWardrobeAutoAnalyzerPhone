package com.emanuelef.remote_capture.yka.config;

import android.content.Context;
import android.util.Base64;

import androidx.test.core.app.ApplicationProvider;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import org.junit.Assert;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.annotation.Config;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 28)
public class YkaConfigVerifierTest {
    private static final long VALID_NOW =
            Instant.parse("2026-07-24T00:00:00Z").toEpochMilli();
    private static final long REAL_BUILTIN_NOW =
            Instant.parse("2026-11-28T00:00:00Z").toEpochMilli();
    private static byte[] realBuiltin;
    private static byte[] realDictionary;
    private static byte[] realTrust;
    private static JsonObject builtinRoot;
    private static KeyPair testKey;
    private static byte[] testTrust;

    @Rule public final TemporaryFolder temporaryFolder = new TemporaryFolder();

    @Before public void loadFixtures() throws Exception {
        if(realBuiltin == null) {
            Context context = RuntimeEnvironment.getApplication();
            realBuiltin = readAsset(context, "yka/YKAConfigBuiltin.json");
            realDictionary = readAsset(context, "yka/YKAC1Dictionary.json");
            realTrust = readAsset(context, "yka/YKAConfigTrust.json");
            builtinRoot = JsonParser.parseString(new String(realBuiltin,
                    StandardCharsets.UTF_8)).getAsJsonObject();
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(3072);
            testKey = generator.generateKeyPair();
            testTrust = trustFor(testKey);
        }
    }

    @Test public void acceptsRealBuiltinSignatureAndBindings() {
        YkaConfigBundle bundle = YkaConfigVerifier.verify(realBuiltin, realTrust,
                REAL_BUILTIN_NOW, 10003, 1072, false);
        Assert.assertEquals(13, bundle.configVersion());
        Assert.assertEquals("com.zulong.yslzm", bundle.targetPackage());
        Assert.assertEquals("00000007",
                bundle.compatibilityProfile().catalogBundleId);
        YkaC1Dictionary dictionary = YkaC1Dictionary.load(realDictionary, realTrust);
        Assert.assertEquals(10, dictionary.dictionaryVersion());
        Assert.assertEquals(7, dictionary.activeCatalog().catalogIdValue());
        YkaConfigStore.validatePairing(bundle, dictionary);
    }

    @Test public void remoteConfigMustMatchStandaloneC1Dictionary()
            throws Exception {
        YkaC1Dictionary dictionary =
                YkaC1Dictionary.load(realDictionary, realTrust);
        byte[] builtin = signedVersion(1, "pairing-builtin-v1",
                "2026-01-01T00:00:00Z", "2030-01-01T00:00:00Z");
        YkaConfigStore store = YkaConfigStore.forTests(
                temporaryFolder.newFolder("pairing"), builtin, testTrust,
                YkaConfigVerifier.SHELL_VERSION, 1072, () -> REAL_BUILTIN_NOW);

        byte[] matching = signedVersion(2, "pairing-match-v2",
                "2026-07-25T00:00:00Z", "2030-01-01T00:00:00Z");
        Assert.assertEquals("pairing-match-v2",
                store.validateCandidatePairing(matching, dictionary).configId());

        JsonObject mismatch = builtinRoot.deepCopy();
        mismatch.addProperty("config_version", 3);
        mismatch.addProperty("config_id", "pairing-mismatch-v3");
        mismatch.addProperty("issued_at", "2026-07-25T00:00:00Z");
        mismatch.addProperty("expires_at", "2030-01-01T00:00:00Z");
        JsonObject compact = mismatch.getAsJsonObject("compact_catalog");
        compact.addProperty("default_width",
                compact.get("default_width").getAsInt() + 1);
        compact.addProperty("content_sha256", "");
        String compactHash = sha256(compact.toString().getBytes(
                StandardCharsets.UTF_8)).toLowerCase(Locale.ROOT);
        compact.addProperty("content_sha256", compactHash);
        mismatch.getAsJsonObject("compact_registry")
                .getAsJsonObject("catalogs")
                .addProperty(compact.get("catalog_id").getAsString(), compactHash);
        mismatch.getAsJsonObject("content_sha256").addProperty(
                "compact_catalog", sha256(
                        YkaConfigVerifier.canonicalBytes(compact)));
        mismatch.getAsJsonObject("content_sha256").addProperty(
                "compact_registry", sha256(YkaConfigVerifier.canonicalBytes(
                        mismatch.getAsJsonObject("compact_registry"))));

        try {
            store.validateCandidatePairing(signRoot(mismatch), dictionary);
            Assert.fail("expected C1 dictionary pairing rejection");
        } catch(IllegalArgumentException expected) {
            Assert.assertTrue(expected.getMessage().contains(
                    "does not match C1 dictionary"));
        }
    }

    @Test public void rejectsSignedConfigWhosePoolCatalogMissesCompactKey()
            throws Exception {
        JsonObject root = builtinRoot.deepCopy();
        JsonObject pools = root.getAsJsonObject("pool_catalog");
        String unexpectedKey = "different-signed-pool-key";
        pools.getAsJsonArray("pools").get(0).getAsJsonObject()
                .addProperty("key", unexpectedKey);
        root.getAsJsonObject("content_sha256").addProperty(
                "pool_catalog", sha256(YkaConfigVerifier.canonicalBytes(pools)));

        try {
            YkaConfigVerifier.verify(signRoot(root), testTrust, REAL_BUILTIN_NOW,
                    YkaConfigVerifier.SHELL_VERSION, 1072, false);
            Assert.fail("expected signed catalog relationship rejection");
        } catch(IllegalArgumentException expected) {
            Assert.assertEquals(
                    "pool catalog entry is absent from compact catalog without c2_excluded_reason: "
                            + unexpectedKey,
                    expected.getMessage());
        }
    }

    @Test public void rejectsTamperedSignedContent() {
        JsonObject tampered = builtinRoot.deepCopy();
        tampered.getAsJsonObject("pool_catalog").addProperty("pool_count", 1);
        assertRejected(tampered.toString().getBytes(StandardCharsets.UTF_8),
                realTrust, false);
    }

    @Test public void rejectsDuplicateAndUnknownRootFields() throws Exception {
        byte[] signed = signedVersion(2, "strict-root-v2",
                "2026-01-01T00:00:00Z", "2030-01-01T00:00:00Z");
        String text = new String(signed, StandardCharsets.UTF_8);
        String duplicate = text.replaceFirst("\\{",
                "{\"schema_version\":1,");
        assertRejected(duplicate.getBytes(StandardCharsets.UTF_8),
                testTrust, false);
        String nestedDuplicate = text.replace(
                "\"game_version_range\":{\"min\":1049,",
                "\"game_version_range\":{\"min\":1049,\"min\":1049,");
        Assert.assertNotEquals(text, nestedDuplicate);
        assertRejected(nestedDuplicate.getBytes(StandardCharsets.UTF_8),
                testTrust, false);

        JsonObject unknown = builtinRoot.deepCopy();
        unknown.addProperty("config_version", 2);
        unknown.addProperty("config_id", "unknown-root-v2");
        unknown.addProperty("unexpected", true);
        assertRejected(signRoot(unknown), testTrust, false);
    }

    @Test public void rejectsValidSignatureWhenSectionHashWasNotUpdated()
            throws Exception {
        JsonObject tampered = builtinRoot.deepCopy();
        tampered.addProperty("config_version", 2);
        tampered.addProperty("config_id", "tampered-v2");
        tampered.getAsJsonObject("pool_catalog").addProperty("pool_count", 1);
        assertRejected(signRoot(tampered), testTrust, false);
    }

    @Test public void acceptsOptionalTimehallCatalogSection() throws Exception {
        JsonObject root = timehallRoot();
        JsonObject timehall = root.getAsJsonObject("timehall_catalog");
        String timehallHash = sha256(YkaConfigVerifier.canonicalBytes(timehall));

        YkaConfigBundle bundle = YkaConfigVerifier.verify(signRoot(root), testTrust,
                VALID_NOW, YkaConfigVerifier.SHELL_VERSION, 1049, false);
        Assert.assertEquals(timehallHash, bundle.timehallCatalogSha256());
        Assert.assertEquals(timehall.toString(), bundle.timehallCatalogJson());

        // A config without the optional section (every signed config so far) stays valid.
        JsonObject lean = root.deepCopy();
        lean.remove("timehall_catalog");
        lean.getAsJsonObject("content_sha256").remove("timehall_catalog");
        YkaConfigBundle without = YkaConfigVerifier.verify(signRoot(lean), testTrust,
                VALID_NOW, YkaConfigVerifier.SHELL_VERSION, 1049, false);
        Assert.assertNull(without.timehallCatalogJson());
        Assert.assertNull(without.timehallCatalogSha256());
    }

    @Test public void rejectsTimehallSectionWhoseHashIsStale() throws Exception {
        JsonObject root = timehallRoot();
        root.getAsJsonObject("timehall_catalog").addProperty("schema", "tampered");
        try {
            YkaConfigVerifier.verify(signRoot(root), testTrust, VALID_NOW,
                    YkaConfigVerifier.SHELL_VERSION, 1049, false);
            Assert.fail("expected timehall_catalog hash rejection");
        } catch(IllegalArgumentException expected) {
            Assert.assertEquals("timehall_catalog content hash does not match",
                    expected.getMessage());
        }
    }

    @Test public void rejectsTimehallHashWithoutSectionAndSectionWithoutHash()
            throws Exception {
        JsonObject orphanHash = builtinRoot.deepCopy();
        orphanHash.addProperty("config_version", 2);
        orphanHash.addProperty("config_id", "timehall-orphan-hash-v2");
        orphanHash.addProperty("issued_at", "2026-01-01T00:00:00Z");
        orphanHash.addProperty("expires_at", "2030-01-01T00:00:00Z");
        orphanHash.getAsJsonObject("content_sha256").addProperty("timehall_catalog",
                sha256("[]".getBytes(StandardCharsets.UTF_8)));
        assertRejected(signRoot(orphanHash), testTrust, false);

        JsonObject missingHash = timehallRoot();
        missingHash.getAsJsonObject("content_sha256").remove("timehall_catalog");
        assertRejected(signRoot(missingHash), testTrust, false);
    }

    @Test public void rejectsConfigurationRequiringNewerShell() throws Exception {
        JsonObject future = builtinRoot.deepCopy();
        future.addProperty("config_version", 2);
        future.addProperty("config_id", "future-shell-v2");
        future.addProperty("issued_at", "2026-01-01T00:00:00Z");
        future.addProperty("expires_at", "2030-01-01T00:00:00Z");
        future.addProperty("min_shell_version", 2);
        byte[] document = signRoot(future);
        try {
            YkaConfigVerifier.verify(document, testTrust, VALID_NOW,
                    YkaConfigVerifier.SHELL_VERSION, 1049, false);
            Assert.fail("expected newer-shell rejection");
        } catch(IllegalArgumentException expected) {
            Assert.assertTrue(expected.getMessage().contains("newer shell"));
        }
    }

    @Test public void numberCorpusMatchesPythonCanonicalRules() throws Exception {
        Assert.assertEquals("1", new String(YkaConfigVerifier.canonicalBytes(
                JsonParser.parseString("1")), StandardCharsets.UTF_8));
        Assert.assertEquals("1.0", new String(YkaConfigVerifier.canonicalBytes(
                JsonParser.parseString("1.0")), StandardCharsets.UTF_8));
        Assert.assertEquals("0.14", new String(YkaConfigVerifier.canonicalBytes(
                JsonParser.parseString("0.14")), StandardCharsets.UTF_8));
        Assert.assertEquals("1e+20", new String(YkaConfigVerifier.canonicalBytes(
                JsonParser.parseString("1e+20")), StandardCharsets.UTF_8));
        Assert.assertEquals("1e-05", new String(YkaConfigVerifier.canonicalBytes(
                JsonParser.parseString("1e-05")), StandardCharsets.UTF_8));
        Assert.assertEquals("1000000000000000.0", new String(
                YkaConfigVerifier.canonicalBytes(JsonParser.parseString(
                        "1000000000000000.0")), StandardCharsets.UTF_8));
        assertCanonicalNumberRejected("1e+02");
        assertCanonicalNumberRejected("-0");

        byte[] signed = signedVersion(2, "numeric-v2",
                "2026-01-01T00:00:00Z", "2030-01-01T00:00:00Z");
        String canonical = new String(signed, StandardCharsets.UTF_8);
        String rewritten = canonical.replaceFirst(
                "\"score\":1\\.0", "\"score\":1e+00");
        Assert.assertNotEquals(canonical, rewritten);
        assertRejected(rewritten.getBytes(StandardCharsets.UTF_8),
                testTrust, false);
    }

    @Test public void timeAndGameRangeBoundariesMatchDesktopContract()
            throws Exception {
        JsonObject zeroGame = builtinRoot.deepCopy();
        zeroGame.addProperty("config_version", 2);
        zeroGame.addProperty("config_id", "zero-game-v2");
        zeroGame.getAsJsonObject("game_version_range").addProperty("min", 0);
        assertRejected(signRoot(zeroGame), testTrust, false);

        byte[] withinSkew = signedVersion(2, "clock-skew-v2",
                "2026-07-24T00:04:59Z", "2030-01-01T00:00:00Z");
        Assert.assertEquals(2, YkaConfigVerifier.verify(withinSkew, testTrust,
                VALID_NOW, YkaConfigVerifier.SHELL_VERSION, 1049,
                false).configVersion());
        byte[] beyondSkew = signedVersion(2, "future-v2",
                "2026-07-24T00:05:01Z", "2030-01-01T00:00:00Z");
        assertRejected(beyondSkew, testTrust, false);
        Assert.assertEquals(2, YkaConfigVerifier.verify(beyondSkew, testTrust,
                VALID_NOW, YkaConfigVerifier.SHELL_VERSION, 1049,
                true).configVersion());
        byte[] expiresNow = signedVersion(2, "expires-now-v2",
                "2026-01-01T00:00:00Z", "2026-07-24T00:00:00Z");
        assertRejected(expiresNow, testTrust, false);
    }

    @Test public void expiredRemoteIsRejectedButExpiredBuiltinPolicyIsAccepted()
            throws Exception {
        byte[] expired = signedVersion(2, "expired-v2",
                "2020-01-01T00:00:00Z", "2021-01-01T00:00:00Z");
        assertRejected(expired, testTrust, false);
        Assert.assertEquals(2, YkaConfigVerifier.verify(expired, testTrust,
                VALID_NOW, 10003, 1049, true).configVersion());
    }

    @Test public void storeFallsBackPreviousThenBuiltinAndRejectsRollback()
            throws Exception {
        byte[] builtin = signedVersion(1, "builtin-v1",
                "2026-01-01T00:00:00Z", "2030-01-01T00:00:00Z");
        byte[] version2 = signedVersion(2, "remote-v2",
                "2026-01-01T00:00:00Z", "2030-01-01T00:00:00Z");
        byte[] version3 = signedVersion(3, "remote-v3",
                "2026-01-01T00:00:00Z", "2030-01-01T00:00:00Z");
        File directory = temporaryFolder.newFolder("store");
        YkaConfigStore store = YkaConfigStore.forTests(directory, builtin,
                testTrust, 10003, 1049, () -> VALID_NOW);

        Assert.assertEquals("builtin-v1", store.snapshot().configId());
        Assert.assertTrue(store.activateRemote(version2));
        Assert.assertFalse(store.activateRemote(version2));
        Assert.assertTrue(store.activateRemote(version3));
        Assert.assertEquals("remote-v3", store.snapshot().configId());
        Assert.assertEquals("remote-v2",
                store.findByConfigId("remote-v2").configId());
        Assert.assertNull(store.findByConfigId("missing-config"));
        assertActivationRejected(store, version2);

        store.saveEtag("\"verified-v3\"");
        Assert.assertEquals("\"verified-v3\"", store.etag());
        store.saveEtag("\"bad\r\ntag\"");
        Assert.assertNull(store.etag());
        store.saveEtag("\"verified-v3\"");
        store.saveEtag(null);
        Assert.assertNull(store.etag());
        store.saveEtag("W/\"weak-v3\"");
        Assert.assertEquals("W/\"weak-v3\"", store.etag());

        overwrite(new File(directory, "current.json"), new byte[]{1, 2, 3});
        Assert.assertNull(store.etag());
        // A lower remote rollback is not an availability fallback: only the
        // signed builtin remains eligible below the recorded high-water mark.
        Assert.assertEquals("builtin-v1", store.snapshot().configId());
        overwrite(new File(directory, "previous.json"), new byte[]{4, 5, 6});
        Assert.assertEquals("builtin-v1", store.snapshot().configId());
    }

    @Test public void expiredRemoteFallsBackToExpiredBuiltinTrustAnchor()
            throws Exception {
        byte[] builtin = signedVersion(1, "expired-builtin-v1",
                "2020-01-01T00:00:00Z", "2021-01-01T00:00:00Z");
        byte[] remote = signedVersion(2, "remote-v2",
                "2026-01-01T00:00:00Z", "2026-07-25T00:00:00Z");
        AtomicLong clock = new AtomicLong(VALID_NOW);
        YkaConfigStore store = YkaConfigStore.forTests(
                temporaryFolder.newFolder("freshness"), builtin, testTrust,
                YkaConfigVerifier.SHELL_VERSION, 1049, clock::get);
        Assert.assertEquals("expired-builtin-v1", store.snapshot().configId());
        Assert.assertTrue(store.activateRemote(remote));
        Assert.assertEquals("remote-v2", store.snapshot().configId());
        clock.set(Instant.parse("2026-07-26T00:00:00Z").toEpochMilli());
        Assert.assertEquals("expired-builtin-v1", store.snapshot().configId());
    }

    @Test public void rejectsOversizedBundleAndUnsafeUpdateUrls() {
        assertRejected(new byte[YkaConfigVerifier.MAX_BUNDLE_BYTES + 1],
                realTrust, false);
        Assert.assertTrue(YkaConfigUpdater.isAllowedUrl(
                "https://gitee.com/yuzeis/yka/raw/main/config/latest.json"));
        Assert.assertTrue(YkaConfigUpdater.isAllowedUrl(
                "https://raw.giteeusercontent.com/a/b"));
        Assert.assertFalse(YkaConfigUpdater.isAllowedUrl(
                "http://gitee.com/yuzeis/yka/raw/main/config/latest.json"));
        Assert.assertFalse(YkaConfigUpdater.isAllowedUrl(
                "https://gitee.com.evil.invalid/latest.json"));
        Assert.assertFalse(YkaConfigUpdater.isAllowedUrl(
                "https://gitee.com:444/latest.json"));
    }

    @Test public void updaterSchedulingIsNonBlockingAndOfflineFailureIsSilent() {
        AtomicReference<Runnable> queued = new AtomicReference<>();
        AtomicBoolean attempted = new AtomicBoolean();
        long started = System.nanoTime();
        YkaConfigUpdater.schedule(RuntimeEnvironment.getApplication(), queued::set,
                context -> {
                    attempted.set(true);
                    throw new java.io.IOException("offline");
                });
        long elapsedMillis = (System.nanoTime() - started) / 1_000_000L;
        Assert.assertTrue(elapsedMillis < 100);
        Assert.assertNotNull(queued.get());
        Assert.assertFalse(attempted.get());
        queued.get().run();
        Assert.assertTrue(attempted.get());
    }

    @Test public void rejectsDeepJsonBeforeParserOrCanonicalizerCanOverflow() {
        String nestedText = "{\"value\":" + "[".repeat(256) + "null"
                + "]".repeat(256) + "}";
        try {
            YkaConfigVerifier.parseObject(nestedText, "configuration");
            Assert.fail("expected JSON depth rejection");
        } catch(IllegalArgumentException expected) {
            Assert.assertTrue(expected.getMessage().contains("nesting exceeds"));
        }

        JsonArray root = new JsonArray();
        JsonArray cursor = root;
        for(int index = 0; index < 256; index++) {
            JsonArray child = new JsonArray();
            cursor.add(child);
            cursor = child;
        }
        try {
            YkaConfigVerifier.canonicalBytes(root);
            Assert.fail("expected canonical JSON depth rejection");
        } catch(IllegalArgumentException expected) {
            Assert.assertTrue(expected.getMessage().contains("nesting exceeds"));
        }
    }

    @Test public void updaterContainsParserResourceFailures() {
        Context context = RuntimeEnvironment.getApplication();
        YkaConfigUpdater.runQuietly(context, ignored -> {
            throw new StackOverflowError("deep JSON");
        });
        YkaConfigUpdater.runQuietly(context, ignored -> {
            throw new OutOfMemoryError("oversized JSON");
        });
        YkaConfigUpdater.runQuietly(context, ignored -> {
            throw new NoClassDefFoundError("optional TLS runtime unavailable");
        });
    }

    @Test public void etagGrammarRejectsLengthWhitespaceAndCrLf() {
        Assert.assertEquals("\"strong\"",
                YkaConfigStore.normalizeEtag("\"strong\""));
        Assert.assertEquals("W/\"weak\"",
                YkaConfigStore.normalizeEtag("W/\"weak\""));
        Assert.assertNull(YkaConfigStore.normalizeEtag("\"has space\""));
        Assert.assertNull(YkaConfigStore.normalizeEtag("\"bad\r\nvalue\""));
        Assert.assertNull(YkaConfigStore.normalizeEtag("\""
                + "a".repeat(511) + "\""));
    }

    @Test public void notModifiedRequiresMatchingVerifiedEtags() throws Exception {
        YkaConfigUpdater.validateNotModified("\"v2\"", "\"v2\"");
        assertNotModifiedRejected(null, "\"v2\"");
        assertNotModifiedRejected("\"v2\"", null);
        assertNotModifiedRejected("\"v2\"", "\"v3\"");
        assertNotModifiedRejected("\"v2\"", "\"bad\r\nvalue\"");
    }

    @Test public void bundledUpdateSourceUsesStableEnabledGiteeUrl()
            throws Exception {
        byte[] sourceBytes = readAsset(RuntimeEnvironment.getApplication(),
                "yka/YKAUpdateSource.json");
        JsonObject source = JsonParser.parseString(new String(sourceBytes,
                StandardCharsets.UTF_8)).getAsJsonObject();
        Assert.assertTrue(source.get("enabled").getAsBoolean());
        Assert.assertEquals(
                "https://gitee.com/yuzeis/yka/raw/main/config/latest.json",
                source.get("url").getAsString());
        Assert.assertEquals(
                "https://gitee.com/yuzeis/yka/raw/main/config/YKAC1Dictionary.json",
                source.get("dictionary_url").getAsString());
    }

    private static JsonObject timehallRoot() throws Exception {
        JsonObject root = builtinRoot.deepCopy();
        root.addProperty("config_version", 2);
        root.addProperty("config_id", "timehall-v2");
        root.addProperty("issued_at", "2026-01-01T00:00:00Z");
        root.addProperty("expires_at", "2030-01-01T00:00:00Z");
        JsonObject timehall = new JsonObject();
        timehall.addProperty("schema", "yka-timehall/1");
        JsonArray gacha = new JsonArray();
        JsonObject pool = new JsonObject();
        pool.addProperty("id", "g63");
        pool.addProperty("name", "星罗缚魔");
        gacha.add(pool);
        timehall.add("gacha", gacha);
        root.add("timehall_catalog", timehall);
        root.getAsJsonObject("content_sha256").addProperty("timehall_catalog",
                sha256(YkaConfigVerifier.canonicalBytes(timehall)));
        return root;
    }

    private static byte[] signedVersion(long version, String id, String issued,
                                        String expires) throws Exception {
        JsonObject root = builtinRoot.deepCopy();
        root.addProperty("config_version", version);
        root.addProperty("config_id", id);
        root.addProperty("issued_at", issued);
        root.addProperty("expires_at", expires);
        return signRoot(root);
    }

    private static byte[] signRoot(JsonObject source) throws Exception {
        JsonObject root = source.deepCopy();
        root.remove("signature");
        byte[] payload = YkaConfigVerifier.canonicalBytes(root);
        Signature signer = Signature.getInstance("SHA256withRSA");
        signer.initSign(testKey.getPrivate());
        signer.update(payload);
        JsonObject signature = new JsonObject();
        signature.addProperty("algorithm", "RSA-3072-PKCS1-v1_5-SHA256");
        signature.addProperty("key_id", "test-key");
        signature.addProperty("value", Base64.encodeToString(signer.sign(),
                Base64.NO_WRAP));
        root.add("signature", signature);
        return root.toString().getBytes(StandardCharsets.UTF_8);
    }

    private static byte[] trustFor(KeyPair keyPair) throws Exception {
        RSAPublicKey publicKey = (RSAPublicKey)keyPair.getPublic();
        byte[] spki = publicKey.getEncoded();
        JsonObject key = new JsonObject();
        key.addProperty("key_id", "test-key");
        key.addProperty("algorithm", "RSA-3072-PKCS1-v1_5-SHA256");
        key.addProperty("spki_sha256", sha256(spki));
        key.addProperty("spki_base64", Base64.encodeToString(spki, Base64.NO_WRAP));
        key.addProperty("modulus_hex",
                publicKey.getModulus().toString(16).toUpperCase(Locale.ROOT));
        key.addProperty("exponent", publicKey.getPublicExponent());
        com.google.gson.JsonArray keys = new com.google.gson.JsonArray();
        keys.add(key);
        JsonObject trust = new JsonObject();
        trust.addProperty("schema_version", 1);
        trust.add("keys", keys);
        return trust.toString().getBytes(StandardCharsets.UTF_8);
    }

    private static byte[] readAsset(Context context, String path) throws Exception {
        try(InputStream input = context.getAssets().open(path);
            ByteArrayOutputStream output = new ByteArrayOutputStream()) {
            byte[] buffer = new byte[16 * 1024];
            int read;
            while((read = input.read(buffer)) >= 0)
                output.write(buffer, 0, read);
            return output.toByteArray();
        }
    }

    private static String sha256(byte[] bytes) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(bytes);
        StringBuilder output = new StringBuilder();
        for(byte value : digest)
            output.append(String.format(Locale.ROOT, "%02X", value & 0xff));
        return output.toString();
    }

    private static void overwrite(File file, byte[] bytes) throws Exception {
        try(FileOutputStream output = new FileOutputStream(file, false)) {
            output.write(bytes);
        }
    }

    private static void assertRejected(byte[] document, byte[] trust,
                                       boolean allowExpired) {
        try {
            YkaConfigVerifier.verify(document, trust, VALID_NOW, 10003,
                    1049, allowExpired);
            Assert.fail("expected configuration rejection");
        } catch(IllegalArgumentException expected) {
            Assert.assertNotNull(expected.getMessage());
        }
    }

    private static void assertActivationRejected(YkaConfigStore store,
                                                 byte[] document) {
        try {
            store.activateRemote(document);
            Assert.fail("expected rollback rejection");
        } catch(IllegalArgumentException expected) {
            Assert.assertTrue(expected.getMessage().contains("monotonically"));
        }
    }

    private static void assertCanonicalNumberRejected(String value) {
        try {
            YkaConfigVerifier.canonicalBytes(JsonParser.parseString(value));
            Assert.fail("expected non-canonical number rejection: " + value);
        } catch(IllegalArgumentException expected) {
            Assert.assertTrue(expected.getMessage().contains("non-canonical"));
        }
    }

    private static void assertNotModifiedRejected(String requested,
                                                  String returned) {
        try {
            YkaConfigUpdater.validateNotModified(requested, returned);
            Assert.fail("expected invalid 304 rejection");
        } catch(java.io.IOException expected) {
            Assert.assertTrue(expected.getMessage().contains("matching"));
        }
    }
}
