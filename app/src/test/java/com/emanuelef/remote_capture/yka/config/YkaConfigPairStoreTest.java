package com.emanuelef.remote_capture.yka.config;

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
import org.robolectric.annotation.Config;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.Base64;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicLong;

/** Update-chain regressions found in the Erlosung review (D2 F3/F4, #4). */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 28)
public class YkaConfigPairStoreTest {
    private static final long NOW = Instant.parse("2026-10-01T00:00:00Z").toEpochMilli();
    private static final String CONFIG_URL = "https://gitee.com/test/raw/main/config.json";
    private static final String DICTIONARY_URL = "https://gitee.com/test/raw/main/dictionary.json";
    private static KeyPair key;
    private static byte[] trust;
    private static JsonObject configRoot;
    private static JsonObject dictionaryRoot;

    @Rule public final TemporaryFolder temporaryFolder = new TemporaryFolder();

    @Before public void loadFixtures() throws Exception {
        if(key != null) return;
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(3072);
        key = generator.generateKeyPair();
        trust = trustFor(key);
        configRoot = JsonParser.parseString(asset("YKAConfigBuiltin.json"))
                .getAsJsonObject();
        dictionaryRoot = JsonParser.parseString(asset("YKAC1Dictionary.json"))
                .getAsJsonObject();
    }

    @Test public void builtinEqualToServerStillCommitsAManifestForLater304s()
            throws Exception {
        byte[] c8 = config(8, "cfg-v8"), c9 = config(9, "cfg-v9"), c10 = config(10, "cfg-v10");
        byte[] d5 = dictionary(5, "dict-v5"), d6 = dictionary(6, "dict-v6");
        File base = temporaryFolder.newFolder("upgrade");

        // An older APK (built-in c8) activated c9; a newer APK ships c10 built in and
        // the server publishes the same c10, so the stored c9 manifest is below the floor.
        Assert.assertTrue(YkaConfigUpdater.activateDownloadedPair(pair(base, c8, d5),
                HttpURLConnection.HTTP_OK, c9, d5));
        YkaConfigDictionaryPairStore upgraded = pair(base, c10, d5);
        Assert.assertFalse(upgraded.hasCommittedManifest());
        Assert.assertFalse(YkaConfigUpdater.activateDownloadedPair(upgraded,
                HttpURLConnection.HTTP_OK, c10, d5));

        // Before the fix no manifest was written here and every later 304 failed.
        Assert.assertTrue(upgraded.hasCommittedManifest());
        Assert.assertArrayEquals(c10, upgraded.activeManifestConfigDocumentBytes());
        Assert.assertTrue(YkaConfigUpdater.activateDownloadedPair(upgraded,
                HttpURLConnection.HTTP_NOT_MODIFIED, c10, d6));
        Assert.assertEquals(6, upgraded.snapshot().dictionary().dictionaryVersion());
    }

    @Test public void dictionaryAndConfigCheckForUpdatesIndependently() throws Exception {
        File base = temporaryFolder.newFolder("dictionary-conditional");
        byte[] c9 = config(9, "cfg-v9"), c10 = config(10, "cfg-v10");
        byte[] d5 = dictionary(5, "dict-v5"), d6 = dictionary(6, "dict-v6");
        byte[] d7 = dictionary(7, "dict-v7");
        update(base, c9, d5, DICTIONARY_URL,
                config200(null, "\"config-9\"", c9),
                reply(DICTIONARY_URL, 200, null, "\"dict-6\"", d6));

        // New store objects must revalidate the pair and its saved dictionary validator.
        update(base, c9, d5, DICTIONARY_URL,
                notModified(CONFIG_URL, "\"config-9\""),
                notModified(DICTIONARY_URL, "\"dict-6\""));
        Assert.assertEquals(6, pair(base, c9, d5).snapshot().dictionary().dictionaryVersion());

        update(base, c9, d5, DICTIONARY_URL,
                notModified(CONFIG_URL, "\"config-9\""),
                reply(DICTIONARY_URL, 200, "\"dict-6\"", "\"dict-7\"", d7));
        Assert.assertEquals(7, pair(base, c9, d5).snapshot().dictionary().dictionaryVersion());

        update(base, c9, d5, DICTIONARY_URL,
                config200("\"config-9\"", "\"config-10\"", c10),
                notModified(DICTIONARY_URL, "\"dict-7\""));
        YkaConfigDictionaryPairStore.Snapshot active = pair(base, c9, d5).snapshot();
        Assert.assertEquals(10, active.config().configVersion());
        Assert.assertEquals(7, active.dictionary().dictionaryVersion());
    }

    @Test public void dictionaryValidatorIsScopedToSourceAndRedirectResource() throws Exception {
        File base = temporaryFolder.newFolder("dictionary-source");
        byte[] c9 = config(9, "cfg-v9"), d5 = dictionary(5, "dict-v5");
        String firstMirror = "https://raw.giteeusercontent.com/test/dictionary.json";
        String secondMirror = "https://raw.giteeusercontent.com/test/new-dictionary.json";
        String alternateSource = "https://gitee.com/test/raw/main/other.json";
        update(base, c9, d5, DICTIONARY_URL,
                config200(null, "\"config-9\"", c9),
                redirect(DICTIONARY_URL, firstMirror),
                reply(firstMirror, 200, null, "W/\"shared\"", d5));
        update(base, c9, d5, DICTIONARY_URL,
                notModified(CONFIG_URL, "\"config-9\""),
                redirect(DICTIONARY_URL, firstMirror),
                notModified(firstMirror, "W/\"shared\""));
        update(base, c9, d5, DICTIONARY_URL,
                notModified(CONFIG_URL, "\"config-9\""),
                redirect(DICTIONARY_URL, secondMirror),
                reply(secondMirror, 200, null, "W/\"shared\"", d5));
        update(base, c9, d5, alternateSource,
                notModified(CONFIG_URL, "\"config-9\""),
                redirect(alternateSource, secondMirror),
                reply(secondMirror, 200, null, "W/\"shared\"", d5));
    }

    @Test public void rejectedDictionaryAndInvalid304CannotPoisonCache() throws Exception {
        File base = temporaryFolder.newFolder("dictionary-rejected");
        byte[] c9 = config(9, "cfg-v9"), d5 = dictionary(5, "dict-v5");
        byte[] d6 = dictionary(6, "dict-v6");
        update(base, c9, d5, DICTIONARY_URL,
                config200(null, "\"config-9\"", c9),
                reply(DICTIONARY_URL, 200, null, "\"dict-6\"", d6));
        Assert.assertThrows(IOException.class, () -> update(base, c9, d5, DICTIONARY_URL,
                notModified(CONFIG_URL, "\"config-9\""),
                reply(DICTIONARY_URL, 200, "\"dict-6\"", "\"unverified\"",
                        "{}".getBytes(StandardCharsets.US_ASCII))));
        Assert.assertEquals(6, pair(base, c9, d5).snapshot().dictionary().dictionaryVersion());

        Assert.assertThrows(IOException.class, () -> update(base, c9, d5, DICTIONARY_URL,
                config200(null, "\"config-9\"", c9),
                reply(DICTIONARY_URL, 304, "\"dict-6\"", "\"unverified\"", null)));
        update(base, c9, d5, DICTIONARY_URL,
                config200(null, "\"config-9\"", c9),
                reply(DICTIONARY_URL, 200, null, "\"dict-6\"", d6));
        Assert.assertEquals(6, pair(base, c9, d5).snapshot().dictionary().dictionaryVersion());
    }

    @Test public void dictionary304CannotReuseAnOlderOrMissingLocalCopy() throws Exception {
        File base = temporaryFolder.newFolder("dictionary-changed");
        byte[] c9 = config(9, "cfg-v9"), d5 = dictionary(5, "dict-v5");
        byte[] d6 = dictionary(6, "dict-v6"), d7 = dictionary(7, "dict-v7");
        update(base, c9, d5, DICTIONARY_URL,
                config200(null, "\"config-9\"", c9),
                reply(DICTIONARY_URL, 200, null, "\"dict-6\"", d6));
        HttpReply stale = notModified(DICTIONARY_URL, "\"dict-6\"");
        stale.beforeResponse = () -> Assert.assertTrue(pair(base, c9, d5)
                .activateRemotePair(c9, d7));
        Assert.assertThrows(IOException.class, () -> update(base, c9, d5, DICTIONARY_URL,
                notModified(CONFIG_URL, "\"config-9\""), stale));
        Assert.assertEquals(7, pair(base, c9, d5).snapshot().dictionary().dictionaryVersion());
        update(base, c9, d5, DICTIONARY_URL,
                config200(null, "\"config-9\"", c9),
                reply(DICTIONARY_URL, 200, null, "\"dict-7\"", d7));

        Files.delete(new File(base, "yka-c1-dictionary/current.json").toPath());
        Assert.assertFalse(pair(base, c9, d5).hasCommittedManifest());
        update(base, c9, d5, DICTIONARY_URL,
                config200(null, "\"config-9\"", c9),
                reply(DICTIONARY_URL, 200, null, "\"dict-8\"", dictionary(8, "dict-v8")));
        Assert.assertTrue(pair(base, c9, d5).hasCommittedManifest());
        Assert.assertEquals(8, pair(base, c9, d5).snapshot().dictionary().dictionaryVersion());
    }

    @Test public void staleDictionaryRejectionLeavesTheActivePairAndFloorsAlone()
            throws Exception {
        byte[] c8 = config(8, "cfg-v8"), c9 = config(9, "cfg-v9"), c10 = config(10, "cfg-v10");
        byte[] d5 = dictionary(5, "dict-v5"), d6 = dictionary(6, "dict-v6");
        File base = temporaryFolder.newFolder("partial");
        YkaConfigDictionaryPairStore store = pair(base, c8, d5);
        YkaConfigUpdater.activateDownloadedPair(store, HttpURLConnection.HTTP_OK, c9, d6);

        try {
            YkaConfigUpdater.activateDownloadedPair(store, HttpURLConnection.HTTP_OK, c10, d5);
            Assert.fail("a stale dictionary must be rejected");
        } catch(java.io.IOException expected) {
            Assert.assertTrue(expected.getCause().getMessage().contains("monotonically"));
        }
        // Before the fix c10 was already written and the config floor raised to 10,
        // so the app fell back to built-in data.
        YkaConfigDictionaryPairStore.Snapshot active = store.snapshot();
        Assert.assertEquals("cfg-v9", active.config().configId());
        Assert.assertEquals(6, active.dictionary().dictionaryVersion());
        Assert.assertEquals("9", new String(Files.readAllBytes(new File(base,
                "yka-config/highest-version.txt").toPath()), StandardCharsets.US_ASCII));
    }

    @Test public void interruptedPairReplaysAtItsPersistedVersions() throws Exception {
        assertInterruptedUpdateRecovers("config-written", 10, 7, false);
        assertInterruptedUpdateRecovers("both-written", 10, 7, true);
        assertInterruptedUpdateRecovers("config-only-update", 10, 6, false);
        assertInterruptedUpdateRecovers("dictionary-only-update", 9, 7, true);
    }

    private void assertInterruptedUpdateRecovers(String directory, int configVersion,
                                                  int dictionaryVersion,
                                                  boolean dictionaryWasWritten)
            throws Exception {
        byte[] c8 = config(8, "cfg-v8"), c9 = config(9, "cfg-v9");
        byte[] d5 = dictionary(5, "dict-v5"), d6 = dictionary(6, "dict-v6");
        byte[] nextConfig = config(configVersion, "cfg-v" + configVersion);
        byte[] nextDictionary = dictionary(dictionaryVersion, "dict-v" + dictionaryVersion);
        File base = temporaryFolder.newFolder(directory);
        Assert.assertTrue(pair(base, c8, d5).activateRemotePair(c9, d6));

        // Leave the pair manifests at c9/d6 while advancing each completed store write.
        if(configVersion > 9)
            Assert.assertTrue(configStore(base, c8).activateRemote(nextConfig));
        if(dictionaryWasWritten)
            Assert.assertTrue(dictionaryStore(base, d5).activateRemote(nextDictionary));

        YkaConfigDictionaryPairStore reopened = pair(base, c8, d5);
        Assert.assertFalse(reopened.hasCommittedManifest());
        Assert.assertEquals(8, reopened.snapshot().config().configVersion());
        Assert.assertEquals(5, reopened.snapshot().dictionary().dictionaryVersion());
        Assert.assertTrue(reopened.activateRemotePair(nextConfig, nextDictionary));
        Assert.assertTrue(reopened.hasCommittedManifest());
        Assert.assertArrayEquals(nextConfig, reopened.activeManifestConfigDocumentBytes());
        Assert.assertEquals(configVersion, reopened.snapshot().config().configVersion());
        Assert.assertEquals(dictionaryVersion, reopened.snapshot().dictionary().dictionaryVersion());
        Assert.assertFalse(reopened.activateRemotePair(nextConfig, nextDictionary));
    }

    @Test public void interruptedPairRejectsOlderAndDifferentSameVersionDocuments()
            throws Exception {
        byte[] c8 = config(8, "cfg-v8"), c9 = config(9, "cfg-v9");
        byte[] c10 = config(10, "cfg-v10"), otherC10 = config(10, "another-cfg-v10");
        byte[] d5 = dictionary(5, "dict-v5"), d6 = dictionary(6, "dict-v6");
        byte[] d7 = dictionary(7, "dict-v7");
        Instant issuedAt = Instant.parse(dictionaryRoot.get("issued_at").getAsString());
        byte[] otherD7 = dictionary(7, "dict-v7", issuedAt.plusNanos(1).toString());
        File base = temporaryFolder.newFolder("reject-incomplete");
        Assert.assertTrue(pair(base, c8, d5).activateRemotePair(c9, d6));
        Assert.assertTrue(configStore(base, c8).activateRemote(c10));
        Assert.assertTrue(dictionaryStore(base, d5).activateRemote(d7));

        YkaConfigDictionaryPairStore reopened = pair(base, c8, d5);
        Assert.assertThrows(IllegalArgumentException.class,
                () -> reopened.activateRemotePair(c8, d5));
        Assert.assertThrows(IllegalArgumentException.class,
                () -> reopened.activateRemotePair(otherC10, d7));
        Assert.assertThrows(IllegalArgumentException.class,
                () -> reopened.activateRemotePair(c10, otherD7));
        Assert.assertFalse(reopened.hasCommittedManifest());
        Assert.assertTrue(reopened.activateRemotePair(c10, d7));
        byte[] reformattedD7 = ("\n" + new String(d7, StandardCharsets.UTF_8) + "\n")
                .getBytes(StandardCharsets.UTF_8);
        Assert.assertFalse(reopened.activateRemotePair(c10, reformattedD7));
    }

    @Test public void repeatedVerificationOfTheSameBytesIsCached() throws Exception {
        byte[] c9 = config(9, "cfg-v9");
        YkaConfigBundle first = YkaConfigVerifier.verify(c9, trust, NOW, 1, 1072, false);
        Long firstOpcode = first.compatibilityProfile().businessOpcodes
                .get("fashion_info").iterator().next();
        Assert.assertThrows(UnsupportedOperationException.class,
                () -> first.compatibilityProfile().businessOpcodes.get("fashion_info").clear());
        YkaConfigBundle second = YkaConfigVerifier.verify(c9.clone(), trust, NOW, 1, 1072,
                false);
        Assert.assertTrue(second.compatibilityProfile().businessOpcodes
                .get("fashion_info").contains(firstOpcode));
        // Callers get their own instance (a test mutates one by reflection), but the
        // verified content and the parsed catalog come from the cache.
        Assert.assertNotSame(first, second);
        Assert.assertSame(first.poolCatalogJson(), second.poolCatalogJson());
        Assert.assertSame(first.compactCatalog(), second.compactCatalog());
        Assert.assertSame(first.compactCatalog(), YkaConfigDictionaryPairStore.forTests(
                temporaryFolder.newFolder("cached"),
                YkaConfigStore.forTests(temporaryFolder.newFolder("c"), c9, trust, 1, 1072,
                        () -> NOW),
                YkaC1DictionaryStore.forTests(temporaryFolder.newFolder("d"),
                        dictionary(5, "dict-v5"), trust)).snapshot().catalog());
        byte[] d5 = dictionary(5, "dict-v5");
        Assert.assertSame(YkaC1Dictionary.load(d5, trust), YkaC1Dictionary.load(d5, trust));
    }

    @Test public void cachedBundleStillEnforcesTheValidityWindow() throws Exception {
        JsonObject root = configRoot.deepCopy();
        root.addProperty("config_version", 9);
        root.addProperty("config_id", "cfg-expired");
        root.addProperty("issued_at", "2020-01-01T00:00:00Z");
        root.addProperty("expires_at", "2021-01-01T00:00:00Z");
        byte[] expired = sign(root);
        Assert.assertEquals(9, YkaConfigVerifier.verify(expired, trust, NOW, 1, 1072,
                true).configVersion());
        try {
            YkaConfigVerifier.verify(expired, trust, NOW, 1, 1072, false);
            Assert.fail("a cached bundle must still be rejected once expired");
        } catch(IllegalArgumentException expected) {
            Assert.assertTrue(expected.getMessage().contains("expired"));
        }
    }

    @Test public void captureStartReusesTheLatestVerifiedPair() throws Exception {
        byte[] c8 = config(8, "cfg-v8"), c9 = config(9, "cfg-v9"), c10 = config(10, "cfg-v10");
        byte[] d5 = dictionary(5, "dict-v5"), d6 = dictionary(6, "dict-v6");
        File base = temporaryFolder.newFolder("latest");
        YkaConfigDictionaryPairStore store = pair(base, c8, d5);
        YkaConfigUpdater.activateDownloadedPair(store, HttpURLConnection.HTTP_OK, c9, d6);
        Assert.assertEquals("cfg-v9", store.latestOrSnapshot().config().configId());

        // Another store object on the same directory sees the activation at once, with
        // no FILE_LOCK wait (CaptureService opens its own store on the main thread).
        YkaConfigUpdater.activateDownloadedPair(pair(base, c8, d5),
                HttpURLConnection.HTTP_OK, c10, d6);
        Assert.assertEquals("cfg-v10", pair(base, c8, d5).latestOrSnapshot()
                .config().configId());
    }

    @Test public void cachedRemotePairExpiresAndBundledFallbackWorksOffline() throws Exception {
        File base = temporaryFolder.newFolder("expiry");
        AtomicLong clock = new AtomicLong(NOW);
        byte[] c8 = config(8, "cfg-v8");
        byte[] d5 = dictionary(5, "dict-v5");
        YkaConfigStore configStore = YkaConfigStore.forTests(new File(base, "yka-config"),
                c8, trust, 1, 1072, clock::get);
        YkaConfigDictionaryPairStore store = YkaConfigDictionaryPairStore.forTests(
                new File(base, "yka-config-pair"), configStore, dictionaryStore(base, d5));
        Assert.assertTrue(store.activateRemotePair(config(9, "cfg-v9"), d5));
        YkaConfigDictionaryPairStore.Snapshot active = store.latestOrSnapshot();
        Assert.assertEquals("cfg-v9", active.config().configId());

        long expiry = active.config().expiresAtMillis();
        clock.set(expiry - 1);
        Assert.assertSame(active, store.latestOrSnapshot());
        clock.set(expiry);
        YkaConfigDictionaryPairStore.Snapshot fallback = store.latestOrSnapshot();
        Assert.assertEquals("cfg-v8", fallback.config().configId());
        Assert.assertSame(fallback, store.latestOrSnapshot());
    }

    @Test public void bundledConfigKeepsItsUpdatedDictionaryAfterBundleExpiry() throws Exception {
        File base = temporaryFolder.newFolder("bundled-expiry");
        AtomicLong clock = new AtomicLong(NOW);
        byte[] c8 = config(8, "cfg-v8");
        byte[] d5 = dictionary(5, "dict-v5");
        YkaConfigStore configStore = YkaConfigStore.forTests(new File(base, "yka-config"),
                c8, trust, 1, 1072, clock::get);
        YkaConfigDictionaryPairStore store = YkaConfigDictionaryPairStore.forTests(
                new File(base, "yka-config-pair"), configStore, dictionaryStore(base, d5));
        Assert.assertTrue(store.activateRemotePair(c8, dictionary(6, "dict-v6")));
        YkaConfigDictionaryPairStore.Snapshot active = store.latestOrSnapshot();
        Assert.assertEquals(6, active.dictionary().dictionaryVersion());

        clock.set(active.config().expiresAtMillis());
        Assert.assertSame(active, store.latestOrSnapshot());
        Assert.assertEquals(6, store.snapshot().dictionary().dictionaryVersion());
    }

    @Test public void storedEtagDoesNotRequireARemoteConfigFile() throws Exception {
        YkaConfigStore store = YkaConfigStore.forTests(temporaryFolder.newFolder("etag"),
                config(8, "cfg-v8"), trust, 1, 1072, () -> NOW);
        store.saveEtag("\"e8\"");
        Assert.assertNull(store.etag());
        Assert.assertEquals("\"e8\"", store.storedEtag());
        store.clearEtag();
        Assert.assertNull(store.storedEtag());
    }

    private static void update(File base, byte[] builtinConfig, byte[] builtinDictionary,
                               String source, HttpReply... replies) throws IOException {
        ArrayDeque<HttpReply> pending = new ArrayDeque<>(Arrays.asList(replies));
        try {
            YkaConfigUpdater.updateOnce(new YkaConfigUpdater.Source(true, CONFIG_URL,
                            source, 1000, 1000), configStore(base, builtinConfig),
                    pair(base, builtinConfig, builtinDictionary),
                    url -> pending.remove().open(url));
        } finally {
            Assert.assertTrue("all expected requests must be made", pending.isEmpty());
        }
    }

    private static HttpReply config200(String requestEtag, String responseEtag, byte[] document) {
        return reply(CONFIG_URL, 200, requestEtag, responseEtag, document);
    }

    private static HttpReply notModified(String url, String etag) {
        return reply(url, 304, etag, etag, null);
    }

    private static HttpReply redirect(String url, String location) {
        HttpReply reply = reply(url, 302, null, null, null);
        reply.location = location;
        return reply;
    }

    private static HttpReply reply(String url, int status, String requestEtag,
                                   String responseEtag, byte[] document) {
        return new HttpReply(url, status, requestEtag, responseEtag, document);
    }

    private static final class HttpReply {
        final String resource;
        final int status;
        final String requestEtag;
        final String responseEtag;
        final byte[] document;
        String location;
        Runnable beforeResponse;

        HttpReply(String resource, int status, String requestEtag, String responseEtag,
                  byte[] document) {
            this.resource = resource;
            this.status = status;
            this.requestEtag = requestEtag;
            this.responseEtag = responseEtag;
            this.document = document;
        }

        HttpURLConnection open(URL url) {
            Assert.assertEquals(resource, url.toExternalForm());
            return new HttpURLConnection(url) {
                @Override public void connect() {}
                @Override public void disconnect() {}
                @Override public boolean usingProxy() { return false; }

                @Override public int getResponseCode() {
                    Assert.assertEquals(requestEtag, getRequestProperty("If-None-Match"));
                    if(beforeResponse != null) beforeResponse.run();
                    return status;
                }

                @Override public String getHeaderField(String name) {
                    if("Location".equalsIgnoreCase(name)) return location;
                    if("ETag".equalsIgnoreCase(name)) return responseEtag;
                    return null;
                }

                @Override public InputStream getInputStream() {
                    Assert.assertNotNull("a 304 or redirect has no response body", document);
                    return new ByteArrayInputStream(document);
                }
            };
        }
    }

    private static YkaConfigDictionaryPairStore pair(File base, byte[] builtinConfig,
                                                     byte[] builtinDictionary) {
        return YkaConfigDictionaryPairStore.forTests(new File(base, "yka-config-pair"),
                configStore(base, builtinConfig), dictionaryStore(base, builtinDictionary));
    }

    private static YkaConfigStore configStore(File base, byte[] builtinConfig) {
        return YkaConfigStore.forTests(new File(base, "yka-config"), builtinConfig,
                trust, 1, 1072, () -> NOW);
    }

    private static YkaC1DictionaryStore dictionaryStore(File base, byte[] builtinDictionary) {
        return YkaC1DictionaryStore.forTests(new File(base, "yka-c1-dictionary"),
                builtinDictionary, trust);
    }

    private static byte[] config(long version, String id) throws Exception {
        JsonObject root = configRoot.deepCopy();
        root.addProperty("config_version", version);
        root.addProperty("config_id", id);
        root.addProperty("issued_at", "2026-01-01T00:00:00Z");
        root.addProperty("expires_at", "2030-01-01T00:00:00Z");
        return sign(root);
    }

    private static byte[] sign(JsonObject root) throws Exception {
        root.remove("signature");
        root.add("signature", signature(YkaConfigVerifier.canonicalBytes(root)));
        return root.toString().getBytes(StandardCharsets.UTF_8);
    }

    private static byte[] dictionary(long version, String id) throws Exception {
        return dictionary(version, id, null);
    }

    private static byte[] dictionary(long version, String id, String issuedAt) throws Exception {
        JsonObject root = dictionaryRoot.deepCopy();
        root.addProperty("dictionary_version", version);
        root.addProperty("dictionary_id", id);
        if(issuedAt != null) root.addProperty("issued_at", issuedAt);
        root.remove("signature");
        byte[] canonical = YkaConfigVerifier.canonicalBytes(root);
        byte[] domain = "YKA-C1-DICTIONARY-V1\0".getBytes(StandardCharsets.US_ASCII);
        byte[] signed = new byte[domain.length + canonical.length];
        System.arraycopy(domain, 0, signed, 0, domain.length);
        System.arraycopy(canonical, 0, signed, domain.length, canonical.length);
        root.add("signature", signature(signed));
        return root.toString().getBytes(StandardCharsets.UTF_8);
    }

    private static JsonObject signature(byte[] payload) throws Exception {
        Signature signer = Signature.getInstance("SHA256withRSA");
        signer.initSign(key.getPrivate());
        signer.update(payload);
        JsonObject value = new JsonObject();
        value.addProperty("algorithm", "RSA-3072-PKCS1-v1_5-SHA256");
        value.addProperty("key_id", "test-key");
        value.addProperty("value", Base64.getEncoder().encodeToString(signer.sign()));
        return value;
    }

    private static byte[] trustFor(KeyPair keyPair) throws Exception {
        RSAPublicKey publicKey = (RSAPublicKey) keyPair.getPublic();
        byte[] spki = publicKey.getEncoded();
        JsonObject entry = new JsonObject();
        entry.addProperty("key_id", "test-key");
        entry.addProperty("algorithm", "RSA-3072-PKCS1-v1_5-SHA256");
        entry.addProperty("spki_sha256", hex(MessageDigest.getInstance("SHA-256").digest(spki)));
        entry.addProperty("spki_base64", Base64.getEncoder().encodeToString(spki));
        String modulus = publicKey.getModulus().toString(16).toUpperCase(Locale.ROOT);
        while(modulus.length() < 768) modulus = "0" + modulus;
        entry.addProperty("modulus_hex", modulus);
        entry.addProperty("exponent", publicKey.getPublicExponent());
        JsonArray keys = new JsonArray();
        keys.add(entry);
        JsonObject root = new JsonObject();
        root.addProperty("schema_version", 1);
        root.add("keys", keys);
        return root.toString().getBytes(StandardCharsets.UTF_8);
    }

    private static String hex(byte[] bytes) {
        StringBuilder output = new StringBuilder();
        for(byte value : bytes) output.append(String.format(Locale.ROOT, "%02X", value & 0xFF));
        return output.toString();
    }

    private static String asset(String name) throws Exception {
        return new String(Files.readAllBytes(Path.of("src/main/assets/yka", name)),
                StandardCharsets.UTF_8);
    }
}
