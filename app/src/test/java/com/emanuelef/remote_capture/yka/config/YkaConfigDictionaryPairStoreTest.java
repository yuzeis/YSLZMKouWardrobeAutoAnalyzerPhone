package com.emanuelef.remote_capture.yka.config;

import android.util.Base64;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import org.junit.Assert;
import org.junit.Before;
import org.junit.BeforeClass;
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
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;
import java.util.Locale;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 28)
public class YkaConfigDictionaryPairStoreTest {
    private static final byte[] DICTIONARY_DOMAIN =
            "YKA-C1-DICTIONARY-V1\0".getBytes(StandardCharsets.US_ASCII);
    private static KeyPair keyPair;
    private static byte[] trust;
    private static JsonObject configRoot;

    @Rule public final TemporaryFolder temporaryFolder = new TemporaryFolder();

    @BeforeClass public static void fixture() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(3072);
        keyPair = generator.generateKeyPair();
        trust = trustFor(keyPair);
    }

    @Before public void loadConfigFixture() throws Exception {
        configRoot = JsonParser.parseString(new String(readAsset(
                "yka/YKAConfigBuiltin.json"), StandardCharsets.UTF_8)).getAsJsonObject();
    }

    @Test public void dictionary200ThenConfig304CanAdvanceDictionaryBut500FailsClosed()
            throws Exception {
        YkaConfigDictionaryPairStore pair = store();
        byte[] dictionary2 = dictionary(2, "dictionary-v2", false);

        // A 304 is meaningful only after the first 200 established a pair
        // manifest, even when that 200 was byte-identical to bundled assets.
        Assert.assertFalse(YkaConfigUpdater.activateDownloadedPair(pair, 200,
                config(1, "config-v1"), dictionary(1, "dictionary-v1", false)));
        Assert.assertTrue(YkaConfigUpdater.activateDownloadedPair(pair, 304,
                config(1, "config-v1"), dictionary2));
        assertPair(pair.snapshot(), 1, 2);
        try {
            YkaConfigUpdater.activateDownloadedPair(pair, 500, config(2,
                    "config-v2"), dictionary2);
            Assert.fail("expected 500 rejection");
        } catch(java.io.IOException expected) {
            Assert.assertTrue(expected.getMessage().contains("500"));
        }
        assertPair(pair.snapshot(), 1, 2);
    }

    @Test public void config304WithoutCommittedPairManifestIsRejected()
            throws Exception {
        YkaConfigDictionaryPairStore pair = store();
        try {
            YkaConfigUpdater.activateDownloadedPair(pair, 304,
                    config(1, "config-v1"), dictionary(1, "dictionary-v1", false));
            Assert.fail("expected 304 rejection without a committed pair manifest");
        } catch(java.io.IOException expected) {
            Assert.assertTrue(expected.getMessage().contains("manifest"));
        }
        Assert.assertFalse(new File(temporaryFolder.getRoot(),
                "pair/current-pair.json").isFile());
        assertPair(pair.snapshot(), 1, 1);
    }

    @Test public void firstHttp200IdenticalToBuiltinStillCommitsPairManifest()
            throws Exception {
        YkaConfigDictionaryPairStore pair = store();
        byte[] builtinConfig = config(1, "config-v1");
        byte[] builtinDictionary = dictionary(1, "dictionary-v1", false);

        Assert.assertFalse(YkaConfigUpdater.activateDownloadedPair(pair, 200,
                builtinConfig, builtinDictionary));
        File pairDirectory = new File(temporaryFolder.getRoot(), "pair");
        Assert.assertTrue(new File(pairDirectory, "current-pair.json").isFile());
        Assert.assertTrue(new File(pairDirectory, "highest-pair.json").isFile());
        Assert.assertArrayEquals(Files.readAllBytes(new File(pairDirectory,
                        "highest-pair.json").toPath()),
                Files.readAllBytes(new File(pairDirectory,
                        "current-pair.json").toPath()));
        assertPair(pair.snapshot(), 1, 1);
    }

    @Test public void committedManifestRequiresCompleteConfigAndDictionaryIdentity()
            throws Exception {
        YkaConfigDictionaryPairStore pair = store();
        Assert.assertFalse(YkaConfigUpdater.activateDownloadedPair(pair, 200,
                config(1, "config-v1"), dictionary(1, "dictionary-v1", false)));
        YkaConfigDictionaryPairStore.Snapshot committed = pair.snapshot();

        Assert.assertNotNull(pair.findExact(committed.config().configId(),
                committed.config().configVersion(),
                committed.config().signedPayloadSha256(),
                committed.dictionary().dictionaryId(),
                committed.dictionary().dictionaryVersion(),
                committed.dictionary().payloadSha()));
        Assert.assertNull(pair.findExact(committed.config().configId(),
                committed.config().configVersion(), "0".repeat(64),
                committed.dictionary().dictionaryId(),
                committed.dictionary().dictionaryVersion(),
                committed.dictionary().payloadSha()));
        Assert.assertNull(pair.findExact(committed.config().configId(),
                committed.config().configVersion(),
                committed.config().signedPayloadSha256(),
                committed.dictionary().dictionaryId(),
                committed.dictionary().dictionaryVersion(), "0".repeat(64)));
    }

    @Test public void pairingFailureDoesNotCommitEitherCandidate() throws Exception {
        YkaConfigDictionaryPairStore pair = store();
        try {
            pair.activateRemotePair(config(2, "config-v2"), dictionary(2,
                    "dictionary-v2", true));
            Assert.fail("expected pairing rejection");
        } catch(IllegalArgumentException expected) {
            Assert.assertTrue(expected.getMessage().contains("does not match"));
        }
        assertPair(pair.snapshot(), 1, 1);
    }

    @Test public void missingManifestNeverCombinesIndependentlyUpdatedStores()
            throws Exception {
        File root = temporaryFolder.getRoot();
        YkaConfigStore configs = YkaConfigStore.forTests(new File(root, "config"),
                config(1, "config-v1"), trust, YkaConfigVerifier.SHELL_VERSION,
                1072);
        YkaC1DictionaryStore dictionaries = YkaC1DictionaryStore.forTests(
                new File(root, "dictionary"), dictionary(1, "dictionary-v1", false),
                trust);
        Assert.assertTrue(configs.activateRemote(config(2, "config-v2")));
        YkaConfigDictionaryPairStore pair =
                YkaConfigDictionaryPairStore.forTests(new File(root, "pair"),
                        configs, dictionaries);

        // No pair manifest proves that config-v2 and dictionary-v1 were
        // activated together, even though their compact catalog bytes match.
        assertPair(pair.snapshot(), 1, 1);
    }

    @Test public void successfulCommitAndReadFallbackNeverMixGenerations()
            throws Exception {
        YkaConfigDictionaryPairStore pair = store();
        Assert.assertTrue(pair.activateRemotePair(config(2, "config-v2"),
                dictionary(2, "dictionary-v2", false)));
        assertPair(pair.snapshot(), 2, 2);

        File configCurrent = new File(temporaryFolder.getRoot(),
                "config/current.json");
        try(FileOutputStream output = new FileOutputStream(configCurrent, false)) {
            output.write(new byte[]{1, 2, 3});
        }
        // The current pair no longer resolves, so the coordinator returns one
        // verified fallback generation rather than config-v1/dictionary-v2.
        assertPair(pair.snapshot(), 1, 1);
    }

    @Test public void restoredLowerManifestIsRejectedByHighestPairFloor()
            throws Exception {
        YkaConfigDictionaryPairStore pair = store();
        Assert.assertTrue(pair.activateRemotePair(config(2, "config-v2"),
                dictionary(2, "dictionary-v2", false)));
        Assert.assertTrue(pair.activateRemotePair(config(3, "config-v3"),
                dictionary(3, "dictionary-v3", false)));
        File pairDirectory = new File(temporaryFolder.getRoot(), "pair");
        Files.copy(new File(pairDirectory, "previous-pair.json").toPath(),
                new File(pairDirectory, "current-pair.json").toPath(),
                StandardCopyOption.REPLACE_EXISTING);
        assertPair(pair.snapshot(), 1, 1);
    }

    @Test public void rollingBackBothPairPointersCannotBypassStoreFloors()
            throws Exception {
        YkaConfigDictionaryPairStore pair = store();
        Assert.assertTrue(pair.activateRemotePair(config(2, "config-v2"),
                dictionary(2, "dictionary-v2", false)));
        Assert.assertTrue(pair.activateRemotePair(config(3, "config-v3"),
                dictionary(3, "dictionary-v3", false)));
        File pairDirectory = new File(temporaryFolder.getRoot(), "pair");
        File previous = new File(pairDirectory, "previous-pair.json");
        Files.copy(previous.toPath(),
                new File(pairDirectory, "current-pair.json").toPath(),
                StandardCopyOption.REPLACE_EXISTING);
        Files.copy(previous.toPath(),
                new File(pairDirectory, "highest-pair.json").toPath(),
                StandardCopyOption.REPLACE_EXISTING);

        assertPair(pair.snapshot(), 1, 1);
    }

    @Test public void exactLookupRetainsBuiltinAfterTwoRemoteGenerations()
            throws Exception {
        YkaConfigDictionaryPairStore pair = store();
        YkaConfigDictionaryPairStore.Snapshot builtin = pair.snapshot();
        Assert.assertTrue(pair.activateRemotePair(config(2, "config-v2"),
                dictionary(2, "dictionary-v2", false)));
        Assert.assertTrue(pair.activateRemotePair(config(3, "config-v3"),
                dictionary(3, "dictionary-v3", false)));

        YkaConfigDictionaryPairStore.Snapshot restored = pair.findExact(
                builtin.config().configId(), builtin.config().configVersion(),
                builtin.config().signedPayloadSha256(),
                builtin.dictionary().dictionaryId(),
                builtin.dictionary().dictionaryVersion(),
                builtin.dictionary().payloadSha());
        assertPair(restored, 1, 1);
    }

    private YkaConfigDictionaryPairStore store() throws Exception {
        File root = temporaryFolder.getRoot();
        YkaConfigStore configs = YkaConfigStore.forTests(new File(root, "config"),
                config(1, "config-v1"), trust, YkaConfigVerifier.SHELL_VERSION,
                1072);
        YkaC1DictionaryStore dictionaries = YkaC1DictionaryStore.forTests(
                new File(root, "dictionary"), dictionary(1, "dictionary-v1", false),
                trust);
        return YkaConfigDictionaryPairStore.forTests(new File(root, "pair"),
                configs, dictionaries);
    }

    private static void assertPair(YkaConfigDictionaryPairStore.Snapshot snapshot,
                                   long configVersion, long dictionaryVersion) {
        Assert.assertEquals(configVersion, snapshot.config().configVersion());
        Assert.assertEquals(dictionaryVersion,
                snapshot.dictionary().dictionaryVersion());
    }

    private static byte[] config(long version, String id) throws Exception {
        JsonObject root = configRoot.deepCopy();
        root.addProperty("config_version", version);
        root.addProperty("config_id", id);
        root.addProperty("issued_at", "2026-07-25T00:00:00Z");
        root.addProperty("expires_at", "2030-01-01T00:00:00Z");
        return sign(root, new byte[0]);
    }

    private static byte[] dictionary(long version, String id, boolean mismatch)
            throws Exception {
        JsonObject catalog = configRoot.getAsJsonObject("compact_catalog").deepCopy();
        if(mismatch) {
            catalog.addProperty("default_width",
                    catalog.get("default_width").getAsInt() + 1);
            catalog.addProperty("content_sha256", "");
            catalog.addProperty("content_sha256", sha256(
                    catalog.toString().getBytes(StandardCharsets.UTF_8)).toLowerCase(Locale.ROOT));
        }
        JsonObject wire = new JsonObject();
        wire.addProperty("profile", "YSLZM-WIRE-H1-v1");
        wire.addProperty("header_domain", "YSLZM-WIRE-H1");
        wire.addProperty("catalog_id_encoding", "BCD8");
        wire.addProperty("crc32", "IEEE-BE");
        wire.addProperty("crc_input", "domain|prefix|payload");
        wire.addProperty("zero_padding", "required");
        String[] profiles = {"C1-H1-S-v1", "C1-H1-SB-v1", "C1-H1-SD-v1",
                "C1-H1-SDB-v1", "C1-D2-OE-v1"};
        JsonArray contracts = new JsonArray();
        for(int index = 0; index < profiles.length; index++) {
            JsonObject contract = new JsonObject();
            contract.addProperty("codec_id", index);
            contract.addProperty("profile", profiles[index]);
            contracts.add(contract);
        }
        JsonArray catalogs = new JsonArray();
        catalogs.add(catalog);
        JsonObject payload = new JsonObject();
        payload.addProperty("format", "YKA-C1-DICTIONARY");
        payload.addProperty("active_catalog_id", catalog.get("catalog_id").getAsString());
        payload.add("wire_contract", wire);
        payload.add("codec_contracts", contracts);
        payload.add("catalogs", catalogs);
        JsonObject root = new JsonObject();
        root.addProperty("schema_version", 1);
        root.addProperty("dictionary_version", version);
        root.addProperty("dictionary_id", id);
        root.addProperty("issued_at", "2026-07-25T00:00:00Z");
        root.addProperty("payload_sha256", sha256(
                YkaConfigVerifier.canonicalBytes(payload)));
        root.add("payload", payload);
        return sign(root, DICTIONARY_DOMAIN);
    }

    private static byte[] sign(JsonObject source, byte[] domain) throws Exception {
        JsonObject root = source.deepCopy();
        root.remove("signature");
        Signature signer = Signature.getInstance("SHA256withRSA");
        signer.initSign(keyPair.getPrivate());
        signer.update(domain);
        signer.update(YkaConfigVerifier.canonicalBytes(root));
        JsonObject signature = new JsonObject();
        signature.addProperty("algorithm", "RSA-3072-PKCS1-v1_5-SHA256");
        signature.addProperty("key_id", "pair-test-key");
        signature.addProperty("value", Base64.encodeToString(signer.sign(),
                Base64.NO_WRAP));
        root.add("signature", signature);
        return root.toString().getBytes(StandardCharsets.UTF_8);
    }

    private static byte[] trustFor(KeyPair pair) throws Exception {
        RSAPublicKey publicKey = (RSAPublicKey)pair.getPublic();
        byte[] spki = publicKey.getEncoded();
        JsonObject key = new JsonObject();
        key.addProperty("key_id", "pair-test-key");
        key.addProperty("algorithm", "RSA-3072-PKCS1-v1_5-SHA256");
        key.addProperty("spki_sha256", sha256(spki));
        key.addProperty("spki_base64", Base64.encodeToString(spki, Base64.NO_WRAP));
        key.addProperty("modulus_hex", publicKey.getModulus().toString(16)
                .toUpperCase(Locale.ROOT));
        key.addProperty("exponent", publicKey.getPublicExponent());
        JsonArray keys = new JsonArray();
        keys.add(key);
        JsonObject root = new JsonObject();
        root.addProperty("schema_version", 1);
        root.add("keys", keys);
        return root.toString().getBytes(StandardCharsets.UTF_8);
    }

    private static byte[] readAsset(String path) throws Exception {
        try(InputStream input = RuntimeEnvironment.getApplication().getAssets().open(path);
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
}
