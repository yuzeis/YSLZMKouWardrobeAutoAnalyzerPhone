package com.emanuelef.remote_capture.yka.config;

import android.content.Context;
import android.util.Base64;

import com.emanuelef.remote_capture.yka.export.YkaCompactCodec;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.annotation.Config;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;
import java.util.Locale;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 28)
public class YkaC1DictionaryStoreTest {
    private static final byte[] SIGNATURE_DOMAIN =
            "YKA-C1-DICTIONARY-V1\0".getBytes(StandardCharsets.US_ASCII);
    private static KeyPair keyPair;
    private static byte[] trustBytes;

    @Rule public final TemporaryFolder temporaryFolder = new TemporaryFolder();

    @BeforeClass public static void createSigningFixture() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(3072);
        keyPair = generator.generateKeyPair();
        trustBytes = trustFor(keyPair);
    }

    @Test public void opensBundledBuiltinAssets() {
        Context context = RuntimeEnvironment.getApplication();
        YkaC1Dictionary dictionary =
                YkaC1DictionaryStore.open(context).snapshot();
        Assert.assertTrue(dictionary.dictionaryVersion() >= 1);
        Assert.assertEquals("00000103",
                dictionary.activeCatalog().catalogId());
    }

    @Test public void selectsCurrentThenPreviousThenBuiltin() throws Exception {
        File directory = temporaryFolder.newFolder();
        YkaC1DictionaryStore store = store(directory);
        Assert.assertEquals(1, store.snapshot().dictionaryVersion());

        Assert.assertTrue(store.activateRemote(dictionary(2, "fixture-v2",
                "2026-07-25T00:00:00Z")));
        Assert.assertEquals(2, store.snapshot().dictionaryVersion());

        Assert.assertTrue(store.activateRemote(dictionary(3, "fixture-v3",
                "2026-07-25T01:00:00Z")));
        Assert.assertEquals(3, store.snapshot().dictionaryVersion());
        Assert.assertEquals(2, load(file(directory, "previous.json"))
                .dictionaryVersion());

        Files.write(file(directory, "current.json").toPath(),
                "broken-current".getBytes(StandardCharsets.US_ASCII));
        // The persisted high-water mark prevents a restored previous remote
        // dictionary from becoming active after the latest current file is lost.
        Assert.assertEquals(1, store.snapshot().dictionaryVersion());

        Files.write(file(directory, "previous.json").toPath(),
                "broken-previous".getBytes(StandardCharsets.US_ASCII));
        Assert.assertEquals(1, store.snapshot().dictionaryVersion());
    }

    @Test public void rejectsTamperWithoutChangingState() throws Exception {
        File directory = temporaryFolder.newFolder();
        YkaC1DictionaryStore store = store(directory);
        JsonObject tampered = JsonParser.parseString(new String(
                dictionary(2, "fixture-v2", "2026-07-25T00:00:00Z"),
                StandardCharsets.UTF_8)).getAsJsonObject();
        tampered.addProperty("dictionary_id", "tampered-v2");

        assertFails(() -> store.activateRemote(tampered.toString().getBytes(
                StandardCharsets.UTF_8)), IllegalArgumentException.class,
                "signature");
        Assert.assertEquals(1, store.snapshot().dictionaryVersion());
        Assert.assertFalse(file(directory, "current.json").exists());
    }

    @Test public void enforcesMonotonicVersionsAndIdentityNoOp()
            throws Exception {
        File directory = temporaryFolder.newFolder();
        YkaC1DictionaryStore store = store(directory);
        byte[] version2 = dictionary(2, "fixture-v2",
                "2026-07-25T00:00:00Z");

        Assert.assertTrue(store.activateRemote(version2));
        Assert.assertFalse(store.activateRemote(version2));
        Assert.assertFalse(store.activateRemote(dictionary(2, "fixture-v2",
                "2026-07-26T00:00:00Z")));

        assertFails(() -> store.activateRemote(dictionary(2, "other-v2",
                        "2026-07-25T00:00:00Z")),
                IllegalArgumentException.class, "monotonically");
        assertFails(() -> store.activateRemote(dictionary(1, "other-v1",
                        "2026-07-25T00:00:00Z")),
                IllegalArgumentException.class, "monotonically");

        Assert.assertTrue(store.activateRemote(dictionary(3, "fixture-v3",
                "2026-07-25T01:00:00Z")));
        Assert.assertEquals(3, store.snapshot().dictionaryVersion());
    }

    @Test public void rollbackStateSurvivesBrokenDictionaryChain()
            throws Exception {
        File directory = temporaryFolder.newFolder();
        YkaC1DictionaryStore store = store(directory);
        Assert.assertTrue(store.activateRemote(dictionary(5, "fixture-v5",
                "2026-07-25T00:00:00Z")));

        Files.write(file(directory, "current.json").toPath(),
                "broken-current".getBytes(StandardCharsets.US_ASCII));
        Files.write(file(directory, "previous.json").toPath(),
                "broken-previous".getBytes(StandardCharsets.US_ASCII));
        Assert.assertEquals(1, store.snapshot().dictionaryVersion());

        assertFails(() -> store.activateRemote(dictionary(4, "fixture-v4",
                        "2026-07-25T00:00:00Z")),
                IllegalArgumentException.class, "monotonically");
        Assert.assertTrue(store.activateRemote(dictionary(6, "fixture-v6",
                "2026-07-25T00:00:00Z")));

        Files.write(file(directory, "highest-version.txt").toPath(),
                "not-a-version".getBytes(StandardCharsets.US_ASCII));
        assertFails(() -> store.activateRemote(dictionary(7, "fixture-v7",
                        "2026-07-25T00:00:00Z")),
                IllegalStateException.class, "rollback state");
    }

    @Test public void activationWritesExactBytesAndReadsBack()
            throws Exception {
        File directory = temporaryFolder.newFolder();
        YkaC1DictionaryStore store = store(directory);
        byte[] candidate = dictionary(2, "fixture-v2",
                "2026-07-25T00:00:00Z");

        Assert.assertTrue(store.activateRemote(candidate));
        Assert.assertArrayEquals(candidate, Files.readAllBytes(
                file(directory, "current.json").toPath()));
        YkaC1Dictionary snapshot = store.snapshot();
        Assert.assertEquals(2, snapshot.dictionaryVersion());
        Assert.assertEquals("fixture-v2", snapshot.dictionaryId());
        Assert.assertEquals(load(candidate).payloadSha(), snapshot.payloadSha());
    }

    @Test public void rejectsDictionaryOverFourMiB() throws Exception {
        YkaC1DictionaryStore store = store(temporaryFolder.newFolder());
        byte[] oversized = new byte[
                YkaC1Dictionary.MAX_DICTIONARY_BYTES + 1];
        assertFails(() -> store.activateRemote(oversized),
                IllegalArgumentException.class, "size");
        Assert.assertEquals(1, store.snapshot().dictionaryVersion());
    }

    private static YkaC1DictionaryStore store(File directory)
            throws Exception {
        return YkaC1DictionaryStore.forTests(directory,
                dictionary(1, "fixture-v1", "2026-07-24T00:00:00Z"),
                trustBytes);
    }

    private static YkaC1Dictionary load(File source) throws Exception {
        return load(Files.readAllBytes(source.toPath()));
    }

    private static YkaC1Dictionary load(byte[] source) {
        return YkaC1Dictionary.load(source, trustBytes);
    }

    private static File file(File directory, String name) {
        return new File(directory, name);
    }

    private static byte[] dictionary(long version, String dictionaryId,
                                     String issuedAt) throws Exception {
        JsonObject wireContract = new JsonObject();
        wireContract.addProperty("profile", "YSLZM-WIRE-H1-v1");
        wireContract.addProperty("header_domain", "YSLZM-WIRE-H1");
        wireContract.addProperty("catalog_id_encoding", "BCD8");
        wireContract.addProperty("crc32", "IEEE-BE");
        wireContract.addProperty("crc_input", "domain|prefix|payload");
        wireContract.addProperty("zero_padding", "required");

        String[] profiles = {
                "C1-H1-S-v1",
                "C1-H1-SB-v1",
                "C1-H1-SD-v1",
                "C1-H1-SDB-v1",
                "C1-D2-OE-v1"
        };
        JsonArray codecContracts = new JsonArray();
        for(int index = 0; index < profiles.length; index++) {
            JsonObject contract = new JsonObject();
            contract.addProperty("codec_id", index);
            contract.addProperty("profile", profiles[index]);
            codecContracts.add(contract);
        }

        JsonArray catalogs = new JsonArray();
        catalogs.add(catalog("00000001"));
        JsonObject payload = new JsonObject();
        payload.addProperty("format", "YKA-C1-DICTIONARY");
        payload.addProperty("active_catalog_id", "00000001");
        payload.add("wire_contract", wireContract);
        payload.add("codec_contracts", codecContracts);
        payload.add("catalogs", catalogs);

        JsonObject root = new JsonObject();
        root.addProperty("schema_version", 1);
        root.addProperty("dictionary_version", version);
        root.addProperty("dictionary_id", dictionaryId);
        root.addProperty("issued_at", issuedAt);
        root.addProperty("payload_sha256", sha256(
                YkaConfigVerifier.canonicalBytes(payload)));
        root.add("payload", payload);

        byte[] unsigned = YkaConfigVerifier.canonicalBytes(root);
        Signature signer = Signature.getInstance("SHA256withRSA");
        signer.initSign(keyPair.getPrivate());
        signer.update(SIGNATURE_DOMAIN);
        signer.update(unsigned);
        JsonObject signature = new JsonObject();
        signature.addProperty("algorithm",
                "RSA-3072-PKCS1-v1_5-SHA256");
        signature.addProperty("key_id", "test-key");
        signature.addProperty("value", Base64.encodeToString(
                signer.sign(), Base64.NO_WRAP));
        root.add("signature", signature);
        return root.toString().getBytes(StandardCharsets.UTF_8);
    }

    private static JsonObject catalog(String catalogId) throws Exception {
        JsonObject source = new JsonObject();
        source.addProperty("schema_version", 1);
        source.addProperty("catalog_id", catalogId);
        source.addProperty("default_width", 261);
        source.addProperty("status_count", 11);
        source.addProperty("scale", 1_000_000);
        source.add("ordinary", new JsonArray());
        source.add("background", new JsonArray());
        source.addProperty("content_sha256", "");
        source.addProperty("content_sha256", sha256(
                source.toString().getBytes(StandardCharsets.UTF_8))
                .toLowerCase(Locale.ROOT));
        YkaCompactCodec.loadCatalog(source.toString(), null);
        return source;
    }

    private static byte[] trustFor(KeyPair pair) throws Exception {
        RSAPublicKey publicKey = (RSAPublicKey)pair.getPublic();
        byte[] spki = publicKey.getEncoded();
        JsonObject key = new JsonObject();
        key.addProperty("key_id", "test-key");
        key.addProperty("algorithm", "RSA-3072-PKCS1-v1_5-SHA256");
        key.addProperty("spki_sha256", sha256(spki));
        key.addProperty("spki_base64", Base64.encodeToString(
                spki, Base64.NO_WRAP));
        key.addProperty("modulus_hex", publicKey.getModulus().toString(16)
                .toUpperCase(Locale.ROOT));
        key.addProperty("exponent", publicKey.getPublicExponent());
        JsonArray keys = new JsonArray();
        keys.add(key);
        JsonObject trust = new JsonObject();
        trust.addProperty("schema_version", 1);
        trust.add("keys", keys);
        return trust.toString().getBytes(StandardCharsets.UTF_8);
    }

    private static String sha256(byte[] bytes) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(bytes);
        StringBuilder output = new StringBuilder(digest.length * 2);
        for(byte value : digest)
            output.append(String.format(Locale.ROOT, "%02X", value & 0xFF));
        return output.toString();
    }

    private static void assertFails(ThrowingRunnable action,
                                    Class<? extends Throwable> type,
                                    String messagePart) {
        try {
            action.run();
            Assert.fail("expected C1 dictionary store rejection");
        } catch(Throwable expected) {
            Assert.assertTrue("type was: " + expected.getClass().getName(),
                    type.isInstance(expected));
            Assert.assertTrue("message was: " + expected.getMessage(),
                    expected.getMessage() != null
                            && expected.getMessage().contains(messagePart));
        }
    }

    private interface ThrowingRunnable {
        void run() throws Exception;
    }
}
