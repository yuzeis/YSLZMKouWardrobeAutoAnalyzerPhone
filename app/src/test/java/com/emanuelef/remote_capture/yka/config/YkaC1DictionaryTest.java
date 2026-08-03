package com.emanuelef.remote_capture.yka.config;

import android.content.Context;
import android.util.Base64;

import com.emanuelef.remote_capture.yka.export.YkaCompactCodec;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.annotation.Config;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;
import java.util.Locale;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 28)
public class YkaC1DictionaryTest {
    private static final byte[] SIGNATURE_DOMAIN =
            "YKA-C1-DICTIONARY-V1\0".getBytes(StandardCharsets.US_ASCII);
    private static KeyPair keyPair;
    private static byte[] trustBytes;

    @BeforeClass public static void createSigningFixture() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(3072);
        keyPair = generator.generateKeyPair();
        trustBytes = trustFor(keyPair);
    }

    @Test public void loadsSignedDictionaryAndSelectsExactWireCatalog()
            throws Exception {
        JsonObject root = dictionary(catalog("00000001"), catalog("00000002"));
        YkaC1Dictionary dictionary = YkaC1Dictionary.load(
                signRoot(root), trustBytes);

        Assert.assertEquals(7, dictionary.dictionaryVersion());
        Assert.assertEquals("fixture-v00000007", dictionary.dictionaryId());
        Assert.assertEquals("00000002",
                dictionary.activeCatalog().catalogId());
        Assert.assertEquals("00000001",
                dictionary.catalog("00000001").catalogId());
        Assert.assertEquals("00000001",
                dictionary.catalogForWire(wire("00000001", 3)).catalogId());
        Assert.assertEquals("00000001",
                dictionary.catalogForWire(wire("00000001", 4)).catalogId());
        Assert.assertEquals(5, dictionary.supportedCodecCount());
        Assert.assertTrue(dictionary.payloadSha().matches("[0-9A-F]{64}"));
    }

    @Test public void acceptsBundledStandaloneDictionary() throws Exception {
        Context context = RuntimeEnvironment.getApplication();
        YkaC1Dictionary dictionary = YkaC1Dictionary.load(
                readAsset(context, "yka/YKAC1Dictionary.json"),
                readAsset(context, "yka/YKAConfigTrust.json"));
        Assert.assertEquals("00000103",
                dictionary.activeCatalog().catalogId());
        Assert.assertEquals("00000100",
                dictionary.catalog("00000100").catalogId());
        Assert.assertEquals("00000103",
                dictionary.catalogForWire(wire("00000103", 4)).catalogId());
        Assert.assertEquals(3, dictionary.version());
    }

    @Test public void decodesLegacyWireWithoutConfigOrRegistry() throws Exception {
        Context context = RuntimeEnvironment.getApplication();
        YkaC1Dictionary dictionary = YkaC1Dictionary.load(
                readAsset(context, "yka/YKAC1Dictionary.json"),
                readAsset(context, "yka/YKAConfigTrust.json"));
        JsonObject vector = com.google.gson.JsonParser.parseString(
                readResource("/yka/golden_vectors.json"))
                .getAsJsonObject().getAsJsonArray("vectors")
                .get(0).getAsJsonObject();
        byte[] wire = fromHex(vector.get("c1_wire_hex").getAsString());
        Assert.assertEquals(vector.get("raw_json").getAsString(),
                YkaCompactCodec.decode(wire, dictionary));
    }

    @Test public void legacyD1DictionaryIsRejected()
            throws Exception {
        JsonObject legacy = dictionary(catalog("00000001"));
        legacy.getAsJsonObject("payload").getAsJsonArray(
                "codec_contracts").remove(4);
        assertLoadFails(signRoot(legacy), "compiled set");
    }

    @Test public void rejectsUnknownWireCatalogAndUnsupportedCodec()
            throws Exception {
        YkaC1Dictionary dictionary = YkaC1Dictionary.load(
                signRoot(dictionary(catalog("00000001"))), trustBytes);
        assertFails(() -> dictionary.catalogForWire(wire("00000002", 0)),
                "unknown");
        assertFails(() -> dictionary.catalogForWire(wire("00000001", 5)),
                "codec_id");
        byte[] invalidBcd = wire("00000001", 0);
        invalidBcd[0] = (byte)0xFA;
        assertFails(() -> dictionary.catalogForWire(invalidBcd), "BCD");
    }

    @Test public void rejectsDuplicateAndOutOfOrderCatalogs() throws Exception {
        JsonObject duplicate = dictionary(catalog("00000001"),
                catalog("00000001"));
        assertLoadFails(signRoot(duplicate), "duplicate");

        JsonObject outOfOrder = dictionary(catalog("00000002"),
                catalog("00000001"));
        assertLoadFails(signRoot(outOfOrder), "not sorted");
    }

    @Test public void rejectsMissingActiveAndInvalidCatalogContent()
            throws Exception {
        JsonObject missingActive = dictionary(catalog("00000001"));
        missingActive.getAsJsonObject("payload").addProperty(
                "active_catalog_id", "00000002");
        assertLoadFails(signRoot(missingActive), "active");

        JsonObject badCatalog = dictionary(catalog("00000001"));
        JsonObject first = badCatalog.getAsJsonObject("payload")
                .getAsJsonArray("catalogs").get(0).getAsJsonObject();
        first.addProperty("default_width", 262);
        assertLoadFails(signRoot(badCatalog), "content_sha256");
    }

    @Test public void rejectsWireAndCodecContractDrift() throws Exception {
        JsonObject wireDrift = dictionary(catalog("00000001"));
        wireDrift.getAsJsonObject("payload")
                .getAsJsonObject("wire_contract")
                .addProperty("crc_input", "prefix|payload");
        assertLoadFails(signRoot(wireDrift), "crc_input");

        JsonObject codecFive = dictionary(catalog("00000001"));
        JsonObject contract = new JsonObject();
        contract.addProperty("codec_id", 5);
        contract.addProperty("profile", "unsupported");
        codecFive.getAsJsonObject("payload")
                .getAsJsonArray("codec_contracts").add(contract);
        assertLoadFails(signRoot(codecFive), "compiled set");

        JsonObject reordered = dictionary(catalog("00000001"));
        JsonArray contracts = reordered.getAsJsonObject("payload")
                .getAsJsonArray("codec_contracts");
        JsonObject first = contracts.get(0).getAsJsonObject().deepCopy();
        contracts.set(0, contracts.get(1));
        contracts.set(1, first);
        assertLoadFails(signRoot(reordered), "out of order");
    }

    @Test public void rejectsSignatureTamperAndPayloadHashCase()
            throws Exception {
        byte[] signed = signRoot(dictionary(catalog("00000001")));
        JsonObject tampered = YkaConfigVerifier.parseObject(
                new String(signed, StandardCharsets.UTF_8), "fixture");
        tampered.addProperty("dictionary_id", "tampered-v00000007");
        assertLoadFails(tampered.toString().getBytes(StandardCharsets.UTF_8),
                "signature");

        JsonObject lowercaseHash = dictionary(catalog("00000001"));
        updatePayloadHash(lowercaseHash);
        lowercaseHash.addProperty("payload_sha256",
                lowercaseHash.get("payload_sha256").getAsString()
                        .toLowerCase(Locale.ROOT));
        assertLoadFails(signUnsignedRoot(lowercaseHash), "uppercase");
    }

    @Test public void rejectsUnknownAndDuplicateJsonFields() throws Exception {
        JsonObject unknown = dictionary(catalog("00000001"));
        unknown.addProperty("unexpected", true);
        assertLoadFails(signRoot(unknown), "fields");

        String signed = new String(
                signRoot(dictionary(catalog("00000001"))),
                StandardCharsets.UTF_8);
        String duplicate = signed.replaceFirst("\\{",
                "{\"schema_version\":1,");
        assertLoadFails(duplicate.getBytes(StandardCharsets.UTF_8),
                "duplicate JSON key");

        JsonObject payloadUnknown = dictionary(catalog("00000001"));
        payloadUnknown.getAsJsonObject("payload").addProperty(
                "unexpected", true);
        assertLoadFails(signRoot(payloadUnknown), "fields");
    }

    @Test public void enforcesJsSafeVersionAndCatalogCountLimits()
            throws Exception {
        JsonObject unsafeVersion = dictionary(catalog("00000001"));
        unsafeVersion.addProperty("dictionary_version",
                YkaCompactCodec.MAX_SAFE_INTEGER + 1);
        assertLoadFails(signRoot(unsafeVersion), "out of range");

        JsonObject[] tooMany = new JsonObject[
                YkaC1Dictionary.MAX_CATALOGS + 1];
        for(int index = 0; index < tooMany.length; index++)
            tooMany[index] = catalog(String.format(Locale.ROOT,
                    "%08d", index + 1));
        assertLoadFails(signRoot(dictionary(tooMany)), "count");
    }

    private static JsonObject dictionary(JsonObject... catalogs) {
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

        JsonArray catalogArray = new JsonArray();
        for(JsonObject catalog : catalogs)
            catalogArray.add(catalog);
        JsonObject payload = new JsonObject();
        payload.addProperty("format", "YKA-C1-DICTIONARY");
        payload.addProperty("active_catalog_id",
                catalogs[catalogs.length - 1].get("catalog_id").getAsString());
        payload.add("wire_contract", wireContract);
        payload.add("codec_contracts", codecContracts);
        payload.add("catalogs", catalogArray);

        JsonObject root = new JsonObject();
        root.addProperty("schema_version", 1);
        root.addProperty("dictionary_version", 7);
        root.addProperty("dictionary_id", "fixture-v00000007");
        root.addProperty("issued_at", "2026-07-25T00:00:00Z");
        root.addProperty("payload_sha256", "");
        root.add("payload", payload);
        return root;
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
        source.addProperty("content_sha256",
                sha256(source.toString().getBytes(StandardCharsets.UTF_8))
                        .toLowerCase(Locale.ROOT));
        YkaCompactCodec.loadCatalog(source.toString(), null);
        return source;
    }

    private static byte[] signRoot(JsonObject source) throws Exception {
        JsonObject root = source.deepCopy();
        updatePayloadHash(root);
        return signUnsignedRoot(root);
    }

    private static void updatePayloadHash(JsonObject root) throws Exception {
        root.addProperty("payload_sha256", sha256(
                YkaConfigVerifier.canonicalBytes(root.get("payload"))));
    }

    private static byte[] signUnsignedRoot(JsonObject source) throws Exception {
        JsonObject root = source.deepCopy();
        root.remove("signature");
        byte[] canonical = YkaConfigVerifier.canonicalBytes(root);
        Signature signer = Signature.getInstance("SHA256withRSA");
        signer.initSign(keyPair.getPrivate());
        signer.update(SIGNATURE_DOMAIN);
        signer.update(canonical);
        JsonObject signature = new JsonObject();
        signature.addProperty("algorithm",
                "RSA-3072-PKCS1-v1_5-SHA256");
        signature.addProperty("key_id", "test-key");
        signature.addProperty("value", Base64.encodeToString(
                signer.sign(), Base64.NO_WRAP));
        root.add("signature", signature);
        return root.toString().getBytes(StandardCharsets.UTF_8);
    }

    private static byte[] trustFor(KeyPair pair) throws Exception {
        RSAPublicKey publicKey = (RSAPublicKey)pair.getPublic();
        byte[] spki = publicKey.getEncoded();
        JsonObject key = new JsonObject();
        key.addProperty("key_id", "test-key");
        key.addProperty("algorithm", "RSA-3072-PKCS1-v1_5-SHA256");
        key.addProperty("spki_sha256", sha256(spki));
        key.addProperty("spki_base64",
                Base64.encodeToString(spki, Base64.NO_WRAP));
        key.addProperty("modulus_hex",
                publicKey.getModulus().toString(16).toUpperCase(Locale.ROOT));
        key.addProperty("exponent", publicKey.getPublicExponent());
        JsonArray keys = new JsonArray();
        keys.add(key);
        JsonObject trust = new JsonObject();
        trust.addProperty("schema_version", 1);
        trust.add("keys", keys);
        return trust.toString().getBytes(StandardCharsets.UTF_8);
    }

    private static byte[] readAsset(Context context, String path)
            throws Exception {
        try(InputStream input = context.getAssets().open(path);
            ByteArrayOutputStream output = new ByteArrayOutputStream()) {
            byte[] buffer = new byte[16 * 1024];
            int read;
            while((read = input.read(buffer)) >= 0)
                output.write(buffer, 0, read);
            return output.toByteArray();
        }
    }

    private static String readResource(String path) throws Exception {
        try(InputStream input = YkaC1DictionaryTest.class.getResourceAsStream(path);
            ByteArrayOutputStream output = new ByteArrayOutputStream()) {
            if(input == null)
                throw new IllegalStateException("missing test resource: " + path);
            byte[] buffer = new byte[16 * 1024];
            int read;
            while((read = input.read(buffer)) >= 0)
                output.write(buffer, 0, read);
            return output.toString(StandardCharsets.UTF_8.name());
        }
    }

    private static byte[] fromHex(String text) {
        byte[] output = new byte[text.length() / 2];
        for(int index = 0; index < output.length; index++)
            output[index] = (byte)Integer.parseInt(
                    text.substring(index * 2, index * 2 + 2), 16);
        return output;
    }

    private static byte[] wire(String catalogId, int codecId) {
        byte[] wire = new byte[9];
        for(int index = 0; index < 4; index++) {
            int high = catalogId.charAt(index * 2) - '0';
            int low = catalogId.charAt(index * 2 + 1) - '0';
            wire[index] = (byte)((high << 4) | low);
        }
        wire[4] = (byte)codecId;
        return wire;
    }

    private static String sha256(byte[] bytes) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(bytes);
        StringBuilder output = new StringBuilder(digest.length * 2);
        for(byte value : digest)
            output.append(String.format(Locale.ROOT, "%02X", value & 0xFF));
        return output.toString();
    }

    private static void assertLoadFails(byte[] document, String messagePart) {
        assertFails(() -> YkaC1Dictionary.load(document, trustBytes), messagePart);
    }

    private static void assertFails(ThrowingRunnable action,
                                    String messagePart) {
        try {
            action.run();
            Assert.fail("expected C1 dictionary rejection");
        } catch(IllegalArgumentException expected) {
            Assert.assertTrue("message was: " + expected.getMessage(),
                    expected.getMessage().contains(messagePart));
        } catch(Exception unexpected) {
            throw new AssertionError(unexpected);
        }
    }

    private interface ThrowingRunnable {
        void run() throws Exception;
    }
}
