/*
 * YKAPhone is free software: you can redistribute it and/or modify it under
 * the terms of the GNU General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or any later version.
 */
package com.emanuelef.remote_capture.yka.config;

import android.util.Base64;

import com.emanuelef.remote_capture.yka.export.YkaCompactCodec;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonPrimitive;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Verified, self-contained catalog dictionary for C1 wire decoding.
 *
 * <p>The signed dictionary fixes transport and codec metadata to compile-time
 * contracts. Remote data selects immutable catalogs but cannot redefine how a
 * wire is interpreted.</p>
 */
public final class YkaC1Dictionary {
    public static final int MAX_DICTIONARY_BYTES = 4 * 1024 * 1024;
    public static final int MAX_CATALOGS = 64;

    private static final int SCHEMA_VERSION = 1;
    private static final String FORMAT = "YKA-C1-DICTIONARY";
    private static final String SIGNATURE_ALGORITHM =
            "RSA-3072-PKCS1-v1_5-SHA256";
    private static final byte[] SIGNATURE_DOMAIN =
            "YKA-C1-DICTIONARY-V1\0".getBytes(StandardCharsets.US_ASCII);
    private static final Pattern IDENTIFIER = Pattern.compile(
            "[A-Za-z0-9][A-Za-z0-9._-]{0,127}");
    private static final Pattern CATALOG_ID = Pattern.compile("[0-9]{8}");
    private static final Pattern UPPER_SHA256 = Pattern.compile("[0-9A-F]{64}");

    private static final Set<String> ROOT_KEYS = new HashSet<>(Arrays.asList(
            "schema_version", "dictionary_version", "dictionary_id",
            "issued_at", "payload_sha256", "payload", "signature"));
    private static final Set<String> PAYLOAD_KEYS = new HashSet<>(Arrays.asList(
            "format", "active_catalog_id", "wire_contract",
            "codec_contracts", "catalogs"));
    private static final Set<String> SIGNATURE_KEYS = new HashSet<>(Arrays.asList(
            "algorithm", "key_id", "value"));
    private static final Set<String> WIRE_CONTRACT_KEYS =
            new HashSet<>(Arrays.asList(
            "profile", "header_domain", "catalog_id_encoding", "crc32",
            "crc_input", "zero_padding"));
    private static final Set<String> CODEC_CONTRACT_KEYS =
            new HashSet<>(Arrays.asList("codec_id", "profile"));
    private static final String[] CODEC_PROFILES = {
            "C1-H1-S-v1",
            "C1-H1-SB-v1",
            "C1-H1-SD-v1",
            "C1-H1-SDB-v1",
            "C1-D2-OE-v1"
    };

    private final long dictionaryVersion;
    private final String dictionaryId;
    private final long issuedAt;
    private final String payloadSha;
    private final String activeCatalogId;
    private final int supportedCodecCount;
    private final Map<String, YkaCompactCodec.Catalog> catalogs;

    private YkaC1Dictionary(long dictionaryVersion, String dictionaryId,
                            long issuedAt, String payloadSha,
                            String activeCatalogId, int supportedCodecCount,
                            Map<String, YkaCompactCodec.Catalog> catalogs) {
        this.dictionaryVersion = dictionaryVersion;
        this.dictionaryId = dictionaryId;
        this.issuedAt = issuedAt;
        this.payloadSha = payloadSha;
        this.activeCatalogId = activeCatalogId;
        this.supportedCodecCount = supportedCodecCount;
        this.catalogs = Collections.unmodifiableMap(new LinkedHashMap<>(catalogs));
    }

    /** Parse and verify one standalone dictionary and its RSA trust binding. */
    public static YkaC1Dictionary load(byte[] documentBytes, byte[] trustBytes) {
        requireBounded(documentBytes, MAX_DICTIONARY_BYTES, "C1 dictionary");
        requireBounded(trustBytes, 64 * 1024, "trust store");

        JsonObject root = YkaConfigVerifier.parseObject(
                strictUtf8(documentBytes, "C1 dictionary"), "C1 dictionary");
        JsonObject trust = YkaConfigVerifier.parseObject(
                strictUtf8(trustBytes, "trust store"), "trust store");
        requireExactKeys(root, ROOT_KEYS, "C1 dictionary root");

        int schemaVersion = requiredInt(root, "schema_version", 1,
                Integer.MAX_VALUE);
        if(schemaVersion != SCHEMA_VERSION)
            throw failure("unsupported C1 dictionary schema");
        long dictionaryVersion = requiredLong(root, "dictionary_version", 1,
                YkaCompactCodec.MAX_SAFE_INTEGER);
        String dictionaryId = requiredString(root, "dictionary_id", 1, 128);
        if(!IDENTIFIER.matcher(dictionaryId).matches())
            throw failure("dictionary_id is invalid");
        long issuedAt = parseInstant(requiredString(root, "issued_at", 1, 64));
        String payloadSha = requiredString(root, "payload_sha256", 64, 64);
        if(!UPPER_SHA256.matcher(payloadSha).matches())
            throw failure("payload_sha256 must be uppercase SHA-256");

        JsonObject signatureObject = requiredObject(root, "signature");
        requireExactKeys(signatureObject, SIGNATURE_KEYS,
                "C1 dictionary signature");
        String algorithm = requiredString(signatureObject, "algorithm", 1, 64);
        if(!SIGNATURE_ALGORITHM.equals(algorithm))
            throw failure("unsupported C1 dictionary signature algorithm");
        String keyId = requiredString(signatureObject, "key_id", 1, 128);
        byte[] signature = decodeBase64(requiredString(signatureObject,
                "value", 1, 8192), "C1 dictionary signature");
        if(signature.length != 384)
            throw failure("C1 dictionary signature length is invalid");
        PublicKey trustedKey = YkaConfigVerifier.trustedKey(
                trust, keyId, algorithm);

        JsonObject unsigned = root.deepCopy();
        unsigned.remove("signature");
        byte[] canonicalUnsigned = YkaConfigVerifier.canonicalBytes(unsigned);
        byte[] signedBytes = new byte[SIGNATURE_DOMAIN.length
                + canonicalUnsigned.length];
        System.arraycopy(SIGNATURE_DOMAIN, 0, signedBytes, 0,
                SIGNATURE_DOMAIN.length);
        System.arraycopy(canonicalUnsigned, 0, signedBytes,
                SIGNATURE_DOMAIN.length, canonicalUnsigned.length);
        YkaConfigVerifier.verifySignature(trustedKey, signedBytes, signature);

        JsonObject payload = requiredObject(root, "payload");
        requireExactKeys(payload, PAYLOAD_KEYS, "C1 dictionary payload");
        String actualPayloadSha = sha256(YkaConfigVerifier.canonicalBytes(payload));
        if(!payloadSha.equals(actualPayloadSha))
            throw failure("C1 dictionary payload hash does not match");
        if(!FORMAT.equals(requiredString(payload, "format", 1, 64)))
            throw failure("unsupported C1 dictionary format");

        String activeCatalogId = requiredCatalogId(payload, "active_catalog_id");
        verifyWireContract(requiredObject(payload, "wire_contract"));
        int supportedCodecCount =
                verifyCodecContracts(requiredArray(payload, "codec_contracts"));
        Map<String, YkaCompactCodec.Catalog> catalogs =
                loadCatalogs(requiredArray(payload, "catalogs"));
        if(!catalogs.containsKey(activeCatalogId))
            throw failure("active C1 catalog is missing");

        return new YkaC1Dictionary(dictionaryVersion, dictionaryId, issuedAt,
                payloadSha, activeCatalogId, supportedCodecCount, catalogs);
    }

    public YkaCompactCodec.Catalog activeCatalog() {
        return catalogs.get(activeCatalogId);
    }

    public YkaCompactCodec.Catalog catalog(String catalogId) {
        if(catalogId == null || !CATALOG_ID.matcher(catalogId).matches())
            throw failure("C1 catalog_id is invalid");
        YkaCompactCodec.Catalog catalog = catalogs.get(catalogId);
        if(catalog == null)
            throw failure("C1 catalog_id is unknown");
        return catalog;
    }

    /** Select the exact immutable catalog named by the C1 wire header. */
    public YkaCompactCodec.Catalog catalogForWire(byte[] wire) {
        if(wire == null || wire.length < 9)
            throw failure("C1 wire length is invalid");
        int codecId = wire[4] & 0xFF;
        if(codecId >= supportedCodecCount)
            throw failure("C1 codec_id is not covered by this dictionary");
        return catalog(decodeCatalogId(wire));
    }

    public String dictionaryId() {
        return dictionaryId;
    }

    public long dictionaryVersion() {
        return dictionaryVersion;
    }

    public long version() {
        return dictionaryVersion;
    }

    public long issuedAt() {
        return issuedAt;
    }

    public String payloadSha() {
        return payloadSha;
    }

    /** Number of contiguous codec ids (0..count-1) covered by this dictionary. */
    public int supportedCodecCount() {
        return supportedCodecCount;
    }

    private static void verifyWireContract(JsonObject contract) {
        requireExactKeys(contract, WIRE_CONTRACT_KEYS,
                "C1 wire contract");
        requireExactString(contract, "profile", "YSLZM-WIRE-H1-v1");
        requireExactString(contract, "header_domain", "YSLZM-WIRE-H1");
        requireExactString(contract, "catalog_id_encoding", "BCD8");
        requireExactString(contract, "crc32", "IEEE-BE");
        requireExactString(contract, "crc_input", "domain|prefix|payload");
        requireExactString(contract, "zero_padding", "required");
    }

    private static int verifyCodecContracts(JsonArray contracts) {
        if(contracts.size() != CODEC_PROFILES.length)
            throw failure("C1 codec contracts do not match the compiled set");
        for(int index = 0; index < contracts.size(); index++) {
            JsonElement element = contracts.get(index);
            if(!element.isJsonObject())
                throw failure("C1 codec contract must be an object");
            JsonObject contract = element.getAsJsonObject();
            requireExactKeys(contract, CODEC_CONTRACT_KEYS,
                    "C1 codec contract");
            if(requiredInt(contract, "codec_id", 0, 255) != index)
                throw failure("C1 codec contracts are duplicated or out of order");
            requireExactString(contract, "profile", CODEC_PROFILES[index]);
        }
        return contracts.size();
    }

    private static Map<String, YkaCompactCodec.Catalog> loadCatalogs(
            JsonArray source) {
        if(source.size() == 0 || source.size() > MAX_CATALOGS)
            throw failure("C1 dictionary catalog count is invalid");
        LinkedHashMap<String, YkaCompactCodec.Catalog> catalogs =
                new LinkedHashMap<>();
        String previousId = null;
        for(JsonElement element : source) {
            if(!element.isJsonObject())
                throw failure("C1 catalog entry must be a full catalog object");
            JsonObject catalogObject = element.getAsJsonObject();
            String catalogId = requiredCatalogId(catalogObject, "catalog_id");
            if(previousId != null && previousId.compareTo(catalogId) >= 0)
                throw failure(previousId.equals(catalogId)
                        ? "C1 dictionary contains a duplicate catalog_id"
                        : "C1 dictionary catalogs are not sorted by catalog_id");
            YkaCompactCodec.Catalog catalog = YkaCompactCodec.loadCatalog(
                    catalogObject.toString(), null);
            if(!catalogId.equals(catalog.catalogId()))
                throw failure("C1 catalog_id binding does not match");
            if(catalogs.put(catalogId, catalog) != null)
                throw failure("C1 dictionary contains a duplicate catalog_id");
            previousId = catalogId;
        }
        return catalogs;
    }

    private static String decodeCatalogId(byte[] wire) {
        StringBuilder output = new StringBuilder(8);
        for(int index = 0; index < 4; index++) {
            int value = wire[index] & 0xFF;
            int high = value >>> 4;
            int low = value & 0x0F;
            if(high > 9 || low > 9)
                throw failure("C1 catalog_id contains invalid BCD");
            output.append((char)('0' + high));
            output.append((char)('0' + low));
        }
        return output.toString();
    }

    private static void requireExactString(JsonObject source, String key,
                                           String expected) {
        if(!expected.equals(requiredString(source, key, 1, 128)))
            throw failure("C1 contract does not match compiled " + key);
    }

    private static String requiredCatalogId(JsonObject source, String key) {
        String value = requiredString(source, key, 8, 8);
        if(!CATALOG_ID.matcher(value).matches())
            throw failure(key + " must contain exactly eight decimal digits");
        return value;
    }

    private static JsonObject requiredObject(JsonObject source, String key) {
        JsonElement value = source.get(key);
        if(value == null || !value.isJsonObject())
            throw failure(key + " must be an object");
        return value.getAsJsonObject();
    }

    private static JsonArray requiredArray(JsonObject source, String key) {
        JsonElement value = source.get(key);
        if(value == null || !value.isJsonArray())
            throw failure(key + " must be an array");
        return value.getAsJsonArray();
    }

    private static String requiredString(JsonObject source, String key,
                                         int minimumLength, int maximumLength) {
        JsonElement value = source.get(key);
        if(value == null || !value.isJsonPrimitive()
                || !value.getAsJsonPrimitive().isString())
            throw failure(key + " must be a string");
        String text = value.getAsString();
        if(text.length() < minimumLength || text.length() > maximumLength)
            throw failure(key + " length is invalid");
        return text;
    }

    private static int requiredInt(JsonObject source, String key, int minimum,
                                   int maximum) {
        return (int)requiredLong(source, key, minimum, maximum);
    }

    private static long requiredLong(JsonObject source, String key, long minimum,
                                     long maximum) {
        JsonElement value = source.get(key);
        if(value == null || !value.isJsonPrimitive())
            throw failure(key + " must be an integer");
        JsonPrimitive primitive = value.getAsJsonPrimitive();
        if(!primitive.isNumber())
            throw failure(key + " must be an integer");
        String text = primitive.getAsString();
        if(!text.matches("(?:0|[1-9][0-9]*)"))
            throw failure(key + " must be an integer");
        try {
            long parsed = Long.parseLong(text);
            if(parsed < minimum || parsed > maximum)
                throw failure(key + " is out of range");
            return parsed;
        } catch(NumberFormatException error) {
            throw failure(key + " is out of range", error);
        }
    }

    private static void requireExactKeys(JsonObject source, Set<String> expected,
                                         String name) {
        if(!source.keySet().equals(expected))
            throw failure(name + " fields do not match schema");
    }

    private static long parseInstant(String value) {
        try {
            return Instant.parse(value).toEpochMilli();
        } catch(DateTimeParseException | ArithmeticException error) {
            throw failure("issued_at is invalid", error);
        }
    }

    private static byte[] decodeBase64(String value, String name) {
        try {
            byte[] decoded = Base64.decode(value, Base64.NO_WRAP);
            if(!Base64.encodeToString(decoded, Base64.NO_WRAP).equals(value))
                throw failure(name + " is not canonical base64");
            return decoded;
        } catch(IllegalArgumentException error) {
            throw failure(name + " is not valid base64", error);
        }
    }

    private static String strictUtf8(byte[] bytes, String name) {
        if(bytes.length >= 3 && bytes[0] == (byte)0xEF
                && bytes[1] == (byte)0xBB && bytes[2] == (byte)0xBF)
            throw failure(name + " must not contain a UTF-8 BOM");
        try {
            CharBuffer decoded = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes));
            return decoded.toString();
        } catch(CharacterCodingException error) {
            throw failure(name + " is not valid UTF-8", error);
        }
    }

    private static void requireBounded(byte[] bytes, int maximum, String name) {
        if(bytes == null || bytes.length == 0 || bytes.length > maximum)
            throw failure(name + " size is invalid");
    }

    private static String sha256(byte[] bytes) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(bytes);
            StringBuilder output = new StringBuilder(digest.length * 2);
            for(byte value : digest)
                output.append(String.format(Locale.ROOT, "%02X", value & 0xFF));
            return output.toString();
        } catch(Exception error) {
            throw new IllegalStateException("SHA-256 is unavailable", error);
        }
    }

    private static IllegalArgumentException failure(String message) {
        return new IllegalArgumentException(message);
    }

    private static IllegalArgumentException failure(String message,
                                                    Throwable cause) {
        return new IllegalArgumentException(message, cause);
    }
}
