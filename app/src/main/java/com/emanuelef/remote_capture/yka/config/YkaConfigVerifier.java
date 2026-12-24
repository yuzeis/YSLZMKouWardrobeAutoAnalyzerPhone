/*
 * YKAPhone is free software: you can redistribute it and/or modify it under
 * the terms of the GNU General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or any later version.
 */
package com.emanuelef.remote_capture.yka.config;

import android.util.Base64;

import com.emanuelef.remote_capture.yka.capture.YkaTargetApps;
import com.emanuelef.remote_capture.yka.export.YkaCompactCodec;
import com.emanuelef.remote_capture.yka.pipeline.YkaCatalogBundle;
import com.emanuelef.remote_capture.yka.profile.YkaCompatibilityProfile;
import com.google.gson.Strictness;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.JsonPrimitive;
import com.google.gson.stream.JsonReader;
import com.google.gson.stream.JsonToken;

import java.io.IOException;
import java.io.StringReader;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/** Verifies a signed root document before any section is exposed to parsers. */
public final class YkaConfigVerifier {
    public static final int MAX_BUNDLE_BYTES = 4 * 1024 * 1024;
    public static final int SHELL_VERSION = 1;
    public static final String TARGET_PACKAGE = YkaTargetApps.OFFICIAL_PACKAGE;
    static final int MAX_JSON_DEPTH = 128;
    private static final String ALGORITHM = "RSA-3072-PKCS1-v1_5-SHA256";
    private static final long FUTURE_CLOCK_TOLERANCE_MILLIS = 5 * 60 * 1000L;
    private static final Pattern JSON_NUMBER = Pattern.compile(
            "-?(?:0|[1-9][0-9]*)(?:\\.[0-9]+)?(?:[eE][+-]?[0-9]+)?");
    private static final Pattern CONFIG_ID = Pattern.compile(
            "[A-Za-z0-9][A-Za-z0-9._-]{0,127}");
    private static final Set<String> ROOT_KEYS = new HashSet<>(Arrays.asList(
            "schema_version", "config_version", "config_id", "issued_at",
            "expires_at", "min_shell_version", "target_package",
            "game_version_range", "content_sha256",
            "compatibility_profiles", "compact_catalog", "compact_registry",
            "pool_catalog", "signature"));
    private static final Set<String> SIGNATURE_KEYS = new HashSet<>(Arrays.asList(
            "algorithm", "key_id", "value"));
    private static final Set<String> SECTION_NAMES = new HashSet<>(Arrays.asList(
            "compatibility_profiles", "compact_catalog", "compact_registry",
            "pool_catalog"));
    /** Optional 限时阁 catalog section: configs without it (<= 1.8) stay valid. */
    private static final String TIMEHALL_SECTION = "timehall_catalog";
    private static final Comparator<String> UNICODE_CODE_POINT_ORDER =
            YkaConfigVerifier::compareByCodePoint;

    /**
     * Verified bundles keyed by the SHA-256 of the exact document and trust bytes plus
     * the inputs of the shell/game checks. One snapshot used to re-verify the same
     * 900 KB document about ten times (75-350 ms and ~130 MB of garbage each on a
     * desktop JVM). Only the clock-dependent validity window is re-checked on a hit, so
     * a hit accepts exactly what a full verification would accept.
     */
    private static final int VERIFIED_CACHE_ENTRIES = 4;
    private static final Map<String, YkaConfigBundle> VERIFIED =
            new LinkedHashMap<>(8, 0.75f, true);

    private YkaConfigVerifier() {}

    public static YkaConfigBundle verify(byte[] documentBytes, byte[] trustBytes,
                                         long nowMillis, int shellVersion,
                                         long installedGameVersion,
                                         boolean allowExpired) {
        requireBounded(documentBytes, MAX_BUNDLE_BYTES, "configuration");
        requireBounded(trustBytes, 64 * 1024, "trust store");
        String key = sha256(documentBytes) + ":" + sha256(trustBytes) + ":"
                + shellVersion + ":" + installedGameVersion;
        YkaConfigBundle verified;
        synchronized(VERIFIED) {
            verified = VERIFIED.get(key);
        }
        if(verified == null) {
            verified = verifyIgnoringClock(documentBytes, trustBytes, shellVersion,
                    installedGameVersion);
            synchronized(VERIFIED) {
                VERIFIED.put(key, verified);
                while(VERIFIED.size() > VERIFIED_CACHE_ENTRIES)
                    VERIFIED.remove(VERIFIED.keySet().iterator().next());
            }
        }
        if(!allowExpired)
            requireValidAt(verified.issuedAtMillis(), verified.expiresAtMillis(),
                    nowMillis);
        return verified.shallowCopy();
    }

    static boolean isCurrent(YkaConfigBundle config, long nowMillis) {
        return config.issuedAtMillis() <= latestIssueTime(nowMillis)
                && nowMillis < config.expiresAtMillis();
    }

    private static long latestIssueTime(long nowMillis) {
        return nowMillis > Long.MAX_VALUE - FUTURE_CLOCK_TOLERANCE_MILLIS
                ? Long.MAX_VALUE : nowMillis + FUTURE_CLOCK_TOLERANCE_MILLIS;
    }

    private static void requireValidAt(long issuedAt, long expiresAt, long nowMillis) {
        if(issuedAt > latestIssueTime(nowMillis))
            throw failure("configuration is not valid yet");
        if(nowMillis >= expiresAt)
            throw failure("configuration has expired");
    }

    private static YkaConfigBundle verifyIgnoringClock(byte[] documentBytes,
                                                       byte[] trustBytes,
                                                       int shellVersion,
                                                       long installedGameVersion) {
        JsonObject root = parseObject(strictUtf8(documentBytes), "configuration");
        JsonObject trust = parseObject(strictUtf8(trustBytes), "trust store");
        Set<String> rootKeys = new HashSet<>(ROOT_KEYS);
        if(root.has(TIMEHALL_SECTION))
            rootKeys.add(TIMEHALL_SECTION);
        requireExactKeys(root, rootKeys, "configuration root");

        int schemaVersion = requiredInt(root, "schema_version", 1, 1);
        long configVersion = requiredLong(root, "config_version", 1,
                Long.MAX_VALUE);
        String configId = requiredString(root, "config_id", 1, 128);
        if(!CONFIG_ID.matcher(configId).matches())
            throw failure("config_id is invalid");
        long issuedAt = parseInstant(requiredString(root, "issued_at", 1, 64),
                "issued_at");
        long expiresAt = parseInstant(requiredString(root, "expires_at", 1, 64),
                "expires_at");
        if(expiresAt <= issuedAt)
            throw failure("configuration validity interval is invalid");

        int minimumShell = requiredInt(root, "min_shell_version", 1,
                Integer.MAX_VALUE);
        if(minimumShell > shellVersion)
            throw failure("configuration requires a newer shell");
        String targetPackage = requiredString(root, "target_package", 1, 256);
        if(!TARGET_PACKAGE.equals(targetPackage))
            throw failure("configuration target package does not match");

        JsonObject gameRange = requiredObject(root, "game_version_range");
        requireExactKeys(gameRange, new HashSet<>(Arrays.asList("min", "max")),
                "game_version_range");
        long minimumGame = requiredLong(gameRange, "min", 1, Integer.MAX_VALUE);
        long maximumGame = requiredLong(gameRange, "max", minimumGame,
                Integer.MAX_VALUE);
        if(installedGameVersion >= 0
                && (installedGameVersion < minimumGame
                || installedGameVersion > maximumGame))
            throw failure("installed game version is outside configuration range");

        JsonObject signatureObject = requiredObject(root, "signature");
        requireExactKeys(signatureObject, SIGNATURE_KEYS, "signature");
        String signatureAlgorithm = requiredString(signatureObject, "algorithm", 1, 64);
        if(!ALGORITHM.equals(signatureAlgorithm))
            throw failure("unsupported configuration signature algorithm");
        String keyId = requiredString(signatureObject, "key_id", 1, 128);
        byte[] signatureBytes = decodeBase64(requiredString(signatureObject,
                "value", 1, 8192), "configuration signature");
        if(signatureBytes.length != 384)
            throw failure("configuration signature length is invalid");
        PublicKey key = trustedKey(trust, keyId, signatureAlgorithm);

        JsonObject unsigned = root.deepCopy();
        unsigned.remove("signature");
        byte[] canonicalPayload = canonicalBytes(unsigned);
        verifySignature(key, canonicalPayload, signatureBytes);

        JsonObject hashes = requiredObject(root, "content_sha256");
        JsonObject timehall = null;
        Set<String> expectedHashes = new HashSet<>(SECTION_NAMES);
        if(root.has(TIMEHALL_SECTION)) {
            timehall = requiredObject(root, TIMEHALL_SECTION);
            expectedHashes.add(TIMEHALL_SECTION);
        }
        requireExactKeys(hashes, expectedHashes, "content_sha256");
        JsonObject profiles = requiredObject(root, "compatibility_profiles");
        JsonObject compact = requiredObject(root, "compact_catalog");
        JsonObject registry = requiredObject(root, "compact_registry");
        JsonObject pools = requiredObject(root, "pool_catalog");
        String profilesHash = verifySectionHash(hashes, "compatibility_profiles",
                profiles);
        String compactHash = verifySectionHash(hashes, "compact_catalog", compact);
        String registryHash = verifySectionHash(hashes, "compact_registry", registry);
        String poolsHash = verifySectionHash(hashes, "pool_catalog", pools);
        String timehallHash = timehall == null ? null
                : verifySectionHash(hashes, TIMEHALL_SECTION, timehall);

        String profilesJson = profiles.toString();
        String compactJson = compact.toString();
        String registryJson = registry.toString();
        String poolsJson = pools.toString();
        String timehallJson = timehall == null ? null : timehall.toString();
        YkaCompatibilityProfile profile = YkaCompatibilityProfile.load(profilesJson);
        validateActivePackage(profiles, profile.profileId, targetPackage);
        YkaCompactCodec.Catalog compactCatalog = YkaCompactCodec.loadCatalog(
                compactJson, registryJson);
        if(profile.catalogBundleIdValue != compactCatalog.catalogIdValue())
            throw failure("profile and compact catalog bindings differ");

        YkaConfigBundle verified = new YkaConfigBundle(schemaVersion, configVersion,
                configId, issuedAt, expiresAt, minimumShell, targetPackage,
                minimumGame, maximumGame, profilesJson, compactJson, registryJson,
                poolsJson, timehallJson, profilesHash, compactHash, registryHash,
                poolsHash, timehallHash, sha256(canonicalPayload), profile,
                compactCatalog);
        YkaCatalogBundle.validateSignedConfig(verified);
        return verified;
    }

    static byte[] canonicalBytes(JsonElement element) {
        StringBuilder output = new StringBuilder();
        appendCanonical(output, element, 0);
        return output.toString().getBytes(StandardCharsets.UTF_8);
    }

    private static void appendCanonical(StringBuilder output, JsonElement element,
                                        int depth) {
        requireJsonDepth(depth);
        if(element == null || element.isJsonNull()) {
            output.append("null");
        } else if(element.isJsonObject()) {
            output.append('{');
            List<String> keys = new ArrayList<>(element.getAsJsonObject().keySet());
            keys.sort(UNICODE_CODE_POINT_ORDER);
            boolean first = true;
            for(String key : keys) {
                if(!first) output.append(',');
                first = false;
                appendString(output, key);
                output.append(':');
                appendCanonical(output, element.getAsJsonObject().get(key), depth + 1);
            }
            output.append('}');
        } else if(element.isJsonArray()) {
            output.append('[');
            boolean first = true;
            for(JsonElement item : element.getAsJsonArray()) {
                if(!first) output.append(',');
                first = false;
                appendCanonical(output, item, depth + 1);
            }
            output.append(']');
        } else {
            JsonPrimitive primitive = element.getAsJsonPrimitive();
            if(primitive.isBoolean()) {
                output.append(primitive.getAsBoolean() ? "true" : "false");
            } else if(primitive.isString()) {
                appendString(output, primitive.getAsString());
            } else if(primitive.isNumber()) {
                String number = primitive.getAsString();
                if(!JSON_NUMBER.matcher(number).matches())
                    throw failure("configuration contains a non-canonical number");
                String canonical = canonicalNumber(number);
                if(!number.equals(canonical))
                    throw failure("configuration contains a non-canonical number");
                output.append(canonical);
            } else {
                throw failure("configuration contains an unsupported primitive");
            }
        }
    }

    private static void appendString(StringBuilder output, String value) {
        output.append('"');
        for(int index = 0; index < value.length(); index++) {
            char character = value.charAt(index);
            switch(character) {
                case '"': output.append("\\\""); break;
                case '\\': output.append("\\\\"); break;
                case '\b': output.append("\\b"); break;
                case '\f': output.append("\\f"); break;
                case '\n': output.append("\\n"); break;
                case '\r': output.append("\\r"); break;
                case '\t': output.append("\\t"); break;
                default:
                    if(character < 0x20) {
                        output.append(String.format(Locale.ROOT, "\\u%04x",
                                (int)character));
                    } else if(Character.isHighSurrogate(character)) {
                        if(index + 1 >= value.length()
                                || !Character.isLowSurrogate(value.charAt(index + 1)))
                            throw failure("configuration contains an unpaired surrogate");
                        output.append(character).append(value.charAt(++index));
                    } else if(Character.isLowSurrogate(character)) {
                        throw failure("configuration contains an unpaired surrogate");
                    } else {
                        output.append(character);
                    }
            }
        }
        output.append('"');
    }

    private static int compareByCodePoint(String left, String right) {
        int leftIndex = 0;
        int rightIndex = 0;
        while(leftIndex < left.length() && rightIndex < right.length()) {
            int leftPoint = left.codePointAt(leftIndex);
            int rightPoint = right.codePointAt(rightIndex);
            if(leftPoint != rightPoint)
                return Integer.compare(leftPoint, rightPoint);
            leftIndex += Character.charCount(leftPoint);
            rightIndex += Character.charCount(rightPoint);
        }
        return Integer.compare(left.length() - leftIndex,
                right.length() - rightIndex);
    }

    private static String canonicalNumber(String lexical) {
        if(lexical.indexOf('.') < 0 && lexical.indexOf('e') < 0
                && lexical.indexOf('E') < 0) {
            try {
                return new BigInteger(lexical).toString();
            } catch(NumberFormatException error) {
                throw failure("configuration contains an invalid integer", error);
            }
        }
        final double value;
        try {
            value = Double.parseDouble(lexical);
        } catch(NumberFormatException error) {
            throw failure("configuration contains an invalid number", error);
        }
        if(Double.isNaN(value) || Double.isInfinite(value))
            throw failure("configuration contains a non-finite number");
        if(value == 0.0d) {
            return Double.doubleToRawLongBits(value)
                    == Double.doubleToRawLongBits(-0.0d) ? "-0.0" : "0.0";
        }
        boolean negative = value < 0;
        BigDecimal decimal = BigDecimal.valueOf(Math.abs(value)).stripTrailingZeros();
        int exponent = decimal.precision() - decimal.scale() - 1;
        String magnitude;
        if(exponent < -4 || exponent >= 16) {
            String digits = decimal.unscaledValue().abs().toString();
            StringBuilder scientific = new StringBuilder();
            scientific.append(digits.charAt(0));
            if(digits.length() > 1)
                scientific.append('.').append(digits, 1, digits.length());
            scientific.append('e').append(exponent >= 0 ? '+' : '-');
            int absoluteExponent = Math.abs(exponent);
            if(absoluteExponent < 10) scientific.append('0');
            scientific.append(absoluteExponent);
            magnitude = scientific.toString();
        } else {
            magnitude = decimal.toPlainString();
            if(magnitude.indexOf('.') < 0)
                magnitude += ".0";
        }
        return negative ? "-" + magnitude : magnitude;
    }

    static PublicKey trustedKey(JsonObject trust, String keyId,
                                String algorithm) {
        if(requiredInt(trust, "schema_version", 1, 1) != 1)
            throw failure("unsupported trust store schema");
        JsonArray keys = requiredArray(trust, "keys");
        JsonObject selected = null;
        for(JsonElement element : keys) {
            if(element.isJsonObject() && keyId.equals(optionalString(
                    element.getAsJsonObject(), "key_id"))) {
                if(selected != null)
                    throw failure("trust store contains duplicate key ids");
                selected = element.getAsJsonObject();
            }
        }
        if(selected == null)
            throw failure("configuration signing key is not trusted");
        if(!algorithm.equals(requiredString(selected, "algorithm", 1, 64)))
            throw failure("trust key algorithm does not match");
        byte[] encoded = decodeBase64(requiredString(selected, "spki_base64",
                1, 16384), "trusted public key");
        String expectedSpkiHash = requiredSha256(selected, "spki_sha256");
        if(!expectedSpkiHash.equals(sha256(encoded)))
            throw failure("trusted public key fingerprint does not match");
        try {
            PublicKey publicKey = KeyFactory.getInstance("RSA").generatePublic(
                    new X509EncodedKeySpec(encoded));
            if(!(publicKey instanceof RSAPublicKey))
                throw failure("trusted public key is not RSA");
            RSAPublicKey rsa = (RSAPublicKey)publicKey;
            if(rsa.getModulus().bitLength() != 3072)
                throw failure("trusted RSA key is not 3072 bits");
            String modulus = requiredString(selected, "modulus_hex", 1, 2048);
            if(!modulus.matches("[0-9A-Fa-f]{768}"))
                throw failure("trusted RSA modulus encoding is invalid");
            if(!rsa.getModulus().equals(new BigInteger(modulus, 16)))
                throw failure("trusted RSA modulus does not match");
            long exponent = requiredLong(selected, "exponent", 65537, 65537);
            if(!rsa.getPublicExponent().equals(BigInteger.valueOf(exponent)))
                throw failure("trusted RSA exponent does not match");
            return publicKey;
        } catch(IllegalArgumentException error) {
            throw error;
        } catch(Exception error) {
            throw failure("trusted public key is invalid", error);
        }
    }

    static void verifySignature(PublicKey key, byte[] payload,
                                byte[] signatureBytes) {
        try {
            Signature verifier = Signature.getInstance("SHA256withRSA");
            verifier.initVerify(key);
            verifier.update(payload);
            if(!verifier.verify(signatureBytes))
                throw failure("configuration signature does not match");
        } catch(IllegalArgumentException error) {
            throw error;
        } catch(Exception error) {
            throw failure("configuration signature could not be verified", error);
        }
    }

    private static void validateActivePackage(JsonObject profiles, String profileId,
                                              String targetPackage) {
        JsonArray entries = requiredArray(profiles, "profiles");
        JsonObject active = null;
        for(JsonElement element : entries) {
            if(element.isJsonObject() && profileId.equals(optionalString(
                    element.getAsJsonObject(), "profile_id"))) {
                active = element.getAsJsonObject();
                break;
            }
        }
        if(active == null)
            throw failure("active compatibility profile is missing");
        JsonArray packages = requiredArray(active, "package_names");
        boolean found = false;
        for(JsonElement element : packages)
            if(element.isJsonPrimitive() && element.getAsJsonPrimitive().isString()
                    && targetPackage.equals(element.getAsString()))
                found = true;
        if(!found)
            throw failure("active profile is not bound to the target package");
    }

    private static String verifySectionHash(JsonObject hashes, String name,
                                            JsonElement section) {
        String expected = requiredSha256(hashes, name);
        String actual = sha256(canonicalBytes(section));
        if(!expected.equals(actual))
            throw failure(name + " content hash does not match");
        return expected;
    }

    private static String requiredSha256(JsonObject source, String key) {
        String value = requiredString(source, key, 64, 64).toUpperCase(Locale.ROOT);
        if(!value.matches("[0-9A-F]{64}"))
            throw failure(key + " is not a SHA-256 value");
        return value;
    }

    private static String strictUtf8(byte[] bytes) {
        try {
            CharBuffer decoded = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes));
            return decoded.toString();
        } catch(CharacterCodingException error) {
            throw failure("configuration is not valid UTF-8", error);
        }
    }

    static JsonObject parseObject(String json, String name) {
        try {
            validateStrictJson(json);
            JsonElement parsed = JsonParser.parseString(json);
            if(!parsed.isJsonObject())
                throw failure(name + " root must be an object");
            return parsed.getAsJsonObject();
        } catch(IllegalArgumentException error) {
            throw error;
        } catch(RuntimeException error) {
            throw failure(name + " is not valid JSON", error);
        }
    }

    private static void validateStrictJson(String json) {
        try(JsonReader reader = new JsonReader(new StringReader(json))) {
            reader.setStrictness(Strictness.STRICT);
            consumeValue(reader, 0);
            if(reader.peek() != JsonToken.END_DOCUMENT)
                throw failure("configuration has trailing JSON content");
        } catch(IOException error) {
            throw failure("configuration is not valid JSON", error);
        }
    }

    private static void consumeValue(JsonReader reader, int depth) throws IOException {
        requireJsonDepth(depth);
        JsonToken token = reader.peek();
        switch(token) {
            case BEGIN_OBJECT:
                reader.beginObject();
                Set<String> keys = new HashSet<>();
                while(reader.hasNext()) {
                    String key = reader.nextName();
                    if(!keys.add(key))
                        throw failure("duplicate JSON key: " + key);
                    consumeValue(reader, depth + 1);
                }
                reader.endObject();
                break;
            case BEGIN_ARRAY:
                reader.beginArray();
                while(reader.hasNext()) consumeValue(reader, depth + 1);
                reader.endArray();
                break;
            case STRING:
                reader.nextString();
                break;
            case NUMBER:
                String lexical = reader.nextString();
                if(!JSON_NUMBER.matcher(lexical).matches()
                        || !lexical.equals(canonicalNumber(lexical)))
                    throw failure("configuration contains a non-canonical number");
                break;
            case BOOLEAN:
                reader.nextBoolean();
                break;
            case NULL:
                reader.nextNull();
                break;
            default:
                throw failure("configuration contains invalid JSON");
        }
    }

    private static void requireJsonDepth(int depth) {
        if(depth > MAX_JSON_DEPTH)
            throw failure("configuration JSON nesting exceeds " + MAX_JSON_DEPTH);
    }

    private static void requireBounded(byte[] bytes, int maximum, String name) {
        if(bytes == null || bytes.length == 0 || bytes.length > maximum)
            throw failure(name + " size is invalid");
    }

    private static long parseInstant(String value, String name) {
        try {
            return Instant.parse(value).toEpochMilli();
        } catch(DateTimeParseException | ArithmeticException error) {
            throw failure(name + " is invalid", error);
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

    private static JsonObject requiredObject(JsonObject source, String key) {
        JsonElement value = source.get(key);
        if(value == null || !value.isJsonObject())
            throw failure(key + " must be an object");
        return value.getAsJsonObject();
    }

    private static void requireExactKeys(JsonObject source, Set<String> expected,
                                         String name) {
        if(!source.keySet().equals(expected))
            throw failure(name + " fields do not match schema");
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

    private static String optionalString(JsonObject source, String key) {
        JsonElement value = source.get(key);
        return value != null && value.isJsonPrimitive()
                && value.getAsJsonPrimitive().isString()
                ? value.getAsString() : null;
    }

    private static int requiredInt(JsonObject source, String key, int minimum,
                                   int maximum) {
        return (int)requiredLong(source, key, minimum, maximum);
    }

    private static long requiredLong(JsonObject source, String key, long minimum,
                                     long maximum) {
        JsonElement value = source.get(key);
        if(value == null || !value.isJsonPrimitive()
                || !value.getAsJsonPrimitive().isNumber()) {
            throw failure(key + " must be an integer");
        }
        String text = value.getAsString();
        if(!text.matches("-?(?:0|[1-9][0-9]*)"))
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

    private static IllegalArgumentException failure(String message, Throwable cause) {
        return new IllegalArgumentException(message, cause);
    }
}
