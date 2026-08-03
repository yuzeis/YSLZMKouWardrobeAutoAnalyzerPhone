/*
 * This file is part of PCAPdroid.
 *
 * PCAPdroid is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * PCAPdroid is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with PCAPdroid.  If not, see <http://www.gnu.org/licenses/>.
 *
 * Copyright 2026 - YKAPhone contributors
 */

package com.emanuelef.remote_capture.yka.export;

import com.emanuelef.remote_capture.yka.config.YkaC1Dictionary;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonNull;
import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import com.google.gson.JsonParser;
import com.google.gson.JsonPrimitive;
import com.google.gson.Strictness;
import com.google.gson.stream.JsonReader;
import com.google.gson.stream.JsonToken;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.StringReader;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.Locale;
import java.util.Map;
import java.util.zip.CRC32;
import java.util.zip.DataFormatException;
import java.util.zip.Deflater;
import java.util.zip.Inflater;

/**
 * JVM implementation of the YKA J1/T1/T2 textual transports.
 *
 * <p>The wire payload itself is opaque here. Compact C1 encoding belongs to the protocol layer;
 * this class only transports already-produced C1 bytes without changing them.</p>
 */
public final class YkaExportCodec {
    public static final int MAX_WIRE_BYTES = 16 * 1024 * 1024;
    public static final int MAX_JSON_BYTES = 16 * 1024 * 1024;
    public static final int MAX_BASE64_CHARACTERS = 4 * ((MAX_WIRE_BYTES + 2) / 3);
    public static final int MAX_BASE4096_CHARACTERS =
            (int) ((((long) MAX_WIRE_BYTES + 1) * 8 + 11) / 12);
    public static final int MAX_J1_CHARACTERS = 2 * MAX_JSON_BYTES + 64;

    public static final int BASE4096_START = 0x4E00;
    public static final int BASE4096_END = 0x5DFF;
    public static final String BASE45_ALPHABET =
            "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";

    private static final String BASE64_ALPHABET =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    private static final int MAX_DEFLATE_BYTES = MAX_JSON_BYTES + 64 * 1024;
    private static final int[] BASE45_INDEX = new int[128];

    static {
        Arrays.fill(BASE45_INDEX, -1);
        for (int index = 0; index < BASE45_ALPHABET.length(); index++) {
            BASE45_INDEX[BASE45_ALPHABET.charAt(index)] = index;
        }
    }

    private YkaExportCodec() {
    }

    /** Encode bytes as canonical padded RFC 4648 Base64 (T1). */
    public static String encodeBase64(byte[] data) {
        byte[] raw = requireBytes(data);
        requireWireLength(raw.length);
        int encodedLength = 4 * ((raw.length + 2) / 3);
        StringBuilder output = new StringBuilder(encodedLength);
        for (int offset = 0; offset < raw.length; offset += 3) {
            int remaining = raw.length - offset;
            int value = (raw[offset] & 0xFF) << 16;
            if (remaining > 1) {
                value |= (raw[offset + 1] & 0xFF) << 8;
            }
            if (remaining > 2) {
                value |= raw[offset + 2] & 0xFF;
            }
            output.append(BASE64_ALPHABET.charAt((value >>> 18) & 0x3F));
            output.append(BASE64_ALPHABET.charAt((value >>> 12) & 0x3F));
            output.append(remaining > 1
                    ? BASE64_ALPHABET.charAt((value >>> 6) & 0x3F) : '=');
            output.append(remaining > 2 ? BASE64_ALPHABET.charAt(value & 0x3F) : '=');
        }
        return output.toString();
    }

    /** Decode strict, padded, canonical RFC 4648 Base64 (T1). */
    public static byte[] decodeBase64(String text) {
        if (text == null || text.length() > MAX_BASE64_CHARACTERS || (text.length() & 3) != 0) {
            throw error("C1 Base64 format is invalid");
        }

        int padding = 0;
        if (!text.isEmpty() && text.charAt(text.length() - 1) == '=') {
            padding++;
            if (text.length() >= 2 && text.charAt(text.length() - 2) == '=') {
                padding++;
            }
        }
        if (padding > 2 || (padding != 0 && text.length() < 4)) {
            throw error("C1 Base64 format is invalid");
        }

        int bodyLength = text.length() - padding;
        for (int index = 0; index < text.length(); index++) {
            char character = text.charAt(index);
            if (index >= bodyLength) {
                if (character != '=') {
                    throw error("C1 Base64 format is invalid");
                }
            } else if (!isBase64Character(character)) {
                throw error("C1 Base64 format is invalid");
            }
        }

        long decodedLength = ((long) text.length() / 4) * 3 - padding;
        if (decodedLength > MAX_WIRE_BYTES) {
            throw error("C1 wire exceeds the safety limit");
        }

        byte[] decoded = new byte[(int) decodedLength];
        int outputOffset = 0;
        for (int offset = 0; offset < text.length(); offset += 4) {
            int first = base64Value(text.charAt(offset));
            int second = base64Value(text.charAt(offset + 1));
            int third = text.charAt(offset + 2) == '=' ? 0 : base64Value(text.charAt(offset + 2));
            int fourth = text.charAt(offset + 3) == '=' ? 0 : base64Value(text.charAt(offset + 3));
            int value = (first << 18) | (second << 12) | (third << 6) | fourth;
            if (outputOffset < decoded.length) {
                decoded[outputOffset++] = (byte) (value >>> 16);
            }
            if (outputOffset < decoded.length) {
                decoded[outputOffset++] = (byte) (value >>> 8);
            }
            if (outputOffset < decoded.length) {
                decoded[outputOffset++] = (byte) value;
            }
        }
        requireWireLength(decoded.length);
        if (!encodeBase64(decoded).equals(text)) {
            throw error("C1 Base64 is not canonical");
        }
        return decoded;
    }

    /** Encode wire bytes with Base4096-Han-v1 and its 0x80 sentinel (T2). */
    public static String encodeBase4096(byte[] data) {
        byte[] source = requireBytes(data);
        requireWireLength(source.length);

        long characterCount = (((long) source.length + 1) * 8 + 11) / 12;
        StringBuilder output = new StringBuilder((int) characterCount);
        long bitBuffer = 0;
        int bitCount = 0;

        for (int index = 0; index <= source.length; index++) {
            int value = index == source.length ? 0x80 : source[index] & 0xFF;
            bitBuffer = (bitBuffer << 8) | value;
            bitCount += 8;
            while (bitCount >= 12) {
                bitCount -= 12;
                int symbol = (int) ((bitBuffer >>> bitCount) & 0xFFF);
                output.append((char) (BASE4096_START + symbol));
                bitBuffer = keepLowBits(bitBuffer, bitCount);
            }
        }
        if (bitCount != 0) {
            int symbol = (int) ((bitBuffer << (12 - bitCount)) & 0xFFF);
            output.append((char) (BASE4096_START + symbol));
        }
        return output.toString();
    }

    /** Decode strict Base4096-Han-v1 and require unique sentinel-based length recovery. */
    public static byte[] decodeBase4096(String text) {
        if (text == null || text.isEmpty() || text.length() > MAX_BASE4096_CHARACTERS) {
            throw error("C1 Base4096 format is invalid");
        }

        long totalBits = (long) text.length() * 12;
        int fullByteCount = (int) (totalBits / 8);
        byte[] packed = new byte[fullByteCount];
        long bitBuffer = 0;
        int bitCount = 0;
        int outputOffset = 0;

        for (int index = 0; index < text.length(); index++) {
            int value = text.charAt(index) - BASE4096_START;
            if (value < 0 || value >= 4096) {
                throw error("C1 Base4096 contains a character outside its alphabet");
            }
            bitBuffer = (bitBuffer << 12) | value;
            bitCount += 12;
            while (bitCount >= 8 && outputOffset < packed.length) {
                bitCount -= 8;
                packed[outputOffset++] = (byte) ((bitBuffer >>> bitCount) & 0xFF);
                bitBuffer = keepLowBits(bitBuffer, bitCount);
            }
        }

        int minimumBytes = Math.max(1, (int) ((totalBits - 4) / 8));
        int maximumBytes = fullByteCount;
        byte[] candidate = null;
        int candidates = 0;
        for (int byteLength = minimumBytes; byteLength <= maximumBytes; byteLength++) {
            int paddingBits = (int) (totalBits - (long) byteLength * 8);
            if (paddingBits < 0 || paddingBits > 11 || byteLength > MAX_WIRE_BYTES + 1) {
                continue;
            }
            if (!tailIsZero(packed, byteLength, bitBuffer, bitCount)) {
                continue;
            }
            if ((packed[byteLength - 1] & 0xFF) != 0x80) {
                continue;
            }

            byte[] wire = Arrays.copyOf(packed, byteLength - 1);
            if (!encodeBase4096(wire).equals(text)) {
                continue;
            }
            candidate = wire;
            candidates++;
        }
        if (candidates != 1) {
            throw error("C1 Base4096 sentinel or recovered length is not unique");
        }
        return candidate;
    }

    /** Encode bytes using the RFC 9285 Base45 alphabet used by J1. */
    public static String base45Encode(byte[] data) {
        byte[] raw = requireBytes(data);
        long encodedLength = ((long) raw.length / 2) * 3 + ((raw.length & 1) == 0 ? 0 : 2);
        if (encodedLength > MAX_J1_CHARACTERS) {
            throw error("Base45 input exceeds the safety limit");
        }

        StringBuilder output = new StringBuilder((int) encodedLength);
        for (int offset = 0; offset < raw.length; offset += 2) {
            if (offset + 1 == raw.length) {
                int value = raw[offset] & 0xFF;
                output.append(BASE45_ALPHABET.charAt(value % 45));
                output.append(BASE45_ALPHABET.charAt(value / 45));
            } else {
                int value = (raw[offset] & 0xFF) * 256 + (raw[offset + 1] & 0xFF);
                output.append(BASE45_ALPHABET.charAt(value % 45));
                output.append(BASE45_ALPHABET.charAt((value / 45) % 45));
                output.append(BASE45_ALPHABET.charAt(value / (45 * 45)));
            }
        }
        return output.toString();
    }

    /** Decode canonical RFC 9285 Base45 text. */
    public static byte[] base45Decode(String text) {
        if (text == null || text.isEmpty() || text.length() > MAX_J1_CHARACTERS
                || text.length() % 3 == 1) {
            throw error("Base45 format is invalid");
        }

        long decodedLength = ((long) text.length() / 3) * 2
                + (text.length() % 3 == 2 ? 1 : 0);
        if (decodedLength > MAX_DEFLATE_BYTES) {
            throw error("Base45 body exceeds the safety limit");
        }
        byte[] output = new byte[(int) decodedLength];
        int inputOffset = 0;
        int outputOffset = 0;
        while (inputOffset < text.length()) {
            int remaining = text.length() - inputOffset;
            int groupLength = remaining == 2 ? 2 : 3;
            int first = base45Value(text.charAt(inputOffset));
            int second = base45Value(text.charAt(inputOffset + 1));
            int value = first + second * 45;
            if (groupLength == 3) {
                value += base45Value(text.charAt(inputOffset + 2)) * 45 * 45;
                if (value > 0xFFFF) {
                    throw error("Base45 three-character group is out of range");
                }
                output[outputOffset++] = (byte) (value >>> 8);
                output[outputOffset++] = (byte) value;
            } else {
                if (value > 0xFF) {
                    throw error("Base45 two-character group is out of range");
                }
                output[outputOffset++] = (byte) value;
            }
            inputOffset += groupLength;
        }
        if (!base45Encode(output).equals(text)) {
            throw error("Base45 is not canonical");
        }
        return output;
    }

    /** Parse and serialize an import array with Python-compatible compact JSON formatting. */
    public static String canonicalizeJsonText(String text) {
        return canonicalizeJsonText(text, true);
    }

    /** Stable cross-platform fingerprint for canonical JSON or transport text. */
    public static String sha256Utf8(String text) {
        if(text == null)
            throw error("SHA-256 input is null");
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(text.getBytes(StandardCharsets.UTF_8));
            StringBuilder output = new StringBuilder(digest.length * 2);
            for(byte value : digest)
                output.append(String.format(Locale.ROOT, "%02X", value & 0xFF));
            return output.toString();
        } catch(NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-256 is unavailable", exception);
        }
    }

    /** Auto-detect a raw JSON, J1, T1 Base64, or T2 Base4096 transport. */
    public static String decodeTransport(String input, YkaCompactCodec.Catalog catalog) {
        if(input == null)
            throw error("import input is empty");
        String text = input.trim();
        if(text.isEmpty())
            throw error("import input is empty");
        if(text.startsWith("J1:"))
            return decodeJ1(text);
        if(text.startsWith("["))
            return canonicalizeJsonText(text, false);
        if(catalog == null)
            throw error("T1/T2 import requires the compact catalog");
        byte[] wire = text.charAt(0) >= BASE4096_START
                ? decodeBase4096(text) : decodeBase64(text);
        return YkaCompactCodec.decode(wire, catalog);
    }

    /**
     * Auto-detect a transport and resolve C1 with its standalone dictionary.
     * Raw JSON and J1 remain available even when no dictionary is supplied.
     */
    public static String decodeTransportWithDictionary(
            String input, YkaC1Dictionary dictionary) {
        if(input == null)
            throw error("import input is empty");
        String text = input.trim();
        if(text.isEmpty())
            throw error("import input is empty");
        if(text.startsWith("J1:"))
            return decodeJ1(text);
        if(text.charAt(0) == '[')
            return canonicalizeJsonText(text, false);
        if(dictionary == null)
            throw error("T1/T2 import requires the standalone C1 dictionary");
        byte[] wire = text.charAt(0) >= BASE4096_START
                ? decodeBase4096(text) : decodeBase64(text);
        return YkaCompactCodec.decode(wire, dictionary);
    }

    /** Parse and serialize an import array, optionally accepting non-canonical source formatting. */
    public static String canonicalizeJsonText(String text, boolean requireCanonical) {
        if (text == null) {
            throw error("Raw JSON must be text");
        }
        if (text.codePointCount(0, text.length()) > MAX_JSON_BYTES) {
            throw error("Raw JSON exceeds the J1 safety limit");
        }
        JsonElement value = parseStrictJson(text);
        String canonical = canonicalJson(value);
        if (requireCanonical && !canonical.equals(text)) {
            throw error("Raw JSON is not in canonical single-line form");
        }
        return canonical;
    }

    /** Serialize a JSON tree. The root must be an array, matching the desktop oracle. */
    public static String canonicalJson(JsonElement value) {
        if (value == null || !value.isJsonArray()) {
            throw error("Raw JSON root must be an array");
        }
        StringBuilder output = new StringBuilder();
        appendCanonicalJson(output, value);
        return output.toString();
    }

    /** Compress canonical import JSON into the textual J1 envelope. */
    public static String encodeJ1(String text) {
        String canonical = canonicalizeJsonText(text);
        byte[] raw = canonical.getBytes(StandardCharsets.UTF_8);
        if (raw.length > MAX_JSON_BYTES) {
            throw error("Raw JSON exceeds the J1 safety limit");
        }
        byte[] compressed = deflateRaw(raw);
        CRC32 checksum = new CRC32();
        checksum.update(raw);
        return "J1:" + raw.length + ":"
                + String.format(Locale.ROOT, "%08X", checksum.getValue()) + ":"
                + base45Encode(compressed);
    }

    /** Serialize a JSON import array and compress it into the textual J1 envelope. */
    public static String encodeJ1(JsonElement value) {
        return encodeJ1(canonicalJson(value));
    }

    /** Decode J1 and return the exact canonical UTF-8 JSON text. */
    public static String decodeJ1(String code) {
        if (code == null) {
            throw error("J1 must be text");
        }
        if (code.length() > MAX_J1_CHARACTERS) {
            throw error("J1 text exceeds the safety limit");
        }

        int firstColon = code.indexOf(':');
        int secondColon = firstColon < 0 ? -1 : code.indexOf(':', firstColon + 1);
        int thirdColon = secondColon < 0 ? -1 : code.indexOf(':', secondColon + 1);
        if (firstColon != 2 || secondColon < 0 || thirdColon < 0
                || !code.startsWith("J1:") || thirdColon + 1 >= code.length()) {
            throw error("J1 format is invalid");
        }

        String lengthText = code.substring(firstColon + 1, secondColon);
        String crcText = code.substring(secondColon + 1, thirdColon);
        if (!isCanonicalDecimal(lengthText) || !isUpperHexCrc(crcText)) {
            throw error("J1 format is invalid");
        }

        final int expectedLength;
        try {
            long parsed = Long.parseLong(lengthText);
            if (parsed > MAX_JSON_BYTES) {
                throw error("J1 declared length exceeds the safety limit");
            }
            expectedLength = (int) parsed;
        } catch (NumberFormatException exception) {
            throw error("J1 format is invalid", exception);
        }

        byte[] compressed = base45Decode(code.substring(thirdColon + 1));
        byte[] raw = inflateRaw(compressed, expectedLength);

        CRC32 checksum = new CRC32();
        checksum.update(raw);
        String actualCrc = String.format(Locale.ROOT, "%08X", checksum.getValue());
        if (!actualCrc.equals(crcText)) {
            throw error("J1 CRC32 validation failed");
        }

        final String text;
        try {
            text = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(raw))
                    .toString();
        } catch (CharacterCodingException exception) {
            throw error("J1 body is not UTF-8", exception);
        }
        canonicalizeJsonText(text);
        if (!encodeJ1(text).equals(code)) {
            throw error("J1 is not canonical");
        }
        return text;
    }

    private static JsonElement parseStrictJson(String text) {
        try (JsonReader reader = new JsonReader(new StringReader(text))) {
            reader.setStrictness(Strictness.STRICT);
            JsonElement value = JsonParser.parseReader(reader);
            if (reader.peek() != JsonToken.END_DOCUMENT) {
                throw error("Raw JSON format is invalid");
            }
            return value;
        } catch (JsonParseException | IOException | IllegalStateException exception) {
            throw error("Raw JSON format is invalid", exception);
        }
    }

    private static void appendCanonicalJson(StringBuilder output, JsonElement value) {
        if (value == null || value instanceof JsonNull || value.isJsonNull()) {
            output.append("null");
        } else if (value.isJsonArray()) {
            JsonArray array = value.getAsJsonArray();
            output.append('[');
            for (int index = 0; index < array.size(); index++) {
                if (index != 0) {
                    output.append(',');
                }
                appendCanonicalJson(output, array.get(index));
            }
            output.append(']');
        } else if (value.isJsonObject()) {
            JsonObject object = value.getAsJsonObject();
            output.append('{');
            boolean first = true;
            for (Map.Entry<String, JsonElement> entry : object.entrySet()) {
                if (!first) {
                    output.append(',');
                }
                first = false;
                appendJsonString(output, entry.getKey());
                output.append(':');
                appendCanonicalJson(output, entry.getValue());
            }
            output.append('}');
        } else {
            JsonPrimitive primitive = value.getAsJsonPrimitive();
            if (primitive.isString()) {
                appendJsonString(output, primitive.getAsString());
            } else if (primitive.isBoolean()) {
                output.append(primitive.getAsBoolean() ? "true" : "false");
            } else if (primitive.isNumber()) {
                output.append(canonicalNumber(primitive.getAsString()));
            } else {
                throw error("Raw JSON contains an unsupported value");
            }
        }
    }

    private static void appendJsonString(StringBuilder output, String value) {
        output.append('"');
        for (int index = 0; index < value.length(); index++) {
            char character = value.charAt(index);
            switch (character) {
                case '"' -> output.append("\\\"");
                case '\\' -> output.append("\\\\");
                case '\b' -> output.append("\\b");
                case '\f' -> output.append("\\f");
                case '\n' -> output.append("\\n");
                case '\r' -> output.append("\\r");
                case '\t' -> output.append("\\t");
                default -> {
                    if (character < 0x20) {
                        output.append(String.format(Locale.ROOT, "\\u%04x", (int) character));
                    } else if (Character.isHighSurrogate(character)) {
                        if (index + 1 >= value.length()
                                || !Character.isLowSurrogate(value.charAt(index + 1))) {
                            throw error("Raw JSON contains an unpaired surrogate");
                        }
                        output.append(character).append(value.charAt(++index));
                    } else if (Character.isLowSurrogate(character)) {
                        throw error("Raw JSON contains an unpaired surrogate");
                    } else {
                        output.append(character);
                    }
                }
            }
        }
        output.append('"');
    }

    private static String canonicalNumber(String lexical) {
        if (lexical.indexOf('.') < 0 && lexical.indexOf('e') < 0 && lexical.indexOf('E') < 0) {
            try {
                return new BigInteger(lexical).toString();
            } catch (NumberFormatException exception) {
                throw error("Raw JSON contains an invalid number", exception);
            }
        }

        final double value;
        try {
            value = Double.parseDouble(lexical);
        } catch (NumberFormatException exception) {
            throw error("Raw JSON contains an invalid number", exception);
        }
        if (Double.isNaN(value) || Double.isInfinite(value)) {
            throw error("Raw JSON contains a non-finite number");
        }
        return pythonStyleDouble(value);
    }

    /* Java and Python use shortest round-trip decimals but choose different display thresholds. */
    private static String pythonStyleDouble(double value) {
        boolean negative = Double.doubleToRawLongBits(value) < 0;
        double magnitude = Math.abs(value);
        if (magnitude == 0) {
            return negative ? "-0.0" : "0.0";
        }

        String javaText = Double.toString(magnitude);
        int exponentMarker = javaText.indexOf('E');
        String mantissa = exponentMarker >= 0 ? javaText.substring(0, exponentMarker) : javaText;
        int exponent;
        if (exponentMarker >= 0) {
            exponent = Integer.parseInt(javaText.substring(exponentMarker + 1));
        } else {
            int decimal = mantissa.indexOf('.');
            int decimalPosition = decimal >= 0 ? decimal : mantissa.length();
            String compact = decimal >= 0
                    ? mantissa.substring(0, decimal) + mantissa.substring(decimal + 1)
                    : mantissa;
            int firstNonZero = 0;
            while (firstNonZero < compact.length() && compact.charAt(firstNonZero) == '0') {
                firstNonZero++;
            }
            exponent = decimalPosition - 1 - firstNonZero;
        }

        String digits = mantissa.replace(".", "");
        int leading = 0;
        while (leading + 1 < digits.length() && digits.charAt(leading) == '0') {
            leading++;
        }
        digits = digits.substring(leading);

        StringBuilder output = new StringBuilder();
        if (negative) {
            output.append('-');
        }
        if (exponent >= -4 && exponent < 16) {
            int decimalPosition = exponent + 1;
            if (decimalPosition <= 0) {
                output.append("0.");
                appendZeros(output, -decimalPosition);
                output.append(digits);
            } else if (decimalPosition < digits.length()) {
                output.append(digits, 0, decimalPosition);
                output.append('.');
                output.append(digits, decimalPosition, digits.length());
            } else {
                output.append(digits);
                appendZeros(output, decimalPosition - digits.length());
                output.append(".0");
            }
            return output.toString();
        }

        int last = digits.length();
        while (last > 1 && digits.charAt(last - 1) == '0') {
            last--;
        }
        output.append(digits.charAt(0));
        if (last > 1) {
            output.append('.').append(digits, 1, last);
        }
        output.append('e').append(exponent >= 0 ? '+' : '-');
        int absoluteExponent = Math.abs(exponent);
        if (absoluteExponent < 10) {
            output.append('0');
        }
        output.append(absoluteExponent);
        return output.toString();
    }

    private static void appendZeros(StringBuilder output, int count) {
        for (int index = 0; index < count; index++) {
            output.append('0');
        }
    }

    private static byte[] deflateRaw(byte[] raw) {
        Deflater deflater = new Deflater(Deflater.BEST_COMPRESSION, true);
        try {
            deflater.setInput(raw);
            deflater.finish();
            ByteArrayOutputStream output = new ByteArrayOutputStream(Math.min(raw.length, 8192));
            byte[] buffer = new byte[8192];
            while (!deflater.finished()) {
                int count = deflater.deflate(buffer);
                if (count == 0) {
                    throw error("J1 DEFLATE encoder did not finish");
                }
                if ((long) output.size() + count > MAX_DEFLATE_BYTES) {
                    throw error("J1 DEFLATE body exceeds the safety limit");
                }
                output.write(buffer, 0, count);
            }
            return output.toByteArray();
        } finally {
            deflater.end();
        }
    }

    private static byte[] inflateRaw(byte[] compressed, int expectedLength) {
        Inflater inflater = new Inflater(true);
        try {
            inflater.setInput(compressed);
            ByteArrayOutputStream output = new ByteArrayOutputStream(Math.min(expectedLength, 8192));
            byte[] buffer = new byte[8192];
            while (!inflater.finished()) {
                final int count;
                try {
                    count = inflater.inflate(buffer);
                } catch (DataFormatException exception) {
                    throw error("J1 DEFLATE body is invalid", exception);
                }
                if ((long) output.size() + count > expectedLength) {
                    throw error("J1 inflated body exceeds its declared length");
                }
                if (count != 0) {
                    output.write(buffer, 0, count);
                    continue;
                }
                if (inflater.finished()) {
                    break;
                }
                if (inflater.needsDictionary()) {
                    throw error("J1 DEFLATE body requires an unsupported dictionary");
                }
                if (inflater.needsInput()) {
                    throw error("J1 DEFLATE body is truncated");
                }
                throw error("J1 DEFLATE decoder made no progress");
            }
            if (inflater.getRemaining() != 0) {
                throw error("J1 DEFLATE body contains trailing data");
            }
            byte[] raw = output.toByteArray();
            if (raw.length != expectedLength) {
                throw error("J1 raw length validation failed");
            }
            return raw;
        } finally {
            inflater.end();
        }
    }

    private static boolean tailIsZero(
            byte[] packed, int byteLength, long residualBits, int residualBitCount) {
        for (int index = byteLength; index < packed.length; index++) {
            if (packed[index] != 0) {
                return false;
            }
        }
        return residualBitCount == 0 || residualBits == 0;
    }

    private static long keepLowBits(long value, int bitCount) {
        return bitCount == 0 ? 0 : value & ((1L << bitCount) - 1);
    }

    private static int base45Value(char character) {
        if (character >= BASE45_INDEX.length || BASE45_INDEX[character] < 0) {
            throw error("Base45 contains a character outside its alphabet");
        }
        return BASE45_INDEX[character];
    }

    private static boolean isCanonicalDecimal(String text) {
        if (text.isEmpty() || (text.length() > 1 && text.charAt(0) == '0')) {
            return false;
        }
        for (int index = 0; index < text.length(); index++) {
            if (text.charAt(index) < '0' || text.charAt(index) > '9') {
                return false;
            }
        }
        return true;
    }

    private static boolean isUpperHexCrc(String text) {
        if (text.length() != 8) {
            return false;
        }
        for (int index = 0; index < text.length(); index++) {
            char character = text.charAt(index);
            if (!((character >= '0' && character <= '9')
                    || (character >= 'A' && character <= 'F'))) {
                return false;
            }
        }
        return true;
    }

    private static boolean isBase64Character(char character) {
        return (character >= 'A' && character <= 'Z')
                || (character >= 'a' && character <= 'z')
                || (character >= '0' && character <= '9')
                || character == '+'
                || character == '/';
    }

    private static int base64Value(char character) {
        if (character >= 'A' && character <= 'Z') {
            return character - 'A';
        }
        if (character >= 'a' && character <= 'z') {
            return character - 'a' + 26;
        }
        if (character >= '0' && character <= '9') {
            return character - '0' + 52;
        }
        if (character == '+') {
            return 62;
        }
        if (character == '/') {
            return 63;
        }
        throw error("C1 Base64 format is invalid");
    }

    private static byte[] requireBytes(byte[] data) {
        if (data == null) {
            throw error("Transport input must be bytes");
        }
        return data;
    }

    private static void requireWireLength(int length) {
        if (length > MAX_WIRE_BYTES) {
            throw error("C1 wire exceeds the safety limit");
        }
    }

    private static YkaTransportException error(String message) {
        return new YkaTransportException(message);
    }

    private static YkaTransportException error(String message, Throwable cause) {
        return new YkaTransportException(message, cause);
    }
}
