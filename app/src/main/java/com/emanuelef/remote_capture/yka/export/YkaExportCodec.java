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

import java.io.IOException;
import java.io.StringReader;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Locale;
import java.util.Map;

/**
 * JVM implementation of the YKA raw JSON and C2 Base64 transports.
 *
 * <p>The wire payload itself is opaque here. Compact C2 encoding belongs to the protocol layer;
 * this class only transports already-produced C2 bytes without changing them.</p>
 */
public final class YkaExportCodec {
    public static final int MAX_WIRE_BYTES = 16 * 1024 * 1024;
    public static final int MAX_JSON_BYTES = 16 * 1024 * 1024;
    public static final int MAX_BASE64_CHARACTERS = 4 * ((MAX_WIRE_BYTES + 2) / 3);
    static final String RAW_JSON_SIZE_ERROR = "Raw JSON exceeds the 16 MiB UTF-8 limit";
    private static final int MAX_JSON_DEPTH = 128;

    private static final String BASE64_ALPHABET =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    private YkaExportCodec() {
    }

    /** Encode bytes as canonical padded RFC 4648 Base64. */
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

    /** Decode strict, padded, canonical RFC 4648 Base64. */
    public static byte[] decodeBase64(String text) {
        if (text == null || text.length() > MAX_BASE64_CHARACTERS || (text.length() & 3) != 0) {
            throw error("C2 Base64 format is invalid");
        }

        int padding = 0;
        if (!text.isEmpty() && text.charAt(text.length() - 1) == '=') {
            padding++;
            if (text.length() >= 2 && text.charAt(text.length() - 2) == '=') {
                padding++;
            }
        }
        if (padding > 2 || (padding != 0 && text.length() < 4)) {
            throw error("C2 Base64 format is invalid");
        }

        int bodyLength = text.length() - padding;
        for (int index = 0; index < text.length(); index++) {
            char character = text.charAt(index);
            if (index >= bodyLength) {
                if (character != '=') {
                    throw error("C2 Base64 format is invalid");
                }
            } else if (!isBase64Character(character)) {
                throw error("C2 Base64 format is invalid");
            }
        }

        long decodedLength = ((long) text.length() / 4) * 3 - padding;
        if (decodedLength > MAX_WIRE_BYTES) {
            throw error("C2 wire exceeds the safety limit");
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
            throw error("C2 Base64 is not canonical");
        }
        return decoded;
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

    /** Decode canonical raw JSON or strict Base64 carrying a C2 wire. */
    public static String decodeTransport(String input, YkaCompactCodec.Catalog catalog) {
        String text = trimTransport(input);
        if(text.startsWith("["))
            return canonicalizeCheckedJson(text, false);
        if(catalog == null)
            throw error("C2 Base64 import requires the compact catalog");
        byte[] wire = decodeBase64(text);
        return YkaCompactCodec.decode(wire, catalog);
    }

    /**
     * Decode a transport and resolve C2 with its standalone dictionary.
     * Raw JSON remains available even when no dictionary is supplied.
     */
    public static String decodeTransportWithDictionary(
            String input, YkaC1Dictionary dictionary) {
        String text = trimTransport(input);
        if(text.charAt(0) == '[')
            return canonicalizeCheckedJson(text, false);
        if(dictionary == null)
            throw error("C2 Base64 import requires the standalone dictionary");
        byte[] wire = decodeBase64(text);
        return YkaCompactCodec.decode(wire, dictionary);
    }

    /** Parse and serialize an import array, optionally accepting non-canonical source formatting. */
    public static String canonicalizeJsonText(String text, boolean requireCanonical) {
        if (text == null) {
            throw error("Raw JSON must be text");
        }
        requireRawJsonSize(text);
        return canonicalizeCheckedJson(text, requireCanonical);
    }

    static boolean isRawJsonInput(String input) {
        // Match String.trim() at the existing transport boundary.
        for(int i = 0; i < input.length(); i++)
            if(input.charAt(i) > ' ')
                return input.charAt(i) == '[';
        return false;
    }

    private static String trimTransport(String input) {
        if(input == null)
            throw error("import input is empty");
        if(isRawJsonInput(input))
            requireRawJsonSize(input);
        String trimmed = input.trim();
        if(trimmed.isEmpty())
            throw error("import input is empty");
        return trimmed;
    }

    static void requireRawJsonSize(String text) {
        if(text.length() <= MAX_JSON_BYTES / 3)
            return;
        if(text.length() > MAX_JSON_BYTES)
            throw error(RAW_JSON_SIZE_ERROR);
        int bytes = 0;
        for(int i = 0; i < text.length();) {
            int point = text.codePointAt(i);
            if(point < 0x80) bytes++;
            else if(point < 0x800) bytes += 2;
            else if(point > 0xffff) bytes += 4;
            else if(Character.isSurrogate((char) point)) bytes++; // UTF-8 encoder replacement
            else bytes += 3;
            if(bytes > MAX_JSON_BYTES)
                throw error(RAW_JSON_SIZE_ERROR);
            i += Character.charCount(point);
        }
    }

    private static String canonicalizeCheckedJson(String text, boolean requireCanonical) {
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
        appendCanonicalJson(output, value, 0);
        return output.toString();
    }

    private static JsonElement parseStrictJson(String text) {
        try (JsonReader reader = new JsonReader(new StringReader(text))) {
            reader.setStrictness(Strictness.STRICT);
            reader.setNestingLimit(MAX_JSON_DEPTH);
            JsonElement value = JsonParser.parseReader(reader);
            if (reader.peek() != JsonToken.END_DOCUMENT) {
                throw error("Raw JSON format is invalid");
            }
            return value;
        } catch (JsonParseException | IOException | IllegalStateException exception) {
            throw error("Raw JSON format is invalid", exception);
        }
    }

    private static void appendCanonicalJson(StringBuilder output, JsonElement value,
                                            int depth) {
        if (depth == MAX_JSON_DEPTH && value != null
                && (value.isJsonArray() || value.isJsonObject())) {
            throw error("Raw JSON nesting exceeds the supported limit");
        }
        if (value == null || value instanceof JsonNull || value.isJsonNull()) {
            output.append("null");
        } else if (value.isJsonArray()) {
            JsonArray array = value.getAsJsonArray();
            output.append('[');
            for (int index = 0; index < array.size(); index++) {
                if (index != 0) {
                    output.append(',');
                }
                appendCanonicalJson(output, array.get(index), depth + 1);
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
                appendCanonicalJson(output, entry.getValue(), depth + 1);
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
                return Long.toString(Long.parseLong(lexical));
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
        int trailing = digits.length();
        while (trailing > leading + 1 && digits.charAt(trailing - 1) == '0') {
            trailing--;
        }
        digits = digits.substring(leading, trailing);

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

        output.append(digits.charAt(0));
        if (digits.length() > 1) {
            output.append('.').append(digits, 1, digits.length());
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
            throw error("C2 Base64 format is invalid");
    }

    private static byte[] requireBytes(byte[] data) {
        if (data == null) {
            throw error("Transport input must be bytes");
        }
        return data;
    }

    private static void requireWireLength(int length) {
        if (length > MAX_WIRE_BYTES) {
            throw error("C2 wire exceeds the safety limit");
        }
    }

    private static YkaTransportException error(String message) {
        return new YkaTransportException(message);
    }

    private static YkaTransportException error(String message, Throwable cause) {
        return new YkaTransportException(message, cause);
    }
}
