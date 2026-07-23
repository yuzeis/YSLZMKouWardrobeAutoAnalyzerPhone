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

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import org.junit.Test;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.Locale;
import java.util.zip.CRC32;
import java.util.zip.Deflater;

public class YkaExportCodecTest {
    @Test
    public void autoDetectsRawAndJ1AndRejectsCorruptTransport() {
        String raw = "[]";
        assertEquals(raw, YkaExportCodec.decodeTransport(raw, null));
        String j1 = YkaExportCodec.encodeJ1(raw);
        assertEquals(raw, YkaExportCodec.decodeTransport(j1, null));
        assertThrows(YkaTransportException.class,
                () -> YkaExportCodec.decodeTransport(j1.substring(0, j1.length() - 1), null));
        assertThrows(YkaTransportException.class,
                () -> YkaExportCodec.decodeTransport("not-a-code", null));
    }

    @Test
    public void sha256FingerprintMatchesDesktopConvention() {
        assertEquals("E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855",
                YkaExportCodec.sha256Utf8(""));
        assertEquals("4F53CDA18C2BAA0C0354BB5F9A3ECBE5ED12AB4D8E11BA873C2F11161202B945",
                YkaExportCodec.sha256Utf8("[]"));
    }

    @Test
    public void goldenVectorsMatchDesktopOracle() throws IOException {
        String vectorJson = new String(
                Files.readAllBytes(findGoldenVectors()), StandardCharsets.UTF_8);
        JsonObject document = JsonParser.parseString(vectorJson)
                .getAsJsonObject();
        JsonArray vectors = document.getAsJsonArray("vectors");
        assertEquals(12, vectors.size());

        for (int index = 0; index < vectors.size(); index++) {
            JsonObject vector = vectors.get(index).getAsJsonObject();
            String id = vector.get("id").getAsString();
            String rawJson = vector.get("raw_json").getAsString();
            String j1 = vector.get("j1").getAsString();
            String t1 = vector.get("t1_base64").getAsString();
            String t2 = vector.get("t2_base4096").getAsString();
            byte[] wire = decodeHex(vector.get("c1_wire_hex").getAsString());

            assertEquals(id, rawJson, YkaExportCodec.decodeJ1(j1));
            assertEquals(id, j1, YkaExportCodec.encodeJ1(rawJson));
            assertArrayEquals(id, wire, YkaExportCodec.decodeBase64(t1));
            assertEquals(id, t1, YkaExportCodec.encodeBase64(wire));
            assertArrayEquals(id, wire, YkaExportCodec.decodeBase4096(t2));
            assertEquals(id, t2, YkaExportCodec.encodeBase4096(wire));
            assertEquals(id, rawJson, YkaExportCodec.canonicalizeJsonText(rawJson));
        }
    }

    @Test
    public void base64IsStrictAndCanonical() {
        byte[] value = new byte[]{0, 1, 2, (byte) 0xFE, (byte) 0xFF};
        assertArrayEquals(value, YkaExportCodec.decodeBase64(YkaExportCodec.encodeBase64(value)));
        assertArrayEquals(new byte[0], YkaExportCodec.decodeBase64(""));

        assertThrows(YkaTransportException.class, () -> YkaExportCodec.decodeBase64("AA"));
        assertThrows(YkaTransportException.class, () -> YkaExportCodec.decodeBase64("AB=="));
        assertThrows(YkaTransportException.class, () -> YkaExportCodec.decodeBase64("AA==\n"));
        assertThrows(YkaTransportException.class, () -> YkaExportCodec.decodeBase64("A==="));
    }

    @Test
    public void base4096UsesUniqueSentinelAndCanonicalPadding() {
        byte[][] values = {
                new byte[0],
                new byte[]{0},
                new byte[]{(byte) 0x80},
                new byte[]{0, 1, 2, 3, (byte) 0xFF}
        };
        for (byte[] value : values) {
            String encoded = YkaExportCodec.encodeBase4096(value);
            assertArrayEquals(value, YkaExportCodec.decodeBase4096(encoded));
        }

        assertThrows(YkaTransportException.class, () -> YkaExportCodec.decodeBase4096(""));
        assertThrows(YkaTransportException.class, () -> YkaExportCodec.decodeBase4096("A"));
        String empty = YkaExportCodec.encodeBase4096(new byte[0]);
        String nonZeroPadding = String.valueOf((char) (empty.charAt(0) + 1));
        assertThrows(YkaTransportException.class,
                () -> YkaExportCodec.decodeBase4096(nonZeroPadding));
        assertThrows(YkaTransportException.class,
                () -> YkaExportCodec.decodeBase4096(empty + (char) YkaExportCodec.BASE4096_START));
    }

    @Test
    public void base45RejectsInvalidAndOutOfRangeGroups() {
        byte[] value = new byte[]{0, 1, 2, 3, 4, (byte) 0xFF};
        assertArrayEquals(value, YkaExportCodec.base45Decode(YkaExportCodec.base45Encode(value)));

        assertThrows(YkaTransportException.class, () -> YkaExportCodec.base45Decode(""));
        assertThrows(YkaTransportException.class, () -> YkaExportCodec.base45Decode("0"));
        assertThrows(YkaTransportException.class, () -> YkaExportCodec.base45Decode("~~"));
        assertThrows(YkaTransportException.class, () -> YkaExportCodec.base45Decode(":::"));
    }

    @Test
    public void canonicalJsonMatchesDesktopFormatting() {
        String separator = String.valueOf((char) 0x2028);
        String canonical = "[[\"中文<>&/" + separator
                + "\",0,-0.0,1.0,1e+20,1e-05,1000000000000000.0,"
                + "true,false,null,{\"b\":2,\"a\":1},\"\\b\\f\\n\\r\\t\\u0001\"]]";
        String nonCanonical = " [ [ \"中文<>&/\\u2028\" , -0, -0.0, 1.000, 1e20, 0.00001, 1e15, "
                + "true, false, null, {\"b\":2,\"a\":1}, \"\\b\\f\\n\\r\\t\\u0001\" ] ] ";
        assertEquals(canonical, YkaExportCodec.canonicalizeJsonText(nonCanonical, false));
        assertThrows(YkaTransportException.class,
                () -> YkaExportCodec.canonicalizeJsonText(nonCanonical));
        assertThrows(YkaTransportException.class,
                () -> YkaExportCodec.canonicalizeJsonText("{\"not\":\"an array\"}"));
        assertThrows(YkaTransportException.class,
                () -> YkaExportCodec.canonicalizeJsonText("[NaN]"));
    }

    @Test
    public void j1RejectsWrongLengthCrcTruncationAndTrailingData() {
        String raw = "[[\"pool\",3,7],[\"背景\",1]]";
        String valid = YkaExportCodec.encodeJ1(raw);
        assertEquals(raw, YkaExportCodec.decodeJ1(valid));

        String[] parts = valid.split(":", 4);
        String wrongCrc = parts[2].equals("00000000") ? "00000001" : "00000000";
        assertThrows(YkaTransportException.class,
                () -> YkaExportCodec.decodeJ1("J1:" + parts[1] + ":" + wrongCrc + ":" + parts[3]));
        assertThrows(YkaTransportException.class,
                () -> YkaExportCodec.decodeJ1("J1:" + (Integer.parseInt(parts[1]) + 1)
                        + ":" + parts[2] + ":" + parts[3]));

        byte[] compressed = YkaExportCodec.base45Decode(parts[3]);
        byte[] withTrailingData = Arrays.copyOf(compressed, compressed.length + 1);
        withTrailingData[withTrailingData.length - 1] = 0x55;
        assertThrows(YkaTransportException.class,
                () -> YkaExportCodec.decodeJ1("J1:" + parts[1] + ":" + parts[2] + ":"
                        + YkaExportCodec.base45Encode(withTrailingData)));

        byte[] truncated = Arrays.copyOf(compressed, compressed.length - 1);
        assertThrows(YkaTransportException.class,
                () -> YkaExportCodec.decodeJ1("J1:" + parts[1] + ":" + parts[2] + ":"
                        + YkaExportCodec.base45Encode(truncated)));

        assertThrows(YkaTransportException.class,
                () -> YkaExportCodec.decodeJ1("J1:" + (YkaExportCodec.MAX_JSON_BYTES + 1)
                        + ":00000000:00"));
    }

    @Test
    public void j1RejectsInvalidUtf8AndNonCanonicalJson() {
        byte[] invalidUtf8 = new byte[]{(byte) 0xFF};
        assertThrows(YkaTransportException.class,
                () -> YkaExportCodec.decodeJ1(buildJ1Envelope(invalidUtf8)));

        byte[] nonCanonical = "[ [1] ]".getBytes(StandardCharsets.UTF_8);
        assertThrows(YkaTransportException.class,
                () -> YkaExportCodec.decodeJ1(buildJ1Envelope(nonCanonical)));
    }

    private static String buildJ1Envelope(byte[] raw) {
        CRC32 crc = new CRC32();
        crc.update(raw);
        return "J1:" + raw.length + ":" + String.format(Locale.ROOT, "%08X", crc.getValue())
                + ":" + YkaExportCodec.base45Encode(deflateRaw(raw));
    }

    private static byte[] deflateRaw(byte[] raw) {
        Deflater deflater = new Deflater(Deflater.BEST_COMPRESSION, true);
        try {
            deflater.setInput(raw);
            deflater.finish();
            ByteArrayOutputStream output = new ByteArrayOutputStream();
            byte[] buffer = new byte[256];
            while (!deflater.finished()) {
                int count = deflater.deflate(buffer);
                output.write(buffer, 0, count);
            }
            return output.toByteArray();
        } finally {
            deflater.end();
        }
    }

    private static Path findGoldenVectors() {
        Path current = Paths.get(System.getProperty("user.dir")).toAbsolutePath().normalize();
        for (int depth = 0; current != null && depth < 8; depth++, current = current.getParent()) {
            Path candidate = current.resolve("conformance").resolve("vectors")
                    .resolve("golden_vectors.json");
            if (Files.isRegularFile(candidate)) {
                return candidate;
            }
        }
        throw new AssertionError("Cannot locate conformance/vectors/golden_vectors.json from user.dir="
                + System.getProperty("user.dir"));
    }

    private static byte[] decodeHex(String text) {
        if ((text.length() & 1) != 0) {
            throw new AssertionError("Odd hexadecimal vector length");
        }
        byte[] output = new byte[text.length() / 2];
        for (int offset = 0; offset < text.length(); offset += 2) {
            int high = Character.digit(text.charAt(offset), 16);
            int low = Character.digit(text.charAt(offset + 1), 16);
            if (high < 0 || low < 0) {
                throw new AssertionError("Invalid hexadecimal vector");
            }
            output[offset / 2] = (byte) ((high << 4) | low);
        }
        return output;
    }
}
