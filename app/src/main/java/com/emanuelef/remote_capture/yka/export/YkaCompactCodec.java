/*
 * YKAPhone is free software: you can redistribute it and/or modify it under
 * the terms of the GNU General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or any later version.
 */
package com.emanuelef.remote_capture.yka.export;

import com.emanuelef.remote_capture.yka.config.YkaC1Dictionary;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.JsonPrimitive;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.zip.CRC32;

/** Canonical C1 compact import codec shared with the YKA 1.0 desktop format. */
public final class YkaCompactCodec {
    public static final long MAX_SAFE_INTEGER = 9_007_199_254_740_991L;
    public static final int MIN_WIDTH = 120;
    public static final int MAX_WIDTH = 1200;
    private static final byte[] HEADER_DOMAIN =
            "YSLZM-WIRE-H1".getBytes(StandardCharsets.US_ASCII);

    private YkaCompactCodec() {
    }

    /** Parsed and hash-verified immutable compact catalog. */
    public static final class Catalog {
        private final JsonObject source;
        final String catalogId;
        final int defaultWidth;
        final int statusCount;
        final int scale;
        final List<OrdinaryPool> ordinary;
        final List<String> backgrounds;

        private Catalog(JsonObject source, String catalogId, int defaultWidth, int statusCount,
                        int scale, List<OrdinaryPool> ordinary, List<String> backgrounds) {
            this.source = source;
            this.catalogId = catalogId;
            this.defaultWidth = defaultWidth;
            this.statusCount = statusCount;
            this.scale = scale;
            this.ordinary = Collections.unmodifiableList(ordinary);
            this.backgrounds = Collections.unmodifiableList(backgrounds);
        }

        public String catalogId() {
            return catalogId;
        }

        public int defaultWidth() {
            return defaultWidth;
        }

        public int ordinaryCount() {
            return ordinary.size();
        }

        public int backgroundCount() {
            return backgrounds.size();
        }

        public String contentSha256() {
            return source.get("content_sha256").getAsString();
        }
    }

    static final class OrdinaryPool {
        final String key;
        final int slotCount;
        final int sourceWidth;
        final int sourceHeight;
        final List<int[]> centers;

        OrdinaryPool(String key, int slotCount, int sourceWidth, int sourceHeight,
                     List<int[]> centers) {
            this.key = key;
            this.slotCount = slotCount;
            this.sourceWidth = sourceWidth;
            this.sourceHeight = sourceHeight;
            this.centers = centers;
        }
    }

    static final class ParsedRows {
        final int[] statuses;
        final long[] draws;
        final List<List<Integer>> subsets;
        final int[] backgrounds;

        ParsedRows(int[] statuses, long[] draws, List<List<Integer>> subsets,
                   int[] backgrounds) {
            this.statuses = statuses;
            this.draws = draws;
            this.subsets = subsets;
            this.backgrounds = backgrounds;
        }
    }

    /** Load and verify a catalog and, when supplied, its registry binding. */
    public static Catalog loadCatalog(String catalogJson, String registryJson) {
        JsonElement root;
        try {
            root = JsonParser.parseString(catalogJson);
        } catch(RuntimeException error) {
            throw failure("compact catalog is not valid JSON", error);
        }
        if(!root.isJsonObject())
            throw failure("compact catalog root must be an object");
        JsonObject source = root.getAsJsonObject();
        String catalogId = requiredString(source, "catalog_id");
        if(!catalogId.matches("[0-9]{8}"))
            throw failure("catalog_id must contain exactly eight decimal digits");
        int defaultWidth = requiredInt(source, "default_width", MIN_WIDTH, MAX_WIDTH);
        int statusCount = requiredInt(source, "status_count", 1, Integer.MAX_VALUE);
        int scale = requiredInt(source, "scale", 1, Integer.MAX_VALUE);

        JsonArray ordinaryJson = requiredArray(source, "ordinary");
        JsonArray backgroundJson = requiredArray(source, "background");
        ArrayList<OrdinaryPool> ordinary = new ArrayList<>(ordinaryJson.size());
        ArrayList<String> backgrounds = new ArrayList<>(backgroundJson.size());
        HashSet<String> keys = new HashSet<>();
        for(JsonElement element : ordinaryJson) {
            if(!element.isJsonObject())
                throw failure("ordinary catalog entry must be an object");
            JsonObject pool = element.getAsJsonObject();
            String key = requiredString(pool, "key");
            if(key.isEmpty() || !keys.add(key))
                throw failure("compact catalog contains an invalid or duplicate key");
            int n = requiredInt(pool, "n", 0, Integer.MAX_VALUE);
            JsonArray sourceSize = requiredArray(pool, "source");
            if(sourceSize.size() != 2)
                throw failure("pool source dimensions are invalid: " + key);
            int sourceWidth = arrayInt(sourceSize, 0, n == 0 ? 0 : 1, Integer.MAX_VALUE);
            int sourceHeight = arrayInt(sourceSize, 1, n == 0 ? 0 : 1, Integer.MAX_VALUE);
            JsonArray centersJson = requiredArray(pool, "center_integer_pairs");
            if(centersJson.size() != n)
                throw failure("pool center count does not match n: " + key);
            ArrayList<int[]> centers = new ArrayList<>(n);
            for(JsonElement centerElement : centersJson) {
                if(!centerElement.isJsonArray() || centerElement.getAsJsonArray().size() != 2)
                    throw failure("pool center is invalid: " + key);
                JsonArray center = centerElement.getAsJsonArray();
                centers.add(new int[]{arrayInt(center, 0, 0, scale),
                        arrayInt(center, 1, 0, scale)});
            }
            ordinary.add(new OrdinaryPool(key, n, sourceWidth, sourceHeight, centers));
        }
        for(JsonElement element : backgroundJson) {
            if(!element.isJsonObject())
                throw failure("background catalog entry must be an object");
            String key = requiredString(element.getAsJsonObject(), "key");
            if(key.isEmpty() || !keys.add(key))
                throw failure("compact catalog contains an invalid or duplicate key");
            backgrounds.add(key);
        }

        String expectedHash = requiredString(source, "content_sha256");
        if(!expectedHash.matches("[0-9a-f]{64}"))
            throw failure("compact catalog content_sha256 is invalid");
        JsonObject hashInput = source.deepCopy();
        hashInput.addProperty("content_sha256", "");
        String actualHash = sha256(hashInput.toString().getBytes(StandardCharsets.UTF_8));
        if(!actualHash.equals(expectedHash))
            throw failure("compact catalog content_sha256 does not match");

        if(registryJson != null) {
            JsonElement registryRoot;
            try {
                registryRoot = JsonParser.parseString(registryJson);
            } catch(RuntimeException error) {
                throw failure("compact registry is not valid JSON", error);
            }
            if(!registryRoot.isJsonObject())
                throw failure("compact registry root must be an object");
            JsonElement catalogsElement = registryRoot.getAsJsonObject().get("catalogs");
            if(catalogsElement == null || !catalogsElement.isJsonObject())
                throw failure("compact registry has no catalogs object");
            JsonElement registered = catalogsElement.getAsJsonObject().get(catalogId);
            if(registered == null || !registered.isJsonPrimitive()
                    || !expectedHash.equals(registered.getAsString()))
                throw failure("compact catalog is not registered with the same hash");
        }
        return new Catalog(source.deepCopy(), catalogId, defaultWidth, statusCount, scale,
                ordinary, backgrounds);
    }

    /** Encode using the complete codec set declared by the D2 dictionary. */
    public static byte[] encode(String canonicalJson, Catalog catalog, Integer targetWidth,
                                int codecCount) {
        if(codecCount != 5)
            throw failure("C1 codec capability count is invalid");
        byte[] legacy = encodeLegacy(canonicalJson, catalog, targetWidth);
        byte[] codec4 = YkaCompactCodec4.encode(canonicalJson, catalog, targetWidth);
        return codec4.length < legacy.length ? codec4 : legacy;
    }

    /** Legacy C1-H1 profiles 0..3, retained byte-for-byte for conformance. */
    static byte[] encodeLegacy(String canonicalJson, Catalog catalog, Integer targetWidth) {
        if(catalog == null)
            throw failure("compact catalog is required");
        int width = targetWidth == null ? catalog.defaultWidth : targetWidth;
        if(width < MIN_WIDTH || width > MAX_WIDTH)
            throw failure("detail image width must be between 120 and 1200");
        String canonical = YkaExportCodec.canonicalizeJsonText(canonicalJson);
        JsonArray rows = JsonParser.parseString(canonical).getAsJsonArray();
        ParsedRows parsed = parseRows(rows, catalog, width);
        boolean hasDraws = false;
        for(long draw : parsed.draws)
            hasDraws |= draw != 0;
        boolean hasBackgrounds = parsed.backgrounds != null;
        int codecId = hasDraws ? (hasBackgrounds ? 3 : 2) : (hasBackgrounds ? 1 : 0);

        BitWriter writer = new BitWriter();
        if(width == catalog.defaultWidth) {
            writer.writeLong(0, 1);
        } else {
            writer.writeLong(1, 1);
            writer.writeLong(width - MIN_WIDTH, 11);
        }

        int[] histogram = new int[catalog.statusCount];
        for(int status : parsed.statuses)
            histogram[status]++;
        BigInteger histogramCount = combination(
                catalog.ordinary.size() + catalog.statusCount - 1,
                catalog.statusCount - 1);
        writeTruncated(writer, rankHistogram(histogram, catalog.ordinary.size(),
                catalog.statusCount), histogramCount);
        BigInteger sequenceCount = permutations(histogram);
        writeTruncated(writer, rankSequence(parsed.statuses, histogram), sequenceCount);

        for(int index = 0; index < catalog.ordinary.size(); index++)
            writeSubset(writer, catalog.ordinary.get(index).slotCount, parsed.subsets.get(index));

        if(hasDraws) {
            ArrayList<Integer> nonzero = new ArrayList<>();
            for(int index = 0; index < parsed.draws.length; index++) {
                if(parsed.draws[index] > 0)
                    nonzero.add(index);
            }
            writeTruncated(writer, BigInteger.valueOf(nonzero.size()),
                    BigInteger.valueOf(catalog.ordinary.size() + 1L));
            writeTruncated(writer,
                    rankCombination(catalog.ordinary.size(), nonzero.size(), nonzero),
                    combination(catalog.ordinary.size(), nonzero.size()));
            for(int index : nonzero)
                writeGamma(writer, parsed.draws[index]);
        }
        if(hasBackgrounds) {
            for(int value : parsed.backgrounds)
                writer.writeLong(value, 1);
        }

        byte[] payload = writer.toByteArray();
        byte[] prefix = new byte[5];
        byte[] catalogBytes = catalogIdBytes(catalog.catalogId);
        System.arraycopy(catalogBytes, 0, prefix, 0, 4);
        prefix[4] = (byte)codecId;
        CRC32 checksum = new CRC32();
        checksum.update(HEADER_DOMAIN);
        checksum.update(prefix);
        checksum.update(payload);
        long crc = checksum.getValue();
        byte[] wire = new byte[9 + payload.length];
        System.arraycopy(prefix, 0, wire, 0, 5);
        wire[5] = (byte)(crc >>> 24);
        wire[6] = (byte)(crc >>> 16);
        wire[7] = (byte)(crc >>> 8);
        wire[8] = (byte)crc;
        System.arraycopy(payload, 0, wire, 9, payload.length);
        if(wire.length > YkaExportCodec.MAX_WIRE_BYTES)
            throw failure("C1 wire exceeds the safety limit");
        return wire;
    }

    /** Decode C1 wire and reject all non-canonical encodings. */
    public static String decode(byte[] wire, YkaC1Dictionary dictionary) {
        if(dictionary == null)
            throw failure("C1 dictionary is required");
        return decode(wire, dictionary.catalogForWire(wire));
    }

    /** Decode C1 wire and reject all non-canonical encodings. */
    public static String decode(byte[] wire, Catalog catalog) {
        if(wire == null || wire.length < 9 || wire.length > YkaExportCodec.MAX_WIRE_BYTES)
            throw failure("C1 wire length is invalid");
        String catalogId = decodeCatalogId(Arrays.copyOfRange(wire, 0, 4));
        int codecId = wire[4] & 0xFF;
        if(codecId == YkaCompactCodec4.ID)
            return YkaCompactCodec4.decode(wire, catalog);
        if(codecId < 0 || codecId > 3)
            throw failure("C1 codec_id is unknown");
        if(!catalog.catalogId.equals(catalogId))
            throw failure("C1 catalog_id does not match the local catalog");
        boolean hasDraws = codecId == 2 || codecId == 3;
        boolean hasBackgrounds = codecId == 1 || codecId == 3;
        if(hasBackgrounds && catalog.backgrounds.isEmpty())
            throw failure("C1 declares backgrounds but the catalog has none");
        CRC32 checksum = new CRC32();
        checksum.update(HEADER_DOMAIN);
        checksum.update(wire, 0, 5);
        checksum.update(wire, 9, wire.length - 9);
        long expected = ((long)(wire[5] & 0xFF) << 24)
                | ((long)(wire[6] & 0xFF) << 16)
                | ((long)(wire[7] & 0xFF) << 8)
                | (wire[8] & 0xFFL);
        if(checksum.getValue() != expected)
            throw failure("C1 CRC32 check failed");

        BitReader reader = new BitReader(Arrays.copyOfRange(wire, 9, wire.length));
        int width = catalog.defaultWidth;
        if(reader.readInt(1) != 0) {
            int offset = reader.readInt(11);
            if(offset > MAX_WIDTH - MIN_WIDTH)
                throw failure("C1 width offset is out of range");
            width = MIN_WIDTH + offset;
            if(width == catalog.defaultWidth)
                throw failure("default width must not use the override representation");
        }
        BigInteger histogramCount = combination(
                catalog.ordinary.size() + catalog.statusCount - 1,
                catalog.statusCount - 1);
        int[] histogram = unrankHistogram(catalog.ordinary.size(), catalog.statusCount,
                readTruncated(reader, histogramCount));
        int[] statuses = unrankSequence(histogram,
                readTruncated(reader, permutations(histogram)));
        ArrayList<List<Integer>> subsets = new ArrayList<>(catalog.ordinary.size());
        for(OrdinaryPool pool : catalog.ordinary)
            subsets.add(readSubset(reader, pool.slotCount));
        long[] draws = new long[catalog.ordinary.size()];
        if(hasDraws) {
            int nonzeroCount = intValueExact(readTruncated(reader,
                    BigInteger.valueOf(catalog.ordinary.size() + 1L)));
            List<Integer> nonzero = unrankCombination(catalog.ordinary.size(), nonzeroCount,
                    readTruncated(reader, combination(catalog.ordinary.size(), nonzeroCount)));
            for(int index : nonzero)
                draws[index] = readGamma(reader);
        }
        int[] backgrounds = null;
        if(hasBackgrounds) {
            backgrounds = new int[catalog.backgrounds.size()];
            for(int index = 0; index < backgrounds.length; index++)
                backgrounds[index] = reader.readInt(1);
        }
        reader.requireZeroPadding();

        JsonArray rows = new JsonArray();
        for(int index = 0; index < catalog.ordinary.size(); index++) {
            OrdinaryPool pool = catalog.ordinary.get(index);
            JsonArray row = new JsonArray();
            row.add(pool.key);
            row.add(draws[index]);
            row.add(statuses[index]);
            if(!subsets.get(index).isEmpty()) {
                row.add("");
                JsonArray coordinates = new JsonArray();
                List<int[]> points = slotPoints(pool, width, catalog.scale);
                for(int slot : subsets.get(index)) {
                    coordinates.add(points.get(slot)[0]);
                    coordinates.add(points.get(slot)[1]);
                }
                row.add(coordinates);
            }
            rows.add(row);
        }
        if(backgrounds != null) {
            for(int index = 0; index < backgrounds.length; index++) {
                JsonArray row = new JsonArray();
                row.add(catalog.backgrounds.get(index));
                row.add(backgrounds[index]);
                rows.add(row);
            }
        }
        String canonical = YkaExportCodec.canonicalJson(rows);
        byte[] encoded = encodeLegacy(canonical, catalog, width);
        if(!Arrays.equals(encoded, wire))
            throw failure("C1 wire is not canonical");
        return canonical;
    }

    public static int wireCodecId(byte[] wire) {
        if(wire == null || wire.length < 9)
            throw failure("C1 wire length is invalid");
        return wire[4] & 0xFF;
    }

    static ParsedRows parseRows(JsonArray rows, Catalog catalog, int width) {
        int ordinaryCount = catalog.ordinary.size();
        int backgroundCount = catalog.backgrounds.size();
        if(rows.size() != ordinaryCount && rows.size() != ordinaryCount + backgroundCount)
            throw failure("import JSON must contain every ordinary pool and optional full backgrounds");
        boolean hasBackgrounds = backgroundCount > 0 && rows.size() == ordinaryCount + backgroundCount;
        int[] statuses = new int[ordinaryCount];
        long[] draws = new long[ordinaryCount];
        ArrayList<List<Integer>> subsets = new ArrayList<>(ordinaryCount);
        for(int index = 0; index < ordinaryCount; index++) {
            OrdinaryPool pool = catalog.ordinary.get(index);
            JsonElement element = rows.get(index);
            if(!element.isJsonArray())
                throw failure("ordinary pool row is not an array: " + pool.key);
            JsonArray row = element.getAsJsonArray();
            if((row.size() != 3 && row.size() != 5)
                    || !isExactString(row.get(0), pool.key))
                throw failure("ordinary pool order or shape is invalid: " + pool.key);
            draws[index] = jsonLong(row.get(1), 0, MAX_SAFE_INTEGER,
                    "draw count is invalid: " + pool.key);
            statuses[index] = (int)jsonLong(row.get(2), 0, catalog.statusCount - 1L,
                    "status is invalid: " + pool.key);
            if(row.size() == 3) {
                subsets.add(Collections.emptyList());
                continue;
            }
            if(!isExactString(row.get(3), "") || !row.get(4).isJsonArray()
                    || row.get(4).getAsJsonArray().size() == 0
                    || (row.get(4).getAsJsonArray().size() & 1) != 0)
                throw failure("coordinate shape is invalid: " + pool.key);
            List<int[]> points = slotPoints(pool, width, catalog.scale);
            HashMap<Long, Integer> pointToIndex = new HashMap<>();
            for(int slot = 0; slot < points.size(); slot++)
                pointToIndex.put(pointKey(points.get(slot)[0], points.get(slot)[1]), slot);
            JsonArray coordinates = row.get(4).getAsJsonArray();
            ArrayList<Integer> selected = new ArrayList<>(coordinates.size() / 2);
            for(int offset = 0; offset < coordinates.size(); offset += 2) {
                int x = (int)jsonLong(coordinates.get(offset), Integer.MIN_VALUE,
                        Integer.MAX_VALUE, "coordinate is not an integer: " + pool.key);
                int y = (int)jsonLong(coordinates.get(offset + 1), Integer.MIN_VALUE,
                        Integer.MAX_VALUE, "coordinate is not an integer: " + pool.key);
                Integer slot = pointToIndex.get(pointKey(x, y));
                if(slot == null)
                    throw failure("coordinate is not in the compact catalog: " + pool.key);
                selected.add(slot);
            }
            ArrayList<Integer> sorted = new ArrayList<>(new HashSet<>(selected));
            Collections.sort(sorted);
            if(!selected.equals(sorted))
                throw failure("coordinates are duplicated or out of slot order: " + pool.key);
            subsets.add(selected);
        }
        int[] backgrounds = null;
        if(hasBackgrounds) {
            backgrounds = new int[backgroundCount];
            for(int index = 0; index < backgroundCount; index++) {
                String key = catalog.backgrounds.get(index);
                JsonElement element = rows.get(ordinaryCount + index);
                if(!element.isJsonArray() || element.getAsJsonArray().size() != 2
                        || !isExactString(element.getAsJsonArray().get(0), key))
                    throw failure("background order or shape is invalid: " + key);
                backgrounds[index] = (int)jsonLong(element.getAsJsonArray().get(1), 0, 1,
                        "background value is invalid: " + key);
            }
        }
        return new ParsedRows(statuses, draws, subsets, backgrounds);
    }

    static List<int[]> slotPoints(OrdinaryPool pool, int width, int scale) {
        int markerSize = pool.sourceWidth / 20;
        ArrayList<int[]> points = new ArrayList<>(pool.slotCount);
        HashSet<Long> unique = new HashSet<>();
        for(int[] center : pool.centers) {
            long xNumerator = 2L * center[0] * width - (long)markerSize * scale + scale;
            long x = Math.floorDiv(xNumerator, 2L * scale);
            long yNumerator = 2L * center[1] * pool.sourceHeight * width
                    - (long)markerSize * scale * pool.sourceWidth
                    + (long)scale * pool.sourceWidth;
            long y = Math.floorDiv(yNumerator, 2L * scale * pool.sourceWidth);
            if(x < Integer.MIN_VALUE || x > Integer.MAX_VALUE
                    || y < Integer.MIN_VALUE || y > Integer.MAX_VALUE)
                throw failure("slot coordinate exceeds integer range: " + pool.key);
            int[] point = {(int)x, (int)y};
            if(!unique.add(pointKey(point[0], point[1])))
                throw failure("slot coordinates are not unique: " + pool.key);
            points.add(point);
        }
        return points;
    }

    private static long pointKey(int x, int y) {
        return ((long)x << 32) ^ (y & 0xFFFFFFFFL);
    }

    static BigInteger rankHistogram(int[] counts, int poolCount, int statusCount) {
        if(counts.length != statusCount || Arrays.stream(counts).sum() != poolCount)
            throw failure("status histogram is invalid");
        BigInteger rank = BigInteger.ZERO;
        int remaining = poolCount;
        for(int status = 0; status < statusCount - 1; status++) {
            if(counts[status] < 0)
                throw failure("status histogram is invalid");
            for(int value = 0; value < counts[status]; value++)
                rank = rank.add(combination(remaining - value + statusCount - status - 2,
                        statusCount - status - 2));
            remaining -= counts[status];
        }
        return rank;
    }

    static int[] unrankHistogram(int poolCount, int statusCount, BigInteger rank) {
        BigInteger total = combination(poolCount + statusCount - 1, statusCount - 1);
        requireRank(rank, total, "status histogram rank");
        int[] counts = new int[statusCount];
        int remaining = poolCount;
        for(int status = 0; status < statusCount - 1; status++) {
            boolean found = false;
            for(int value = 0; value <= remaining; value++) {
                BigInteger block = combination(remaining - value + statusCount - status - 2,
                        statusCount - status - 2);
                if(rank.compareTo(block) < 0) {
                    counts[status] = value;
                    remaining -= value;
                    found = true;
                    break;
                }
                rank = rank.subtract(block);
            }
            if(!found)
                throw failure("status histogram cannot be restored");
        }
        counts[statusCount - 1] = remaining;
        if(rank.signum() != 0)
            throw failure("status histogram rank has a remainder");
        return counts;
    }

    static BigInteger permutations(int[] counts) {
        int total = Arrays.stream(counts).sum();
        BigInteger value = factorial(total);
        for(int count : counts)
            value = value.divide(factorial(count));
        return value;
    }

    static BigInteger rankSequence(int[] statuses, int[] counts) {
        int[] remaining = counts.clone();
        BigInteger rank = BigInteger.ZERO;
        for(int status : statuses) {
            if(status < 0 || status >= remaining.length || remaining[status] <= 0)
                throw failure("status sequence does not match its histogram");
            for(int candidate = 0; candidate < status; candidate++) {
                if(remaining[candidate] > 0) {
                    remaining[candidate]--;
                    rank = rank.add(permutations(remaining));
                    remaining[candidate]++;
                }
            }
            remaining[status]--;
        }
        if(Arrays.stream(remaining).anyMatch(value -> value != 0))
            throw failure("status sequence did not consume its histogram");
        return rank;
    }

    static int[] unrankSequence(int[] counts, BigInteger rank) {
        requireRank(rank, permutations(counts), "status sequence rank");
        int[] remaining = counts.clone();
        int[] statuses = new int[Arrays.stream(counts).sum()];
        for(int position = 0; position < statuses.length; position++) {
            boolean found = false;
            for(int candidate = 0; candidate < remaining.length; candidate++) {
                if(remaining[candidate] == 0)
                    continue;
                remaining[candidate]--;
                BigInteger block = permutations(remaining);
                if(rank.compareTo(block) < 0) {
                    statuses[position] = candidate;
                    found = true;
                    break;
                }
                rank = rank.subtract(block);
                remaining[candidate]++;
            }
            if(!found)
                throw failure("status sequence cannot be restored");
        }
        if(rank.signum() != 0 || Arrays.stream(remaining).anyMatch(value -> value != 0))
            throw failure("status sequence was not fully consumed");
        return statuses;
    }

    static BigInteger rankCombination(int n, int k, List<Integer> selected) {
        if(k < 0 || k > n || selected.size() != k)
            throw failure("combination indexes are invalid");
        ArrayList<Integer> sorted = new ArrayList<>(new HashSet<>(selected));
        Collections.sort(sorted);
        if(!selected.equals(sorted))
            throw failure("combination indexes are invalid");
        BigInteger rank = BigInteger.ZERO;
        int previous = -1;
        for(int position = 0; position < selected.size(); position++) {
            int current = selected.get(position);
            if(current < 0 || current >= n)
                throw failure("combination index is out of range");
            for(int candidate = previous + 1; candidate < current; candidate++)
                rank = rank.add(combination(n - candidate - 1, k - position - 1));
            previous = current;
        }
        return rank;
    }

    static List<Integer> unrankCombination(int n, int k, BigInteger rank) {
        BigInteger count = k >= 0 && k <= n ? combination(n, k) : BigInteger.ZERO;
        requireRank(rank, count, "combination rank");
        ArrayList<Integer> selected = new ArrayList<>(k);
        int previous = -1;
        for(int position = 0; position < k; position++) {
            boolean found = false;
            for(int candidate = previous + 1; candidate < n; candidate++) {
                BigInteger block = combination(n - candidate - 1, k - position - 1);
                if(rank.compareTo(block) < 0) {
                    selected.add(candidate);
                    previous = candidate;
                    found = true;
                    break;
                }
                rank = rank.subtract(block);
            }
            if(!found)
                throw failure("combination rank cannot be restored");
        }
        if(rank.signum() != 0)
            throw failure("combination rank has a remainder");
        return selected;
    }

    private static void writeSubset(BitWriter writer, int n, List<Integer> selected) {
        int k = selected.size();
        rankCombination(n, k, selected);
        if(n <= 0) {
            if(k != 0)
                throw failure("pool without slots cannot contain coordinates");
            return;
        }
        if(k == 0) {
            writer.writeLong(0, 2);
            return;
        }
        if(k == n) {
            writer.writeLong(1, 2);
            return;
        }
        writer.writeLong(1, 1);
        BigInteger combinationRank = rankCombination(n, k, selected);
        BigInteger combinationCount = combination(n, k);
        int combinationLength = truncatedLength(BigInteger.valueOf(k - 1L),
                BigInteger.valueOf(n - 1L)) + truncatedLength(combinationRank, combinationCount);
        if(combinationLength <= n) {
            writer.writeLong(0, 1);
            writeTruncated(writer, BigInteger.valueOf(k - 1L), BigInteger.valueOf(n - 1L));
            writeTruncated(writer, combinationRank, combinationCount);
        } else {
            writer.writeLong(1, 1);
            BigInteger bitmap = BigInteger.ZERO;
            for(int index : selected)
                bitmap = bitmap.setBit(n - index - 1);
            writer.write(bitmap, n);
        }
    }

    private static List<Integer> readSubset(BitReader reader, int n) {
        if(n <= 0)
            return Collections.emptyList();
        int first = reader.readInt(1);
        if(first == 0)
            return reader.readInt(1) == 0 ? Collections.emptyList() : range(n);
        int representation = reader.readInt(1);
        if(representation == 0) {
            int k = intValueExact(readTruncated(reader,
                    BigInteger.valueOf(n - 1L))) + 1;
            BigInteger rank = readTruncated(reader, combination(n, k));
            return unrankCombination(n, k, rank);
        }
        BigInteger bitmap = reader.read(n);
        ArrayList<Integer> selected = new ArrayList<>();
        for(int index = 0; index < n; index++) {
            if(bitmap.testBit(n - index - 1))
                selected.add(index);
        }
        if(selected.isEmpty() || selected.size() == n)
            throw failure("raw subset bitmap cannot encode NONE or ALL");
        return selected;
    }

    static void writeGamma(BitWriter writer, long value) {
        if(value < 1 || value > MAX_SAFE_INTEGER)
            throw failure("draw count exceeds the JavaScript safe integer range");
        int suffixWidth = 63 - Long.numberOfLeadingZeros(value);
        writer.writeLong(0, suffixWidth);
        writer.write(BigInteger.valueOf(value), suffixWidth + 1);
    }

    static long readGamma(BitReader reader) {
        int zeroCount = 0;
        while(reader.readInt(1) == 0) {
            zeroCount++;
            if(zeroCount > 52)
                throw failure("draw count gamma encoding exceeds the safe range");
        }
        long suffix = longValueExact(reader.read(zeroCount));
        long value = (1L << zeroCount) | suffix;
        if(value > MAX_SAFE_INTEGER)
            throw failure("draw count exceeds the JavaScript safe integer range");
        return value;
    }

    static void writeTruncated(BitWriter writer, BigInteger value, BigInteger count) {
        requireRank(value, count, "truncated binary value");
        if(BigInteger.ONE.equals(count))
            return;
        int baseWidth = count.bitLength() - 1;
        BigInteger threshold = BigInteger.ONE.shiftLeft(baseWidth + 1).subtract(count);
        if(value.compareTo(threshold) < 0)
            writer.write(value, baseWidth);
        else
            writer.write(value.add(threshold), baseWidth + 1);
    }

    static BigInteger readTruncated(BitReader reader, BigInteger count) {
        if(count.signum() <= 0)
            throw failure("truncated binary range is invalid");
        if(BigInteger.ONE.equals(count))
            return BigInteger.ZERO;
        int baseWidth = count.bitLength() - 1;
        BigInteger threshold = BigInteger.ONE.shiftLeft(baseWidth + 1).subtract(count);
        BigInteger prefix = reader.read(baseWidth);
        if(prefix.compareTo(threshold) < 0)
            return prefix;
        return prefix.shiftLeft(1).or(reader.read(1)).subtract(threshold);
    }

    static int truncatedLength(BigInteger value, BigInteger count) {
        requireRank(value, count, "truncated binary value");
        if(BigInteger.ONE.equals(count))
            return 0;
        int baseWidth = count.bitLength() - 1;
        BigInteger threshold = BigInteger.ONE.shiftLeft(baseWidth + 1).subtract(count);
        return value.compareTo(threshold) < 0 ? baseWidth : baseWidth + 1;
    }

    static BigInteger combination(int n, int k) {
        if(k < 0 || k > n)
            return BigInteger.ZERO;
        int reduced = Math.min(k, n - k);
        BigInteger value = BigInteger.ONE;
        for(int index = 1; index <= reduced; index++)
            value = value.multiply(BigInteger.valueOf(n - reduced + index))
                    .divide(BigInteger.valueOf(index));
        return value;
    }

    private static BigInteger factorial(int value) {
        BigInteger result = BigInteger.ONE;
        for(int index = 2; index <= value; index++)
            result = result.multiply(BigInteger.valueOf(index));
        return result;
    }

    private static void requireRank(BigInteger value, BigInteger count, String label) {
        if(count.signum() <= 0 || value.signum() < 0 || value.compareTo(count) >= 0)
            throw failure(label + " is out of range");
    }

    private static byte[] catalogIdBytes(String catalogId) {
        byte[] output = new byte[4];
        for(int offset = 0; offset < 8; offset += 2)
            output[offset / 2] = (byte)(((catalogId.charAt(offset) - '0') << 4)
                    | (catalogId.charAt(offset + 1) - '0'));
        return output;
    }

    private static String decodeCatalogId(byte[] data) {
        StringBuilder output = new StringBuilder(8);
        for(byte raw : data) {
            int high = (raw >>> 4) & 0xF;
            int low = raw & 0xF;
            if(high > 9 || low > 9)
                throw failure("catalog_id contains an invalid BCD nibble");
            output.append((char)('0' + high)).append((char)('0' + low));
        }
        return output.toString();
    }

    private static List<Integer> range(int count) {
        ArrayList<Integer> values = new ArrayList<>(count);
        for(int index = 0; index < count; index++)
            values.add(index);
        return values;
    }

    private static boolean isExactString(JsonElement value, String expected) {
        return value != null && value.isJsonPrimitive()
                && value.getAsJsonPrimitive().isString()
                && expected.equals(value.getAsString());
    }

    private static long jsonLong(JsonElement value, long minimum, long maximum, String message) {
        if(value == null || !value.isJsonPrimitive())
            throw failure(message);
        JsonPrimitive primitive = value.getAsJsonPrimitive();
        if(!primitive.isNumber() || !primitive.toString().matches("-?(0|[1-9][0-9]*)"))
            throw failure(message);
        try {
            long result = primitive.getAsLong();
            if(result < minimum || result > maximum)
                throw failure(message);
            return result;
        } catch(NumberFormatException error) {
            throw failure(message, error);
        }
    }

    private static String requiredString(JsonObject object, String key) {
        JsonElement value = object.get(key);
        if(value == null || !value.isJsonPrimitive()
                || !value.getAsJsonPrimitive().isString())
            throw failure("compact catalog field is not a string: " + key);
        return value.getAsString();
    }

    private static int requiredInt(JsonObject object, String key, int minimum, int maximum) {
        return (int)jsonLong(object.get(key), minimum, maximum,
                "compact catalog field is not a bounded integer: " + key);
    }

    private static int arrayInt(JsonArray array, int index, int minimum, int maximum) {
        return (int)jsonLong(array.get(index), minimum, maximum,
                "compact catalog array value is not a bounded integer");
    }

    private static JsonArray requiredArray(JsonObject object, String key) {
        JsonElement value = object.get(key);
        if(value == null || !value.isJsonArray())
            throw failure("compact catalog field is not an array: " + key);
        return value.getAsJsonArray();
    }

    private static String sha256(byte[] data) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(data);
            StringBuilder output = new StringBuilder(digest.length * 2);
            for(byte value : digest)
                output.append(String.format(Locale.ROOT, "%02x", value & 0xFF));
            return output.toString();
        } catch(NoSuchAlgorithmException error) {
            throw new IllegalStateException("SHA-256 is unavailable", error);
        }
    }

    static int intValueExact(BigInteger value) {
        int result = value.intValue();
        if(!BigInteger.valueOf(result).equals(value))
            throw new ArithmeticException("BigInteger does not fit in int");
        return result;
    }

    static long longValueExact(BigInteger value) {
        long result = value.longValue();
        if(!BigInteger.valueOf(result).equals(value))
            throw new ArithmeticException("BigInteger does not fit in long");
        return result;
    }

    static YkaTransportException failure(String message) {
        return new YkaTransportException(message);
    }

    private static YkaTransportException failure(String message, Throwable cause) {
        return new YkaTransportException(message, cause);
    }

    static final class BitWriter {
        private final ByteArrayOutputStream output = new ByteArrayOutputStream();
        private int current;
        private int bitCount;

        void writeLong(long value, int width) {
            write(BigInteger.valueOf(value), width);
        }

        void write(BigInteger value, int width) {
            if(width < 0 || value.signum() < 0 || value.bitLength() > width)
                throw failure("bit field is out of range");
            for(int bit = width - 1; bit >= 0; bit--) {
                current = (current << 1) | (value.testBit(bit) ? 1 : 0);
                bitCount++;
                if(bitCount == 8) {
                    output.write(current);
                    current = 0;
                    bitCount = 0;
                }
            }
        }

        byte[] toByteArray() {
            if(bitCount != 0) {
                output.write(current << (8 - bitCount));
                current = 0;
                bitCount = 0;
            }
            return output.toByteArray();
        }
    }

    static final class BitReader {
        private final byte[] data;
        private int position;

        BitReader(byte[] data) {
            this.data = data;
        }

        BigInteger read(int width) {
            if(width < 0 || (long)position + width > (long)data.length * 8)
                throw failure("C1 payload ended early");
            BigInteger value = BigInteger.ZERO;
            for(int index = 0; index < width; index++) {
                int bit = ((data[position / 8] & 0xFF) >>> (7 - (position & 7))) & 1;
                value = value.shiftLeft(1);
                if(bit != 0)
                    value = value.or(BigInteger.ONE);
                position++;
            }
            return value;
        }

        int readInt(int width) {
            return intValueExact(read(width));
        }

        void requireZeroPadding() {
            int remaining = data.length * 8 - position;
            if(remaining >= 8)
                throw failure("C1 payload contains trailing data");
            if(read(remaining).signum() != 0)
                throw failure("C1 payload padding is not zero");
        }
    }
}
