package com.emanuelef.remote_capture.yka.export;

import com.emanuelef.remote_capture.yka.config.YkaC1Dictionary;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.JsonPrimitive;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Public C2 compact-codec entry point and catalog value object. */
public final class YkaCompactCodec {
    public static final long MAX_SAFE_INTEGER = 9_007_199_254_740_991L;
    public static final int MIN_WIDTH = 120;
    public static final int MAX_WIDTH = 1200;
    public static final int MAX_WIRE_BYTES = 16 * 1024 * 1024;
    public static final int FORMAT_VERSION = 1;
    public static final int FORMAT_VERSION_2 = 2;

    private YkaCompactCodec() {
    }

    public static final class Catalog {
        private final JsonObject source;
        final int catalogIdValue;
        final int defaultWidth;
        final int statusCount;
        final int scale;
        final String coordinateRuleVersion;
        final List<OrdinaryPool> ordinary;
        final List<String> backgrounds;
        final int maxN;
        final int alphabetMaxBound;
        final int[] anchorKBuckets;
        final Priors priors;

        private Catalog(JsonObject source, int catalogId, int defaultWidth,
                        int statusCount, int scale, String coordinateRuleVersion,
                        List<OrdinaryPool> ordinary, List<String> backgrounds,
                        int maxN, int alphabetMaxBound, int[] anchorKBuckets,
                        Priors priors) {
            this.source = source;
            this.catalogIdValue = catalogId;
            this.defaultWidth = defaultWidth;
            this.statusCount = statusCount;
            this.scale = scale;
            this.coordinateRuleVersion = coordinateRuleVersion;
            this.ordinary = Collections.unmodifiableList(ordinary);
            this.backgrounds = Collections.unmodifiableList(backgrounds);
            this.maxN = maxN;
            this.alphabetMaxBound = alphabetMaxBound;
            this.anchorKBuckets = anchorKBuckets.clone();
            this.priors = priors;
        }

        /** Decimal catalog id retained for existing Android metadata callers. */
        public String catalogId() {
            return Integer.toString(catalogIdValue);
        }

        public int catalogIdValue() {
            return catalogIdValue;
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

        public int statusCount() {
            return statusCount;
        }

        /** Access pool keys in catalog order, with ordinary pools preceding backgrounds. */
        public String poolKeyAt(int index) {
            int ordinaryCount = ordinary.size();
            return index < ordinaryCount ? ordinary.get(index).key
                    : backgrounds.get(index - ordinaryCount);
        }

        public String contentSha256() {
            return source.get("content_sha256").getAsString();
        }

        int[] statusPrior(String key) {
            return priors.status.get(key);
        }

        int[] modePrior(String key) {
            return priors.mode.get(key);
        }

        int[] kPrior(String key) {
            return priors.k.get(key);
        }

        int[] slotWeight(String key) {
            return priors.slotWeight.get(key);
        }

        int[] drawZeroPrior(int firstMode, int secondMode) {
            return priors.drawZero.get(firstMode + "_" + secondMode);
        }

        int[] overridePrior() {
            return priors.override;
        }

        int[] valueFlagPrior(int bucket) {
            ValuePrior value = priors.value.get(bucket);
            return value == null ? null : value.flag;
        }

        int[] valueSymbolPrior(int bucket, int alphabetSize) {
            ValuePrior value = priors.value.get(bucket);
            if(value == null)
                return null;
            if(value.symbol.length < alphabetSize)
                throw failure("value prior dimension does not match the alphabet");
            return value.symbol.length == alphabetSize
                    ? value.symbol : Arrays.copyOf(value.symbol, alphabetSize);
        }

        int[] alphabetWeight(int count) {
            if(priors.alphabetWeight == null)
                return null;
            if(count < 0 || count > priors.alphabetWeight.length)
                throw failure("alphabet prior dimension does not match the bound");
            return count == priors.alphabetWeight.length
                    ? priors.alphabetWeight : Arrays.copyOf(priors.alphabetWeight, count);
        }

        int[] backgroundWeight(int count) {
            if(priors.backgroundWeight == null)
                return null;
            if(count != priors.backgroundWeight.length)
                throw failure("background prior dimension does not match the catalog");
            return priors.backgroundWeight;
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

    static final class Priors {
        final Map<String, int[]> status = new HashMap<>();
        final Map<String, int[]> mode = new HashMap<>();
        final Map<String, int[]> k = new HashMap<>();
        final Map<String, int[]> slotWeight = new HashMap<>();
        final Map<String, int[]> drawZero = new HashMap<>();
        final Map<Integer, ValuePrior> value = new HashMap<>();
        int[] override;
        int[] alphabetWeight;
        int[] backgroundWeight;
    }

    static final class ValuePrior {
        final int[] flag;
        final int[] symbol;

        ValuePrior(int[] flag, int[] symbol) {
            this.flag = flag;
            this.symbol = symbol;
        }
    }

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
        requireKeys(source, new HashSet<>(Arrays.asList("schema_version",
                "catalog_id", "scale", "default_width", "status_count",
                "coordinate_rule_version", "ordinary", "background",
                "params", "content_sha256")),
                Collections.singleton("priors"), "compact catalog");
        if(requiredInt(source, "schema_version", 0, Integer.MAX_VALUE) != 2)
            throw failure("compact catalog schema is unsupported");
        int catalogId = requiredInt(source, "catalog_id", 1, 0xFFFF);
        int defaultWidth = requiredInt(source, "default_width", MIN_WIDTH, MAX_WIDTH);
        int statusCount = requiredInt(source, "status_count", 2, 64);
        int scale = requiredInt(source, "scale", 1, Integer.MAX_VALUE);
        String coordinateRuleVersion = requiredString(source, "coordinate_rule_version");
        JsonObject params = requiredObject(source, "params");
        requireKeys(params, new HashSet<>(Arrays.asList("anchor_k_buckets",
                "max_n", "alphabet_max_bound")), Collections.emptySet(),
                "compact catalog params");
        JsonArray bucketJson = requiredArray(params, "anchor_k_buckets");
        int[] anchorKBuckets = new int[bucketJson.size()];
        for(int index = 0; index < anchorKBuckets.length; index++) {
            anchorKBuckets[index] = jsonInt(bucketJson.get(index), 0,
                    Integer.MAX_VALUE, "anchor k bucket");
            if(index > 0 && anchorKBuckets[index] <= anchorKBuckets[index - 1])
                throw failure("anchor k buckets are not strictly increasing");
        }
        int maxN = requiredInt(params, "max_n", 2, 65536);
        int alphabetMaxBound = requiredInt(params, "alphabet_max_bound", 1, 65537);

        JsonArray ordinaryJson = requiredArray(source, "ordinary");
        JsonArray backgroundJson = requiredArray(source, "background");
        if(ordinaryJson.size() < 1 || ordinaryJson.size() > 65535
                || backgroundJson.size() > 65535)
            throw failure("compact catalog pool counts are out of range");
        ArrayList<OrdinaryPool> ordinary = new ArrayList<>(ordinaryJson.size());
        ArrayList<String> backgrounds = new ArrayList<>(backgroundJson.size());
        HashSet<String> keys = new HashSet<>();
        for(JsonElement element : ordinaryJson) {
            if(!element.isJsonObject())
                throw failure("ordinary catalog entry must be an object");
            JsonObject pool = element.getAsJsonObject();
            requireKeys(pool, new HashSet<>(Arrays.asList("key", "name", "n",
                    "slots", "source", "center_integer_pairs")),
                    Collections.emptySet(), "ordinary catalog entry");
            String key = requiredString(pool, "key");
            if(!keys.add(key))
                throw failure("compact catalog contains a duplicate key");
            JsonElement poolName = pool.get("name");
            if(poolName == null || !poolName.isJsonPrimitive()
                    || !poolName.getAsJsonPrimitive().isString())
                throw failure("ordinary pool name is invalid: " + key);
            int n = requiredInt(pool, "n", 0, maxN);
            JsonArray slots = requiredArray(pool, "slots");
            if(slots.size() != n)
                throw failure("pool slot count does not match n: " + key);
            for(JsonElement slot : slots)
                validatePair(slot, Integer.MAX_VALUE, "pool slot: " + key);
            JsonArray sourceSize = requiredArray(pool, "source");
            if(sourceSize.size() != 2)
                throw failure("pool source dimensions are invalid: " + key);
            int sourceWidth = jsonInt(sourceSize.get(0), 0,
                    Integer.MAX_VALUE, "pool source width");
            int sourceHeight = jsonInt(sourceSize.get(1), 0,
                    Integer.MAX_VALUE, "pool source height");
            JsonArray centersJson = requiredArray(pool, "center_integer_pairs");
            if(centersJson.size() != n)
                throw failure("pool center count does not match n: " + key);
            ArrayList<int[]> centers = new ArrayList<>(n);
            for(JsonElement centerElement : centersJson) {
                if(!centerElement.isJsonArray()
                        || centerElement.getAsJsonArray().size() != 2)
                    throw failure("pool center is invalid: " + key);
                JsonArray center = centerElement.getAsJsonArray();
                centers.add(new int[]{jsonInt(center.get(0), 0, scale,
                                "pool center x"),
                        jsonInt(center.get(1), 0, scale, "pool center y")});
            }
            ordinary.add(new OrdinaryPool(key, n, sourceWidth, sourceHeight, centers));
        }
        for(JsonElement element : backgroundJson) {
            if(!element.isJsonObject())
                throw failure("background catalog entry must be an object");
            JsonObject background = element.getAsJsonObject();
            requireKeys(background, new HashSet<>(Arrays.asList("key", "name")),
                    Collections.emptySet(), "background catalog entry");
            String key = requiredString(background, "key");
            JsonElement name = background.get("name");
            if(name == null || (!name.isJsonNull()
                    && (!name.isJsonPrimitive()
                    || !name.getAsJsonPrimitive().isString())))
                throw failure("background name is invalid: " + key);
            if(!keys.add(key))
                throw failure("compact catalog contains a duplicate key");
            backgrounds.add(key);
        }

        String expectedHash = requiredString(source, "content_sha256");
        if(!expectedHash.matches("[0-9a-fA-F]{64}"))
            throw failure("compact catalog content_sha256 is invalid");
        JsonObject hashInput = source.deepCopy();
        hashInput.addProperty("content_sha256", "");
        String actualHash = sha256(hashInput.toString().getBytes(StandardCharsets.UTF_8));
        if(!actualHash.equalsIgnoreCase(expectedHash))
            throw failure("compact catalog content_sha256 does not match");

        Priors priors = parsePriors(source.get("priors"), ordinary, backgrounds,
                statusCount, maxN, alphabetMaxBound);
        if(registryJson != null)
            verifyRegistry(registryJson, catalogId, expectedHash);
        return new Catalog(source.deepCopy(), catalogId, defaultWidth, statusCount,
                scale, coordinateRuleVersion, ordinary, backgrounds, maxN,
                alphabetMaxBound, anchorKBuckets, priors);
    }

    /** Encode as format 1. */
    public static byte[] encode(String canonicalJson, Catalog catalog,
                                Integer targetWidth) {
        return YkaC2Codec.encode(canonicalJson, catalog, targetWidth);
    }

    /** Encode as the named wire format, 1 or 2. */
    public static byte[] encode(String canonicalJson, Catalog catalog,
                                Integer targetWidth, int formatVersion) {
        if(formatVersion == FORMAT_VERSION)
            return YkaC2Codec.encode(canonicalJson, catalog, targetWidth);
        if(formatVersion == FORMAT_VERSION_2)
            return YkaC2Format2.encode(canonicalJson, catalog, targetWidth);
        throw failure("C2 format version is unsupported");
    }

    public static String decode(byte[] wire, YkaC1Dictionary dictionary) {
        if(dictionary == null)
            throw failure("C2 dictionary is required");
        return decode(wire, dictionary.catalogForWire(wire));
    }

    /** Decode a format 1 or format 2 wire; the first byte selects the format. */
    public static String decode(byte[] wire, Catalog catalog) {
        if(wire != null && wire.length > 0
                && (wire[0] & 0xFF) == FORMAT_VERSION_2)
            return YkaC2Format2.decode(wire, catalog);
        return YkaC2Codec.decode(wire, catalog);
    }

    public static int wireFormatVersion(byte[] wire) {
        wireCatalogId(wire);
        return wire[0] & 0xFF;
    }

    /** The catalog id in the header of a format 1 or format 2 wire. */
    public static int wireCatalogId(byte[] wire) {
        if(wire != null && wire.length > 0
                && (wire[0] & 0xFF) == FORMAT_VERSION_2)
            return YkaC2Format2.wireCatalogId(wire);
        if(wire == null || wire.length < YkaC2Codec.MIN_WIRE_BYTES
                || wire.length > MAX_WIRE_BYTES)
            throw failure("C2 wire length is invalid");
        if((wire[0] & 0xFF) != FORMAT_VERSION)
            throw failure("C2 format version is unsupported");
        int catalogId = ((wire[1] & 0xFF) << 8) | (wire[2] & 0xFF);
        if(catalogId == 0)
            throw failure("C2 catalog_id is invalid");
        return catalogId;
    }

    /**
     * Projects a full import array onto the immutable catalog domain. Unknown
     * pools remain unreported; every in-domain row is kept and validated.
     */
    public static String projectCanonicalJson(String canonicalJson, Catalog catalog) {
        if(catalog == null)
            throw failure("C2 catalog is required");
        String canonical = YkaExportCodec.canonicalizeJsonText(canonicalJson);
        return projectRows(JsonParser.parseString(canonical).getAsJsonArray(), catalog)
                .canonicalJson();
    }

    /** Project parsed import rows using the catalog's coordinate width. */
    public static Projection projectRows(JsonArray source, Catalog catalog) {
        if(catalog == null)
            throw failure("C2 catalog is required");
        LinkedHashMap<String, JsonArray> rows = new LinkedHashMap<>();
        HashSet<String> domain = new HashSet<>();
        for(OrdinaryPool pool : catalog.ordinary)
            domain.add(pool.key);
        domain.addAll(catalog.backgrounds);
        for(JsonElement element : source) {
            if(!element.isJsonArray() || element.getAsJsonArray().size() < 2
                    || !element.getAsJsonArray().get(0).isJsonPrimitive()
                    || !element.getAsJsonArray().get(0).getAsJsonPrimitive().isString())
                throw failure("import JSON contains an invalid row");
            JsonArray row = element.getAsJsonArray();
            String key = row.get(0).getAsString();
            if(domain.contains(key) && rows.put(key, row.deepCopy()) != null)
                throw failure("import JSON contains a duplicate in-domain pool: " + key);
        }
        JsonArray projected = new JsonArray();
        for(OrdinaryPool pool : catalog.ordinary) {
            JsonArray row = rows.get(pool.key);
            if(row == null)
                throw failure("import JSON is missing an in-domain pool: " + pool.key);
            projected.add(row);
        }
        int backgrounds = 0;
        for(String key : catalog.backgrounds)
            if(rows.containsKey(key))
                backgrounds++;
        if(backgrounds != 0 && backgrounds != catalog.backgrounds.size())
            throw failure("import JSON contains only part of the in-domain backgrounds");
        if(backgrounds != 0)
            for(String key : catalog.backgrounds)
                projected.add(rows.get(key));
        return new Projection(projected, catalog, catalog.defaultWidth);
    }

    public static final class Projection {
        private final JsonArray projected;
        private final Catalog catalog;
        private final int width;
        private final ParsedRows rows;

        private Projection(JsonArray projected, Catalog catalog, int width) {
            this.projected = projected;
            this.catalog = catalog;
            this.width = width;
            this.rows = parseRows(projected, catalog, width);
        }

        /** Encode as format 1. */
        public byte[] encode() {
            return YkaC2Codec.encodeRows(rows, catalog, width);
        }

        /** Encode as the named wire format, 1 or 2. */
        public byte[] encode(int formatVersion) {
            if(formatVersion == FORMAT_VERSION)
                return YkaC2Codec.encodeRows(rows, catalog, width);
            if(formatVersion == FORMAT_VERSION_2)
                return YkaC2Format2.encodeRows(rows, catalog, width);
            throw failure("C2 format version is unsupported");
        }

        public String canonicalJson() {
            return YkaExportCodec.canonicalJson(projected);
        }
    }

    static ParsedRows parseRows(JsonArray rows, Catalog catalog, int width) {
        int ordinaryCount = catalog.ordinary.size();
        int backgroundCount = catalog.backgrounds.size();
        if(rows.size() != ordinaryCount
                && rows.size() != ordinaryCount + backgroundCount)
            throw failure("import JSON must contain every ordinary pool and optional full backgrounds");
        boolean hasBackgrounds = backgroundCount > 0
                && rows.size() == ordinaryCount + backgroundCount;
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
                        Integer.MAX_VALUE, "coordinate is not an integer");
                int y = (int)jsonLong(coordinates.get(offset + 1), Integer.MIN_VALUE,
                        Integer.MAX_VALUE, "coordinate is not an integer");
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
                backgrounds[index] = (int)jsonLong(
                        element.getAsJsonArray().get(1), 0, 1,
                        "background value is invalid: " + key);
            }
        }
        return new ParsedRows(statuses, draws, subsets, backgrounds);
    }

    static List<int[]> slotPoints(OrdinaryPool pool, int width, int scale) {
        if(pool.sourceWidth == 0 && pool.slotCount != 0)
            throw failure("slot coordinates require a positive source width: " + pool.key);
        int markerSize = pool.sourceWidth / 20;
        ArrayList<int[]> points = new ArrayList<>(pool.slotCount);
        HashSet<Long> unique = new HashSet<>();
        for(int[] center : pool.centers) {
            long xNumerator = 2L * center[0] * width - (long)markerSize * scale + scale;
            long x = Math.floorDiv(xNumerator, 2L * scale);
            long yNumerator = 2L * center[1] * pool.sourceHeight * width
                    - (long)markerSize * scale * pool.sourceWidth
                    + (long)scale * pool.sourceWidth;
            long y = Math.floorDiv(yNumerator,
                    2L * scale * pool.sourceWidth);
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

    static YkaTransportException failure(String message) {
        return new YkaTransportException(message);
    }

    static YkaTransportException failure(String message, Throwable cause) {
        return new YkaTransportException(message, cause);
    }

    private static Priors parsePriors(JsonElement element, List<OrdinaryPool> ordinary,
                                     List<String> backgrounds, int statusCount,
                                     int maxN, int alphabetMaxBound) {
        Priors result = new Priors();
        if(element == null)
            return result;
        JsonObject root = requiredObject(element, "priors");
        Set<String> known = new HashSet<>(Arrays.asList("status", "mode", "k",
                "slot_weight", "draw_zero", "override", "value",
                "alphabet_weight", "bg_weight"));
        for(String key : root.keySet())
            if(!known.contains(key))
                throw failure("unknown prior field: " + key);
        parsePoolPrior(root.get("status"), result.status, ordinary, statusCount,
                "status");
        parsePoolPrior(root.get("mode"), result.mode, ordinary, 3, "mode");
        parsePoolPrior(root.get("k"), result.k, ordinary, maxN - 1, "k");
        parsePoolPriorBySize(root.get("slot_weight"), result.slotWeight, ordinary,
                "slot_weight");
        parseContextPrior(root.get("draw_zero"), result.drawZero, 4, "draw_zero");
        if(root.has("override"))
            result.override = vector(root.get("override"), 2, "override");
        if(root.has("alphabet_weight"))
            result.alphabetWeight = vector(root.get("alphabet_weight"),
                    alphabetMaxBound - 1, "alphabet_weight");
        if(root.has("bg_weight"))
            result.backgroundWeight = vector(root.get("bg_weight"),
                    backgrounds.size(), "bg_weight");
        parseValuePriors(root.get("value"), result.value);
        return result;
    }

    private static void parsePoolPrior(JsonElement element, Map<String, int[]> output,
                                       List<OrdinaryPool> ordinary, int dimension,
                                       String name) {
        if(element == null)
            return;
        JsonObject source = requiredObject(element, name);
        Set<String> keys = new HashSet<>();
        for(OrdinaryPool pool : ordinary)
            keys.add(pool.key);
        for(Map.Entry<String, JsonElement> entry : source.entrySet()) {
            if(!keys.contains(entry.getKey()))
                throw failure(name + " prior has an unknown pool key");
            output.put(entry.getKey(), vector(entry.getValue(), dimension, name));
        }
    }

    private static void parsePoolPriorBySize(JsonElement element,
                                             Map<String, int[]> output,
                                             List<OrdinaryPool> ordinary,
                                             String name) {
        if(element == null)
            return;
        JsonObject source = requiredObject(element, name);
        for(Map.Entry<String, JsonElement> entry : source.entrySet()) {
            OrdinaryPool match = null;
            for(OrdinaryPool pool : ordinary)
                if(pool.key.equals(entry.getKey())) {
                    match = pool;
                    break;
                }
            if(match == null)
                throw failure(name + " prior has an unknown pool key");
            output.put(entry.getKey(), vector(entry.getValue(), match.slotCount, name));
        }
    }

    private static void parseContextPrior(JsonElement element, Map<String, int[]> output,
                                          int dimension, String name) {
        if(element == null)
            return;
        JsonObject source = requiredObject(element, name);
        for(Map.Entry<String, JsonElement> entry : source.entrySet()) {
            if("draw_zero".equals(name)
                    && !entry.getKey().matches("[0-3]_[0-3]"))
                throw failure("draw_zero prior context is invalid");
            output.put(entry.getKey(), vector(entry.getValue(), dimension, name));
        }
    }

    private static void parseValuePriors(JsonElement element,
                                         Map<Integer, ValuePrior> output) {
        if(element == null)
            return;
        JsonObject source = requiredObject(element, "value");
        for(Map.Entry<String, JsonElement> entry : source.entrySet()) {
            if(!entry.getKey().matches("[0-9]+"))
                throw failure("value prior bucket is invalid");
            int bucket;
            try {
                bucket = Integer.parseInt(entry.getKey());
            } catch(NumberFormatException error) {
                throw failure("value prior bucket is invalid", error);
            }
            if(bucket < 0)
                throw failure("value prior bucket is invalid");
            JsonObject value = requiredObject(entry.getValue(), "value prior");
            if(value.size() != 2 || !value.has("flag") || !value.has("sym"))
                throw failure("value prior fields are invalid");
            int[] flag = vector(value.get("flag"), 2, "value flag");
            int[] symbol = vector(value.get("sym"), -1, "value symbols");
            output.put(bucket, new ValuePrior(flag, symbol));
        }
    }

    private static int[] vector(JsonElement element, int expectedLength, String name) {
        if(element == null || !element.isJsonArray())
            throw failure(name + " prior is not an array");
        JsonArray array = element.getAsJsonArray();
        if(expectedLength >= 0 && array.size() != expectedLength)
            throw failure(name + " prior has the wrong length");
        if(array.size() == 0 && expectedLength != 0)
            throw failure(name + " prior is empty");
        int[] values = new int[array.size()];
        long total = 0;
        for(int index = 0; index < values.length; index++) {
            values[index] = jsonInt(array.get(index), 1, YkaRangeCoder.LIMIT,
                    name + " prior value");
            total += values[index];
            if(total > YkaRangeCoder.LIMIT)
                throw failure(name + " prior exceeds the RC-1 total");
        }
        return values;
    }

    private static void verifyRegistry(String registryJson, int catalogId,
                                       String expectedHash) {
        JsonElement root;
        try {
            root = JsonParser.parseString(registryJson);
        } catch(RuntimeException error) {
            throw failure("compact registry is not valid JSON", error);
        }
        if(!root.isJsonObject())
            throw failure("compact registry root must be an object");
        JsonObject registry = root.getAsJsonObject();
        requireKeys(registry, new HashSet<>(Arrays.asList("schema_version",
                "catalogs")), Collections.emptySet(), "compact registry");
        if(requiredInt(registry, "schema_version", 2, 2) != 2)
            throw failure("compact registry schema is unsupported");
        JsonElement catalogs = registry.get("catalogs");
        if(catalogs == null || !catalogs.isJsonObject())
            throw failure("compact registry has no catalogs object");
        JsonElement registered = catalogs.getAsJsonObject().get(Integer.toString(catalogId));
        if(registered == null || !registered.isJsonPrimitive()
                || !expectedHash.equalsIgnoreCase(registered.getAsString()))
            throw failure("compact catalog is not registered with the same hash");
    }

    private static JsonObject requiredObject(JsonElement element, String name) {
        if(element == null || !element.isJsonObject())
            throw failure(name + " must be an object");
        return element.getAsJsonObject();
    }

    private static void requireKeys(JsonObject object, Set<String> required,
                                    Set<String> optional, String name) {
        if(!object.keySet().containsAll(required))
            throw failure(name + " is missing required fields");
        HashSet<String> allowed = new HashSet<>(required);
        allowed.addAll(optional);
        if(!allowed.containsAll(object.keySet()))
            throw failure(name + " contains unknown fields");
    }

    private static void validatePair(JsonElement element, int maximum,
                                     String name) {
        if(element == null || !element.isJsonArray()
                || element.getAsJsonArray().size() != 2)
            throw failure(name + " is invalid");
        jsonInt(element.getAsJsonArray().get(0), 0, maximum, name);
        jsonInt(element.getAsJsonArray().get(1), 0, maximum, name);
    }

    private static JsonObject requiredObject(JsonObject source, String key) {
        return requiredObject(source.get(key), key);
    }

    private static JsonArray requiredArray(JsonObject source, String key) {
        JsonElement value = source.get(key);
        if(value == null || !value.isJsonArray())
            throw failure(key + " must be an array");
        return value.getAsJsonArray();
    }

    private static String requiredString(JsonObject source, String key) {
        JsonElement value = source.get(key);
        if(value == null || !value.isJsonPrimitive()
                || !value.getAsJsonPrimitive().isString()
                || value.getAsString().isEmpty())
            throw failure(key + " must be a non-empty string");
        return value.getAsString();
    }

    private static int requiredInt(JsonObject source, String key, int minimum,
                                   int maximum) {
        return jsonInt(source.get(key), minimum, maximum, key);
    }

    private static int jsonInt(JsonElement element, int minimum, int maximum,
                               String name) {
        long value = jsonLong(element, minimum, maximum, name);
        return (int)value;
    }

    private static long jsonLong(JsonElement element, long minimum, long maximum,
                                 String name) {
        if(element == null || !element.isJsonPrimitive())
            throw failure(name + " must be an integer");
        JsonPrimitive primitive = element.getAsJsonPrimitive();
        String text = primitive.toString();
        if(!primitive.isNumber() || !text.matches("-?(0|[1-9][0-9]*)"))
            throw failure(name + " must be an integer");
        try {
            long value = Long.parseLong(text);
            if(value < minimum || value > maximum)
                throw failure(name + " is out of range");
            return value;
        } catch(NumberFormatException error) {
            throw failure(name + " is out of range", error);
        }
    }

    private static boolean isExactString(JsonElement value, String expected) {
        return value != null && value.isJsonPrimitive()
                && value.getAsJsonPrimitive().isString()
                && expected.equals(value.getAsString());
    }

    private static long pointKey(int x, int y) {
        return ((long)x << 32) ^ (y & 0xFFFFFFFFL);
    }

    private static String sha256(byte[] data) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(data);
            StringBuilder output = new StringBuilder(digest.length * 2);
            for(byte value : digest)
                output.append(String.format("%02x", value & 0xFF));
            return output.toString();
        } catch(NoSuchAlgorithmException error) {
            throw new IllegalStateException("SHA-256 is unavailable", error);
        }
    }
}
