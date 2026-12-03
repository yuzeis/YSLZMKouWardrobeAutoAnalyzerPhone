package com.emanuelef.remote_capture.yka.export;

import com.google.gson.JsonArray;
import com.google.gson.JsonParser;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.CRC32;

/** C2 format 1 payload and seven-byte wire codec. Format 2 is {@link YkaC2Format2}. */
public final class YkaC2Codec {
    public static final int FORMAT_VERSION = 1;
    static final int MIN_WIRE_BYTES = 11;
    public static final int MODE_NONE = 0;
    public static final int MODE_ALL = 1;
    public static final int MODE_MIXED = 2;
    public static final int MODE_NA = 3;
    public static final int ALPHABET_MAX_BOUND = 65537;
    public static final int MAX_GAMMA_PREFIX = 17;

    private static final byte[] HEADER_DOMAIN =
            "YSLZM-WIRE-2".getBytes(StandardCharsets.US_ASCII);

    private YkaC2Codec() {
    }

    public static byte[] encode(String text, YkaCompactCodec.Catalog catalog,
                                Integer requestedWidth) {
        if(catalog == null)
            throw YkaCompactCodec.failure("C2 catalog is required");
        int width = requestedWidth == null ? catalog.defaultWidth : requestedWidth;
        if(width < YkaCompactCodec.MIN_WIDTH || width > YkaCompactCodec.MAX_WIDTH)
            throw YkaCompactCodec.failure("detail image width must be between 120 and 1200");
        String canonical = YkaExportCodec.canonicalizeJsonText(text);
        YkaCompactCodec.ParsedRows rows = YkaCompactCodec.parseRows(
                JsonParser.parseString(canonical).getAsJsonArray(), catalog, width);
        return encodeRows(rows, catalog, width);
    }

    static byte[] encodeRows(YkaCompactCodec.ParsedRows rows,
                             YkaCompactCodec.Catalog catalog, int width) {
        byte[] payload = encodePayload(catalog, width, rows);
        byte[] prefix = {(byte)FORMAT_VERSION, (byte)(catalog.catalogIdValue >>> 8),
                (byte)catalog.catalogIdValue};
        CRC32 checksum = new CRC32();
        checksum.update(HEADER_DOMAIN);
        checksum.update(prefix);
        checksum.update(payload);
        long crc = checksum.getValue();
        byte[] wire = new byte[7 + payload.length];
        System.arraycopy(prefix, 0, wire, 0, prefix.length);
        for(int index = 0; index < 4; index++)
            wire[3 + index] = (byte)(crc >>> (24 - index * 8));
        System.arraycopy(payload, 0, wire, 7, payload.length);
        if(wire.length > YkaCompactCodec.MAX_WIRE_BYTES)
            throw YkaCompactCodec.failure("C2 wire exceeds the safety limit");
        return wire;
    }

    public static String decode(byte[] wire, YkaCompactCodec.Catalog catalog) {
        if(catalog == null)
            throw YkaCompactCodec.failure("C2 catalog is required");
        if(wire == null || wire.length < 7
                || wire.length > YkaCompactCodec.MAX_WIRE_BYTES)
            throw YkaCompactCodec.failure("C2 wire length is invalid");
        if(wire.length < MIN_WIRE_BYTES)
            throw YkaCompactCodec.failure("C2 payload is too short");
        if((wire[0] & 0xFF) != FORMAT_VERSION)
            throw YkaCompactCodec.failure("C2 format version is unsupported");
        int catalogId = ((wire[1] & 0xFF) << 8) | (wire[2] & 0xFF);
        if(catalogId != catalog.catalogIdValue)
            throw YkaCompactCodec.failure("C2 catalog_id does not match the local catalog");
        CRC32 checksum = new CRC32();
        checksum.update(HEADER_DOMAIN);
        checksum.update(wire, 0, 3);
        checksum.update(wire, 7, wire.length - 7);
        long expected = 0;
        for(int index = 0; index < 4; index++)
            expected = (expected << 8) | (wire[3 + index] & 0xFFL);
        if(checksum.getValue() != expected)
            throw YkaCompactCodec.failure("C2 CRC32 check failed");

        DecodedPayload decoded = decodePayload(
                Arrays.copyOfRange(wire, 7, wire.length), catalog);
        String canonical = rowsJson(catalog, decoded);
        if(!Arrays.equals(encode(canonical, catalog, decoded.width), wire))
            throw YkaCompactCodec.failure("C2 wire is not canonical");
        return canonical;
    }

    /** Canonical row JSON of a decoded payload, shared by formats 1 and 2. */
    static String rowsJson(YkaCompactCodec.Catalog catalog, DecodedPayload decoded) {
        JsonArray rows = new JsonArray();
        for(int index = 0; index < catalog.ordinary.size(); index++) {
            YkaCompactCodec.OrdinaryPool pool = catalog.ordinary.get(index);
            JsonArray row = new JsonArray();
            row.add(pool.key);
            row.add(decoded.draws[index]);
            row.add(decoded.statuses[index]);
            if(!decoded.subsets.get(index).isEmpty()) {
                row.add("");
                JsonArray coordinates = new JsonArray();
                List<int[]> points = YkaCompactCodec.slotPoints(pool, decoded.width,
                        catalog.scale);
                for(int slot : decoded.subsets.get(index)) {
                    coordinates.add(points.get(slot)[0]);
                    coordinates.add(points.get(slot)[1]);
                }
                row.add(coordinates);
            }
            rows.add(row);
        }
        if(decoded.backgrounds != null) {
            for(int index = 0; index < decoded.backgrounds.length; index++) {
                JsonArray row = new JsonArray();
                row.add(catalog.backgrounds.get(index));
                row.add(decoded.backgrounds[index]);
                rows.add(row);
            }
        }
        return YkaExportCodec.canonicalJson(rows);
    }

    private static byte[] encodePayload(YkaCompactCodec.Catalog catalog, int width,
                                        YkaCompactCodec.ParsedRows rows) {
        YkaRangeCoder.Encoder coder = new YkaRangeCoder.Encoder();
        int[] modes = slotModes(catalog, rows.subsets);
        encodeWidth(coder, width, catalog.defaultWidth);
        encodeStatuses(coder, catalog, rows.statuses);
        encodeModes(coder, catalog, rows.statuses, modes);
        encodeSlotK(coder, catalog, modes, rows.subsets);
        encodeSubsets(coder, catalog, modes, rows.subsets);
        boolean hasDraws = hasNonzero(rows.draws);
        YkaRangeCoder.encodeUniform(coder, hasDraws ? 1 : 0, 2);
        if(hasDraws)
            encodeDraws(coder, catalog, rows.draws, modes, rows.subsets);
        encodeBackground(coder, catalog, rows.backgrounds);
        return coder.finish();
    }

    static void encodeWidth(YkaRangeCoder.Encoder coder, int width,
                                    int defaultWidth) {
        int override = width == defaultWidth ? 0 : 1;
        YkaRangeCoder.encodeUniform(coder, override, 2);
        if(override != 0) {
            int offset = width - YkaCompactCodec.MIN_WIDTH;
            for(int shift = 10; shift >= 0; shift--)
                YkaRangeCoder.encodeUniform(coder, (offset >>> shift) & 1, 2);
        }
    }

    private static void encodeStatuses(YkaRangeCoder.Encoder coder,
                                       YkaCompactCodec.Catalog catalog,
                                       int[] statuses) {
        Map<Integer, YkaAdaptiveModel> models = new HashMap<>();
        int previous = 0;
        for(int index = 0; index < statuses.length; index++) {
            YkaCompactCodec.OrdinaryPool pool = catalog.ordinary.get(index);
            YkaAdaptiveModel model = models.computeIfAbsent(previous,
                    ignored -> new YkaAdaptiveModel(catalog.statusCount));
            model.encodeSym(coder, prior(catalog.statusPrior(pool.key),
                    catalog.statusCount, false), statuses[index]);
            previous = statuses[index];
        }
    }

    private static void encodeModes(YkaRangeCoder.Encoder coder,
                                    YkaCompactCodec.Catalog catalog,
                                    int[] statuses, int[] modes) {
        Map<Integer, YkaAdaptiveModel> models = new HashMap<>();
        for(int index = 0; index < modes.length; index++) {
            YkaCompactCodec.OrdinaryPool pool = catalog.ordinary.get(index);
            if(pool.slotCount == 0)
                continue;
            int status = statuses[index];
            YkaAdaptiveModel model = models.computeIfAbsent(status,
                    ignored -> new YkaAdaptiveModel(3));
            model.encodeSym(coder, prior(catalog.modePrior(pool.key), 3, false),
                    modes[index]);
        }
    }

    private static void encodeSlotK(YkaRangeCoder.Encoder coder,
                                    YkaCompactCodec.Catalog catalog, int[] modes,
                                    List<List<Integer>> subsets) {
        if(catalog.maxN <= 1)
            return;
        YkaAdaptiveModel model = new YkaAdaptiveModel(catalog.maxN - 1);
        for(int index = 0; index < modes.length; index++) {
            if(modes[index] != MODE_MIXED)
                continue;
            YkaCompactCodec.OrdinaryPool pool = catalog.ordinary.get(index);
            int k = subsets.get(index).size();
            if(pool.slotCount > catalog.maxN || k <= 0 || k >= pool.slotCount)
                throw YkaCompactCodec.failure("slot k is invalid");
            model.encodeSym(coder, prior(catalog.kPrior(pool.key),
                    catalog.maxN - 1, false), k - 1);
        }
    }

    private static void encodeSubsets(YkaRangeCoder.Encoder coder,
                                      YkaCompactCodec.Catalog catalog, int[] modes,
                                      List<List<Integer>> subsets) {
        for(int index = 0; index < modes.length; index++) {
            if(modes[index] == MODE_MIXED) {
                YkaCompactCodec.OrdinaryPool pool = catalog.ordinary.get(index);
                YkaSubsetChain.encodeSubset(coder, pool.slotCount, subsets.get(index),
                        catalog.slotWeight(pool.key));
            }
        }
    }

    private static void encodeDraws(YkaRangeCoder.Encoder coder,
                                    YkaCompactCodec.Catalog catalog, long[] draws,
                                    int[] modes, List<List<Integer>> subsets) {
        int pairCount = draws.length / 2;
        Map<String, YkaAdaptiveModel> models = new HashMap<>();
        for(int pair = 0; pair < pairCount; pair++) {
            int first = pair * 2;
            int state = (draws[first] != 0 ? 2 : 0)
                    | (draws[first + 1] != 0 ? 1 : 0);
            String context = modes[first] + "_" + modes[first + 1];
            YkaAdaptiveModel model = models.computeIfAbsent(context,
                    ignored -> new YkaAdaptiveModel(4));
            model.encodeSym(coder, prior(catalog.drawZeroPrior(modes[first],
                    modes[first + 1]), 4, false), state);
        }
        if((draws.length & 1) != 0)
            YkaRangeCoder.encodeUniform(coder, draws[draws.length - 1] != 0 ? 1 : 0, 2);

        ArrayList<Long> alphabet = new ArrayList<>();
        for(long value : draws) {
            if(value == 0 || alphabet.contains(value))
                continue;
            alphabet.add(value);
        }
        alphabet.sort(Long::compare);
        int nonzero = 0;
        for(long value : draws)
            if(value != 0)
                nonzero++;
        if(alphabet.isEmpty() || nonzero == 0)
            throw YkaCompactCodec.failure("draw_present encodes no draw");
        YkaRangeCoder.encodeUniform(coder, alphabet.size() - 1, nonzero);
        encodeAlphabet(coder, catalog, alphabet);

        HashMap<Long, Integer> alphabetIndex = new HashMap<>();
        for(int index = 0; index < alphabet.size(); index++)
            alphabetIndex.put(alphabet.get(index), index);
        ArrayList<ValueEmission> anchors = new ArrayList<>();
        ArrayList<Integer> eligible = new ArrayList<>();
        for(int pair = 0; pair < pairCount; pair++) {
            int first = pair * 2;
            int state = (draws[first] != 0 ? 2 : 0)
                    | (draws[first + 1] != 0 ? 1 : 0);
            if((state & 2) != 0)
                anchors.add(new ValueEmission(first, draws[first],
                        anchorBucket(subsets.get(first).size(), catalog.anchorKBuckets)));
            else if((state & 1) != 0)
                anchors.add(new ValueEmission(first + 1, draws[first + 1],
                        anchorBucket(subsets.get(first + 1).size(), catalog.anchorKBuckets)));
            if(state == 3)
                eligible.add(pair);
        }
        if((draws.length & 1) != 0 && draws[draws.length - 1] != 0) {
            int last = draws.length - 1;
            anchors.add(new ValueEmission(last, draws[last],
                    anchorBucket(subsets.get(last).size(), catalog.anchorKBuckets)));
        }
        ArrayList<Integer> overrides = new ArrayList<>();
        for(int pair : eligible)
            if(draws[pair * 2] != draws[pair * 2 + 1])
                overrides.add(pair);

        YkaAdaptiveModel overrideModel = new YkaAdaptiveModel(2);
        int[] overridePrior = prior(catalog.overridePrior(), 2, false);
        for(int pair : eligible)
            overrideModel.encodeSym(coder, overridePrior,
                    overrides.contains(pair) ? 1 : 0);

        YkaValueModel values = valueModel(catalog, alphabet.size());
        int remaining = anchors.size() + overrides.size();
        for(ValueEmission emission : anchors) {
            values.encodeValue(coder, emission.bucket,
                    alphabetIndex.get(emission.value), remaining--);
        }
        for(int pair : overrides) {
            int pool = pair * 2 + 1;
            int bucket = anchorBucket(subsets.get(pool).size(), catalog.anchorKBuckets);
            values.encodeValue(coder, bucket, alphabetIndex.get(draws[pool]), remaining--);
        }
    }

    private static void encodeAlphabet(YkaRangeCoder.Encoder coder,
                                       YkaCompactCodec.Catalog catalog,
                                       List<Long> alphabet) {
        long maximum = alphabet.get(alphabet.size() - 1);
        if(maximum > ALPHABET_MAX_BOUND)
            throw YkaCompactCodec.failure("alphabet maximum exceeds the hard bound");
        boolean combinationAvailable = maximum >= 1
                && maximum <= catalog.alphabetMaxBound
                && maximum <= ALPHABET_MAX_BOUND;
        byte[] combination = combinationAvailable
                ? trialAlphabetCombination(catalog, alphabet) : null;
        byte[] delta = trialAlphabetDelta(alphabet);
        boolean useCombination = combination != null
                && combination.length <= delta.length;
        YkaRangeCoder.encodeUniform(coder, useCombination ? 0 : 1, 2);
        if(useCombination)
            encodeAlphabetCombination(coder, catalog, alphabet);
        else
            encodeAlphabetDelta(coder, alphabet);
    }

    private static byte[] trialAlphabetCombination(YkaCompactCodec.Catalog catalog,
                                                   List<Long> alphabet) {
        YkaRangeCoder.Encoder trial = new YkaRangeCoder.Encoder();
        encodeAlphabetCombination(trial, catalog, alphabet);
        return trial.finish();
    }

    private static byte[] trialAlphabetDelta(List<Long> alphabet) {
        YkaRangeCoder.Encoder trial = new YkaRangeCoder.Encoder();
        encodeAlphabetDelta(trial, alphabet);
        return trial.finish();
    }

    private static void encodeAlphabetCombination(YkaRangeCoder.Encoder coder,
                                                  YkaCompactCodec.Catalog catalog,
                                                  List<Long> alphabet) {
        long maximum = alphabet.get(alphabet.size() - 1);
        encodeGamma(coder, maximum);
        ArrayList<Integer> selected = new ArrayList<>(alphabet.size() - 1);
        for(int index = 0; index + 1 < alphabet.size(); index++)
            selected.add((int)(alphabet.get(index) - 1L));
        int n = (int)(maximum - 1L);
        YkaSubsetChain.encodeSubset(coder, n, selected, catalog.alphabetWeight(n));
    }

    private static void encodeAlphabetDelta(YkaRangeCoder.Encoder coder,
                                            List<Long> alphabet) {
        long previous = 0;
        for(long value : alphabet) {
            encodeGamma(coder, value - previous);
            previous = value;
        }
    }

    private static void encodeBackground(YkaRangeCoder.Encoder coder,
                                         YkaCompactCodec.Catalog catalog,
                                         int[] backgrounds) {
        int state;
        if(backgrounds == null)
            state = 0;
        else if(allZero(backgrounds))
            state = 1;
        else if(allOne(backgrounds))
            state = 2;
        else
            state = 3;
        YkaRangeCoder.encodeUniform(coder, state >>> 1, 2);
        YkaRangeCoder.encodeUniform(coder, state & 1, 2);
        if(state != 3)
            return;
        int count = backgrounds.length;
        if(count <= 1)
            throw YkaCompactCodec.failure("mixed background is impossible");
        int selectedCount = 0;
        ArrayList<Integer> selected = new ArrayList<>();
        for(int index = 0; index < count; index++) {
            if(backgrounds[index] != 0) {
                selected.add(index);
                selectedCount++;
            }
        }
        YkaRangeCoder.encodeUniform(coder, selectedCount - 1, count - 1);
        YkaSubsetChain.encodeSubset(coder, count, selected,
                catalog.backgroundWeight(count));
    }

    private static DecodedPayload decodePayload(byte[] payload,
                                                YkaCompactCodec.Catalog catalog) {
        YkaRangeCoder.Decoder coder = new YkaRangeCoder.Decoder(payload);
        int widthOverride = YkaRangeCoder.decodeUniform(coder, 2);
        int width = catalog.defaultWidth;
        if(widthOverride != 0) {
            int offset = 0;
            for(int shift = 10; shift >= 0; shift--)
                offset |= YkaRangeCoder.decodeUniform(coder, 2) << shift;
            width = YkaCompactCodec.MIN_WIDTH + offset;
            if(width > YkaCompactCodec.MAX_WIDTH || width == catalog.defaultWidth)
                throw YkaCompactCodec.failure("C2 width override is invalid");
        }
        int[] statuses = decodeStatuses(coder, catalog);
        int[] modes = decodeModes(coder, catalog, statuses);
        List<List<Integer>> subsets = decodeSubsets(coder, catalog, modes);
        long[] draws = new long[catalog.ordinary.size()];
        if(YkaRangeCoder.decodeUniform(coder, 2) != 0)
            decodeDraws(coder, catalog, modes, subsets, draws);
        int[] backgrounds = decodeBackground(coder, catalog);
        return new DecodedPayload(width, statuses, draws, subsets, backgrounds);
    }

    private static int[] decodeStatuses(YkaRangeCoder.Decoder coder,
                                        YkaCompactCodec.Catalog catalog) {
        int[] output = new int[catalog.ordinary.size()];
        Map<Integer, YkaAdaptiveModel> models = new HashMap<>();
        int previous = 0;
        for(int index = 0; index < output.length; index++) {
            YkaCompactCodec.OrdinaryPool pool = catalog.ordinary.get(index);
            YkaAdaptiveModel model = models.computeIfAbsent(previous,
                    ignored -> new YkaAdaptiveModel(catalog.statusCount));
            previous = model.decodeSym(coder, prior(catalog.statusPrior(pool.key),
                    catalog.statusCount, false));
            output[index] = previous;
        }
        return output;
    }

    private static int[] decodeModes(YkaRangeCoder.Decoder coder,
                                     YkaCompactCodec.Catalog catalog,
                                     int[] statuses) {
        int[] output = new int[catalog.ordinary.size()];
        Map<Integer, YkaAdaptiveModel> models = new HashMap<>();
        for(int index = 0; index < output.length; index++) {
            YkaCompactCodec.OrdinaryPool pool = catalog.ordinary.get(index);
            if(pool.slotCount == 0) {
                output[index] = MODE_NA;
                continue;
            }
            int status = statuses[index];
            YkaAdaptiveModel model = models.computeIfAbsent(status,
                    ignored -> new YkaAdaptiveModel(3));
            output[index] = model.decodeSym(coder,
                    prior(catalog.modePrior(pool.key), 3, false));
            if(output[index] < MODE_NONE || output[index] > MODE_MIXED)
                throw YkaCompactCodec.failure("slot mode is invalid");
            if(output[index] == MODE_MIXED && pool.slotCount <= 1)
                throw YkaCompactCodec.failure("one-slot pool cannot be MIXED");
        }
        return output;
    }

    private static List<List<Integer>> decodeSubsets(YkaRangeCoder.Decoder coder,
                                                      YkaCompactCodec.Catalog catalog,
                                                      int[] modes) {
        ArrayList<List<Integer>> output = new ArrayList<>(modes.length);
        for(int index = 0; index < modes.length; index++) {
            YkaCompactCodec.OrdinaryPool pool = catalog.ordinary.get(index);
            if(modes[index] == MODE_ALL)
                output.add(range(pool.slotCount));
            else if(modes[index] == MODE_MIXED)
                output.add(null);
            else
                output.add(new ArrayList<>());
        }
        if(catalog.maxN <= 1)
            return output;
        YkaAdaptiveModel model = new YkaAdaptiveModel(catalog.maxN - 1);
        int[] mixedK = new int[modes.length];
        for(int index = 0; index < modes.length; index++) {
            if(modes[index] != MODE_MIXED)
                continue;
            YkaCompactCodec.OrdinaryPool pool = catalog.ordinary.get(index);
            if(pool.slotCount > catalog.maxN)
                throw YkaCompactCodec.failure("slot n exceeds catalog max_n");
            int k = model.decodeSym(coder, prior(catalog.kPrior(pool.key),
                    catalog.maxN - 1, false)) + 1;
            if(k <= 0 || k >= pool.slotCount)
                throw YkaCompactCodec.failure("slot k is invalid");
            mixedK[index] = k;
        }
        for(int index = 0; index < modes.length; index++) {
            if(modes[index] != MODE_MIXED)
                continue;
            YkaCompactCodec.OrdinaryPool pool = catalog.ordinary.get(index);
            output.set(index, YkaSubsetChain.decodeSubset(coder, pool.slotCount,
                    mixedK[index], catalog.slotWeight(pool.key)));
        }
        return output;
    }

    private static void decodeDraws(YkaRangeCoder.Decoder coder,
                                    YkaCompactCodec.Catalog catalog, int[] modes,
                                    List<List<Integer>> subsets, long[] draws) {
        int pairCount = draws.length / 2;
        int[] states = new int[pairCount];
        Map<String, YkaAdaptiveModel> models = new HashMap<>();
        for(int pair = 0; pair < pairCount; pair++) {
            int first = pair * 2;
            String context = modes[first] + "_" + modes[first + 1];
            YkaAdaptiveModel model = models.computeIfAbsent(context,
                    ignored -> new YkaAdaptiveModel(4));
            states[pair] = model.decodeSym(coder,
                    prior(catalog.drawZeroPrior(modes[first], modes[first + 1]),
                            4, false));
        }
        int singleton = (draws.length & 1) != 0
                ? YkaRangeCoder.decodeUniform(coder, 2) : 0;
        int nonzero = singleton;
        for(int state : states)
            nonzero += (state >>> 1) + (state & 1);
        if(nonzero == 0)
            throw YkaCompactCodec.failure("draw_present encodes no draw");
        int alphabetSize = YkaRangeCoder.decodeUniform(coder, nonzero) + 1;
        List<Long> alphabet = decodeAlphabet(coder, catalog, alphabetSize);
        HashMap<Long, Integer> alphabetIndex = new HashMap<>();
        for(int index = 0; index < alphabet.size(); index++)
            alphabetIndex.put(alphabet.get(index), index);

        ArrayList<ValuePosition> anchors = new ArrayList<>();
        ArrayList<Integer> eligible = new ArrayList<>();
        for(int pair = 0; pair < pairCount; pair++) {
            int first = pair * 2;
            int state = states[pair];
            if((state & 2) != 0)
                anchors.add(new ValuePosition(first,
                        anchorBucket(subsets.get(first).size(), catalog.anchorKBuckets)));
            else if((state & 1) != 0)
                anchors.add(new ValuePosition(first + 1,
                        anchorBucket(subsets.get(first + 1).size(), catalog.anchorKBuckets)));
            if(state == 3)
                eligible.add(pair);
        }
        if(singleton != 0) {
            int last = draws.length - 1;
            anchors.add(new ValuePosition(last,
                    anchorBucket(subsets.get(last).size(), catalog.anchorKBuckets)));
        }
        YkaAdaptiveModel overrideModel = new YkaAdaptiveModel(2);
        int[] overridePrior = prior(catalog.overridePrior(), 2, false);
        ArrayList<Integer> overrides = new ArrayList<>();
        for(int pair : eligible)
            if(overrideModel.decodeSym(coder, overridePrior) != 0)
                overrides.add(pair);

        YkaValueModel values = valueModel(catalog, alphabetSize);
        int remaining = anchors.size() + overrides.size();
        for(ValuePosition emission : anchors)
            draws[emission.pool] = alphabet.get(values.decodeValue(coder,
                    emission.bucket, remaining--));
        for(int pair : eligible)
            draws[pair * 2 + 1] = draws[pair * 2];
        for(int index = 0; index < overrides.size(); index++) {
            int pair = overrides.get(index);
            int pool = pair * 2 + 1;
            int bucket = anchorBucket(subsets.get(pool).size(), catalog.anchorKBuckets);
            draws[pool] = alphabet.get(values.decodeValue(coder, bucket,
                    remaining--));
            if(draws[pool] == draws[pair * 2])
                throw YkaCompactCodec.failure("draw override must differ from anchor");
        }
        if(singleton == 0 && (draws.length & 1) != 0)
            draws[draws.length - 1] = 0;
        for(int pair = 0; pair < pairCount; pair++) {
            if((states[pair] & 2) == 0)
                draws[pair * 2] = 0;
            if((states[pair] & 1) == 0)
                draws[pair * 2 + 1] = 0;
        }
    }

    private static List<Long> decodeAlphabet(YkaRangeCoder.Decoder coder,
                                             YkaCompactCodec.Catalog catalog,
                                             int alphabetSize) {
        int selector = YkaRangeCoder.decodeUniform(coder, 2);
        ArrayList<Long> alphabet = new ArrayList<>(alphabetSize);
        if(selector == 0) {
            long maximum = decodeGamma(coder);
            if(maximum < alphabetSize || maximum > catalog.alphabetMaxBound
                    || maximum > ALPHABET_MAX_BOUND)
                throw YkaCompactCodec.failure("alphabet maximum is invalid");
            List<Integer> selected = YkaSubsetChain.decodeSubset(coder,
                    (int)maximum - 1, alphabetSize - 1,
                    catalog.alphabetWeight((int)maximum - 1));
            for(int value : selected)
                alphabet.add(value + 1L);
            alphabet.add(maximum);
        } else {
            long previous = 0;
            for(int index = 0; index < alphabetSize; index++) {
                long delta = decodeGamma(coder);
                if(delta <= 0 || previous > YkaCompactCodec.MAX_SAFE_INTEGER - delta)
                    throw YkaCompactCodec.failure("alphabet delta is invalid");
                previous += delta;
                alphabet.add(previous);
            }
        }
        if(alphabet.get(alphabet.size() - 1) > ALPHABET_MAX_BOUND)
            throw YkaCompactCodec.failure("alphabet maximum exceeds the hard bound");
        for(int index = 1; index < alphabet.size(); index++)
            if(alphabet.get(index) <= alphabet.get(index - 1))
                throw YkaCompactCodec.failure("alphabet is not strictly increasing");
        return alphabet;
    }

    private static int[] decodeBackground(YkaRangeCoder.Decoder coder,
                                          YkaCompactCodec.Catalog catalog) {
        int state = (YkaRangeCoder.decodeUniform(coder, 2) << 1)
                | YkaRangeCoder.decodeUniform(coder, 2);
        if(state == 0)
            return null;
        int count = catalog.backgrounds.size();
        if(state == 1)
            return new int[count];
        if(state == 2) {
            int[] result = new int[count];
            Arrays.fill(result, 1);
            return result;
        }
        if(count <= 1)
            throw YkaCompactCodec.failure("mixed background is impossible");
        int k = YkaRangeCoder.decodeUniform(coder, count - 1) + 1;
        List<Integer> selected = YkaSubsetChain.decodeSubset(coder, count, k,
                catalog.backgroundWeight(count));
        int[] result = new int[count];
        for(int index : selected)
            result[index] = 1;
        if(selected.isEmpty() || selected.size() == count)
            throw YkaCompactCodec.failure("mixed background is not mixed");
        return result;
    }

    private static YkaValueModel valueModel(YkaCompactCodec.Catalog catalog,
                                            int alphabetSize) {
        return new YkaValueModel(alphabetSize, new YkaValueModel.PriorProvider() {
            @Override
            public int[] flagPrior(int context) {
                return catalog.valueFlagPrior(context);
            }

            @Override
            public int[] symbolPrior(int context) {
                return catalog.valueSymbolPrior(context, alphabetSize);
            }
        });
    }

    private static int anchorBucket(int k, int[] bounds) {
        int bucket = 0;
        for(int bound : bounds)
            if(k > bound)
                bucket++;
        return bucket;
    }

    static int[] slotModes(YkaCompactCodec.Catalog catalog,
                                   List<List<Integer>> subsets) {
        int[] modes = new int[catalog.ordinary.size()];
        for(int index = 0; index < modes.length; index++) {
            int n = catalog.ordinary.get(index).slotCount;
            int k = subsets.get(index).size();
            if(n == 0) {
                if(k != 0)
                    throw YkaCompactCodec.failure("zero-slot pool has an ownership subset");
                modes[index] = MODE_NA;
            } else if(k == 0) {
                modes[index] = MODE_NONE;
            } else if(k == n) {
                modes[index] = MODE_ALL;
            } else if(n > 1) {
                modes[index] = MODE_MIXED;
            } else {
                throw YkaCompactCodec.failure("one-slot pool cannot be MIXED");
            }
        }
        return modes;
    }

    private static int[] prior(int[] supplied, int size, boolean kt) {
        if(supplied != null)
            return supplied;
        int value = kt ? 16 : YkaAdaptiveModel.defaultPerks(size);
        int[] result = new int[size];
        Arrays.fill(result, value);
        return result;
    }

    static boolean hasNonzero(long[] values) {
        for(long value : values)
            if(value != 0)
                return true;
        return false;
    }

    static void encodeGamma(YkaRangeCoder.Encoder coder, long value) {
        if(value < 1 || value > YkaCompactCodec.MAX_SAFE_INTEGER)
            throw YkaCompactCodec.failure("gamma value is out of range");
        int bitLength = 64 - Long.numberOfLeadingZeros(value);
        if(bitLength - 1 > MAX_GAMMA_PREFIX)
            throw YkaCompactCodec.failure("gamma prefix is too long");
        for(int index = 0; index < bitLength - 1; index++)
            YkaRangeCoder.encodeUniform(coder, 0, 2);
        for(int shift = bitLength - 1; shift >= 0; shift--)
            YkaRangeCoder.encodeUniform(coder, (int)(value >>> shift) & 1, 2);
    }

    static long decodeGamma(YkaRangeCoder.Decoder coder) {
        int zeros = 0;
        while(YkaRangeCoder.decodeUniform(coder, 2) == 0) {
            zeros++;
            if(zeros > MAX_GAMMA_PREFIX)
                throw YkaCompactCodec.failure("gamma prefix is too long");
        }
        long value = 1;
        for(int index = 0; index < zeros; index++)
            value = (value << 1) | YkaRangeCoder.decodeUniform(coder, 2);
        if(value > YkaCompactCodec.MAX_SAFE_INTEGER)
            throw YkaCompactCodec.failure("gamma value is out of range");
        return value;
    }

    static List<Integer> range(int count) {
        ArrayList<Integer> output = new ArrayList<>(count);
        for(int index = 0; index < count; index++)
            output.add(index);
        return output;
    }

    static boolean allZero(int[] values) {
        for(int value : values)
            if(value != 0)
                return false;
        return true;
    }

    static boolean allOne(int[] values) {
        for(int value : values)
            if(value != 1)
                return false;
        return true;
    }

    private static final class ValueEmission {
        final int pool;
        final long value;
        final int bucket;

        ValueEmission(int pool, long value, int bucket) {
            this.pool = pool;
            this.value = value;
            this.bucket = bucket;
        }
    }

    private static final class ValuePosition {
        final int pool;
        final int bucket;

        ValuePosition(int pool, int bucket) {
            this.pool = pool;
            this.bucket = bucket;
        }
    }

    static final class DecodedPayload {
        final int width;
        final int[] statuses;
        final long[] draws;
        final List<List<Integer>> subsets;
        final int[] backgrounds;

        DecodedPayload(int width, int[] statuses, long[] draws,
                       List<List<Integer>> subsets, int[] backgrounds) {
            this.width = width;
            this.statuses = statuses;
            this.draws = draws;
            this.subsets = subsets;
            this.backgrounds = backgrounds;
        }
    }
}
