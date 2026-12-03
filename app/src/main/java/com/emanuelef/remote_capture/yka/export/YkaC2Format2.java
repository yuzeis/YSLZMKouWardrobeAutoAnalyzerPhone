package com.emanuelef.remote_capture.yka.export;

import com.google.gson.JsonParser;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;
import java.util.zip.CRC32;

/**
 * C2 wire format 2. It carries the same rows as format 1 for the same
 * catalogs: a version byte, a varint catalog id, a 24-bit check, and an RC-1
 * payload with a trimmed flush, draws coded before slot ownership, and
 * status coded last. Catalog priors are not read.
 */
public final class YkaC2Format2 {
    public static final int FORMAT_VERSION = 2;
    public static final int MIN_WIRE_BYTES = 5;
    public static final int CHECK_BYTES = 3;
    /** Catalog limits that keep every range-coder total within 65536. */
    public static final int MAX_ORDINARY = 2048;
    public static final int MAX_N = 16384;

    private static final byte[] HEADER_DOMAIN =
            "YSLZM-WIRE-3".getBytes(StandardCharsets.US_ASCII);
    private static final int SCALE = 32;
    private static final int HALVE_ABOVE = 1024;
    private static final int[] DRAW_BOUNDS = {1, 16, 32, 64, 128};
    private static final int[] PAIR_PRIOR_NO_SLOTS = {29, 1, 1, 1};
    private static final int[] PAIR_PRIOR_SLOTS = {4, 1, 1, 28};
    private static final int[] PAIR_PRIOR_OTHER = {8, 8, 8, 8};
    private static final int[] FLAG_PRIOR = {16, 16};
    private static final int VALUE_PRIOR = 16;
    /** Rows are draw buckets 0..5, columns are NONE, ALL, MIXED. */
    private static final int[][] MODE_PRIOR = {
            {56, 6, 2}, {16, 1, 47}, {2, 1, 61}, {1, 3, 60}, {1, 24, 39}, {1, 58, 5}};
    private static final int K_PEAK = 32;
    private static final int K_MAX_SHIFT = 5;
    private static final int KEY_SLOT = 1;

    private static final int FIELD_PAIR = 2;
    private static final int FIELD_OVERRIDE = 6;
    private static final int FIELD_MODE = 8;
    private static final int FIELD_K = 9;
    private static final int FIELD_STATUS = 11;

    private YkaC2Format2() {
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
        requireLimits(catalog);
        byte[] payload = encodePayload(catalog, width, rows);
        byte[] prefix = prefix(catalog.catalogIdValue);
        long check = check(prefix, prefix.length, payload, 0, payload.length);
        byte[] wire = new byte[prefix.length + CHECK_BYTES + payload.length];
        System.arraycopy(prefix, 0, wire, 0, prefix.length);
        for(int index = 0; index < CHECK_BYTES; index++)
            wire[prefix.length + index] = (byte)(check >>> (16 - index * 8));
        System.arraycopy(payload, 0, wire, prefix.length + CHECK_BYTES, payload.length);
        if(wire.length > YkaCompactCodec.MAX_WIRE_BYTES)
            throw YkaCompactCodec.failure("C2 wire exceeds the safety limit");
        return wire;
    }

    public static String decode(byte[] wire, YkaCompactCodec.Catalog catalog) {
        if(catalog == null)
            throw YkaCompactCodec.failure("C2 catalog is required");
        int[] header = readHeader(wire);
        int payloadOffset = header[1];
        long stored = 0;
        for(int index = 0; index < CHECK_BYTES; index++)
            stored = (stored << 8) | (wire[payloadOffset - CHECK_BYTES + index] & 0xFFL);
        if(stored != check(wire, payloadOffset - CHECK_BYTES, wire, payloadOffset,
                wire.length - payloadOffset))
            throw YkaCompactCodec.failure("C2 check failed");
        if(header[0] != catalog.catalogIdValue)
            throw YkaCompactCodec.failure("C2 catalog_id does not match the local catalog");
        requireLimits(catalog);

        YkaC2Codec.DecodedPayload decoded;
        byte[] canonicalWire;
        String canonical;
        try {
            decoded = decodePayload(
                    Arrays.copyOfRange(wire, payloadOffset, wire.length), catalog);
            canonical = YkaC2Codec.rowsJson(catalog, decoded);
            canonicalWire = encode(canonical, catalog, decoded.width);
        } catch(YkaTransportException error) {
            throw error;
        } catch(IllegalArgumentException | IllegalStateException
                | IndexOutOfBoundsException error) {
            throw YkaCompactCodec.failure("C2 payload is invalid", error);
        }
        if(!Arrays.equals(canonicalWire, wire))
            throw YkaCompactCodec.failure("C2 wire is not canonical");
        return canonical;
    }

    /** The catalog id in a format 2 header. */
    public static int wireCatalogId(byte[] wire) {
        return readHeader(wire)[0];
    }

    /** Returns the catalog id and the payload offset. */
    private static int[] readHeader(byte[] wire) {
        if(wire == null || wire.length < MIN_WIRE_BYTES
                || wire.length > YkaCompactCodec.MAX_WIRE_BYTES)
            throw YkaCompactCodec.failure("C2 wire length is invalid");
        if((wire[0] & 0xFF) != FORMAT_VERSION)
            throw YkaCompactCodec.failure("C2 format version is unsupported");
        int value = 0;
        for(int index = 0; index < 3; index++) {
            int position = 1 + index;
            if(position >= wire.length)
                throw YkaCompactCodec.failure("C2 wire length is invalid");
            int octet = wire[position] & 0xFF;
            value |= (octet & 0x7F) << (7 * index);
            if(octet < 0x80) {
                if((index > 0 && octet == 0) || value < 1 || value > 0xFFFF)
                    throw YkaCompactCodec.failure("C2 catalog_id is invalid");
                if(wire.length < position + 1 + CHECK_BYTES)
                    throw YkaCompactCodec.failure("C2 wire length is invalid");
                return new int[] {value, position + 1 + CHECK_BYTES};
            }
        }
        throw YkaCompactCodec.failure("C2 catalog_id is invalid");
    }

    private static byte[] prefix(int catalogId) {
        byte[] buffer = new byte[4];
        int length = 0;
        buffer[length++] = (byte)FORMAT_VERSION;
        int value = catalogId;
        while(value >= 0x80) {
            buffer[length++] = (byte)(0x80 | (value & 0x7F));
            value >>>= 7;
        }
        buffer[length++] = (byte)value;
        return Arrays.copyOf(buffer, length);
    }

    /** The low 24 bits of the IEEE CRC-32 of domain, header prefix and payload. */
    private static long check(byte[] prefix, int prefixLength, byte[] payload,
                              int payloadOffset, int payloadLength) {
        CRC32 checksum = new CRC32();
        checksum.update(HEADER_DOMAIN);
        checksum.update(prefix, 0, prefixLength);
        checksum.update(payload, payloadOffset, payloadLength);
        return checksum.getValue() & 0xFFFFFFL;
    }

    private static void requireLimits(YkaCompactCodec.Catalog catalog) {
        if(catalog.ordinary.size() > MAX_ORDINARY || catalog.maxN > MAX_N)
            throw YkaCompactCodec.failure("C2 catalog exceeds format 2 limits");
    }

    private static int drawBucket(long draw) {
        int bucket = 0;
        for(int bound : DRAW_BOUNDS)
            if(draw >= bound)
                bucket++;
        return bucket;
    }

    private static int[] pairPrior(int firstSlots, int secondSlots) {
        if(firstSlots == 0 && secondSlots == 0)
            return PAIR_PRIOR_NO_SLOTS;
        if(firstSlots > 0 && secondSlots > 0)
            return PAIR_PRIOR_SLOTS;
        return PAIR_PRIOR_OTHER;
    }

    private static int pairContext(int firstSlots, int secondSlots, int previous) {
        int shape = (firstSlots > 0 ? 2 : 0) | (secondSlots > 0 ? 1 : 0);
        return shape * 4 + previous;
    }

    /** Prior for symbol k - 1 of a MIXED pool with more than two slots. */
    private static int[] kPrior(long draw, int slots) {
        int expected = draw == 0 ? 1
                : (int)Math.min(slots - 1L, Math.max(1L, (draw + 8) / 16));
        int[] prior = new int[slots - 1];
        for(int symbol = 0; symbol < prior.length; symbol++)
            prior[symbol] = K_PEAK
                    >> Math.min(Math.abs(symbol - (expected - 1)), K_MAX_SHIFT);
        return prior;
    }

    private static int statusContext(int statusCount, int mode, int previousNa,
                                     boolean keyOwned) {
        if(mode == YkaC2Codec.MODE_NA)
            return previousNa;
        if(mode == YkaC2Codec.MODE_NONE)
            return statusCount;
        if(mode == YkaC2Codec.MODE_MIXED)
            return statusCount + (keyOwned ? 2 : 1);
        return statusCount + 3;
    }

    private static int[] statusPrior(int statusCount, int mode, int previousNa,
                                     boolean keyOwned) {
        int[] prior = new int[statusCount];
        if(mode == YkaC2Codec.MODE_NA) {
            Arrays.fill(prior, 2);
            prior[previousNa] = 32;
        } else if(mode == YkaC2Codec.MODE_NONE
                || (mode == YkaC2Codec.MODE_MIXED && !keyOwned)) {
            Arrays.fill(prior, 1);
            prior[0] = 64;
        } else if(mode == YkaC2Codec.MODE_MIXED) {
            Arrays.fill(prior, 1);
            prior[0] = 4;
            prior[1] = 32;
        } else {
            Arrays.fill(prior, 2);
            prior[Math.min(2, statusCount - 1)] = 32;
        }
        return prior;
    }

    /**
     * Per-message adaptive counts: f[i] = a[i] + 32 * n[i] over the first
     * a.length symbols of a table; the table is halved when sum(n) exceeds 1024.
     */
    private static final class Counts {
        private final Map<Integer, int[]> tables = new HashMap<>();

        private int[] table(int field, int context, int size) {
            int key = (field << 16) | context;
            int[] table = tables.get(key);
            if(table == null) {
                table = new int[size];
                tables.put(key, table);
            } else if(table.length != size) {
                throw new IllegalStateException("context alphabet size changed");
            }
            return table;
        }

        private static void update(int[] table, int symbol) {
            table[symbol]++;
            int total = 0;
            for(int count : table)
                total += count;
            if(total > HALVE_ABOVE)
                for(int index = 0; index < table.length; index++)
                    table[index] >>= 1;
        }

        void encode(YkaRangeCoder.Encoder coder, int field, int context,
                    int[] prior, int symbol, int size) {
            int[] table = table(field, context, size);
            if(symbol < 0 || symbol >= prior.length || prior.length > size)
                throw new IllegalArgumentException("adaptive symbol is out of range");
            int cumulative = 0;
            int total = 0;
            for(int index = 0; index < prior.length; index++) {
                int frequency = prior[index] + SCALE * table[index];
                if(index < symbol)
                    cumulative += frequency;
                total += frequency;
            }
            coder.encode(cumulative, prior[symbol] + SCALE * table[symbol], total);
            update(table, symbol);
        }

        int decode(YkaRangeCoder.Decoder coder, int field, int context,
                   int[] prior, int size) {
            int[] table = table(field, context, size);
            if(prior.length == 0 || prior.length > size)
                throw new IllegalArgumentException("adaptive alphabet is invalid");
            int total = 0;
            for(int index = 0; index < prior.length; index++)
                total += prior[index] + SCALE * table[index];
            int value = coder.getFreq(total);
            int cumulative = 0;
            for(int symbol = 0; symbol < prior.length; symbol++) {
                int frequency = prior[symbol] + SCALE * table[symbol];
                if(value < cumulative + frequency) {
                    coder.decode(cumulative, frequency);
                    update(table, symbol);
                    return symbol;
                }
                cumulative += frequency;
            }
            throw new IllegalArgumentException("adaptive symbol is out of range");
        }
    }

    /** Surjective draw-value model with one context. */
    private static final class Values {
        private final boolean[] seen;
        private final int[] counts;
        private final int[] flags = new int[2];
        private int seenCount;

        Values(int alphabetSize) {
            seen = new boolean[alphabetSize];
            counts = new int[alphabetSize];
        }

        private void afterFlag(int novel) {
            flags[novel]++;
            if(flags[0] + flags[1] > HALVE_ABOVE) {
                flags[0] >>= 1;
                flags[1] >>= 1;
            }
        }

        private void afterValue(int symbol) {
            counts[symbol]++;
            int total = 0;
            for(int count : counts)
                total += count;
            if(total > HALVE_ABOVE)
                for(int index = 0; index < counts.length; index++)
                    counts[index] >>= 1;
        }

        void encode(YkaRangeCoder.Encoder coder, int symbol, int remaining) {
            int unseen = seen.length - seenCount;
            if(remaining < unseen)
                throw new IllegalArgumentException("remaining values cannot cover alphabet");
            boolean novel = !seen[symbol];
            if(remaining == unseen) {
                if(!novel)
                    throw new IllegalArgumentException("forced novel value was already seen");
            } else if(unseen != 0) {
                int zero = FLAG_PRIOR[0] + SCALE * flags[0];
                int one = FLAG_PRIOR[1] + SCALE * flags[1];
                coder.encode(novel ? zero : 0, novel ? one : zero, zero + one);
                afterFlag(novel ? 1 : 0);
            }
            if(novel) {
                int rank = 0;
                for(int index = 0; index < symbol; index++)
                    if(!seen[index])
                        rank++;
                YkaRangeCoder.encodeUniform(coder, rank, unseen);
                seen[symbol] = true;
                seenCount++;
            } else {
                int cumulative = 0;
                int total = 0;
                for(int index = 0; index < seen.length; index++) {
                    if(!seen[index])
                        continue;
                    int frequency = VALUE_PRIOR + SCALE * counts[index];
                    if(index < symbol)
                        cumulative += frequency;
                    total += frequency;
                }
                coder.encode(cumulative, VALUE_PRIOR + SCALE * counts[symbol], total);
            }
            afterValue(symbol);
        }

        int decode(YkaRangeCoder.Decoder coder, int remaining) {
            int unseen = seen.length - seenCount;
            if(remaining < unseen)
                throw new IllegalArgumentException("remaining values cannot cover alphabet");
            boolean novel;
            if(remaining == unseen) {
                novel = true;
            } else if(unseen == 0) {
                novel = false;
            } else {
                int zero = FLAG_PRIOR[0] + SCALE * flags[0];
                int one = FLAG_PRIOR[1] + SCALE * flags[1];
                novel = coder.getFreq(zero + one) >= zero;
                coder.decode(novel ? zero : 0, novel ? one : zero);
                afterFlag(novel ? 1 : 0);
            }
            int symbol = -1;
            if(novel) {
                int rank = YkaRangeCoder.decodeUniform(coder, unseen);
                for(int index = 0; index < seen.length; index++) {
                    if(seen[index])
                        continue;
                    if(rank-- == 0) {
                        symbol = index;
                        break;
                    }
                }
                seen[symbol] = true;
                seenCount++;
            } else {
                int total = 0;
                for(int index = 0; index < seen.length; index++)
                    if(seen[index])
                        total += VALUE_PRIOR + SCALE * counts[index];
                int value = coder.getFreq(total);
                int cumulative = 0;
                for(int index = 0; index < seen.length; index++) {
                    if(!seen[index])
                        continue;
                    int frequency = VALUE_PRIOR + SCALE * counts[index];
                    if(value < cumulative + frequency) {
                        coder.decode(cumulative, frequency);
                        symbol = index;
                        break;
                    }
                    cumulative += frequency;
                }
                if(symbol < 0)
                    throw new IllegalArgumentException("value symbol is out of range");
            }
            afterValue(symbol);
            return symbol;
        }
    }

    private static byte[] encodePayload(YkaCompactCodec.Catalog catalog, int width,
                                        YkaCompactCodec.ParsedRows rows) {
        YkaRangeCoder.Encoder coder = new YkaRangeCoder.Encoder();
        Counts counts = new Counts();
        int[] modes = YkaC2Codec.slotModes(catalog, rows.subsets);
        long[] draws = rows.draws;
        int count = modes.length;

        YkaC2Codec.encodeWidth(coder, width, catalog.defaultWidth);
        boolean hasDraws = YkaC2Codec.hasNonzero(draws);
        YkaRangeCoder.encodeUniform(coder, hasDraws ? 1 : 0, 2);
        if(hasDraws)
            encodeDraws(coder, counts, catalog, draws);

        for(int index = 0; index < count; index++) {
            if(catalog.ordinary.get(index).slotCount == 0)
                continue;
            int bucket = drawBucket(draws[index]);
            counts.encode(coder, FIELD_MODE, bucket, MODE_PRIOR[bucket], modes[index], 3);
        }
        int tableSize = catalog.maxN - 1;
        for(int index = 0; index < count; index++) {
            int slots = catalog.ordinary.get(index).slotCount;
            if(modes[index] != YkaC2Codec.MODE_MIXED || slots <= 2)
                continue;
            int k = rows.subsets.get(index).size();
            if(slots > catalog.maxN || k <= 0 || k >= slots)
                throw YkaCompactCodec.failure("slot k is invalid");
            counts.encode(coder, FIELD_K, drawBucket(draws[index]),
                    kPrior(draws[index], slots), k - 1, tableSize);
        }
        for(int index = 0; index < count; index++) {
            if(modes[index] == YkaC2Codec.MODE_MIXED)
                YkaSubsetChain.encodeSubset(coder, catalog.ordinary.get(index).slotCount,
                        rows.subsets.get(index), (int[])null);
        }
        int previousNa = 0;
        for(int index = 0; index < count; index++) {
            boolean keyOwned = rows.subsets.get(index).contains(KEY_SLOT);
            counts.encode(coder, FIELD_STATUS,
                    statusContext(catalog.statusCount, modes[index], previousNa, keyOwned),
                    statusPrior(catalog.statusCount, modes[index], previousNa, keyOwned),
                    rows.statuses[index], catalog.statusCount);
            if(modes[index] == YkaC2Codec.MODE_NA)
                previousNa = rows.statuses[index];
        }
        encodeBackground(coder, rows.backgrounds);
        return coder.finishTrimmed();
    }

    private static void encodeDraws(YkaRangeCoder.Encoder coder, Counts counts,
                                    YkaCompactCodec.Catalog catalog, long[] draws) {
        int pairCount = draws.length / 2;
        int[] states = new int[pairCount];
        int previous = 0;
        int nonzero = 0;
        for(int pair = 0; pair < pairCount; pair++) {
            int first = pair * 2;
            int firstSlots = catalog.ordinary.get(first).slotCount;
            int secondSlots = catalog.ordinary.get(first + 1).slotCount;
            states[pair] = (draws[first] != 0 ? 2 : 0) | (draws[first + 1] != 0 ? 1 : 0);
            counts.encode(coder, FIELD_PAIR, pairContext(firstSlots, secondSlots, previous),
                    pairPrior(firstSlots, secondSlots), states[pair], 4);
            previous = states[pair];
            nonzero += (states[pair] >>> 1) + (states[pair] & 1);
        }
        boolean odd = (draws.length & 1) != 0;
        if(odd) {
            int singleton = draws[draws.length - 1] != 0 ? 1 : 0;
            YkaRangeCoder.encodeUniform(coder, singleton, 2);
            nonzero += singleton;
        }

        TreeSet<Long> distinct = new TreeSet<>();
        for(long value : draws)
            if(value != 0)
                distinct.add(value);
        ArrayList<Long> alphabet = new ArrayList<>(distinct);
        YkaRangeCoder.encodeUniform(coder, alphabet.size() - 1, nonzero);
        encodeAlphabet(coder, catalog, alphabet);
        HashMap<Long, Integer> alphabetIndex = new HashMap<>();
        for(int index = 0; index < alphabet.size(); index++)
            alphabetIndex.put(alphabet.get(index), index);

        ArrayList<Integer> items = new ArrayList<>();
        ArrayList<Integer> overrides = new ArrayList<>();
        previous = 0;
        for(int pair = 0; pair < pairCount; pair++) {
            if(states[pair] != 3)
                continue;
            int flag = draws[pair * 2] != draws[pair * 2 + 1] ? 1 : 0;
            counts.encode(coder, FIELD_OVERRIDE, previous, FLAG_PRIOR, flag, 2);
            previous = flag;
            if(flag != 0)
                overrides.add(pair * 2 + 1);
        }
        for(int pair = 0; pair < pairCount; pair++) {
            if((states[pair] & 2) != 0)
                items.add(pair * 2);
            else if((states[pair] & 1) != 0)
                items.add(pair * 2 + 1);
        }
        if(odd && draws[draws.length - 1] != 0)
            items.add(draws.length - 1);
        items.addAll(overrides);
        Values values = new Values(alphabet.size());
        int remaining = items.size();
        for(int pool : items)
            values.encode(coder, alphabetIndex.get(draws[pool]), remaining--);
    }

    private static void encodeAlphabet(YkaRangeCoder.Encoder coder,
                                       YkaCompactCodec.Catalog catalog,
                                       List<Long> alphabet) {
        long maximum = alphabet.get(alphabet.size() - 1);
        if(maximum > YkaC2Codec.ALPHABET_MAX_BOUND)
            throw YkaCompactCodec.failure("alphabet maximum exceeds the hard bound");
        boolean useCombination = false;
        if(maximum <= catalog.alphabetMaxBound) {
            YkaRangeCoder.Encoder combination = new YkaRangeCoder.Encoder();
            encodeAlphabetPath(combination, alphabet, true);
            YkaRangeCoder.Encoder delta = new YkaRangeCoder.Encoder();
            encodeAlphabetPath(delta, alphabet, false);
            // Lengths are compared with the four-byte flush of format 1.
            useCombination = combination.finish().length <= delta.finish().length;
        }
        YkaRangeCoder.encodeUniform(coder, useCombination ? 0 : 1, 2);
        encodeAlphabetPath(coder, alphabet, useCombination);
    }

    private static void encodeAlphabetPath(YkaRangeCoder.Encoder coder,
                                           List<Long> alphabet, boolean combination) {
        if(combination) {
            long maximum = alphabet.get(alphabet.size() - 1);
            YkaC2Codec.encodeGamma(coder, maximum);
            ArrayList<Integer> selected = new ArrayList<>(alphabet.size() - 1);
            for(int index = 0; index + 1 < alphabet.size(); index++)
                selected.add((int)(alphabet.get(index) - 1L));
            YkaSubsetChain.encodeSubset(coder, (int)(maximum - 1L), selected, (int[])null);
        } else {
            long previous = 0;
            for(long value : alphabet) {
                YkaC2Codec.encodeGamma(coder, value - previous);
                previous = value;
            }
        }
    }

    private static void encodeBackground(YkaRangeCoder.Encoder coder, int[] backgrounds) {
        int state;
        if(backgrounds == null)
            state = 0;
        else if(YkaC2Codec.allZero(backgrounds))
            state = 1;
        else if(YkaC2Codec.allOne(backgrounds))
            state = 2;
        else
            state = 3;
        YkaRangeCoder.encodeUniform(coder, state >>> 1, 2);
        YkaRangeCoder.encodeUniform(coder, state & 1, 2);
        if(state != 3)
            return;
        ArrayList<Integer> selected = new ArrayList<>();
        for(int index = 0; index < backgrounds.length; index++)
            if(backgrounds[index] != 0)
                selected.add(index);
        YkaRangeCoder.encodeUniform(coder, selected.size() - 1, backgrounds.length - 1);
        YkaSubsetChain.encodeSubset(coder, backgrounds.length, selected, (int[])null);
    }

    private static YkaC2Codec.DecodedPayload decodePayload(
            byte[] payload, YkaCompactCodec.Catalog catalog) {
        YkaRangeCoder.Decoder coder = new YkaRangeCoder.Decoder(payload);
        Counts counts = new Counts();
        int count = catalog.ordinary.size();

        int width = catalog.defaultWidth;
        if(YkaRangeCoder.decodeUniform(coder, 2) != 0) {
            int offset = 0;
            for(int shift = 10; shift >= 0; shift--)
                offset |= YkaRangeCoder.decodeUniform(coder, 2) << shift;
            width = YkaCompactCodec.MIN_WIDTH + offset;
            if(width > YkaCompactCodec.MAX_WIDTH || width == catalog.defaultWidth)
                throw YkaCompactCodec.failure("C2 width override is invalid");
        }
        long[] draws = new long[count];
        if(YkaRangeCoder.decodeUniform(coder, 2) != 0)
            decodeDraws(coder, counts, catalog, draws);

        int[] modes = new int[count];
        for(int index = 0; index < count; index++) {
            int slots = catalog.ordinary.get(index).slotCount;
            if(slots == 0) {
                modes[index] = YkaC2Codec.MODE_NA;
                continue;
            }
            int bucket = drawBucket(draws[index]);
            modes[index] = counts.decode(coder, FIELD_MODE, bucket, MODE_PRIOR[bucket], 3);
            if(modes[index] == YkaC2Codec.MODE_MIXED && slots <= 1)
                throw YkaCompactCodec.failure("one-slot pool cannot be MIXED");
        }
        int tableSize = catalog.maxN - 1;
        int[] sizes = new int[count];
        for(int index = 0; index < count; index++) {
            int slots = catalog.ordinary.get(index).slotCount;
            if(modes[index] != YkaC2Codec.MODE_MIXED) {
                sizes[index] = modes[index] == YkaC2Codec.MODE_ALL ? slots : 0;
            } else if(slots == 2) {
                sizes[index] = 1;
            } else {
                if(slots > catalog.maxN)
                    throw YkaCompactCodec.failure("slot n exceeds catalog max_n");
                sizes[index] = 1 + counts.decode(coder, FIELD_K, drawBucket(draws[index]),
                        kPrior(draws[index], slots), tableSize);
            }
        }
        ArrayList<List<Integer>> subsets = new ArrayList<>(count);
        for(int index = 0; index < count; index++) {
            if(modes[index] == YkaC2Codec.MODE_MIXED)
                subsets.add(YkaSubsetChain.decodeSubset(coder,
                        catalog.ordinary.get(index).slotCount, sizes[index], null));
            else
                subsets.add(YkaC2Codec.range(sizes[index]));
        }
        int[] statuses = new int[count];
        int previousNa = 0;
        for(int index = 0; index < count; index++) {
            boolean keyOwned = subsets.get(index).contains(KEY_SLOT);
            statuses[index] = counts.decode(coder, FIELD_STATUS,
                    statusContext(catalog.statusCount, modes[index], previousNa, keyOwned),
                    statusPrior(catalog.statusCount, modes[index], previousNa, keyOwned),
                    catalog.statusCount);
            if(modes[index] == YkaC2Codec.MODE_NA)
                previousNa = statuses[index];
        }
        int[] backgrounds = decodeBackground(coder, catalog);
        return new YkaC2Codec.DecodedPayload(width, statuses, draws, subsets, backgrounds);
    }

    private static void decodeDraws(YkaRangeCoder.Decoder coder, Counts counts,
                                    YkaCompactCodec.Catalog catalog, long[] draws) {
        int pairCount = draws.length / 2;
        int[] states = new int[pairCount];
        int previous = 0;
        int nonzero = 0;
        for(int pair = 0; pair < pairCount; pair++) {
            int firstSlots = catalog.ordinary.get(pair * 2).slotCount;
            int secondSlots = catalog.ordinary.get(pair * 2 + 1).slotCount;
            states[pair] = counts.decode(coder, FIELD_PAIR,
                    pairContext(firstSlots, secondSlots, previous),
                    pairPrior(firstSlots, secondSlots), 4);
            previous = states[pair];
            nonzero += (states[pair] >>> 1) + (states[pair] & 1);
        }
        int singleton = (draws.length & 1) != 0
                ? YkaRangeCoder.decodeUniform(coder, 2) : 0;
        nonzero += singleton;
        if(nonzero == 0)
            throw YkaCompactCodec.failure("draw_present encodes no draw");
        int alphabetSize = YkaRangeCoder.decodeUniform(coder, nonzero) + 1;
        long[] alphabet = decodeAlphabet(coder, catalog, alphabetSize);

        ArrayList<Integer> overrides = new ArrayList<>();
        previous = 0;
        for(int pair = 0; pair < pairCount; pair++) {
            if(states[pair] != 3)
                continue;
            previous = counts.decode(coder, FIELD_OVERRIDE, previous, FLAG_PRIOR, 2);
            if(previous != 0)
                overrides.add(pair * 2 + 1);
        }
        ArrayList<Integer> items = new ArrayList<>();
        for(int pair = 0; pair < pairCount; pair++) {
            if((states[pair] & 2) != 0)
                items.add(pair * 2);
            else if((states[pair] & 1) != 0)
                items.add(pair * 2 + 1);
        }
        if(singleton != 0)
            items.add(draws.length - 1);
        int anchors = items.size();
        items.addAll(overrides);
        Values values = new Values(alphabetSize);
        int[] symbols = new int[items.size()];
        for(int index = 0; index < symbols.length; index++)
            symbols[index] = values.decode(coder, symbols.length - index);
        for(int index = 0; index < anchors; index++)
            draws[items.get(index)] = alphabet[symbols[index]];
        for(int pair = 0; pair < pairCount; pair++)
            if(states[pair] == 3)
                draws[pair * 2 + 1] = draws[pair * 2];
        for(int index = anchors; index < symbols.length; index++) {
            int pool = items.get(index);
            if(alphabet[symbols[index]] == draws[pool - 1])
                throw YkaCompactCodec.failure("draw override must differ from anchor");
            draws[pool] = alphabet[symbols[index]];
        }
    }

    private static long[] decodeAlphabet(YkaRangeCoder.Decoder coder,
                                         YkaCompactCodec.Catalog catalog,
                                         int alphabetSize) {
        long[] alphabet = new long[alphabetSize];
        if(YkaRangeCoder.decodeUniform(coder, 2) == 0) {
            long maximum = YkaC2Codec.decodeGamma(coder);
            if(maximum < alphabetSize || maximum > catalog.alphabetMaxBound
                    || maximum > YkaC2Codec.ALPHABET_MAX_BOUND)
                throw YkaCompactCodec.failure("alphabet maximum is invalid");
            List<Integer> selected = YkaSubsetChain.decodeSubset(coder,
                    (int)maximum - 1, alphabetSize - 1, null);
            for(int index = 0; index < selected.size(); index++)
                alphabet[index] = selected.get(index) + 1L;
            alphabet[alphabetSize - 1] = maximum;
        } else {
            long running = 0;
            for(int index = 0; index < alphabetSize; index++) {
                running += YkaC2Codec.decodeGamma(coder);
                if(running > YkaC2Codec.ALPHABET_MAX_BOUND)
                    throw YkaCompactCodec.failure("alphabet maximum exceeds the hard bound");
                alphabet[index] = running;
            }
        }
        return alphabet;
    }

    private static int[] decodeBackground(YkaRangeCoder.Decoder coder,
                                          YkaCompactCodec.Catalog catalog) {
        int state = (YkaRangeCoder.decodeUniform(coder, 2) << 1)
                | YkaRangeCoder.decodeUniform(coder, 2);
        if(state == 0)
            return null;
        int count = catalog.backgrounds.size();
        int[] result = new int[count];
        if(state == 1)
            return result;
        if(state == 2) {
            Arrays.fill(result, 1);
            return result;
        }
        if(count <= 1)
            throw YkaCompactCodec.failure("mixed background is impossible");
        int k = YkaRangeCoder.decodeUniform(coder, count - 1) + 1;
        for(int index : YkaSubsetChain.decodeSubset(coder, count, k, null))
            result[index] = 1;
        return result;
    }
}
