package com.emanuelef.remote_capture.yka.export;

import java.util.ArrayList;
import java.util.List;

/** Sequential subset coder used for slots, alphabets, and mixed backgrounds. */
public final class YkaSubsetChain {
    private YkaSubsetChain() {
    }

    public static void encodeSubset(YkaRangeCoder.Encoder coder, int n,
                                    List<Integer> selected, int[] weights) {
        int k = validateSelection(n, selected);
        int[] suffix = suffixWeights(n, weights);
        int remaining = k;
        boolean[] chosen = new boolean[n];
        for(int value : selected)
            chosen[value] = true;
        for(int j = 0; j < n; j++) {
            int slots = n - j;
            if(remaining == 0 || remaining == slots)
                break;
            Interval interval = interval(slots, remaining, weights, suffix, j);
            if(chosen[j]) {
                coder.encode(interval.cumulative, interval.frequency, interval.total);
                remaining--;
            } else {
                coder.encode(0, interval.total - interval.frequency, interval.total);
            }
        }
    }

    public static void encodeSubset(YkaRangeCoder.Encoder coder, int n,
                                    int[] selected, int[] weights) {
        ArrayList<Integer> values = new ArrayList<>(selected.length);
        for(int value : selected)
            values.add(value);
        encodeSubset(coder, n, values, weights);
    }

    public static List<Integer> decodeSubset(YkaRangeCoder.Decoder coder, int n,
                                             int k, int[] weights) {
        if(k < 0 || k > n)
            throw new IllegalArgumentException("subset cardinality is invalid");
        int[] suffix = suffixWeights(n, weights);
        ArrayList<Integer> selected = new ArrayList<>(k);
        int remaining = k;
        for(int j = 0; j < n; j++) {
            int slots = n - j;
            if(remaining == 0)
                break;
            if(remaining == slots) {
                for(int value = j; value < n; value++)
                    selected.add(value);
                break;
            }
            Interval interval = interval(slots, remaining, weights, suffix, j);
            int value = coder.getFreq(interval.total);
            if(value < interval.total - interval.frequency) {
                coder.decode(0, interval.total - interval.frequency);
            } else {
                coder.decode(interval.cumulative, interval.frequency);
                selected.add(j);
                remaining--;
            }
        }
        return selected;
    }

    private static Interval interval(int slots, int remaining, int[] weights,
                                     int[] suffix, int index) {
        if(weights == null)
            return new Interval(slots - remaining, remaining, slots);
        int total = suffix[index];
        long product = (long)remaining * weights[index];
        int frequency = (int)Math.max(1L, Math.min((long)total - 1L, product));
        return new Interval(total - frequency, frequency, total);
    }

    private static int validateSelection(int n, List<Integer> selected) {
        if(n < 0 || selected == null)
            throw new IllegalArgumentException("subset is invalid");
        int previous = -1;
        for(Integer value : selected) {
            if(value == null || value <= previous || value >= n)
                throw new IllegalArgumentException("subset indexes are invalid");
            previous = value;
        }
        return selected.size();
    }

    private static int[] suffixWeights(int n, int[] weights) {
        if(n < 0)
            throw new IllegalArgumentException("subset size is invalid");
        if(weights == null)
            return null;
        if(weights.length != n)
            throw new IllegalArgumentException("subset weights have the wrong length");
        int[] suffix = new int[n + 1];
        for(int index = n - 1; index >= 0; index--) {
            if(weights[index] <= 0)
                throw new IllegalArgumentException("subset weights are invalid");
            long total = (long)suffix[index + 1] + weights[index];
            if(total > YkaRangeCoder.LIMIT)
                throw new IllegalArgumentException("subset weight total is too large");
            suffix[index] = (int)total;
        }
        return suffix;
    }

    private static final class Interval {
        final int cumulative;
        final int frequency;
        final int total;

        Interval(int cumulative, int frequency, int total) {
            this.cumulative = cumulative;
            this.frequency = frequency;
            this.total = total;
        }
    }
}
