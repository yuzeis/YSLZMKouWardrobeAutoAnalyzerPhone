package com.emanuelef.remote_capture.yka.export;

import java.util.Arrays;

/** Integer adaptive frequencies used by C2's contextual probability models. */
public final class YkaAdaptiveModel {
    public static final int SCALE = 32;

    private final int[] prior;
    private final int[] counts;

    /** Create a counts-only context; the prior is supplied at each call. */
    public YkaAdaptiveModel(int alphabetSize) {
        if(alphabetSize <= 0)
            throw new IllegalArgumentException("adaptive alphabet is empty");
        prior = null;
        counts = new int[alphabetSize];
    }

    public YkaAdaptiveModel(int[] prior) {
        if(prior == null || prior.length == 0)
            throw new IllegalArgumentException("adaptive alphabet is empty");
        this.prior = prior.clone();
        for(int value : this.prior) {
            if(value < 1)
                throw new IllegalArgumentException("adaptive prior is invalid");
        }
        counts = new int[prior.length];
    }

    public static YkaAdaptiveModel perks(int alphabetSize) {
        return new YkaAdaptiveModel(
                repeated(defaultPerks(alphabetSize), alphabetSize));
    }

    public static YkaAdaptiveModel kt(int alphabetSize) {
        return new YkaAdaptiveModel(repeated(16, alphabetSize));
    }

    public static YkaAdaptiveModel fromPrior(int alphabetSize, boolean kt,
                                             int[] explicitPrior) {
        if(explicitPrior != null && explicitPrior.length != 0) {
            if(explicitPrior.length != alphabetSize)
                throw new IllegalArgumentException("adaptive prior has the wrong length");
            return new YkaAdaptiveModel(explicitPrior);
        }
        return kt ? kt(alphabetSize) : perks(alphabetSize);
    }

    public int alphabetSize() {
        return counts.length;
    }

    public int[] table() {
        if(prior == null)
            throw new IllegalStateException("adaptive prior is not bound");
        return table(prior);
    }

    public int[] table(int[] suppliedPrior) {
        checkPrior(suppliedPrior);
        int[] frequencies = suppliedPrior.clone();
        for(int index = 0; index < frequencies.length; index++)
            frequencies[index] += SCALE * counts[index];
        return frequencies;
    }

    public void encodeSym(YkaRangeCoder.Encoder coder, int symbol) {
        if(prior == null)
            throw new IllegalStateException("adaptive prior is not bound");
        encodeSym(coder, prior, symbol);
    }

    public void encodeSym(YkaRangeCoder.Encoder coder, int[] suppliedPrior,
                          int symbol) {
        checkSymbol(symbol);
        int[] frequencies = table(suppliedPrior);
        int cumulative = 0;
        for(int index = 0; index < symbol; index++)
            cumulative += frequencies[index];
        coder.encode(cumulative, frequencies[symbol], sum(frequencies));
        update(suppliedPrior, symbol);
    }

    public int decodeSym(YkaRangeCoder.Decoder coder) {
        if(prior == null)
            throw new IllegalStateException("adaptive prior is not bound");
        return decodeSym(coder, prior);
    }

    public int decodeSym(YkaRangeCoder.Decoder coder, int[] suppliedPrior) {
        int[] frequencies = table(suppliedPrior);
        int total = sum(frequencies);
        int value = coder.getFreq(total);
        int cumulative = 0;
        for(int symbol = 0; symbol < frequencies.length; symbol++) {
            int frequency = frequencies[symbol];
            if(value < cumulative + frequency) {
                coder.decode(cumulative, frequency);
                update(suppliedPrior, symbol);
                return symbol;
            }
            cumulative += frequency;
        }
        throw new IllegalArgumentException("adaptive symbol is out of range");
    }

    public void update(int symbol) {
        checkSymbol(symbol);
        if(prior == null)
            throw new IllegalStateException("adaptive prior is not bound");
        update(prior, symbol);
    }

    public void update(int[] suppliedPrior, int symbol) {
        checkPrior(suppliedPrior);
        checkSymbol(symbol);
        counts[symbol]++;
        long total = 0;
        for(int value : suppliedPrior)
            total += value;
        for(int value : counts)
            total += (long)SCALE * value;
        if(total > YkaRangeCoder.LIMIT) {
            for(int index = 0; index < counts.length; index++)
                counts[index] >>= 1;
        }
    }

    public int[] counts() {
        return counts.clone();
    }

    public static int halfUp(int numerator, int denominator) {
        if(numerator < 0 || denominator <= 0)
            throw new IllegalArgumentException("rounding arguments are invalid");
        return (int)(((long)2 * numerator + denominator) / ((long)2 * denominator));
    }

    public static int defaultPerks(int alphabetSize) {
        if(alphabetSize <= 0)
            throw new IllegalArgumentException("adaptive alphabet is empty");
        return Math.max(1, halfUp(32, alphabetSize));
    }

    private void checkSymbol(int symbol) {
        if(symbol < 0 || symbol >= counts.length)
            throw new IllegalArgumentException("adaptive symbol is out of range");
    }

    private void checkPrior(int[] suppliedPrior) {
        if(suppliedPrior == null || suppliedPrior.length != counts.length)
            throw new IllegalArgumentException("adaptive prior has the wrong length");
        for(int value : suppliedPrior)
            if(value < 1)
                throw new IllegalArgumentException("adaptive prior is invalid");
    }

    private static int[] repeated(int value, int count) {
        if(count <= 0)
            throw new IllegalArgumentException("adaptive alphabet is empty");
        int[] values = new int[count];
        Arrays.fill(values, value);
        return values;
    }

    private static int sum(int[] values) {
        long result = 0;
        for(int value : values)
            result += value;
        if(result > Integer.MAX_VALUE)
            throw new IllegalArgumentException("adaptive total is too large");
        return (int)result;
    }
}
