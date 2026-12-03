package com.emanuelef.remote_capture.yka.export;

import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;

/** Surjective value model used by C2 F11. */
public final class YkaValueModel {
    public interface PriorProvider {
        int[] flagPrior(int context);

        int[] symbolPrior(int context);
    }

    private final int alphabetSize;
    private final PriorProvider priorProvider;
    private final boolean[] seen;
    private final Map<Integer, ContextState> contexts = new HashMap<>();
    private int seenCount;

    public YkaValueModel(int alphabetSize) {
        this(alphabetSize, null);
    }

    public YkaValueModel(int alphabetSize, PriorProvider priorProvider) {
        if(alphabetSize <= 0)
            throw new IllegalArgumentException("value alphabet is empty");
        this.alphabetSize = alphabetSize;
        this.priorProvider = priorProvider;
        seen = new boolean[alphabetSize];
    }

    public YkaValueModel(int alphabetSize, Map<Integer, int[]> flagPriors,
                         Map<Integer, int[]> symbolPriors) {
        this(alphabetSize, new PriorProvider() {
            @Override
            public int[] flagPrior(int context) {
                return flagPriors == null ? null : flagPriors.get(context);
            }

            @Override
            public int[] symbolPrior(int context) {
                return symbolPriors == null ? null : symbolPriors.get(context);
            }
        });
    }

    public void encodeValue(YkaRangeCoder.Encoder coder, int symbol,
                            int remaining) {
        encodeValue(coder, 0, symbol, remaining);
    }

    public void encodeValue(YkaRangeCoder.Encoder coder, int context, int symbol,
                            int remaining) {
        checkSymbol(symbol);
        int unseen = alphabetSize - seenCount;
        if(remaining < unseen)
            throw new IllegalArgumentException("remaining values cannot cover alphabet");
        boolean novel = !seen[symbol];
        if(remaining == unseen) {
            if(!novel)
                throw new IllegalArgumentException("surjective value must be novel");
        } else if(unseen == 0) {
            novel = false;
        } else {
            state(context).flag.encodeSym(coder, novel ? 1 : 0);
        }

        ContextState state = state(context);
        if(novel) {
            int position = unseenPosition(symbol);
            YkaRangeCoder.encodeUniform(coder, position, unseen);
            seen[symbol] = true;
            seenCount++;
        } else {
            encodeSeen(coder, state, symbol);
        }
        update(state, symbol);
    }

    public int decodeValue(YkaRangeCoder.Decoder coder, int remaining) {
        return decodeValue(coder, 0, remaining);
    }

    public int decodeValue(YkaRangeCoder.Decoder coder, int context,
                           int remaining) {
        int unseen = alphabetSize - seenCount;
        if(remaining < unseen)
            throw new IllegalArgumentException("remaining values cannot cover alphabet");
        ContextState state = state(context);
        boolean novel;
        if(remaining == unseen)
            novel = true;
        else if(unseen == 0)
            novel = false;
        else
            novel = state.flag.decodeSym(coder) != 0;

        int symbol;
        if(novel) {
            int position = YkaRangeCoder.decodeUniform(coder, unseen);
            symbol = unseenAt(position);
            seen[symbol] = true;
            seenCount++;
        } else {
            symbol = decodeSeen(coder, state);
        }
        update(state, symbol);
        return symbol;
    }

    public boolean isSeen(int symbol) {
        checkSymbol(symbol);
        return seen[symbol];
    }

    public int seenCount() {
        return seenCount;
    }

    private void encodeSeen(YkaRangeCoder.Encoder coder, ContextState state,
                            int symbol) {
        int[] frequencies = frequencies(state);
        int cumulative = 0;
        for(int index = 0; index < symbol; index++)
            cumulative += frequencies[index];
        coder.encode(cumulative, frequencies[symbol], sum(frequencies));
    }

    private int decodeSeen(YkaRangeCoder.Decoder coder, ContextState state) {
        int[] frequencies = frequencies(state);
        int total = sum(frequencies);
        int value = coder.getFreq(total);
        int cumulative = 0;
        for(int symbol = 0; symbol < frequencies.length; symbol++) {
            int frequency = frequencies[symbol];
            if(frequency == 0)
                continue;
            if(value < cumulative + frequency) {
                coder.decode(cumulative, frequency);
                return symbol;
            }
            cumulative += frequency;
        }
        throw new IllegalArgumentException("seen value is out of range");
    }

    private int[] frequencies(ContextState state) {
        int[] frequencies = new int[alphabetSize];
        for(int index = 0; index < alphabetSize; index++) {
            if(seen[index])
                frequencies[index] = state.symbolPrior[index]
                        + YkaAdaptiveModel.SCALE * state.counts[index];
        }
        return frequencies;
    }

    private void update(ContextState state, int symbol) {
        state.counts[symbol]++;
        long total = 0;
        for(int index = 0; index < alphabetSize; index++) {
            if(seen[index])
                total += state.symbolPrior[index];
        }
        for(int count : state.counts)
            total += (long)YkaAdaptiveModel.SCALE * count;
        if(total > YkaRangeCoder.LIMIT) {
            for(int index = 0; index < state.counts.length; index++)
                state.counts[index] >>= 1;
        }
    }

    private ContextState state(int context) {
        ContextState result = contexts.get(context);
        if(result != null)
            return result;
        int[] flagPrior = priorProvider == null ? null : priorProvider.flagPrior(context);
        int[] symbolPrior = priorProvider == null ? null
                : priorProvider.symbolPrior(context);
        if(flagPrior == null || flagPrior.length == 0)
            flagPrior = new int[]{16, 16};
        if(symbolPrior == null || symbolPrior.length == 0) {
            symbolPrior = new int[alphabetSize];
            Arrays.fill(symbolPrior, 16);
        } else if(symbolPrior.length < alphabetSize) {
            throw new IllegalArgumentException("value prior has the wrong length");
        } else if(symbolPrior.length > alphabetSize) {
            symbolPrior = Arrays.copyOf(symbolPrior, alphabetSize);
        }
        result = new ContextState(new YkaAdaptiveModel(flagPrior), symbolPrior);
        contexts.put(context, result);
        return result;
    }

    private int unseenPosition(int symbol) {
        int position = 0;
        for(int index = 0; index < symbol; index++)
            if(!seen[index])
                position++;
        return position;
    }

    private int unseenAt(int position) {
        for(int index = 0; index < alphabetSize; index++) {
            if(!seen[index]) {
                if(position == 0)
                    return index;
                position--;
            }
        }
        throw new IllegalArgumentException("unseen value position is invalid");
    }

    private void checkSymbol(int symbol) {
        if(symbol < 0 || symbol >= alphabetSize)
            throw new IllegalArgumentException("value symbol is out of range");
    }

    private static int sum(int[] values) {
        long result = 0;
        for(int value : values)
            result += value;
        if(result > YkaRangeCoder.LIMIT)
            throw YkaCompactCodec.failure("F11 value model exceeds the RC-1 total");
        return (int)result;
    }

    private static final class ContextState {
        final YkaAdaptiveModel flag;
        final int[] symbolPrior;
        final int[] counts;

        ContextState(YkaAdaptiveModel flag, int[] symbolPrior) {
            this.flag = flag;
            this.symbolPrior = symbolPrior.clone();
            for(int value : this.symbolPrior)
                if(value < 1)
                    throw new IllegalArgumentException("value prior is invalid");
            counts = new int[symbolPrior.length];
        }
    }
}
