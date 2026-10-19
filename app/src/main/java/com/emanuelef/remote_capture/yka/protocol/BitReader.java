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

package com.emanuelef.remote_capture.yka.protocol;

import java.util.Arrays;
import java.util.Objects;

/** MSB-first bounded bit reader used by the YKA MPPC stream. */
public final class BitReader {
    private final byte[] data;
    private final int byteOffset;
    private final int byteLength;
    private final long maxPosition;
    private long position;

    public BitReader(byte[] data) {
        this(Arrays.copyOf(Objects.requireNonNull(data, "data"), data.length),
                0, data.length);
    }

    BitReader(byte[] data, int byteOffset, int byteLength) {
        this(data, byteOffset, byteLength, Long.MAX_VALUE);
    }

    BitReader(byte[] data, int byteOffset, int byteLength, long maxBits) {
        this.data = Objects.requireNonNull(data, "data");
        if(byteOffset < 0 || byteLength < 0
                || byteOffset > data.length - byteLength)
            throw new ProtocolDecodeException("bit reader view is outside input");
        if (maxBits < 0) {
            throw new ProtocolDecodeException("bit reader budget is negative");
        }
        this.byteOffset = byteOffset;
        this.byteLength = byteLength;
        this.maxPosition = Math.min((long) byteLength * 8, maxBits);
    }

    public long getPosition() {
        return position;
    }

    public long getRemaining() {
        return (long)byteLength * 8 - position;
    }

    /** Read at most 63 bits without crossing the input boundary. */
    public long take(int count) {
        if (count < 0 || count > 63) {
            throw new ProtocolDecodeException("bit count is outside the 0..63 range");
        }
        if (getRemaining() < count) {
            throw new ProtocolEndOfInputException("not enough MPPC bits");
        }
        if (position > maxPosition - count) {
            throw new ProtocolDecodeException("MPPC boundary work budget exceeded");
        }
        long value = 0;
        int remaining = count;
        while (remaining > 0) {
            int bitOffset = (int) (position & 7);
            int chunkBits = Math.min(remaining, 8 - bitOffset);
            int current = data[byteOffset + (int) (position >>> 3)] & 0xFF;
            int shift = 8 - bitOffset - chunkBits;
            int mask = (1 << chunkBits) - 1;
            value = (value << chunkBits) | ((current >>> shift) & mask);
            position += chunkBits;
            remaining -= chunkBits;
        }
        return value;
    }

    public long peek(int count) {
        long saved = position;
        try {
            return take(count);
        } finally {
            position = saved;
        }
    }

    public long peekPadded(int count) {
        if (count < 0 || count > 63) {
            throw new ProtocolDecodeException("bit count is outside the 0..63 range");
        }
        int available = (int) Math.min(count, getRemaining());
        return peek(available) << (count - available);
    }
}
