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
    private long position;

    public BitReader(byte[] data) {
        this.data = Arrays.copyOf(Objects.requireNonNull(data, "data"), data.length);
    }

    public long getPosition() {
        return position;
    }

    public long getRemaining() {
        return (long) data.length * 8 - position;
    }

    /** Read at most 63 bits without crossing the input boundary. */
    public long take(int count) {
        if (count < 0 || count > 63) {
            throw new ProtocolDecodeException("bit count is outside the 0..63 range");
        }
        if (getRemaining() < count) {
            throw new ProtocolEndOfInputException("not enough MPPC bits");
        }
        long value = 0;
        for (int index = 0; index < count; index++) {
            int current = data[(int) (position >>> 3)] & 0xFF;
            int shift = 7 - (int) (position & 7);
            value = (value << 1) | ((current >>> shift) & 1);
            position++;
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
