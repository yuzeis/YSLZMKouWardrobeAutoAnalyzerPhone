package com.emanuelef.remote_capture.yka.export;

import java.io.ByteArrayOutputStream;

/** RC-1: a FIFO 32-bit range coder shared by the C2 field models. */
public final class YkaRangeCoder {
    public static final long M32 = 0xFFFFFFFFL;
    public static final long TOP = 1L << 24;
    public static final long BOT = 1L << 16;
    public static final int LIMIT = 65536;

    private YkaRangeCoder() {
    }

    public static final class Encoder {
        private long low;
        private long range = M32;
        private final ByteArrayOutputStream output = new ByteArrayOutputStream();

        public void encode(int cumulative, int frequency, int total) {
            checkInterval(cumulative, frequency, total);
            range /= total;
            low = (low + (long)cumulative * range) & M32;
            range = (range * frequency) & M32;
            normalize();
        }

        public byte[] finish() {
            for(int index = 0; index < 4; index++) {
                output.write((int)(low >>> 24) & 0xFF);
                low = (low << 8) & M32;
            }
            return output.toByteArray();
        }

        public int emittedBytes() {
            return output.size();
        }

        private void normalize() {
            while(true) {
                long sum = (low + range) & M32;
                if(((low ^ sum) & M32) < TOP) {
                    // The leading byte is already determined.
                } else if(range < BOT) {
                    range = (-low) & (BOT - 1);
                } else {
                    return;
                }
                output.write((int)(low >>> 24) & 0xFF);
                range = (range << 8) & M32;
                low = (low << 8) & M32;
            }
        }
    }

    public static final class Decoder {
        private final byte[] buffer;
        private long low;
        private long range = M32;
        private long code;
        private int position;

        public Decoder(byte[] input) {
            buffer = input == null ? new byte[0] : input.clone();
            for(int index = 0; index < 4; index++)
                code = ((code << 8) | nextByte()) & M32;
        }

        public int getFreq(int total) {
            if(total <= 0 || total > LIMIT)
                throw new IllegalArgumentException("range total is invalid");
            range /= total;
            long value = ((code - low) & M32) / range;
            return (int)Math.min(value, total - 1L);
        }

        public void decode(int cumulative, int frequency) {
            if(cumulative < 0 || frequency <= 0
                    || cumulative + frequency > LIMIT)
                throw new IllegalArgumentException("range interval is invalid");
            low = (low + (long)cumulative * range) & M32;
            range = (range * frequency) & M32;
            normalize();
        }

        public int position() {
            return position;
        }

        private int nextByte() {
            if(position >= buffer.length)
                return 0;
            return buffer[position++] & 0xFF;
        }

        private void normalize() {
            while(true) {
                long sum = (low + range) & M32;
                if(((low ^ sum) & M32) < TOP) {
                    // The leading byte is already determined.
                } else if(range < BOT) {
                    range = (-low) & (BOT - 1);
                } else {
                    return;
                }
                code = ((code << 8) | nextByte()) & M32;
                range = (range << 8) & M32;
                low = (low << 8) & M32;
            }
        }
    }

    public static void encodeUniform(Encoder coder, int value, int total) {
        if(value < 0 || value >= total)
            throw new IllegalArgumentException("uniform value is out of range");
        coder.encode(value, 1, total);
    }

    public static int decodeUniform(Decoder coder, int total) {
        int value = coder.getFreq(total);
        coder.decode(value, 1);
        return value;
    }

    private static void checkInterval(int cumulative, int frequency, int total) {
        if(cumulative < 0 || frequency <= 0 || cumulative + frequency > total
                || total <= 0 || total > LIMIT)
            throw new IllegalArgumentException("range interval is invalid");
    }
}
