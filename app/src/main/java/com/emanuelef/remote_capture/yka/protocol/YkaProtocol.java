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

import com.emanuelef.remote_capture.yka.profile.YkaCompatibilityProfile;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Pure-JVM YKA transport decoder.
 *
 * <p>This is a strict port of the protocol-only behavior in the desktop
 * {@code YKAProtocol.py}. Capture parsing and TCP reassembly intentionally stay outside this
 * class. Callers can feed a completed stream, or retain the bytes after
 * {@link FrameParseResult#getConsumed()} when a partial frame is reported.</p>
 */
public final class YkaProtocol {
    public static final int GAME_SERVICE_PORT = 9227;
    public static final int MAX_TCP_SPAN = 64 * 1024 * 1024;
    public static final int MAX_MPPC_OUTPUT = 64 * 1024 * 1024;
    public static final int MAX_FRAME_SIZE = 64 * 1024 * 1024;
    public static final int MPPC_HISTORY_SIZE = 8192;

    private static final BigInteger BIG_INTEGER_SEVEN = BigInteger.valueOf(7);

    private YkaProtocol() {
    }

    public static MppcResult decompressMppc(byte[] data) {
        return decompressMppc(data, MAX_MPPC_OUTPUT);
    }

    /** Decode one MPPC byte stream with an absolute 64 MiB safety ceiling. */
    public static MppcResult decompressMppc(byte[] data, int outputLimit) {
        Objects.requireNonNull(data, "data");
        if(data.length > MAX_TCP_SPAN) {
            throw new ProtocolDecodeException("MPPC input exceeds the 64 MiB limit");
        }
        if (outputLimit < 0 || outputLimit > MAX_MPPC_OUTPUT) {
            throw new ProtocolDecodeException(
                    "MPPC output limit must be between 0 and " + MAX_MPPC_OUTPUT + " bytes");
        }

        BitReader reader = new BitReader(data);
        // One extra byte preserves the desktop oracle's result on a literal that crosses 8 KiB:
        // the offending byte is returned together with the explicit history error.
        byte[] history = new byte[MPPC_HISTORY_SIZE + 1];
        int historyLength = 0;
        int emitted = 0;
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        int blockCount = 0;
        String error = null;

        try {
            while (reader.getRemaining() != 0) {
                if (reader.peek(1) == 0) {
                    byte literal = (byte) reader.take(8);
                    history[historyLength++] = literal;
                    if (historyLength > MPPC_HISTORY_SIZE) {
                        throw new ProtocolDecodeException("MPPC history exceeded 8192 bytes");
                    }
                    checkMppcOutputLimit(output.size(), historyLength - emitted, outputLimit);
                    continue;
                }
                if (reader.peek(2) == 0b10) {
                    byte literal = (byte) ((reader.take(9) & 0x7F) | 0x80);
                    history[historyLength++] = literal;
                    if (historyLength > MPPC_HISTORY_SIZE) {
                        throw new ProtocolDecodeException("MPPC history exceeded 8192 bytes");
                    }
                    checkMppcOutputLimit(output.size(), historyLength - emitted, outputLimit);
                    continue;
                }

                int offset;
                if (reader.peek(4) == 0b1111) {
                    offset = (int) (reader.take(10) & 0x3F);
                    if (offset == 0) {
                        int padding = (int) ((-reader.getPosition()) & 7);
                        if (padding != 0) {
                            reader.take(padding);
                        }
                        output.write(history, emitted, historyLength - emitted);
                        blockCount++;
                        if (historyLength == MPPC_HISTORY_SIZE) {
                            historyLength = 0;
                            emitted = 0;
                        } else {
                            emitted = historyLength;
                        }
                        continue;
                    }
                } else if (reader.peek(3) == 0b111) {
                    offset = (int) ((reader.take(12) & 0xFF) + 64);
                } else if (reader.peek(2) == 0b11) {
                    offset = (int) ((reader.take(16) & 0x1FFF) + 320);
                } else {
                    throw new ProtocolDecodeException("invalid MPPC offset prefix");
                }

                long prefix = reader.peekPadded(24);
                int length;
                if (prefix < 0x800000L) {
                    reader.take(1);
                    length = 3;
                } else if (prefix < 0xC00000L) {
                    length = 4 | (int) (reader.take(4) & 0x03);
                } else if (prefix < 0xE00000L) {
                    length = 8 | (int) (reader.take(6) & 0x07);
                } else if (prefix < 0xF00000L) {
                    length = 16 | (int) (reader.take(8) & 0x0F);
                } else if (prefix < 0xF80000L) {
                    length = 32 | (int) (reader.take(10) & 0x1F);
                } else if (prefix < 0xFC0000L) {
                    length = 64 | (int) (reader.take(12) & 0x3F);
                } else if (prefix < 0xFE0000L) {
                    length = 128 | (int) (reader.take(14) & 0x7F);
                } else if (prefix < 0xFF0000L) {
                    length = 256 | (int) (reader.take(16) & 0xFF);
                } else if (prefix < 0xFF8000L) {
                    length = 512 | (int) (reader.take(18) & 0x1FF);
                } else if (prefix < 0xFFC000L) {
                    length = 1024 | (int) (reader.take(20) & 0x3FF);
                } else if (prefix < 0xFFE000L) {
                    length = 2048 | (int) (reader.take(22) & 0x7FF);
                } else if (prefix < 0xFFF000L) {
                    length = 4096 | (int) (reader.take(24) & 0xFFF);
                } else {
                    throw new ProtocolDecodeException("invalid MPPC length prefix");
                }

                if (offset <= 0 || offset > historyLength
                        || historyLength + length > MPPC_HISTORY_SIZE) {
                    throw new ProtocolDecodeException(
                            "invalid MPPC history reference (offset=" + offset
                                    + ", length=" + length + ", history=" + historyLength + ")");
                }
                for (int index = 0; index < length; index++) {
                    history[historyLength] = history[historyLength - offset];
                    historyLength++;
                }
                checkMppcOutputLimit(output.size(), historyLength - emitted, outputLimit);
            }
        } catch (ProtocolEndOfInputException truncated) {
            error = "truncated MPPC symbol";
        } catch (ProtocolDecodeException invalid) {
            error = invalid.getMessage();
        }

        output.write(history, emitted, historyLength - emitted);
        return new MppcResult(output.toByteArray(), blockCount, reader.getPosition(), error);
    }

    private static void checkMppcOutputLimit(int outputLength, int pending, int outputLimit) {
        if ((long) outputLength + pending > outputLimit) {
            throw new ProtocolDecodeException(
                    "MPPC output exceeds the " + outputLimit + "-byte limit");
        }
    }

    public static CompactUIntRead readCompactUInt(byte[] data, int offset) {
        Objects.requireNonNull(data, "data");
        if (offset < 0) {
            throw new ProtocolDecodeException("compact uint offset is negative");
        }
        if (offset >= data.length) {
            throw new ProtocolEndOfInputException("missing compact uint");
        }
        int first = data[offset] & 0xFF;
        if (first < 0x80) {
            return new CompactUIntRead(first, offset + 1);
        }
        if (first < 0xC0) {
            if (data.length - offset < 2) {
                throw new ProtocolEndOfInputException("truncated two-byte compact uint");
            }
            int end = offset + 2;
            return new CompactUIntRead(((first & 0x3F) << 8) | (data[offset + 1] & 0xFF), end);
        }
        if (first < 0xE0) {
            if (data.length - offset < 4) {
                throw new ProtocolEndOfInputException("truncated four-byte compact uint");
            }
            int end = offset + 4;
            long value = ((long) (first & 0x1F) << 24)
                    | ((long) (data[offset + 1] & 0xFF) << 16)
                    | ((long) (data[offset + 2] & 0xFF) << 8)
                    | (data[offset + 3] & 0xFFL);
            return new CompactUIntRead(value, end);
        }
        if (first == 0xE0) {
            if (data.length - offset < 5) {
                throw new ProtocolEndOfInputException("truncated five-byte compact uint");
            }
            int end = offset + 5;
            long value = ((long) (data[offset + 1] & 0xFF) << 24)
                    | ((long) (data[offset + 2] & 0xFF) << 16)
                    | ((long) (data[offset + 3] & 0xFF) << 8)
                    | (data[offset + 4] & 0xFFL);
            return new CompactUIntRead(value, end);
        }
        throw new ProtocolDecodeException(
                String.format(java.util.Locale.ROOT, "invalid compact uint prefix 0x%02x", first));
    }

    public static FrameParseResult parseCompactFrames(byte[] data, String transport) {
        Objects.requireNonNull(data, "data");
        Objects.requireNonNull(transport, "transport");
        if(data.length > MAX_TCP_SPAN) {
            throw new ProtocolDecodeException("compact frame input exceeds the 64 MiB limit");
        }
        List<CompactFrame> frames = new ArrayList<>();
        int position = 0;
        while (position < data.length) {
            int frameOffset = position;
            long typeId;
            long declaredLength;
            try {
                CompactUIntRead type = readCompactUInt(data, position);
                typeId = type.getValue();
                position = type.getNextOffset();
                CompactUIntRead length = readCompactUInt(data, position);
                declaredLength = length.getValue();
                position = length.getNextOffset();
            } catch (ProtocolEndOfInputException | ProtocolDecodeException error) {
                return new FrameParseResult(frames, null, frameOffset, error.getMessage());
            }
            if (declaredLength > MAX_FRAME_SIZE) {
                return new FrameParseResult(
                        frames, null, frameOffset,
                        "frame length exceeds limit: " + declaredLength);
            }
            long payloadEndLong = (long) position + declaredLength;
            if (payloadEndLong > data.length) {
                return new FrameParseResult(
                        frames,
                        new PartialCompactFrame(
                                frameOffset, typeId, declaredLength,
                                Arrays.copyOfRange(data, position, data.length), transport),
                        position,
                        null);
            }
            int payloadEnd = (int) payloadEndLong;
            frames.add(new CompactFrame(
                    frameOffset, typeId, declaredLength,
                    Arrays.copyOfRange(data, position, payloadEnd), transport));
            position = payloadEnd;
        }
        return new FrameParseResult(frames, null, position, null);
    }

    /** Unwrap outer game-data frame type 34 into its little-endian command id and payload. */
    public static GameMessage unwrapGameData(CompactFrame frame) {
        Objects.requireNonNull(frame, "frame");
        if(frame.typeId != 34)
            return null;
        CompactUIntRead length;
        try {
            length = readCompactUInt(frame.payload, 0);
        } catch(ProtocolEndOfInputException | ProtocolDecodeException error) {
            throw new ProtocolDecodeException("invalid game-data wrapper: " + error.getMessage());
        }
        long payloadEnd = (long)length.nextOffset + length.value;
        if(length.value < 2 || payloadEnd != frame.payload.length)
            throw new ProtocolDecodeException("invalid game-data wrapper length");
        int commandId = (frame.payload[length.nextOffset] & 0xFF)
                | ((frame.payload[length.nextOffset + 1] & 0xFF) << 8);
        return new GameMessage(commandId,
                Arrays.copyOfRange(frame.payload, length.nextOffset + 2, frame.payload.length),
                frame.offset, "gamedata_candidate", frame.transport);
    }

    /** Return only verified wrapped messages or explicitly permitted direct command frames. */
    public static List<GameMessage> gameMessages(List<CompactFrame> frames,
                                                  Set<Long> directCommandIds) {
        Objects.requireNonNull(frames, "frames");
        Objects.requireNonNull(directCommandIds, "directCommandIds");
        ArrayList<GameMessage> messages = new ArrayList<>();
        for(CompactFrame frame : frames) {
            GameMessage wrapped = unwrapGameData(frame);
            if(wrapped != null) {
                messages.add(wrapped);
            } else if(directCommandIds.contains(frame.typeId)) {
                messages.add(new GameMessage((int)frame.typeId, frame.payload, frame.offset,
                        "direct", frame.transport));
            }
        }
        return Collections.unmodifiableList(messages);
    }

    /** Normalize wrapped and allowed-direct messages into command-id compact-frame views. */
    public static List<CompactFrame> normalizeGameFrames(List<CompactFrame> frames,
                                                          Set<Long> directCommandIds) {
        ArrayList<CompactFrame> normalized = new ArrayList<>();
        for(GameMessage message : gameMessages(frames, directCommandIds)) {
            normalized.add(new CompactFrame(message.frameOffset, message.commandId,
                    message.payload.length, message.payload,
                    message.source + ":" + message.transport));
        }
        return Collections.unmodifiableList(normalized);
    }

    public static DecodedServerStream decodeServerStream(TcpReassembly reassembly) {
        return decodeServerStream(reassembly, null);
    }

    public static DecodedServerStream decodeServerStream(
            TcpReassembly reassembly, YkaCompatibilityProfile profile) {
        Objects.requireNonNull(reassembly, "reassembly");
        if (reassembly.gapBytes != 0 || reassembly.conflictBytes != 0) {
            List<String> problems = new ArrayList<>(2);
            if (reassembly.gapBytes != 0) {
                problems.add(reassembly.gapBytes + " missing bytes");
            }
            if (reassembly.conflictBytes != 0) {
                problems.add(reassembly.conflictBytes + " conflicting bytes");
            }
            return new DecodedServerStream(
                    reassembly, "unresolved", 0, 0, 0, 0,
                    Collections.emptyList(), null,
                    "TCP stream has " + String.join(" and ", problems));
        }

        byte[] payload = reassembly.payload;
        FrameParseResult wholePlaintext = parseCompactFrames(payload, "plaintext");
        boolean confidentWholePlaintext = !wholePlaintext.frames.isEmpty()
                && (isPlaintextHandshake(wholePlaintext.frames.get(0).typeId, profile)
                || profile != null)
                && wholePlaintext.error == null
                && wholePlaintext.partial == null
                && wholePlaintext.consumed == payload.length;
        if (confidentWholePlaintext) {
            return new DecodedServerStream(
                    reassembly, "plaintext", payload.length, 0, 0, 0,
                    wholePlaintext.frames, null, null);
        }

        List<Boundary> plaintextBoundaries = plaintextBoundaries(payload);
        Map<Integer, Integer> prefixFrameCounts = new HashMap<>();
        prefixFrameCounts.put(0, 0);
        int firstKeyExchange = -1;
        for (int index = 0; index < plaintextBoundaries.size(); index++) {
            Boundary boundary = plaintextBoundaries.get(index);
            prefixFrameCounts.put(boundary.end, index + 1);
            if (firstKeyExchange < 0 && isKeyExchange(boundary.typeId, profile)) {
                firstKeyExchange = index;
            }
        }

        List<Integer> candidateBoundaries = new ArrayList<>();
        if (firstKeyExchange < 0) {
            candidateBoundaries.add(0);
            for (Boundary boundary : plaintextBoundaries) candidateBoundaries.add(boundary.end);
        } else {
            for (int index = firstKeyExchange; index < plaintextBoundaries.size(); index++) {
                candidateBoundaries.add(plaintextBoundaries.get(index).end);
            }
        }

        Candidate best = null;
        for (int boundary : candidateBoundaries) {
            if (boundary >= payload.length) {
                continue;
            }
            MppcResult mppc = decompressMppc(Arrays.copyOfRange(payload, boundary, payload.length));
            if (mppc.error != null || mppc.blockCount == 0) {
                continue;
            }
            FrameParseResult parsed = parseCompactFrames(mppc.data, "mppc");
            if (parsed.error != null || parsed.frames.isEmpty()) {
                continue;
            }
            Candidate candidate = new Candidate(
                    prefixFrameCounts.get(boundary) + parsed.frames.size(),
                    mppc.blockCount, boundary, parsed.consumed, mppc, parsed);
            if (best == null || candidate.compareTo(best) > 0) {
                best = candidate;
            }
        }

        if (best == null) {
            boolean confidentPlaintext = !wholePlaintext.frames.isEmpty()
                    && (isPlaintextHandshake(wholePlaintext.frames.get(0).typeId, profile)
                    || profile != null);
            if (payload.length != 0 && !confidentPlaintext) {
                return new DecodedServerStream(
                        reassembly, "unresolved", 0, 0, 0, 0,
                        Collections.emptyList(), null,
                        "unable to establish a plaintext or MPPC boundary");
            }
            return new DecodedServerStream(
                    reassembly, "plaintext", payload.length, 0, 0, 0,
                    wholePlaintext.frames, wholePlaintext.partial, wholePlaintext.error);
        }

        FrameParseResult plaintext = parseCompactFrames(
                Arrays.copyOfRange(payload, 0, best.boundary), "plaintext");
        String decodeError = plaintext.error;
        if (plaintext.partial != null) {
            decodeError = "security boundary interrupts a plaintext frame";
        }
        if (decodeError == null && (best.parsed.partial != null
                || best.parsed.consumed != best.mppc.data.length)) {
            decodeError = "MPPC output ends in an incomplete compact frame";
        }
        List<CompactFrame> frames = new ArrayList<>(plaintext.frames);
        frames.addAll(best.parsed.frames);
        return new DecodedServerStream(
                reassembly,
                "plaintext+mppc",
                best.boundary,
                payload.length - best.boundary,
                best.mppc.data.length,
                best.mppc.blockCount,
                frames,
                best.parsed.partial,
                decodeError);
    }

    public static DecodedClientStream decodeClientStream(TcpReassembly reassembly) {
        Objects.requireNonNull(reassembly, "reassembly");
        if (reassembly.gapBytes != 0 || reassembly.conflictBytes != 0) {
            List<String> problems = new ArrayList<>(2);
            if (reassembly.gapBytes != 0) {
                problems.add(reassembly.gapBytes + " missing bytes");
            }
            if (reassembly.conflictBytes != 0) {
                problems.add(reassembly.conflictBytes + " conflicting bytes");
            }
            return new DecodedClientStream(
                    reassembly, "unresolved", Collections.emptyList(), null,
                    "TCP stream has " + String.join(" and ", problems));
        }
        FrameParseResult parsed = parseCompactFrames(reassembly.payload, "plaintext");
        return new DecodedClientStream(
                reassembly, "plaintext", parsed.frames, parsed.partial, parsed.error);
    }

    private static boolean isPlaintextHandshake(long typeId,
                                                YkaCompatibilityProfile profile) {
        return profile == null ? typeId == 1 || typeId == 68
                : profile.serverHandshakeTypeIds.contains(typeId);
    }

    private static boolean isKeyExchange(long typeId,
                                         YkaCompatibilityProfile profile) {
        return profile == null ? typeId == 2 : profile.keyExchangeTypeIds.contains(typeId);
    }

    private static List<Boundary> plaintextBoundaries(byte[] data) {
        List<Boundary> boundaries = new ArrayList<>();
        int position = 0;
        while (position < data.length) {
            try {
                CompactUIntRead type = readCompactUInt(data, position);
                CompactUIntRead length = readCompactUInt(data, type.nextOffset);
                if (length.value > MAX_FRAME_SIZE) {
                    break;
                }
                long frameEnd = (long) length.nextOffset + length.value;
                if (frameEnd > data.length) {
                    break;
                }
                boundaries.add(new Boundary((int) frameEnd, type.value));
                position = (int) frameEnd;
            } catch (ProtocolEndOfInputException | ProtocolDecodeException ignored) {
                break;
            }
        }
        return boundaries;
    }

    public static VarintRead readProtobufVarint(byte[] data, int offset) {
        Objects.requireNonNull(data, "data");
        if (offset < 0) {
            throw new ProtocolDecodeException("protobuf varint offset is negative");
        }
        BigInteger value = BigInteger.ZERO;
        int currentOffset = offset;
        int shift = 0;
        for (int count = 0; count < 10; count++) {
            if (currentOffset >= data.length) {
                throw new ProtocolEndOfInputException("truncated protobuf varint");
            }
            int current = data[currentOffset++] & 0xFF;
            value = value.or(BigInteger.valueOf(current & 0x7F).shiftLeft(shift));
            if (current < 0x80) {
                return new VarintRead(value, currentOffset);
            }
            shift += 7;
        }
        throw new ProtocolDecodeException("protobuf varint exceeds 10 bytes");
    }

    public static ProtobufParseResult parseProtobuf(byte[] data) {
        Objects.requireNonNull(data, "data");
        if(data.length > MAX_FRAME_SIZE) {
            throw new ProtocolDecodeException("protobuf input exceeds the 64 MiB limit");
        }
        List<ProtobufField> fields = new ArrayList<>();
        int position = 0;
        try {
            while (position < data.length) {
                VarintRead key = readProtobufVarint(data, position);
                position = key.nextOffset;
                BigInteger number = key.value.shiftRight(3);
                int wireType = key.value.and(BIG_INTEGER_SEVEN).intValue();
                if (number.signum() == 0) {
                    throw new ProtocolDecodeException("protobuf field number 0 is invalid");
                }

                Object value;
                if (wireType == 0) {
                    VarintRead varint = readProtobufVarint(data, position);
                    value = varint.value;
                    position = varint.nextOffset;
                } else if (wireType == 1) {
                    if (data.length - position < 8) {
                        throw new ProtocolEndOfInputException("truncated protobuf fixed64");
                    }
                    int end = position + 8;
                    value = littleEndianUnsigned(data, position, 8);
                    position = end;
                } else if (wireType == 2) {
                    VarintRead length = readProtobufVarint(data, position);
                    position = length.nextOffset;
                    BigInteger remaining = BigInteger.valueOf(data.length - position);
                    if (length.value.compareTo(remaining) > 0) {
                        throw new ProtocolEndOfInputException("truncated protobuf bytes field");
                    }
                    int byteLength = length.value.intValueExact();
                    int end = position + byteLength;
                    value = Arrays.copyOfRange(data, position, end);
                    position = end;
                } else if (wireType == 5) {
                    if (data.length - position < 4) {
                        throw new ProtocolEndOfInputException("truncated protobuf fixed32");
                    }
                    int end = position + 4;
                    value = littleEndianUnsigned(data, position, 4);
                    position = end;
                } else {
                    throw new ProtocolDecodeException(
                            "unsupported protobuf wire type " + wireType);
                }
                fields.add(new ProtobufField(number, wireType, value));
            }
        } catch (ProtocolEndOfInputException | ProtocolDecodeException error) {
            return new ProtobufParseResult(fields, false, position, error.getMessage());
        }
        return new ProtobufParseResult(fields, true, position, null);
    }

    public static List<BigInteger> protobufVarints(
            ProtobufParseResult parsed, BigInteger fieldNumber) {
        Objects.requireNonNull(parsed, "parsed");
        Objects.requireNonNull(fieldNumber, "fieldNumber");
        List<BigInteger> values = new ArrayList<>();
        for (ProtobufField field : parsed.fields) {
            if (field.number.equals(fieldNumber) && field.wireType == 0) {
                values.add((BigInteger) field.value);
            }
        }
        return Collections.unmodifiableList(values);
    }

    public static List<BigInteger> protobufVarints(
            ProtobufParseResult parsed, long fieldNumber) {
        return protobufVarints(parsed, BigInteger.valueOf(fieldNumber));
    }

    public static List<byte[]> protobufBytes(ProtobufParseResult parsed, BigInteger fieldNumber) {
        Objects.requireNonNull(parsed, "parsed");
        Objects.requireNonNull(fieldNumber, "fieldNumber");
        List<byte[]> values = new ArrayList<>();
        for (ProtobufField field : parsed.fields) {
            if (field.number.equals(fieldNumber) && field.wireType == 2) {
                values.add(Arrays.copyOf((byte[]) field.value, ((byte[]) field.value).length));
            }
        }
        return Collections.unmodifiableList(values);
    }

    public static List<byte[]> protobufBytes(ProtobufParseResult parsed, long fieldNumber) {
        return protobufBytes(parsed, BigInteger.valueOf(fieldNumber));
    }

    private static BigInteger littleEndianUnsigned(byte[] data, int offset, int length) {
        byte[] bigEndian = new byte[length];
        for (int index = 0; index < length; index++) {
            bigEndian[length - index - 1] = data[offset + index];
        }
        return new BigInteger(1, bigEndian);
    }

    private static byte[] copy(byte[] data) {
        return Arrays.copyOf(data, data.length);
    }

    public static final class CompactUIntRead {
        private final long value;
        private final int nextOffset;

        private CompactUIntRead(long value, int nextOffset) {
            this.value = value;
            this.nextOffset = nextOffset;
        }

        public long getValue() {
            return value;
        }

        public int getNextOffset() {
            return nextOffset;
        }
    }

    public static final class VarintRead {
        private final BigInteger value;
        private final int nextOffset;

        private VarintRead(BigInteger value, int nextOffset) {
            this.value = value;
            this.nextOffset = nextOffset;
        }

        public BigInteger getValue() {
            return value;
        }

        public int getNextOffset() {
            return nextOffset;
        }
    }

    public static final class MppcResult {
        private final byte[] data;
        private final int blockCount;
        private final long bitsConsumed;
        private final String error;

        private MppcResult(byte[] data, int blockCount, long bitsConsumed, String error) {
            this.data = copy(data);
            this.blockCount = blockCount;
            this.bitsConsumed = bitsConsumed;
            this.error = error;
        }

        public byte[] getData() {
            return copy(data);
        }

        public int getBlockCount() {
            return blockCount;
        }

        public long getBitsConsumed() {
            return bitsConsumed;
        }

        public String getError() {
            return error;
        }
    }

    public static class CompactFrame {
        private final int offset;
        private final long typeId;
        private final long declaredLength;
        private final byte[] payload;
        private final String transport;

        private CompactFrame(
                int offset, long typeId, long declaredLength, byte[] payload, String transport) {
            this.offset = offset;
            this.typeId = typeId;
            this.declaredLength = declaredLength;
            this.payload = copy(payload);
            this.transport = transport;
        }

        public int getOffset() {
            return offset;
        }

        public long getTypeId() {
            return typeId;
        }

        public long getDeclaredLength() {
            return declaredLength;
        }

        public byte[] getPayload() {
            return copy(payload);
        }

        public String getTransport() {
            return transport;
        }
    }

    /** Creates a normalized frame view for compatibility/content fallback resolvers. */
    public static CompactFrame normalizedFrame(int offset, long typeId, byte[] payload,
                                               String transport) {
        return new CompactFrame(offset, typeId, payload == null ? 0 : payload.length,
                payload == null ? new byte[0] : payload, transport == null ? "direct" : transport);
    }

    public static final class GameMessage {
        private final int commandId;
        private final byte[] payload;
        private final int frameOffset;
        private final String source;
        private final String transport;

        private GameMessage(int commandId, byte[] payload, int frameOffset, String source,
                            String transport) {
            this.commandId = commandId;
            this.payload = copy(payload);
            this.frameOffset = frameOffset;
            this.source = source;
            this.transport = transport;
        }

        public int getCommandId() {
            return commandId;
        }

        public byte[] getPayload() {
            return copy(payload);
        }

        public int getFrameOffset() {
            return frameOffset;
        }

        public String getSource() {
            return source;
        }

        public String getTransport() {
            return transport;
        }
    }

    public static final class PartialCompactFrame extends CompactFrame {
        private PartialCompactFrame(
                int offset, long typeId, long declaredLength, byte[] payload, String transport) {
            super(offset, typeId, declaredLength, payload, transport);
        }
    }

    public static final class FrameParseResult {
        private final List<CompactFrame> frames;
        private final PartialCompactFrame partial;
        private final int consumed;
        private final String error;

        private FrameParseResult(
                List<CompactFrame> frames,
                PartialCompactFrame partial,
                int consumed,
                String error) {
            this.frames = Collections.unmodifiableList(new ArrayList<>(frames));
            this.partial = partial;
            this.consumed = consumed;
            this.error = error;
        }

        public List<CompactFrame> getFrames() {
            return frames;
        }

        public PartialCompactFrame getPartial() {
            return partial;
        }

        public int getConsumed() {
            return consumed;
        }

        public String getError() {
            return error;
        }
    }

    /** Metadata-only stream input. Packet parsing and segment reassembly are intentionally external. */
    public static final class TcpReassembly {
        private final int streamId;
        private final long sequenceStart;
        private final byte[] payload;
        private final int segmentCount;
        private final long gapBytes;
        private final long conflictBytes;

        public TcpReassembly(
                int streamId,
                long sequenceStart,
                byte[] payload,
                int segmentCount,
                long gapBytes,
                long conflictBytes) {
            this.streamId = streamId;
            this.sequenceStart = sequenceStart;
            Objects.requireNonNull(payload, "payload");
            if(payload.length > MAX_TCP_SPAN) {
                throw new ProtocolDecodeException("TCP payload exceeds the 64 MiB limit");
            }
            this.payload = copy(payload);
            this.segmentCount = segmentCount;
            this.gapBytes = gapBytes;
            this.conflictBytes = conflictBytes;
        }

        public int getStreamId() {
            return streamId;
        }

        public long getSequenceStart() {
            return sequenceStart;
        }

        public byte[] getPayload() {
            return copy(payload);
        }

        public int getSegmentCount() {
            return segmentCount;
        }

        public long getGapBytes() {
            return gapBytes;
        }

        public long getConflictBytes() {
            return conflictBytes;
        }
    }

    public static final class DecodedServerStream {
        private final TcpReassembly reassembly;
        private final String transportMode;
        private final int plaintextBytes;
        private final int compressedBytes;
        private final int decompressedBytes;
        private final int mppcBlocks;
        private final List<CompactFrame> frames;
        private final PartialCompactFrame partialFrame;
        private final String decodeError;

        private DecodedServerStream(
                TcpReassembly reassembly,
                String transportMode,
                int plaintextBytes,
                int compressedBytes,
                int decompressedBytes,
                int mppcBlocks,
                List<CompactFrame> frames,
                PartialCompactFrame partialFrame,
                String decodeError) {
            this.reassembly = reassembly;
            this.transportMode = transportMode;
            this.plaintextBytes = plaintextBytes;
            this.compressedBytes = compressedBytes;
            this.decompressedBytes = decompressedBytes;
            this.mppcBlocks = mppcBlocks;
            this.frames = Collections.unmodifiableList(new ArrayList<>(frames));
            this.partialFrame = partialFrame;
            this.decodeError = decodeError;
        }

        public TcpReassembly getReassembly() {
            return reassembly;
        }

        public String getTransportMode() {
            return transportMode;
        }

        public int getPlaintextBytes() {
            return plaintextBytes;
        }

        public int getCompressedBytes() {
            return compressedBytes;
        }

        public int getDecompressedBytes() {
            return decompressedBytes;
        }

        public int getMppcBlocks() {
            return mppcBlocks;
        }

        public List<CompactFrame> getFrames() {
            return frames;
        }

        public PartialCompactFrame getPartialFrame() {
            return partialFrame;
        }

        public String getDecodeError() {
            return decodeError;
        }
    }

    public static final class DecodedClientStream {
        private final TcpReassembly reassembly;
        private final String transportMode;
        private final List<CompactFrame> frames;
        private final PartialCompactFrame partialFrame;
        private final String decodeError;

        private DecodedClientStream(
                TcpReassembly reassembly,
                String transportMode,
                List<CompactFrame> frames,
                PartialCompactFrame partialFrame,
                String decodeError) {
            this.reassembly = reassembly;
            this.transportMode = transportMode;
            this.frames = Collections.unmodifiableList(new ArrayList<>(frames));
            this.partialFrame = partialFrame;
            this.decodeError = decodeError;
        }

        public TcpReassembly getReassembly() {
            return reassembly;
        }

        public String getTransportMode() {
            return transportMode;
        }

        public List<CompactFrame> getFrames() {
            return frames;
        }

        public PartialCompactFrame getPartialFrame() {
            return partialFrame;
        }

        public String getDecodeError() {
            return decodeError;
        }
    }

    public static final class ProtobufField {
        private final BigInteger number;
        private final int wireType;
        private final Object value;

        private ProtobufField(BigInteger number, int wireType, Object value) {
            this.number = number;
            this.wireType = wireType;
            this.value = value instanceof byte[] ? copy((byte[]) value) : value;
        }

        public BigInteger getNumber() {
            return number;
        }

        public int getWireType() {
            return wireType;
        }

        public BigInteger getIntegerValue() {
            if (!(value instanceof BigInteger)) {
                throw new IllegalStateException("protobuf field does not contain an integer");
            }
            return (BigInteger) value;
        }

        public byte[] getBytesValue() {
            if (!(value instanceof byte[])) {
                throw new IllegalStateException("protobuf field does not contain bytes");
            }
            return copy((byte[]) value);
        }
    }

    public static final class ProtobufParseResult {
        private final List<ProtobufField> fields;
        private final boolean complete;
        private final int consumed;
        private final String error;

        private ProtobufParseResult(
                List<ProtobufField> fields, boolean complete, int consumed, String error) {
            this.fields = Collections.unmodifiableList(new ArrayList<>(fields));
            this.complete = complete;
            this.consumed = consumed;
            this.error = error;
        }

        public List<ProtobufField> getFields() {
            return fields;
        }

        public boolean isComplete() {
            return complete;
        }

        public int getConsumed() {
            return consumed;
        }

        public String getError() {
            return error;
        }
    }

    private static final class Boundary {
        private final int end;
        private final long typeId;

        private Boundary(int end, long typeId) {
            this.end = end;
            this.typeId = typeId;
        }
    }

    private static final class Candidate implements Comparable<Candidate> {
        private final int explainedFrames;
        private final int blockCount;
        private final int boundary;
        private final int consumed;
        private final MppcResult mppc;
        private final FrameParseResult parsed;

        private Candidate(
                int explainedFrames,
                int blockCount,
                int boundary,
                int consumed,
                MppcResult mppc,
                FrameParseResult parsed) {
            this.explainedFrames = explainedFrames;
            this.blockCount = blockCount;
            this.boundary = boundary;
            this.consumed = consumed;
            this.mppc = mppc;
            this.parsed = parsed;
        }

        @Override
        public int compareTo(Candidate other) {
            int comparison = Integer.compare(explainedFrames, other.explainedFrames);
            if (comparison == 0) {
                comparison = Integer.compare(blockCount, other.blockCount);
            }
            if (comparison == 0) {
                comparison = Integer.compare(boundary, other.boundary);
            }
            if (comparison == 0) {
                comparison = Integer.compare(consumed, other.consumed);
            }
            return comparison;
        }
    }
}
