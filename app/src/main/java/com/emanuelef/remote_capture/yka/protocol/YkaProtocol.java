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
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.CancellationException;
import java.util.concurrent.locks.ReentrantLock;
import java.util.Iterator;
import java.util.LinkedHashMap;

/**
 * Pure-JVM YKA transport decoder.
 *
 * <p>This is a strict port of the protocol-only behavior in the desktop
 * {@code YKAProtocol.py}. Capture parsing and TCP reassembly intentionally stay outside this
 * class. Callers can feed a completed stream, or retain the bytes after
 * {@link FrameParseResult#getConsumed()} when a partial frame is reported.</p>
 */
public final class YkaProtocol {
    private static final int CANCELLATION_CHECK_MASK = 0xFF;
    private static final int INTERRUPTIBLE_COPY_CHUNK_BYTES = 64 * 1024;
    public static final int GAME_SERVICE_PORT = 9227;
    public static final int MAX_TCP_SPAN = 64 * 1024 * 1024;
    public static final int MAX_MPPC_OUTPUT = 64 * 1024 * 1024;
    /**
     * Boundary probing is intentionally fail-closed.  Every candidate starts a fresh MPPC
     * history, so candidates cannot share a decoder state; bound the total suffix work instead
     * of allowing a capture with thousands of plaintext frames to trigger an O(n^2) scan.
     */
    static final int MAX_MPPC_BOUNDARY_CANDIDATES = 256;
    static final int MPPC_BOUNDARY_WORK_MULTIPLIER = 4;
    static final long MAX_MPPC_BOUNDARY_INPUT =
            (long)MPPC_BOUNDARY_WORK_MULTIPLIER * MAX_MPPC_OUTPUT;
    public static final int MAX_FRAME_SIZE = 64 * 1024 * 1024;
    // A byte ceiling alone does not bound the object count for short or empty frames.
    private static final int MAX_COMPACT_FRAMES = 256 * 1024;
    private static final int MAX_PROTOBUF_FIELDS = 256 * 1024;
    private static final String FRAME_COUNT_LIMIT_ERROR =
            "compact frame count exceeds limit: " + MAX_COMPACT_FRAMES;
    private static final byte[] EMPTY_FRAME_PAYLOAD = new byte[0];
    public static final int MPPC_HISTORY_SIZE = 8192;

    private static final BigInteger BIG_INTEGER_SEVEN = BigInteger.valueOf(7);
    private static final BigInteger BIG_INTEGER_TWO_TO_64 = BigInteger.ONE.shiftLeft(64);
    /** Explicitly reviewed non-business tail commands; unknown commands stay fail-closed. */
    private static final Set<Long> RECOVERABLE_PARTIAL_TAIL_COMMAND_IDS =
            Collections.unmodifiableSet(Collections.singleton(786L));

    private YkaProtocol() {
    }

    public static MppcResult decompressMppc(byte[] data) {
        return decompressMppc(data, MAX_MPPC_OUTPUT);
    }

    /** Decode one MPPC byte stream with an absolute 64 MiB safety ceiling. */
    public static MppcResult decompressMppc(byte[] data, int outputLimit) {
        Objects.requireNonNull(data, "data");
        return decompressMppc(data, 0, data.length, outputLimit);
    }

    private static MppcResult decompressMppc(byte[] data, int inputOffset,
                                             int inputLength, int outputLimit) {
        return decompressMppc(data, inputOffset, inputLength, outputLimit, Long.MAX_VALUE);
    }

    private static MppcResult decompressMppc(byte[] data, int inputOffset,
                                             int inputLength, int outputLimit,
                                             long inputBitBudget) {
        Objects.requireNonNull(data, "data");
        if(inputOffset < 0 || inputLength < 0
                || inputOffset > data.length - inputLength)
            throw new ProtocolDecodeException("MPPC input view is outside input");
        if(inputLength > MAX_TCP_SPAN) {
            throw new ProtocolDecodeException("MPPC input exceeds the 64 MiB limit");
        }
        if (outputLimit < 0 || outputLimit > MAX_MPPC_OUTPUT) {
            throw new ProtocolDecodeException(
                    "MPPC output limit must be between 0 and " + MAX_MPPC_OUTPUT + " bytes");
        }

        BitReader reader = new BitReader(data, inputOffset, inputLength, inputBitBudget);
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
                checkInterrupted();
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
                    if((index & 0x3FFF) == 0)
                        checkInterrupted();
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
        long field = readCompactUIntField(data, offset, data.length);
        return new CompactUIntRead(field >>> 32, (int)field);
    }

    /** Upper 32 bits are the unsigned value, lower 32 bits are the next byte offset. */
    private static long readCompactUIntField(byte[] data, int offset, int endOffset) {
        if (offset < 0) {
            throw new ProtocolDecodeException("compact uint offset is negative");
        }
        if (offset >= endOffset) {
            throw new ProtocolEndOfInputException("missing compact uint");
        }
        int first = data[offset] & 0xFF;
        if (first < 0x80) {
            return compactUIntField(first, offset + 1);
        }
        if (first < 0xC0) {
            if (endOffset - offset < 2) {
                throw new ProtocolEndOfInputException("truncated two-byte compact uint");
            }
            int end = offset + 2;
            long value = ((first & 0x3F) << 8) | (data[offset + 1] & 0xFF);
            return compactUIntField(value, end);
        }
        if (first < 0xE0) {
            if (endOffset - offset < 4) {
                throw new ProtocolEndOfInputException("truncated four-byte compact uint");
            }
            int end = offset + 4;
            long value = ((long) (first & 0x1F) << 24)
                    | ((long) (data[offset + 1] & 0xFF) << 16)
                    | ((long) (data[offset + 2] & 0xFF) << 8)
                    | (data[offset + 3] & 0xFFL);
            return compactUIntField(value, end);
        }
        if (first == 0xE0) {
            if (endOffset - offset < 5) {
                throw new ProtocolEndOfInputException("truncated five-byte compact uint");
            }
            int end = offset + 5;
            long value = ((long) (data[offset + 1] & 0xFF) << 24)
                    | ((long) (data[offset + 2] & 0xFF) << 16)
                    | ((long) (data[offset + 3] & 0xFF) << 8)
                    | (data[offset + 4] & 0xFFL);
            return compactUIntField(value, end);
        }
        throw new ProtocolDecodeException(
                String.format(java.util.Locale.ROOT, "invalid compact uint prefix 0x%02x", first));
    }

    private static long compactUIntField(long value, int nextOffset) {
        return (value << 32) | nextOffset;
    }

    public static FrameParseResult parseCompactFrames(byte[] data, String transport) {
        Objects.requireNonNull(data, "data");
        Objects.requireNonNull(transport, "transport");
        return parseCompactFrames(data, data.length, transport);
    }

    private static FrameParseResult parseCompactFrames(byte[] data, int end, String transport) {
        if(end > MAX_TCP_SPAN) {
            throw new ProtocolDecodeException("compact frame input exceeds the 64 MiB limit");
        }
        CompactFrameReader reader = new CompactFrameReader(data, end);
        List<CompactFrame> frames = new ArrayList<>();
        while (reader.readNext()) {
            if (frames.size() == MAX_COMPACT_FRAMES) {
                return new FrameParseResult(Collections.emptyList(), null,
                        reader.frameOffset, FRAME_COUNT_LIMIT_ERROR);
            }
            byte[] body = reader.declaredLength == 0 ? EMPTY_FRAME_PAYLOAD
                    : Arrays.copyOfRange(data, reader.payloadOffset, reader.frameEnd);
            frames.add(new CompactFrame(reader.frameOffset, reader.typeId,
                    reader.declaredLength, body, transport, false));
        }
        PartialCompactFrame partial = null;
        if (reader.partial) {
            partial = new PartialCompactFrame(reader.frameOffset, reader.typeId,
                    reader.declaredLength, Arrays.copyOfRange(data, reader.payloadOffset, end),
                    transport, false);
        }
        return new FrameParseResult(frames, partial, reader.consumed(), reader.error);
    }

    /** Compact frame cursor shared by transport probing and result materialization. */
    private static final class CompactFrameReader {
        final byte[] data;
        final int end;
        int frameOffset;
        int frameEnd;
        int payloadOffset;
        long typeId;
        long declaredLength;
        boolean partial;
        String error;

        CompactFrameReader(byte[] data, int end) {
            this.data = data;
            this.end = end;
        }

        boolean readNext() {
            if (frameEnd == end) {
                return false;
            }
            checkInterrupted();
            frameOffset = frameEnd;
            try {
                long type = readCompactUIntField(data, frameOffset, end);
                typeId = type >>> 32;
                long length = readCompactUIntField(data, (int)type, end);
                declaredLength = length >>> 32;
                payloadOffset = (int)length;
            } catch (ProtocolEndOfInputException | ProtocolDecodeException failure) {
                error = failure.getMessage();
                return false;
            }
            if (declaredLength > MAX_FRAME_SIZE) {
                error = "frame length exceeds limit: " + declaredLength;
                return false;
            }
            if (declaredLength > end - payloadOffset) {
                partial = true;
                return false;
            }
            frameEnd = payloadOffset + (int)declaredLength;
            return true;
        }

        int consumed() {
            return partial ? payloadOffset : frameEnd;
        }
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
                frame.offset, "gamedata_candidate", frame.transport, false);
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
                        "direct", frame.transport, false));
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
                    message.source + ":" + message.transport, false));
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
        // Classify the plaintext prefix without retaining speculative frame payloads or
        // per-frame metadata. Only the offsets eligible for actual probes are needed.
        CompactFrameReader plaintextScan = new CompactFrameReader(payload, payload.length);
        int[] boundaries = new int[MAX_MPPC_BOUNDARY_CANDIDATES];
        int boundaryCount = payload.length == 0 ? 0 : 1;
        int firstPrefixFrameCount = 0;
        int plaintextFrameCount = 0;
        boolean handshake = false;
        boolean keyExchangeSeen = false;
        while (plaintextScan.readNext()) {
            plaintextFrameCount++;
            if (plaintextFrameCount == 1) {
                handshake = isPlaintextHandshake(plaintextScan.typeId, profile);
            }
            if (!keyExchangeSeen && isKeyExchange(plaintextScan.typeId, profile)) {
                keyExchangeSeen = true;
                boundaryCount = 0;
                firstPrefixFrameCount = plaintextFrameCount;
            }
            if (plaintextScan.frameEnd < payload.length && boundaryCount <= boundaries.length) {
                if (boundaryCount < boundaries.length) {
                    boundaries[boundaryCount] = plaintextScan.frameEnd;
                }
                boundaryCount++;
            }
        }
        if (handshake && plaintextScan.frameEnd == payload.length) {
            return decodePlaintextServerStream(reassembly, plaintextFrameCount);
        }
        if (boundaryCount > boundaries.length) {
            return unresolvedServerStream(reassembly, "MPPC boundary candidate budget exceeded");
        }

        Candidate best = null;
        long boundaryInputBits = 0;
        long boundaryInputBudget = Math.min(
                MAX_MPPC_BOUNDARY_INPUT * 8L,
                (long)payload.length * MPPC_BOUNDARY_WORK_MULTIPLIER * 8L);
        boolean boundaryBudgetExceeded = false;
        for (int index = 0; index < boundaryCount; index++) {
            checkInterrupted();
            if (boundaryInputBits >= boundaryInputBudget) {
                boundaryBudgetExceeded = true;
                break;
            }
            int boundary = boundaries[index];
            MppcResult mppc = decompressMppc(payload, boundary,
                    payload.length - boundary, MAX_MPPC_OUTPUT,
                    boundaryInputBudget - boundaryInputBits);
            boundaryInputBits += mppc.bitsConsumed;
            boolean truncatedTail = "truncated MPPC symbol".equals(mppc.error);
            if ((mppc.error != null && !truncatedTail) || mppc.blockCount == 0) {
                if ("MPPC boundary work budget exceeded".equals(mppc.error)) {
                    boundaryBudgetExceeded = true;
                    break;
                }
                continue;
            }
            CompactFrameReader probe = new CompactFrameReader(mppc.data, mppc.data.length);
            int probeFrameCount = 0;
            while (probe.readNext()) {
                probeFrameCount++;
            }
            if (probe.error != null || probeFrameCount == 0) {
                continue;
            }
            Candidate candidate = new Candidate(
                    firstPrefixFrameCount + index + probeFrameCount,
                    mppc.blockCount, boundary, probe.consumed());
            if (best == null || candidate.compareTo(best) > 0) {
                best = candidate;
            }
        }

        if (boundaryBudgetExceeded) {
            return unresolvedServerStream(reassembly, "MPPC boundary candidate budget exceeded");
        }

        if (best == null) {
            if (payload.length != 0 && !handshake) {
                return unresolvedServerStream(reassembly,
                        "unable to establish a plaintext or MPPC boundary");
            }
            return decodePlaintextServerStream(reassembly, plaintextFrameCount);
        }
        if (best.explainedFrames > MAX_COMPACT_FRAMES) {
            return unresolvedServerStream(reassembly, FRAME_COUNT_LIMIT_ERROR);
        }

        MppcResult selectedMppc = decompressMppc(payload, best.boundary,
                payload.length - best.boundary, MAX_MPPC_OUTPUT);
        FrameParseResult selectedParsed = parseCompactFrames(selectedMppc.data, "mppc");

        FrameParseResult plaintext = parseCompactFrames(payload, best.boundary, "plaintext");
        String decodeError = plaintext.error;
        if (plaintext.partial != null) {
            decodeError = "security boundary interrupts a plaintext frame";
        }
        if(decodeError == null && selectedMppc.error != null)
            decodeError = selectedMppc.error;
        if (decodeError == null && (selectedParsed.partial != null
                || selectedParsed.consumed != selectedMppc.data.length)) {
            decodeError = "MPPC output ends in an incomplete compact frame";
        }
        List<CompactFrame> frames = new ArrayList<>(plaintext.frames);
        frames.addAll(selectedParsed.frames);
        boolean recoverableTrailingTruncation =
                "truncated MPPC symbol".equals(selectedMppc.error)
                && selectedMppc.blockCount > 0
                && !selectedParsed.frames.isEmpty()
                && isRecoverableMppcTail(selectedParsed, selectedMppc, profile);
        return new DecodedServerStream(
                reassembly,
                "plaintext+mppc",
                best.boundary,
                payload.length - best.boundary,
                selectedMppc.data.length,
                selectedMppc.blockCount,
                frames,
                selectedParsed.partial,
                decodeError,
                recoverableTrailingTruncation);
    }

    private static DecodedServerStream decodePlaintextServerStream(TcpReassembly reassembly,
                                                                   int frameCount) {
        if (frameCount > MAX_COMPACT_FRAMES) {
            return unresolvedServerStream(reassembly, FRAME_COUNT_LIMIT_ERROR);
        }
        FrameParseResult parsed = parseCompactFrames(reassembly.payload, "plaintext");
        return new DecodedServerStream(reassembly, "plaintext", reassembly.payload.length,
                0, 0, 0, parsed.frames, parsed.partial, parsed.error);
    }

    private static DecodedServerStream unresolvedServerStream(TcpReassembly reassembly,
                                                               String error) {
        return new DecodedServerStream(reassembly, "unresolved", 0, 0, 0, 0,
                Collections.emptyList(), null, error);
    }

    /**
     * A capture may stop after a complete MPPC block while a non-YKA wrapper is
     * being received. Only a fully consumed compact stream, or a partial wrapper
     * whose command id is complete, explicitly allowlisted, and outside every
     * profile business opcode, is recoverable. Unknown or business commands remain
     * fail-closed.
     */
    private static boolean isRecoverableMppcTail(
            FrameParseResult parsed, MppcResult mppc, YkaCompatibilityProfile profile) {
        if (parsed.error != null) return false;
        if (parsed.partial == null) {
            return parsed.consumed == mppc.data.length;
        }
        if (profile == null) return false;
        PartialCompactFrame partial = parsed.partial;
        if (!profile.serverBusinessWrapperTypeIds.contains(partial.getTypeId())) return false;
        if (isBusinessOpcode(profile, partial.getTypeId())) return false;
        Integer commandId = partialWrapperCommandId(partial);
        return commandId != null
                && RECOVERABLE_PARTIAL_TAIL_COMMAND_IDS.contains(commandId.longValue())
                && !isBusinessOpcode(profile, commandId.longValue());
    }

    private static boolean isBusinessOpcode(YkaCompatibilityProfile profile, long commandId) {
        for (Set<Long> opcodes : profile.businessOpcodes.values()) {
            if (opcodes.contains(commandId)) return true;
        }
        return false;
    }

    /** Returns a wrapper command only when its compact length and two-byte id are present. */
    private static Integer partialWrapperCommandId(PartialCompactFrame partial) {
        try {
            byte[] payload = partial.getPayload();
            CompactUIntRead innerLength = readCompactUInt(payload, 0);
            if (innerLength.value < 2
                    || (long) innerLength.nextOffset + innerLength.value
                    != partial.getDeclaredLength()
                    || payload.length < innerLength.nextOffset + 2) {
                return null;
            }
            return (payload[innerLength.nextOffset] & 0xFF)
                    | ((payload[innerLength.nextOffset + 1] & 0xFF) << 8);
        } catch (ProtocolEndOfInputException | ProtocolDecodeException error) {
            return null;
        }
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

    public static VarintRead readProtobufVarint(byte[] data, int offset) {
        Objects.requireNonNull(data, "data");
        if (offset < 0) {
            throw new ProtocolDecodeException("protobuf varint offset is negative");
        }
        long value = 0L;
        int currentOffset = offset;
        for (int count = 0; count < 10; count++) {
            if (currentOffset >= data.length) {
                throw new ProtocolEndOfInputException("truncated protobuf varint");
            }
            int current = data[currentOffset++] & 0xFF;
            // A protobuf uint64 is at most ten bytes; the tenth byte carries only bit 63.
            if (count == 9 && (current & 0x7E) != 0) {
                throw new ProtocolDecodeException("protobuf varint exceeds uint64");
            }
            value |= ((long) (current & 0x7F)) << (count * 7);
            if (current < 0x80) {
                BigInteger unsignedValue = BigInteger.valueOf(value);
                if (value < 0) {
                    unsignedValue = unsignedValue.add(BIG_INTEGER_TWO_TO_64);
                }
                return new VarintRead(unsignedValue, currentOffset);
            }
        }
        throw new ProtocolDecodeException("protobuf varint exceeds 10 bytes");
    }

    public static ProtobufParseResult parseProtobuf(byte[] data) {
        return parseProtobuf(data, MAX_PROTOBUF_FIELDS);
    }

    static ProtobufParseResult parseProtobuf(byte[] data, int maxFields) {
        Objects.requireNonNull(data, "data");
        if(data.length > MAX_FRAME_SIZE) {
            throw new ProtocolDecodeException("protobuf input exceeds the 64 MiB limit");
        }
        List<ProtobufField> fields = new ArrayList<>();
        int position = 0;
        int varintReadCount = 0;
        try {
            while (position < data.length) {
                checkInterrupted();
                if(fields.size() >= maxFields)
                    throw new ProtocolDecodeException(
                            "protobuf field count exceeds limit: " + maxFields);
                varintReadCount++;
                VarintRead key = readProtobufVarint(data, position);
                position = key.nextOffset;
                BigInteger number = key.value.shiftRight(3);
                int wireType = key.value.and(BIG_INTEGER_SEVEN).intValue();
                if (number.signum() == 0) {
                    throw new ProtocolDecodeException("protobuf field number 0 is invalid");
                }

                Object value;
                if (wireType == 0) {
                    varintReadCount++;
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
                    varintReadCount++;
                    VarintRead length = readProtobufVarint(data, position);
                    position = length.nextOffset;
                    BigInteger remaining = BigInteger.valueOf(data.length - position);
                    if (length.value.compareTo(remaining) > 0) {
                        throw new ProtocolEndOfInputException("truncated protobuf bytes field");
                    }
                    int byteLength = length.value.intValue();
                    int end = position + byteLength;
                    value = copyOfRangeInterruptibly(data, position, end);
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
            return new ProtobufParseResult(fields, false, position, error.getMessage(),
                    varintReadCount);
        }
        return new ProtobufParseResult(fields, true, position, null, varintReadCount);
    }

    /**
     * Strict raw-plaintext fallback used only after the caller has bounded an unknown-port
     * probe. Semantic validation remains the caller's responsibility.
     */
    public static DecodedServerStream decodeServerPlaintextStream(
            TcpReassembly reassembly) {
        Objects.requireNonNull(reassembly, "reassembly");
        if(reassembly.gapBytes != 0 || reassembly.conflictBytes != 0) {
            List<String> problems = new ArrayList<>(2);
            if(reassembly.gapBytes != 0)
                problems.add(reassembly.gapBytes + " missing bytes");
            if(reassembly.conflictBytes != 0)
                problems.add(reassembly.conflictBytes + " conflicting bytes");
            return new DecodedServerStream(reassembly, "unresolved", 0, 0, 0, 0,
                    Collections.emptyList(), null,
                    "TCP stream has " + String.join(" and ", problems));
        }
        FrameParseResult parsed = parseCompactFrames(reassembly.payload,
                "plaintext-content-probe");
        return new DecodedServerStream(reassembly, "plaintext-content-probe",
                parsed.consumed, 0, 0, 0, parsed.frames, parsed.partial, parsed.error);
    }

    /**
     * Per-capture, bounded protobuf parse cache. Keys are exact byte-content snapshots;
     * failed parses are cached as well so malformed payloads cannot be reparsed by each
     * parallel candidate. The cache is deliberately not static/global.
     */
    public static final class ProtobufParseCache {
        public static final int DEFAULT_MAX_ENTRIES = 1024;
        public static final long DEFAULT_MAX_INPUT_BYTES = 8L * 1024L * 1024L;
        public static final long DEFAULT_MAX_RETAINED_BYTES = 8L * 1024L * 1024L;
        private final int maxEntries;
        private final long maxInputBytes;
        private final long maxRetainedBytes;
        private long inputBytes;
        private long retainedBytes;
        private long hitCount;
        private long missCount;
        private long parsedVarintCount;
        private final ReentrantLock cacheLock = new ReentrantLock();
        private final LinkedHashMap<ByteKey, ProtobufParseResult> entries =
                new LinkedHashMap<ByteKey, ProtobufParseResult>(16, 0.75f, true);

        public ProtobufParseCache() {
            this(DEFAULT_MAX_ENTRIES, DEFAULT_MAX_INPUT_BYTES, DEFAULT_MAX_RETAINED_BYTES);
        }

        public ProtobufParseCache(int maxEntries, long maxInputBytes) {
            this(maxEntries, maxInputBytes, DEFAULT_MAX_RETAINED_BYTES);
        }

        public ProtobufParseCache(int maxEntries, long maxInputBytes, long maxRetainedBytes) {
            if (maxEntries <= 0 || maxInputBytes <= 0 || maxRetainedBytes <= 0)
                throw new IllegalArgumentException("protobuf cache limits must be positive");
            this.maxEntries = maxEntries;
            this.maxInputBytes = maxInputBytes;
            this.maxRetainedBytes = maxRetainedBytes;
        }

        public ProtobufParseResult parse(byte[] data) {
            Objects.requireNonNull(data, "data");
            acquireLockInterruptibly();
            try {
                checkInterrupted();
                ByteKey lookup = new ByteKey(data);
                ProtobufParseResult hit = entries.get(lookup);
                if (hit != null) {
                    hitCount++;
                    checkInterrupted();
                    return hit;
                }
                missCount++;
                ProtobufParseResult parsed = parseProtobuf(data);
                parsedVarintCount += parsed.getVarintReadCount();
                checkInterrupted();
                if (data.length <= maxInputBytes) {
                    ByteKey key = lookup.retainedCopy();
                    long entryBytes = estimateRetainedBytes(key, parsed);
                    if (entryBytes <= maxRetainedBytes) {
                        entries.put(key, parsed);
                        inputBytes = saturatingAdd(inputBytes, data.length);
                        retainedBytes = saturatingAdd(retainedBytes, entryBytes);
                        trimToBudget();
                    }
                }
                return parsed;
            } finally {
                cacheLock.unlock();
            }
        }

        public int size() {
            acquireLockInterruptibly();
            try { return entries.size(); }
            finally { cacheLock.unlock(); }
        }
        public long inputBytes() {
            acquireLockInterruptibly();
            try { return inputBytes; }
            finally { cacheLock.unlock(); }
        }
        public long retainedBytes() {
            acquireLockInterruptibly();
            try { return retainedBytes; }
            finally { cacheLock.unlock(); }
        }
        public long hitCount() {
            acquireLockInterruptibly();
            try { return hitCount; }
            finally { cacheLock.unlock(); }
        }
        public long missCount() {
            acquireLockInterruptibly();
            try { return missCount; }
            finally { cacheLock.unlock(); }
        }
        public long parsedVarintCount() {
            acquireLockInterruptibly();
            try { return parsedVarintCount; }
            finally { cacheLock.unlock(); }
        }
        public int maxEntries() { return maxEntries; }
        public long maxInputBytes() { return maxInputBytes; }
        public long maxRetainedBytes() { return maxRetainedBytes; }

        private void acquireLockInterruptibly() {
            try {
                cacheLock.lockInterruptibly();
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                throw new CancellationException("YKA protocol parsing cancelled");
            }
        }

        private void trimToBudget() {
            Iterator<Map.Entry<ByteKey, ProtobufParseResult>> iterator =
                    entries.entrySet().iterator();
            while ((entries.size() > maxEntries || inputBytes > maxInputBytes
                    || retainedBytes > maxRetainedBytes)
                    && iterator.hasNext()) {
                Map.Entry<ByteKey, ProtobufParseResult> eldest = iterator.next();
                inputBytes -= eldest.getKey().length;
                retainedBytes -= estimateRetainedBytes(eldest.getKey(), eldest.getValue());
                iterator.remove();
            }
        }

        private static long estimateRetainedBytes(ByteKey key, ProtobufParseResult result) {
            long estimate = 0;
            estimate = saturatingAdd(estimate, 64); // ByteKey, map entry, and key-array header
            estimate = saturatingAdd(estimate, key.length);
            estimate = saturatingAdd(estimate, 40); // ProtobufParseResult
            estimate = saturatingAdd(estimate, 40); // list wrapper and backing array
            for (ProtobufField field : result.fields) {
                estimate = saturatingAdd(estimate, 40); // field object
                estimate = saturatingAdd(estimate, estimateBigInteger(field.number));
                if (field.value instanceof BigInteger) {
                    estimate = saturatingAdd(estimate, estimateBigInteger((BigInteger) field.value));
                } else if (field.value instanceof byte[]) {
                    byte[] payload = (byte[]) field.value;
                    estimate = saturatingAdd(estimate, 16); // byte-array header
                    estimate = saturatingAdd(estimate, payload.length);
                }
            }
            if (result.error != null) {
                estimate = saturatingAdd(estimate, 56); // String and char-array headers
                estimate = saturatingAdd(estimate, saturatingMultiply(result.error.length(), 2L));
            }
            return estimate;
        }

        private static long estimateBigInteger(BigInteger value) {
            long words = ((long) value.bitLength() + 31L) / 32L;
            return saturatingAdd(40L, saturatingMultiply(words, 4L));
        }

        private static long saturatingAdd(long left, long right) {
            if (right > 0 && left > Long.MAX_VALUE - right) return Long.MAX_VALUE;
            return left + right;
        }

        private static long saturatingMultiply(long left, long right) {
            if (left <= 0 || right <= 0) return 0;
            if (left > Long.MAX_VALUE / right) return Long.MAX_VALUE;
            return left * right;
        }
    }

    private static final class ByteKey {
        private final byte[] bytes;
        private final int hash;
        private final int length;

        private ByteKey(byte[] source) {
            bytes = source;
            length = bytes.length;
            hash = Arrays.hashCode(bytes);
        }

        private ByteKey(byte[] source, int hash) {
            bytes = source;
            length = source.length;
            this.hash = hash;
        }

        private ByteKey retainedCopy() {
            return new ByteKey(Arrays.copyOf(bytes, bytes.length), hash);
        }

        @Override public int hashCode() { return hash; }
        @Override public boolean equals(Object other) {
            return other instanceof ByteKey && Arrays.equals(bytes, ((ByteKey) other).bytes);
        }
    }

    private static void checkInterrupted() {
        if(Thread.currentThread().isInterrupted())
            throw new CancellationException("YKA protocol parsing cancelled");
    }

    public static List<BigInteger> protobufVarints(
            ProtobufParseResult parsed, BigInteger fieldNumber) {
        Objects.requireNonNull(parsed, "parsed");
        Objects.requireNonNull(fieldNumber, "fieldNumber");
        List<BigInteger> values = new ArrayList<>();
        for (int index = 0; index < parsed.fields.size(); index++) {
            checkInterruptedPeriodically(index);
            ProtobufField field = parsed.fields.get(index);
            if (field.number.equals(fieldNumber) && field.wireType == 0) {
                values.add((BigInteger) field.value);
            }
        }
        checkInterrupted();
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
        for (int index = 0; index < parsed.fields.size(); index++) {
            checkInterruptedPeriodically(index);
            ProtobufField field = parsed.fields.get(index);
            if (field.number.equals(fieldNumber) && field.wireType == 2) {
                values.add(copyInterruptibly((byte[]) field.value));
            }
        }
        checkInterrupted();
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

    private static void checkInterruptedPeriodically(int index) {
        if((index & CANCELLATION_CHECK_MASK) == 0)
            checkInterrupted();
    }

    private static byte[] copyInterruptibly(byte[] data) {
        return copyOfRangeInterruptibly(data, 0, data.length);
    }

    private static byte[] copyOfRangeInterruptibly(byte[] data, int start, int end) {
        int length = end - start;
        byte[] result = new byte[length];
        for(int offset = 0; offset < length; offset += INTERRUPTIBLE_COPY_CHUNK_BYTES) {
            checkInterrupted();
            int chunkLength = Math.min(INTERRUPTIBLE_COPY_CHUNK_BYTES, length - offset);
            System.arraycopy(data, start + offset, result, offset, chunkLength);
        }
        checkInterrupted();
        return result;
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
            this.data = data;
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
            this(offset, typeId, declaredLength, payload, transport, true);
        }

        private CompactFrame(
                int offset, long typeId, long declaredLength, byte[] payload,
                String transport, boolean copyPayload) {
            this.offset = offset;
            this.typeId = typeId;
            this.declaredLength = declaredLength;
            this.payload = copyPayload ? copy(payload) : payload;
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
            this(commandId, payload, frameOffset, source, transport, true);
        }

        private GameMessage(int commandId, byte[] payload, int frameOffset, String source,
                            String transport, boolean copyPayload) {
            this.commandId = commandId;
            this.payload = copyPayload ? copy(payload) : payload;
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

        private PartialCompactFrame(
                int offset, long typeId, long declaredLength, byte[] payload,
                String transport, boolean copyPayload) {
            super(offset, typeId, declaredLength, payload, transport, copyPayload);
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
            this(streamId, sequenceStart, payload, segmentCount, gapBytes,
                    conflictBytes, true);
        }

        private TcpReassembly(
                int streamId,
                long sequenceStart,
                byte[] payload,
                int segmentCount,
                long gapBytes,
                long conflictBytes,
                boolean copyPayload) {
            this.streamId = streamId;
            this.sequenceStart = sequenceStart;
            Objects.requireNonNull(payload, "payload");
            if(payload.length > MAX_TCP_SPAN) {
                throw new ProtocolDecodeException("TCP payload exceeds the 64 MiB limit");
            }
            this.payload = copyPayload ? copy(payload) : payload;
            this.segmentCount = segmentCount;
            this.gapBytes = gapBytes;
            this.conflictBytes = conflictBytes;
        }

        /**
         * Adopts an already-private TCP reassembly buffer without another full-stream copy.
         * The caller must not mutate the supplied array after this call.
         */
        public static TcpReassembly adoptReassembledStream(
                int streamId,
                long sequenceStart,
                byte[] payload,
                int segmentCount,
                long gapBytes,
                long conflictBytes) {
            return new TcpReassembly(streamId, sequenceStart, payload, segmentCount,
                    gapBytes, conflictBytes, false);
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
        private final boolean recoverableTrailingTruncation;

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
            this(reassembly, transportMode, plaintextBytes, compressedBytes,
                    decompressedBytes, mppcBlocks, frames, partialFrame,
                    decodeError, false);
        }

        private DecodedServerStream(
                TcpReassembly reassembly,
                String transportMode,
                int plaintextBytes,
                int compressedBytes,
                int decompressedBytes,
                int mppcBlocks,
                List<CompactFrame> frames,
                PartialCompactFrame partialFrame,
                String decodeError,
                boolean recoverableTrailingTruncation) {
            this.reassembly = reassembly;
            this.transportMode = transportMode;
            this.plaintextBytes = plaintextBytes;
            this.compressedBytes = compressedBytes;
            this.decompressedBytes = decompressedBytes;
            this.mppcBlocks = mppcBlocks;
            this.frames = Collections.unmodifiableList(new ArrayList<>(frames));
            this.partialFrame = partialFrame;
            this.decodeError = decodeError;
            this.recoverableTrailingTruncation = recoverableTrailingTruncation;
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

        /** True only when complete MPPC blocks/frames precede an in-flight tail symbol. */
        public boolean hasRecoverableTrailingTruncation() {
            return recoverableTrailingTruncation;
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
            this.value = value;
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
        private final int varintReadCount;

        private ProtobufParseResult(
                List<ProtobufField> fields, boolean complete, int consumed, String error,
                int varintReadCount) {
            this.fields = Collections.unmodifiableList(new ArrayList<>(fields));
            this.complete = complete;
            this.consumed = consumed;
            this.error = error;
            this.varintReadCount = varintReadCount;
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

        public int getVarintReadCount() {
            return varintReadCount;
        }
    }

    private static final class Candidate implements Comparable<Candidate> {
        private final int explainedFrames;
        private final int blockCount;
        private final int boundary;
        private final int consumed;

        private Candidate(
                int explainedFrames,
                int blockCount,
                int boundary,
                int consumed) {
            this.explainedFrames = explainedFrames;
            this.blockCount = blockCount;
            this.boundary = boundary;
            this.consumed = consumed;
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
