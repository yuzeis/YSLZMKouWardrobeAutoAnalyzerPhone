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

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNotSame;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import com.emanuelef.remote_capture.yka.protocol.YkaProtocol.CompactFrame;
import com.emanuelef.remote_capture.yka.protocol.YkaProtocol.DecodedClientStream;
import com.emanuelef.remote_capture.yka.protocol.YkaProtocol.DecodedServerStream;
import com.emanuelef.remote_capture.yka.protocol.YkaProtocol.FrameParseResult;
import com.emanuelef.remote_capture.yka.protocol.YkaProtocol.MppcResult;
import com.emanuelef.remote_capture.yka.protocol.YkaProtocol.ProtobufField;
import com.emanuelef.remote_capture.yka.protocol.YkaProtocol.ProtobufParseResult;
import com.emanuelef.remote_capture.yka.protocol.YkaProtocol.TcpReassembly;
import com.emanuelef.remote_capture.yka.profile.YkaCompatibilityProfile;

import org.junit.Test;

import java.lang.reflect.Field;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.CancellationException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.locks.ReentrantLock;

public class YkaProtocolTest {
    @Test
    public void protobufFieldLimitPreservesTheParsedPrefix() {
        ProtobufParseResult atLimit = YkaProtocol.parseProtobuf(
                new byte[]{8, 1, 16, 2}, 2);
        assertTrue(atLimit.isComplete());
        assertEquals(2, atLimit.getFields().size());

        byte[] threeFields = {8, 1, 16, 2, 24, 3};
        ProtobufParseResult overLimit = YkaProtocol.parseProtobuf(threeFields, 2);
        assertFalse(overLimit.isComplete());
        assertEquals(2, overLimit.getFields().size());
        assertEquals(4, overLimit.getConsumed());
        assertEquals("protobuf field count exceeds limit: 2", overLimit.getError());
        assertTrue(YkaProtocol.parseProtobuf(threeFields).isComplete());
    }

    @Test
    public void protobufParseCacheSharesExactContentAndStaysBounded() throws Exception {
        YkaProtocol.ProtobufParseCache cache = new YkaProtocol.ProtobufParseCache(2, 4, 4096);
        byte[] first = new byte[]{8, 1};
        byte[] same = new byte[]{8, 1};
        byte[] different = new byte[]{8, 2};
        assertSame(cache.parse(first), cache.parse(same));
        assertNotSame(cache.parse(first), cache.parse(different));
        cache.parse(new byte[]{8, 3});
        assertTrue(cache.size() <= 2);
        assertTrue(cache.inputBytes() <= 4);

        final CountDownLatch ready = new CountDownLatch(2);
        final CountDownLatch go = new CountDownLatch(1);
        final ProtobufParseResult[] results = new ProtobufParseResult[2];
        Runnable task = () -> {
            int slot = Thread.currentThread().getName().equals("cache-left") ? 0 : 1;
            ready.countDown();
            try { go.await(); } catch (InterruptedException e) {
                Thread.currentThread().interrupt(); return;
            }
            results[slot] = cache.parse(first);
        };
        Thread left = new Thread(task, "cache-left"); Thread right = new Thread(task, "cache-right");
        left.start(); right.start(); ready.await(); go.countDown();
        left.join(); right.join();
        assertSame(results[0], results[1]);
        assertSame(results[0], cache.parse(first));
        assertTrue(cache.hitCount() >= 1);
        assertTrue(cache.missCount() >= 1);
        assertTrue(cache.parsedVarintCount() >= cache.missCount());
        assertTrue(cache.retainedBytes() <= cache.maxRetainedBytes());
    }

    @Test
    public void protobufParseCacheInterruptsQueuedWaiter() throws Exception {
        YkaProtocol.ProtobufParseCache cache =
                new YkaProtocol.ProtobufParseCache(2, 1024, 4096);
        Field lockField = YkaProtocol.ProtobufParseCache.class
                .getDeclaredField("cacheLock");
        lockField.setAccessible(true);
        ReentrantLock lock = (ReentrantLock) lockField.get(cache);
        CountDownLatch started = new CountDownLatch(1);
        AtomicReference<Throwable> failure = new AtomicReference<>();
        AtomicReference<Boolean> interrupted = new AtomicReference<>();
        Thread waiter = new Thread(() -> {
            started.countDown();
            try {
                cache.parse(new byte[]{8, 1});
                failure.set(new AssertionError("cache parse unexpectedly completed"));
            } catch (CancellationException expected) {
                interrupted.set(Thread.currentThread().isInterrupted());
            } catch (Throwable unexpected) {
                failure.set(unexpected);
            }
        }, "protobuf-cache-waiter");

        boolean completedBeforeUnlock = false;
        lock.lock();
        try {
            waiter.start();
            assertTrue(started.await(5, TimeUnit.SECONDS));
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
            while (!lock.hasQueuedThread(waiter) && System.nanoTime() < deadline)
                Thread.yield();
            assertTrue("waiter did not queue on cache lock", lock.hasQueuedThread(waiter));
            waiter.interrupt();
            waiter.join(5000L);
            completedBeforeUnlock = !waiter.isAlive();
        } finally {
            lock.unlock();
            if (waiter.isAlive()) {
                waiter.interrupt();
                waiter.join(5000L);
            }
        }
        assertTrue("waiter did not cancel before lock release", completedBeforeUnlock);
        assertNull(failure.get());
        assertEquals(Boolean.TRUE, interrupted.get());
    }

    @Test
    public void protobufParseCacheSkipsSingleEntryOverRetainedBudget() {
        byte[] payload = new byte[512];
        byte[] encoded = new byte[3 + payload.length];
        encoded[0] = 0x0A;
        encoded[1] = (byte) 0x80;
        encoded[2] = 0x04;
        System.arraycopy(payload, 0, encoded, 3, payload.length);

        YkaProtocol.ProtobufParseCache cache =
                new YkaProtocol.ProtobufParseCache(4, 4096, 256);
        ProtobufParseResult first = cache.parse(encoded);
        ProtobufParseResult second = cache.parse(encoded);

        assertTrue(first.isComplete());
        assertNotSame(first, second);
        assertEquals(0, cache.size());
        assertEquals(0, cache.retainedBytes());
        assertEquals(2, cache.missCount());
    }

    @Test
    public void protobufParseCacheEvictsByRetainedBudget() {
        YkaProtocol.ProtobufParseCache probe =
                new YkaProtocol.ProtobufParseCache(8, 4096, 4096);
        byte[] first = protobufBytesField(64, (byte) 1);
        probe.parse(first);
        long oneEntry = probe.retainedBytes();
        assertTrue(oneEntry > 0);

        YkaProtocol.ProtobufParseCache cache =
                new YkaProtocol.ProtobufParseCache(8, 4096, oneEntry + oneEntry / 2);
        cache.parse(first);
        cache.parse(protobufBytesField(64, (byte) 2));
        cache.parse(protobufBytesField(64, (byte) 3));

        assertTrue(cache.size() < 3);
        assertTrue(cache.retainedBytes() <= cache.maxRetainedBytes());
        assertTrue(cache.retainedBytes() >= oneEntry);
    }

    private static byte[] protobufBytesField(int length, byte fill) {
        byte[] encoded = new byte[length + 2];
        encoded[0] = 0x0A;
        encoded[1] = (byte) length;
        for (int index = 2; index < encoded.length; index++) encoded[index] = fill;
        return encoded;
    }
    @Test
    public void bitReaderIsMsbFirstBoundedAndNonConsumingOnPeek() {
        BitReader reader = new BitReader(hex("a05f"));

        assertEquals(16, reader.getRemaining());
        assertEquals(0xA05L, reader.peekPadded(12));
        assertEquals(0, reader.getPosition());
        assertEquals(5, reader.take(3));
        assertEquals(3, reader.getPosition());
        assertEquals(0, reader.peek(5));
        assertEquals(3, reader.getPosition());
        assertEquals(0x5F, reader.take(13));
        assertEquals(0, reader.getRemaining());
        assertThrows(ProtocolEndOfInputException.class, () -> reader.take(1));
        assertThrows(ProtocolDecodeException.class, () -> reader.take(64));

        BitReader shortReader = new BitReader(hex("80"));
        assertThrows(ProtocolEndOfInputException.class, () -> shortReader.peek(9));
        assertEquals(0, shortReader.getPosition());
    }

    @Test
    public void bitReaderChunkedReadsMatchBitByBitReference() {
        byte[] data = new byte[64];
        int state = 0x13579BDF;
        for(int index = 0; index < data.length; index++) {
            state = state * 1103515245 + 12345;
            data[index] = (byte) (state >>> 16);
        }
        for(int offset = 0; offset < 64; offset++) {
            for(int count = 0; count <= 63 && offset + count <= data.length * 8;
                count++) {
                BitReader reader = new BitReader(data);
                reader.take(offset);
                assertEquals(referenceBits(data, offset, count), reader.take(count));
            }
        }
    }

    @Test
    public void mppcGoldenLiteralAndHistoryVectorsMatchDesktopOracle() {
        assertMppc("414243f000", "414243", 1, 40, null);
        assertMppc("807800", "80", 1, 24, null);
        assertMppc("414243f0de00", "414243414243", 1, 48, null);
        assertMppc("41f063c0", "4141414141", 1, 32, null);
    }

    @Test
    public void mppcReportsTruncationAndOutputLimitWithoutDroppingDecodedPrefix() {
        assertMppc("80", "", 0, 0, "truncated MPPC symbol");
        assertMppc("f0", "", 0, 0, "truncated MPPC symbol");

        MppcResult limited = YkaProtocol.decompressMppc(hex("414243f000"), 2);
        assertArrayEquals(hex("414243"), limited.getData());
        assertEquals(0, limited.getBlockCount());
        assertEquals(24, limited.getBitsConsumed());
        assertEquals("MPPC output exceeds the 2-byte limit", limited.getError());

        assertThrows(ProtocolDecodeException.class,
                () -> YkaProtocol.decompressMppc(new byte[0], YkaProtocol.MAX_MPPC_OUTPUT + 1));
    }

    @Test
    public void mppcRejectsInvalidReferencesAndHistoryOverflowExactly() {
        assertMppc(
                "fff00000",
                "",
                0,
                16,
                "invalid MPPC history reference (offset=63, length=8, history=0)");
        assertMppc(
                "41f07ffc", "41", 0, 18, "invalid MPPC length prefix");
        assertMppc(
                "4141f07ffbffc0",
                "4141",
                0,
                50,
                "invalid MPPC history reference (offset=1, length=8191, history=2)");

        byte[] tooManyLiterals = new byte[YkaProtocol.MPPC_HISTORY_SIZE + 1];
        MppcResult overflow = YkaProtocol.decompressMppc(tooManyLiterals);
        assertEquals(YkaProtocol.MPPC_HISTORY_SIZE + 1, overflow.getData().length);
        assertEquals((YkaProtocol.MPPC_HISTORY_SIZE + 1) * 8, overflow.getBitsConsumed());
        assertEquals("MPPC history exceeded 8192 bytes", overflow.getError());
    }

    @Test
    public void mppcCoversEveryLengthClassAndAllOffsetForms() {
        int[] lengths = {
                3, 4, 7, 8, 15, 16, 31, 32, 63, 64, 127, 128,
                255, 256, 511, 512, 1023, 1024, 2047, 2048, 4095, 4096, 8191
        };
        String[] wires = {
                "41f05e00", "41f063c0", "41f06fc0", "41f070f000", "41f077f000",
                "41f0783c00", "41f07bfc00", "41f07c0f00", "41f07dff00", "41f07e03c0",
                "41f07effc0", "41f07f00f000", "41f07f7ff000", "41f07f803c00",
                "41f07fbffc00", "41f07fc00f00", "41f07fdfff00", "41f07fe003c0",
                "41f07fefffc0", "41f07ff000f000", "41f07ff7fff000", "41f07ff8003c00",
                "41f07ffbfffc00"
        };
        for (int index = 0; index < lengths.length; index++) {
            MppcResult result = YkaProtocol.decompressMppc(hex(wires[index]));
            assertNull(wires[index], result.getError());
            assertEquals(wires[index], 1, result.getBlockCount());
            assertEquals(wires[index], lengths[index] + 1, result.getData().length);
            for (byte value : result.getData()) {
                assertEquals(wires[index], 0x41, value & 0xFF);
            }
        }

        MppcResult mediumOffset = YkaProtocol.decompressMppc(
                concatenate(repeat((byte) 0, 64), hex("e00780")));
        assertNull(mediumOffset.getError());
        assertEquals(67, mediumOffset.getData().length);
        assertEquals(1, mediumOffset.getBlockCount());

        MppcResult longOffset = YkaProtocol.decompressMppc(
                concatenate(repeat((byte) 0, 320), hex("c0007800")));
        assertNull(longOffset.getError());
        assertEquals(323, longOffset.getData().length);
        assertEquals(1, longOffset.getBlockCount());
    }

    @Test
    public void mppcBlockPaddingMatchesDesktopSemantics() {
        // The desktop decoder aligns after the 10-bit block marker without requiring zero padding.
        assertMppc("f001", "", 1, 16, null);
        MppcResult unterminatedLiteral = YkaProtocol.decompressMppc(hex("00"));
        assertArrayEquals(hex("00"), unterminatedLiteral.getData());
        assertEquals(0, unterminatedLiteral.getBlockCount());
        assertNull(unterminatedLiteral.getError());
    }

    @Test
    public void compactUIntVectorsAndFailuresMatchDesktopOracle() {
        assertCompact("7f", 127L, 1);
        assertCompact("bfff", 16383L, 2);
        assertCompact("dfffffff", 0x1FFFFFFFL, 4);
        assertCompact("e0ffffffff", 0xFFFFFFFFL, 5);

        ProtocolEndOfInputException missing = assertThrows(
                ProtocolEndOfInputException.class,
                () -> YkaProtocol.readCompactUInt(new byte[0], 0));
        assertEquals("missing compact uint", missing.getMessage());
        ProtocolEndOfInputException truncated = assertThrows(
                ProtocolEndOfInputException.class,
                () -> YkaProtocol.readCompactUInt(hex("80"), 0));
        assertEquals("truncated two-byte compact uint", truncated.getMessage());
        ProtocolDecodeException invalid = assertThrows(
                ProtocolDecodeException.class,
                () -> YkaProtocol.readCompactUInt(hex("e1"), 0));
        assertEquals("invalid compact uint prefix 0xe1", invalid.getMessage());
    }

    @Test
    public void compactParserReturnsCompleteFramesPartialPayloadAndExactConsumedOffsets() {
        FrameParseResult complete = YkaProtocol.parseCompactFrames(
                hex("0101412200"), "plaintext");
        assertNull(complete.getError());
        assertNull(complete.getPartial());
        assertEquals(5, complete.getConsumed());
        assertEquals(2, complete.getFrames().size());
        assertFrame(complete.getFrames().get(0), 0, 1, 1, "41", "plaintext");
        assertFrame(complete.getFrames().get(1), 3, 34, 0, "", "plaintext");

        FrameParseResult partial = YkaProtocol.parseCompactFrames(
                hex("010141220361"), "live");
        assertEquals(1, partial.getFrames().size());
        assertNull(partial.getError());
        assertEquals(5, partial.getConsumed());
        assertNotNull(partial.getPartial());
        assertFrame(partial.getPartial(), 3, 34, 3, "61", "live");

        FrameParseResult invalid = YkaProtocol.parseCompactFrames(hex("0100e1"), "plaintext");
        assertEquals(1, invalid.getFrames().size());
        assertEquals(2, invalid.getConsumed());
        assertNull(invalid.getPartial());
        assertEquals("invalid compact uint prefix 0xe1", invalid.getError());

        FrameParseResult oversized = YkaProtocol.parseCompactFrames(
                hex("010022e004000001"), "plaintext");
        assertEquals(1, oversized.getFrames().size());
        assertEquals(2, oversized.getConsumed());
        assertEquals("frame length exceeds limit: 67108865", oversized.getError());
    }

    @Test
    public void serverPlaintextAndMixedMppcVectorsMatchDesktopOracle() {
        DecodedServerStream plaintext = YkaProtocol.decodeServerStream(
                stream(hex("010141"), 0, 0));
        assertEquals("plaintext", plaintext.getTransportMode());
        assertEquals(3, plaintext.getPlaintextBytes());
        assertEquals(0, plaintext.getCompressedBytes());
        assertEquals(1, plaintext.getFrames().size());
        assertFrame(plaintext.getFrames().get(0), 0, 1, 1, "41", "plaintext");
        assertNull(plaintext.getDecodeError());

        DecodedServerStream mixed = YkaProtocol.decodeServerStream(
                stream(hex("0100020022017af000"), 0, 0));
        assertEquals("plaintext+mppc", mixed.getTransportMode());
        assertEquals(4, mixed.getPlaintextBytes());
        assertEquals(5, mixed.getCompressedBytes());
        assertEquals(3, mixed.getDecompressedBytes());
        assertEquals(1, mixed.getMppcBlocks());
        assertEquals(3, mixed.getFrames().size());
        assertFrame(mixed.getFrames().get(0), 0, 1, 0, "", "plaintext");
        assertFrame(mixed.getFrames().get(1), 2, 2, 0, "", "plaintext");
        assertFrame(mixed.getFrames().get(2), 0, 34, 1, "7a", "mppc");
        assertNull(mixed.getDecodeError());
    }

    @Test
    public void lateKeyExchangeStartsCandidateSearchAfterThePlaintextPrefix() {
        int prefixFrames = YkaProtocol.MAX_MPPC_BOUNDARY_CANDIDATES + 4;
        byte[] keyExchangeAndBody = hex("020022017af000");
        int keyExchangeOffset = prefixFrames * 2;
        byte[] payload = new byte[keyExchangeOffset + keyExchangeAndBody.length];
        payload[0] = 1;
        for (int index = 1; index < prefixFrames; index++) {
            payload[index * 2] = 3;
        }
        System.arraycopy(keyExchangeAndBody, 0, payload, keyExchangeOffset,
                keyExchangeAndBody.length);

        DecodedServerStream result = YkaProtocol.decodeServerStream(stream(payload, 0, 0));

        assertEquals("plaintext+mppc", result.getTransportMode());
        assertEquals(keyExchangeOffset + 2, result.getPlaintextBytes());
        assertEquals(prefixFrames + 2, result.getFrames().size());
        assertFrame(result.getFrames().get(prefixFrames), keyExchangeOffset, 2, 0,
                "", "plaintext");
        assertFrame(result.getFrames().get(prefixFrames + 1), 0, 34, 1, "7a", "mppc");
        assertNull(result.getDecodeError());
    }

    private static long referenceBits(byte[] data, int offset, int count) {
        long value = 0;
        for(int index = 0; index < count; index++) {
            int position = offset + index;
            int current = data[position >>> 3] & 0xFF;
            value = (value << 1) | ((current >>> (7 - (position & 7))) & 1);
        }
        return value;
    }

    @Test
    public void profileDoesNotTurnArbitraryCompactFrameIntoPlaintextHandshake() {
        DecodedServerStream result = YkaProtocol.decodeServerStream(
                stream(hex("2200"), 0, 0), YkaCompatibilityProfile.builtIn());

        assertEquals("unresolved", result.getTransportMode());
        assertTrue(result.getFrames().isEmpty());
        assertEquals("unable to establish a plaintext or MPPC boundary",
                result.getDecodeError());
    }

    @Test
    public void serverAndClientSurfaceUnresolvedPartialAndTcpIntegrityStates() {
        DecodedServerStream unresolved = YkaProtocol.decodeServerStream(
                stream(hex("ff"), 0, 0));
        assertEquals("unresolved", unresolved.getTransportMode());
        assertTrue(unresolved.getFrames().isEmpty());
        assertEquals(
                "unable to establish a plaintext or MPPC boundary",
                unresolved.getDecodeError());

        DecodedServerStream damaged = YkaProtocol.decodeServerStream(
                stream(hex("0100"), 2, 3));
        assertEquals("unresolved", damaged.getTransportMode());
        assertEquals(
                "TCP stream has 2 missing bytes and 3 conflicting bytes",
                damaged.getDecodeError());

        DecodedClientStream partial = YkaProtocol.decodeClientStream(
                stream(hex("0100220361"), 0, 0));
        assertEquals("plaintext", partial.getTransportMode());
        assertEquals(1, partial.getFrames().size());
        assertNotNull(partial.getPartialFrame());
        assertFrame(partial.getPartialFrame(), 2, 34, 3, "61", "plaintext");
        assertNull(partial.getDecodeError());
    }

    @Test
    public void serverFallbackAndCompressedPartialStatesMatchDesktopOracle() throws Exception {
        DecodedServerStream compressedOnly = YkaProtocol.decodeServerStream(
                stream(hex("22017af000"), 0, 0));
        assertEquals("plaintext+mppc", compressedOnly.getTransportMode());
        assertEquals(0, compressedOnly.getPlaintextBytes());
        assertEquals(5, compressedOnly.getCompressedBytes());
        assertFrame(compressedOnly.getFrames().get(0), 0, 34, 1, "7a", "mppc");

        DecodedServerStream compressedPartial = YkaProtocol.decodeServerStream(
                stream(hex("22017a230361f000"), 0, 0));
        assertEquals("plaintext+mppc", compressedPartial.getTransportMode());
        assertEquals(1, compressedPartial.getFrames().size());
        assertNotNull(compressedPartial.getPartialFrame());
        assertFrame(compressedPartial.getPartialFrame(), 3, 35, 3, "61", "mppc");
        assertEquals("MPPC output ends in an incomplete compact frame", compressedPartial.getDecodeError());
        assertFalse(compressedPartial.hasRecoverableTrailingTruncation());

        DecodedServerStream truncatedAfterCompleteBlock = YkaProtocol.decodeServerStream(
                stream(hex("22017af00080"), 0, 0));
        assertEquals("plaintext+mppc", truncatedAfterCompleteBlock.getTransportMode());
        assertEquals(1, truncatedAfterCompleteBlock.getFrames().size());
        assertTrue(truncatedAfterCompleteBlock.hasRecoverableTrailingTruncation());
        assertEquals("truncated MPPC symbol",
                truncatedAfterCompleteBlock.getDecodeError());

        YkaCompatibilityProfile profile = loadBundledProfile();
        byte[] complete = hex("22017a");
        DecodedServerStream nonBusiness = YkaProtocol.decodeServerStream(
                stream(concatenate(mppcLiterals(concatenate(complete, hex("2204031203"))),
                        hex("80")), 0, 0), profile);
        assertTrue(nonBusiness.hasRecoverableTrailingTruncation());

        DecodedServerStream business = YkaProtocol.decodeServerStream(
                stream(concatenate(mppcLiterals(concatenate(complete, hex("2204034002"))),
                        hex("80")), 0, 0), profile);
        assertFalse(business.hasRecoverableTrailingTruncation());

        DecodedServerStream unknownCommand = YkaProtocol.decodeServerStream(
                stream(concatenate(mppcLiterals(concatenate(complete, hex("2204031303"))),
                        hex("80")), 0, 0), profile);
        assertFalse(unknownCommand.hasRecoverableTrailingTruncation());

        DecodedServerStream malformedWrapper = YkaProtocol.decodeServerStream(
                stream(concatenate(mppcLiterals(concatenate(complete, hex("2205031203"))),
                        hex("80")), 0, 0), profile);
        assertFalse(malformedWrapper.hasRecoverableTrailingTruncation());

        DecodedServerStream unknown = YkaProtocol.decodeServerStream(
                stream(concatenate(mppcLiterals(concatenate(complete, hex("220503"))),
                        hex("80")), 0, 0), profile);
        assertFalse(unknown.hasRecoverableTrailingTruncation());

        DecodedServerStream partialWithoutFrame = YkaProtocol.decodeServerStream(
                stream(hex("220361f000"), 0, 0));
        assertEquals("unresolved", partialWithoutFrame.getTransportMode());
        assertEquals(
                "unable to establish a plaintext or MPPC boundary",
                partialWithoutFrame.getDecodeError());

        DecodedServerStream handshakePartial = YkaProtocol.decodeServerStream(
                stream(hex("0100220361"), 0, 0));
        assertEquals("plaintext", handshakePartial.getTransportMode());
        assertEquals(1, handshakePartial.getFrames().size());
        assertNotNull(handshakePartial.getPartialFrame());
        assertNull(handshakePartial.getDecodeError());

        DecodedServerStream handshakeThenInvalid = YkaProtocol.decodeServerStream(
                stream(hex("0100e1"), 0, 0));
        assertEquals("plaintext", handshakeThenInvalid.getTransportMode());
        assertEquals(1, handshakeThenInvalid.getFrames().size());
        assertEquals("invalid compact uint prefix 0xe1", handshakeThenInvalid.getDecodeError());

        DecodedServerStream alternateHandshake = YkaProtocol.decodeServerStream(
                stream(hex("4400"), 0, 0));
        assertEquals("plaintext", alternateHandshake.getTransportMode());
        assertEquals(68, alternateHandshake.getFrames().get(0).getTypeId());
    }

    @Test(timeout = 5000)
    public void serverBoundaryProbeFailsClosedWithinLinearWorkBudget() {
        // Hundreds of valid plaintext boundaries followed by a large non-MPPC suffix used to
        // restart the decoder at every boundary.  The shared bit budget must stop probing before
        // that quadratic work can occur, without changing the normal mixed-stream result above.
        byte[] payload = new byte[300 * 2 + 1024 * 1024];
        for (int index = 0; index < 300; index++) {
            payload[index * 2] = 3;
            payload[index * 2 + 1] = 0;
        }
        DecodedServerStream result = YkaProtocol.decodeServerStream(stream(payload, 0, 0));
        assertEquals("unresolved", result.getTransportMode());
        assertEquals("MPPC boundary candidate budget exceeded", result.getDecodeError());
    }

    @Test
    public void protobufAllSupportedWireTypesMatchDesktopOracle() {
        ProtobufParseResult parsed = YkaProtocol.parseProtobuf(hex(
                "089601"
                        + "110102030405060708"
                        + "1a03616263"
                        + "2578563412"));

        assertTrue(parsed.isComplete());
        assertNull(parsed.getError());
        assertEquals(22, parsed.getConsumed());
        assertEquals(4, parsed.getFields().size());
        assertIntegerField(parsed.getFields().get(0), 1, 0, BigInteger.valueOf(150));
        assertIntegerField(
                parsed.getFields().get(1), 2, 1, new BigInteger("0807060504030201", 16));
        assertEquals(BigInteger.valueOf(3), parsed.getFields().get(2).getNumber());
        assertEquals(2, parsed.getFields().get(2).getWireType());
        assertArrayEquals(hex("616263"), parsed.getFields().get(2).getBytesValue());
        assertIntegerField(
                parsed.getFields().get(3), 4, 5, new BigInteger("12345678", 16));

        assertEquals(List.of(BigInteger.valueOf(150)), YkaProtocol.protobufVarints(parsed, 1));
        List<byte[]> byteFields = YkaProtocol.protobufBytes(parsed, 3);
        assertEquals(1, byteFields.size());
        assertArrayEquals(hex("616263"), byteFields.get(0));
    }

    @Test
    public void protobufPreservesTenByteUnsignedValues() {
        byte[] maxUint64 = hex("ffffffffffffffffff01");
        YkaProtocol.VarintRead direct = YkaProtocol.readProtobufVarint(maxUint64, 0);
        assertEquals(BigInteger.ONE.shiftLeft(64).subtract(BigInteger.ONE), direct.getValue());
        assertEquals(10, direct.getNextOffset());

        byte[] field = new byte[maxUint64.length + 1];
        field[0] = 0x08;
        System.arraycopy(maxUint64, 0, field, 1, maxUint64.length);
        ProtobufParseResult parsed = YkaProtocol.parseProtobuf(field);
        assertTrue(parsed.isComplete());
        assertEquals(BigInteger.ONE.shiftLeft(64).subtract(BigInteger.ONE),
                parsed.getFields().get(0).getIntegerValue());
    }

    @Test
    public void protobufRejectsTenthByteAboveUint64Range() {
        ProtocolDecodeException invalid = assertThrows(
                ProtocolDecodeException.class,
                () -> YkaProtocol.readProtobufVarint(hex("80808080808080808002"), 0));
        assertEquals("protobuf varint exceeds uint64", invalid.getMessage());
    }

    @Test
    public void protobufHighDensityVarintsRemainComplete() {
        byte[] data = new byte[2 * 4096];
        for (int index = 0; index < 4096; index++) {
            data[index * 2] = 0x08;
            data[index * 2 + 1] = 0x01;
        }
        ProtobufParseResult parsed = YkaProtocol.parseProtobuf(data);
        assertTrue(parsed.isComplete());
        assertEquals(data.length, parsed.getConsumed());
        assertEquals(4096, parsed.getFields().size());
    }

    @Test
    public void protobufFailuresRetainCompletedFieldsAndExactConsumedBoundary() {
        assertProtobufFailure("80", 0, "truncated protobuf varint");
        assertProtobufFailure("0880", 1, "truncated protobuf varint");
        assertProtobufFailure("0a0201", 2, "truncated protobuf bytes field");
        assertProtobufFailure("0901", 1, "truncated protobuf fixed64");
        assertProtobufFailure("0d01", 1, "truncated protobuf fixed32");
        assertProtobufFailure("0b", 1, "unsupported protobuf wire type 3");
        assertProtobufFailure("00", 1, "protobuf field number 0 is invalid");
        assertProtobufFailure(
                "8080808080808080808000", 0, "protobuf varint exceeds 10 bytes");

        ProtobufParseResult afterComplete = YkaProtocol.parseProtobuf(hex("080188"));
        assertFalse(afterComplete.isComplete());
        assertEquals(1, afterComplete.getFields().size());
        assertEquals(2, afterComplete.getConsumed());
        assertEquals("truncated protobuf varint", afterComplete.getError());
    }

    @Test
    public void returnedByteArraysDoNotMutateDecoderState() {
        MppcResult result = YkaProtocol.decompressMppc(hex("414243f000"));
        byte[] first = result.getData();
        first[0] = 0;
        assertArrayEquals(hex("414243"), result.getData());

        FrameParseResult frames = YkaProtocol.parseCompactFrames(hex("010141"), "plaintext");
        byte[] payload = frames.getFrames().get(0).getPayload();
        payload[0] = 0;
        assertArrayEquals(hex("41"), frames.getFrames().get(0).getPayload());
    }

    @Test
    public void trustedReassemblyAdoptsPrivateBufferWhilePublicConstructorCopies()
            throws Exception {
        byte[] publicInput = hex("010203");
        byte[] adoptedInput = hex("040506");
        TcpReassembly defensive = new TcpReassembly(
                1, 0, publicInput, 1, 0, 0);
        TcpReassembly adopted = TcpReassembly.adoptReassembledStream(
                2, 0, adoptedInput, 1, 0, 0);
        Field payload = TcpReassembly.class.getDeclaredField("payload");
        payload.setAccessible(true);

        assertNotSame(publicInput, payload.get(defensive));
        assertSame(adoptedInput, payload.get(adopted));
        assertArrayEquals(adoptedInput, adopted.getPayload());
    }

    @Test
    public void longParsersHonorThreadCancellation() {
        ProtobufParseResult parsed = YkaProtocol.parseProtobuf(
                hex("0801120141"));
        Thread.currentThread().interrupt();
        try {
            assertThrows(CancellationException.class,
                    () -> YkaProtocol.parseCompactFrames(
                            new byte[]{1, 1, 65}, "plaintext"));
            assertThrows(CancellationException.class,
                    () -> YkaProtocol.protobufVarints(parsed, 1));
            assertThrows(CancellationException.class,
                    () -> YkaProtocol.protobufBytes(parsed, 2));
        } finally {
            Thread.interrupted();
        }
    }

    private static void assertMppc(
            String wireHex,
            String outputHex,
            int blockCount,
            int bitsConsumed,
            String error) {
        MppcResult result = YkaProtocol.decompressMppc(hex(wireHex));
        assertArrayEquals(wireHex, hex(outputHex), result.getData());
        assertEquals(wireHex, blockCount, result.getBlockCount());
        assertEquals(wireHex, bitsConsumed, result.getBitsConsumed());
        assertEquals(wireHex, error, result.getError());
    }

    private static void assertCompact(String encoded, long value, int nextOffset) {
        YkaProtocol.CompactUIntRead decoded = YkaProtocol.readCompactUInt(hex(encoded), 0);
        assertEquals(encoded, value, decoded.getValue());
        assertEquals(encoded, nextOffset, decoded.getNextOffset());
    }

    private static void assertFrame(
            CompactFrame frame,
            int offset,
            long typeId,
            long length,
            String payload,
            String transport) {
        assertEquals(offset, frame.getOffset());
        assertEquals(typeId, frame.getTypeId());
        assertEquals(length, frame.getDeclaredLength());
        assertArrayEquals(hex(payload), frame.getPayload());
        assertEquals(transport, frame.getTransport());
    }

    private static void assertIntegerField(
            ProtobufField field,
            long number,
            int wireType,
            BigInteger value) {
        assertEquals(BigInteger.valueOf(number), field.getNumber());
        assertEquals(wireType, field.getWireType());
        assertEquals(value, field.getIntegerValue());
    }

    private static void assertProtobufFailure(String encoded, int consumed, String error) {
        ProtobufParseResult parsed = YkaProtocol.parseProtobuf(hex(encoded));
        assertFalse(encoded, parsed.isComplete());
        assertEquals(encoded, consumed, parsed.getConsumed());
        assertEquals(encoded, error, parsed.getError());
    }

    private static TcpReassembly stream(byte[] payload, long gaps, long conflicts) {
        return new TcpReassembly(7, 100, payload, 1, gaps, conflicts);
    }

    private static byte[] repeat(byte value, int count) {
        byte[] output = new byte[count];
        java.util.Arrays.fill(output, value);
        return output;
    }

    private static YkaCompatibilityProfile loadBundledProfile() throws Exception {
        String json = new String(Files.readAllBytes(
                Path.of("src/main/assets/yka/YKACompatibilityProfiles.json")),
                StandardCharsets.UTF_8);
        return YkaCompatibilityProfile.load(json);
    }

    private static byte[] mppcLiterals(byte[] input) {
        StringBuilder bits = new StringBuilder();
        for (byte raw : input) {
            int value = raw & 0xff;
            if (value < 0x80) {
                bits.append('0');
                appendBits(bits, value, 7);
            } else {
                bits.append("10");
                appendBits(bits, value & 0x7f, 7);
            }
        }
        bits.append("1111000000");
        while ((bits.length() & 7) != 0) bits.append('0');
        byte[] output = new byte[bits.length() / 8];
        for (int index = 0; index < output.length; index++) {
            output[index] = (byte) Integer.parseInt(
                    bits.substring(index * 8, index * 8 + 8), 2);
        }
        return output;
    }

    private static void appendBits(StringBuilder output, int value, int count) {
        for (int bit = count - 1; bit >= 0; bit--) {
            output.append(((value >>> bit) & 1) == 0 ? '0' : '1');
        }
    }

    private static byte[] concatenate(byte[] first, byte[] second) {
        byte[] output = new byte[first.length + second.length];
        System.arraycopy(first, 0, output, 0, first.length);
        System.arraycopy(second, 0, output, first.length, second.length);
        return output;
    }

    private static byte[] hex(String text) {
        if ((text.length() & 1) != 0) {
            throw new AssertionError("odd hexadecimal string");
        }
        byte[] output = new byte[text.length() / 2];
        for (int offset = 0; offset < text.length(); offset += 2) {
            int high = Character.digit(text.charAt(offset), 16);
            int low = Character.digit(text.charAt(offset + 1), 16);
            if (high < 0 || low < 0) {
                throw new AssertionError("invalid hexadecimal string");
            }
            output[offset / 2] = (byte) ((high << 4) | low);
        }
        return output;
    }
}
