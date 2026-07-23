package com.emanuelef.remote_capture.yka.business;

import com.emanuelef.remote_capture.yka.profile.YkaCompatibilityProfile;
import com.emanuelef.remote_capture.yka.protocol.YkaProtocol;
import org.junit.Test;
import java.io.ByteArrayOutputStream;
import java.util.Arrays;
import static org.junit.Assert.*;

public class YkaContentResolverTest {
    @Test public void shiftedOpcodeUsesContentFallback() {
        byte[] detail = proto(field(1, 123));
        byte[] body = proto(fieldBytes(2, detail), field(32, 0));
        YkaProtocol.CompactFrame shifted = YkaProtocol.normalizedFrame(0, 9001, body, "mppc");
        YkaContentResolver.Result result = YkaContentResolver.resolve(
                Arrays.asList(shifted), Arrays.<YkaProtocol.CompactFrame>asList(),
                YkaCompatibilityProfile.builtIn());
        assertEquals("content_fallback", result.mode);
        assertEquals(YkaBusiness.FASHION_INFO, result.serverFrames.get(0).getTypeId());
    }

    @Test public void configuredOpcodeWithDifferentUniqueContentFallsBack() {
        byte[] ack = proto(field(2, 0));
        YkaProtocol.CompactFrame configuredWardrobe = YkaProtocol.normalizedFrame(
                0, YkaBusiness.FASHION_INFO, ack, "mppc");
        YkaContentResolver.Result result = YkaContentResolver.resolve(
                Arrays.<YkaProtocol.CompactFrame>asList(),
                Arrays.asList(configuredWardrobe),
                YkaCompatibilityProfile.builtIn());
        assertEquals("content_fallback", result.mode);
        assertEquals(YkaBusiness.FASHION_INFO_ACK,
                result.clientFrames.get(0).getTypeId());
    }

    @Test public void oneShotTripleIsTooWeakForAutomaticInference() {
        byte[] shot = proto(field(2, 1), fieldBytes(6, new byte[]{11, 1, 0}));
        YkaProtocol.CompactFrame shifted = YkaProtocol.normalizedFrame(
                0, 9001, shot, "mppc");
        YkaContentResolver.Result result = YkaContentResolver.resolve(
                Arrays.asList(shifted), Arrays.<YkaProtocol.CompactFrame>asList(),
                YkaCompatibilityProfile.builtIn());
        assertTrue(result.serverFrames.isEmpty());
    }

    @Test public void unknownWrapperCanReuseConfiguredInnerOpcode() {
        byte[] detail = proto(field(1, 123));
        byte[] wardrobe = proto(fieldBytes(2, detail), field(32, 0));
        YkaProtocol.CompactFrame shiftedWrapper = YkaProtocol.normalizedFrame(
                0, 9001, wrapped((int)YkaBusiness.FASHION_INFO, wardrobe), "mppc");
        YkaContentResolver.Result result = YkaContentResolver.resolve(
                Arrays.asList(shiftedWrapper), Arrays.<YkaProtocol.CompactFrame>asList(),
                YkaCompatibilityProfile.builtIn());
        assertEquals("content_fallback", result.mode);
        assertEquals(YkaBusiness.FASHION_INFO, result.serverFrames.get(0).getTypeId());
    }

    @Test public void oneObservedOpcodeWithTwoSemanticsFailsClosed() {
        byte[] detail = proto(field(1, 123));
        byte[] wardrobe = proto(fieldBytes(2, detail), field(32, 0));
        byte[] draw = proto(field(2, 1), fieldBytes(7,
                proto(field(1, 9), field(5, 1))));
        YkaContentResolver.Result result = YkaContentResolver.resolve(Arrays.asList(
                        YkaProtocol.normalizedFrame(0, 9001, wardrobe, "mppc"),
                        YkaProtocol.normalizedFrame(1, 9001, draw, "mppc")),
                Arrays.<YkaProtocol.CompactFrame>asList(),
                YkaCompatibilityProfile.builtIn());
        assertTrue(result.serverFrames.isEmpty());
        assertTrue(result.ambiguousObservedOpcodes.contains(9001L));
    }

    @Test public void ackFingerprintIsNotUsedForUnknownServerMessages() {
        byte[] ack = proto(field(2, 0));
        YkaContentResolver.Result result = YkaContentResolver.resolve(
                Arrays.asList(YkaProtocol.normalizedFrame(0, 9001, ack, "mppc")),
                Arrays.<YkaProtocol.CompactFrame>asList(),
                YkaCompatibilityProfile.builtIn());
        assertTrue(result.serverFrames.isEmpty());
    }

    @Test public void validatedProfileEvidenceSuppressesFallbackForSameSemantic() {
        byte[] ack = proto(field(2, 0));
        YkaContentResolver.Result result = YkaContentResolver.resolve(
                Arrays.<YkaProtocol.CompactFrame>asList(), Arrays.asList(
                        YkaProtocol.normalizedFrame(0, YkaBusiness.FASHION_INFO_ACK,
                                ack, "mppc"),
                        YkaProtocol.normalizedFrame(1, 9001, ack, "mppc")),
                YkaCompatibilityProfile.builtIn());
        assertEquals("profile", result.mode);
        assertEquals(1, result.clientFrames.size());
        assertEquals(YkaBusiness.FASHION_INFO_ACK,
                result.clientFrames.get(0).getTypeId());
    }

    @Test public void twoFallbackOpcodesForOneSemanticFailClosed() {
        byte[] ack = proto(field(2, 0));
        YkaContentResolver.Result result = YkaContentResolver.resolve(
                Arrays.<YkaProtocol.CompactFrame>asList(), Arrays.asList(
                        YkaProtocol.normalizedFrame(0, 9001, ack, "mppc"),
                        YkaProtocol.normalizedFrame(1, 9002, ack, "mppc")),
                YkaCompatibilityProfile.builtIn());
        assertTrue(result.clientFrames.isEmpty());
        assertTrue(result.ambiguousObservedOpcodes.contains(9001L));
        assertTrue(result.ambiguousObservedOpcodes.contains(9002L));
    }

    @Test public void configuredTruncatedPayloadIsUnknown() {
        YkaContentResolver.Result result = YkaContentResolver.resolve(
                Arrays.asList(YkaProtocol.normalizedFrame(0, YkaBusiness.FASHION_INFO,
                        new byte[]{0x12, 0x05, 0x01}, "mppc")),
                Arrays.<YkaProtocol.CompactFrame>asList(), YkaCompatibilityProfile.builtIn());
        assertTrue(result.serverFrames.isEmpty());
    }

    @Test public void directionDoesNotPolluteConfiguredSemantics() {
        byte[] wardrobe = proto(fieldBytes(2, proto(field(1, 7))), field(32, 0));
        YkaContentResolver.Result clientWrapper = YkaContentResolver.resolve(
                Arrays.<YkaProtocol.CompactFrame>asList(),
                Arrays.asList(YkaProtocol.normalizedFrame(0, 34, wrapped(576, wardrobe), "mppc")),
                YkaCompatibilityProfile.builtIn());
        assertTrue(clientWrapper.clientFrames.isEmpty());
        YkaContentResolver.Result serverAck = YkaContentResolver.resolve(
                Arrays.asList(YkaProtocol.normalizedFrame(0, 143, proto(field(2, 0)), "mppc")),
                Arrays.<YkaProtocol.CompactFrame>asList(), YkaCompatibilityProfile.builtIn());
        assertTrue(serverAck.serverFrames.isEmpty());
    }

    @Test public void lotteryAndShotFingerprintsRejectDuplicateField2AndNonzeroField3() {
        byte[] lottery = proto(field(2, 1), field(2, 1), fieldBytes(7,
                proto(field(1, 9), field(5, 1))));
        byte[] shot = proto(field(2, 1), field(3, 1), fieldBytes(6,
                new byte[]{11, 1, 0, 12, 1, 0}));
        YkaContentResolver.Result result = YkaContentResolver.resolve(Arrays.asList(
                        YkaProtocol.normalizedFrame(0, 9001, lottery, "mppc"),
                        YkaProtocol.normalizedFrame(1, 9002, shot, "mppc")),
                Arrays.<YkaProtocol.CompactFrame>asList(), YkaCompatibilityProfile.builtIn());
        assertTrue(result.serverFrames.isEmpty());
    }

    @Test public void unknownAndAmbiguousOpcodesAreExcludedFromObserved() {
        byte[] detail = proto(field(1, 123));
        byte[] wardrobe = proto(fieldBytes(2, detail), field(32, 0));
        YkaContentResolver.Result result = YkaContentResolver.resolve(Arrays.asList(
                        YkaProtocol.normalizedFrame(0, 9001, wardrobe, "mppc"),
                        YkaProtocol.normalizedFrame(1, 9001, proto(field(2, 1),
                                fieldBytes(7, proto(field(1, 9), field(5, 1)))), "mppc")),
                Arrays.<YkaProtocol.CompactFrame>asList(), YkaCompatibilityProfile.builtIn());
        assertTrue(result.serverFrames.isEmpty());
        assertTrue(result.observedOpcodes.isEmpty());
        assertEquals("profile", result.mode);
    }

    @Test public void shotFingerprintRejectsVarintBeyondInt31() {
        byte[] shot = hex("1001320f8b80808080808080800201000c0100");
        YkaContentResolver.Result result = YkaContentResolver.resolve(
                Arrays.asList(YkaProtocol.normalizedFrame(0, 9001, shot, "mppc")),
                Arrays.<YkaProtocol.CompactFrame>asList(),
                YkaCompatibilityProfile.builtIn());
        assertTrue(result.serverFrames.isEmpty());
    }

    private static byte[] proto(byte[]... fields) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] field : fields) out.write(field, 0, field.length);
        return out.toByteArray();
    }
    private static byte[] field(long number, long value) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(); writeVarint(out, number << 3); writeVarint(out, value); return out.toByteArray();
    }
    private static byte[] fieldBytes(long number, byte[] value) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(); writeVarint(out, (number << 3) | 2); writeVarint(out, value.length); out.write(value, 0, value.length); return out.toByteArray();
    }
    private static byte[] wrapped(int command, byte[] payload) {
        byte[] inner = new byte[payload.length + 2];
        inner[0] = (byte)(command & 0xff); inner[1] = (byte)((command >>> 8) & 0xff);
        System.arraycopy(payload, 0, inner, 2, payload.length);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        writeVarint(out, inner.length); out.write(inner, 0, inner.length); return out.toByteArray();
    }
    private static void writeVarint(ByteArrayOutputStream out, long value) { while ((value & ~0x7fL) != 0) { out.write((int)((value & 0x7f) | 0x80)); value >>>= 7; } out.write((int)value); }
    private static byte[] hex(String value) {
        byte[] result = new byte[value.length() / 2];
        for (int index = 0; index < result.length; index++)
            result[index] = (byte)Integer.parseInt(
                    value.substring(index * 2, index * 2 + 2), 16);
        return result;
    }
}
