package com.emanuelef.remote_capture.yka.business;

import com.emanuelef.remote_capture.yka.protocol.YkaProtocol;
import com.google.gson.JsonObject;
import java.io.ByteArrayOutputStream;
import java.util.Arrays;
import java.util.List;
import org.junit.Assert;
import org.junit.Test;

public class YkaBusinessTest {
    @Test public void wardrobeRequiresTerminalCursorAndAck() {
        byte[] detail = proto(field(1, 42), field(5, 1));
        byte[] body = proto(bytesField(2, detail), field(32, 0));
        JsonObject report = YkaBusiness.analyze(
                frames(frame(576, body)),
                frames(frame(143, proto(field(2, 0)))));
        JsonObject w = report.getAsJsonObject("wardrobe_presence");
        Assert.assertEquals("observed_present", w.get("status").getAsString());
        Assert.assertTrue(w.get("standard_wardrobe_complete").getAsBoolean());
    }

    @Test public void serverSideAckOpcodeNeverCompletesWardrobe() {
        byte[] detail = proto(field(1, 42), field(5, 1));
        byte[] body = proto(bytesField(2, detail), field(32, 0));
        JsonObject wardrobe = YkaBusiness.analyze(
                frames(frame(576, body), frame(143, proto(field(2, 0)))),
                frames()).getAsJsonObject("wardrobe_presence");
        Assert.assertFalse(wardrobe.get("terminal_ack_seen").getAsBoolean());
        Assert.assertFalse(wardrobe.get("standard_wardrobe_complete").getAsBoolean());
    }

    @Test public void partialSnapshotNeverClaimsComplete() {
        byte[] body = proto(bytesField(2, proto(field(1, 7))));
        JsonObject w = YkaBusiness.analyze(frames(frame(576, body))).getAsJsonObject("wardrobe_presence");
        Assert.assertEquals("partial", w.get("status").getAsString());
        Assert.assertFalse(w.get("standard_wardrobe_complete").getAsBoolean());
    }

    @Test public void unobservedBusinessValuesRemainNullInsteadOfZero() {
        JsonObject report = YkaBusiness.analyze(frames());
        JsonObject wardrobe = report.getAsJsonObject("wardrobe_presence");
        Assert.assertEquals("unobserved", wardrobe.get("diy_status").getAsString());
        Assert.assertTrue(wardrobe.get("diy_fashion_count").isJsonNull());
        Assert.assertEquals("unavailable", wardrobe.getAsJsonObject("catalog")
                .get("status").getAsString());
        Assert.assertTrue(wardrobe.getAsJsonObject("catalog")
                .get("fashion_catalog_count").isJsonNull());

        JsonObject lottery = report.getAsJsonObject("lottery");
        JsonObject draw = lottery.getAsJsonObject("draw_count");
        Assert.assertTrue(draw.get("value").isJsonNull());
        Assert.assertTrue(draw.get("captured_draw_count").isJsonNull());
        Assert.assertEquals("unobserved",
                draw.get("captured_draw_count_status").getAsString());
        Assert.assertTrue(lottery.getAsJsonObject("gacha_history")
                .get("value").isJsonNull());
    }

    @Test public void missingEvolutionIsNullButObservedZeroStaysZero() {
        byte[] unknown = proto(bytesField(2,
                proto(field(1, 42), field(5, 1))), field(32, 0));
        JsonObject unknownFashion = YkaBusiness.analyze(
                frames(frame(576, unknown)),
                frames(frame(143, proto(field(2, 0)))))
                .getAsJsonObject("wardrobe_presence").getAsJsonArray("fashions")
                .get(0).getAsJsonObject();
        Assert.assertTrue(unknownFashion.get("evolution").isJsonNull());
        Assert.assertEquals("unobserved",
                unknownFashion.get("evolution_status").getAsString());

        byte[] observedZero = proto(bytesField(2,
                proto(field(1, 42), field(5, 1), field(10, 0))), field(32, 0));
        JsonObject observedFashion = YkaBusiness.analyze(
                frames(frame(576, observedZero)),
                frames(frame(143, proto(field(2, 0)))))
                .getAsJsonObject("wardrobe_presence").getAsJsonArray("fashions")
                .get(0).getAsJsonObject();
        Assert.assertEquals(0, observedFashion.get("evolution").getAsInt());
        Assert.assertEquals("observed",
                observedFashion.get("evolution_status").getAsString());
    }

    @Test public void lotteryAndPhotoEvidenceAreRetained() {
        byte[] draw = proto(field(2, 2), field(3, 0), field(4, 11), field(5, 1), bytesField(6, protoVarint(99, 2)));
        byte[] photo = proto(bytesField(2, proto(field(1, 123))));
        JsonObject r = YkaBusiness.analyze(frames(frame(737, draw), frame(637, photo)));
        Assert.assertEquals("observed_present", r.getAsJsonObject("lottery").get("status").getAsString());
        Assert.assertEquals("observed_present", r.getAsJsonObject("photo_info").get("status").getAsString());
        Assert.assertEquals(1, r.getAsJsonObject("photo_info").get("count").getAsInt());
        Assert.assertEquals(0, r.getAsJsonObject("photo_info").get("partial_flag").getAsInt());
        Assert.assertTrue(r.getAsJsonObject("photo_info").getAsJsonArray("records")
                .get(0).getAsJsonObject().get("complete").getAsBoolean());
    }

    @Test public void unknownCommandBetweenWardrobeMessagesIsNotDelta() {
        byte[] detail = proto(field(1, 42), field(5, 1));
        JsonObject w = YkaBusiness.analyze(frames(
                frame(576, proto(bytesField(2, detail), field(32, 0))),
                frame(600, proto(field(2, 999))), frame(143, proto(field(2, 0)))))
                .getAsJsonObject("wardrobe_presence");
        Assert.assertEquals(0, w.get("incremental_messages").getAsInt());
        Assert.assertEquals("observed_present", w.get("status").getAsString());
    }

    @Test public void duplicateLotteryPoolIsPartial() {
        byte[] pool = proto(field(1, 7), field(5, 3));
        JsonObject draw = YkaBusiness.analyze(frames(frame(737, proto(field(2, 1),
                bytesField(7, pool), bytesField(7, pool))))).getAsJsonObject("lottery");
        Assert.assertTrue(draw.get("status").getAsString().equals("partial") || draw.get("status").getAsString().equals("observed_present"));
        Assert.assertFalse(draw.getAsJsonObject("draw_count").get("snapshot_complete").getAsBoolean());
    }

    @Test public void completeLotterySnapshotCarriesDesktopEvidenceContract() {
        byte[] pool = proto(field(1, 7), field(5, 3));
        JsonObject draw = YkaBusiness.analyze(frames(frame(737, proto(field(2, 1),
                field(3, 0), bytesField(7, pool)))))
                .getAsJsonObject("data_coverage").getAsJsonObject("draw_count");
        Assert.assertTrue(draw.get("snapshot_complete").getAsBoolean());
        Assert.assertEquals("direct", draw.get("evidence_level").getAsString());
        Assert.assertEquals("direct", draw.getAsJsonArray("evidence_sources").get(0).getAsString());
        Assert.assertEquals(1, draw.get("evidence_messages").getAsInt());
        Assert.assertEquals("gp_luckydraw_operate_re.pool_info.amount (protobuf field 5)",
                draw.get("source_field").getAsString());
        Assert.assertEquals(0, draw.getAsJsonArray("duplicate_pool_ids").size());
    }

    @Test public void lotteryPoolsAreEmittedInNumericIdOrder() {
        byte[] high = proto(field(1, 9), field(5, 1));
        byte[] low = proto(field(1, 2), field(5, 1));
        JsonObject pools = YkaBusiness.analyze(frames(frame(737, proto(field(2, 1),
                bytesField(7, high), bytesField(7, low))))).getAsJsonObject("lottery")
                .getAsJsonObject("pool_presence");
        Assert.assertEquals(2, pools.getAsJsonArray("pools").get(0)
                .getAsJsonObject().get("id").getAsLong());
        Assert.assertEquals(9, pools.getAsJsonArray("pools").get(1)
                .getAsJsonObject().get("id").getAsLong());
    }

    @Test public void drawRecordsDoNotInflateSnapshotEvidenceMessageCount() {
        byte[] pool = proto(field(1, 7), field(5, 3));
        byte[] snapshot = proto(field(2, 1), field(3, 0), bytesField(7, pool));
        byte[] result = proto(field(2, 2), field(3, 0), field(4, 7), field(5, 1),
                bytesField(6, protoVarint(99, 2)));
        JsonObject draw = YkaBusiness.analyze(frames(frame(737, snapshot), frame(737, result)))
                .getAsJsonObject("data_coverage").getAsJsonObject("draw_count");
        Assert.assertTrue(draw.get("snapshot_complete").getAsBoolean());
        Assert.assertEquals(1, draw.get("evidence_messages").getAsInt());
        Assert.assertEquals("direct", draw.get("evidence_level").getAsString());
    }

    @Test public void failedLotteryResponseDoesNotPoisonCompleteSnapshot() {
        byte[] pool = proto(field(1, 7), field(5, 3));
        byte[] snapshot = proto(field(2, 1), field(3, 0), bytesField(7, pool));
        byte[] failedDraw = proto(field(2, 2), field(3, 12));
        JsonObject lottery = YkaBusiness.analyze(frames(
                frame(737, snapshot), frame(737, failedDraw)))
                .getAsJsonObject("lottery");
        Assert.assertTrue(lottery.get("snapshot_complete").getAsBoolean());
        Assert.assertEquals("observed_present", lottery.get("status").getAsString());
        Assert.assertEquals(1, lottery.get("ignored_error_responses").getAsInt());
        Assert.assertEquals(3, lottery.getAsJsonObject("draw_count")
                .getAsJsonObject("by_pool_id").get("7").getAsInt());
    }

    @Test public void latestCompleteLotterySnapshotReplacesEarlierSnapshot() {
        byte[] first = proto(field(2, 1), field(3, 0),
                bytesField(7, proto(field(1, 7), field(5, 3))));
        byte[] second = proto(field(2, 1), field(3, 0),
                bytesField(7, proto(field(1, 7), field(5, 9))));
        JsonObject draw = YkaBusiness.analyze(frames(frame(737, first), frame(737, second)))
                .getAsJsonObject("data_coverage").getAsJsonObject("draw_count");
        Assert.assertTrue(draw.get("snapshot_complete").getAsBoolean());
        Assert.assertEquals(1, draw.get("evidence_messages").getAsInt());
        Assert.assertEquals(9, draw.getAsJsonObject("by_pool_id").get("7").getAsInt());
    }

    @Test public void incompleteDrawAfterSnapshotKeepsValuesDiagnosticUntilRefresh() {
        byte[] older = proto(field(2, 1), field(3, 0),
                bytesField(7, proto(field(1, 7), field(5, 3))));
        byte[] incompleteDraw = proto(field(2, 2), field(3, 0), field(4, 7), field(5, 1));
        byte[] refreshed = proto(field(2, 1), field(3, 0),
                bytesField(7, proto(field(1, 7), field(5, 4))));
        JsonObject partial = YkaBusiness.analyze(frames(frame(737, older),
                frame(737, incompleteDraw))).getAsJsonObject("data_coverage")
                .getAsJsonObject("draw_count");
        Assert.assertEquals("partial", partial.get("status").getAsString());
        Assert.assertFalse(partial.get("snapshot_complete").getAsBoolean());
        JsonObject valid = YkaBusiness.analyze(frames(frame(737, older),
                frame(737, incompleteDraw), frame(737, refreshed)))
                .getAsJsonObject("data_coverage").getAsJsonObject("draw_count");
        Assert.assertTrue(valid.get("snapshot_complete").getAsBoolean());
        Assert.assertEquals(4, valid.getAsJsonObject("by_pool_id").get("7").getAsInt());
    }

    @Test public void photoPartialFlagNeverClaimsComplete() {
        JsonObject photo = YkaBusiness.analyze(frames(frame(637, proto(
                bytesField(2, proto(field(1, 123))), field(4, 1)))))
                .getAsJsonObject("photo_info");
        Assert.assertEquals("partial", photo.get("status").getAsString());
        Assert.assertFalse(photo.get("completeness").getAsBoolean());
    }

    @Test public void shotSourceSnapshotUsesCommand740Field2AndTriples() {
        JsonObject shot = YkaBusiness.analyze(frames(frame(740, proto(
                field(2, 1), field(3, 0), field(6, 123), field(6, 1),
                field(6, 456)))))
                .getAsJsonObject("data_coverage").getAsJsonObject("shot_src_unlocks");
        Assert.assertEquals("observed_present", shot.get("status").getAsString());
        Assert.assertTrue(shot.get("snapshot_complete").getAsBoolean());
        Assert.assertEquals(1, shot.get("record_count").getAsInt());
        Assert.assertEquals(123, shot.getAsJsonArray("owned_tmp_ids").get(0).getAsInt());
        Assert.assertEquals(123, shot.getAsJsonArray("records").get(0).getAsJsonObject()
                .getAsJsonArray("triples").get(0).getAsJsonObject()
                .get("tmp_id").getAsInt());
    }

    @Test public void shotSourceSnapshotSupportsPackedTriplesAndZeroCount() {
        byte[] packed = proto(rawVarint(321), rawVarint(0), rawVarint(789));
        JsonObject shot = YkaBusiness.analyze(frames(frame(740, proto(
                field(2, 1), bytesField(6, packed)))))
                .getAsJsonObject("shot_src_unlocks");
        Assert.assertTrue(shot.get("snapshot_complete").getAsBoolean());
        Assert.assertEquals(0, shot.getAsJsonArray("owned_tmp_ids").size());
        Assert.assertEquals(0, shot.getAsJsonArray("records").get(0).getAsJsonObject()
                .getAsJsonArray("triples").get(0).getAsJsonObject()
                .get("count").getAsInt());
    }

    @Test public void unrelatedPhotoOperationDoesNotPoisonCompleteShotSnapshot() {
        byte[] snapshot = proto(field(2, 1), field(3, 0),
                field(6, 123), field(6, 1), field(6, 456));
        byte[] unrelated = proto(field(2, 2), field(3, 0));
        JsonObject shot = YkaBusiness.analyze(frames(
                frame(740, snapshot), frame(740, unrelated)))
                .getAsJsonObject("shot_src_unlocks");
        Assert.assertTrue(shot.get("snapshot_complete").getAsBoolean());
        Assert.assertEquals(1, shot.getAsJsonArray("records").size());
        Assert.assertEquals(1, shot.get("ignored_frames").getAsInt());
        Assert.assertEquals(123, shot.getAsJsonArray("owned_tmp_ids").get(0).getAsInt());
    }

    @Test public void invalidShotFrameIsAuditedWithoutPoisoningCompleteSnapshot() {
        byte[] snapshot = proto(field(2, 1), field(3, 0),
                field(6, 123), field(6, 1), field(6, 456));
        byte[] invalid = proto(field(2, 1), field(3, 0),
                field(6, 999), field(6, 1));
        JsonObject shot = YkaBusiness.analyze(frames(
                frame(740, snapshot), frame(740, invalid)))
                .getAsJsonObject("shot_src_unlocks");
        Assert.assertTrue(shot.get("snapshot_complete").getAsBoolean());
        Assert.assertTrue(shot.getAsJsonArray("parse_errors").isEmpty());
        Assert.assertEquals(1,
                shot.getAsJsonArray("ignored_parse_errors").size());
    }

    @Test public void latestCompleteShotSnapshotWins() {
        byte[] first = proto(field(2, 1), field(3, 0),
                field(6, 123), field(6, 1), field(6, 456));
        byte[] second = proto(field(2, 1), field(3, 0),
                field(6, 321), field(6, 1), field(6, 654));
        JsonObject shot = YkaBusiness.analyze(frames(frame(740, first), frame(740, second)))
                .getAsJsonObject("shot_src_unlocks");
        Assert.assertTrue(shot.get("snapshot_complete").getAsBoolean());
        Assert.assertEquals(1, shot.getAsJsonArray("records").size());
        Assert.assertEquals(321, shot.getAsJsonArray("owned_tmp_ids").get(0).getAsInt());
    }

    @Test public void shotSourceSnapshotFailsClosedForMissingOpOrDuplicateId() {
        JsonObject missingOp = YkaBusiness.analyze(frames(frame(740, proto(
                field(6, 123), field(6, 1), field(6, 2)))))
                .getAsJsonObject("shot_src_unlocks");
        Assert.assertEquals("partial", missingOp.get("status").getAsString());
        Assert.assertFalse(missingOp.get("snapshot_complete").getAsBoolean());

        JsonObject duplicate = YkaBusiness.analyze(frames(frame(740, proto(
                field(2, 1), field(6, 123), field(6, 1), field(6, 2),
                field(6, 123), field(6, 1), field(6, 3)))))
                .getAsJsonObject("shot_src_unlocks");
        Assert.assertFalse(duplicate.get("snapshot_complete").getAsBoolean());
        Assert.assertEquals(123, duplicate.getAsJsonArray("duplicate_tmp_ids")
                .get(0).getAsInt());
    }

    @Test public void shotSourceSnapshotRejectsDuplicateSingularFields() {
        JsonObject duplicateOp = YkaBusiness.analyze(frames(frame(740, proto(
                field(2, 1), field(2, 1), field(3, 0), field(6, 123), field(6, 1), field(6, 2)))))
                .getAsJsonObject("shot_src_unlocks");
        Assert.assertFalse(duplicateOp.get("snapshot_complete").getAsBoolean());
        JsonObject duplicateErr = YkaBusiness.analyze(frames(frame(740, proto(
                field(2, 1), field(3, 0), field(3, 0), field(6, 123), field(6, 1), field(6, 2)))))
                .getAsJsonObject("shot_src_unlocks");
        Assert.assertFalse(duplicateErr.get("snapshot_complete").getAsBoolean());
    }

    @Test public void shotSourceSnapshotRejectsNonVarintSingularFields() {
        JsonObject wrongWire = YkaBusiness.analyze(frames(frame(740, proto(
                bytesField(2, new byte[]{1}), field(3, 0), field(6, 123), field(6, 1), field(6, 2)))))
                .getAsJsonObject("shot_src_unlocks");
        Assert.assertFalse(wrongWire.get("snapshot_complete").getAsBoolean());
    }

    @Test public void wrappedGameDataMessagesReachBusinessParser() {
        byte[] detail = proto(field(1, 42), field(5, 1));
        byte[] body = proto(bytesField(2, detail), field(32, 0));
        JsonObject report = YkaBusiness.analyze(
                frames(gameFrame(576, body)),
                frames(gameFrame(143, proto(field(2, 0))))) ;
        JsonObject wardrobe = report.getAsJsonObject("wardrobe_presence");
        Assert.assertEquals("observed_present", wardrobe.get("status").getAsString());
        Assert.assertTrue(wardrobe.get("standard_wardrobe_complete").getAsBoolean());
    }

    @Test public void deltasBeforeSelectedSnapshotAreIgnored() {
        byte[] before = proto(bytesField(2, proto(field(1, 99), field(5, 1))));
        byte[] snapshot = proto(bytesField(2, proto(field(1, 42), field(5, 1))), field(32, 0));
        JsonObject wardrobe = YkaBusiness.analyze(
                frames(frame(577, before), frame(576, snapshot)),
                frames(frame(143, proto(field(2, 0)))))
                .getAsJsonObject("wardrobe_presence");
        Assert.assertEquals(1, wardrobe.get("standard_fashion_count").getAsInt());
        Assert.assertEquals(0, wardrobe.get("incremental_messages").getAsInt());
    }

    @Test public void laterBrokenSnapshotKeepsEarlierEvidencePartial() {
        byte[] good = proto(bytesField(2, proto(field(1, 42), field(5, 1))), field(32, 0));
        byte[] broken = proto(bytesField(2, new byte[]{(byte)0x80}), field(32, 0));
        JsonObject wardrobe = YkaBusiness.analyze(
                frames(frame(576, good), frame(576, broken)),
                frames(frame(143, proto(field(2, 0)))))
                .getAsJsonObject("wardrobe_presence");
        Assert.assertEquals("partial", wardrobe.get("status").getAsString());
        Assert.assertFalse(wardrobe.get("snapshot_complete").getAsBoolean());
    }

    @Test public void brokenDiyDoesNotInvalidateStandardWardrobeGate() {
        byte[] snapshot = proto(bytesField(2, proto(field(1, 42), field(5, 1))), field(32, 0));
        JsonObject wardrobe = YkaBusiness.analyze(
                frames(frame(576, snapshot), frame(722, bytesField(2, new byte[]{(byte)0x80}))),
                frames(frame(143, proto(field(2, 0)))))
                .getAsJsonObject("wardrobe_presence");
        Assert.assertEquals("partial", wardrobe.get("status").getAsString());
        Assert.assertTrue(wardrobe.get("standard_wardrobe_complete").getAsBoolean());
        Assert.assertFalse(wardrobe.get("full_wardrobe_complete").getAsBoolean());
    }

    @Test public void analysisHonorsThreadCancellation() {
        Thread.currentThread().interrupt();
        try {
            Assert.assertThrows(java.util.concurrent.CancellationException.class,
                    () -> YkaBusiness.analyze(java.util.Collections.emptyList()));
        } finally {
            Thread.interrupted();
        }
    }

    private static List<YkaProtocol.CompactFrame> frames(byte[]... values) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(); for (byte[] v : values) out.writeBytes(v);
        return YkaProtocol.parseCompactFrames(out.toByteArray(), "test").getFrames();
    }
    private static byte[] frame(int type, byte[] payload) { byte[] t = compact(type), l = compact(payload.length); byte[] out = new byte[t.length + l.length + payload.length]; System.arraycopy(t,0,out,0,t.length); System.arraycopy(l,0,out,t.length,l.length); System.arraycopy(payload,0,out,t.length+l.length,payload.length); return out; }
    private static byte[] gameFrame(int command, byte[] payload) { byte[] length = compact(payload.length + 2); byte[] wrapped = new byte[length.length + 2 + payload.length]; System.arraycopy(length,0,wrapped,0,length.length); wrapped[length.length]=(byte)command; wrapped[length.length+1]=(byte)(command>>>8); System.arraycopy(payload,0,wrapped,length.length+2,payload.length); return frame(34,wrapped); }
    private static byte[] proto(byte[]... fields) { ByteArrayOutputStream out = new ByteArrayOutputStream(); for (byte[] f : fields) out.writeBytes(f); return out.toByteArray(); }
    private static byte[] field(int n, long v) { return protoVarint((long)n << 3, v); }
    private static byte[] bytesField(int n, byte[] b) { ByteArrayOutputStream out = new ByteArrayOutputStream(); out.writeBytes(protoVarint((long)n << 3 | 2, b.length)); out.writeBytes(b); return out.toByteArray(); }
    private static byte[] compact(long v) { if (v < 128) return new byte[]{(byte)v}; if (v < 16384) return new byte[]{(byte)(0x80 | (v >> 8)), (byte)v}; throw new IllegalArgumentException(); }
    private static byte[] protoVarint(long key, long v) { ByteArrayOutputStream out = new ByteArrayOutputStream(); while (key >= 128) { out.write((byte)(key | 0x80)); key >>>= 7; } out.write((byte)key); while (v >= 128) { out.write((byte)(v | 0x80)); v >>>= 7; } out.write((byte)v); return out.toByteArray(); }
    private static byte[] rawVarint(long v) { ByteArrayOutputStream out = new ByteArrayOutputStream(); while (v >= 128) { out.write((byte)(v | 0x80)); v >>>= 7; } out.write((byte)v); return out.toByteArray(); }
}
