package com.emanuelef.remote_capture.yka.business;

import com.emanuelef.remote_capture.yka.protocol.YkaProtocol;
import com.google.gson.JsonObject;

import org.junit.Assert;
import org.junit.Test;

import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.List;

/** The hexadecimal bodies are the made-up samples that came with the measured layouts. */
public class YkaAccountFactsTest {
    private static final String ROLE_91 = "08a004105b";
    private static final String HOME_91 =
            "088904100918006a14085b120808daf03310041801120608dbf0331802";

    @Test public void photoLocksJoinTheLoginPiecesAndLaterCounts() {
        JsonObject locks = items(resolved(740, "08e4051001180030e7c031300130b501"),
                resolved(740, "08e4051001180030e8c031300330b801")).getAsJsonObject("photo_locks");
        Assert.assertEquals("{\"complete\":true,\"entries\":[[811111,1,181],[811112,3,184]]}",
                locks.toString());

        // 811112 has count 0 here. A favourite changes nothing, a decomposition does.
        String login = "08e4051001180030e7c03130023081a4a7da0630e8c03130003082a4a7da0638e7c031";
        Assert.assertEquals("[[811111,3,1800000001],[811112,0,1800000002]]",
                entries(items(resolved(740, login), resolved(740, "08e4051003180020e7c0312803"),
                        resolved(740, "08e4051006180020e7c031")), "photo_locks"));
        Assert.assertEquals("[[811111,0,1800000001],[811112,0,1800000002]]",
                entries(items(resolved(740, login), resolved(740, "08e4051005180020e7c0312800")),
                        "photo_locks"));
    }

    @Test public void photoLocksWithACutOffListAreIncomplete() {
        Assert.assertFalse(complete(items(resolved(740, "08e4051001180030e7c0313001")),
                "photo_locks"));
        Assert.assertFalse(complete(items(resolved(740,
                "08e4051001180030e7c031300130b501"), resolved(740, "08e4051001180030")),
                "photo_locks"));
        Assert.assertFalse(complete(items(), "photo_locks"));
        // A change without the login list does not say what else is owned.
        Assert.assertFalse(complete(items(resolved(740, "08e4051003180020e7c0312803")),
                "photo_locks"));
    }

    @Test public void profileListIsReplacedByAFullOneAndExtendedByAPartialOne() {
        String full = "08fd0412060881ea3010001a0a0882ea301080e6fe89072000";
        String partial = "08fd0412060883ea3010002001";
        JsonObject items = items(resolved(637, full), resolved(637, partial));
        Assert.assertEquals("[[800001,0],[800003,0]]", entries(items, "avatars"));
        Assert.assertEquals("[[800002,1900000000]]", entries(items, "avatar_frames"));
        Assert.assertTrue(complete(items, "avatars"));
        Assert.assertFalse(complete(items(resolved(637, partial)), "avatars"));

        items = items(resolved(637, full), resolved(637, "08fd041a060884ea3010792000"));
        Assert.assertEquals("[]", entries(items, "avatars"));
        Assert.assertEquals("[[800004,121]]", entries(items, "avatar_frames"));
        // An empty body or an error response is no list.
        Assert.assertFalse(complete(items(resolved(637, "")), "avatars"));
        Assert.assertEquals("[[800001,0]]", entries(items(resolved(637, full),
                resolved(637, "08fd041805")), "avatars"));
    }

    @Test public void chatBubblesKeepOnlyTypeZeroAndAlwaysHaveTheDefaultOne() {
        String first = "08880512080800109ab8311800120c0801109bb8311880e6fe8907189ab831";
        Assert.assertEquals("[[0,0],[810010,0]]",
                entries(items(server(648, first)), "chat_bubbles"));
        Assert.assertEquals("[[0,0],[810012,111]]", entries(items(server(648, first),
                server(648, "08880512080800109cb831186f1800")), "chat_bubbles"));
        Assert.assertFalse(complete(items(server(648, first.substring(0, first.length() - 2))),
                "chat_bubbles"));
        // The same bytes under another command are not chat bubbles.
        Assert.assertFalse(complete(items(server(648, "088004120708461000180b")),
                "chat_bubbles"));
    }

    @Test public void furnitureComesFromTheOwnHomeOnly() {
        JsonObject items = items(server(544, ROLE_91), server(521, HOME_91));
        // The second row has no total, so the client counts the placed ones.
        Assert.assertEquals("[[850010,4,1],[850011,2,2]]", entries(items, "furniture"));
        Assert.assertTrue(complete(items, "furniture"));

        String other = "088904100918006a0a085c120608dbf0331808";
        Assert.assertFalse(complete(items(server(544, ROLE_91), server(521, other)),
                "furniture"));
        Assert.assertEquals("[[850010,4,1],[850011,2,2]]", entries(items(server(544, ROLE_91),
                server(521, HOME_91), server(521, other)), "furniture"));
        Assert.assertFalse("without the own role a home cannot be assigned",
                complete(items(server(521, HOME_91)), "furniture"));
        Assert.assertFalse(complete(items(server(544, ROLE_91), server(521, "08890410091802")),
                "furniture"));
    }

    @Test public void furnitureFollowsAnAbsoluteUpdateAndDistrustsAPurchase() {
        JsonObject updated = items(server(544, ROLE_91), server(521, HOME_91),
                server(521, "08890410121800aa010c0a0808daf033100818031001"));
        Assert.assertEquals("[[850010,8,3],[850011,2,2]]", entries(updated, "furniture"));
        Assert.assertTrue(complete(updated, "furniture"));

        String buy = "08890410011800220808daf03310021800";
        Assert.assertFalse(complete(items(server(544, ROLE_91), server(521, HOME_91),
                server(521, buy)), "furniture"));
        Assert.assertTrue(complete(items(server(544, ROLE_91), server(521, HOME_91),
                server(521, buy), server(521, HOME_91)), "furniture"));
    }

    @Test public void limitsAreOneMapWithAbsoluteChanges() {
        String map = "02006f000000000000000100000070000000c800000002000000";
        JsonObject limits = recharge(server(341, map)).getAsJsonObject("limits");
        Assert.assertEquals("{\"complete\":true,\"entries\":[[111,0,1],[112,200,2]]}",
                limits.toString());
        Assert.assertEquals("[[111,0,1],[112,2147483648,3]]", entries(recharge(server(341, map),
                server(342, "700000000000008003000000")), "limits"));
        Assert.assertEquals("[]", entries(recharge(server(341, map), server(341, "0000")),
                "limits"));
        for(String bad : List.of("", map.substring(2), map + "00", "ffff"))
            Assert.assertFalse(bad, complete(recharge(server(341, bad)), "limits"));
    }

    @Test public void rewardsKeepTheLatestStateOfEachType() {
        JsonObject recharge = recharge(
                server(512, "088004120b08e504101518b881808020120e0804100e1880bec5db86c0f4a46b"
                        + "1208081f100018eb8c01"),
                server(512, "088004120b08e504100018b882808030"));
        Assert.assertEquals("[[4,14,1800000000,1802592000],[31,0,0,18027],[613,0,3,312]]",
                entries(recharge, "rewards"));
    }

    @Test public void achievementsActivitiesAndVipAreRead() {
        JsonObject recharge = recharge(
                server(148, "01008f03000064000000af040000010090030000010091030000"),
                server(151, "9803000065000000af040000"),
                server(513, "088104100218012080bec5db0650b801"),
                frame(5517, "00010000000065000004d200000929000000000000005b"));
        Assert.assertEquals("[[911,100],[920,101]]", entries(recharge, "achievements"));
        Assert.assertEquals("{\"level\":2,\"experience\":184}",
                recharge.getAsJsonObject("vip").toString());
        Assert.assertEquals("[[101,1234,2345]]", entries(recharge, "activities"));
        Assert.assertTrue(complete(recharge, "activities"));

        recharge = recharge(frame(5517, "00010000000065000004d200000929000000000000005b"),
                frame(5517, "0101ff00000065000004d200000929000000000000005b"));
        Assert.assertEquals("[]", entries(recharge, "activities"));
        Assert.assertFalse(complete(recharge(frame(5517,
                "00010000000065000004d20000092900000000000000")), "activities"));
        Assert.assertFalse(recharge().has("vip"));
    }

    @Test public void aReportForADiagnosisHasNoPurchases() {
        JsonObject report = report(server(341, "01006f0000000000000001000000"));
        Assert.assertTrue(report.toString().contains("[111,0,1]"));
        JsonObject passedOn = YkaAccountFacts.withoutRecharge(report);
        Assert.assertEquals("[items]", passedOn.keySet().toString());
        Assert.assertTrue(report.has("recharge"));
    }

    private static JsonObject items(Sent... frames) {
        return report(frames).getAsJsonObject("items");
    }

    private static JsonObject recharge(Sent... frames) {
        return report(frames).getAsJsonObject("recharge");
    }

    private static JsonObject report(Sent... frames) {
        List<YkaProtocol.CompactFrame> resolved = new ArrayList<>(), server = new ArrayList<>();
        for(Sent sent : frames) (sent.resolved ? resolved : server).add(sent.frame);
        JsonObject report = new JsonObject();
        YkaAccountFacts.addTo(report, resolved, server, List.of(34L));
        return report;
    }

    private static String entries(JsonObject sections, String name) {
        return sections.getAsJsonObject(name).get("entries").toString();
    }

    private static boolean complete(JsonObject sections, String name) {
        return sections.getAsJsonObject(name).get("complete").getAsBoolean();
    }

    private static final class Sent {
        final YkaProtocol.CompactFrame frame;
        final boolean resolved;

        Sent(int type, byte[] payload, boolean resolved) {
            frame = YkaProtocol.normalizedFrame(0, type, payload, "test");
            this.resolved = resolved;
        }
    }

    private static Sent resolved(int command, String hex) {
        return new Sent(command, bytes(hex), true);
    }

    private static Sent frame(int type, String hex) {
        return new Sent(type, bytes(hex), false);
    }

    /** A command in the wrapper 34: length, little-endian command, body. */
    private static Sent server(int command, String hex) {
        byte[] body = bytes(hex);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int length = body.length + 2;
        if(length >= 128) out.write(0x80 | (length >> 8));
        out.write(length);
        out.write(command);
        out.write(command >> 8);
        out.writeBytes(body);
        return new Sent(34, out.toByteArray(), false);
    }

    private static byte[] bytes(String hex) {
        byte[] out = new byte[hex.length() / 2];
        for(int index = 0; index < out.length; index++)
            out[index] = (byte)Integer.parseInt(hex.substring(index * 2, index * 2 + 2), 16);
        return out;
    }
}
