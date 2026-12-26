package com.emanuelef.remote_capture.yka.export;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import org.junit.Assert;
import org.junit.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.Set;

/** All states are made up; the IDs and names are those of the bundled tables. */
public class YkaAccountExportTest {
    /** 2026-12-25 20:00 in China. */
    private static final long NOW = 1_798_200_000L;

    @Test public void bundledTablesHaveOneNamePerId() throws Exception {
        JsonObject tables = JsonParser.parseString(tables()).getAsJsonObject();
        int rows = 0;
        for(String type : YkaAccountExport.ITEM_TYPES) {
            Set<Long> ids = new HashSet<>();
            for(JsonElement row : tables.getAsJsonObject("items").getAsJsonArray(type)) {
                Assert.assertTrue(type, ids.add(row.getAsJsonArray().get(0).getAsLong()));
                Assert.assertFalse(type, row.getAsJsonArray().get(1).getAsString().isBlank());
            }
            rows += ids.size();
        }
        Assert.assertEquals(6111, rows);
        // Two types sharing a lock would list one item twice.
        Set<Long> locks = new HashSet<>();
        for(String type : YkaAccountExport.PHOTO_TYPES)
            for(JsonElement row : tables.getAsJsonObject("items").getAsJsonArray(type))
                Assert.assertTrue(locks.add(row.getAsJsonArray().get(0).getAsLong()));
    }

    @Test public void itemsAreSortedByTypeAndNamed() throws Exception {
        JsonObject items = export().items(report("\"items\":{"
                + "\"photo_locks\":{\"complete\":true,\"entries\":[[3948,1,1700000000],"
                + "[3949,0,1700000000],[9924,2,0],[4230,1,0],[7364,1,0],[5648,1,0],[999999,1,0]]},"
                + "\"avatars\":{\"complete\":true,\"entries\":[[1,1234]]},"
                + "\"avatar_frames\":{\"complete\":true,\"entries\":[[1," + (NOW - 1) + "],"
                + "[2,0],[3," + (NOW + 1) + "]]},"
                + "\"chat_bubbles\":{\"complete\":true,\"entries\":[[0,0],[1,5],[9999,0]]},"
                + "\"furniture\":{\"complete\":false,\"entries\":[[1787,3,1],[1788,0,0],[999999,2,2]]}}"));
        Assert.assertEquals("{\"complete\":true,\"owned\":[{\"id\":3948,\"name\":\"可爱攻势\","
                + "\"unlocked_at\":1700000000}]}", items.get("poses").toString());
        Assert.assertEquals("[{\"id\":9924,\"name\":\"社交网络\"}]", owned(items, "photo_frames"));
        Assert.assertEquals("[{\"id\":4230,\"name\":\"温暖小憩\"}]", owned(items, "scenes"));
        Assert.assertEquals("[{\"id\":7364,\"name\":\"浣熊博士\"}]", owned(items, "cute_shots"));
        Assert.assertEquals("[{\"id\":5648,\"name\":\"缤纷落英\"}]", owned(items, "effects"));
        Assert.assertEquals("[{\"id\":1,\"name\":\"默认\"}]", owned(items, "avatars"));
        Assert.assertEquals("[{\"id\":2,\"name\":\"默认\"},{\"id\":3,\"name\":\"芷兰玉树\","
                + "\"expires_at\":" + (NOW + 1) + "}]", owned(items, "avatar_frames"));
        Assert.assertEquals("[{\"id\":0,\"name\":\"默认气泡\"},{\"id\":9999}]",
                owned(items, "chat_bubbles"));
        Assert.assertEquals("{\"complete\":false,\"owned\":[{\"id\":1787,\"name\":\"测试家具1\","
                + "\"count\":3,\"placed\":1}],\"unlisted\":[{\"id\":999999,\"count\":2,"
                + "\"placed\":2}]}", items.get("furniture").toString());
        Assert.assertNull("a result of Ver1.9-beta3", export().items(report("\"x\":1")));
        Assert.assertNull(export().recharge(report("\"x\":1")));
    }

    @Test public void rechargeNamesOnlyWhatBelongsToTheRunningPeriod() throws Exception {
        String rewards = "\"rewards\":{\"complete\":true,\"entries\":["
                + "[4,1,1797000000,1799000000],[70,0,0,6],[73,0,1,5],[282,0,1,2147483642],"
                + "[283,0,2,3],[443,0,1,9],[608,0,0,0],[613,7,1,130]]}";
        String running = "\"activities\":{\"complete\":true,\"entries\":"
                + "[[134122,1,2],[134358,1,2]]}";
        JsonObject recharge = export().recharge(report("\"recharge\":{" + rewards + "," + running
                + ",\"limits\":{\"complete\":true,\"entries\":[[102963,0,1],[15708," + (NOW - 5)
                + ",2],[16009," + (NOW + 5) + ",1],[16478,0,0],[42,0,9]]}"
                + ",\"achievements\":{\"complete\":true,\"entries\":[[2481,5],[3,5]]}"
                + ",\"vip\":{\"level\":3,\"experience\":200}}"));
        JsonObject packages = recharge.getAsJsonObject("packages");
        Assert.assertTrue(packages.get("complete").getAsBoolean());
        Assert.assertEquals(2, packages.getAsJsonArray("bought").size());
        Assert.assertEquals("每日金币礼盒", packages.getAsJsonArray("bought").get(0)
                .getAsJsonObject().get("name").getAsString());
        Assert.assertEquals("{\"limit_id\":102963,\"gift_id\":579,\"kind\":\"直购礼包\","
                        + "\"name\":\"破晓·逐光邀请函礼包\",\"activity_ids\":[102959],\"count\":1}",
                packages.getAsJsonArray("bought").get(1).toString());

        JsonObject timed = recharge.getAsJsonObject("timed");
        Assert.assertEquals("幻羽栖光", timed.get("name").getAsString());
        Assert.assertEquals(130, timed.get("points").getAsInt());
        StringBuilder reached = new StringBuilder();
        for(JsonElement tier : timed.getAsJsonArray("tiers"))
            reached.append(tier.getAsJsonObject().get("reached").getAsBoolean() ? 'y' : 'n');
        Assert.assertEquals("yyn", reached.toString());

        Assert.assertEquals("[{\"achievement_id\":2481,\"activity_id\":57225,\"name\":\"新芽初绽\","
                + "\"period\":\"7.17-8.6\"}]", recharge.getAsJsonObject("festival")
                .get("reached").toString());
        Assert.assertEquals("[{\"reward_type\":4,\"name\":\"甄选\",\"starts_at\":1797000000,"
                + "\"ends_at\":1799000000}]", recharge.get("month_cards").toString());
        Assert.assertTrue(recharge.get("first_recharge").getAsBoolean());
        Assert.assertEquals("{\"level\":3,\"experience\":200}", recharge.get("vip").toString());

        // 443 and 608 belong to seasons that have ended, 282 to a pass that is not open.
        StringBuilder passes = new StringBuilder();
        for(JsonElement pass : recharge.getAsJsonArray("passes"))
            passes.append(pass.getAsJsonObject().get("name").getAsString()).append('=')
                    .append(pass.getAsJsonObject().get("paid")).append(' ');
        Assert.assertEquals("缓存心动=true 夜莺与利刃=true ", passes.toString());
    }

    @Test public void unknownPeriodsStayUnknown() throws Exception {
        String rewards = "\"rewards\":{\"complete\":true,\"entries\":[[283,0,2,3],[613,7,1,130]]}";
        // No activity list, and one with two cumulative recharge events at the same time.
        for(String activities : new String[] { "\"complete\":false,\"entries\":[[134122,1,2]]",
                "\"complete\":true,\"entries\":[[132180,1,2],[134122,1,2]]" }) {
            JsonObject recharge = export().recharge(report("\"recharge\":{" + rewards
                    + ",\"activities\":{" + activities + "}}"));
            Assert.assertTrue(recharge.get("timed").isJsonNull());
            Assert.assertEquals(0, recharge.getAsJsonArray("passes").size());
            Assert.assertTrue(recharge.get("first_recharge").isJsonNull());
            Assert.assertTrue(recharge.get("vip").isJsonNull());
            Assert.assertFalse(recharge.getAsJsonObject("packages").get("complete").getAsBoolean());
        }
    }

    @Test public void periodsWithoutAYearMayCrossNewYear() {
        Assert.assertTrue(YkaAccountExport.inPeriod("11/24~01/04", NOW));
        Assert.assertTrue(YkaAccountExport.inPeriod("12.25-1.23", NOW));
        Assert.assertFalse(YkaAccountExport.inPeriod("10/13~11/23", NOW));
        Assert.assertFalse(YkaAccountExport.inPeriod("11/24~01/04", 0));
        Assert.assertFalse(YkaAccountExport.inPeriod("", NOW));
    }

    private static String owned(JsonObject items, String type) {
        JsonArray owned = items.getAsJsonObject(type).getAsJsonArray("owned");
        return owned.toString();
    }

    private static JsonObject report(String content) {
        return JsonParser.parseString("{\"capture\":{\"last_packet_epoch_s\":" + NOW + "},"
                + content + "}").getAsJsonObject();
    }

    private static YkaAccountExport export() throws Exception {
        return new YkaAccountExport(tables());
    }

    private static String tables() throws Exception {
        return new String(Files.readAllBytes(Path.of("src/main/assets",
                YkaAccountExport.TABLES_ASSET)), StandardCharsets.UTF_8);
    }
}
