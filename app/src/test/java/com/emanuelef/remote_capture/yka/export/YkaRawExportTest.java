package com.emanuelef.remote_capture.yka.export;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import org.junit.Assert;
import org.junit.Test;

public class YkaRawExportTest {
    @Test public void exportsOnlyGameFactsFromFullReport() {
        JsonObject report = JsonParser.parseString("{"
                + "\"capture\":{\"sha256\":\"abc\",\"packet_count\":12},"
                + "\"observed_opcodes\":[143,740],"
                + "\"account_identity\":{\"account_id\":\"447430\",\"channel\":\"zulong\","
                + "\"server_id\":\"1017\"},"
                + "\"data_coverage\":{\"wardrobe_presence\":{"
                + "\"snapshot_complete\":true,\"standard_wardrobe_complete\":true,"
                + "\"full_wardrobe_complete\":false,\"diy_status\":\"observed\","
                + "\"standard_fashion_count\":2,\"diy_fashion_count\":1,"
                + "\"catalog\":{\"fashion_catalog_count\":100,\"sha256\":\"cat\","
                + "\"pool_catalog_sha256\":\"pool\",\"pool_catalog_schema_version\":5,"
                + "\"compact_catalog_id\":\"c1\"},"
                + "\"fashions\":["
                + "{\"kind\":\"standard\",\"fashion_index\":101,\"owned\":true,"
                + "\"ui_owned\":true,\"count\":1,\"source_command\":722,"
                + "\"evolution\":2,\"unlocked_plate_count\":3,"
                + "\"unlocked_plate_mask\":7,\"modeling_unlock_mask\":1},"
                + "{\"kind\":\"diy_instance\",\"fashion_index\":9001,\"owned\":true,"
                + "\"ui_owned\":true,\"count\":1,\"source_command\":737,"
                + "\"evolution\":1,\"unlocked_plate_count\":1},"
                + "{\"kind\":\"unknown\",\"fashion_index\":5,\"owned\":true}"
                + "]}},"
                + "\"lottery\":{\"draw_count\":{\"status\":\"observed_present\","
                + "\"snapshot_complete\":true,\"scope\":\"account\","
                + "\"by_pool_id\":{\"91\":38,\"90\":0,\"bad\":5}},"
                + "\"pool_presence\":{\"status\":\"observed_present\","
                + "\"pools\":[{\"id\":1,\"amount\":99}]}},"
                + "\"photo_info\":{\"records\":[{\"photo_ids\":[11,12],"
                + "\"photo_decos\":[21],\"complete\":true}]},"
                + "\"shot_src_unlocks\":{\"snapshot_complete\":true,"
                + "\"owned_tmp_ids\":[900,901]}"
                + "}").getAsJsonObject();

        JsonObject raw = YkaRawExport.build(report, "2026-12-25T00:00:00+08:00");
        Assert.assertEquals("yka.raw", raw.get("schema").getAsString());
        Assert.assertEquals(1, raw.get("version").getAsInt());
        Assert.assertEquals("2026-12-25T00:00:00+08:00", raw.get("generated_at").getAsString());
        Assert.assertEquals("YKAPhone",
                raw.getAsJsonObject("source").get("app").getAsString());
        Assert.assertEquals("abc",
                raw.getAsJsonObject("source").get("capture_sha256").getAsString());
        Assert.assertEquals("447430",
                raw.getAsJsonObject("account").get("account_id").getAsString());
        Assert.assertEquals("zulong",
                raw.getAsJsonObject("account").get("channel").getAsString());

        JsonObject wardrobe = raw.getAsJsonObject("wardrobe");
        Assert.assertEquals(2, wardrobe.get("standard_count").getAsInt());
        Assert.assertEquals(1, wardrobe.get("diy_count").getAsInt());
        JsonArray fashions = wardrobe.getAsJsonArray("fashions");
        JsonArray diy = wardrobe.getAsJsonArray("diy_instances");
        Assert.assertEquals(1, fashions.size());
        Assert.assertEquals(1, diy.size());
        JsonObject first = fashions.get(0).getAsJsonObject();
        Assert.assertEquals(101, first.get("fashion_id").getAsLong());
        Assert.assertEquals(2, first.get("evolution").getAsInt());
        Assert.assertEquals(7, first.get("unlocked_plate_mask").getAsLong());
        Assert.assertEquals(1, first.get("modeling_unlock_mask").getAsLong());
        JsonObject diyFirst = diy.get(0).getAsJsonObject();
        Assert.assertEquals(9001, diyFirst.get("id").getAsLong());
        Assert.assertFalse(diyFirst.has("fashion_id"));
        Assert.assertFalse(diyFirst.has("evolution"));
        Assert.assertFalse(diyFirst.has("modeling_unlock_mask"));

        JsonObject gacha = raw.getAsJsonObject("gacha");
        Assert.assertTrue(gacha.get("draw_observed").getAsBoolean());
        Assert.assertEquals("account", gacha.get("scope").getAsString());
        JsonArray draws = gacha.getAsJsonArray("draws");
        Assert.assertEquals(2, draws.size());
        Assert.assertEquals(90, draws.get(0).getAsJsonObject()
                .get("lottery_pool_id").getAsLong());
        Assert.assertEquals(0, draws.get(0).getAsJsonObject().get("amount").getAsLong());
        Assert.assertEquals(91, draws.get(1).getAsJsonObject()
                .get("lottery_pool_id").getAsLong());
        Assert.assertEquals(38, draws.get(1).getAsJsonObject().get("amount").getAsLong());

        Assert.assertTrue(raw.getAsJsonObject("photo").get("complete").getAsBoolean());
        Assert.assertEquals(2, raw.getAsJsonObject("photo")
                .getAsJsonArray("photo_ids").size());
        Assert.assertTrue(raw.getAsJsonObject("shot_src").get("complete").getAsBoolean());
        Assert.assertEquals(2, raw.getAsJsonObject("shot_src")
                .getAsJsonArray("owned_lock_ids").size());
        String json = YkaRawExport.toJson(raw);
        Assert.assertFalse(json.contains("13w"));
        Assert.assertFalse(json.contains("kouchi"));
        Assert.assertFalse(json.contains("handbook"));
    }

    @Test public void fallsBackToPoolPresenceWhenDrawCountIsNotSnapshotComplete() {
        JsonObject report = JsonParser.parseString("{"
                + "\"lottery\":{"
                + "\"draw_count\":{\"status\":\"observed_present\",\"snapshot_complete\":false,"
                + "\"by_pool_id\":{\"91\":38}},"
                + "\"pool_presence\":{\"status\":\"observed_present\","
                + "\"pools\":[{\"id\":12,\"amount\":4},{\"id\":13,\"amount\":1}]}},"
                + "\"data_coverage\":{\"wardrobe_presence\":{\"fashions\":[]}}"
                + "}").getAsJsonObject();
        JsonObject raw = YkaRawExport.build(report, "now");
        JsonObject gacha = raw.getAsJsonObject("gacha");
        Assert.assertFalse(gacha.get("draw_observed").getAsBoolean());
        JsonArray draws = gacha.getAsJsonArray("draws");
        Assert.assertEquals(2, draws.size());
        Assert.assertEquals(12, draws.get(0).getAsJsonObject()
                .get("lottery_pool_id").getAsLong());
        Assert.assertEquals(4, draws.get(0).getAsJsonObject().get("amount").getAsLong());
        Assert.assertEquals(0, raw.getAsJsonObject("wardrobe")
                .getAsJsonArray("fashions").size());
    }

    @Test public void missingOptionalSectionsProduceEmptyDefaults() {
        JsonObject raw = YkaRawExport.build(new JsonObject(), "now");
        Assert.assertEquals("yka.raw", raw.get("schema").getAsString());
        Assert.assertEquals(0, raw.getAsJsonObject("account").size());
        Assert.assertEquals(0, raw.getAsJsonObject("wardrobe")
                .getAsJsonArray("fashions").size());
        Assert.assertEquals(0, raw.getAsJsonObject("gacha")
                .getAsJsonArray("draws").size());
        Assert.assertEquals(0, raw.getAsJsonObject("photo")
                .getAsJsonArray("photo_ids").size());
        Assert.assertEquals(0, raw.getAsJsonObject("shot_src")
                .getAsJsonArray("owned_lock_ids").size());
    }
}