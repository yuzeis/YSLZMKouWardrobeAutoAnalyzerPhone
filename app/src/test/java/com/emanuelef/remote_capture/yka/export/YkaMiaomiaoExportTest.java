package com.emanuelef.remote_capture.yka.export;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import org.junit.Assert;
import org.junit.Test;

public class YkaMiaomiaoExportTest {
    private static final String POOL_CATALOG = "{"
            + "\"pools\":["
            + "{\"key\":\"k1\",\"lottery_pool_id\":11,"
            + "\"mapping_confidence\":\"verified\",\"main_requirement\":\"all\","
            + "\"main_fashion_ids\":[101],\"single_fashion_status\":false,"
            + "\"status_fashions\":["
            + "{\"fashion_id\":101,\"fashion_evolution_item_id\":1,\"color_plate_count\":2},"
            + "{\"fashion_id\":102,\"fashion_evolution_item_id\":1,\"color_plate_count\":1}],"
            + "\"piece_mapping_confidence\":\"verified_complete\",\"piece_count\":2,"
            + "\"piece_fashion_ids\":[101,102],"
            + "\"piece_marks\":[{\"slot_index\":0,\"fashion_ids\":[101]},"
            + "{\"slot_index\":1,\"fashion_ids\":[102]}]},"
            + "{\"key\":\"bgk\",\"shot_src_ids\":[900]}"
            + "]}";
    private static final String WEB_CATALOG = "{"
            + "\"pools\":{\"k1\":{\"gid\":\"g1\",\"sid\":\"s1\","
            + "\"names\":[\"A\",\"B\"],\"mainSlots\":[0]}},"
            + "\"banners\":{\"g1\":{\"sets\":{\"s1\":[\"A\",\"B\"]},"
            + "\"mainDeco\":[{\"id\":\"g1d0\",\"n\":\"DecoOne\"},"
            + "{\"id\":\"g1d1\",\"n\":\"DecoTwo\"},{\"id\":\"g1d2\",\"n\":\"Missing\"}]}},"
            + "\"fashionIdsByName\":{\"A\":[101],\"B\":[102],"
            + "\"DecoOne\":[201,2010],\"DecoTwo\":[202],\"Missing\":[999]},"
            + "\"nameAliases\":{},"
            + "\"fr\":[{\"id\":\"fr1\",\"parts\":[\"A\",\"B\"]},"
            + "{\"id\":\"fr2\",\"parts\":[\"通用部件\"]}],"
            + "\"fx\":[{\"id\":\"fx1\",\"name\":\"DecoOne\"},"
            + "{\"id\":\"fx2\",\"name\":\"DecoTwo\"}],"
            + "\"bg\":{\"bgk\":\"bg1\"},"
            + "\"account\":{\"id\":\"yka_phone\",\"name\":\"YKAPhone 抓包\"},"
            + "\"genericFrParts\":[\"通用部件\"]"
            + "}";

    @Test public void convertsRawFactsToHandbookBackup() {
        JsonObject raw = rawFixture();
        YkaMiaomiaoExport.Result result =
                YkaMiaomiaoExport.convert(raw, POOL_CATALOG, WEB_CATALOG, 0);
        Assert.assertEquals(1, result.banners);
        Assert.assertEquals(1, result.pullsBanners);
        Assert.assertEquals(1, result.sets);
        Assert.assertEquals(1, result.parts);
        Assert.assertEquals(0, result.done);
        Assert.assertEquals(1, result.dye);
        Assert.assertEquals(1, result.qh);
        Assert.assertEquals(0, result.tz);
        Assert.assertEquals(1, result.bg);
        Assert.assertEquals(3, result.gal);
        Assert.assertEquals(1, result.galFr);
        Assert.assertEquals(2, result.galFx);
        Assert.assertEquals(2, result.deco);
        Assert.assertEquals(1, result.decoDye);
        Assert.assertEquals(1, result.decoQh);
        Assert.assertEquals(0, result.recharge);

        JsonObject backup = JsonParser.parseString(result.json).getAsJsonObject();
        Assert.assertEquals("yslz-handbook", backup.get("app").getAsString());
        Assert.assertEquals(2, backup.get("v").getAsInt());
        Assert.assertEquals("1970-01-01T00:00:00.000Z",
                backup.get("exportedAt").getAsString());
        Assert.assertEquals("yka_phone", backup.get("cur").getAsString());
        JsonArray accounts = backup.getAsJsonArray("accts");
        Assert.assertEquals(1, accounts.size());
        JsonObject account = accounts.get(0).getAsJsonObject();
        Assert.assertEquals("yka_phone", account.get("id").getAsString());
        Assert.assertEquals(0, account.get("rc").getAsJsonArray().size());
        Assert.assertEquals(0, account.get("fc").getAsJsonArray().size());
        Assert.assertEquals(0, account.get("fx").getAsJsonArray().size());
        Assert.assertEquals("[\"bg1\"]", account.get("bg").toString());
        Assert.assertEquals("[\"fr2\",\"fx1\",\"fx2\"]", account.get("gal").toString());

        JsonObject record = account.getAsJsonObject("records")
                .getAsJsonObject("g1");
        Assert.assertEquals(5, record.get("pulls").getAsInt());
        JsonObject set = record.getAsJsonObject("sets").getAsJsonObject("s1");
        Assert.assertFalse(set.get("done").getAsBoolean());
        Assert.assertFalse(set.get("tz").getAsBoolean());
        Assert.assertEquals("[\"A\"]", set.get("parts").toString());
        Assert.assertEquals("[\"A\"]", set.get("dye").toString());
        // A is at evolution 2 in an incomplete set.
        Assert.assertEquals("[\"A\"]", set.get("qh").toString());
        Assert.assertEquals("[\"g1d0\",\"g1d1\"]", record.get("deco").toString());
        Assert.assertEquals("[\"g1d0\"]", record.get("decoDye").toString());
        Assert.assertEquals("[\"g1d0\"]", record.get("decoQh").toString());
    }

    @Test public void ignoresUnownedOrHiddenFashions() {
        JsonObject raw = rawFixture();
        raw.getAsJsonObject("wardrobe").getAsJsonArray("fashions")
                .get(0).getAsJsonObject().addProperty("ui_owned", false);
        YkaMiaomiaoExport.Result result =
                YkaMiaomiaoExport.convert(raw, POOL_CATALOG, WEB_CATALOG, 0);
        Assert.assertEquals(0, result.parts);
        Assert.assertEquals(0, result.dye);
        // The deco parts and fx1 still match through separately owned 2010; fx2 through 202.
        Assert.assertEquals(2, result.deco);
        Assert.assertEquals(1, result.decoDye);
        Assert.assertEquals(1, result.decoQh);
        Assert.assertEquals(2, result.galFx);
    }

    @Test public void fillsWebPartMissingFromLegacyPieceLabels() {
        String pool = "{\"pools\":[{\"key\":\"pp\",\"lottery_pool_id\":31,"
                + "\"mapping_confidence\":\"verified\",\"main_fashion_ids\":[101],"
                + "\"main_requirement\":\"any\",\"piece_mapping_confidence\":\"verified_complete\","
                + "\"piece_count\":1,\"piece_marks\":[{\"slot_index\":0,\"fashion_ids\":[101]}]}]}";
        String web = "{\"pools\":{\"pp\":{\"gid\":\"g1\",\"sid\":\"s1\","
                + "\"names\":[\"A\"],\"mainSlots\":[0]}},"
                + "\"banners\":{\"g1\":{\"sets\":{\"s1\":[\"A\",\"B\"]},\"mainDeco\":[]}},"
                + "\"fashionIdsByName\":{\"A\":[101],\"B\":[102]},"
                + "\"account\":{\"id\":\"yka_phone\",\"name\":\"YKAPhone 抓包\"}}";
        JsonObject raw = JsonParser.parseString("{\"wardrobe\":{\"fashions\":["
                + "{\"fashion_id\":101,\"owned\":true},"
                + "{\"fashion_id\":102,\"owned\":true}]}}").getAsJsonObject();
        YkaMiaomiaoExport.Result result = YkaMiaomiaoExport.convert(raw, pool, web, 0);
        Assert.assertEquals(1, result.done);
        Assert.assertEquals(2, result.parts);
        JsonObject set = JsonParser.parseString(result.json).getAsJsonObject()
                .getAsJsonArray("accts").get(0).getAsJsonObject()
                .getAsJsonObject("records").getAsJsonObject("g1")
                .getAsJsonObject("sets").getAsJsonObject("s1");
        Assert.assertTrue(set.get("done").getAsBoolean());
        Assert.assertEquals("[\"A\",\"B\"]", set.get("parts").toString());
    }

    @Test public void aSingleDyedPartIsReportedInAPoolSet() {
        String pool = "{\"pools\":[{\"key\":\"pp\",\"lottery_pool_id\":31,"
                + "\"mapping_confidence\":\"verified\",\"main_fashion_ids\":[101],"
                + "\"main_requirement\":\"any\",\"piece_mapping_confidence\":\"verified_complete\","
                + "\"piece_count\":2,\"piece_marks\":[{\"slot_index\":0,\"fashion_ids\":[101]},"
                + "{\"slot_index\":1,\"fashion_ids\":[102]}]}]}";
        String web = "{\"pools\":{\"pp\":{\"gid\":\"g1\",\"sid\":\"s1\","
                + "\"names\":[\"A\",\"B\"],\"mainSlots\":[0]}},"
                + "\"banners\":{\"g1\":{\"sets\":{\"s1\":[\"A\",\"B\"]},\"mainDeco\":[]}},"
                + "\"fashionIdsByName\":{},"
                + "\"account\":{\"id\":\"yka_phone\",\"name\":\"YKAPhone 抓包\"}}";
        JsonObject raw = JsonParser.parseString("{\"wardrobe\":{\"fashions\":["
                + "{\"fashion_id\":101,\"owned\":true},"
                + "{\"fashion_id\":102,\"owned\":true,\"evolution\":1}]}}").getAsJsonObject();
        JsonObject set = JsonParser.parseString(
                YkaMiaomiaoExport.convert(raw, pool, web, 0).json).getAsJsonObject()
                .getAsJsonArray("accts").get(0).getAsJsonObject()
                .getAsJsonObject("records").getAsJsonObject("g1")
                .getAsJsonObject("sets").getAsJsonObject("s1");
        Assert.assertEquals("[\"B\"]", set.get("dye").toString());
        Assert.assertEquals("[]", set.get("qh").toString());
    }

    @Test public void exportsUnmappedFourStarSetAndExtraBackground() {
        String pool = "{\"pools\":[{\"key\":\"bgk\",\"shot_src_ids\":[900]}]}";
        String web = "{\"pools\":{},\"banners\":{\"g1\":{\"sets\":{"
                + "\"s2\":[\"C\",\"D\"]},\"mainDeco\":[]}},"
                + "\"extraSets\":{\"s2\":{\"gid\":\"g1\",\"star\":4}},"
                + "\"fashionIdsByName\":{\"C\":[103],\"D\":[104]},"
                + "\"extraBg\":{\"bg2\":901},"
                + "\"bg\":{\"bgk\":\"bg1\"},"
                + "\"account\":{\"id\":\"yka_phone\",\"name\":\"YKAPhone 抓包\"}}";
        JsonObject raw = JsonParser.parseString("{\"wardrobe\":{\"fashions\":["
                + "{\"fashion_id\":103,\"owned\":true,\"evolution\":1},"
                + "{\"fashion_id\":104,\"owned\":true,\"evolution\":2}]},"
                + "\"shot_src\":{\"owned_lock_ids\":[900,901]}}").getAsJsonObject();
        YkaMiaomiaoExport.Result result = YkaMiaomiaoExport.convert(raw, pool, web, 0);
        Assert.assertEquals(1, result.sets);
        Assert.assertEquals(2, result.parts);
        Assert.assertEquals(1, result.done);
        Assert.assertEquals(0, result.tz);
        Assert.assertEquals(1, result.dye);
        Assert.assertEquals(1, result.qh);
        Assert.assertEquals(2, result.bg);
        JsonObject account = JsonParser.parseString(result.json).getAsJsonObject()
                .getAsJsonArray("accts").get(0).getAsJsonObject();
        Assert.assertEquals("[\"bg1\",\"bg2\"]", account.get("bg").toString());
        JsonObject set = account.getAsJsonObject("records").getAsJsonObject("g1")
                .getAsJsonObject("sets").getAsJsonObject("s2");
        Assert.assertTrue(set.get("done").getAsBoolean());
        Assert.assertEquals("[\"C\",\"D\"]", set.get("parts").toString());
        Assert.assertEquals("[\"C\",\"D\"]", set.get("dye").toString());
        Assert.assertEquals("[\"D\"]", set.get("qh").toString());
    }

    @Test public void rejectsMissingInputs() {
        Assert.assertThrows(IllegalArgumentException.class,
                () -> YkaMiaomiaoExport.convert(null, POOL_CATALOG, WEB_CATALOG, 0));
        Assert.assertThrows(IllegalArgumentException.class,
                () -> YkaMiaomiaoExport.convert(rawFixture(), null, WEB_CATALOG, 0));
        Assert.assertThrows(IllegalArgumentException.class,
                () -> YkaMiaomiaoExport.convert(rawFixture(), POOL_CATALOG, null, 0));
    }

    @Test public void validatesAUserSuppliedCatalog() {
        YkaMiaomiaoExport.validateCatalog(WEB_CATALOG);
        Assert.assertThrows(IllegalArgumentException.class,
                () -> YkaMiaomiaoExport.validateCatalog(""));
        Assert.assertThrows(IllegalArgumentException.class,
                () -> YkaMiaomiaoExport.validateCatalog("{"));
        Assert.assertThrows(IllegalArgumentException.class,
                () -> YkaMiaomiaoExport.validateCatalog("[]"));
        Assert.assertThrows(IllegalArgumentException.class,
                () -> YkaMiaomiaoExport.validateCatalog("{\"pools\":{},\"banners\":{},"
                        + "\"fashionIdsByName\":{}}"));
        Assert.assertThrows(IllegalArgumentException.class,
                () -> YkaMiaomiaoExport.validateCatalog("{\"pools\":{},\"banners\":{},"
                        + "\"fashionIdsByName\":{},\"account\":{\"id\":\"1\"}}"));
    }

    private static JsonObject rawFixture() {
        return JsonParser.parseString("{"
                + "\"wardrobe\":{\"fashions\":["
                + "{\"fashion_id\":101,\"owned\":true,\"ui_owned\":true,"
                + "\"evolution\":2,\"unlocked_plate_count\":2,\"unlocked_plate_mask\":3},"
                + "{\"fashion_id\":102,\"owned\":true,\"ui_owned\":false},"
                + "{\"fashion_id\":201,\"owned\":true,\"ui_owned\":true,\"evolution\":1},"
                + "{\"fashion_id\":2010,\"owned\":true,\"ui_owned\":true,\"evolution\":2},"
                + "{\"fashion_id\":202,\"owned\":true,\"ui_owned\":true}"
                + "]},"
                + "\"gacha\":{\"draws\":[{\"lottery_pool_id\":11,\"amount\":5}]},"
                + "\"shot_src\":{\"owned_lock_ids\":[900]}"
                + "}").getAsJsonObject();
    }
}