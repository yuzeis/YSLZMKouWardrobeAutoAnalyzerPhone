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
        Assert.assertEquals("[\"fr2\"]", account.get("fc").toString());
        Assert.assertEquals("[\"fx1\",\"fx2\"]", account.get("fx").toString());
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

    @Test public void fillsRechargeAndNonClothingDecoOnlyFromConfirmedFacts() {
        String web = "{"
                + "\"pools\":{},\"fashionIdsByName\":{},"
                + "\"banners\":{\"g1\":{\"sets\":{},\"mainDeco\":["
                + "{\"id\":\"g1d0\",\"n\":\"动作·可爱攻势\"},"
                + "{\"id\":\"g1d1\",\"n\":\"头像框·兰玉\"},"
                + "{\"id\":\"g1d2\",\"n\":\"家具·小桌\"},"
                + "{\"id\":\"g1d3\",\"n\":\"动作·没有的\"},"
                + "{\"id\":\"g1d4\",\"n\":\"气泡·没抓全\"}]}},"
                + "\"decoIds\":{\"g1d0\":3948,\"g1d1\":3,\"g1d2\":1787,"
                + "\"g1d3\":9999,\"g1d4\":4000},"
                + "\"rcIds\":{"
                + "\"rc001\":{\"kind\":\"timed_tier\",\"id\":91679},"
                + "\"rc002\":{\"kind\":\"timed_tier\",\"id\":91680},"
                + "\"rc013\":{\"kind\":\"festival\",\"id\":2481},"
                + "\"rc031\":{\"kind\":\"package\",\"id\":83504},"
                + "\"rc032\":{\"kind\":\"package\",\"id\":999},"
                + "\"rc083\":{\"kind\":\"pass\",\"id\":443},"
                + "\"rc087\":{\"kind\":\"pass\",\"id\":608},"
                + "\"rc109\":{\"kind\":\"pass\",\"id\":612},"
                + "\"rc027\":{\"kind\":\"timed_tier\",\"id\":9999}},"
                + "\"account\":{\"id\":\"yka_phone\",\"name\":\"YKAPhone 抓包\"}}";
        YkaMiaomiaoExport.validateCatalog(web);
        JsonObject raw = JsonParser.parseString("{"
                + "\"wardrobe\":{\"fashions\":[]},"
                + "\"items\":{"
                + "\"poses\":{\"complete\":true,\"owned\":[{\"id\":3948,\"name\":\"可爱攻势\"}]},"
                + "\"avatar_frames\":{\"complete\":true,\"owned\":[{\"id\":3}]},"
                + "\"furniture\":{\"complete\":false,\"owned\":[{\"id\":1787,\"count\":1,\"placed\":0}]},"
                + "\"chat_bubbles\":{\"complete\":false,\"owned\":[]}},"
                + "\"recharge\":{"
                + "\"packages\":{\"complete\":true,\"bought\":[{\"limit_id\":83504,\"count\":1}]},"
                + "\"timed\":{\"activity_id\":91676,\"points\":100,\"tiers\":["
                + "{\"tier\":1,\"id\":91679,\"points_needed\":1,\"reached\":true},"
                + "{\"tier\":2,\"id\":91680,\"points_needed\":120,\"reached\":false}]},"
                + "\"festival\":{\"complete\":false,\"reached\":[{\"achievement_id\":2481}]},"
                + "\"passes\":[{\"reward_type\":443,\"paid\":true},"
                + "{\"reward_type\":608,\"paid\":null},{\"reward_type\":612,\"paid\":false}]}"
                + "}").getAsJsonObject();
        YkaMiaomiaoExport.Result result = YkaMiaomiaoExport.convert(raw, "{\"pools\":[]}", web, 0);
        Assert.assertEquals(3, result.deco);
        Assert.assertEquals(0, result.decoDye);
        Assert.assertEquals(0, result.decoQh);
        Assert.assertEquals(4, result.recharge);
        JsonObject account = JsonParser.parseString(result.json).getAsJsonObject()
                .getAsJsonArray("accts").get(0).getAsJsonObject();
        Assert.assertEquals("[\"rc001\",\"rc013\",\"rc031\",\"rc083\"]",
                account.get("rc").toString());
        JsonArray deco = account.getAsJsonObject("records").getAsJsonObject("g1")
                .getAsJsonArray("deco");
        Assert.assertEquals("[\"g1d0\",\"g1d1\",\"g1d2\"]", deco.toString());

        // Without the consent-gated recharge section the backup stays empty there.
        raw.remove("recharge");
        YkaMiaomiaoExport.Result without = YkaMiaomiaoExport.convert(raw, "{\"pools\":[]}", web, 0);
        Assert.assertEquals(0, without.recharge);
        Assert.assertEquals("[]", JsonParser.parseString(without.json).getAsJsonObject()
                .getAsJsonArray("accts").get(0).getAsJsonObject().get("rc").toString());
        // Non-clothing deco only needs raw items, not recharge.
        Assert.assertEquals(3, without.deco);
    }

    /** An account that has everything in the game tables gets every entry of the bundled lists. */
    @Test public void bundledListsOnlyUseIdsOfTheGameTables() throws Exception {
        String web = asset("YKAWebExportCatalog.json");
        YkaMiaomiaoExport.validateCatalog(web);
        JsonObject catalog = JsonParser.parseString(web).getAsJsonObject();
        JsonObject known = JsonParser.parseString(asset("YKAGameItems.json")).getAsJsonObject();
        JsonObject raw = JsonParser.parseString("{\"wardrobe\":{\"fashions\":[]},\"items\":{},"
                + "\"recharge\":{\"packages\":{},\"timed\":{},\"festival\":{}}}").getAsJsonObject();
        for(String type : YkaAccountExport.ITEM_TYPES) {
            JsonObject section = new JsonObject();
            section.add("owned", rows(known.getAsJsonObject("items").getAsJsonArray(type), 0, "id"));
            raw.getAsJsonObject("items").add(type, section);
        }
        JsonObject tables = known.getAsJsonObject("recharge");
        JsonObject recharge = raw.getAsJsonObject("recharge");
        recharge.getAsJsonObject("packages").add("bought",
                rows(tables.getAsJsonArray("packages"), 0, "limit_id"));
        recharge.getAsJsonObject("festival").add("reached",
                rows(tables.getAsJsonArray("festival"), 0, "achievement_id"));
        recharge.add("passes", rows(tables.getAsJsonArray("passes"), 0, "reward_type"));
        JsonArray tiers = new JsonArray();
        for(JsonElement event : tables.getAsJsonArray("timed"))
            tiers.addAll(rows(event.getAsJsonArray().get(3).getAsJsonArray(), 1, "id"));
        recharge.getAsJsonObject("timed").add("tiers", tiers);

        YkaMiaomiaoExport.Result result =
                YkaMiaomiaoExport.convert(raw, "{\"pools\":[]}", web, 0);
        Assert.assertEquals(354, result.deco);
        Assert.assertEquals(catalog.getAsJsonObject("decoIds").size(), result.deco);
        Assert.assertEquals(71, result.recharge);
        Assert.assertEquals(catalog.getAsJsonObject("rcIds").size(), result.recharge);
    }

    private static JsonArray rows(JsonArray known, int column, String name) {
        JsonArray out = new JsonArray();
        for(JsonElement element : known) {
            JsonObject row = new JsonObject();
            row.add(name, element.getAsJsonArray().get(column));
            row.addProperty("reached", true);
            row.addProperty("paid", true);
            out.add(row);
        }
        return out;
    }

    private static String asset(String name) throws Exception {
        return new String(Files.readAllBytes(Path.of("src/main/assets/yka", name)),
                StandardCharsets.UTF_8);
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
        YkaMiaomiaoExport.validateCatalog("\uFEFF" + WEB_CATALOG);
        String fields = "\"pools\":{},\"fashionIdsByName\":{}";
        for(String bad : new String[]{"", "{", "[]", "{" + fields + "}",
                "{" + fields + ",\"banners\":{\"g1\":{}}}",
                "{" + fields + ",\"banners\":{\"g1\":{}},\"account\":{\"id\":\"1\"}}",
                "{" + fields + ",\"banners\":{},\"account\":{\"id\":\"1\",\"name\":\"a\"}}",
                "{" + fields + ",\"banners\":{\"g1\":{}},\"account\":{\"id\":\"1\",\"name\":\"a\"},"
                        + "\"decoIds\":{\"g1d0\":\"3948\"}}",
                "{" + fields + ",\"banners\":{\"g1\":{}},\"account\":{\"id\":\"1\",\"name\":\"a\"},"
                        + "\"rcIds\":{\"rc1\":{\"kind\":\"package\"}}}"})
            Assert.assertThrows(bad, IllegalArgumentException.class,
                    () -> YkaMiaomiaoExport.validateCatalog(bad));
        YkaMiaomiaoExport.validateCatalog("{" + fields
                + ",\"banners\":{\"g1\":{}},\"account\":{\"id\":\"1\",\"name\":\"a\"},"
                + "\"decoIds\":{\"g1d0\":3948},"
                + "\"rcIds\":{\"rc1\":{\"kind\":\"package\",\"id\":83504}}}");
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