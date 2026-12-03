package com.emanuelef.remote_capture.yka.importer;

import static org.junit.Assert.*;
import org.junit.Test;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.Map;
import java.util.HashMap;
import com.google.gson.JsonObject;
import com.google.gson.JsonArray;
import com.google.gson.JsonParser;
import com.google.gson.JsonElement;
import com.google.gson.JsonNull;
import com.google.gson.JsonPrimitive;

public class YkaWechatImportTest {
    private String catalog() throws Exception {
        return new String(Files.readAllBytes(Path.of("src/main/assets/yka/YKAPoolCatalog.json")), StandardCharsets.UTF_8);
    }
    private JsonObject catalogObject() throws Exception { return JsonParser.parseString(catalog()).getAsJsonObject(); }
    private int poolCount() throws Exception {
        return catalogObject().getAsJsonArray("pools").size();
    }
    private JsonObject background(JsonObject root, int index) {
        int seen = 0;
        for (JsonElement element : root.getAsJsonArray("pools")) {
            JsonObject pool = element.getAsJsonObject();
            if (((pool.has("pool_type") && "background".equals(pool.get("pool_type").getAsString()))
                    || (pool.has("att_type") && "attbg".equals(pool.get("att_type").getAsString())))
                    && seen++ == index) return pool;
        }
        fail("缺少背景池"); return null;
    }
    private JsonObject ordinaryPool(JsonObject root, String key) {
        for (JsonElement element : root.getAsJsonArray("pools")) {
            JsonObject pool = element.getAsJsonObject();
            if (key.equals(pool.get("key").getAsString())) return pool;
        }
        fail("缺少普通池：" + key); return null;
    }
    private void assertCatalogRejected(JsonObject root) {
        try { YkaWechatImport.loadPoolCatalog(root.toString()); fail("应拒绝非法卡池目录"); }
        catch (YkaWechatImport.ImportDataError expected) { assertNotNull(expected.getMessage()); }
    }
    private JsonObject validReport(String wardrobeStatus) throws Exception {
        JsonObject game = JsonParser.parseString(catalog()).getAsJsonObject().getAsJsonObject("game_catalog");
        JsonObject report = new JsonObject(); report.addProperty("analysis_status", "readable"); report.addProperty("export_allowed", true);
        JsonObject coverage = new JsonObject(); report.add("data_coverage", coverage);
        JsonObject wardrobe = new JsonObject(); wardrobe.addProperty("status", wardrobeStatus); wardrobe.addProperty("snapshot_complete", true); wardrobe.addProperty("standard_wardrobe_complete", true); wardrobe.addProperty("full_wardrobe_complete", false); wardrobe.addProperty("standard_fashion_count", 0); wardrobe.add("fashions", new JsonArray());
        JsonObject wardrobeCatalog = new JsonObject(); wardrobeCatalog.addProperty("status", "loaded"); wardrobeCatalog.addProperty("sha256", game.get("sha256").getAsString()); wardrobeCatalog.addProperty("fashion_catalog_count", game.get("fashion_catalog_count").getAsLong()); wardrobe.add("catalog", wardrobeCatalog); coverage.add("wardrobe_presence", wardrobe);
        JsonObject photo = new JsonObject(); photo.addProperty("status", "observed_present"); photo.addProperty("completeness", true); photo.addProperty("partial_flag", 0); photo.add("records", new JsonArray()); coverage.add("photo_info", photo);
        addShotEvidence(report, 25571, 0, 0);
        JsonObject draw = new JsonObject(); draw.addProperty("status", "unobserved"); draw.addProperty("snapshot_complete", false); draw.addProperty("scope", "capture_only"); coverage.add("draw_count", draw);
        JsonObject poolPresence = new JsonObject(); poolPresence.addProperty("status", "unobserved"); poolPresence.addProperty("duplicate_pool_ids", 0); coverage.add("pool_presence", poolPresence);
        return report;
    }
    private YkaWechatImport.ImportResult generate(JsonObject report) throws Exception {
        return YkaWechatImport.generateImportCodeFromReport(report, catalog(), 261, null, true);
    }
    private YkaWechatImport.ImportResult generateCompatibility(JsonObject report)
            throws Exception {
        return YkaWechatImport.generateImportCodeFromReport(report, catalog(), true);
    }
    private void markCompatibilityCandidate(JsonObject report, String... blockers) {
        report.addProperty("analysis_status", "partial");
        report.addProperty("export_allowed", false);
        JsonObject wardrobe = report.getAsJsonObject("data_coverage")
                .getAsJsonObject("wardrobe_presence");
        wardrobe.addProperty("snapshot_observed", true);
        wardrobe.addProperty("snapshot_complete", false);
        wardrobe.addProperty("standard_wardrobe_complete", false);
        wardrobe.addProperty("snapshot_messages", 1);
        JsonObject verdict = new JsonObject();
        JsonArray blockerArray = new JsonArray();
        for(String blocker : blockers)
            blockerArray.add(blocker);
        verdict.add("blockers", blockerArray);
        verdict.add("limitations", new JsonArray());
        report.add("verdict", verdict);
    }
    private void assertRejected(JsonObject report) throws Exception {
        try { generate(report); fail("应拒绝不满足证据门槛的报告"); }
        catch (YkaWechatImport.ImportDataError expected) { assertNotNull(expected.getMessage()); }
    }
    private YkaWechatImport.ImportRecord record(YkaWechatImport.ImportResult result, String key) {
        for (YkaWechatImport.ImportRecord record : result.records) if (key.equals(record.key)) return record;
        fail("缺少导入记录：" + key); return null;
    }
    private void addOwnedFashion(JsonObject report, long fashionId) {
        JsonObject wardrobe = report.getAsJsonObject("data_coverage")
                .getAsJsonObject("wardrobe_presence");
        JsonObject fashion = new JsonObject();
        fashion.addProperty("kind", "standard");
        fashion.addProperty("fashion_index", fashionId);
        fashion.addProperty("owned", true);
        fashion.addProperty("ui_owned", true);
        wardrobe.getAsJsonArray("fashions").add(fashion);
        wardrobe.addProperty("standard_fashion_count",
                wardrobe.getAsJsonArray("fashions").size());
    }
    private void addDirectDrawEvidence(JsonObject draw) {
        draw.addProperty("evidence_level", "direct");
        JsonArray sources = new JsonArray(); sources.add("direct");
        draw.add("evidence_sources", sources);
        draw.addProperty("evidence_messages", 1);
        draw.addProperty("source_field", "gp_luckydraw_operate_re.pool_info.amount (protobuf field 5)");
        if (!draw.has("duplicate_pool_ids")) draw.add("duplicate_pool_ids", new JsonArray());
    }
    private void addShotEvidence(JsonObject report, long id, long count, long time) {
        JsonObject shot = new JsonObject();
        shot.addProperty("status", "observed_present");
        shot.addProperty("evidence_level", "direct");
        JsonArray sources = new JsonArray(); sources.add("direct");
        shot.add("evidence_sources", sources);
        shot.addProperty("observed_frames", 1);
        shot.addProperty("complete_frames", 1);
        shot.addProperty("ignored_frames", 0);
        shot.addProperty("field6_value_count", 3);
        shot.addProperty("record_count", 1);
        shot.add("duplicate_tmp_ids", new JsonArray());
        shot.addProperty("source_command", 740);
        shot.addProperty("op_type", 1);
        shot.addProperty("source_field", "gp_photo_operate_re.param3 (protobuf field 6 triples)");
        shot.addProperty("snapshot_observed", true);
        shot.addProperty("snapshot_complete", true);
        shot.addProperty("completeness", true);
        JsonArray owned = new JsonArray(); if(count > 0) owned.add(id);
        shot.add("owned_tmp_ids", owned);
        shot.add("parse_errors", new JsonArray());
        JsonObject triple = new JsonObject(); triple.addProperty("tmp_id", id);
        triple.addProperty("count", count); triple.addProperty("unlock_time", time);
        JsonArray triples = new JsonArray(); triples.add(triple);
        JsonObject frame = new JsonObject(); frame.addProperty("frame_offset", 1);
        frame.addProperty("op_type", 1); frame.add("errcode", null);
        frame.addProperty("complete", true); frame.addProperty("field6_value_count", 3);
        frame.addProperty("source_command", 740); frame.addProperty("source_field", 6);
        frame.addProperty("field6_error", false); frame.add("triples", triples);
        JsonArray records = new JsonArray(); records.add(frame); shot.add("records", records);
        report.getAsJsonObject("data_coverage").add("shot_src_unlocks", shot);
    }
    private void addPhotoEvidence(JsonObject report, long... ids) {
        JsonObject photo = new JsonObject();
        photo.addProperty("status", "observed_present");
        photo.addProperty("completeness", true);
        photo.addProperty("partial_flag", 0);
        JsonArray values = new JsonArray();
        for (long id : ids) values.add(id);
        JsonObject record = new JsonObject();
        record.addProperty("complete", true);
        record.addProperty("partial_flag", 0);
        record.add("photo_ids", values);
        JsonArray records = new JsonArray(); records.add(record);
        photo.add("records", records);
        report.getAsJsonObject("data_coverage").add("photo_info", photo);
    }
    private void addShotTriple(JsonObject report, long id) {
        JsonObject shot = report.getAsJsonObject("data_coverage").getAsJsonObject("shot_src_unlocks");
        JsonObject frame = shot.getAsJsonArray("records").get(0).getAsJsonObject();
        JsonObject triple = new JsonObject();
        triple.addProperty("tmp_id", id);
        triple.addProperty("count", 1);
        triple.addProperty("unlock_time", 1);
        frame.getAsJsonArray("triples").add(triple);
        frame.addProperty("field6_value_count", frame.getAsJsonArray("triples").size() * 3);
        shot.addProperty("field6_value_count", frame.getAsJsonArray("triples").size() * 3);
        shot.addProperty("record_count", frame.getAsJsonArray("triples").size());
        shot.getAsJsonArray("owned_tmp_ids").add(id);
    }
    @Test public void catalogHasAllUniqueOrderedPools() throws Exception {
        assertEquals(poolCount(), YkaWechatImport.loadPoolCatalog(catalog()).size());
    }
    @Test public void catalogRejectsUnsupportedSchemaVersions() throws Exception {
        JsonObject schemaOne = catalogObject(); schemaOne.addProperty("schema_version", 1); assertCatalogRejected(schemaOne);
        JsonObject schema999 = catalogObject(); schema999.addProperty("schema_version", 999); assertCatalogRejected(schema999);
    }
    @Test public void catalogRejectsInvalidAndDuplicateBackgroundShotIds() throws Exception {
        JsonObject stringId = catalogObject(); background(stringId, 0).getAsJsonArray("shot_src_ids").set(0, new JsonPrimitive("1")); assertCatalogRejected(stringId);
        JsonObject negativeId = catalogObject(); background(negativeId, 0).getAsJsonArray("shot_src_ids").set(0, new JsonPrimitive(-1)); assertCatalogRejected(negativeId);
        JsonObject largeId = catalogObject(); background(largeId, 0).getAsJsonArray("shot_src_ids").set(0, new JsonPrimitive(2147483648L)); assertCatalogRejected(largeId);
        JsonObject localDuplicate = catalogObject(); JsonArray localIds = background(localDuplicate, 0).getAsJsonArray("shot_src_ids"); localIds.add(localIds.get(0)); assertCatalogRejected(localDuplicate);
        JsonObject crossDuplicate = catalogObject(); JsonObject first = background(crossDuplicate, 0); JsonObject second = background(crossDuplicate, 1); second.getAsJsonArray("shot_src_ids").set(0, first.getAsJsonArray("shot_src_ids").get(0)); assertCatalogRejected(crossDuplicate);
    }
    @Test public void catalogEnforcesBackgroundAvailabilityMappingContract() throws Exception {
        JsonObject unavailableWithIds = catalogObject(); background(unavailableWithIds, 0).addProperty("unavailable_in_installed_version", true); assertCatalogRejected(unavailableWithIds);
        JsonObject unavailableWithString = catalogObject(); background(unavailableWithString, 0).addProperty("unavailable_in_installed_version", "true"); assertCatalogRejected(unavailableWithString);
        JsonObject unverified = catalogObject(); background(unverified, 0).addProperty("mapping_confidence", "candidate"); assertCatalogRejected(unverified);
        JsonObject emptyIds = catalogObject(); background(emptyIds, 0).add("shot_src_ids", new JsonArray()); assertCatalogRejected(emptyIds);
    }
    @Test public void schemaFiveRequiresDirectSourceLockEvidence() throws Exception {
        JsonObject root = catalogObject();
        root.addProperty("schema_version", 5);
        JsonObject pool = background(root, 0);
        JsonArray source = pool.getAsJsonObject("mapping_evidence").getAsJsonArray("source_lock_ids");
        source.set(0, new JsonPrimitive(pool.getAsJsonArray("shot_src_ids").get(0).getAsLong() + 1));
        assertCatalogRejected(root);
    }
    @Test public void validatorAcceptsBackgroundAndOrdinaryRows() {
        YkaWechatImport.validateImportCode("[[\"a\",0,0],[\"bg\",1]]");
    }
    @Test(expected = YkaWechatImport.ImportDataError.class)
    public void validatorRejectsUnsafeDraw() {
        YkaWechatImport.validateImportCode("[[\"a\",9007199254740992,0]]");
    }
    @Test(expected = YkaWechatImport.ImportDataError.class)
    public void validatorRejectsDuplicateKey() {
        YkaWechatImport.validateImportCode("[[\"a\",0,0],[\"a\",0,0]]");
    }

    @Test public void statusInferenceUsesWardrobeEvolutionAndColors() throws Exception {
        JsonObject pool = new JsonObject(); pool.addProperty("mapping_confidence", "verified"); pool.addProperty("main_requirement", "any");
        JsonArray main = new JsonArray(); main.add(101); pool.add("main_fashion_ids", main);
        JsonArray suite = new JsonArray(); suite.add(101); pool.add("suite_fashion_ids", suite); pool.addProperty("suite_mapping_confidence", "verified");
        JsonArray status = new JsonArray(); JsonObject sf = new JsonObject(); sf.addProperty("fashion_id",101); sf.addProperty("color_plate_count",16); sf.addProperty("fashion_evolution_item_id",1); status.add(sf); pool.add("status_fashions",status);
        JsonArray owned = new JsonArray(); owned.add(101); pool.add("piece_fashion_ids",owned); pool.addProperty("piece_mapping_confidence","verified_complete");
        Class<?> fr = Class.forName("com.emanuelef.remote_capture.yka.importer.YkaWechatImport$FashionRecord");
        java.lang.reflect.Constructor<?> ctor = fr.getDeclaredConstructor(Integer.class,Integer.class,Integer.class); ctor.setAccessible(true);
        Map<Long,Object> records = new HashMap<>(); records.put(101L, ctor.newInstance(16, 0xffff, 2));
        java.lang.reflect.Method m = YkaWechatImport.class.getDeclaredMethod("inferPoolStatus", JsonObject.class, java.util.Set.class, Map.class, boolean.class); m.setAccessible(true);
        assertEquals(7, ((Integer)m.invoke(null,pool,new HashSet<>(java.util.Collections.singleton(101L)),records,true)).intValue());
    }

    @Test public void coordinateMappingScalesAndRounds() throws Exception {
        JsonObject pool = new JsonObject(); pool.addProperty("key","p"); pool.addProperty("piece_mapping_confidence","verified_complete");
        JsonArray marks = new JsonArray(); JsonObject mark = new JsonObject(); mark.addProperty("slot_index",0); JsonArray ids=new JsonArray();ids.add(101);mark.add("fashion_ids",ids);marks.add(mark);pool.add("piece_marks",marks);
        JsonObject g=new JsonObject();g.addProperty("source_width",1000);g.addProperty("source_height",500);JsonArray centers=new JsonArray();JsonArray c=new JsonArray();c.add(0.5);c.add(0.5);centers.add(c);g.add("slot_centers",centers);pool.add("image_geometry",g);
        java.lang.reflect.Method m=YkaWechatImport.class.getDeclaredMethod("markCoordinates",JsonObject.class,java.util.Set.class,int.class);m.setAccessible(true);
        @SuppressWarnings("unchecked") java.util.List<Integer> out=(java.util.List<Integer>)m.invoke(null,pool,new HashSet<>(java.util.Collections.singleton(101L)),261);
        assertEquals(java.util.Arrays.asList(106, 40), out);
    }

    @Test public void incompleteStatusMetadataFailsClosed() throws Exception {
        JsonObject pool = new JsonObject(); pool.addProperty("mapping_confidence","verified"); JsonArray main=new JsonArray();main.add(101);pool.add("main_fashion_ids",main);pool.addProperty("main_requirement","any");
        java.lang.reflect.Method m=YkaWechatImport.class.getDeclaredMethod("statusMetadataComplete",JsonObject.class);m.setAccessible(true);
        assertFalse((Boolean)m.invoke(null,pool));
    }

    @Test public void fullWardrobeIsValidatedByFrozenCatalogIdentityAndCount() throws Exception {
        JsonObject absent = validReport("observed_absent");
        YkaWechatImport.ImportResult absentResult = generate(absent);
        assertEquals(poolCount(), absentResult.records.size());
        assertTrue(absentResult.warnings.stream().anyMatch(value -> value.contains("保留0")));

        JsonObject present = validReport("observed_present");
        JsonObject wardrobe = present.getAsJsonObject("data_coverage").getAsJsonObject("wardrobe_presence");
        JsonObject fashion = new JsonObject(); fashion.addProperty("kind", "standard"); fashion.addProperty("fashion_index", 9000000); fashion.addProperty("owned", true); fashion.addProperty("ui_owned", true);
        wardrobe.getAsJsonArray("fashions").add(fashion); wardrobe.addProperty("standard_fashion_count", 1);
        assertEquals(poolCount(), generate(present).records.size());
    }

    @Test public void reportMustBeReadableAndExplicitlyExportAllowedEvenWhenPartialStatusIsAllowed() throws Exception {
        JsonObject unreadable = validReport("observed_absent"); unreadable.addProperty("analysis_status", "partial"); assertRejected(unreadable);
        JsonObject denied = validReport("observed_absent"); denied.addProperty("export_allowed", false); assertRejected(denied);
        JsonObject stringBoolean = validReport("observed_absent"); stringBoolean.addProperty("export_allowed", "true"); assertRejected(stringBoolean);
    }

    @Test public void loadedCatalogShaAndCountMustAllMatch() throws Exception {
        JsonObject notLoaded = validReport("observed_absent"); notLoaded.getAsJsonObject("data_coverage").getAsJsonObject("wardrobe_presence").getAsJsonObject("catalog").addProperty("status", "unavailable"); assertRejected(notLoaded);
        JsonObject badSha = validReport("observed_absent"); badSha.getAsJsonObject("data_coverage").getAsJsonObject("wardrobe_presence").getAsJsonObject("catalog").addProperty("sha256", "00"); assertRejected(badSha);
        JsonObject badCount = validReport("observed_absent"); badCount.getAsJsonObject("data_coverage").getAsJsonObject("wardrobe_presence").getAsJsonObject("catalog").addProperty("fashion_catalog_count", 9388); assertRejected(badCount);
    }

    @Test public void shotEvidenceUsesDesktopCompletenessContract() throws Exception {
        JsonObject missingCommand = validReport("observed_absent");
        missingCommand.getAsJsonObject("data_coverage").getAsJsonObject("shot_src_unlocks")
                .addProperty("source_command", 637);
        assertRejected(missingCommand);

        JsonObject missingSnapshot = validReport("observed_absent");
        missingSnapshot.getAsJsonObject("data_coverage").getAsJsonObject("shot_src_unlocks")
                .addProperty("snapshot_observed", false);
        assertRejected(missingSnapshot);

        JsonObject floatCount = validReport("observed_absent");
        floatCount.getAsJsonObject("data_coverage").getAsJsonObject("shot_src_unlocks")
                .getAsJsonArray("records").get(0).getAsJsonObject()
                .getAsJsonArray("triples").get(0).getAsJsonObject()
                .addProperty("count", 0.0);
        assertRejected(floatCount);

        JsonObject incompleteRecord = validReport("observed_absent");
        incompleteRecord.getAsJsonObject("data_coverage")
                .getAsJsonObject("shot_src_unlocks").getAsJsonArray("records")
                .get(0).getAsJsonObject().addProperty("complete", false);
        assertRejected(incompleteRecord);

        JsonObject duplicate = validReport("observed_absent");
        JsonObject duplicateShot = duplicate.getAsJsonObject("data_coverage")
                .getAsJsonObject("shot_src_unlocks");
        JsonArray triples = duplicateShot.getAsJsonArray("records").get(0)
                .getAsJsonObject().getAsJsonArray("triples");
        triples.add(triples.get(0).deepCopy());
        duplicateShot.addProperty("record_count", 2);
        duplicateShot.addProperty("field6_value_count", 6);
        duplicateShot.getAsJsonArray("records").get(0).getAsJsonObject()
                .addProperty("field6_value_count", 6);
        assertRejected(duplicate);

        JsonObject positive = validReport("observed_absent");
        long bg7ShotId = background(catalogObject(), 6).getAsJsonArray("shot_src_ids").get(0).getAsLong();
        addShotEvidence(positive, bg7ShotId, 1, 1);
        assertEquals(1, record(generate(positive), "bg7").drawCount);

        JsonObject validThenError = positive.deepCopy();
        JsonObject validThenErrorShot = validThenError.getAsJsonObject("data_coverage")
                .getAsJsonObject("shot_src_unlocks");
        validThenErrorShot.addProperty("observed_frames", 2);
        validThenErrorShot.addProperty("complete_frames", 1);
        validThenErrorShot.addProperty("ignored_frames", 1);
        assertEquals(1, record(generate(validThenError), "bg7").drawCount);

        JsonObject twoComplete = positive.deepCopy();
        JsonObject twoCompleteShot = twoComplete.getAsJsonObject("data_coverage")
                .getAsJsonObject("shot_src_unlocks");
        twoCompleteShot.addProperty("observed_frames", 2);
        twoCompleteShot.addProperty("complete_frames", 2);
        twoCompleteShot.addProperty("ignored_frames", 1);
        assertEquals(1, record(generate(twoComplete), "bg7").drawCount);

        JsonObject inconsistentCounts = positive.deepCopy();
        JsonObject inconsistentShot = inconsistentCounts.getAsJsonObject("data_coverage")
                .getAsJsonObject("shot_src_unlocks");
        inconsistentShot.addProperty("observed_frames", 2);
        inconsistentShot.addProperty("complete_frames", 2);
        inconsistentShot.addProperty("ignored_frames", 0);
        assertRejected(inconsistentCounts);

        JsonObject zeroCount = validReport("observed_absent");
        addShotEvidence(zeroCount, bg7ShotId, 0, 0);
        assertEquals(0, record(generate(zeroCount), "bg1").drawCount);
    }

    @Test public void backgroundOwnershipUsesOnlyDirectShotLockIds() throws Exception {
        JsonObject report = validReport("observed_absent");
        JsonObject first = background(catalogObject(), 0);
        JsonObject second = background(catalogObject(), 1);
        // Command 637 photo IDs are portrait/frame data and must not grant background ownership.
        addPhotoEvidence(report, first.getAsJsonArray("scene_ids").get(0).getAsLong());
        addShotEvidence(report, second.getAsJsonArray("shot_src_ids").get(0).getAsLong(), 1, 1);
        YkaWechatImport.ImportResult result = generate(report);
        assertEquals(0, record(result, first.get("key").getAsString()).drawCount);
        assertEquals(1, record(result, second.get("key").getAsString()).drawCount);
    }

    @Test public void portraitIdCollisionCannotMarkBackgroundOwned() throws Exception {
        JsonObject report = validReport("observed_absent");
        JsonObject first = background(catalogObject(), 0);
        addPhotoEvidence(report, first.getAsJsonArray("scene_ids").get(0).getAsLong());
        // Historical unlock_way targets are not scene lock IDs either.
        addShotEvidence(report, 16234, 1, 1);
        YkaWechatImport.ImportResult result = generate(report);
        assertEquals(0, record(result, first.get("key").getAsString()).drawCount);
    }

    @Test public void nullBackgroundAvailabilityUsesTheObservedOwnership() throws Exception {
        JsonObject root = catalogObject();
        JsonObject pool = background(root, 0);
        pool.add("unavailable_in_installed_version", JsonNull.INSTANCE);
        JsonObject report = validReport("observed_absent");
        addShotEvidence(report, pool.getAsJsonArray("shot_src_ids").get(0).getAsLong(), 1, 1);

        YkaWechatImport.ImportResult result = YkaWechatImport.generateImportCodeFromReport(
                report, root.toString(), 261, null, true);
        assertEquals(1, record(result, pool.get("key").getAsString()).drawCount);
    }

    @Test public void unlockWayDomainCollisionCannotMarkBg42OrBg64() throws Exception {
        JsonObject report = validReport("observed_absent");
        addShotEvidence(report, 16234, 1, 1);
        addShotTriple(report, 43466);
        YkaWechatImport.ImportResult collision = generate(report);
        assertEquals(0, record(collision, "bg42").drawCount);
        assertEquals(0, record(collision, "bg64").drawCount);

        JsonObject directReport = validReport("observed_absent");
        addShotEvidence(directReport, 7361, 1, 1);
        addShotTriple(directReport, 68994);
        YkaWechatImport.ImportResult direct = generate(directReport);
        assertEquals(1, record(direct, "bg42").drawCount);
        assertEquals(1, record(direct, "bg64").drawCount);
    }

    @Test public void completeShotSnapshotWithoutMatchProducesZeroAndIncompleteFails() throws Exception {
        JsonObject report = validReport("observed_absent");
        JsonObject photo = report.getAsJsonObject("data_coverage").getAsJsonObject("photo_info");
        photo.addProperty("partial_flag", 1);
        // A complete 740 snapshot is sufficient; 637 is ignored even when partial.
        assertEquals(0, record(generate(report), "bg1").drawCount);

        JsonObject shotIncomplete = validReport("observed_absent");
        shotIncomplete.getAsJsonObject("data_coverage").getAsJsonObject("shot_src_unlocks")
                .addProperty("snapshot_observed", false);
        try {
            generate(shotIncomplete);
            fail("shot_src 快照不完整时不得把背景写成未拥有");
        } catch (YkaWechatImport.ImportDataError expected) {
            assertTrue(expected.getMessage().contains("快照不完整"));
        }
    }

    @Test public void malformedShotSnapshotCannotFallBackToExternalOwnership() throws Exception {
        JsonObject report = validReport("observed_absent");
        report.getAsJsonObject("data_coverage").getAsJsonObject("shot_src_unlocks")
                .addProperty("snapshot_observed", false);
        HashMap<String, Boolean> external = new HashMap<>();
        external.put("bg1", true);

        try {
            YkaWechatImport.generateImportCodeFromReport(
                    report, catalog(), 261, external, true);
            fail("外部背景映射不得替代命令740证据");
        } catch (YkaWechatImport.ImportDataError expected) {
            assertTrue(expected.getMessage().contains("外部背景所有权映射已禁用"));
        }
    }

    @Test public void standardOwnedCountMustMatchSummary() throws Exception {
        JsonObject report = validReport("observed_present"); JsonObject wardrobe = report.getAsJsonObject("data_coverage").getAsJsonObject("wardrobe_presence");
        JsonObject fashion = new JsonObject(); fashion.addProperty("kind", "standard"); fashion.addProperty("fashion_index", 101); fashion.addProperty("owned", true); fashion.addProperty("ui_owned", true); wardrobe.getAsJsonArray("fashions").add(fashion);
        assertRejected(report);
    }

    @Test public void diyInstancesAreExcludedFromStandardOwnedCountAndPoolMapping() throws Exception {
        JsonObject report = validReport("observed_absent"); JsonObject wardrobe = report.getAsJsonObject("data_coverage").getAsJsonObject("wardrobe_presence");
        JsonObject diy = new JsonObject(); diy.addProperty("kind", "diy_instance"); diy.addProperty("fashion_index", 0x40000065L); diy.addProperty("owned", true); diy.addProperty("ui_owned", true); wardrobe.getAsJsonArray("fashions").add(diy);
        YkaWechatImport.ImportResult result = generate(report);
        assertEquals(poolCount(), result.records.size()); assertEquals(0, record(result, "wxz29").status);
    }

    @Test public void completeDrawSnapshotMapsOnlyObservedCatalogIdsAndAllowsEmptyAbsent() throws Exception {
        JsonObject report = validReport("observed_absent"); JsonObject coverage = report.getAsJsonObject("data_coverage"); JsonObject draw = coverage.getAsJsonObject("draw_count");
        draw.addProperty("status", "observed_present"); draw.addProperty("snapshot_complete", true); draw.addProperty("completeness", true); draw.addProperty("scope", "server_pool_snapshot"); draw.addProperty("observed_pool_count", 1); JsonObject byId = new JsonObject(); byId.addProperty("81", 23); draw.add("by_pool_id", byId); draw.add("duplicate_pool_ids", new JsonArray());
        addDirectDrawEvidence(draw);
        assertEquals(23, record(generate(report), "wxz29").drawCount);

        JsonObject emptyReport = validReport("observed_absent"); JsonObject emptyDraw = emptyReport.getAsJsonObject("data_coverage").getAsJsonObject("draw_count");
        emptyDraw.addProperty("status", "observed_absent"); emptyDraw.addProperty("snapshot_complete", true); emptyDraw.addProperty("scope", "server_pool_snapshot"); emptyDraw.addProperty("observed_pool_count", 0); emptyDraw.add("by_pool_id", new JsonObject());
        addDirectDrawEvidence(emptyDraw);
        assertEquals(0, record(generate(emptyReport), "wxz29").drawCount);
    }

    @Test public void currentPool82MapsToBothLatestWechatRows() throws Exception {
        JsonObject report = validReport("observed_absent");
        JsonObject draw = report.getAsJsonObject("data_coverage")
                .getAsJsonObject("draw_count");
        draw.addProperty("status", "observed_present");
        draw.addProperty("snapshot_complete", true);
        draw.addProperty("completeness", true);
        draw.addProperty("scope", "server_pool_snapshot");
        draw.addProperty("observed_pool_count", 1);
        JsonObject byId = new JsonObject();
        byId.addProperty("82", 17);
        draw.add("by_pool_id", byId);
        draw.add("duplicate_pool_ids", new JsonArray());
        addDirectDrawEvidence(draw);

        YkaWechatImport.ImportResult result = generate(report);
        assertEquals(17, record(result, "lx29").drawCount);
        assertEquals(17, record(result, "pp29").drawCount);
        assertFalse(result.warnings.stream().anyMatch(value -> value.contains("ID 82")));
    }

    @Test public void latestSixAndFiveStarPiecesProduceVerifiedCheckmarks()
            throws Exception {
        JsonObject catalog = catalogObject();
        JsonObject lx29 = ordinaryPool(catalog, "lx29");
        JsonObject pp29 = ordinaryPool(catalog, "pp29");
        assertEquals("verified_complete",
                lx29.get("piece_mapping_confidence").getAsString());
        assertEquals(14, lx29.get("piece_count").getAsInt());
        assertEquals(14, lx29.getAsJsonArray("piece_marks").size());
        assertEquals("verified_complete",
                pp29.get("piece_mapping_confidence").getAsString());
        assertEquals(10, pp29.get("piece_count").getAsInt());
        assertEquals(10, pp29.getAsJsonArray("piece_marks").size());

        long[] lx29Ids = {12585, 12321, 13470, 13860, 13513, 13893,
                13876, 13897, 13823, 13149, 13990, 13493, 13515, 13488};
        long[] pp29Ids = {13830, 13858, 14651, 14645, 14659, 14630,
                14611, 14603, 14616, 14665};
        for(int index = 0; index < lx29Ids.length; index++)
            assertEquals(lx29Ids[index],
                    lx29.getAsJsonArray("piece_fashion_ids").get(index).getAsLong());
        for(int index = 0; index < pp29Ids.length; index++)
            assertEquals(pp29Ids[index],
                    pp29.getAsJsonArray("piece_fashion_ids").get(index).getAsLong());

        JsonObject report = validReport("observed_present");
        for(long fashionId : lx29Ids) addOwnedFashion(report, fashionId);
        for(long fashionId : pp29Ids) addOwnedFashion(report, fashionId);

        YkaWechatImport.ImportResult result = generate(report);
        assertEquals(java.util.Arrays.asList(
                        8, 10, 73, 10, 139, 10, 204, 10,
                        8, 92, 73, 92, 139, 92, 204, 92,
                        8, 173, 73, 173, 139, 173, 204, 173,
                        73, 255, 139, 255),
                record(result, "lx29").points);
        assertEquals(java.util.Arrays.asList(
                        8, 9, 73, 9, 138, 9, 203, 9,
                        8, 90, 73, 90, 138, 90, 203, 90,
                        73, 171, 138, 171),
                record(result, "pp29").points);
    }

    @Test public void unmappedServerPoolIsAuditedWithoutInventingASourceRow() throws Exception {
        JsonObject report = validReport("observed_absent");
        JsonObject draw = report.getAsJsonObject("data_coverage")
                .getAsJsonObject("draw_count");
        draw.addProperty("status", "observed_present");
        draw.addProperty("snapshot_complete", true);
        draw.addProperty("completeness", true);
        draw.addProperty("scope", "server_pool_snapshot");
        draw.addProperty("observed_pool_count", 1);
        JsonObject byId = new JsonObject(); byId.addProperty("999", 7);
        draw.add("by_pool_id", byId);
        draw.add("by_pool_key", new JsonObject());
        JsonObject unmapped = new JsonObject(); unmapped.addProperty("999", 7);
        draw.add("unmapped_by_pool_id", unmapped);
        JsonObject summary = new JsonObject(); summary.addProperty("status", "loaded");
        summary.addProperty("mapped_pool_count", 0);
        summary.addProperty("unmapped_pool_count", 1);
        draw.add("pool_id_to_key_catalog", summary);
        addDirectDrawEvidence(draw);

        YkaWechatImport.ImportResult result = generate(report);
        assertEquals(poolCount(), result.records.size());
        assertTrue(result.warnings.stream().anyMatch(value ->
                value.contains("ID 999") && value.contains("原始值为 7")));
    }

    @Test public void missingDrawObservationStaysZeroButPartialOrConflictingEvidenceIsRejected() throws Exception {
        YkaWechatImport.ImportResult missing = generate(validReport("observed_absent")); assertEquals(0, record(missing, "wxz29").drawCount);
        JsonObject partial = validReport("observed_absent"); partial.getAsJsonObject("data_coverage").getAsJsonObject("draw_count").addProperty("status", "partial"); assertRejected(partial);
        JsonObject truncated = validReport("observed_absent"); JsonObject truncatedDraw = truncated.getAsJsonObject("data_coverage").getAsJsonObject("draw_count"); truncatedDraw.addProperty("status", "observed_present"); truncatedDraw.addProperty("snapshot_observed", true); assertRejected(truncated);
        JsonObject conflict = validReport("observed_absent"); JsonObject draw = conflict.getAsJsonObject("data_coverage").getAsJsonObject("draw_count"); draw.addProperty("status", "observed_present"); draw.addProperty("snapshot_complete", true); draw.addProperty("scope", "server_pool_snapshot"); JsonObject byId = new JsonObject(); byId.addProperty("81", 23); draw.add("by_pool_id", byId); addDirectDrawEvidence(draw); JsonArray duplicate = new JsonArray(); duplicate.add(81); draw.add("duplicate_pool_ids", duplicate); assertRejected(conflict);
    }

    @Test public void reportedDrawKeyMappingConflictIsRejected() throws Exception {
        JsonObject report = validReport("observed_absent"); JsonObject draw = report.getAsJsonObject("data_coverage").getAsJsonObject("draw_count"); draw.addProperty("status", "observed_present"); draw.addProperty("snapshot_complete", true); draw.addProperty("scope", "server_pool_snapshot"); JsonObject byId = new JsonObject(); byId.addProperty("81", 23); draw.add("by_pool_id", byId); addDirectDrawEvidence(draw); JsonObject byKey = new JsonObject(); byKey.addProperty("wxz29", 24); draw.add("by_pool_key", byKey); assertRejected(report);
    }

    @Test public void compatibilityUsesLastValidWardrobeAndBackgroundValues()
            throws Exception {
        JsonObject report = validReport("observed_present");
        markCompatibilityCandidate(report, "wardrobe_snapshot_incomplete",
                "standard_wardrobe_incomplete",
                "draw_evidence_conflicted_or_incomplete",
                "shot_src_snapshot_incomplete",
                "background_ownership_unknown");

        long mainFashion = ordinaryPool(catalogObject(), "lx29")
                .getAsJsonArray("main_fashion_ids").get(0).getAsLong();
        addOwnedFashion(report, mainFashion);
        JsonObject lastUnowned = new JsonObject();
        lastUnowned.addProperty("kind", "standard");
        lastUnowned.addProperty("fashion_index", mainFashion);
        lastUnowned.addProperty("owned", false);
        lastUnowned.addProperty("ui_owned", false);
        report.getAsJsonObject("data_coverage").getAsJsonObject("wardrobe_presence")
                .getAsJsonArray("fashions").add(lastUnowned);

        JsonObject draw = report.getAsJsonObject("data_coverage")
                .getAsJsonObject("draw_count");
        JsonObject byId = new JsonObject();
        byId.addProperty("82", 17);
        draw.add("by_pool_id", byId);
        JsonObject byKey = new JsonObject();
        byKey.addProperty("lx29", 99);
        draw.add("by_pool_key", byKey);

        JsonObject firstBackground = background(catalogObject(), 0);
        long backgroundId = firstBackground.getAsJsonArray("shot_src_ids")
                .get(0).getAsLong();
        addShotEvidence(report, backgroundId, 1, 1);
        JsonObject shotFrame = report.getAsJsonObject("data_coverage")
                .getAsJsonObject("shot_src_unlocks")
                .getAsJsonArray("records").get(0).getAsJsonObject();
        JsonObject lastLocked = new JsonObject();
        lastLocked.addProperty("tmp_id", backgroundId);
        lastLocked.addProperty("count", 0);
        lastLocked.addProperty("unlock_time", 2);
        shotFrame.getAsJsonArray("triples").add(lastLocked);

        YkaWechatImport.ImportResult result = generateCompatibility(report);

        assertEquals(poolCount(), result.records.size());
        assertEquals(0, record(result, "lx29").status);
        assertEquals(17, record(result, "lx29").drawCount);
        assertEquals(17, record(result, "pp29").drawCount);
        assertEquals(0, record(result,
                firstBackground.get("key").getAsString()).drawCount);
        assertTrue(result.warnings.stream().anyMatch(value ->
                value.contains("兼容模式")));
    }

    @Test public void compatibilityIgnoresIncompleteBackgroundRecords() throws Exception {
        JsonObject report = validReport("observed_present");
        markCompatibilityCandidate(report, "wardrobe_snapshot_incomplete",
                "shot_src_snapshot_incomplete", "background_ownership_unknown");
        JsonObject firstBackground = background(catalogObject(), 0);
        long backgroundId = firstBackground.getAsJsonArray("shot_src_ids")
                .get(0).getAsLong();
        addShotEvidence(report, backgroundId, 1, 1);
        report.getAsJsonObject("data_coverage").getAsJsonObject("shot_src_unlocks")
                .getAsJsonArray("records").get(0).getAsJsonObject()
                .addProperty("complete", false);

        YkaWechatImport.ImportResult result = generateCompatibility(report);

        assertEquals(0, record(result,
                firstBackground.get("key").getAsString()).drawCount);
    }

    @Test public void compatibilityStillRejectsAccountConflict() throws Exception {
        JsonObject report = validReport("observed_present");
        markCompatibilityCandidate(report, "wardrobe_snapshot_incomplete",
                "account_identity_conflicted");
        try {
            generateCompatibility(report);
            fail("账号身份冲突不得被兼容模式放宽");
        } catch(YkaWechatImport.ImportDataError expected) {
            assertNotNull(expected.getMessage());
        }
    }

    @Test public void compatibilityDoesNotTrustForgedAppliedMarker() throws Exception {
        JsonObject report = validReport("observed_absent");
        markCompatibilityCandidate(report, "wardrobe_snapshot_incomplete");
        JsonObject wardrobe = report.getAsJsonObject("data_coverage")
                .getAsJsonObject("wardrobe_presence");
        wardrobe.addProperty("snapshot_observed", false);
        wardrobe.addProperty("snapshot_messages", 0);
        JsonObject forged = new JsonObject();
        forged.addProperty("enabled", true);
        forged.addProperty("applied", true);
        report.add("compatibility_mode", forged);

        try {
            generateCompatibility(report);
            fail("外部报告不得伪造兼容模式门禁");
        } catch(YkaWechatImport.ImportDataError expected) {
            assertNotNull(expected.getMessage());
        }
    }

    @Test public void compatibilityRejectsMissingCatalogShaAsDataError() throws Exception {
        JsonObject report = validReport("observed_present");
        markCompatibilityCandidate(report, "wardrobe_snapshot_incomplete");
        JsonObject catalog = catalogObject();
        catalog.getAsJsonObject("game_catalog").remove("sha256");

        try {
            YkaWechatImport.generateImportCodeFromReport(report, catalog.toString(), true);
            fail("目录 SHA 缺失时不得生成兼容导出");
        } catch(YkaWechatImport.ImportDataError expected) {
            assertNotNull(expected.getMessage());
        }
    }

    @Test public void projectedCompatibilityEntryDoesNotApplyProjectionAgain()
            throws Exception {
        JsonObject report = validReport("observed_present");
        markCompatibilityCandidate(report, "wardrobe_snapshot_incomplete");
        JsonObject projected = com.emanuelef.remote_capture.yka.pipeline.YkaCompatibilityMode
                .apply(report, true);
        JsonObject projectedVerdict = projected.getAsJsonObject("verdict");

        YkaWechatImport.ImportResult result =
                YkaWechatImport.generateImportCodeFromProjectedCompatibilityReport(
                        projected, catalog());

        assertEquals(poolCount(), result.records.size());
        assertSame(projectedVerdict, projected.getAsJsonObject("verdict"));
    }

    @Test public void projectedCompatibilityEntryAcceptsCompleteProjection()
            throws Exception {
        JsonObject projected = com.emanuelef.remote_capture.yka.pipeline.YkaCompatibilityMode
                .apply(validReport("observed_present"), true);

        assertFalse(com.emanuelef.remote_capture.yka.pipeline.YkaCompatibilityMode
                .isCompatibilityReport(projected));
        assertEquals(poolCount(),
                YkaWechatImport.generateImportCodeFromProjectedCompatibilityReport(
                        projected, catalog()).records.size());
    }
}
