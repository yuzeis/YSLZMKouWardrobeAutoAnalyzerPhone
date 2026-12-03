package com.emanuelef.remote_capture.yka.assets;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class YkaAssetSnapshotTest {
    private static final String DISPLAY_CATALOG = "a".repeat(64);
    private static final String C2_CATALOG = "B".repeat(64);

    @Test public void projectsStrictPublicFieldsAndPreservesUnknownVersusZero() {
        JsonObject snapshot = snapshot("""
                {
                  "account_id":"private-synthetic",
                  "runtime_log":"local-only",
                  "wardrobe_presence":{
                    "standard_wardrobe_complete":true,"full_wardrobe_complete":true,
                    "diy_snapshot_observed":true,"diy_fashion_count":0,
                    "fashions":[
                      {"fashion_index":1,"kind":"standard","count":0,"unlocked_plate_count":1,
                       "unlocked_plate_mask":-1,"modeling_unlock_mask":0,"session_token":"local-only"},
                      {"fashion_index":1073741827,"kind":"diy_instance","evolution":0,
                       "unlocked_plate_mask":18446744073709551615}
                    ]
                  },
                  "pool_presence":{"completeness":true,"pools":[{"id":42,"amount":0}]},
                  "draw_count":{"value":125,"draws_after_snapshot":3,"captured_draw_count":20},
                  "photo_info":{"status":"observed_present","completeness":true,
                    "records":[
                      {"complete":true,"photo_ids":[77,88,77],"photo_decos":[88,99],
                       "private_file":"discarded"},
                      {"complete":true,"photo_ids":[77,88,77],"photo_decos":[88,99]}
                    ]},
                  "shot_src_unlocks":{"snapshot_complete":true,"owned_tmp_ids":[111]}
                }
                """, 1_700_000_000_000L);
        assertEquals(json("""
                {
                  "schema_version":1,"captured_at_epoch_ms":1700000000000,"game_version_code":null,
                  "catalog_id":7,"catalog_content_sha256":"%s","assets_catalog_version":"%s",
                  "display_label":"",
                  "wardrobe":{"standard_complete":true,"full_complete":true,"diy_count":0,
                    "items":[[1,"standard",0,1,"4294967295",null,"0"],
                    [1073741827,"diy_instance",null,null,"18446744073709551615",0,null]]},
                  "pools":{"complete":true,"draws_after_snapshot":true,"items":[[42,0]]},
                  "scenes":{"complete":true,"owned_ids":[111]},
                  "photo_observations":{"complete":true,"response_count":2,
                    "distinct_photo_count":2,"distinct_decoration_count":2},
                  "exports":{"include_import_code":false}
                }
                """.formatted(C2_CATALOG.toLowerCase(java.util.Locale.ROOT), DISPLAY_CATALOG)), snapshot);
    }

    @Test public void partialEvidenceDoesNotInventTotalsOrSceneOwnership() {
        JsonObject snapshot = snapshot("""
                {
                  "wardrobe_presence":{
                    "diy_snapshot_observed":false,"diy_fashion_count":0,
                    "fashions":[
                      {"fashion_index":2,"kind":"standard","count":9007199254740992,
                       "evolution":"0","unlocked_plate_mask":18446744073709551616}
                    ]
                  },
                  "pool_presence":{"completeness":false,"pools":[{"id":30,"amount":4},{"id":31}]},
                  "draw_count":{"value":10,"captured_draw_count":14},
                  "shot_src_unlocks":{"snapshot_complete":false,"owned_tmp_ids":[111]},
                  "photo_info":{"status":"partial","completeness":false,
                    "records":[{"complete":false,"photo_ids":[222,222],"photo_decos":[333]},
                               {"photo_ids":[444]}]}
                }
                """, null);
        JsonObject wardrobe = snapshot.getAsJsonObject("wardrobe");
        JsonObject pools = snapshot.getAsJsonObject("pools");
        JsonObject scenes = snapshot.getAsJsonObject("scenes");
        assertFalse(wardrobe.get("standard_complete").getAsBoolean());
        assertTrue(wardrobe.get("diy_count").isJsonNull());
        assertEquals(JsonParser.parseString("[[2,\"standard\",null,null,null,null,null]]"),
                wardrobe.get("items"));
        assertFalse(pools.get("complete").getAsBoolean());
        assertFalse(pools.get("draws_after_snapshot").getAsBoolean());
        assertEquals(JsonParser.parseString("[[30,4],[31,null]]"), pools.get("items"));
        assertFalse(scenes.get("complete").getAsBoolean());
        assertEquals(0, scenes.getAsJsonArray("owned_ids").size());
        assertTrue(snapshot.get("captured_at_epoch_ms").isJsonNull());
        assertEquals(json("""
                {"complete":false,"response_count":1,
                 "distinct_photo_count":1,"distinct_decoration_count":1}
                """), snapshot.get("photo_observations"));
    }

    @Test public void completeEmptySceneSnapshotStaysDistinctFromMissingEvidence() {
        JsonObject snapshot = snapshot("""
                {"shot_src_unlocks":{"snapshot_complete":true,"owned_tmp_ids":[]}}
                """, null);
        assertTrue(snapshot.getAsJsonObject("scenes").get("complete").getAsBoolean());
        assertFalse(snapshot.getAsJsonObject("pools").get("complete").getAsBoolean());
        assertFalse(snapshot.getAsJsonObject("wardrobe").get("standard_complete").getAsBoolean());
    }

    @Test public void photoEmptyObservationStaysDistinctFromErrorAndUnknown() {
        assertFalse(snapshot("{}", null).has("photo_observations"));
        assertFalse(snapshot("""
                {"photo_info":{"status":"observed_error","completeness":false,"records":[]}}
                """, null).has("photo_observations"));
        assertFalse(snapshot("""
                {"photo_info":{"status":"partial","completeness":false,
                 "records":[{"photo_ids":[]}]}}
                """, null).has("photo_observations"));

        JsonObject snapshot = snapshot("""
                {"photo_info":{"status":"observed_present","completeness":true,
                 "records":[{"complete":true,"photo_ids":[],"photo_decos":[]}]}}
                """, null);
        assertEquals(json("""
                {"complete":true,"response_count":1,
                 "distinct_photo_count":0,"distinct_decoration_count":0}
                """), snapshot.get("photo_observations"));
    }

    @Test public void photoErrorAmongSuccessfulResponsesKeepsOnlyValidObservations() {
        JsonObject snapshot = snapshot("""
                {"photo_info":{"status":"observed_error","completeness":false,
                 "records":[{"complete":true,"photo_ids":[12,2147483648,"99"],
                                              "photo_decos":[12]}]}}
                """, null);
        assertEquals(json("""
                {"complete":false,"response_count":1,
                 "distinct_photo_count":1,"distinct_decoration_count":1}
                """), snapshot.get("photo_observations"));
    }

    private static JsonObject snapshot(String coverage, Long capturedAt) {
        return YkaAssetSnapshot.buildSnapshot(json(coverage), capturedAt, null, 7, C2_CATALOG,
                DISPLAY_CATALOG);
    }

    private static JsonObject json(String value) {
        return JsonParser.parseString(value).getAsJsonObject();
    }
}
