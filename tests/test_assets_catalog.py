"""Checks for the shared catalog's published shape and source evidence."""

import hashlib
import json
import struct
import sys
import tempfile
import unittest
import zlib
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools/content_update"))

from build_assets_catalog import (
    FASHION_TABLE,
    SUITE_TABLE,
    add_display_metadata,
    add_pool_metadata,
    build_catalog,
    game_table_blobs,
    gift_entries,
)


def digest(payload):
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


class AssetCatalogTest(unittest.TestCase):
    def test_only_evidenced_ids_are_kept(self):
        source = {
            "game_catalog": {"fashion_catalog_count": 10},
            "pools": [
                {"key": "known", "name": "First", "mapping_confidence": "verified",
                 "lottery_pool_id": 5, "piece_mapping_confidence": "verified_complete",
                 "piece_fashion_ids": [2], "piece_mapping_evidence": {"fashion_names": ["Coat"]},
                 "suite_id": 9, "suite_name": "First suite",
                 "suite_mapping_confidence": "verified", "suite_fashion_ids": [2, 3],
                 "status_fashions": [{"fashion_id": 2}, {"fashion_id": 3}]},
                {"key": "unknown", "mapping_confidence": "unmapped",
                 "lottery_pool_id": 7, "piece_fashion_ids": [8]},
                {"key": "bg1", "pool_type": "background", "name": "Garden",
                 "mapping_confidence": "verified", "unavailable_in_installed_version": False,
                 "shot_src_ids": [123], "scene_ids": [66],
                 "mapping_evidence": {"basis": "unique_ocr_to_installed_lock_name",
                                      "source_lock_ids": [123]}},
                {"key": "bg2", "pool_type": "background", "name": None,
                 "mapping_confidence": "version_absent", "unavailable_in_installed_version": True,
                 "shot_src_ids": [999]},
            ],
        }
        expected = {
            "fashion_total": 10, "fashions": [[2, "Coat"]],
            "pools": [{"key": "known", "name": "First", "id": 5, "pieces": [2]},
                      {"key": "unknown", "name": "unknown", "id": None, "pieces": []}],
            "scenes": [{"key": "bg1", "name": "Garden", "ids": [123]},
                       {"key": "bg2", "name": None, "ids": []}],
            "suits": [{"id": 9, "name": "First suite", "pieces": [2, 3]}],
        }
        self.assertEqual(build_catalog(source), {"version": digest(expected), **expected})
        source["pools"][2]["mapping_evidence"]["source_lock_ids"] = [66]
        with self.assertRaisesRegex(ValueError, "scene lock evidence"):
            build_catalog(source)

    def test_game_table_selection_requires_exact_digest_and_build(self):
        def table(schema_name, trailer):
            schema = bytes((0, len(schema_name))) + schema_name
            return b"cx" + struct.pack(">HIIH", 9, 1, 0, len(schema)) + b"\x00" * 6 + schema + trailer

        fashion = table(b"FASHION_ESSENCE", b"B")
        suite = table(b"FASHION_SUITE_ESSENCE", b"D")
        streams = b"".join(map(zlib.compress, (
            table(b"FASHION_ESSENCE", b"A"), fashion,
            table(b"FASHION_SUITE_ESSENCE", b"C"), suite,
        )))
        package = bytes.fromhex("ef23ca4d") + (16 + len(streams)).to_bytes(8, "little")
        package += b"\x00" * 4 + streams
        game = {"branch_revision": 10, "resource_version": 20}
        digests = {FASHION_TABLE: hashlib.sha256(fashion).hexdigest(),
                   SUITE_TABLE: hashlib.sha256(suite).hexdigest()}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            win = root / "StreamingAssets/win"
            (win / "config").mkdir(parents=True)
            (win / "res_base").mkdir()
            (root / "Output/package").mkdir(parents=True)
            (win / "config/version.xml").write_text(
                '<version><branch revision="10"/></version>', encoding="utf-8"
            )
            (win / "res_base/res_base_version.xml").write_text('<version value="20"/>', encoding="utf-8")
            (root / "Output/package/data.png").write_bytes(package)
            self.assertEqual(game_table_blobs(root, game, digests), {
                FASHION_TABLE: fashion, SUITE_TABLE: suite,
            })
            with self.assertRaisesRegex(ValueError, "version differs"):
                game_table_blobs(root, {**game, "resource_version": 21}, digests)
            with self.assertRaisesRegex(ValueError, "SHA-256: fashion_suite_essence"):
                game_table_blobs(root, game, {**digests, SUITE_TABLE: "0" * 64})

    def test_contributor_labels_require_independent_identity(self):
        reference = {
            "suits": [{"id": 11, "name": "Correct suite", "category": "Shop"},
                      {"id": 12, "name": "Wrong name", "category": "Dye"}],
            "scenes": [{"name": "Garden", "channel": "Event"},
                       {"name": "Palace", "channel": "Shop"},
                       {"name": "Palace", "channel": "Event"},
                       {"name": "Unresolved", "channel": "Event"}],
        }
        suites = {11: {"name": "Correct suite"}, 12: {"name": "Different suite"}}
        scenes = [
            {"name": "Garden", "ids": [51]},
            {"name": "Palace", "ids": [52]},
            {"name": "Unresolved", "ids": []},
        ]
        add_display_metadata(reference, suites, scenes)
        self.assertEqual(suites[11]["category"], "Shop")
        self.assertNotIn("category", suites[12])
        self.assertEqual(scenes[0]["channel"], "Event")
        self.assertNotIn("channel", scenes[1])
        self.assertNotIn("channel", scenes[2])

        component = {"group": "Shop", "offer": "Offer", "name": "Hat", "part": "Head", "stars": 5}
        game_fashions = {
            201: {"name": "Hat", "part": "Head", "quality": 5},
            202: {"name": "Hat", "part": "Head", "quality": 4},
            203: {"name": "Hat", "part": "Hand", "quality": 5},
            204: {"name": "Hat", "part": "Hand", "quality": 5},
        }
        gifts = gift_entries([
            component,
            {**component, "part": "Hand"},
            {**component, "stars": 0},
            {**component, "stars": 3},
        ], game_fashions)
        self.assertEqual([entry["fashion_id"] for entry in gifts], [201, None, None, None])
        self.assertIsNone(gifts[2]["stars"])
        self.assertEqual(gifts[0]["offer"], "Offer")

    def test_pool_release_labels_require_group_id_and_an_exact_name(self):
        target = {"key": "a", "name": "Signed suite", "id": 1, "pieces": [44]}
        pools = [dict(target), {"id": 2}, {"id": None}]
        reference = [
            {"id": 1, "name": "Display group", "aliases": ["Known alias"],
             "suit_names": ["Signed suite"], "release_version": "", "release_date": "2024/05/15"},
            {"id": 2, "name": "Same spelling?", "aliases": [],
             "suit_names": [], "release_version": "1.1", "release_date": ""},
        ]
        add_pool_metadata(reference, pools, {1: {"Signed suite"}, 2: {"Same spelling"}})
        self.assertEqual(pools, [
            {**target, "group_name": "Display group", "aliases": ["Known alias"],
             "release_date": "2024/05/15"},
            {"id": 2}, {"id": None},
        ])

    def test_bundled_catalog_metadata_matches_signed_pool_catalog(self):
        assets = ROOT / "app/src/main/assets/yka"
        read = lambda path: json.loads(path.read_text(encoding="utf-8"))
        source = read(assets / "YKAPoolCatalog.json")
        config = read(assets / "YKAConfigBuiltin.json")
        self.assertEqual(config["pool_catalog"], source)
        self.assertEqual(config["content_sha256"]["pool_catalog"].lower(), digest(source))

        bundled = read(assets / "assets/catalog.json")
        self.assertEqual(bundled.pop("version"), digest(bundled))
        reference = read(ROOT / "tools/content_update/assets_pr1_reference.json")
        subset = build_catalog(source, reference=reference)
        for key in ("fashion_total", "pools", "scenes"):
            self.assertEqual(bundled[key], subset[key])
        self.assertLessEqual(len(bundled["fashions"]), bundled["fashion_total"])
        self.assertEqual(len(bundled["fashions"]), len(dict(bundled["fashions"])))
        self.assertTrue(dict(subset["fashions"]).keys() <= dict(bundled["fashions"]).keys())
        suites = bundled["suits"]
        by_id = {suite["id"]: suite for suite in suites}
        self.assertEqual([suite["id"] for suite in suites], sorted(by_id))
        self.assertEqual(len(by_id), source["game_catalog"]["suite_catalog_count"])
        self.assertEqual(sum(len(suite["pieces"]) for suite in suites),
                         source["game_catalog"]["suite_relation_count"])
        self.assertTrue(all(by_id[suite["id"]] == suite for suite in subset["suits"]))
        gifts = bundled["gifts"]
        self.assertEqual(len(gifts), len(reference["gifts"]))
        self.assertEqual([gift["name"] for gift in gifts], [gift["name"] for gift in reference["gifts"]])
        fashion_names = dict(bundled["fashions"])
        self.assertTrue(all(gift["fashion_id"] is None or gift["fashion_id"] in fashion_names
                            for gift in gifts))
        self.assertTrue(all(gift["fashion_id"] is None for gift in subset["gifts"]))
        references = {group["id"]: group for group in reference["pools"]}
        supported_groups = set()
        for item in source["pools"]:
            group_id = item.get("lottery_pool_id")
            group = references.get(group_id)
            if group is None or item.get("mapping_confidence") != "verified":
                continue
            reviewed_names = [group["name"], *group["aliases"], *group["suit_names"]]
            if item.get("name") in reviewed_names or item.get("suite_name") in reviewed_names:
                supported_groups.add(group_id)
        self.assertEqual({item["id"] for item in bundled["pools"] if "group_name" in item}, supported_groups)


if __name__ == "__main__":
    unittest.main()
