"""C2-REBASE section-5 validation only."""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
import sys
import unittest
from copy import deepcopy


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "reference"))
sys.path.insert(0, str(ROOT / "tools" / "content_update"))

from catalog_contract import validate_pool_subset
import yka_c2_codec as codec
from yka_c2_rc import (
    AdaptiveModel,
    RangeDecoder,
    RangeEncoder,
    decode_uniform,
    encode_uniform,
)


CATALOG = json.loads((ROOT / "data/YKACompactCatalog.json").read_text(encoding="utf-8"))
CURRENT_CATALOG = json.loads((ROOT / "data/YKACompactCatalog7.json").read_text(encoding="utf-8"))
SOURCE_CATALOG = json.loads((ROOT / "app/src/main/assets/yka/YKAPoolCatalog.json").read_text(encoding="utf-8"))
VECTORS = json.loads((ROOT / "data/vectors/c2_vectors.json").read_text(encoding="utf-8"))


def _encode_golden(identifier: str) -> tuple[bytes, dict[str, object]]:
    coder = RangeEncoder()
    state: dict[str, object] = {}
    if identifier == "V1":
        state["expected"] = [0, 1, 1, 0, 1, 0, 0, 1]
        for symbol in state["expected"]:
            encode_uniform(coder, symbol, 2)
    elif identifier == "V2":
        state["frequencies"] = [1, 1, 14]
        state["expected"] = [2, 2, 0, 2, 1, 2]
        frequencies = state["frequencies"]
        for symbol in state["expected"]:
            coder.encode(sum(frequencies[:symbol]), frequencies[symbol], 16)
    elif identifier == "V3":
        state["expected"] = [0, 0, 1, 0, 2, 1, 0, 3]
        model = AdaptiveModel([8] * 4)
        for symbol in state["expected"]:
            model.encode_sym(coder, symbol)
    elif identifier == "V4":
        codec._encode_subset(coder, 6, [1, 4])
    elif identifier == "V5":
        state["expected"] = [7, 7, 0, 32, 7, 15]
        model = AdaptiveModel([16] * 33)
        for symbol in state["expected"]:
            model.encode_sym(coder, symbol)
    elif identifier == "V6":
        codec._encode_subset(coder, 6, [1, 4], [7, 1, 1, 9, 1, 3])
    elif identifier == "V7":
        codec._encode_subset(coder, 9, [0, 3, 8], [1] * 9)
    elif identifier == "V8":
        for cumulative, frequency in [(0, 1), (65535, 1), (30000, 5000)]:
            coder.encode(cumulative, frequency, 65536)
    elif identifier == "V9":
        state["expected"] = [1, 0, 0, 0, 0, 0, 0, 0, 0, 2]
        model = AdaptiveModel([1, 1, 1])
        for symbol in state["expected"]:
            model.encode_sym(coder, symbol)
    elif identifier == "V10":
        model = AdaptiveModel([11, 11])
        for _ in range(2050):
            model.encode_sym(coder, 0)
    elif identifier in ("V11", "V12"):
        alphabet = 4 if identifier == "V11" else 3
        state["alphabet"] = alphabet
        state["sequence"] = (
            [(0, 2), (1, 0), (0, 2), (1, 3), (0, 1)]
            if identifier == "V11"
            else [(0, 1), (0, 1), (0, 0), (0, 2)]
        )
        model = codec._ValueModel(alphabet)
        for index, (context, symbol) in enumerate(state["sequence"]):
            model.encode_value(coder, context, symbol, len(state["sequence"]) - index,
                               [16, 16], [16] * alphabet)
    elif identifier == "V13":
        for value in [1, 473, 65536]:
            codec._write_gamma(coder, value)
    else:
        raise AssertionError(f"unknown vector {identifier}")
    return coder.finish(), state


class C2RebaseValidation(unittest.TestCase):
    def test_13_golden_vectors_byte_exact(self) -> None:
        self.assertEqual(13, len(VECTORS["golden"]))
        for item in VECTORS["golden"]:
            identifier = item["id"]
            encoded, state = _encode_golden(identifier)
            self.assertEqual(bytes.fromhex(item["hex"]), encoded, identifier)
            decoder = RangeDecoder(encoded)
            if identifier == "V1":
                expected = state["expected"]
                self.assertEqual([decode_uniform(decoder, 2) for _ in expected], expected, identifier)
            elif identifier == "V2":
                frequencies = state["frequencies"]
                expected = state["expected"]
                decoded = []
                for _ in expected:
                    value = decoder.get_freq(16)
                    cumulative = 0
                    for symbol, frequency in enumerate(frequencies):
                        if value < cumulative + frequency:
                            decoder.decode(cumulative, frequency)
                            decoded.append(symbol)
                            break
                        cumulative += frequency
                self.assertEqual(decoded, expected, identifier)
            elif identifier == "V3":
                expected = state["expected"]
                model = AdaptiveModel([8] * 4)
                self.assertEqual([model.decode_sym(decoder) for _ in expected], expected, identifier)
            elif identifier == "V4":
                self.assertEqual(codec._decode_subset(decoder, 6, 2), [1, 4], identifier)
            elif identifier == "V5":
                expected = state["expected"]
                model = AdaptiveModel([16] * 33)
                self.assertEqual([model.decode_sym(decoder) for _ in expected], expected, identifier)
            elif identifier == "V6":
                self.assertEqual(codec._decode_subset(decoder, 6, 2, [7, 1, 1, 9, 1, 3]),
                                   [1, 4], identifier)
            elif identifier == "V7":
                weighted = codec._decode_subset(decoder, 9, 3, [1] * 9)
                plain = codec._decode_subset(RangeDecoder(encoded), 9, 3)
                self.assertEqual(weighted, [0, 3, 8], identifier)
                self.assertEqual(plain, weighted, identifier)
            elif identifier == "V8":
                for cumulative, frequency in [(0, 1), (65535, 1), (30000, 5000)]:
                    value = decoder.get_freq(65536)
                    self.assertTrue(cumulative <= value < cumulative + frequency, identifier)
                    decoder.decode(cumulative, frequency)
            elif identifier == "V9":
                expected = state["expected"]
                model = AdaptiveModel([1, 1, 1])
                self.assertEqual([model.decode_sym(decoder) for _ in expected], expected, identifier)
            elif identifier == "V10":
                model = AdaptiveModel([11, 11])
                self.assertEqual([model.decode_sym(decoder) for _ in range(2050)], [0] * 2050, identifier)
            elif identifier in ("V11", "V12"):
                alphabet = state["alphabet"]
                sequence = state["sequence"]
                model = codec._ValueModel(alphabet)
                decoded = []
                for index, (context, _) in enumerate(sequence):
                    decoded.append((context, model.decode_value(
                        decoder, context, len(sequence) - index, [16, 16], [16] * alphabet)))
                self.assertEqual(decoded, sequence, identifier)
            elif identifier == "V13":
                self.assertEqual([codec._read_gamma(decoder) for _ in range(3)], [1, 473, 65536], identifier)

    def test_s1_to_s5_full_chain_byte_exact(self) -> None:
        samples = VECTORS["samples"]
        self.assertEqual(["S1", "S2", "S3", "S4", "S5"], [item["id"] for item in samples])
        for sample in samples:
            identifier = sample["id"]
            canonical_bytes = (ROOT / "data" / sample["canonical_json_file"]).read_bytes()
            wire = base64.b64decode(sample["wire_base64"], validate=True)
            self.assertEqual(sample["canonical_json_bytes"], len(canonical_bytes), identifier)
            self.assertEqual(sample["wire_bytes"], len(wire), identifier)
            self.assertEqual(sample["wire_base64"], base64.b64encode(wire).decode("ascii"), identifier)
            decoded = codec.decode(wire, CATALOG).encode("utf-8")
            self.assertEqual(canonical_bytes, decoded, identifier)
            self.assertEqual(wire, codec.encode(canonical_bytes.decode("utf-8"), CATALOG), identifier)

    def test_ordered_subset_source_c2_positive_and_three_rejections(self) -> None:
        source = deepcopy(SOURCE_CATALOG)
        compact = deepcopy(CURRENT_CATALOG)
        source_pools = source["pools"]
        source_ordinary = [pool for pool in source_pools if pool.get("att_type") != "attbg"]
        source_background = [pool for pool in source_pools if pool.get("att_type") == "attbg"]
        self.assertEqual(7, compact["catalog_id"])
        self.assertEqual(224, len(source_ordinary))
        self.assertEqual(144, len(source_background))
        self.assertEqual(368, len(source_pools))
        self.assertEqual(223, len(compact["ordinary"]))
        self.assertEqual(144, len(compact["background"]))

        excluded = [pool for pool in source_pools if pool.get("c2_excluded_reason")]
        self.assertEqual(["xmcl5"], [pool["key"] for pool in excluded])
        self.assertTrue(excluded[0]["c2_excluded_reason"].strip())

        validate_pool_subset(source, compact)

        shuffled = deepcopy(compact)
        shuffled["ordinary"][0], shuffled["ordinary"][1] = (
            shuffled["ordinary"][1], shuffled["ordinary"][0])
        unknown = deepcopy(compact)
        unknown["ordinary"][0] = deepcopy(unknown["ordinary"][0])
        unknown["ordinary"][0]["key"] = "not-in-source"
        unmarked = deepcopy(source)
        next(pool for pool in unmarked["pools"] if pool["key"] == "xmcl5").pop(
            "c2_excluded_reason", None)
        for label, source_value, compact_value in (
                ("relative-order", source, shuffled),
                ("unknown-key", source, unknown),
                ("missing-exclusion", unmarked, compact)):
            with self.subTest(label=label):
                with self.assertRaisesRegex(ValueError, "ordered source-pool subset"):
                    validate_pool_subset(source_value, compact_value)

    def test_ordered_subset_accepts_smaller_catalog_and_checks_categories(self) -> None:
        source = {"pools": [
            {"key": "a"},
            {"key": "b", "c2_excluded_reason": "no match"},
            {"key": "c", "pool_type": "background"},
        ]}
        compact = {"ordinary": [{"key": "a"}], "background": [{"key": "c"}]}
        validate_pool_subset(source, compact)
        with self.assertRaisesRegex(ValueError, "ordered source-pool subset"):
            validate_pool_subset(source, {"ordinary": compact["ordinary"] + compact["background"],
                                          "background": []})

    def test_verified_suite_main_item_is_suite_member(self) -> None:
        for pool in SOURCE_CATALOG["pools"]:
            members = pool.get("suite_fashion_ids") or []
            if members and pool.get("mapping_confidence") == "verified":
                self.assertTrue(set(pool.get("main_fashion_ids") or []) <= set(members), pool["key"])

    def test_optional_timehall_section_is_hashed_kept_and_removable(self) -> None:
        import gen_release

        config = json.loads((ROOT / "app/src/main/assets/yka/YKAConfigBuiltin.json").read_text(encoding="utf-8"))
        released = config["content_sha256"]
        self.assertEqual(released, gen_release.section_hashes(config))

        payload = ROOT / "tools/content_update/timehall_catalog.json"
        gen_release.apply_timehall(config, payload, False)
        gen_release.apply_timehall(config, None, False)
        self.assertEqual({**released, "timehall_catalog": hashlib.sha256(payload.read_bytes()).hexdigest().upper()},
                         gen_release.section_hashes(config))

        gen_release.apply_timehall(config, None, True)
        self.assertEqual(released, gen_release.section_hashes(config))

    def test_synthetic_catalog_5x3_max_n6_roundtrip(self) -> None:
        source_pools = [pool for pool in CATALOG["ordinary"] if pool["n"] >= 6][:5]
        self.assertEqual(5, len(source_pools))
        synthetic = json.loads(json.dumps(CATALOG, ensure_ascii=False))
        ordinary = []
        for index, source in enumerate(source_pools, start=1):
            pool = json.loads(json.dumps(source, ensure_ascii=False))
            pool["key"] = f"synthetic{index}"
            pool["name"] = f"synthetic-{index}"
            pool["n"] = 6
            pool["slots"] = pool["slots"][:6]
            pool["center_integer_pairs"] = pool["center_integer_pairs"][:6]
            ordinary.append(pool)
        synthetic["catalog_id"] = 7
        synthetic["ordinary"] = ordinary
        synthetic["background"] = synthetic["background"][:3]
        synthetic["params"]["max_n"] = 6
        synthetic.pop("priors", None)
        synthetic["content_sha256"] = ""
        synthetic["content_sha256"] = hashlib.sha256(codec._ordered_bytes(synthetic)).hexdigest()
        catalog = codec.load_catalog(synthetic)
        self.assertEqual(5, len(catalog["ordinary"]))
        self.assertEqual(3, len(catalog["background"]))
        self.assertEqual(6, catalog["params"]["max_n"])

        selections = [[], [0, 2, 5], list(range(6)), [], [1, 4]]
        draws = [0, 17, 42, 0, 99]
        statuses = [0, 1, 2, 3, 4]
        rows: list[list[object]] = []
        for index, (pool, selected) in enumerate(zip(catalog["ordinary"], selections)):
            row: list[object] = [pool["key"], draws[index], statuses[index]]
            if selected:
                points = codec._slot_points(pool, catalog["default_width"], catalog["scale"])
                row.extend(["", [value for slot in selected for value in points[slot]]])
            rows.append(row)
        rows.extend([[pool["key"], int(index == 1)]
                     for index, pool in enumerate(catalog["background"])])
        canonical = json.dumps(rows, ensure_ascii=False, separators=(",", ":"))
        wire = codec.encode(canonical, catalog)
        self.assertEqual(canonical, codec.decode(wire, catalog))
        self.assertEqual(wire, codec.encode(canonical, catalog))


if __name__ == "__main__":
    unittest.main()
