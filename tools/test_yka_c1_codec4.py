from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import random
import sys
import unittest
import zlib


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import yka_c1_codec4 as codec  # noqa: E402


CATALOG_PATH = ROOT / "app" / "src" / "main" / "assets" / "yka" / "YKACompactCatalog.json"


def _rows(catalog: dict, draws: dict[int, int] | None = None,
          backgrounds: list[int] | None = None, statuses: list[int] | None = None,
          subsets: dict[int, list[int]] | None = None) -> list:
    draws = draws or {}
    subsets = subsets or {}
    statuses = statuses or [index % catalog["status_count"] for index in range(len(catalog["ordinary"]))]
    rows = []
    for index, pool in enumerate(catalog["ordinary"]):
        row = [pool["key"], draws.get(index, 0), statuses[index]]
        selected = subsets.get(index, [])
        if selected:
            points = codec._slot_points(pool, catalog["default_width"], catalog["scale"])
            row.extend(("", [coordinate for slot in selected for coordinate in points[slot]]))
        rows.append(row)
    if backgrounds is not None:
        rows.extend([[pool["key"], value]
                     for pool, value in zip(catalog["background"], backgrounds)])
    return rows


def _wire_with_crc(raw: bytes) -> bytes:
    crc = zlib.crc32(codec.HEADER_DOMAIN + raw[:5] + raw[9:]) & 0xffffffff
    return raw[:5] + crc.to_bytes(4, "big") + raw[9:]


class Codec4Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.catalog = codec.load_catalog(CATALOG_PATH)

    def round_trip(self, rows: list) -> tuple[bytes, list[dict]]:
        code = json.dumps(rows, ensure_ascii=False, separators=(",", ":"))
        wire, ledger = codec.encode_with_ledger(code, self.catalog)
        self.assertEqual(4, wire[4])
        self.assertEqual(code, codec.decode(wire, self.catalog))
        return wire, ledger

    def test_d0_and_d1_t1(self) -> None:
        _, empty_ledger = self.round_trip(_rows(self.catalog))
        self.assertIn("draw_present", [item["name"] for item in empty_ledger])
        _, one_ledger = self.round_trip(_rows(self.catalog, {0: 7}))
        names = [item["name"] for item in one_ledger]
        self.assertIn("draw_zero_pattern_context_3_3", names)
        self.assertIn("draw_anchor_selector", names)
        self.assertIn("draw_anchor_direct", names)
        self.assertIn("draw_alphabet_size", names)

    def test_pair_states_singleton_and_overrides(self) -> None:
        # Pairs 0..3 cover 00/01/10/11; pair 4 is equal and pair 5 overrides.
        draws = {3: 3, 4: 4, 6: 5, 7: 6, 8: 8, 9: 8, 10: 9, 11: 10,
                 len(self.catalog["ordinary"]) - 1: 11}
        _, ledger = self.round_trip(_rows(self.catalog, draws))
        names = [item["name"] for item in ledger]
        self.assertIn("draw_override_count", names)
        self.assertIn("draw_override_symbols", names)

    def test_override_only_value_is_in_alphabet(self) -> None:
        _, ledger = self.round_trip(_rows(self.catalog, {0: 17, 1: 23}))
        self.assertIn("draw_override_symbols", [item["name"] for item in ledger])

    def test_empty_buckets_and_countercorrelated_draws(self) -> None:
        # All n>0 pools are NONE while their draws are non-zero: buckets only
        # condition code length and cannot imply a draw value.
        statuses = [0] * len(self.catalog["ordinary"])
        draws = {index: index + 1 for index, pool in enumerate(self.catalog["ordinary"])
                 if pool["n"]}
        _, ledger = self.round_trip(_rows(self.catalog, draws, statuses=statuses))
        names = [item["name"] for item in ledger]
        self.assertIn("slot_mode_status_0", names)
        self.assertNotIn("slot_mode_status_1", names)
        self.assertIn("draw_zero_pattern_context_0_0", names)

    def test_draw_context_buckets_are_lexicographic(self) -> None:
        subsets = {
            index: list(range(pool["n"]))
            for index, pool in enumerate(self.catalog["ordinary"])
            if pool["n"] and index % 3 == 1
        }
        _, ledger = self.round_trip(_rows(
            self.catalog,
            {index: index + 1 for index in range(24)},
            subsets=subsets))
        contexts = [
            item["name"] for item in ledger
            if str(item["name"]).startswith("draw_zero_pattern_context_")
        ]
        self.assertEqual(sorted(contexts), contexts)

    def test_override_boundaries_zero_one_and_all_eligible(self) -> None:
        # First six ordinal pairs are all 11.  The override table must accept
        # its empty, singleton, and full-combination boundaries.
        pairs = 6
        equal = {index: 9 for index in range(pairs * 2)}
        one = dict(equal)
        one[1] = 10
        all_overridden = {index: index + 1 for index in range(pairs * 2)}
        for draws in (equal, one, all_overridden):
            _, ledger = self.round_trip(_rows(self.catalog, draws))
            self.assertIn("draw_override_rank", [item["name"] for item in ledger])

    def test_alphabet_selector_tie_selects_bounded(self) -> None:
        _, ledger = self.round_trip(_rows(self.catalog, {0: 1}))
        selector = next(item for item in ledger if item["name"] == "draw_alphabet_selector")
        self.assertEqual(1, selector["bits"])
        self.assertIn("draw_alphabet_combination", [item["name"] for item in ledger])

    def test_alphabet_t_one_and_t_maximum_known_bound(self) -> None:
        self.round_trip(_rows(self.catalog, {0: 99}))
        # Every non-zero value is distinct, so t equals the known non-zero bound.
        draws = {index: index + 1 for index in range(len(self.catalog["ordinary"]))}
        self.round_trip(_rows(self.catalog, draws))

    def test_mixed_subset_selector_prefers_compact(self) -> None:
        # Given k, C(n,k) < 2**n for every proper subset, so the compact form
        # is never longer. Exercise every real catalog n/k/rank nevertheless.
        for n in {pool["n"] for pool in self.catalog["ordinary"] if pool["n"] > 1}:
            for k in range(1, n):
                for rank in range(codec.comb(n, k)):
                    self.assertTrue(codec._mixed_subset_uses_compact(n, k, rank))

    def test_ranked_status_and_anchor_selectors(self) -> None:
        statuses = [0] * len(self.catalog["ordinary"])
        statuses[-1] = 1
        draws = {index: 1 for index in range(20)}
        draws[18] = draws[19] = 2
        _, ledger = self.round_trip(_rows(self.catalog, draws, statuses=statuses))
        names = [item["name"] for item in ledger]
        self.assertIn("status_positive_histogram", names)
        self.assertIn("status_multiset", names)
        self.assertIn("draw_anchor_histogram", names)
        self.assertIn("draw_anchor_multiset", names)

    def test_public_synthetic_vector_length(self) -> None:
        # Deterministic public data only; this covers all slot modes, draw
        # contexts, overrides, and a MIXED background without any capture.
        subsets: dict[int, list[int]] = {}
        for index, pool in enumerate(self.catalog["ordinary"]):
            if pool["n"]:
                if index % 3 == 1:
                    subsets[index] = list(range(pool["n"]))
                elif index % 3 == 2:
                    subsets[index] = list(range(0, pool["n"], 2))
        draws = {index: index % 17 + 1 for index in range(len(self.catalog["ordinary"]))
                 if index % 4 in (1, 2, 3)}
        for index in range(0, len(self.catalog["ordinary"]) - 1, 8):
            draws[index] = 7
            draws[index + 1] = 11
        background = [index % 2 for index in range(len(self.catalog["background"]))]
        code = json.dumps(_rows(self.catalog, draws, background, subsets=subsets),
                          ensure_ascii=False, separators=(",", ":"))
        wire, ledger = codec.encode_with_ledger(code, self.catalog)
        self.assertEqual("9b93f735d943b3050700d83ed16a140c1cfb688bffe215cf58a5afc9ed1e3ef4",
                         hashlib.sha256(code.encode()).hexdigest())
        self.assertEqual(323, len(wire))
        self.assertEqual(2512, sum(item["bits"] for item in ledger))
        self.assertEqual("cb71d92a75dfa9ebf4518cde0927d18685c8563447b6f88066f17e1e33693b9c",
                         hashlib.sha256(wire).hexdigest())

    def test_max_safe_draw_cross_language_vector(self) -> None:
        code = json.dumps(_rows(self.catalog, {0: codec.MAX_SAFE_INTEGER}),
                          ensure_ascii=False, separators=(",", ":"))
        wire, ledger = codec.encode_with_ledger(code, self.catalog)
        self.assertEqual("a84dfc85abaf397591e62ddfa75c8e312424a0cd8c3b182fb35dafde5764952a",
                         hashlib.sha256(code.encode()).hexdigest())
        self.assertEqual(128, len(wire))
        self.assertEqual(952, sum(item["bits"] for item in ledger))
        self.assertEqual("74d3f700fa331e10ac5fd31b49cb26485ea55f0663785b8e723d3c201646aaa1",
                         hashlib.sha256(wire).hexdigest())
        self.assertEqual(code, codec.decode(wire, self.catalog))

    def test_background_four_states_and_raw_sparse_selection(self) -> None:
        count = len(self.catalog["background"])
        for values in (None, [0] * count, [1] * count, [1] + [0] * (count - 1)):
            self.round_trip(_rows(self.catalog, backgrounds=values))
        _, raw_ledger = self.round_trip(_rows(self.catalog, backgrounds=[index % 2 for index in range(count)]))
        _, sparse_ledger = self.round_trip(_rows(self.catalog, backgrounds=[1] + [0] * (count - 1)))
        self.assertIn("background_mixed_raw", [item["name"] for item in raw_ledger])
        self.assertIn("background_mixed_sparse", [item["name"] for item in sparse_ledger])

    def test_rejects_illegal_rank_padding_and_crc(self) -> None:
        code = json.dumps(_rows(self.catalog, {0: 1}), ensure_ascii=False, separators=(",", ":"))
        wire, ledger = codec.encode_with_ledger(code, self.catalog)
        field = next(item for item in ledger if item["name"] == "draw_alphabet_size")
        altered = bytearray(wire)
        offset = 9 * 8 + field["start_bit"]
        altered[offset // 8] ^= 1 << (7 - offset % 8)  # t=1 -> t=2 while max=1.
        with self.assertRaises(codec.CodecError):
            codec.decode(_wire_with_crc(bytes(altered)), self.catalog)
        padded = bytearray(wire)
        padded[-1] |= 1
        with self.assertRaises(codec.CodecError):
            codec.decode(_wire_with_crc(bytes(padded)), self.catalog)
        broken = bytearray(wire)
        broken[5] ^= 1
        with self.assertRaisesRegex(codec.CodecError, "CRC"):
            codec.decode(bytes(broken), self.catalog)

    def test_helpers_reject_out_of_range_combination_rank(self) -> None:
        with self.assertRaises(codec.CodecError):
            codec._unrank_combination(4, 2, 6)
        with self.assertRaises(codec.CodecError):
            codec._unrank_histogram(3, 3, 10)
        with self.assertRaises(codec.CodecError):
            codec._unrank_sequence([1, 1], 2)

    def test_randomized_property_round_trips(self) -> None:
        rng = random.Random(0xC104)
        count = len(self.catalog["ordinary"])
        for _ in range(40):
            statuses = [rng.randrange(self.catalog["status_count"]) for _ in range(count)]
            draws = {index: rng.randrange(1, 80) for index in range(count) if rng.randrange(3) == 0}
            subsets: dict[int, list[int]] = {}
            for index, pool in enumerate(self.catalog["ordinary"]):
                if pool["n"] and rng.randrange(3) == 0:
                    k = rng.randrange(pool["n"] + 1)
                    subsets[index] = sorted(rng.sample(range(pool["n"]), k))
            background = [rng.randrange(2) for _ in self.catalog["background"]]
            self.round_trip(_rows(self.catalog, draws, background, statuses, subsets))


if __name__ == "__main__":
    unittest.main()
