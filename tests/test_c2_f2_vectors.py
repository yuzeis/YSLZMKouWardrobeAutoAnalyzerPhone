"""Format 2: frozen samples, accept/reject decisions, limits and round trips."""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
import random
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "reference"))
sys.path.insert(0, str(ROOT / "tests"))

import c2_random
import yka_c2 as c2
import yka_c2_codec as format1
import yka_c2_f2 as format2
from yka_c2_rc import RangeDecoder, RangeEncoder, decode_uniform, encode_uniform


CATALOGS = {
    1: json.loads((ROOT / "data/YKACompactCatalog.json").read_text(encoding="utf-8")),
    7: json.loads((ROOT / "data/YKACompactCatalog7.json").read_text(encoding="utf-8")),
}
VECTORS = json.loads((ROOT / "data/vectors/c2_f2_vectors.json").read_text(encoding="utf-8"))
FORMAT1 = json.loads((ROOT / "data/vectors/c2_vectors.json").read_text(encoding="utf-8"))


class C2Format2Tests(unittest.TestCase):
    def test_frozen_samples(self) -> None:
        for sample in VECTORS["samples"]:
            catalog = CATALOGS[sample["catalog_id"]]
            canonical = (ROOT / "data" / sample["canonical_json_file"]).read_text(encoding="utf-8")
            wire = base64.b64decode(sample["wire_base64"])
            self.assertEqual(len(wire), sample["wire_bytes"], sample["id"])
            self.assertEqual(c2.wire_header(wire), (2, sample["catalog_id"]), sample["id"])
            self.assertEqual(c2.decode(wire, catalog), canonical, sample["id"])
            self.assertEqual(c2.encode(canonical, catalog), wire, sample["id"])
            self.assertEqual(len(c2.encode(canonical, catalog, format_version=1)),
                             sample["format1_wire_bytes"], sample["id"])

    def test_format1_wires_still_decode(self) -> None:
        for sample in FORMAT1["samples"]:
            canonical = (ROOT / "data" / sample["canonical_json_file"]).read_text(encoding="utf-8")
            wire = base64.b64decode(sample["wire_base64"])
            self.assertEqual(c2.wire_header(wire), (1, 1))
            self.assertEqual(c2.decode(wire, CATALOGS[1]), canonical, sample["id"])
            self.assertEqual(c2.encode(canonical, CATALOGS[1], format_version=1), wire, sample["id"])

    def test_decisions(self) -> None:
        accepted = 0
        for item in VECTORS["decisions"]:
            wire = base64.b64decode(item["wire_base64"])
            try:
                text = c2.decode(wire, CATALOGS[item["catalog_id"]])
            except c2.CodecError:
                digest = None
            else:
                digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
                accepted += 1
            self.assertEqual(digest, item["canonical_sha256"], item["name"])
        self.assertGreater(accepted, 0)

    def test_trimmed_flush(self) -> None:
        self.assertEqual(RangeEncoder().finish_trimmed(), b"")
        for seed in range(300):
            rng = random.Random(seed)
            symbols = [(rng.randrange(total), total)
                       for total in (rng.choice([2, 3, 7, 300, 65536]) for _ in range(rng.randrange(1, 40)))]
            long, short = RangeEncoder(), RangeEncoder()
            for value, total in symbols:
                encode_uniform(long, value, total)
                encode_uniform(short, value, total)
            full, trimmed = long.finish(), short.finish_trimmed()
            self.assertLessEqual(len(trimmed), len(full) - 2, seed)
            self.assertTrue(len(trimmed) == len(full) - 4 or trimmed[-1] != 0, seed)
            decoder = RangeDecoder(trimmed)
            self.assertEqual([(decode_uniform(decoder, total), total) for _, total in symbols],
                             symbols, seed)

    def test_priors_are_fixed(self) -> None:
        self.assertEqual([format2.draw_bucket(d) for d in (0, 1, 15, 16, 31, 32, 63, 64, 127, 128, 70000)],
                         [0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5])
        self.assertEqual(format2.k_prior(0, 5), [32, 16, 8, 4])
        self.assertEqual(format2.k_prior(50, 9), [8, 16, 32, 16, 8, 4, 2, 1])
        self.assertEqual(format2.k_prior(473, 4), [8, 16, 32])
        self.assertEqual(format2.k_prior(20, 14)[:8], [32, 16, 8, 4, 2, 1, 1, 1])
        self.assertEqual(format2.status_prior(4, format1.MODE_NA, 3, False), [2, 2, 2, 32])
        self.assertEqual(format2.status_prior(4, format1.MODE_NONE, 0, False), [64, 1, 1, 1])
        self.assertEqual(format2.status_prior(4, format1.MODE_MIXED, 0, False), [64, 1, 1, 1])
        self.assertEqual(format2.status_prior(4, format1.MODE_MIXED, 0, True), [4, 32, 1, 1])
        self.assertEqual(format2.status_prior(4, format1.MODE_ALL, 0, True), [2, 2, 32, 2])
        self.assertEqual(format2.status_prior(2, format1.MODE_ALL, 0, True), [2, 32])

    def test_random_round_trips(self) -> None:
        rng = random.Random(2)
        catalogs = list(CATALOGS.values()) + c2_random.synthetic_catalogs(format1, rng)
        for index in range(240):
            catalog = catalogs[index % len(catalogs)]
            width = catalog["default_width"] if rng.random() < 0.7 else rng.randrange(120, 1201)
            text = c2_random.random_rows(format1, rng, catalog, width)
            for version in c2.FORMAT_VERSIONS:
                wire = c2.encode(text, catalog, format_version=version, target_width=width)
                self.assertEqual(c2.wire_header(wire), (version, catalog["catalog_id"]), index)
                self.assertEqual(c2.decode(wire, catalog), text, (index, version))

    def test_catalog_limits(self) -> None:
        rng = random.Random(3)
        limits = c2_random.limit_catalogs(format1, rng)
        text = c2_random.distinct_draw_rows(format1, limits[0])
        self.assertEqual(c2.decode(c2.encode(text, limits[0]), limits[0]), text)
        for catalog in limits[1:]:
            text = c2_random.random_rows(format1, rng, catalog, catalog["default_width"])
            self.assertEqual(c2.decode(c2.encode(text, catalog), catalog), text)
        over = c2_random.make_catalog(format1, rng, 9, [0] * (format2.MAX_ORDINARY + 1), 2, 0, 2, 1)
        rows = json.dumps([[pool["key"], 0, 0] for pool in over["ordinary"]], separators=(",", ":"))
        with self.assertRaises(c2.CodecError):
            c2.encode(rows, over)
        self.assertEqual(c2.decode(c2.encode(rows, over, format_version=1), over), rows)

    def test_signed_dictionary_routes_both_formats(self) -> None:
        try:
            from yka_c2_dictionary import load_dictionary
        except ImportError:  # cryptography is not installed
            self.skipTest("cryptography is not installed")
        dictionary = load_dictionary(ROOT / "data/YKAC1Dictionary.json", ROOT / "data/YKAConfigTrust.json")
        text = (ROOT / "examples/catalog7.json").read_text(encoding="utf-8")
        for version in c2.FORMAT_VERSIONS:
            wire = c2.encode(text, dictionary.active_catalog, format_version=version)
            self.assertEqual(dictionary.catalog_for_wire(wire)["catalog_id"], 7)
            self.assertEqual(c2.decode(wire, dictionary.catalog_for_wire(wire)), text)


if __name__ == "__main__":
    unittest.main()
