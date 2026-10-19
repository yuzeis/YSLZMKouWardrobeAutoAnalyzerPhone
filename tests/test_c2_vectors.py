"""Only the C2-FREEZE section 8 checks."""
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

import yka_c2_codec as codec
from yka_c2_rc import (
    AdaptiveModel,
    BOT,
    RangeDecoder,
    RangeEncoder,
    decode_uniform,
    encode_uniform,
)


CATALOG = json.loads((ROOT / "data/YKACompactCatalog.json").read_text(encoding="utf-8"))
VECTORS = json.loads((ROOT / "data/vectors/c2_vectors.json").read_text(encoding="utf-8"))


class C2FreezeTests(unittest.TestCase):
    def test_golden_vectors(self) -> None:
        for item in VECTORS["golden"]:
            coder = RangeEncoder()
            identifier = item["id"]
            if identifier == "V1":
                expected = [0, 1, 1, 0, 1, 0, 0, 1]
                for symbol in expected:
                    encode_uniform(coder, symbol, 2)
            elif identifier == "V2":
                frequencies = [1, 1, 14]
                expected = [2, 2, 0, 2, 1, 2]
                for symbol in expected:
                    coder.encode(sum(frequencies[:symbol]), frequencies[symbol], 16)
            elif identifier == "V3":
                model = AdaptiveModel([8] * 4)
                expected = [0, 0, 1, 0, 2, 1, 0, 3]
                for symbol in expected:
                    model.encode_sym(coder, symbol)
            elif identifier == "V4":
                codec._encode_subset(coder, 6, [1, 4])
            elif identifier == "V5":
                model = AdaptiveModel([16] * 33)
                expected = [7, 7, 0, 32, 7, 15]
                for symbol in expected:
                    model.encode_sym(coder, symbol)
            elif identifier == "V6":
                codec._encode_subset(coder, 6, [1, 4], [7, 1, 1, 9, 1, 3])
            elif identifier == "V7":
                codec._encode_subset(coder, 9, [0, 3, 8], [1] * 9)
            elif identifier == "V8":
                for cum, freq in [(0, 1), (65535, 1), (30000, 5000)]:
                    coder.encode(cum, freq, 65536)
            elif identifier == "V9":
                model = AdaptiveModel([1, 1, 1])
                expected = [1, 0, 0, 0, 0, 0, 0, 0, 0, 2]
                for symbol in expected:
                    model.encode_sym(coder, symbol)
            elif identifier == "V10":
                model = AdaptiveModel([11, 11])
                for _ in range(2050):
                    model.encode_sym(coder, 0)
            elif identifier in ("V11", "V12"):
                alphabet = 4 if identifier == "V11" else 3
                sequence = (
                    [(0, 2), (1, 0), (0, 2), (1, 3), (0, 1)]
                    if identifier == "V11"
                    else [(0, 1), (0, 1), (0, 0), (0, 2)]
                )
                model = codec._ValueModel(alphabet)
                for index, (context, symbol) in enumerate(sequence):
                    model.encode_value(coder, context, symbol, len(sequence) - index, [16, 16], [16] * alphabet)
            elif identifier == "V13":
                for value in [1, 473, 65536]:
                    codec._write_gamma(coder, value)
            else:
                self.fail(f"unknown vector {identifier}")
            encoded = coder.finish()
            self.assertEqual(encoded.hex(), item["hex"], identifier)
            decoder = RangeDecoder(encoded)
            if identifier == "V1":
                self.assertEqual([decode_uniform(decoder, 2) for _ in expected], expected)
            elif identifier == "V2":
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
                self.assertEqual(decoded, expected)
            elif identifier == "V3":
                model = AdaptiveModel([8] * 4)
                self.assertEqual([model.decode_sym(decoder) for _ in expected], expected)
            elif identifier == "V4":
                self.assertEqual(codec._decode_subset(decoder, 6, 2), [1, 4])
            elif identifier == "V5":
                model = AdaptiveModel([16] * 33)
                self.assertEqual([model.decode_sym(decoder) for _ in expected], expected)
            elif identifier == "V6":
                self.assertEqual(
                    codec._decode_subset(decoder, 6, 2, [7, 1, 1, 9, 1, 3]),
                    [1, 4],
                )
            elif identifier == "V7":
                weighted = codec._decode_subset(decoder, 9, 3, [1] * 9)
                plain = codec._decode_subset(RangeDecoder(encoded), 9, 3)
                self.assertEqual(weighted, [0, 3, 8])
                self.assertEqual(plain, weighted)
            elif identifier == "V8":
                for cumulative, frequency in [(0, 1), (65535, 1), (30000, 5000)]:
                    value = decoder.get_freq(65536)
                    self.assertTrue(cumulative <= value < cumulative + frequency)
                    decoder.decode(cumulative, frequency)
            elif identifier == "V9":
                model = AdaptiveModel([1, 1, 1])
                self.assertEqual([model.decode_sym(decoder) for _ in expected], expected)
            elif identifier == "V10":
                model = AdaptiveModel([11, 11])
                self.assertEqual([model.decode_sym(decoder) for _ in range(2050)], [0] * 2050)
            elif identifier in ("V11", "V12"):
                model = codec._ValueModel(alphabet)
                decoded = []
                for index, (context, _) in enumerate(sequence):
                    decoded.append(
                        (context, model.decode_value(
                            decoder,
                            context,
                            len(sequence) - index,
                            [16, 16],
                            [16] * alphabet,
                        ))
                    )
                self.assertEqual(decoded, sequence)
            elif identifier == "V13":
                self.assertEqual([codec._read_gamma(decoder) for _ in range(3)], [1, 473, 65536])

    def test_five_frozen_samples(self) -> None:
        for sample in VECTORS["samples"]:
            canonical = (ROOT / "data" / sample["canonical_json_file"]).read_text(
                encoding="utf-8"
            )
            self.assertEqual(len(canonical.encode("utf-8")), sample["canonical_json_bytes"])
            wire = base64.b64decode(sample["wire_base64"])
            self.assertEqual(len(wire), sample["wire_bytes"], sample["id"])
            self.assertEqual(codec.decode(wire, CATALOG), canonical, sample["id"])
            self.assertEqual(codec.encode(canonical, CATALOG), wire, sample["id"])

    def test_mixed_background(self) -> None:
        rows = [[pool["key"], 0, 0] for pool in CATALOG["ordinary"]]
        for seed in range(40):
            random.seed(seed)
            k = 1 + seed % (len(CATALOG["background"]) - 1)
            selected = set(random.sample(range(len(CATALOG["background"])), k))
            backgrounds = [[pool["key"], int(index in selected)] for index, pool in enumerate(CATALOG["background"])]
            wire = codec.encode(rows + backgrounds, CATALOG)
            self.assertEqual(json.loads(codec.decode(wire, CATALOG)), rows + backgrounds)

    def test_weighted_subset(self) -> None:
        max_n = CATALOG["params"]["max_n"]
        for seed in range(500):
            random.seed(seed)
            n = random.randint(2, max_n)
            k = random.randint(1, n - 1)
            selected = sorted(random.sample(range(n), k))
            weights = [random.randint(1, 600) for _ in range(n)]
            encoder = RangeEncoder()
            codec._encode_subset(encoder, n, selected, weights)
            decoder = RangeDecoder(encoder.finish())
            self.assertEqual(codec._decode_subset(decoder, n, k, weights), selected, seed)

    def test_nonempty_priors_roundtrip(self) -> None:
        catalog = json.loads(json.dumps(CATALOG, ensure_ascii=False))
        catalog["priors"] = {
            "status": {pool["key"]: [3] * catalog["status_count"] for pool in catalog["ordinary"]},
            "slot_weight": {pool["key"]: [1] * pool["n"] for pool in catalog["ordinary"]},
            "override": [16, 16],
            "value": {
                str(bucket): {"flag": [16, 16], "sym": [16] * 128}
                for bucket in range(len(catalog["params"]["anchor_k_buckets"]) + 1)
            },
        }
        catalog["content_sha256"] = ""
        catalog["content_sha256"] = hashlib.sha256(codec._ordered_bytes(catalog)).hexdigest()
        for sample in VECTORS["samples"]:
            canonical = (ROOT / "data" / sample["canonical_json_file"]).read_text(
                encoding="utf-8"
            )
            wire = codec.encode(canonical, catalog)
            self.assertEqual(codec.decode(wire, catalog), canonical, sample["id"])

    def test_rc_boundary_points(self) -> None:
        # tot=65536, including frequency-one endpoints.
        coder = RangeEncoder()
        coder.encode(0, 1, 65536)
        coder.encode(65535, 1, 65536)
        coder.encode(30000, 5000, 65536)
        self.assertEqual(coder.finish().hex(), "0000fffe74bbd000")

        # A skewed adaptive table with frequency-one symbols.
        model = AdaptiveModel([1, 1, 1])
        coder = RangeEncoder()
        for symbol in [1, 0, 0, 0, 0, 0, 0, 0, 0, 2]:
            model.encode_sym(coder, symbol)
        self.assertEqual(coder.finish().hex(), "559d3708e600")

        # range < BOT while the leading byte is not settled must take the
        # frozen (-low) & (BOT - 1) correction branch.
        coder = RangeEncoder()
        coder.low = 0x00FFFF80
        coder.range = BOT - 1
        coder.normalize()
        self.assertEqual((coder.low, coder.range, coder.out.hex()),
                         (0xFF800000, 0x00800000, "00ff"))

        # The strict >65536 rule halves after sample 2048, not at 2047.
        model = AdaptiveModel([11, 11])
        coder = RangeEncoder()
        for _ in range(2047):
            model.encode_sym(coder, 0)
        self.assertEqual(model.n, [2047, 0])
        model.encode_sym(coder, 0)
        self.assertEqual(model.n, [1024, 0])
        for _ in range(2):
            model.encode_sym(coder, 0)
        self.assertEqual(coder.finish().hex(), "00000000")


if __name__ == "__main__":
    unittest.main()
