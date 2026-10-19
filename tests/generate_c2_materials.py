"""Generate the C2 catalog, unsigned materials, vectors, and sample records."""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
from pathlib import Path
import sys


def compact(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def canonical(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def transform_catalog(path: Path) -> dict[str, object]:
    catalog = json.loads(path.read_text(encoding="utf-8"))
    catalog.pop("status_schema", None)
    catalog.pop("coordinate_sha256", None)
    catalog["schema_version"] = 2
    catalog["catalog_id"] = 1
    params = catalog["params"]
    catalog["params"] = {
        key: params[key]
        for key in ("anchor_k_buckets", "max_n", "alphabet_max_bound")
    }
    catalog["priors"] = {}
    ordered = {
        key: catalog[key]
        for key in (
            "schema_version",
            "catalog_id",
            "scale",
            "default_width",
            "status_count",
            "coordinate_rule_version",
            "ordinary",
            "background",
            "params",
            "priors",
        )
    }
    ordered["content_sha256"] = ""
    ordered["content_sha256"] = hashlib.sha256(compact(ordered)).hexdigest()
    return ordered


def golden_vectors(reference: Path) -> list[dict[str, str]]:
    sys.path.insert(0, str(reference))
    from yka_c2_rc import AdaptiveModel, RangeEncoder, encode_uniform
    import yka_c2_codec as codec

    def adaptive(prior: list[int], sequence: list[int]) -> str:
        coder = RangeEncoder()
        model = AdaptiveModel(prior)
        for symbol in sequence:
            model.encode_sym(coder, symbol)
        return coder.finish().hex()

    def subset(n: int, selected: list[int], weights: list[int] | None = None) -> str:
        coder = RangeEncoder()
        codec._encode_subset(coder, n, selected, weights)
        return coder.finish().hex()

    result = []
    coder = RangeEncoder()
    for symbol in [0, 1, 1, 0, 1, 0, 0, 1]:
        encode_uniform(coder, symbol, 2)
    result.append({"id": "V1", "hex": coder.finish().hex()})
    coder = RangeEncoder()
    frequencies = [1, 1, 14]
    for symbol in [2, 2, 0, 2, 1, 2]:
        coder.encode(sum(frequencies[:symbol]), frequencies[symbol], sum(frequencies))
    result.append({"id": "V2", "hex": coder.finish().hex()})
    result.extend([
        {"id": "V3", "hex": adaptive([8] * 4, [0, 0, 1, 0, 2, 1, 0, 3])},
        {"id": "V4", "hex": subset(6, [1, 4])},
        {"id": "V5", "hex": adaptive([16] * 33, [7, 7, 0, 32, 7, 15])},
        {"id": "V6", "hex": subset(6, [1, 4], [7, 1, 1, 9, 1, 3])},
        {"id": "V7", "hex": subset(9, [0, 3, 8], [1] * 9)},
    ])
    coder = RangeEncoder()
    for cum, freq in [(0, 1), (65535, 1), (30000, 5000)]:
        coder.encode(cum, freq, 65536)
    result.append({"id": "V8", "hex": coder.finish().hex()})
    result.extend([
        {"id": "V9", "hex": adaptive([1, 1, 1], [1, 0, 0, 0, 0, 0, 0, 0, 0, 2])},
        {"id": "V10", "hex": adaptive([11, 11], [0] * 2050)},
    ])
    for identifier, alphabet, sequence in [
        ("V11", 4, [(0, 2), (1, 0), (0, 2), (1, 3), (0, 1)]),
        ("V12", 3, [(0, 1), (0, 1), (0, 0), (0, 2)]),
    ]:
        coder = RangeEncoder()
        model = codec._ValueModel(alphabet)
        for index, (context, symbol) in enumerate(sequence):
            model.encode_value(coder, context, symbol, len(sequence) - index, [16, 16], [16] * alphabet)
        result.append({"id": identifier, "hex": coder.finish().hex()})
    coder = RangeEncoder()
    for value in [1, 473, 65536]:
        codec._write_gamma(coder, value)
    result.append({"id": "V13", "hex": coder.finish().hex()})
    return result


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    out = args.out.resolve()
    reference = out / "reference"
    sys.path.insert(0, str(reference))
    import yka_c2_codec as codec
    import yka_c2_dictionary as dictionary

    catalog = transform_catalog(args.repo / "data/YKACompactCatalog.json")
    (out / "data/YKACompactCatalog.json").write_bytes(compact(catalog))
    frozen_vectors = json.loads(
        (args.repo / "data/vectors/c2_vectors.json").read_text(encoding="utf-8")
    )
    expected_samples = {
        sample["id"]: base64.b64decode(sample["wire_base64"])
        for sample in frozen_vectors["samples"]
    }
    samples: list[dict[str, object]] = []
    for label in ("S1", "S2", "S3", "S4", "S5"):
        source_path = args.repo / "data/vectors" / f"{label}.canonical.json"
        text = source_path.read_text(encoding="utf-8")
        rows = json.loads(text)
        if compact(rows).decode("utf-8") != text:
            raise ValueError(f"{label} is not canonical JSON")
        wire, trace = codec.encode_with_trace(rows, catalog)
        expected = expected_samples[label]
        if wire != expected:
            raise ValueError(f"{label} differs from the frozen C2 wire")
        if json.loads(codec.decode(wire, catalog)) != rows:
            raise ValueError(f"{label} does not round-trip")
        canonical_path = out / "data/vectors" / f"{label}.canonical.json"
        canonical_path.write_bytes(text.encode("utf-8"))
        samples.append({
            "id": label,
            "canonical_json_file": f"vectors/{label}.canonical.json",
            "canonical_json_bytes": len(text.encode("utf-8")),
            "wire_bytes": len(wire),
            "wire_base64": base64.b64encode(wire).decode("ascii"),
            "alphabet_path": trace["alphabet_path"],
            "background_state": trace["background_state"],
        })
    vectors = {"format_version": 1, "catalog_id": 1, "golden": golden_vectors(reference), "samples": samples}
    (out / "data/vectors/c2_vectors.json").write_bytes(compact(vectors))

    latest = json.loads((args.repo / "config/latest.json").read_text(encoding="utf-8"))
    latest.pop("signature", None)
    latest["schema_version"] = 2
    latest["compact_catalog"] = catalog
    latest["compact_registry"] = {
        "schema_version": 2,
        "catalogs": {"1": catalog["content_sha256"]},
    }
    for profile in latest["compatibility_profiles"]["profiles"]:
        profile["catalog_bundle_id"] = "1"
    latest["content_sha256"] = {
        section: hashlib.sha256(
            dictionary.canonical_bytes(latest[section])
        ).hexdigest().upper()
        for section in (
            "compatibility_profiles",
            "compact_catalog",
            "compact_registry",
            "pool_catalog",
        )
    }
    (out / "data/unsigned/config.payload.json").write_bytes(compact(latest))
    (out / "data/unsigned/config.signing-input.bin").write_bytes(dictionary.canonical_bytes(latest))

    current_dictionary = json.loads(
        (args.repo / "data/YKAC1Dictionary.json").read_text(encoding="utf-8")
    )
    unsigned_dictionary = dictionary.build_unsigned_dictionary(
        catalog,
        dictionary_id=current_dictionary["dictionary_id"],
        issued_at=current_dictionary["issued_at"],
    )
    (out / "data/YKAC1Dictionary.json").write_bytes(compact(unsigned_dictionary))
    (out / "data/unsigned/dictionary.payload.json").write_bytes(compact(unsigned_dictionary))
    (out / "data/unsigned/dictionary.signing-input.bin").write_bytes(dictionary.canonical_signature_input(unsigned_dictionary))
    readme = (
        "config.signing-input.bin = canonical_json(config.payload.json)\n"
        "dictionary.signing-input.bin = ASCII(\"YKA-C1-DICTIONARY-V1\") || 0x00 || canonical_json(unsigned dictionary root)\n"
    )
    (out / "data/unsigned/README.txt").write_text(readme, encoding="utf-8", newline="\n")
    print(json.dumps({"samples": samples, "vectors": vectors["golden"]}, ensure_ascii=False, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
