"""Write deterministic, valid C2 round-trip cases for the SDK and Java codec."""
from __future__ import annotations

import argparse
import base64
import json
from pathlib import Path
import random
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "reference"))
sys.path.insert(0, str(ROOT / "tests"))

import c2_random
import yka_c2 as c2
import yka_c2_codec as format1


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--count", type=int, default=1500, help="random valid cases")
    parser.add_argument("--seed", type=int, default=7)
    parser.add_argument("--limits", action="store_true", help="add catalogs at format 2 limits")
    args = parser.parse_args()
    if args.count < 0:
        parser.error("--count must be non-negative")
    rng = random.Random(args.seed)
    frozen = json.loads((ROOT / "data/vectors/c2_f2_vectors.json").read_text(encoding="utf-8"))
    catalogs = [
        json.loads((ROOT / "data" / name).read_text(encoding="utf-8"))
        for name in ["YKACompactCatalog.json",
                     *(f"YKACompactCatalog{number}.json" for number in range(2, 8))]
    ] + c2_random.synthetic_catalogs(format1, rng)
    by_id = {catalog["catalog_id"]: catalog for catalog in catalogs}
    cases = []

    def add(catalog, text, width):
        wires = [c2.encode(text, catalog, format_version=version, target_width=width)
                 for version in c2.FORMAT_VERSIONS]
        if any(c2.decode(wire, catalog) != text for wire in wires):
            raise RuntimeError("reference round trip changed the canonical rows")
        cases.append({"catalog_id": catalog["catalog_id"], "width": width, "text": text,
                      "f1": base64.b64encode(wires[0]).decode("ascii"),
                      "f2": base64.b64encode(wires[1]).decode("ascii")})

    for sample in frozen["samples"]:
        catalog = by_id[sample["catalog_id"]]
        text = (ROOT / "data" / sample["canonical_json_file"]).read_text(encoding="utf-8")
        add(catalog, text, catalog["default_width"])
    for index in range(args.count):
        catalog = catalogs[index % len(catalogs)]
        width = catalog["default_width"] if rng.random() < 0.7 else rng.randrange(120, 1201)
        add(catalog, c2_random.random_rows(format1, rng, catalog, width), width)
    if args.limits:
        limits = c2_random.limit_catalogs(format1, rng)
        for catalog in limits:
            by_id[catalog["catalog_id"]] = catalog
            width = catalog["default_width"]
            for _ in range(3):
                add(catalog, c2_random.random_rows(format1, rng, catalog, width), width)
        add(limits[0], c2_random.distinct_draw_rows(format1, limits[0]), limits[0]["default_width"])

    document = {"catalogs": by_id, "cases": cases, "mutants": []}
    args.output.write_text(json.dumps(document, ensure_ascii=False), encoding="utf-8")
    print(f"cases {len(cases)}")


if __name__ == "__main__":
    main()
