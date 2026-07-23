"""Generate and verify deterministic YKA wire conformance vectors.

The desktop Python implementation is the oracle for the first mobile parser
port.  Each vector carries the exact canonical raw JSON plus J1/T1/T2/C1
representations, so Rust/TypeScript implementations can compare bytes and
text without depending on the desktop checkout at test time.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import sys
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
BLUEPRINT = ROOT.parent / "YKA-Ver1.0-Preview"
CODEC_PATH = BLUEPRINT / "YKACompactCodec.py"
CATALOG_PATH = BLUEPRINT / "DatAnDict" / "YKACompactCatalog.json"
REGISTRY_PATH = BLUEPRINT / "DatAnDict" / "YKACompactRegistry.json"
OUTPUT_PATH = ROOT / "conformance" / "vectors" / "golden_vectors.json"
WIDTHS = (120, 261, 1200)
CODECS = (0, 1, 2, 3)


def _load_codec() -> Any:
    spec = importlib.util.spec_from_file_location("yka_compact_codec", CODEC_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"无法加载桌面 codec: {CODEC_PATH}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _canonical_rows(codec: Any, catalog: dict[str, Any], codec_id: int) -> str:
    """Return rows whose inferred codec is exactly ``codec_id``."""
    rows: list[list[Any]] = []
    for index, pool in enumerate(catalog["ordinary"]):
        draw_count = 3 if codec_id in {2, 3} and index == 0 else 0
        rows.append([pool["key"], draw_count, index % int(catalog["status_count"])])
    if codec_id in {1, 3}:
        rows.extend(
            [pool["key"], int(index % 2 == 0)]
            for index, pool in enumerate(catalog["background"])
        )
    return codec.canonical_json(rows)


def _sha256(value: str | bytes) -> str:
    data = value.encode("utf-8") if isinstance(value, str) else value
    return hashlib.sha256(data).hexdigest()


def _make_vector(codec: Any, catalog: dict[str, Any], width: int, codec_id: int) -> dict[str, Any]:
    raw = _canonical_rows(codec, catalog, codec_id)
    j1 = codec.encode_j1(raw)
    wire = codec.encode(raw, catalog, target_width=width)
    t1 = codec.encode_base64(wire)
    t2 = codec.encode_base4096(wire)
    actual_codec = codec.wire_codec_id(wire)
    if actual_codec != codec_id:
        raise AssertionError(f"codec 推导错误: expected={codec_id}, actual={actual_codec}")
    if codec.decode_j1(j1) != raw:
        raise AssertionError("J1 自解码失败")
    if codec.decode(wire, catalog) != raw:
        raise AssertionError("C1 wire 自解码失败")
    if codec.decode_base64(t1) != wire or codec.decode_base4096(t2) != wire:
        raise AssertionError("T1/T2 自解码失败")
    return {
        "id": f"w{width}-codec{codec_id}",
        "catalog_id": str(catalog["catalog_id"]),
        "catalog_content_hash": str(catalog.get("content_sha256", "")),
        "target_width": width,
        "codec_id": codec_id,
        "raw_json": raw,
        "j1": j1,
        "t1_base64": t1,
        "t2_base4096": t2,
        "c1_wire_hex": wire.hex().upper(),
        "sha256": {
            "raw_json": _sha256(raw),
            "j1": _sha256(j1),
            "t1_base64": _sha256(t1),
            "t2_base4096": _sha256(t2),
            "c1_wire": _sha256(wire),
        },
    }


def _verify_vector(codec: Any, catalog: dict[str, Any], vector: dict[str, Any]) -> None:
    raw = str(vector["raw_json"])
    wire = bytes.fromhex(str(vector["c1_wire_hex"]))
    if str(vector["catalog_id"]) != str(catalog["catalog_id"]):
        raise AssertionError(f"{vector['id']}: catalog_id 不一致")
    if str(vector["catalog_content_hash"]) != str(catalog["content_sha256"]):
        raise AssertionError(f"{vector['id']}: catalog content hash 不一致")
    if codec.wire_codec_id(wire) != int(vector["codec_id"]):
        raise AssertionError(f"{vector['id']}: codec_id 不一致")
    if codec.decode_j1(str(vector["j1"])) != raw:
        raise AssertionError(f"{vector['id']}: J1 解码不一致")
    if codec.decode(wire, catalog) != raw:
        raise AssertionError(f"{vector['id']}: C1 解码不一致")
    if codec.decode_base64(str(vector["t1_base64"])) != wire:
        raise AssertionError(f"{vector['id']}: T1 解码不一致")
    if codec.decode_base4096(str(vector["t2_base4096"])) != wire:
        raise AssertionError(f"{vector['id']}: T2 解码不一致")
    expected = vector["sha256"]
    actual = {
        "raw_json": _sha256(raw),
        "j1": _sha256(str(vector["j1"])),
        "t1_base64": _sha256(str(vector["t1_base64"])),
        "t2_base4096": _sha256(str(vector["t2_base4096"])),
        "c1_wire": _sha256(wire),
    }
    if expected != actual:
        raise AssertionError(f"{vector['id']}: sha256 不一致")


def generate() -> dict[str, Any]:
    codec = _load_codec()
    catalog = codec.load_catalog(CATALOG_PATH, REGISTRY_PATH)
    vectors = [
        _make_vector(codec, catalog, width, codec_id)
        for width in WIDTHS
        for codec_id in CODECS
    ]
    document = {
        "schema_version": 1,
        "oracle": "YKA-Ver1.0-Preview/YKACompactCodec.py",
        "catalog_id": str(catalog["catalog_id"]),
        "catalog_content_hash": str(catalog.get("content_sha256", "")),
        "widths": list(WIDTHS),
        "codec_ids": list(CODECS),
        "vectors": vectors,
    }
    for vector in vectors:
        _verify_vector(codec, catalog, vector)
    return document


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=OUTPUT_PATH)
    parser.add_argument("--check", action="store_true", help="仅验证已有向量")
    args = parser.parse_args()
    codec = _load_codec()
    catalog = codec.load_catalog(CATALOG_PATH, REGISTRY_PATH)
    if args.check:
        document = json.loads(args.output.read_text(encoding="utf-8"))
        vectors = document.get("vectors")
        if not isinstance(vectors, list) or len(vectors) != len(WIDTHS) * len(CODECS):
            raise SystemExit("黄金向量数量不是 12")
        for vector in vectors:
            _verify_vector(codec, catalog, vector)
        print(f"verified {len(vectors)} vectors: {args.output}")
        return 0
    document = generate()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(document, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    print(f"generated {len(document['vectors'])} vectors: {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
