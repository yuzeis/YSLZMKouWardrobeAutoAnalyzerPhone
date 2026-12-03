"""Build the compact, inflate-only dictionary module for the mini-program SDK.

The input remains the checked-in signed C2 dictionary.  Every catalog is
validated by the existing Python oracle first, then rewritten into one pack:
shared ``pool_table`` and ``bg_table`` entries plus catalog-local references.
The resulting module contains one JSON.stringify-compatible compact document,
gzip-compressed and Base64-encoded as a single CommonJS string.

The SDK uses the inflate-only browser build from ``pako``.  The exact vendor
source and the release-time size check are recorded here:

    npm:pako@3.0.1
    https://registry.npmjs.org/pako/-/pako-3.0.1.tgz
    package/dist/browser/pako_inflate.umd.min.js
    https://unpkg.com/pako@3.0.1/dist/browser/pako_inflate.umd.min.js
    expected byte length with LF line endings: 32233

No whole-file checksum is generated or printed by this tool.
"""
from __future__ import annotations

import argparse
import base64
from copy import deepcopy
import gzip
import hashlib
import io
import json
from pathlib import Path
import sys
from typing import Any


PACK_FORMAT = "YKA-C2-MP-PACK"
PACK_SCHEMA_VERSION = 1
PAKO_PACKAGE = "pako@3.0.1"
PAKO_TARBALL_URL = "https://registry.npmjs.org/pako/-/pako-3.0.1.tgz"
PAKO_INFLATE_PATH = "package/dist/browser/pako_inflate.umd.min.js"
PAKO_INFLATE_URL = (
    "https://unpkg.com/pako@3.0.1/dist/browser/pako_inflate.umd.min.js"
)
PAKO_INFLATE_BYTES = 32_233
PAKO_INFLATE_SHA256 = "06369c401bc587bc850690329920acc993d20a752c169b49785b0365b5db3fdf"


def compact_json(value: Any) -> bytes:
    """Return the UTF-8 compact JSON form consumed by JSON.parse."""

    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def sorted_json(value: Any) -> str:
    """Use stable object-key order only for exact pool deduplication."""

    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )


def read_json_object(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError(f"cannot read JSON dictionary: {path}") from error
    if not isinstance(value, dict):
        raise ValueError(f"dictionary root must be an object: {path}")
    return value


def verify_catalogs(dictionary: dict[str, Any], reference_dir: Path) -> list[int]:
    """Validate every source catalog with the checked-in C2 oracle."""

    payload = dictionary.get("payload")
    if not isinstance(payload, dict):
        raise ValueError("dictionary payload is missing")
    catalogs = payload.get("catalogs")
    if not isinstance(catalogs, list) or not catalogs:
        raise ValueError("dictionary must contain at least one catalog")

    reference = reference_dir.resolve()
    if not reference.is_dir():
        raise ValueError(f"C2 reference directory is missing: {reference}")
    sys.path.insert(0, str(reference))
    try:
        import yka_c2_codec as codec
    except ImportError as error:
        raise ValueError(f"cannot import the C2 oracle from {reference}") from error

    identifiers: list[int] = []
    previous = 0
    for catalog in catalogs:
        if not isinstance(catalog, dict):
            raise ValueError("dictionary catalog entry must be an object")
        catalog_id = catalog.get("catalog_id")
        if isinstance(catalog_id, bool) or not isinstance(catalog_id, int):
            raise ValueError("dictionary catalog_id must be an integer")
        if catalog_id <= previous:
            raise ValueError("dictionary catalogs must be strictly ordered")
        previous = catalog_id
        try:
            codec.load_catalog(catalog)
        except codec.CodecError as error:
            raise ValueError(f"catalog {catalog_id} failed the C2 oracle") from error
        identifiers.append(catalog_id)
    return identifiers


def verify_signed_dictionary(
    dictionary_path: Path,
    trust_path: Path | None,
    reference_dir: Path,
    verify_signature: bool,
) -> tuple[dict[str, Any], list[int]]:
    dictionary = read_json_object(dictionary_path)
    identifiers = verify_catalogs(dictionary, reference_dir)
    if not verify_signature:
        return dictionary, identifiers
    if trust_path is None:
        raise ValueError("--trust is required unless --no-verify-signature is set")

    sys.path.insert(0, str(reference_dir.resolve()))
    try:
        import yka_c2_dictionary as dictionary_oracle
    except ImportError as error:
        raise ValueError(
            f"cannot import the C2 dictionary oracle from {reference_dir}"
        ) from error
    try:
        dictionary_oracle.load_dictionary(dictionary_path, trust_path)
    except dictionary_oracle.DictionaryError as error:
        raise ValueError("signed C2 dictionary verification failed") from error
    return dictionary, identifiers


def build_pack(dictionary: dict[str, Any]) -> tuple[dict[str, Any], int, int]:
    """Strip the signed wrapper and deduplicate only ordinary/background pools."""

    payload = dictionary["payload"]
    pool_table: list[dict[str, Any]] = []
    bg_table: list[dict[str, Any]] = []
    pool_indexes: dict[str, int] = {}
    bg_indexes: dict[str, int] = {}

    def intern(
        value: dict[str, Any], table: list[dict[str, Any]], indexes: dict[str, int]
    ) -> int:
        key = sorted_json(value)
        if key not in indexes:
            indexes[key] = len(table)
            table.append(deepcopy(value))
        return indexes[key]

    compact_catalogs: list[dict[str, Any]] = []
    for source in payload["catalogs"]:
        ordinary_refs = [intern(pool, pool_table, pool_indexes) for pool in source["ordinary"]]
        background_refs = [intern(bg, bg_table, bg_indexes) for bg in source["background"]]
        compact: dict[str, Any] = {
            "schema_version": source["schema_version"],
            "catalog_id": source["catalog_id"],
            "scale": source["scale"],
            "default_width": source["default_width"],
            "status_count": source["status_count"],
            "coordinate_rule_version": source["coordinate_rule_version"],
            "ordinary_refs": ordinary_refs,
            "background_refs": background_refs,
            "params": deepcopy(source["params"]),
        }
        if "priors" in source:
            # The pack preserves the field for the C2 schema; the SDK does not
            # interpret it.
            compact["priors"] = deepcopy(source["priors"])
        compact["content_sha256"] = source["content_sha256"]
        compact_catalogs.append(compact)

    pack = {
        "schema_version": PACK_SCHEMA_VERSION,
        "format": PACK_FORMAT,
        "dictionary_version": dictionary["dictionary_version"],
        "dictionary_id": dictionary["dictionary_id"],
        "issued_at": dictionary["issued_at"],
        "active_catalog_id": payload["active_catalog_id"],
        "payload_sha256": "",
        "pool_table": pool_table,
        "bg_table": bg_table,
        "catalogs": compact_catalogs,
    }
    payload_hash = deepcopy(pack)
    payload_hash["payload_sha256"] = ""
    pack["payload_sha256"] = hashlib.sha256(compact_json(payload_hash)).hexdigest()
    return pack, len(pool_table), len(bg_table)


def gzip_deterministic(document: bytes) -> bytes:
    """Gzip without a timestamp or source filename."""

    output = io.BytesIO()
    with gzip.GzipFile(fileobj=output, mode="wb", filename="", mtime=0) as stream:
        stream.write(document)
    return output.getvalue()


def render_module(encoded: str) -> bytes:
    # json.dumps supplies a valid JS string literal: the generated dictionary
    # is intentionally one string, not a second copy of the catalog object.
    literal = json.dumps(encoded, ensure_ascii=True, separators=(",", ":"))
    return ("'use strict';\n\nmodule.exports = " + literal + ";\n").encode("ascii")


def verify_pako(path: Path) -> None:
    try:
        content = path.read_bytes().replace(b"\r\n", b"\n")
    except OSError as error:
        raise ValueError(f"cannot read the pako inflate-only file: {path}") from error
    if len(content) != PAKO_INFLATE_BYTES or hashlib.sha256(content).hexdigest() != PAKO_INFLATE_SHA256:
        raise ValueError(f"pako inflate-only file does not match the pinned vendor build: {path}")


def parse_args() -> argparse.Namespace:
    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--dictionary",
        type=Path,
        default=root / "data" / "YKAC1Dictionary.json",
        help="signed C2 dictionary JSON",
    )
    parser.add_argument(
        "--trust",
        type=Path,
        default=root / "data" / "YKAConfigTrust.json",
        help="C2 trust store used for the default signature check",
    )
    parser.add_argument(
        "--reference",
        type=Path,
        default=root / "reference",
        help="checked-in Python C2 oracle directory",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=root / "sdk" / "miniprogram" / "dictionary.js",
        help="generated CommonJS dictionary module",
    )
    parser.add_argument(
        "--pako",
        type=Path,
        default=root / "sdk" / "miniprogram" / "pako_inflate.umd.min.js",
        help="copied pako_inflate.umd.min.js to verify against the pinned vendor build",
    )
    parser.add_argument(
        "--no-verify-signature",
        action="store_true",
        help="skip RSA verification while retaining catalog checks",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    dictionary_path = args.dictionary.resolve()
    trust_path = args.trust.resolve() if args.trust is not None else None
    reference_dir = args.reference.resolve()
    output_path = args.output.resolve()

    dictionary, catalog_ids = verify_signed_dictionary(
        dictionary_path,
        trust_path,
        reference_dir,
        not args.no_verify_signature,
    )
    verify_pako(args.pako.resolve())
    pack, pool_count, bg_count = build_pack(dictionary)
    document = compact_json(pack)
    compressed = gzip_deterministic(document)
    encoded = base64.b64encode(compressed).decode("ascii")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(render_module(encoded))

    # Report only structural sizes and IDs, never a checksum for the output.
    print(
        json.dumps(
            {
                "output": str(output_path),
                "dictionary_id": dictionary.get("dictionary_id"),
                "catalog_ids": catalog_ids,
                "pool_count": pool_count,
                "bg_count": bg_count,
                "json_bytes": len(document),
                "gzip_bytes": len(compressed),
                "base64_chars": len(encoded),
            },
            ensure_ascii=True,
            separators=(",", ":"),
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
