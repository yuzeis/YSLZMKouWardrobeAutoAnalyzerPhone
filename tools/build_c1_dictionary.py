from __future__ import annotations

import argparse
import base64
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa


FORMAT = "YKA-C1-DICTIONARY"
SCHEMA_VERSION = 1
SIGNATURE_ALGORITHM = "RSA-3072-PKCS1-v1_5-SHA256"
SIGNATURE_DOMAIN = b"YKA-C1-DICTIONARY-V1\x00"
CATALOG_PATH = "DatAnDict/YKACompactCatalog.json"

WIRE_CONTRACT = {
    "profile": "YSLZM-WIRE-H1-v1",
    "header_domain": "YSLZM-WIRE-H1",
    "catalog_id_encoding": "BCD8",
    "crc32": "IEEE-BE",
    "crc_input": "domain|prefix|payload",
    "zero_padding": "required",
}

CODEC_CONTRACTS = [
    {"codec_id": 0, "profile": "C1-H1-S-v1"},
    {"codec_id": 1, "profile": "C1-H1-SB-v1"},
    {"codec_id": 2, "profile": "C1-H1-SD-v1"},
    {"codec_id": 3, "profile": "C1-H1-SDB-v1"},
    {"codec_id": 4, "profile": "C1-D2-OE-v1"},
]


def canonical_bytes(value: Any) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def ordered_bytes(value: Any) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")


def utc_text(value: datetime) -> str:
    return value.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace(
        "+00:00", "Z"
    )


def parse_timestamp(value: str | None) -> datetime:
    if value is None:
        return datetime.now(timezone.utc).replace(microsecond=0)
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("issued_at must include a timezone")
    return parsed.astimezone(timezone.utc).replace(microsecond=0)


def parse_binding(value: str, option: str) -> tuple[str, str]:
    catalog_id, separator, source = value.partition("=")
    if separator != "=" or not catalog_id.isdecimal() or len(catalog_id) != 8:
        raise ValueError(f"{option} must use CATALOG_ID=SOURCE")
    if not source:
        raise ValueError(f"{option} source is empty")
    return catalog_id, source


def read_json_object(raw: bytes, source: str) -> dict[str, Any]:
    try:
        value = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError(f"{source} is not valid UTF-8 JSON") from error
    if not isinstance(value, dict):
        raise ValueError(f"{source} must contain a JSON object")
    return value


def read_git_catalog(repo: Path, revision: str) -> dict[str, Any]:
    try:
        raw = subprocess.check_output(
            ["git", "-C", str(repo), "show", f"{revision}:{CATALOG_PATH}"],
            stderr=subprocess.PIPE,
        )
    except subprocess.CalledProcessError as error:
        detail = error.stderr.decode("utf-8", errors="replace").strip()
        raise ValueError(
            f"could not read {CATALOG_PATH} from {revision}: {detail}"
        ) from error
    return read_json_object(raw, f"{revision}:{CATALOG_PATH}")


def read_file_catalog(path: Path) -> dict[str, Any]:
    return read_json_object(path.read_bytes(), str(path))


def verify_catalog(catalog_id: str, catalog: dict[str, Any]) -> None:
    if catalog.get("schema_version") != 1:
        raise ValueError(f"catalog {catalog_id} uses an unsupported schema")
    if catalog.get("catalog_id") != catalog_id:
        raise ValueError(f"catalog binding {catalog_id} does not match its content")
    expected = catalog.get("content_sha256")
    if not isinstance(expected, str) or len(expected) != 64:
        raise ValueError(f"catalog {catalog_id} has no valid content_sha256")
    hash_input = dict(catalog)
    hash_input["content_sha256"] = ""
    actual = hashlib.sha256(ordered_bytes(hash_input)).hexdigest()
    if actual != expected:
        raise ValueError(f"catalog {catalog_id} content_sha256 does not match")


def load_private_key(path: Path) -> rsa.RSAPrivateKey:
    key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(key, rsa.RSAPrivateKey):
        raise ValueError("dictionary signing key must be RSA")
    numbers = key.private_numbers().public_numbers
    if key.key_size != 3072 or numbers.e != 65537:
        raise ValueError(
            "dictionary signing key must be RSA-3072 with exponent 65537"
        )
    return key


def build_dictionary(
    *,
    catalogs: dict[str, dict[str, Any]],
    active_catalog_id: str,
    dictionary_version: int,
    issued_at: datetime,
    private_key: rsa.RSAPrivateKey,
) -> dict[str, Any]:
    if dictionary_version <= 0:
        raise ValueError("dictionary_version must be positive")
    if active_catalog_id not in catalogs:
        raise ValueError("active catalog is not present in the dictionary")

    ordered_catalogs = []
    for catalog_id in sorted(catalogs):
        catalog = catalogs[catalog_id]
        verify_catalog(catalog_id, catalog)
        ordered_catalogs.append(catalog)

    payload = {
        "format": FORMAT,
        "active_catalog_id": active_catalog_id,
        "wire_contract": WIRE_CONTRACT,
        "codec_contracts": CODEC_CONTRACTS,
        "catalogs": ordered_catalogs,
    }
    payload_hash = hashlib.sha256(canonical_bytes(payload)).hexdigest().upper()
    root: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "dictionary_version": dictionary_version,
        "dictionary_id": (
            issued_at.astimezone(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            + f"-v{dictionary_version:08d}"
        ),
        "issued_at": utc_text(issued_at),
        "payload_sha256": payload_hash,
        "payload": payload,
    }

    public_der = private_key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    key_id = "yka-config-rsa3072-" + hashlib.sha256(public_der).hexdigest()[:16]
    signature = private_key.sign(
        SIGNATURE_DOMAIN + canonical_bytes(root),
        padding.PKCS1v15(),
        hashes.SHA256(),
    )
    root["signature"] = {
        "algorithm": SIGNATURE_ALGORITHM,
        "key_id": key_id,
        "value": base64.b64encode(signature).decode("ascii"),
    }
    return root


def atomic_write_json(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        with temporary.open("w", encoding="utf-8", newline="\n") as stream:
            json.dump(value, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Build one signed, self-contained YKA C1 dictionary."
    )
    parser.add_argument("--pc-repo", type=Path)
    parser.add_argument(
        "--catalog-git",
        action="append",
        default=[],
        metavar="CATALOG_ID=REVISION",
    )
    parser.add_argument(
        "--catalog-file",
        action="append",
        default=[],
        metavar="CATALOG_ID=PATH",
    )
    parser.add_argument("--active-catalog-id", required=True)
    parser.add_argument("--dictionary-version", required=True, type=int)
    parser.add_argument("--issued-at")
    parser.add_argument("--private-key", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    catalogs: dict[str, dict[str, Any]] = {}

    if args.catalog_git and args.pc_repo is None:
        raise ValueError("--pc-repo is required with --catalog-git")
    repo = args.pc_repo.resolve() if args.pc_repo is not None else None
    if repo is not None and not repo.is_dir():
        raise ValueError("--pc-repo must name an existing directory")

    for binding in args.catalog_git:
        catalog_id, revision = parse_binding(binding, "--catalog-git")
        if catalog_id in catalogs:
            raise ValueError(f"duplicate catalog id: {catalog_id}")
        catalogs[catalog_id] = read_git_catalog(repo, revision)
    for binding in args.catalog_file:
        catalog_id, source = parse_binding(binding, "--catalog-file")
        if catalog_id in catalogs:
            raise ValueError(f"duplicate catalog id: {catalog_id}")
        catalogs[catalog_id] = read_file_catalog(Path(source).resolve())
    if not catalogs:
        raise ValueError("at least one catalog is required")

    issued_at = parse_timestamp(args.issued_at)
    dictionary = build_dictionary(
        catalogs=catalogs,
        active_catalog_id=args.active_catalog_id,
        dictionary_version=args.dictionary_version,
        issued_at=issued_at,
        private_key=load_private_key(args.private_key.resolve()),
    )
    output = args.output.resolve()
    atomic_write_json(output, dictionary)
    print(
        json.dumps(
            {
                "output": str(output),
                "dictionary_id": dictionary["dictionary_id"],
                "dictionary_version": dictionary["dictionary_version"],
                "active_catalog_id": dictionary["payload"]["active_catalog_id"],
                "catalog_ids": [
                    item["catalog_id"] for item in dictionary["payload"]["catalogs"]
                ],
                "payload_sha256": dictionary["payload_sha256"],
                "bytes": output.stat().st_size,
                "sha256": hashlib.sha256(output.read_bytes()).hexdigest().upper(),
                "key_id": dictionary["signature"]["key_id"],
            },
            ensure_ascii=True,
            separators=(",", ":"),
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
