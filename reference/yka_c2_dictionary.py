"""Reference loader and verifier for the YKA C2 dictionary v4."""
from __future__ import annotations

import base64
from dataclasses import dataclass
from datetime import datetime
import hashlib
import json
from pathlib import Path
import re
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

try:
    from yka_c2 import wire_header
    from yka_c2_codec import CodecError, load_catalog
except ImportError:  # pragma: no cover
    from .yka_c2 import wire_header
    from .yka_c2_codec import CodecError, load_catalog


MAX_DICTIONARY_BYTES = 4 * 1024 * 1024
MAX_CATALOGS = 64
MAX_SAFE_INTEGER = 9_007_199_254_740_991
SCHEMA_VERSION = 2
DICTIONARY_VERSION = 4
FORMAT = "YKA-C1-DICTIONARY"
SIGNATURE_DOMAIN = b"YKA-C1-DICTIONARY-V1\x00"
SIGNATURE_ALGORITHM = "RSA-3072-PKCS1-v1_5-SHA256"

ROOT_KEYS = {
    "schema_version",
    "dictionary_version",
    "dictionary_id",
    "issued_at",
    "payload_sha256",
    "payload",
    "signature",
}
UNSIGNED_ROOT_KEYS = ROOT_KEYS - {"signature"}
PAYLOAD_KEYS = {
    "format",
    "active_catalog_id",
    "wire_contract",
    "format_versions",
    "catalogs",
}
SIGNATURE_KEYS = {"algorithm", "key_id", "value"}
WIRE_CONTRACT = {
    "profile": "YSLZM-WIRE-2-v1",
    "header_domain": "YSLZM-WIRE-2",
    "catalog_id_encoding": "u16be",
    "crc32": "IEEE-BE",
    "crc_input": "domain|header|payload",
    "entropy_coder": "RC-1",
    "probability_precision": 16,
    "transport": ["base64"],
}
FORMAT_VERSIONS = [{"version": 1, "profile": "C1-D3-AC-v1"}]
# A dictionary signed after format 2 may list it as well.  Both lists are
# accepted; the codec decodes formats 1 and 2 whichever list is present.
FORMAT_VERSIONS_WITH_2 = FORMAT_VERSIONS + [{"version": 2, "profile": "C2-F2-AC-v1"}]


class DictionaryError(ValueError):
    pass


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


def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            raise DictionaryError(f"duplicate JSON key: {key}")
        value[key] = item
    return value


def parse_document(document: bytes, name: str) -> dict[str, Any]:
    if not document or len(document) > MAX_DICTIONARY_BYTES:
        raise DictionaryError(f"{name} size is invalid")
    try:
        text = document.decode("utf-8")
    except UnicodeDecodeError as error:
        raise DictionaryError(f"{name} is not valid UTF-8") from error
    if text.startswith("\ufeff"):
        raise DictionaryError(f"{name} must not contain a BOM")
    try:
        value = json.loads(
            text,
            object_pairs_hook=unique_object,
            parse_constant=lambda token: (_ for _ in ()).throw(
                DictionaryError(f"invalid JSON number: {token}")
            ),
        )
    except (json.JSONDecodeError, DictionaryError) as error:
        if isinstance(error, DictionaryError):
            raise
        raise DictionaryError(f"{name} is not valid JSON") from error
    if not isinstance(value, dict):
        raise DictionaryError(f"{name} root must be an object")
    return value


def require_exact_keys(value: dict[str, Any], expected: set[str], name: str) -> None:
    if set(value) != expected:
        raise DictionaryError(f"{name} fields do not match schema")


def require_string(value: Any, name: str, pattern: str | None = None) -> str:
    if not isinstance(value, str) or not value:
        raise DictionaryError(f"{name} must be a non-empty string")
    if pattern is not None and re.fullmatch(pattern, value) is None:
        raise DictionaryError(f"{name} is invalid")
    return value


def require_safe_integer(value: Any, name: str, minimum: int = 1) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise DictionaryError(f"{name} must be an integer")
    if value < minimum or value > MAX_SAFE_INTEGER:
        raise DictionaryError(f"{name} is out of range")
    return value


def _catalog_id(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 0xFFFF:
        raise DictionaryError(f"{name} is invalid")
    return value


def verify_catalog(catalog: dict[str, Any], expected_id: int) -> None:
    try:
        verified = load_catalog(catalog)
    except CodecError as error:
        raise DictionaryError(f"catalog {expected_id} is invalid") from error
    if verified["catalog_id"] != expected_id:
        raise DictionaryError(f"catalog {expected_id} binding does not match")


def trusted_key(
    trust: dict[str, Any], key_id: str, algorithm: str
) -> rsa.RSAPublicKey:
    if trust.get("schema_version") != 1 or not isinstance(trust.get("keys"), list):
        raise DictionaryError("trust store schema is invalid")
    matches = [
        item for item in trust["keys"]
        if isinstance(item, dict) and item.get("key_id") == key_id
    ]
    if len(matches) != 1:
        raise DictionaryError("dictionary signing key is not uniquely trusted")
    entry = matches[0]
    if entry.get("algorithm") != algorithm:
        raise DictionaryError("dictionary trust algorithm does not match")
    try:
        encoded = base64.b64decode(entry["spki_base64"], validate=True)
        key = serialization.load_der_public_key(encoded)
    except (KeyError, TypeError, ValueError) as error:
        raise DictionaryError("trusted dictionary key is invalid") from error
    if not isinstance(key, rsa.RSAPublicKey):
        raise DictionaryError("trusted dictionary key is not RSA")
    if key.key_size != 3072 or key.public_numbers().e != 65537:
        raise DictionaryError("trusted dictionary key parameters are invalid")
    expected_hash = require_string(
        entry.get("spki_sha256"), "spki_sha256", r"[0-9A-Fa-f]{64}"
    ).upper()
    if hashlib.sha256(encoded).hexdigest().upper() != expected_hash:
        raise DictionaryError("trusted dictionary key fingerprint does not match")
    return key


def wire_catalog_id(wire: bytes) -> int:
    if not isinstance(wire, bytes) or len(wire) < 3:
        raise DictionaryError("C2 wire is too short")
    try:
        return wire_header(wire)[1]
    except CodecError as error:
        raise DictionaryError("C2 wire header is invalid") from error


def unsigned_root(root: dict[str, Any]) -> dict[str, Any]:
    value = dict(root)
    value.pop("signature", None)
    require_exact_keys(value, UNSIGNED_ROOT_KEYS, "unsigned dictionary root")
    return value


def canonical_signature_input(root: dict[str, Any]) -> bytes:
    """Return the exact bytes covered by the dictionary RSA signature."""

    return SIGNATURE_DOMAIN + canonical_bytes(unsigned_root(root))


def build_unsigned_dictionary(
    catalog: dict[str, Any],
    *,
    dictionary_id: str,
    issued_at: str,
    dictionary_version: int = DICTIONARY_VERSION,
    historical_catalogs: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build the v4 unsigned root for the later private-key signing step."""

    catalog_id = _catalog_id(catalog.get("catalog_id"), "catalog_id")
    entries = list(historical_catalogs or []) + [catalog]
    if len(entries) > MAX_CATALOGS:
        raise DictionaryError("dictionary catalog count is invalid")
    catalogs: list[dict[str, Any]] = []
    previous = 0
    for entry in sorted(entries, key=lambda item: _catalog_id(item.get("catalog_id"), "catalog_id")):
        entry_id = _catalog_id(entry.get("catalog_id"), "catalog_id")
        if entry_id <= previous:
            raise DictionaryError("dictionary catalogs are not strictly ordered")
        previous = entry_id
        verify_catalog(entry, entry_id)
        catalogs.append(entry)
    if dictionary_version < DICTIONARY_VERSION:
        raise DictionaryError("dictionary version is unsupported")
    require_string(dictionary_id, "dictionary_id", r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
    require_string(issued_at, "issued_at")
    parsed_time = datetime.fromisoformat(issued_at.replace("Z", "+00:00"))
    if parsed_time.tzinfo is None:
        raise DictionaryError("issued_at must include a timezone")
    payload = {
        "format": FORMAT,
        "active_catalog_id": catalog_id,
        "wire_contract": WIRE_CONTRACT,
        "format_versions": FORMAT_VERSIONS,
        "catalogs": catalogs,
    }
    return {
        "schema_version": SCHEMA_VERSION,
        "dictionary_version": dictionary_version,
        "dictionary_id": dictionary_id,
        "issued_at": issued_at,
        "payload_sha256": hashlib.sha256(canonical_bytes(payload)).hexdigest().upper(),
        "payload": payload,
    }


@dataclass(frozen=True)
class C2Dictionary:
    dictionary_id: str
    dictionary_version: int
    issued_at: str
    payload_sha256: str
    active_catalog_id: int
    catalogs: dict[int, dict[str, Any]]

    @property
    def active_catalog(self) -> dict[str, Any]:
        return self.catalogs[self.active_catalog_id]

    def catalog_for_wire(self, wire: bytes) -> dict[str, Any]:
        catalog_id = wire_catalog_id(wire)
        try:
            return self.catalogs[catalog_id]
        except KeyError as error:
            raise DictionaryError(f"C2 catalog {catalog_id} is not in the dictionary") from error


def load_dictionary_bytes(document: bytes, trust_document: bytes) -> C2Dictionary:
    root = parse_document(document, "C2 dictionary")
    trust = parse_document(trust_document, "trust store")
    require_exact_keys(root, ROOT_KEYS, "dictionary root")
    if root.get("schema_version") != SCHEMA_VERSION:
        raise DictionaryError("dictionary schema is unsupported")
    dictionary_version = require_safe_integer(root.get("dictionary_version"), "dictionary_version")
    if dictionary_version < DICTIONARY_VERSION:
        raise DictionaryError("dictionary version is unsupported")
    dictionary_id = require_string(
        root.get("dictionary_id"),
        "dictionary_id",
        r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}",
    )
    issued_at = require_string(root.get("issued_at"), "issued_at")
    try:
        parsed_time = datetime.fromisoformat(issued_at.replace("Z", "+00:00"))
    except ValueError as error:
        raise DictionaryError("issued_at is invalid") from error
    if parsed_time.tzinfo is None:
        raise DictionaryError("issued_at must include a timezone")

    payload = root.get("payload")
    if not isinstance(payload, dict):
        raise DictionaryError("payload must be an object")
    require_exact_keys(payload, PAYLOAD_KEYS, "dictionary payload")
    payload_hash = require_string(root.get("payload_sha256"), "payload_sha256", r"[0-9A-F]{64}")
    if hashlib.sha256(canonical_bytes(payload)).hexdigest().upper() != payload_hash:
        raise DictionaryError("dictionary payload hash does not match")
    signature = root.get("signature")
    if not isinstance(signature, dict):
        raise DictionaryError("signature must be an object")
    require_exact_keys(signature, SIGNATURE_KEYS, "dictionary signature")
    algorithm = require_string(signature.get("algorithm"), "signature algorithm")
    if algorithm != SIGNATURE_ALGORITHM:
        raise DictionaryError("dictionary signature algorithm is unsupported")
    key_id = require_string(signature.get("key_id"), "signature key_id")
    try:
        signature_bytes = base64.b64decode(signature.get("value"), validate=True)
    except (TypeError, ValueError) as error:
        raise DictionaryError("dictionary signature is not canonical base64") from error
    if len(signature_bytes) != 384:
        raise DictionaryError("dictionary signature length is invalid")
    try:
        trusted_key(trust, key_id, algorithm).verify(
            signature_bytes,
            canonical_signature_input(root),
            padding.PKCS1v15(),
            hashes.SHA256(),
        )
    except InvalidSignature as error:
        raise DictionaryError("dictionary signature does not match") from error

    if payload.get("format") != FORMAT:
        raise DictionaryError("dictionary payload format is unsupported")
    if payload.get("wire_contract") != WIRE_CONTRACT:
        raise DictionaryError("dictionary wire contract does not match the parser")
    if payload.get("format_versions") not in (FORMAT_VERSIONS, FORMAT_VERSIONS_WITH_2):
        raise DictionaryError("dictionary format versions do not match the parser")
    active_catalog_id = _catalog_id(payload.get("active_catalog_id"), "active_catalog_id")
    entries = payload.get("catalogs")
    if not isinstance(entries, list) or not 1 <= len(entries) <= MAX_CATALOGS:
        raise DictionaryError("dictionary catalog count is invalid")
    catalogs: dict[int, dict[str, Any]] = {}
    previous = 0
    for entry in entries:
        if not isinstance(entry, dict):
            raise DictionaryError("dictionary catalog entry must be an object")
        catalog_id = _catalog_id(entry.get("catalog_id"), "catalog_id")
        if catalog_id <= previous:
            raise DictionaryError("dictionary catalogs are not strictly ordered")
        previous = catalog_id
        verify_catalog(entry, catalog_id)
        catalogs[catalog_id] = entry
    if active_catalog_id not in catalogs:
        raise DictionaryError("active catalog is not present")
    return C2Dictionary(
        dictionary_id=dictionary_id,
        dictionary_version=dictionary_version,
        issued_at=issued_at,
        payload_sha256=payload_hash,
        active_catalog_id=active_catalog_id,
        catalogs=catalogs,
    )


def load_dictionary(path: Path, trust_path: Path) -> C2Dictionary:
    return load_dictionary_bytes(path.read_bytes(), trust_path.read_bytes())


__all__ = [
    "C2Dictionary",
    "DICTIONARY_VERSION",
    "DictionaryError",
    "FORMAT_VERSIONS",
    "FORMAT_VERSIONS_WITH_2",
    "SIGNATURE_ALGORITHM",
    "SIGNATURE_DOMAIN",
    "WIRE_CONTRACT",
    "build_unsigned_dictionary",
    "canonical_bytes",
    "canonical_signature_input",
    "load_dictionary",
    "load_dictionary_bytes",
    "ordered_bytes",
    "parse_document",
    "unsigned_root",
    "verify_catalog",
    "wire_catalog_id",
]
