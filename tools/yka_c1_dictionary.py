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


MAX_DICTIONARY_BYTES = 4 * 1024 * 1024
MAX_CATALOGS = 64
MAX_SAFE_INTEGER = 9_007_199_254_740_991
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
PAYLOAD_KEYS = {
    "format",
    "active_catalog_id",
    "wire_contract",
    "codec_contracts",
    "catalogs",
}
SIGNATURE_KEYS = {"algorithm", "key_id", "value"}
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
    output: dict[str, Any] = {}
    for key, value in pairs:
        if key in output:
            raise DictionaryError(f"duplicate JSON key: {key}")
        output[key] = value
    return output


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


def verify_catalog(catalog: dict[str, Any], expected_id: str) -> None:
    if catalog.get("schema_version") != 1:
        raise DictionaryError(f"catalog {expected_id} schema is unsupported")
    if catalog.get("catalog_id") != expected_id:
        raise DictionaryError(f"catalog {expected_id} binding does not match")
    expected_hash = catalog.get("content_sha256")
    if not isinstance(expected_hash, str) or re.fullmatch(
        r"[0-9a-f]{64}", expected_hash
    ) is None:
        raise DictionaryError(f"catalog {expected_id} hash is invalid")
    hash_input = dict(catalog)
    hash_input["content_sha256"] = ""
    actual_hash = hashlib.sha256(ordered_bytes(hash_input)).hexdigest()
    if actual_hash != expected_hash:
        raise DictionaryError(f"catalog {expected_id} hash does not match")


def trusted_key(
    trust: dict[str, Any], key_id: str, algorithm: str
) -> rsa.RSAPublicKey:
    if trust.get("schema_version") != 1 or not isinstance(trust.get("keys"), list):
        raise DictionaryError("trust store schema is invalid")
    matches = [
        item
        for item in trust["keys"]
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


def wire_catalog_id(wire: bytes) -> str:
    if not isinstance(wire, bytes) or len(wire) < 4:
        raise DictionaryError("C1 wire is too short")
    digits: list[str] = []
    for value in wire[:4]:
        high = value >> 4
        low = value & 0x0F
        if high > 9 or low > 9:
            raise DictionaryError("C1 catalog ID contains invalid BCD")
        digits.extend((str(high), str(low)))
    return "".join(digits)


@dataclass(frozen=True)
class C1Dictionary:
    dictionary_id: str
    dictionary_version: int
    issued_at: str
    payload_sha256: str
    active_catalog_id: str
    catalogs: dict[str, dict[str, Any]]

    @property
    def active_catalog(self) -> dict[str, Any]:
        return self.catalogs[self.active_catalog_id]

    def catalog_for_wire(self, wire: bytes) -> dict[str, Any]:
        catalog_id = wire_catalog_id(wire)
        try:
            return self.catalogs[catalog_id]
        except KeyError as error:
            raise DictionaryError(
                f"C1 catalog {catalog_id} is not in the dictionary"
            ) from error


def load_dictionary_bytes(document: bytes, trust_document: bytes) -> C1Dictionary:
    root = parse_document(document, "C1 dictionary")
    trust = parse_document(trust_document, "trust store")
    require_exact_keys(root, ROOT_KEYS, "dictionary root")

    if root.get("schema_version") != 1:
        raise DictionaryError("dictionary schema is unsupported")
    dictionary_version = require_safe_integer(
        root.get("dictionary_version"), "dictionary_version"
    )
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
    payload_hash = require_string(
        root.get("payload_sha256"), "payload_sha256", r"[0-9A-F]{64}"
    )
    actual_payload_hash = hashlib.sha256(canonical_bytes(payload)).hexdigest().upper()
    if actual_payload_hash != payload_hash:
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
    unsigned = dict(root)
    del unsigned["signature"]
    try:
        trusted_key(trust, key_id, algorithm).verify(
            signature_bytes,
            SIGNATURE_DOMAIN + canonical_bytes(unsigned),
            padding.PKCS1v15(),
            hashes.SHA256(),
        )
    except InvalidSignature as error:
        raise DictionaryError("dictionary signature does not match") from error

    if payload.get("format") != "YKA-C1-DICTIONARY":
        raise DictionaryError("dictionary payload format is unsupported")
    if payload.get("wire_contract") != WIRE_CONTRACT:
        raise DictionaryError("dictionary wire contract does not match the parser")
    if payload.get("codec_contracts") != CODEC_CONTRACTS:
        raise DictionaryError("dictionary codec contracts do not match the parser")
    active_catalog_id = require_string(
        payload.get("active_catalog_id"), "active_catalog_id", r"[0-9]{8}"
    )
    entries = payload.get("catalogs")
    if not isinstance(entries, list) or not 1 <= len(entries) <= MAX_CATALOGS:
        raise DictionaryError("dictionary catalog count is invalid")
    catalogs: dict[str, dict[str, Any]] = {}
    previous = ""
    for entry in entries:
        if not isinstance(entry, dict):
            raise DictionaryError("dictionary catalog entry must be an object")
        catalog_id = require_string(
            entry.get("catalog_id"), "catalog_id", r"[0-9]{8}"
        )
        if catalog_id <= previous:
            raise DictionaryError("dictionary catalogs are not strictly ordered")
        previous = catalog_id
        verify_catalog(entry, catalog_id)
        catalogs[catalog_id] = entry
    if active_catalog_id not in catalogs:
        raise DictionaryError("active catalog is not present")

    return C1Dictionary(
        dictionary_id=dictionary_id,
        dictionary_version=dictionary_version,
        issued_at=issued_at,
        payload_sha256=payload_hash,
        active_catalog_id=active_catalog_id,
        catalogs=catalogs,
    )


def load_dictionary(path: Path, trust_path: Path) -> C1Dictionary:
    return load_dictionary_bytes(path.read_bytes(), trust_path.read_bytes())
