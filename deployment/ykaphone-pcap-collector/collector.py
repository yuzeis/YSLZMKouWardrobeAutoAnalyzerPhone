#!/usr/bin/env python3
"""YKAPhone HTTPS upload collector aligned with the Android /v1/uploads API."""

from __future__ import annotations

import argparse
import contextlib
import errno
import hashlib
import http.server
import ipaddress
import json
import logging
import os
import re
import secrets
import shutil
import signal
import socket
import ssl
import stat
import tempfile
import threading
import time
import uuid
import zipfile
import zlib
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

EXPECTED_TLS_PORT = 23406
REQUIRED_UPLOAD_ROUTES = ("/v1/uploads/init", "/v1/uploads/", "/finalize")

try:
    import fcntl
except ModuleNotFoundError:  # Unit tests run on Windows; deployment is Linux.
    fcntl = None  # type: ignore[assignment]


CORE_REQUIRED_ARCHIVE_PATHS = {
    "capture.pcapng", "device.json", "app.json", "game.json", "config/effective.json",
    "streams/index.json", "frames.ndjson", "analysis-report.json", "runtime.log",
    "exceptions.log", "consent.json",
}
MIB = 1024 * 1024
HARD_MAX_ARCHIVE_BYTES = 128 * MIB
HARD_MAX_CHUNK_BYTES = MIB
HARD_MAX_UNCOMPRESSED_BYTES = 128 * MIB
HARD_MAX_CAPTURE_BYTES = 112 * MIB
HARD_MAX_AUXILIARY_BYTES = 16 * MIB
HARD_MAX_METADATA_JSON_BYTES = 16 * MIB
HARD_MAX_MANIFEST_BYTES = 1 * MIB
HARD_MAX_ARCHIVE_ENTRIES = 64
SUCCESS_ONLY_ARCHIVE_PATHS = {"canonical.json", "import-code.json"}
REQUIRED_ARCHIVE_PATHS = (CORE_REQUIRED_ARCHIVE_PATHS | SUCCESS_ONLY_ARCHIVE_PATHS
                          | {"manifest.json"})
PCAP_MAGICS = {b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"}
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"
PCAPNG_BOMS = {b"\x4d\x3c\x2b\x1a": "little", b"\x1a\x2b\x3c\x4d": "big"}
ZIP_METHODS = {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}
READ_BYTES = 64 * 1024
SAFE_ID = re.compile(r"^[A-Za-z0-9_-]{8,128}$")
SAFE_HASH = re.compile(r"^[0-9a-f]{64}$")
SAFE_METADATA_HASH = re.compile(r"^[0-9a-fA-F]{64}$")
DNS_LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")


class ApiError(RuntimeError):
    def __init__(self, status: int, message: str, retry_after: int | None = None, remaining: int | None = None):
        super().__init__(message)
        self.status = status
        self.retry_after = retry_after
        self.remaining = remaining


def env_int(name: str, default: int, minimum: int = 0) -> int:
    raw = os.environ.get(name, str(default))
    if not re.fullmatch(r"[0-9]+", raw):
        raise ApiError(500, f"invalid server setting {name}")
    value = int(raw, 10)
    if value < minimum:
        raise ApiError(500, f"invalid server setting {name}")
    return value


class Settings:
    def __init__(self) -> None:
        self.root = Path(os.environ.get("YKAPCAP_ROOT", "/var/lib/ykaphone-pcap")).resolve()
        self.host = os.environ.get("YKAPCAP_BIND_HOST", "0.0.0.0")
        trust_loopback_proxy = os.environ.get("YKAPCAP_TRUST_LOOPBACK_PROXY", "0")
        if trust_loopback_proxy not in {"0", "1"}:
            raise ApiError(500, "invalid server setting YKAPCAP_TRUST_LOOPBACK_PROXY")
        self.trust_loopback_proxy = trust_loopback_proxy == "1"
        if self.trust_loopback_proxy:
            try:
                valid_bind = "%" not in self.host and ipaddress.ip_address(self.host).is_loopback
            except ValueError:
                valid_bind = False
            if not valid_bind:
                raise ApiError(500, "YKAPCAP_TRUST_LOOPBACK_PROXY requires a numeric loopback bind host")
        self.port = env_int("YKAPCAP_PORT", 23406, 1)
        tls_server_name = os.environ.get("YKAPCAP_TLS_SERVER_NAME")
        if not tls_server_name:
            raise ApiError(500, "YKAPCAP_TLS_SERVER_NAME is required")
        labels = tls_server_name.split(".")
        if (len(tls_server_name) > 253 or len(labels) < 2 or labels[-1].isdigit()
                or any(not DNS_LABEL.fullmatch(label) for label in labels)):
            raise ApiError(500, "invalid YKAPCAP_TLS_SERVER_NAME: expected a fully qualified DNS hostname")
        self.tls_server_name = tls_server_name.lower()
        self.cert = Path(os.environ.get("YKAPCAP_TLS_CERT", "/etc/ykaphone-pcap/tls/server.crt"))
        self.key = Path(os.environ.get("YKAPCAP_TLS_KEY", "/etc/ykaphone-pcap/tls/server.key"))
        self.max_archive_bytes = env_int(
            "YKAPCAP_MAX_ARCHIVE_BYTES", HARD_MAX_ARCHIVE_BYTES, 1)
        self.max_uncompressed_bytes = env_int(
            "YKAPCAP_MAX_UNCOMPRESSED_BYTES", HARD_MAX_UNCOMPRESSED_BYTES, 1)
        self.chunk_bytes = env_int("YKAPCAP_CHUNK_BYTES", 512 * 1024, 16 * 1024)
        self.daily_sessions = env_int("YKAPCAP_DAILY_SESSION_LIMIT", 3, 1)
        self.daily_bytes = env_int("YKAPCAP_DAILY_BYTE_LIMIT", 960 * 1024 * 1024, 1)
        self.global_daily_sessions = env_int("YKAPCAP_GLOBAL_DAILY_SESSION_LIMIT", 24, 1)
        self.global_daily_bytes = env_int("YKAPCAP_GLOBAL_DAILY_BYTE_LIMIT", 8 * 1024 * 1024 * 1024, 1)
        self.ip_daily_sessions = env_int("YKAPCAP_IP_DAILY_SESSION_LIMIT", 6, 1)
        self.ip_daily_bytes = env_int("YKAPCAP_IP_DAILY_BYTE_LIMIT", 2 * 1024 * 1024 * 1024, 1)
        # 128 MiB at the minimum accepted rate needs under three hours. The
        # twelve-hour fence leaves room for retries without permitting days of drip traffic.
        self.session_seconds = env_int("YKAPCAP_SESSION_TIMEOUT_SECONDS", 43200, 10)
        self.session_idle_seconds = env_int("YKAPCAP_UPLOAD_IDLE_TIMEOUT_SECONDS", 1800, 1)
        self.idle_seconds = env_int("YKAPCAP_IDLE_TIMEOUT_SECONDS", 30, 1)
        self.handshake_seconds = env_int("YKAPCAP_TLS_HANDSHAKE_TIMEOUT_SECONDS", 10, 1)
        self.first_request_seconds = env_int("YKAPCAP_FIRST_REQUEST_TIMEOUT_SECONDS", 10, 1)
        self.request_seconds = env_int("YKAPCAP_REQUEST_TIMEOUT_SECONDS", 900, 1)
        self.min_rate_bps = env_int("YKAPCAP_MINIMUM_RATE_BPS", 16 * 1024, 1)
        self.rate_grace_seconds = env_int("YKAPCAP_RATE_GRACE_SECONDS", 20, 0)
        self.max_connections = env_int("YKAPCAP_MAX_CONNECTIONS", 2, 1)
        self.min_free_bytes = env_int("YKAPCAP_MIN_FREE_BYTES", 2 * 1024 * 1024 * 1024, 0)
        self.metadata_retention_seconds = env_int("YKAPCAP_METADATA_RETENTION_SECONDS", 7 * 86400, 3600)
        self.max_storage_bytes = env_int("YKAPCAP_MAX_STORAGE_BYTES", 10 * 1024 * 1024 * 1024, 1)
        self.max_entries = env_int(
            "YKAPCAP_MAX_ARCHIVE_ENTRIES", HARD_MAX_ARCHIVE_ENTRIES, 1)
        self.max_manifest_bytes = env_int(
            "YKAPCAP_MAX_MANIFEST_BYTES", HARD_MAX_MANIFEST_BYTES, 1024)
        self.max_metadata_json_bytes = env_int(
            "YKAPCAP_MAX_METADATA_JSON_BYTES", HARD_MAX_METADATA_JSON_BYTES, 1024)
        self.max_capture_bytes = env_int(
            "YKAPCAP_MAX_CAPTURE_BYTES", HARD_MAX_CAPTURE_BYTES, 1)
        self.max_auxiliary_bytes = env_int(
            "YKAPCAP_MAX_AUXILIARY_BYTES", HARD_MAX_AUXILIARY_BYTES, 1)
        self.max_file_bytes = env_int(
            "YKAPCAP_MAX_SINGLE_FILE_BYTES", HARD_MAX_CAPTURE_BYTES, 1)
        self.max_compression_ratio = env_int("YKAPCAP_MAX_COMPRESSION_RATIO", 100, 1)
        if self.chunk_bytes > HARD_MAX_CHUNK_BYTES or self.chunk_bytes > self.max_archive_bytes:
            raise ApiError(500, "invalid configured chunk size")
        if self.max_archive_bytes > HARD_MAX_ARCHIVE_BYTES:
            raise ApiError(500, "maximum archive exceeds the hard 128 MiB limit")
        if self.max_uncompressed_bytes > HARD_MAX_UNCOMPRESSED_BYTES:
            raise ApiError(500, "archive expansion exceeds the hard 128 MiB limit")
        if self.max_capture_bytes > HARD_MAX_CAPTURE_BYTES:
            raise ApiError(500, "capture exceeds the hard 112 MiB limit")
        if self.max_auxiliary_bytes > HARD_MAX_AUXILIARY_BYTES:
            raise ApiError(500, "auxiliary files exceed the hard 16 MiB limit")
        if self.max_metadata_json_bytes > HARD_MAX_METADATA_JSON_BYTES:
            raise ApiError(500, "metadata JSON exceeds the hard 16 MiB limit")
        if self.max_manifest_bytes > HARD_MAX_MANIFEST_BYTES:
            raise ApiError(500, "manifest exceeds the hard 1 MiB limit")
        if self.max_entries > HARD_MAX_ARCHIVE_ENTRIES:
            raise ApiError(500, "archive entry count exceeds its hard limit")
        if self.daily_bytes < self.max_archive_bytes:
            raise ApiError(500, "daily byte limit cannot be smaller than maximum archive")
        if self.global_daily_bytes < self.max_archive_bytes or self.ip_daily_bytes < self.max_archive_bytes:
            raise ApiError(500, "global/IP daily byte limit cannot be smaller than maximum archive")
        if self.max_file_bytes > self.max_uncompressed_bytes:
            raise ApiError(500, "single file limit cannot exceed archive expansion limit")
        if self.max_capture_bytes > self.max_file_bytes:
            raise ApiError(500, "capture limit cannot exceed single file limit")
        if self.max_metadata_json_bytes > self.max_auxiliary_bytes:
            raise ApiError(500, "metadata JSON limit cannot exceed auxiliary file limit")
        if self.max_manifest_bytes > self.max_auxiliary_bytes:
            raise ApiError(500, "manifest limit cannot exceed auxiliary file limit")
        if self.max_capture_bytes + self.max_auxiliary_bytes > self.max_uncompressed_bytes:
            raise ApiError(500, "capture and auxiliary limits exceed archive expansion limit")
        if self.max_storage_bytes < self.max_archive_bytes:
            raise ApiError(500, "max storage cannot be smaller than maximum archive")

    @property
    def parts(self) -> Path: return self.root / "parts"

    @property
    def cases(self) -> Path: return self.root / "cases"

    @property
    def retained(self) -> Path: return self.root / "retained"

    @property
    def state(self) -> Path: return self.root / "state"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(64 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def atomic_json(path: Path, value: Any) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(value, handle, sort_keys=True, separators=(",", ":"))
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        fsync_directory(path.parent)
    finally:
        with contextlib.suppress(FileNotFoundError): os.unlink(temporary)


def fsync_directory(path: Path) -> None:
    if os.name != "posix":
        return
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    descriptor = os.open(path, flags)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def read_json(path: Path, default: Any) -> Any:
    try:
        with path.open("r", encoding="utf-8") as handle:
            return json.load(handle)
    except FileNotFoundError:
        return default
    except (OSError, ValueError) as error:
        raise ApiError(500, f"collector state is unreadable: {error}") from error


def utc_day() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def require_hash(value: Any, field: str) -> str:
    if not isinstance(value, str) or not SAFE_HASH.fullmatch(value):
        raise ApiError(400, f"{field} must be lowercase SHA-256")
    return value


def require_id(value: Any, field: str) -> str:
    if not isinstance(value, str) or not SAFE_ID.fullmatch(value):
        raise ApiError(400, f"invalid {field}")
    return value


def validate_capture(path: Path) -> str:
    with path.open("rb") as handle:
        return _validate_capture(handle.read, os.fstat(handle.fileno()).st_size)


def _validate_capture(read: Callable[[int], bytes], size: int) -> str:
    if size < 24:
        raise ApiError(422, "capture is shorter than a global header")

    def take(length: int, error: str) -> bytes:
        value = read(length)
        if len(value) != length:
            raise ApiError(422, error)
        return value

    def discard(length: int, error: str) -> None:
        while length > 0:
            length -= len(take(min(READ_BYTES, length), error))

    block_type = take(4, "truncated capture header")
    if block_type in PCAP_MAGICS:
        take(20, "truncated PCAP header")
        endian = "little" if block_type in {b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"} else "big"
        offset = 24
        while offset < size:
            record = take(16, "truncated PCAP record header")
            length = int.from_bytes(record[8:12], endian)
            offset += 16 + length
            if offset > size:
                raise ApiError(422, "truncated PCAP record")
            discard(length, "truncated PCAP record")
        return "pcap"

    if block_type != PCAPNG_MAGIC:
        raise ApiError(422, "capture is neither PCAP nor PCAPNG")
    offset = 0
    endian = "little"  # Established by the required first section header.
    while offset < size:
        if offset:
            block_type = take(4, "truncated PCAPNG block header")
        raw_length = take(4, "truncated PCAPNG block header")
        minimum = 12
        prefix_bytes = 8
        if block_type == PCAPNG_MAGIC:
            detected = PCAPNG_BOMS.get(take(4, "truncated PCAPNG byte order magic"))
            if detected is None:
                raise ApiError(422, "invalid PCAPNG byte order magic")
            endian = detected
            minimum = 28
            prefix_bytes = 16
        length = int.from_bytes(raw_length, endian)
        if length < minimum or length % 4 or offset + length > size:
            raise ApiError(422, "invalid PCAPNG block length")
        if block_type == PCAPNG_MAGIC:
            version = take(4, "truncated PCAPNG section version")
            if (int.from_bytes(version[:2], endian) != 1
                    or int.from_bytes(version[2:], endian) != 0):
                raise ApiError(422, "unsupported PCAPNG section version")
        discard(length - prefix_bytes - 4, "truncated PCAPNG block")
        tail = take(4, "truncated PCAPNG block")
        if int.from_bytes(tail, endian) != length:
            raise ApiError(422, "invalid PCAPNG trailing block length")
        offset += length
    return "pcapng"


def require_safe_archive_path(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value:
        raise ApiError(422, f"{field} must be a nonempty string")
    parts = value.split("/")
    if (value.startswith(("/", "\\")) or "\\" in value
            or any(part in {"", ".", ".."} for part in parts)
            or ":" in value
            or any(ord(character) < 32 or ord(character) == 127 for character in value)):
        raise ApiError(422, f"{field} is unsafe")
    return value


def _consume_zip_entry(archive: zipfile.ZipFile, info: zipfile.ZipInfo,
                       maximum_bytes: int,
                       consume: Callable[[Callable[[int], bytes]], None] | None = None
                       ) -> tuple[int, str]:
    if info.compress_type not in ZIP_METHODS:
        raise ApiError(422, "archive entry uses an unsupported compression method")
    if info.file_size > maximum_bytes:
        raise ApiError(422, f"{info.filename} exceeds its server limit")
    size = 0
    digest = hashlib.sha256()
    with archive.open(info) as source:
        def read(length: int) -> bytes:
            nonlocal size
            allowed = min(maximum_bytes, info.file_size) - size
            block = source.read(min(length, allowed + 1))
            if len(block) > allowed:
                raise ApiError(422, f"{info.filename} exceeds its server limit")
            size += len(block)
            digest.update(block)
            return block

        if consume is not None:
            consume(read)
        while read(READ_BYTES):
            pass
    if size != info.file_size:
        raise ApiError(422, f"{info.filename} does not match its declared size")
    return size, digest.hexdigest()


def _read_zip_json(archive: zipfile.ZipFile, name: str, maximum_bytes: int,
                   expected_hash: str | None = None) -> dict[str, Any]:
    info = archive.getinfo(name)
    raw = bytearray()

    def collect(read: Callable[[int], bytes]) -> None:
        while True:
            block = read(READ_BYTES)
            if not block:
                return
            raw.extend(block)

    _, digest = _consume_zip_entry(archive, info, maximum_bytes, collect)
    if expected_hash is not None and digest != expected_hash:
        raise ApiError(422, "manifest SHA-256 mismatch")
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as error:
        raise ApiError(422, f"{name} JSON is invalid") from error
    if not isinstance(value, dict) or not value:
        raise ApiError(422, f"{name} must be a nonempty JSON object")
    return value


def _require_nonempty_string(value: dict[str, Any], key: str, file_name: str) -> None:
    item = value.get(key)
    if not isinstance(item, str) or not item.strip():
        raise ApiError(422, f"{file_name} is missing {key}")


def _require_nonnegative_number(value: dict[str, Any], key: str, file_name: str) -> None:
    item = value.get(key)
    if not isinstance(item, int) or isinstance(item, bool) or item < 0:
        raise ApiError(422, f"{file_name} has invalid {key}")


def _require_integer(value: dict[str, Any], key: str, file_name: str) -> int:
    item = value.get(key)
    if not isinstance(item, int) or isinstance(item, bool):
        raise ApiError(422, f"{file_name} has invalid {key}")
    return item


def _require_boolean(value: dict[str, Any], key: str, file_name: str,
                     expected: bool | None = None) -> bool:
    item = value.get(key)
    if not isinstance(item, bool) or (expected is not None and item is not expected):
        raise ApiError(422, f"{file_name} has invalid {key}")
    return item


def _require_string_list(value: dict[str, Any], key: str, file_name: str) -> list[str]:
    item = value.get(key)
    if (not isinstance(item, list) or not item
            or not all(isinstance(entry, str) and entry.strip() for entry in item)
            or len(item) != len(set(item))):
        raise ApiError(422, f"{file_name} has invalid {key}")
    return item


def _require_metadata_hash(value: dict[str, Any], key: str, file_name: str) -> None:
    item = value.get(key)
    if not isinstance(item, str) or not SAFE_METADATA_HASH.fullmatch(item):
        raise ApiError(422, f"{file_name} has invalid {key}")


def validate_metadata(archive: zipfile.ZipFile, manifest: dict[str, Any], maximum_json_bytes: int,
                      expected_session_id: str | None = None) -> None:
    if manifest.get("schemaVersion") != 1:
        raise ApiError(422, "manifest schemaVersion is invalid")
    _require_nonnegative_number(manifest, "createdAtEpochMillis", "manifest.json")
    session_id = manifest.get("sessionId")
    if not isinstance(session_id, str) or not SAFE_ID.fullmatch(session_id):
        raise ApiError(422, "manifest sessionId is invalid")
    if expected_session_id is not None and session_id != expected_session_id:
        raise ApiError(422, "manifest sessionId does not match init")
    device = _read_zip_json(archive, "device.json", maximum_json_bytes)
    for key in ("manufacturer", "brand", "model", "device", "product", "hardware",
                "board", "display", "fingerprint", "build_id", "build_incremental",
                "security_patch", "release", "android_id", "locale", "time_zone"):
        _require_nonempty_string(device, key, "device.json")
    for key in ("sdk_int", "page_size_bytes", "heap_max_bytes", "heap_total_bytes",
                "heap_free_bytes"):
        _require_nonnegative_number(device, key, "device.json")
    _require_integer(device, "private_storage_available_bytes", "device.json")
    _require_string_list(device, "supported_abis", "device.json")
    for key in ("background_restricted", "battery_optimization_ignored",
                "notifications_enabled"):
        _require_boolean(device, key, "device.json")
    app = _read_zip_json(archive, "app.json", maximum_json_bytes)
    for key in ("package_name", "version_name", "build_type", "dump_mode",
                "capture_interface", "ip_mode", "collector_host"):
        _require_nonempty_string(app, key, "app.json")
    _require_nonnegative_number(app, "version_code", "app.json")
    _require_nonnegative_number(app, "collector_port", "app.json")
    _require_integer(app, "max_dump_size", "app.json")
    for key in ("debug", "pcapng", "full_payload", "dump_extensions"):
        _require_boolean(app, key, "app.json")
    if app.get("dump_mode") != "TCP_EXPORTER":
        raise ApiError(422, "app.json dump_mode is not the authorized online mode")
    selected_packages = _require_string_list(app, "selected_packages", "app.json")
    game = _read_zip_json(archive, "game.json", maximum_json_bytes)
    targets = game.get("installed_targets")
    if not isinstance(targets, list) or not targets or not all(isinstance(item, dict) for item in targets):
        raise ApiError(422, "game.json has no installed target")
    for target in targets:
        for key in ("package_name", "version_name", "label", "source_dir"):
            _require_nonempty_string(target, key, "game.json installed target")
        for key in ("version_code", "first_install_time", "last_update_time",
                    "target_sdk", "min_sdk"):
            _require_nonnegative_number(target, key, "game.json installed target")
        signatures = target.get("signatures")
        if not isinstance(signatures, list) or not signatures:
            raise ApiError(422, "game.json installed target signatures are invalid")
        for signature in signatures:
            if not isinstance(signature, dict):
                raise ApiError(422, "game.json installed target signature is invalid")
            _require_nonempty_string(signature, "certificate_base64",
                                     "game.json installed target signature")
            _require_metadata_hash(signature, "sha256",
                                   "game.json installed target signature")
    target_packages = [target["package_name"] for target in targets]
    if set(target_packages) != set(selected_packages):
        raise ApiError(422, "app.json selected packages do not match game.json")
    config = _read_zip_json(archive, "config/effective.json", maximum_json_bytes)
    _require_nonempty_string(config, "config_id", "config/effective.json")
    _require_nonnegative_number(config, "schema_version", "config/effective.json")
    _require_nonnegative_number(config, "config_version", "config/effective.json")
    for key in ("issued_at_millis", "expires_at_millis", "min_shell_version",
                "minimum_game_version", "maximum_game_version"):
        _require_nonnegative_number(config, key, "config/effective.json")
    _require_nonempty_string(config, "target_package", "config/effective.json")
    _require_metadata_hash(config, "signed_payload_sha256", "config/effective.json")
    _require_nonempty_string(config, "dictionary_id", "config/effective.json")
    _require_nonnegative_number(config, "dictionary_version", "config/effective.json")
    _require_metadata_hash(config, "dictionary_payload_sha256", "config/effective.json")
    for key in ("compatibility_profiles", "compact_catalog", "compact_registry",
                "pool_catalog"):
        if not isinstance(config.get(key), dict) or not config[key]:
            raise ApiError(422, f"config/effective.json has invalid {key}")
    consent = _read_zip_json(archive, "consent.json", maximum_json_bytes)
    if consent.get("consent_scope") != "complete_unredacted_yka_diagnostic_upload_v4":
        raise ApiError(422, "consent.json consent_scope is invalid")
    _require_boolean(consent, "accepted", "consent.json", True)
    _require_nonnegative_number(consent, "accepted_at_epoch_ms", "consent.json")
    if consent.get("disclosure_version") != 4:
        raise ApiError(422, "consent.json disclosure_version is invalid")
    _require_nonempty_string(consent, "consented_primary_host", "consent.json")
    primary_port = _require_integer(consent, "consented_primary_port", "consent.json")
    if not 1 <= primary_port <= 65535:
        raise ApiError(422, "consent.json consented_primary_port is invalid")
    fallback_host = consent.get("consented_fallback_host")
    fallback_port = _require_integer(consent, "consented_fallback_port", "consent.json")
    if not ((fallback_host == "" and fallback_port == 0)
            or (isinstance(fallback_host, str) and fallback_host.strip()
                and 1 <= fallback_port <= 65535)):
        raise ApiError(422, "consent.json fallback endpoint is invalid")
    capture_scope = consent.get("capture_scope")
    if not isinstance(capture_scope, dict):
        raise ApiError(422, "consent.json is missing capture_scope")
    if capture_scope.get("scope") != "selected_android_uid":
        raise ApiError(422, "consent.json capture_scope is invalid")
    scoped_packages = _require_string_list(capture_scope, "selected_packages",
                                           "consent.json capture_scope")
    if set(scoped_packages) != set(selected_packages):
        raise ApiError(422, "consent.json capture scope does not match app.json")
    for key in ("unrelated_device_data_collection_possible", "includes_full_raw_pcapng",
                "includes_device_app_game_config_metadata", "analysis_succeeded",
                "includes_runtime_logs_and_exceptions", "redacted"):
        _require_boolean(consent, key, "consent.json")
    _require_boolean(consent, "includes_full_raw_pcapng", "consent.json", True)
    _require_boolean(consent, "includes_device_app_game_config_metadata", "consent.json", True)
    _require_boolean(consent, "includes_runtime_logs_and_exceptions", "consent.json", True)
    _require_boolean(consent, "redacted", "consent.json", False)
    if consent.get("raw_part_retention_policy") != "no_time_based_expiry":
        raise ApiError(422, "consent.json raw part retention policy is invalid")
    if consent.get("completed_bundle_retention_policy") != "no_time_based_expiry":
        raise ApiError(422, "consent.json completed bundle retention policy is invalid")
    _require_boolean(consent, "user_deletion_supported", "consent.json", False)
    analysis_succeeded = manifest.get("analysis_status") == "success"
    _require_boolean(consent, "analysis_succeeded", "consent.json", analysis_succeeded)
    _require_boolean(consent, "includes_protocol_analysis_and_import_code", "consent.json",
                     analysis_succeeded)

    analysis = _read_zip_json(archive, "analysis-report.json", maximum_json_bytes)
    expected_analysis_status = "readable" if analysis_succeeded else "failed"
    if analysis.get("analysis_status") != expected_analysis_status:
        raise ApiError(422, "analysis-report.json status does not match manifest")
    if analysis_succeeded and analysis.get("export_allowed") is not True:
        raise ApiError(422, "successful analysis-report.json is not exportable")
    if not analysis_succeeded:
        _require_nonempty_string(analysis, "failure_reason", "analysis-report.json")


def validate_archive(path: Path, expected_manifest_hash: str, settings: Settings,
                     expected_session_id: str | None = None) -> None:
    try:
        with zipfile.ZipFile(path) as archive:
            infos = archive.infolist()
            if not infos or len(infos) > settings.max_entries: raise ApiError(422, "archive has an invalid file count")
            names = [require_safe_archive_path(item.filename, "archive path") for item in infos]
            if len(names) != len(set(names)) or len(names) != len({name.casefold() for name in names}):
                raise ApiError(422, "archive has duplicate paths")
            for item in infos:
                mode = item.external_attr >> 16
                if mode & 0o170000 == 0o120000:
                    raise ApiError(422, "archive contains an unsafe path")
                if item.compress_type not in ZIP_METHODS:
                    raise ApiError(422, "archive entry uses an unsupported compression method")
            total = 0
            auxiliary_total = 0
            for item in infos:
                if item.file_size > settings.max_file_bytes:
                    raise ApiError(422, "archive entry exceeds single-file limit")
                if item.filename == "capture.pcapng":
                    if item.file_size > settings.max_capture_bytes:
                        raise ApiError(422, "capture.pcapng exceeds its server limit")
                else:
                    auxiliary_total += item.file_size
                    if auxiliary_total > settings.max_auxiliary_bytes:
                        raise ApiError(422, "archive auxiliary files exceed their server limit")
                if item.file_size and (item.compress_size <= 0 or item.file_size > item.compress_size * settings.max_compression_ratio):
                    raise ApiError(422, "archive entry exceeds compression-ratio limit")
                total += item.file_size
                if total > settings.max_uncompressed_bytes:
                    raise ApiError(422, "archive expands beyond server limit")
            if "manifest.json" not in names:
                raise ApiError(422, "archive is missing manifest.json")
            manifest_info = archive.getinfo("manifest.json")
            if manifest_info.file_size > settings.max_manifest_bytes:
                raise ApiError(422, "manifest.json exceeds its server limit")
            manifest = _read_zip_json(archive, "manifest.json", settings.max_manifest_bytes,
                                      expected_manifest_hash)
            entries = manifest.get("files")
            if not isinstance(entries, list): raise ApiError(422, "manifest file list is invalid")
            analysis_status = manifest.get("analysis_status")
            if not isinstance(analysis_status, str) or analysis_status not in {"success", "failed"}:
                raise ApiError(422, "manifest analysis status is invalid")
            if analysis_status == "failed":
                failure_reason = manifest.get("failure_reason")
                if not isinstance(failure_reason, str) or not failure_reason.strip():
                    raise ApiError(422, "failed analysis is missing its failure reason")
                if SUCCESS_ONLY_ARCHIVE_PATHS.intersection(names):
                    raise ApiError(422, "failed analysis archive must not include exports")
            required = set(CORE_REQUIRED_ARCHIVE_PATHS)
            if analysis_status == "success": required.update(SUCCESS_ONLY_ARCHIVE_PATHS)
            required.add("manifest.json")
            if not required.issubset(names):
                raise ApiError(422, "archive is missing required diagnostic files")

            expected: dict[str, dict[str, Any]] = {}
            expected_casefolded: set[str] = set()
            for entry in entries:
                if not isinstance(entry, dict):
                    raise ApiError(422, "manifest file entry must be an object")
                entry_path = require_safe_archive_path(entry.get("path"), "manifest file path")
                if entry_path == "manifest.json":
                    raise ApiError(422, "manifest file list cannot include manifest.json")
                folded_path = entry_path.casefold()
                if entry_path in expected or folded_path in expected_casefolded:
                    raise ApiError(422, "manifest file list has duplicate paths")
                size = entry.get("sizeBytes")
                if not isinstance(size, int) or isinstance(size, bool) or size < 0:
                    raise ApiError(422, f"manifest size is invalid for {entry_path}")
                digest = entry.get("sha256")
                if not isinstance(digest, str) or not SAFE_HASH.fullmatch(digest):
                    raise ApiError(422, f"manifest SHA-256 is invalid for {entry_path}")
                expected[entry_path] = entry
                expected_casefolded.add(folded_path)

            if set(expected) != set(names) - {"manifest.json"}:
                raise ApiError(422, "manifest file list does not match archive contents")
            remaining_total = settings.max_uncompressed_bytes - manifest_info.file_size
            remaining_auxiliary = settings.max_auxiliary_bytes - manifest_info.file_size
            for name in sorted(expected):
                entry, info = expected[name], archive.getinfo(name)
                if entry["sizeBytes"] != info.file_size:
                    raise ApiError(422, f"manifest does not validate {name}")
                limit = min(settings.max_file_bytes, remaining_total)
                if name == "capture.pcapng":
                    size, digest = _consume_zip_entry(
                        archive, info, min(limit, settings.max_capture_bytes),
                        lambda read: _validate_capture(read, info.file_size))
                else:
                    size, digest = _consume_zip_entry(archive, info, min(limit, remaining_auxiliary))
                    remaining_auxiliary -= size
                remaining_total -= size
                if entry["sha256"] != digest:
                    raise ApiError(422, f"manifest does not validate {name}")
            validate_metadata(archive, manifest, settings.max_metadata_json_bytes,
                              expected_session_id)
    except ApiError:
        raise
    except zipfile.BadZipFile as error:
        raise ApiError(422, "uploaded archive is not a valid ZIP") from error
    except (KeyError, TypeError, ValueError, OverflowError, NotImplementedError, RuntimeError, OSError, zlib.error) as error:
        raise ApiError(422, "uploaded archive has an invalid structure") from error


class Store:
    def __init__(self, settings: Settings):
        self.s = settings
        self.lock_path = self.s.state / "collector.lock"

    @contextlib.contextmanager
    def locked(self):
        self.s.state.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(self.lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            if fcntl is not None: fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            if fcntl is not None: fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

    def _quota(self) -> dict[str, Any]: return read_json(self.s.state / "quota.json", {"days": {}})
    def _save_quota(self, value: dict[str, Any]) -> None: atomic_json(self.s.state / "quota.json", value)
    def _mappings(self) -> dict[str, Any]: return read_json(self.s.state / "idempotency.json", {})
    def _save_mappings(self, value: dict[str, Any]) -> None: atomic_json(self.s.state / "idempotency.json", value)

    @staticmethod
    def _idempotency_hash(identity: str, value: str) -> str:
        return hashlib.sha256((identity + "\0" + value).encode("utf-8")).hexdigest()

    @staticmethod
    def _mapping_for_upload(mappings: dict[str, Any], upload_id: str) -> tuple[str | None, dict[str, Any] | None]:
        fallback: tuple[str, dict[str, Any]] | None = None
        for key, value in mappings.items():
            if not isinstance(value, dict) or value.get("upload_id") != upload_id:
                continue
            if value.get("status") == "completed":
                return key, value
            if fallback is None:
                fallback = (key, value)
        return fallback if fallback is not None else (None, None)

    @staticmethod
    def _ack(value: Any) -> dict[str, Any] | None:
        if not isinstance(value, dict):
            return None
        case_code = value.get("case_code")
        archive_hash = value.get("archive_sha256")
        manifest_hash = value.get("manifest_sha256")
        expires = value.get("expires_at_epoch_ms")
        if not isinstance(case_code, str) or not case_code.startswith("YKA-"):
            return None
        if not isinstance(archive_hash, str) or not SAFE_HASH.fullmatch(archive_hash):
            return None
        if not isinstance(manifest_hash, str) or not SAFE_HASH.fullmatch(manifest_hash):
            return None
        if not isinstance(expires, int) or isinstance(expires, bool):
            return None
        return {
            "case_code": case_code,
            "archive_sha256": archive_hash,
            "manifest_sha256": manifest_hash,
            "expires_at_epoch_ms": expires,
        }

    @staticmethod
    def _valid_upload_state(value: Any, expected_upload_id: str | None = None) -> bool:
        if not isinstance(value, dict):
            return False
        upload_id = value.get("upload_id")
        identity = value.get("identity")
        source_identity = value.get("source_identity")
        created = value.get("created_at")
        updated = value.get("updated_at")
        expected_size = value.get("expected_size")
        received = value.get("received")
        next_part = value.get("next_part")
        if not isinstance(upload_id, str) or not SAFE_ID.fullmatch(upload_id):
            return False
        if expected_upload_id is not None and upload_id != expected_upload_id:
            return False
        if not isinstance(identity, str) or not SAFE_HASH.fullmatch(identity):
            return False
        if not isinstance(source_identity, str) or not SAFE_HASH.fullmatch(source_identity):
            return False
        if not isinstance(created, (int, float)) or isinstance(created, bool):
            return False
        if not isinstance(updated, (int, float)) or isinstance(updated, bool):
            return False
        if not isinstance(expected_size, int) or isinstance(expected_size, bool) or expected_size < 1:
            return False
        if not isinstance(received, int) or isinstance(received, bool) or not 0 <= received <= expected_size:
            return False
        if not isinstance(next_part, int) or isinstance(next_part, bool) or next_part < 0:
            return False
        if "chunk_size_bytes" in value:
            limit = value["chunk_size_bytes"]
            if type(limit) is not int or not 1 <= limit <= HARD_MAX_CHUNK_BYTES:
                return False
        inherited = value.get("inherited_bytes", 0)
        if type(inherited) is not int or not 0 <= inherited <= received:
            return False
        for key in ("archive_sha256", "manifest_sha256", "idempotency_hash", "request_hash"):
            item = value.get(key)
            if not isinstance(item, str) or not SAFE_HASH.fullmatch(item):
                return False
        chunks = value.get("chunks", [])
        return isinstance(chunks, list)

    def _find_case_ack(self, upload_id: str) -> dict[str, Any] | None:
        if not self.s.cases.exists():
            return None
        for case in self.s.cases.iterdir():
            if not case.is_dir() or case.name.startswith("."):
                continue
            try:
                manifest = read_json(case / "manifest.json", None)
            except ApiError:
                continue
            if not isinstance(manifest, dict) or manifest.get("upload_id") != upload_id:
                continue
            ack = self._ack(manifest)
            if ack is not None and (case / "bundle.zip").is_file():
                return ack
        return None

    @staticmethod
    def _release_reservation(quota: dict[str, Any], upload_id: str, *,
                             retained_bytes: int | None = None) -> bool:
        changed = False
        days = quota.get("days", {})
        if not isinstance(days, dict):
            return False
        for day in days.values():
            if not isinstance(day, dict):
                continue
            counters = [entry for key, entry in day.items() if key != "_ips"]
            ips = day.get("_ips")
            if isinstance(ips, dict):
                counters.extend(ips.values())
            for entry in counters:
                if not isinstance(entry, dict):
                    continue
                reservations = entry.get("reservations")
                if not isinstance(reservations, dict) or upload_id not in reservations:
                    continue
                reserved = reservations.pop(upload_id)
                if retained_bytes is not None:
                    # A restored copy reserves bytes but can reuse an already charged
                    # session. An interrupted init must never refund that older slot.
                    reused = isinstance(reserved, dict) and reserved.get("reused_slot") is True
                    if reused:
                        reserved = reserved.get("bytes")
                    size = reserved if isinstance(reserved, int) and not isinstance(reserved, bool) and reserved > 0 else 0
                    if not retained_bytes and not reused:
                        sessions = entry.get("sessions", 0)
                        entry["sessions"] = max(0, sessions - 1) if isinstance(sessions, int) and not isinstance(sessions, bool) else 0
                    adjustment = retained_bytes - size
                    used = entry.get("bytes", 0)
                    entry["bytes"] = max(0, used + adjustment) if isinstance(used, int) and not isinstance(used, bool) else 0
                changed = True
        return changed

    def _complete_mapping(
        self,
        mappings: dict[str, Any],
        mapping_key: str,
        mapping: dict[str, Any],
        state: dict[str, Any],
        ack: dict[str, Any],
    ) -> None:
        for key in ("upload_id", "session_id", "identity", "source_identity", "request_hash", "expected_size", "archive_sha256", "manifest_sha256", "remaining", "chunk_size_bytes"):
            if key in state:
                mapping[key] = state[key]
        mapping["status"] = "completed"
        mapping["ack"] = ack
        mapping["chunks"] = list(state.get("chunks", mapping.get("chunks", [])))
        mapping["completed_at"] = time.time()
        mappings[mapping_key] = mapping

    def _chunk_size(self, state: dict[str, Any]) -> int:
        if "chunk_size_bytes" in state:
            return state["chunk_size_bytes"]
        # Pre-1.8 sessions did not persist the negotiated size. Android writes a
        # full chunk first unless it is also the last chunk. Old short writes
        # are bounded by the largest acknowledged part, never by a new default.
        sizes = [c["size"] for c in state.get("chunks", [])
                 if isinstance(c, dict) and type(c.get("size")) is int
                 and 0 < c["size"] <= HARD_MAX_CHUNK_BYTES]
        # A short final part alone cannot establish the negotiated buffer size.
        largest = max(sizes, default=0)
        if not largest or (len(sizes) == 1 and largest == state.get("expected_size")):
            return max(self.s.chunk_bytes, largest)
        return max(min(self.s.chunk_bytes, 16 * 1024), largest)

    def _initialize_response(self, mapping: dict[str, Any], *,
                             state: dict[str, Any] | None = None) -> dict[str, Any]:
        response: dict[str, Any] = {
            "upload_id": mapping["upload_id"],
            "chunk_size_bytes": self._chunk_size(state if state is not None else mapping),
            "remaining_daily_uploads": mapping.get("remaining", 0),
        }
        ack = self._ack(mapping.get("ack"))
        if mapping.get("status") == "completed" and ack is not None:
            response["completed"] = True
            response["commit_ack"] = ack
        elif state is not None:
            response["received_bytes"] = state["received"]
            response["next_part"] = state["next_part"]
        else:
            raise ApiError(500, "upload progress is unavailable")
        return response

    def _identity(self, headers: http.client.HTTPMessage) -> str:
        """Return only a server-side hash of the mandatory stable install token."""
        token = headers.get("X-YKA-Install-Token")
        if not token or not 32 <= len(token) <= 256 or not token.isascii():
            raise ApiError(401, "X-YKA-Install-Token is required")
        return hashlib.sha256(token.encode("ascii", "strict")).hexdigest()

    @staticmethod
    def _source_identity(source_ip: str) -> str:
        try:
            normalized = str(ipaddress.ip_address(source_ip))
        except ValueError as error:
            raise ApiError(400, "source IP is invalid") from error
        return hashlib.sha256(normalized.encode("ascii")).hexdigest()

    @staticmethod
    def _quota_counter(day: dict[str, Any], key: str, label: str) -> dict[str, Any]:
        value = day.setdefault(key, {"sessions": 0, "bytes": 0, "reservations": {}})
        if not isinstance(value, dict):
            raise ApiError(500, f"collector {label} quota is unreadable")
        sessions, byte_count, reservations = value.get("sessions"), value.get("bytes"), value.get("reservations")
        if (not isinstance(sessions, int) or isinstance(sessions, bool) or sessions < 0
                or not isinstance(byte_count, int) or isinstance(byte_count, bool) or byte_count < 0
                or not isinstance(reservations, dict)):
            raise ApiError(500, f"collector {label} quota is unreadable")
        return value

    def _session_expired(self, state: dict[str, Any], now: float | None = None) -> bool:
        now = time.time() if now is None else now
        if state.get("status") == "finalizing":
            return False
        return (now - state["created_at"] > self.s.session_seconds
                or now - state["updated_at"] > self.s.session_idle_seconds)

    @staticmethod
    def _part_archive_size(part: Path) -> int:
        try:
            return (part / "archive.zip.part").stat().st_size
        except FileNotFoundError:
            return 0

    def _remember_partial(self, mappings: dict, key: str, part: Path, state: dict | None) -> None:
        # Keep only a time-limited index. The expired upload ID cannot accept
        # writes, and retained files remain immutable even after a new admission.
        if (not self._valid_upload_state(state, part.name) or not state["received"]
                or state.get("status") != "uploading" or state["idempotency_hash"] != key
                or (part / "retention.json").exists()
                or not self._session_expired(state)):
            mappings.pop(key, None)
            return
        mappings[key]["status"] = "expired"
        mappings[key]["resume_until"] = state["updated_at"] + self.s.metadata_retention_seconds

    @staticmethod
    def _can_restore(mapping: dict, now: float) -> bool:
        until = mapping.get("resume_until")
        return (mapping.get("status") == "expired" and type(until) in (int, float)
                and now < until and isinstance(mapping.get("upload_id"), str)
                and SAFE_ID.fullmatch(mapping["upload_id"]) is not None)

    def _retained_prefix(self, mapping: dict, key: str) -> tuple[Path, dict] | None:
        """Recheck ownership, order and each committed byte before offering a skip."""
        if not self._can_restore(mapping, time.time()):
            return None
        directory = self.s.retained / mapping["upload_id"]
        archive = directory / "archive.zip.part"
        try:
            if directory.is_symlink() or archive.is_symlink():
                return None
            marker = read_json(directory / "retention.json", {})
            state = read_json(directory / "state.json", None)
            if (not isinstance(marker, dict) or marker.get("reason") != "upload_session_expired"
                    or not self._valid_upload_state(state, mapping["upload_id"])
                    or state.get("status") != "uploading" or state["idempotency_hash"] != key
                    or any(state.get(k) != mapping.get(k) for k in
                           ("identity", "session_id", "request_hash", "expected_size",
                            "archive_sha256", "manifest_sha256"))
                    or not state["received"] or self._part_archive_size(directory) != state["received"]
                    or len(state.get("chunks", [])) != state["next_part"]):
                return None
            limit = self._chunk_size(state)
            with archive.open("rb") as source:
                for index, chunk in enumerate(state["chunks"]):
                    if (not isinstance(chunk, dict) or chunk.get("index") != index
                            or chunk.get("offset") != source.tell() or type(chunk.get("size")) is not int
                            or not 0 < chunk["size"] <= limit):
                        return None
                    data = source.read(chunk["size"])
                    if len(data) != chunk["size"] or hashlib.sha256(data).hexdigest() != chunk.get("sha256"):
                        return None
                if source.tell() != state["received"]:
                    return None
            return archive, state
        except (OSError, ApiError):
            return None

    def _expire_upload_locked(self, upload_id: str, part: Path, state: dict) -> None:
        quota = self._quota()
        mappings = self._mappings()
        quota_changed = self._release_reservation(
            quota, upload_id, retained_bytes=self._part_archive_size(part))
        mappings_changed = False
        for key, value in list(mappings.items()):
            if isinstance(value, dict) and value.get("upload_id") == upload_id and value.get("status") != "completed":
                self._remember_partial(mappings, key, part, state)
                mappings_changed = True
        if quota_changed:
            self._save_quota(quota)
        if mappings_changed:
            self._save_mappings(mappings)
        self._retain_part(part, "upload_session_expired")

    def _retain_part(self, part: Path, reason: str) -> None:
        """Move non-resumable bytes out of the active namespace without deleting them."""
        if not part.is_dir():
            return
        try:
            self.s.retained.mkdir(mode=0o700, parents=True, exist_ok=True)
            target = self.s.retained / part.name
            if target.exists():
                target = self.s.retained / f"{part.name}-{uuid.uuid4().hex[:8]}"
            atomic_json(part / "retention.json", {
                "reason": reason,
                "retained_at": datetime.now(timezone.utc).isoformat(),
                "user_deletion_supported": False,
            })
            os.replace(part, target)
            fsync_directory(self.s.retained)
        except Exception as error:
            logging.warning("failed to retain upload part %s: %s", part.name, error)

    def _recover_interrupted_finalizations(self, now: float) -> None:
        """Preserve abandoned publication artifacts and reopen their uploads."""
        for temporary in list(self.s.cases.iterdir() if self.s.cases.exists() else []):
            if (temporary.is_dir() and temporary.name.startswith(".")
                    and temporary.name.endswith(".part")):
                self._retain_part(temporary, "interrupted_case_publication")

        for part in list(self.s.parts.iterdir() if self.s.parts.exists() else []):
            if not part.is_dir():
                continue
            try:
                state = read_json(part / "state.json", None)
            except ApiError:
                continue
            if (not isinstance(state, dict)
                    or not self._valid_upload_state(state, part.name)
                    or state.get("status") != "finalizing"):
                continue
            resumed = dict(state)
            resumed["status"] = "uploading"
            resumed["updated_at"] = now
            atomic_json(part / "state.json", resumed)
            logging.warning("reopened interrupted upload finalization %s", part.name)

    def _storage_usage_bytes(self) -> int:
        total = 0
        linked_files: set[tuple[int, int]] = set()
        for directory in (self.s.parts, self.s.cases, self.s.retained):
            if not directory.exists():
                continue
            for root, _, files in os.walk(directory):
                for name in files:
                    try:
                        info = (Path(root) / name).stat()
                    except OSError:
                        continue
                    if info.st_nlink > 1 and info.st_ino:
                        identity = (info.st_dev, info.st_ino)
                        if identity in linked_files:
                            continue
                        linked_files.add(identity)
                    total += info.st_size
                    if total > self.s.max_storage_bytes:
                        return total
        return total

    def _reserved_storage_bytes(self) -> int:
        total = 0
        quota = self._quota()
        for day in quota.get("days", {}).values():
            if not isinstance(day, dict):
                continue
            global_entry = day.get("_global")
            reservations = global_entry.get("reservations") if isinstance(global_entry, dict) else None
            if not isinstance(reservations, dict):
                continue
            for upload_id, expected in reservations.items():
                if isinstance(expected, dict) and expected.get("reused_slot") is True:
                    expected = expected.get("bytes")
                if not isinstance(expected, int) or isinstance(expected, bool) or expected <= 0:
                    continue
                received = 0
                try:
                    state = read_json(self.s.parts / str(upload_id) / "state.json", None)
                    if isinstance(state, dict):
                        candidate = state.get("received")
                        if isinstance(candidate, int) and not isinstance(candidate, bool):
                            received = min(max(candidate, 0), expected)
                except ApiError:
                    pass
                total += expected - received
        return total

    def _check_disk_waterline(self, incoming: int = 0, *, directory: Path | None = None) -> None:
        usage = shutil.disk_usage(self.s.root if directory is None else directory)
        minimum = getattr(self.s, "min_free_bytes", 0)
        if usage.free < minimum or usage.free - incoming < minimum:
            raise ApiError(507, "collector disk waterline reached")

    def initialize(self, body: dict[str, Any], headers: http.client.HTTPMessage, source_ip: str = "127.0.0.1") -> dict[str, Any]:
        idem = require_id(headers.get("Idempotency-Key"), "Idempotency-Key")
        if body.get("idempotency_key") != idem: raise ApiError(400, "idempotency key header/body mismatch")
        session_id = require_id(body.get("session_id"), "session_id")
        archive_size = body.get("archive_size_bytes")
        if not isinstance(archive_size, int) or isinstance(archive_size, bool) or archive_size < 1 or archive_size > self.s.max_archive_bytes:
            raise ApiError(413, "archive_size_bytes exceeds server limit")
        archive_hash = require_hash(body.get("archive_sha256"), "archive_sha256")
        manifest_hash = require_hash(body.get("manifest_sha256"), "manifest_sha256")
        identity = self._identity(headers)
        source_identity = self._source_identity(source_ip)
        request_hash = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        mapping_key = self._idempotency_hash(identity, idem)
        with self.locked():
            mappings = self._mappings()
            quota = self._quota()
            existing = mappings.get(mapping_key)
            if existing:
                if not isinstance(existing, dict) or existing.get("identity") != identity:
                    raise ApiError(409, "idempotency mapping is invalid")
                if existing.get("request_hash") != request_hash: raise ApiError(409, "idempotency key was reused with different data")
                ack = self._ack(existing.get("ack"))
                if existing.get("status") == "completed" and ack is not None:
                    if self._release_reservation(quota, existing["upload_id"]):
                        self._save_quota(quota)
                    return self._initialize_response(existing)
            if existing and existing.get("status") != "expired":
                part = self.s.parts / existing["upload_id"]
                try:
                    state = read_json(part / "state.json", None)
                except ApiError:
                    state = None
                resumable = (
                    self._valid_upload_state(state, existing["upload_id"])
                    and state.get("status") in ("uploading", "finalizing")
                    and state["identity"] == identity
                    and state["idempotency_hash"] == mapping_key
                    and state["request_hash"] == request_hash
                    and state.get("session_id") == session_id
                    and state["expected_size"] == archive_size
                    and state["archive_sha256"] == archive_hash
                    and state["manifest_sha256"] == manifest_hash
                    and bool(state["next_part"]) == bool(state["received"])
                    and state["next_part"] <= state["received"]
                    and not (part / "retention.json").exists()
                    and not self._session_expired(state)
                    and self._part_archive_size(part) >= state["received"]
                )
                if resumable and state.get("status") != "finalizing":
                    if "chunk_size_bytes" not in state:
                        state["chunk_size_bytes"] = self._chunk_size(state)
                        atomic_json(part / "state.json", state)
                    return self._initialize_response(existing, state=state)
                recovered = self._find_case_ack(existing["upload_id"])
                if recovered is not None:
                    self._complete_mapping(mappings, mapping_key, existing, state if isinstance(state, dict) else {}, recovered)
                    self._save_mappings(mappings)
                    if self._release_reservation(quota, existing["upload_id"]):
                        self._save_quota(quota)
                    shutil.rmtree(part, ignore_errors=True)
                    return self._initialize_response(existing)
                if resumable:
                    # A finalizer that has not committed yet still owns the part.
                    return self._initialize_response(existing, state=state)

                # A stale mapping must not retain a daily reservation forever. Save
                # the quota release before removing the mapping so a crash can only
                # cause another harmless release attempt, never a leaked reservation.
                if self._release_reservation(
                        quota, existing["upload_id"], retained_bytes=self._part_archive_size(part)):
                    self._save_quota(quota)
                self._remember_partial(mappings, mapping_key, part, state)
                self._save_mappings(mappings)
                self._retain_part(part, "upload_session_expired")

            # One UTC sample governs both the charged day and the retry deadline.
            now = datetime.now(timezone.utc)
            day_key = now.strftime("%Y-%m-%d")
            retry_after = 86400 - (now.hour * 3600 + now.minute * 60 + now.second)
            day = quota.setdefault("days", {}).setdefault(day_key, {})
            if not isinstance(day, dict):
                raise ApiError(500, "collector daily quota is unreadable")
            entry = self._quota_counter(day, identity, "installation")
            global_entry = self._quota_counter(day, "_global", "global")
            ip_entries = day.setdefault("_ips", {})
            if not isinstance(ip_entries, dict):
                raise ApiError(500, "collector IP quota is unreadable")
            source_entry = ip_entries.setdefault(source_identity, {"sessions": 0, "bytes": 0, "reservations": {}})
            if not isinstance(source_entry, dict):
                raise ApiError(500, "collector IP quota is unreadable")
            source_entry = self._quota_counter(ip_entries, source_identity, "IP")
            self._check_disk_waterline(archive_size)
            if self._storage_usage_bytes() + self._reserved_storage_bytes() + archive_size > self.s.max_storage_bytes:
                raise ApiError(507, "collector storage limit reached")
            previous = mappings.get(mapping_key)
            prefix = self._retained_prefix(previous, mapping_key) if previous else None
            # A verified continuation of the same logical upload can only reuse
            # its original daily slot on the same installation, IP and UTC day.
            # Reserve the entire new copy against byte and storage ceilings.
            counters = (entry, global_entry, source_entry)
            same_slot = (prefix is not None and prefix[1].get("quota_day") == day_key
                         and prefix[1]["source_identity"] == source_identity
                         and prefix[1]["received"] > prefix[1].get("inherited_bytes", 0)
                         and all(c["sessions"] > 0 for c in counters))
            sessions = 0 if same_slot else 1
            if entry["sessions"] + sessions > self.s.daily_sessions:
                raise ApiError(429, "daily upload limit reached", retry_after, 0)
            if entry["bytes"] + archive_size > self.s.daily_bytes:
                raise ApiError(429, "daily upload byte limit reached", retry_after, self.s.daily_sessions - entry["sessions"])
            if global_entry["sessions"] + sessions > self.s.global_daily_sessions:
                raise ApiError(429, "global daily upload limit reached", retry_after, 0)
            if global_entry["bytes"] + archive_size > self.s.global_daily_bytes:
                raise ApiError(429, "global daily upload byte limit reached", retry_after, 0)
            if source_entry["sessions"] + sessions > self.s.ip_daily_sessions:
                raise ApiError(429, "source IP daily upload limit reached", retry_after, 0)
            if source_entry["bytes"] + archive_size > self.s.ip_daily_bytes:
                raise ApiError(429, "source IP daily upload byte limit reached", retry_after, 0)
            upload_id = uuid.uuid4().hex
            for counter in counters:
                counter["sessions"] += sessions
                counter["bytes"] += archive_size
                counter["reservations"][upload_id] = (
                    {"bytes": archive_size, "reused_slot": True} if same_slot else archive_size)
            remaining = self.s.daily_sessions - entry["sessions"]
            self._save_quota(quota)
            part = self.s.parts / upload_id
            state = {
                "upload_id": upload_id,
                "session_id": session_id,
                "identity": identity,
                "source_identity": source_identity,
                "quota_day": day_key,
                "created_at": time.time(),
                "updated_at": time.time(),
                "expected_size": archive_size,
                "chunk_size_bytes": self.s.chunk_bytes,
                "archive_sha256": archive_hash,
                "manifest_sha256": manifest_hash,
                "received": 0,
                "next_part": 0,
                "idempotency_hash": mapping_key,
                "request_hash": request_hash,
                "remaining": remaining,
                "status": "uploading",
                "chunks": [],
            }
            mapping = {
                "upload_id": upload_id,
                "session_id": session_id,
                "identity": identity,
                "source_identity": source_identity,
                "request_hash": request_hash,
                "remaining": remaining,
                "expected_size": archive_size,
                "archive_sha256": archive_hash,
                "manifest_sha256": manifest_hash,
                "status": "uploading",
            }
            try:
                part.mkdir(mode=0o700)
                if prefix is not None:
                    source, saved = prefix
                    with source.open("rb") as src, (part / "archive.zip.part").open("xb") as dst:
                        shutil.copyfileobj(src, dst, MIB)
                        dst.flush()
                        os.fsync(dst.fileno())
                        if dst.tell() != saved["received"]:
                            raise ApiError(500, "retained upload changed during recovery")
                    state.update(received=saved["received"], next_part=saved["next_part"],
                                 chunks=saved["chunks"], inherited_bytes=saved["received"],
                                 chunk_size_bytes=self._chunk_size(saved))
                    fsync_directory(part)
                atomic_json(part / "state.json", state)
                mappings[mapping_key] = mapping
                self._save_mappings(mappings)
            except BaseException:
                self._release_reservation(quota, upload_id, retained_bytes=0)
                with contextlib.suppress(Exception): self._save_quota(quota)
                shutil.rmtree(part, ignore_errors=True)
                raise
            return self._initialize_response(mapping, state=state)

    def _state(self, upload_id: str, identity: str | None = None) -> tuple[Path, dict[str, Any]]:
        upload_id = require_id(upload_id, "upload_id")
        part = self.s.parts / upload_id
        state = read_json(part / "state.json", None)
        state_invalid = isinstance(state, dict) and not self._valid_upload_state(state, upload_id)
        if not isinstance(state, dict) or state_invalid:
            _, mapping = self._mapping_for_upload(self._mappings(), upload_id)
            ack = self._ack(mapping.get("ack")) if isinstance(mapping, dict) else None
            if isinstance(mapping, dict) and mapping.get("status") == "completed" and ack is not None:
                state = dict(mapping)
                state["status"] = "completed"
                state["ack"] = ack
            elif state_invalid:
                raise ApiError(500, "upload state is invalid")
            else:
                raise ApiError(404, "upload was not found")
        if identity is not None and identity != state["identity"]:
            raise ApiError(401, "installation token does not own this upload")
        if state.get("status") != "completed" and self._session_expired(state):
            self._expire_upload_locked(upload_id, part, state)
            raise ApiError(408, "upload session expired")
        return part, state

    def _verify_completed_chunk(self, state: dict[str, Any], index: int, offset: int, data: bytes, digest: str) -> None:
        chunks = state.get("chunks")
        if isinstance(chunks, list) and index < len(chunks) and isinstance(chunks[index], dict):
            expected = chunks[index]
            if expected.get("index") == index and expected.get("offset") == offset and expected.get("size") == len(data) and expected.get("sha256") == digest:
                return
            raise ApiError(409, "replayed chunk differs from committed bytes")
        ack = self._ack(state.get("ack"))
        case = self.s.cases / ack["case_code"] / "bundle.zip" if ack is not None else None
        if case is None or not case.is_file():
            raise ApiError(410, "completed upload payload is unavailable")
        if offset + len(data) > case.stat().st_size:
            raise ApiError(409, "replayed chunk is outside committed range")
        with case.open("rb") as source:
            source.seek(offset)
            if source.read(len(data)) != data:
                raise ApiError(409, "replayed chunk differs from committed bytes")

    def _check_chunk(self, state: dict[str, Any], index: int, offset: int, size: int) -> None:
        chunk_size = self._chunk_size(state)
        if not 1 <= size <= chunk_size:
            raise ApiError(413, "invalid chunk size")
        if state.get("status") == "completed":
            return
        if state.get("status") != "uploading":
            raise ApiError(409, "upload is not accepting chunks")
        expected_size = state["expected_size"]
        maximum_parts = (expected_size + chunk_size - 1) // chunk_size
        if index >= maximum_parts:
            raise ApiError(400, "chunk index exceeds archive bounds")
        next_part, received = state["next_part"], state["received"]
        if index < next_part:
            if offset + size > received:
                raise ApiError(409, "replayed chunk is outside committed range")
        elif index != next_part or offset != received or received + size > expected_size:
            raise ApiError(409, "chunk order or offset is invalid")

    def preflight_chunk(self, upload_id: str, index: int, offset: int, size: int,
                        headers: http.client.HTTPMessage) -> None:
        if size < 1:
            raise ApiError(413, "invalid chunk size")
        identity = self._identity(headers)
        with self.locked():
            _, state = self._state(upload_id, identity)
            self._check_chunk(state, index, offset, size)

    def preflight_finalize(self, upload_id: str, headers: http.client.HTTPMessage) -> None:
        identity = self._identity(headers)
        with self.locked():
            self._state(upload_id, identity)

    def put_chunk(self, upload_id: str, index: int, offset: int, data: bytes, digest: str,
                  headers: http.client.HTTPMessage, source_ip: str = "127.0.0.1") -> None:
        if index < 0 or offset < 0: raise ApiError(400, "invalid chunk position")
        if not 1 <= len(data) <= HARD_MAX_CHUNK_BYTES: raise ApiError(413, "invalid chunk size")
        digest = require_hash(digest, "X-YKA-Chunk-SHA256")
        if hashlib.sha256(data).hexdigest() != digest:
            raise ApiError(422, "chunk SHA-256 mismatch")
        identity = self._identity(headers)
        with self.locked():
            part, state = self._state(upload_id, identity)
            self._check_chunk(state, index, offset, len(data))
            if state.get("status") == "completed":
                self._verify_completed_chunk(state, index, offset, data, digest)
                return
            archive = part / "archive.zip.part"
            next_part, received = state["next_part"], state["received"]
            if archive.exists():
                with archive.open("r+b") as destination:
                    destination.seek(0, os.SEEK_END)
                    stored = destination.tell()
                    if stored < received:
                        raise ApiError(500, "upload archive is shorter than committed state")
                    if stored > received:
                        destination.truncate(received)
                        destination.flush()
                        os.fsync(destination.fileno())
            elif received:
                raise ApiError(500, "upload archive is missing committed bytes")
            if index < next_part:
                chunks = state.get("chunks")
                if isinstance(chunks, list) and index < len(chunks) and isinstance(chunks[index], dict):
                    expected = chunks[index]
                    if expected.get("offset") != offset or expected.get("size") != len(data) or expected.get("sha256") != digest:
                        raise ApiError(409, "replayed chunk differs from committed bytes")
                    return
                with archive.open("rb") as source:
                    source.seek(offset)
                    if source.read(len(data)) != data: raise ApiError(409, "replayed chunk differs from committed bytes")
                return
            if self._storage_usage_bytes() + len(data) > self.s.max_storage_bytes:
                raise ApiError(507, "collector storage limit reached")
            with archive.open("r+b" if archive.exists() else "w+b") as destination:
                self._check_disk_waterline(len(data))
                destination.seek(0, os.SEEK_END)
                stored = destination.tell()
                if stored < received:
                    raise ApiError(500, "upload archive is shorter than committed state")
                if stored > received:
                    destination.truncate(received)
                    destination.flush()
                    os.fsync(destination.fileno())
                destination.seek(received)
                try:
                    destination.write(data)
                    destination.flush()
                    os.fsync(destination.fileno())
                except OSError as error:
                    with contextlib.suppress(OSError):
                        destination.truncate(received)
                        destination.flush()
                        os.fsync(destination.fileno())
                    raise ApiError(507, "collector could not persist upload chunk") from error
            updated = dict(state)
            updated["chunk_size_bytes"] = self._chunk_size(state)
            chunks = list(state.get("chunks", []))
            chunks.append({"index": index, "offset": offset, "size": len(data), "sha256": digest})
            updated["chunks"] = chunks
            updated["received"] = received + len(data)
            updated["next_part"] = next_part + 1
            updated["updated_at"] = time.time()
            try:
                atomic_json(part / "state.json", updated)
            except BaseException:
                # State publication is the commit point. If it fails, put the
                # append back exactly where it started so a retry cannot inherit
                # bytes that the state machine never acknowledged.
                with archive.open("r+b") as destination:
                    destination.truncate(received)
                    destination.flush()
                    os.fsync(destination.fileno())
                raise

    def _stage_case(self, temporary: Path, archive: Path, archive_size: int,
                    manifest: dict[str, Any]) -> None:
        """Stage and budget a case while the caller holds the state lock."""
        self._check_disk_waterline()
        self._check_disk_waterline(directory=self.s.cases)
        created = False
        try:
            temporary.mkdir(mode=0o700)
            created = True
            # Include the exact manifest bytes along with other pending uploads.
            atomic_json(temporary / "manifest.json", manifest)
            usage = self._storage_usage_bytes() + self._reserved_storage_bytes()
            if usage > self.s.max_storage_bytes:
                raise ApiError(507, "collector storage limit reached")
            bundle = temporary / "bundle.zip"
            try:
                os.link(archive, bundle)
            except OSError:
                # A copy needs space for both archives until the case is committed.
                # Keep the lock through the copy so other writes see its real cost.
                self._check_disk_waterline(archive_size, directory=self.s.cases)
                if usage + archive_size > self.s.max_storage_bytes:
                    raise ApiError(507, "collector storage limit reached")
                shutil.copy2(archive, bundle)
                with bundle.open("r+b") as copied:
                    os.fsync(copied.fileno())
            self._check_disk_waterline()
            self._check_disk_waterline(directory=self.s.cases)
            # A setgid cases root opts into sharing with the case reader group.
            case_root = self.s.cases.stat()
            if os.name == "posix" and case_root.st_mode & stat.S_ISGID:
                for published in (bundle, temporary / "manifest.json"):
                    os.chown(published, -1, case_root.st_gid)
                    published.chmod(0o640)
                # The case inherits its group from the parent. A sealed case only
                # needs reader traversal; the systemd service forbids setting setgid.
                temporary.chmod(0o750)
        except BaseException as error:
            if created:
                shutil.rmtree(temporary, ignore_errors=True)
            if isinstance(error, OSError) and error.errno in (errno.ENOSPC, errno.EDQUOT):
                raise ApiError(507, "collector could not stage case publication") from error
            raise

    def finalize(self, upload_id: str, body: dict[str, Any], headers: http.client.HTTPMessage,
                 source_ip: str = "127.0.0.1") -> dict[str, Any]:
        """Fence the upload under the state lock, then validate ZIP bytes without it."""
        identity = self._identity(headers)
        with self.locked():
            part, state = self._state(upload_id, identity)
            expected_hash = require_hash(body.get("archive_sha256"), "archive_sha256")
            expected_manifest = require_hash(body.get("manifest_sha256"), "manifest_sha256")
            if expected_hash != state["archive_sha256"] or expected_manifest != state["manifest_sha256"]:
                raise ApiError(409, "finalize hashes do not match init")
            if state.get("status") == "completed":
                ack = self._ack(state.get("ack"))
                if ack is None:
                    raise ApiError(500, "completed upload ACK is unreadable")
                return ack
            recovered = self._find_case_ack(upload_id)
            if recovered is not None:
                mappings = self._mappings()
                mapping_key, mapping = self._mapping_for_upload(mappings, upload_id)
                mapping_key = mapping_key or state.get("idempotency_hash")
                if not isinstance(mapping_key, str) or not SAFE_HASH.fullmatch(mapping_key):
                    raise ApiError(500, "upload idempotency mapping is unavailable")
                self._complete_mapping(mappings, mapping_key, mapping if isinstance(mapping, dict) else {}, state, recovered)
                self._save_mappings(mappings)
                quota = self._quota()
                if self._release_reservation(quota, upload_id):
                    self._save_quota(quota)
                shutil.rmtree(part, ignore_errors=True)
                return recovered
            if state.get("status") != "uploading":
                raise ApiError(409, "upload is already finalizing")
            archive = part / "archive.zip.part"
            if not archive.is_file() or archive.stat().st_size != state["expected_size"] or state["received"] != state["expected_size"]:
                raise ApiError(409, "upload is incomplete")
            self._check_disk_waterline()
            pending = dict(state)
            pending["status"] = "finalizing"
            pending["updated_at"] = time.time()
            atomic_json(part / "state.json", pending)

        temporary: Path | None = None
        try:
            if sha256_file(archive) != expected_hash:
                raise ApiError(422, "archive SHA-256 mismatch")
            validate_archive(archive, expected_manifest, self.s, state["session_id"])
            with self.locked():
                current_part, current = self._state(upload_id)
                if current_part != part or current.get("status") != "finalizing":
                    raise ApiError(409, "upload finalization state changed")
                mappings = self._mappings()
                mapping_key, mapping = self._mapping_for_upload(mappings, upload_id)
                mapping_key = mapping_key or current.get("idempotency_hash")
                mapping = mapping if isinstance(mapping, dict) else {}
                if not isinstance(mapping_key, str) or not SAFE_HASH.fullmatch(mapping_key):
                    raise ApiError(500, "upload idempotency mapping is unavailable")
                while True:
                    case_code = "YKA-" + secrets.token_hex(12).upper()
                    final = self.s.cases / case_code
                    staging = self.s.cases / ("." + case_code + ".part")
                    if not final.exists() and not staging.exists():
                        break
                ack = {"case_code": case_code, "archive_sha256": expected_hash,
                       "manifest_sha256": expected_manifest, "expires_at_epoch_ms": 0}
                self._stage_case(staging, archive, current["expected_size"], {
                    **ack, "upload_id": upload_id,
                    "received_at": datetime.now(timezone.utc).isoformat(),
                })
                temporary = staging
                os.replace(temporary, final)
                fsync_directory(self.s.cases)
                self._complete_mapping(mappings, mapping_key, mapping, current, ack)
                self._save_mappings(mappings)
                quota = self._quota()
                if self._release_reservation(quota, upload_id):
                    self._save_quota(quota)
                shutil.rmtree(part)
                return ack
        except BaseException:
            try:
                with self.locked():
                    if temporary is None or self._find_case_ack(upload_id) is None:
                        if temporary is not None and temporary.exists():
                            self._retain_part(temporary, "interrupted_case_publication")
                        candidate = read_json(part / "state.json", None)
                        if isinstance(candidate, dict) and candidate.get("status") == "finalizing":
                            candidate["status"] = "uploading"
                            candidate["updated_at"] = time.time()
                            atomic_json(part / "state.json", candidate)
            except Exception as recovery_error:
                logging.error("could not roll back upload finalization %s: %s",
                              upload_id, recovery_error)
            raise

    def cleanup(self, *, recover_interrupted: bool = False) -> None:
        now = time.time()
        with self.locked():
            if recover_interrupted:
                self._recover_interrupted_finalizations(now)
            quota = self._quota()
            mappings = self._mappings()
            quota_changed = False
            mappings_changed = False
            live_uploads: set[str] = set()
            pending_retention: list[tuple[Path, str]] = []
            for part in list(self.s.parts.iterdir() if self.s.parts.exists() else []):
                if not part.is_dir():
                    continue
                try:
                    state = read_json(part / "state.json", None)
                except ApiError as error:
                    logging.warning("discarding unreadable upload state %s: %s", part.name, error)
                    state = None
                upload_id = state.get("upload_id") if isinstance(state, dict) else part.name
                if not isinstance(upload_id, str) or not SAFE_ID.fullmatch(upload_id) or upload_id != part.name:
                    upload_id = part.name if SAFE_ID.fullmatch(part.name) else ""
                    state = None
                elif state is not None and not self._valid_upload_state(state, upload_id):
                    logging.warning("discarding structurally invalid upload state %s", part.name)
                    state = None
                mapping_key, mapping = self._mapping_for_upload(mappings, upload_id) if upload_id else (None, None)
                ack = self._ack(mapping.get("ack")) if isinstance(mapping, dict) else None
                if ack is None and upload_id:
                    ack = self._find_case_ack(upload_id)

                if not isinstance(state, dict):
                    if ack is not None and isinstance(mapping_key, str) and isinstance(mapping, dict):
                        self._complete_mapping(mappings, mapping_key, mapping, {}, ack)
                        mappings_changed = True
                        quota_changed |= self._release_reservation(quota, upload_id)
                    else:
                        quota_changed |= self._release_reservation(
                            quota, upload_id, retained_bytes=self._part_archive_size(part))
                        for key, value in list(mappings.items()):
                            if isinstance(value, dict) and value.get("upload_id") == upload_id and value.get("status") != "completed":
                                mappings.pop(key, None)
                                mappings_changed = True
                    pending_retention.append((part, "invalid_upload_state"))
                    continue

                if mapping is None:
                    candidate_key = state.get("idempotency_hash")
                    if isinstance(candidate_key, str) and SAFE_HASH.fullmatch(candidate_key) and isinstance(state.get("request_hash"), str):
                        mapping_key = candidate_key
                        mapping = {
                            key: state[key]
                            for key in ("upload_id", "session_id", "identity", "source_identity", "request_hash", "remaining", "expected_size", "archive_sha256", "manifest_sha256", "status")
                            if key in state
                        }
                        mappings[mapping_key] = mapping
                        mappings_changed = True

                if ack is not None and isinstance(mapping_key, str) and isinstance(mapping, dict):
                    self._complete_mapping(mappings, mapping_key, mapping, state, ack)
                    mappings_changed = True
                    quota_changed |= self._release_reservation(quota, upload_id)
                    shutil.rmtree(part, ignore_errors=True)
                    continue

                if self._session_expired(state, now):
                    quota_changed |= self._release_reservation(
                        quota, upload_id, retained_bytes=self._part_archive_size(part))
                    for key, value in list(mappings.items()):
                        if isinstance(value, dict) and value.get("upload_id") == upload_id and value.get("status") != "completed":
                            self._remember_partial(mappings, key, part, state)
                            mappings_changed = True
                    pending_retention.append((part, "upload_session_expired"))
                else:
                    live_uploads.add(upload_id)

            for key, mapping in list(mappings.items()):
                if not isinstance(mapping, dict):
                    mappings.pop(key, None)
                    mappings_changed = True
                    continue
                upload_id = mapping.get("upload_id")
                if not isinstance(upload_id, str):
                    mappings.pop(key, None)
                    mappings_changed = True
                    continue
                ack = self._ack(mapping.get("ack"))
                if mapping.get("status") == "completed" and ack is not None:
                    quota_changed |= self._release_reservation(quota, upload_id)
                    continue
                if upload_id in live_uploads:
                    continue
                if self._can_restore(mapping, now):
                    continue
                recovered = self._find_case_ack(upload_id)
                if recovered is not None:
                    self._complete_mapping(mappings, key, mapping, {}, recovered)
                    mappings_changed = True
                    quota_changed |= self._release_reservation(quota, upload_id)
                else:
                    quota_changed |= self._release_reservation(quota, upload_id, retained_bytes=0)
                    mappings.pop(key, None)
                    mappings_changed = True

            active = {
                value.get("upload_id")
                for value in mappings.values()
                if isinstance(value, dict) and value.get("status") not in ("completed", "expired")
            }
            completed = {
                value.get("upload_id")
                for value in mappings.values()
                if isinstance(value, dict) and value.get("status") == "completed"
            }
            reservations: set[str] = set()
            for day in quota.get("days", {}).values():
                if not isinstance(day, dict):
                    continue
                for entry in day.values():
                    if isinstance(entry, dict) and isinstance(entry.get("reservations"), dict):
                        reservations.update(str(item) for item in entry["reservations"])
            for day in quota.get("days", {}).values():
                if not isinstance(day, dict) or not isinstance(day.get("_ips"), dict):
                    continue
                for entry in day["_ips"].values():
                    if isinstance(entry, dict) and isinstance(entry.get("reservations"), dict):
                        reservations.update(str(item) for item in entry["reservations"])
            for upload_id in reservations:
                if upload_id in active:
                    continue
                quota_changed |= self._release_reservation(
                    quota, upload_id, retained_bytes=None if upload_id in completed else 0)

            for day_name in list(quota.get("days", {})):
                try:
                    day_timestamp = datetime.strptime(day_name, "%Y-%m-%d").replace(tzinfo=timezone.utc).timestamp()
                except (TypeError, ValueError):
                    quota["days"].pop(day_name, None)
                    quota_changed = True
                    continue
                if now - day_timestamp > self.s.metadata_retention_seconds:
                    quota["days"].pop(day_name, None)
                    quota_changed = True
            if quota_changed:
                self._save_quota(quota)
            if mappings_changed:
                self._save_mappings(mappings)
            # Keep the source in parts until the retained bytes have been charged.
            for part, reason in pending_retention:
                self._retain_part(part, reason)


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "YKAPhoneCollector/1"

    @property
    def collector(self) -> Store: return self.server.collector  # type: ignore[attr-defined]

    @property
    def settings(self) -> Settings: return self.server.settings  # type: ignore[attr-defined]

    def setup(self) -> None:
        super().setup()
        self._request_started = time.monotonic()
        self._request_deadline = self._request_started + self.settings.request_seconds
        self.connection.settimeout(self.settings.first_request_seconds)
        self._header_timer = threading.Timer(self.settings.first_request_seconds,
                                             self._expire_request_headers)
        self._header_timer.daemon = True
        self._header_timer.start()

    def _expire_request_headers(self) -> None:
        self.close_connection = True
        with contextlib.suppress(OSError):
            self.connection.shutdown(socket.SHUT_RDWR)
        with contextlib.suppress(OSError):
            self.connection.close()

    def parse_request(self) -> bool:
        try:
            return super().parse_request()
        finally:
            self._header_timer.cancel()

    def finish(self) -> None:
        timer = getattr(self, "_header_timer", None)
        if timer is not None:
            timer.cancel()
        super().finish()

    def log_message(self, fmt: str, *args: Any) -> None: logging.info("%s %s", self.client_address[0], fmt % args)

    def _json(self, status: int, value: dict[str, Any], extra_headers: dict[str, str] | None = None) -> None:
        raw = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
        self.close_connection = True
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        if extra_headers:
            for name, header_value in extra_headers.items():
                self.send_header(name, header_value)
        self.end_headers()
        self.wfile.write(raw)

    def _body_length(self, limit: int) -> int:
        try: length = int(self.headers.get("Content-Length", "-1"))
        except ValueError: length = -1
        if length < 0: raise ApiError(411, "Content-Length is required")
        if length > limit: raise ApiError(413, "request body exceeds limit")
        return length

    def _body(self, length: int) -> bytes:
        started = time.monotonic(); remaining = length; chunks: list[bytes] = []
        while remaining:
            left = self._request_deadline - time.monotonic()
            if left <= 0:
                raise ApiError(408, "request total timeout")
            self.connection.settimeout(min(self.settings.idle_seconds, left))
            try:
                read_size = min(64 * 1024, remaining)
                block = (self.rfile.read1(read_size)
                         if hasattr(self.rfile, "read1") else self.rfile.read(read_size))
            except TimeoutError as error:
                raise ApiError(408, "request body timeout") from error
            if not block:
                raise ApiError(400, "truncated request body")
            chunks.append(block); remaining -= len(block)
            elapsed = time.monotonic() - started
            if elapsed > self.settings.rate_grace_seconds and (length - remaining) / max(elapsed, 0.001) < self.settings.min_rate_bps:
                raise ApiError(408, "minimum upload rate was not maintained")
        return b"".join(chunks)

    def _json_body(self) -> dict[str, Any]:
        try: value = json.loads(self._body(self._body_length(128 * 1024)).decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as error: raise ApiError(400, "invalid JSON body") from error
        if not isinstance(value, dict): raise ApiError(400, "JSON body must be an object")
        return value

    def _header_nonnegative_int(self, name: str) -> int:
        try:
            value = int(self.headers.get(name, "-1"))
        except ValueError as error:
            raise ApiError(400, f"{name} must be an integer") from error
        if value < 0: raise ApiError(400, f"{name} must be nonnegative")
        return value

    def _source_ip(self) -> str:
        peer = self.client_address[0]
        if not self.settings.trust_loopback_proxy or not ipaddress.ip_address(peer).is_loopback:
            return peer
        addresses = self.headers.get_all("X-Real-IP", [])
        if len(addresses) != 1 or "%" in addresses[0]:
            raise ApiError(400, "loopback proxy requires one valid X-Real-IP")
        try:
            address = ipaddress.ip_address(addresses[0])
        except ValueError as error:
            raise ApiError(400, "loopback proxy requires one valid X-Real-IP") from error
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
            address = address.ipv4_mapped
        return str(address)

    def _dispatch(self) -> None:
        try:
            source_ip = self._source_ip()
            if self.command == "POST" and self.path == "/v1/uploads/init":
                self.collector._identity(self.headers)
                require_id(self.headers.get("Idempotency-Key"), "Idempotency-Key")
                self._json(201, self.collector.initialize(self._json_body(), self.headers, source_ip))
                return
            match = re.fullmatch(r"/v1/uploads/([A-Za-z0-9_-]{8,128})/chunks/(\d{1,9})", self.path)
            if self.command == "PUT" and match:
                upload_id, index = match.group(1), int(match.group(2))
                offset = self._header_nonnegative_int("X-YKA-Chunk-Offset")
                digest = require_hash(self.headers.get("X-YKA-Chunk-SHA256"), "X-YKA-Chunk-SHA256")
                # The session-specific bound is checked before the body is read.
                length = self._body_length(HARD_MAX_CHUNK_BYTES)
                self.collector.preflight_chunk(upload_id, index, offset, length, self.headers)
                self.collector.put_chunk(upload_id, index, offset, self._body(length),
                                         digest, self.headers, source_ip)
                self._json(200, {"ok": True})
                return
            match = re.fullmatch(r"/v1/uploads/([A-Za-z0-9_-]{8,128})/finalize", self.path)
            if self.command == "POST" and match:
                upload_id = match.group(1)
                self.collector.preflight_finalize(upload_id, self.headers)
                self._json(200, self.collector.finalize(upload_id, self._json_body(),
                                                        self.headers, source_ip))
                return
            raise ApiError(404, "unknown upload endpoint")
        except ApiError as error:
            response: dict[str, Any] = {"error": str(error)}
            if error.remaining is not None:
                response["remaining_daily_uploads"] = error.remaining
            extra_headers = {}
            if error.retry_after is not None:
                response["retry_after_seconds"] = error.retry_after
                extra_headers["Retry-After"] = str(error.retry_after)
            self._json(error.status, response, extra_headers)

    def do_POST(self) -> None: self._dispatch()
    def do_PUT(self) -> None: self._dispatch()
    def do_GET(self) -> None: self._json(404, {"error": "not found"})


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    def __init__(self, address: tuple[str, int], handler: type[Handler], settings: Settings, context: ssl.SSLContext | None = None):
        if settings.trust_loopback_proxy and ":" in address[0]:
            self.address_family = socket.AF_INET6
        super().__init__(address, handler); self.settings = settings; self.collector = Store(settings); self.slots = threading.BoundedSemaphore(settings.max_connections); self.context = context
    def get_request(self) -> tuple[Any, Any]:
        request, client_address = super().get_request()
        if not self.slots.acquire(blocking=False):
            request.close()
            raise OSError("collector connection limit reached")
        return request, client_address
    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            if self.context is not None:
                request.settimeout(self.settings.handshake_seconds)
                request = self.context.wrap_socket(request, server_side=True,
                                                    do_handshake_on_connect=False)
                request.do_handshake()
                request.settimeout(self.settings.first_request_seconds)
            super().process_request_thread(request, client_address)
        except BaseException:
            with contextlib.suppress(OSError): request.close()
        finally:
            self.slots.release()


def prepare(settings: Settings) -> ssl.SSLContext:
    if not settings.cert.is_file() or not settings.key.is_file() or settings.cert.stat().st_size == 0 or settings.key.stat().st_size == 0:
        raise ApiError(500, "TLS certificate and private key must exist; refusing to start")
    configured_port = getattr(settings, "port", EXPECTED_TLS_PORT)
    if configured_port != EXPECTED_TLS_PORT:
        raise ApiError(500, f"collector HTTPS port must be {EXPECTED_TLS_PORT}")
    for directory in (settings.root, settings.parts, settings.cases, settings.retained, settings.state): directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    if shutil.disk_usage(settings.root).free < settings.min_free_bytes: raise ApiError(500, "server disk waterline is already reached")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); context.minimum_version = ssl.TLSVersion.TLSv1_2; context.options |= ssl.OP_NO_COMPRESSION
    try:
        # load_cert_chain validates that the certificate and private key belong
        # together before the service is allowed to listen.
        context.load_cert_chain(settings.cert, settings.key)
    except (OSError, ssl.SSLError) as error:
        raise ApiError(500, "TLS certificate/private key mismatch or invalid material") from error
    try:
        certificate = ssl._ssl._test_decode_cert(str(settings.cert))
    except (OSError, ssl.SSLError, ValueError) as error:
        raise ApiError(500, "TLS certificate cannot be decoded") from error
    san_names = {value.lower() for kind, value in certificate.get("subjectAltName", ()) if kind == "DNS"}
    if settings.tls_server_name not in san_names:
        raise ApiError(500, "TLS certificate SAN must include the DNS name in YKAPCAP_TLS_SERVER_NAME")
    route_constants = tuple(value for value in Handler._dispatch.__code__.co_consts if isinstance(value, str))
    if any(not any(route in value for value in route_constants) for route in REQUIRED_UPLOAD_ROUTES):
        raise ApiError(500, "collector HTTPS upload routes are incomplete")
    return context


def main() -> int:
    parser = argparse.ArgumentParser(description="YKAPhone HTTPS PCAP collector")
    parser.add_argument("--check-config", action="store_true")
    args = parser.parse_args(); settings = Settings(); context = prepare(settings)
    if args.check_config: print("configuration valid"); return 0
    server = Server((settings.host, settings.port), Handler, settings, context); server.collector.cleanup(recover_interrupted=True)
    stop = threading.Event()
    def signal_stop(*_: Any) -> None:
        stop.set()
        threading.Thread(target=server.shutdown, name="collector-shutdown", daemon=True).start()
    signal.signal(signal.SIGTERM, signal_stop); signal.signal(signal.SIGINT, signal_stop)
    cleaner = threading.Thread(target=lambda: _cleanup_loop(server.collector, stop), daemon=True); cleaner.start()
    logging.info("HTTPS collector API v1 listening on %s:%d", settings.host, settings.port)
    server.serve_forever(poll_interval=0.5); server.server_close(); server.collector.cleanup(); return 0


def _cleanup_loop(store: Store, stop: threading.Event) -> None:
    while not stop.wait(300):
        with contextlib.suppress(Exception): store.cleanup()


if __name__ == "__main__":
    logging.basicConfig(level=os.environ.get("YKAPCAP_LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(message)s")
    try: raise SystemExit(main())
    except ApiError as error:
        logging.error("collector refused to start: %s", error); raise SystemExit(2)
