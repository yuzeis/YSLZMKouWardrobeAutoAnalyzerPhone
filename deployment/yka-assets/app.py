# SPDX-License-Identifier: AGPL-3.0-only
"""Serve the asset page and manage its explicitly published snapshots."""

from __future__ import annotations

import argparse
import base64
import contextlib
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import sqlite3
import sys
import threading
import time
import unicodedata
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit


PREFIX = "/yka/"
API = PREFIX + "v1/assets/snapshots"
ID = re.compile(r"[A-Za-z0-9_-]{22}")
KEY = re.compile(r"[A-Za-z0-9_-]{22,64}")
TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")
HASH = re.compile(r"[0-9a-f]{64}")
MATCH = re.compile(r'"([1-9][0-9]{0,15})"')
CATALOG = re.compile(r"/yka/catalogs/([0-9a-f]{64})[.]json")
STATIC_TYPES = {
    "index.html": "text/html; charset=utf-8",
    "style.css": "text/css; charset=utf-8",
    "app.js": "text/javascript; charset=utf-8",
    "catalog.json": "application/json; charset=utf-8",
}
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
       "connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
MAX_REQUEST = 512 * 1024
MAX_EXPANDED = 2 * 1024 * 1024
MAX_CATALOG = 4 * 1024 * 1024
MAX_C2_CHARS = 128 * 1024
MAX_SAFE = (1 << 53) - 1
DAY = 86400
BACKUP_RETENTION = 7 * DAY
GUARD_RETENTION = 14 * DAY
BACKUP_NAME = re.compile(r"assets-([0-9]{1,13})[.]sqlite3")


class ApiError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


def json_bytes(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")


def unique_object(pairs: list[tuple[str, object]]) -> dict:
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate JSON key")
    return obj


def json_int(text: str) -> int:
    if len(text) > 17:
        raise ValueError("JSON integer out of range")
    return int(text)


def invalid_number(_: str):
    raise ValueError("only JSON integers are supported")


def parse_json(data: bytes):
    return json.loads(data.decode("utf-8"), object_pairs_hook=unique_object, parse_int=json_int,
                      parse_float=invalid_number, parse_constant=invalid_number)


def shape(value, keys: str) -> bool:
    return type(value) is dict and value.keys() == set(keys.split())


def integer(value, minimum: int = 0) -> bool:
    return type(value) is int and minimum <= value <= MAX_SAFE


def optional_int(value) -> bool:
    return value is None or integer(value)


def id_or_hash(value, pattern) -> bool:
    return type(value) is str and pattern.fullmatch(value) is not None


def mask(value) -> bool:
    return (value is None or (type(value) is str and re.fullmatch(r"0|[1-9][0-9]{0,19}", value)
                              is not None and int(value) <= (1 << 64) - 1))


def require(condition: bool):
    if not condition:
        raise ApiError(422, "snapshot schema is invalid")


def validate_snapshot(value) -> dict:
    base_keys = ("schema_version captured_at_epoch_ms game_version_code catalog_id "
                 "catalog_content_sha256 assets_catalog_version display_label wardrobe "
                 "pools scenes exports")
    require(shape(value, base_keys) or shape(value, base_keys + " photo_observations"))
    require(type(value["schema_version"]) is int and value["schema_version"] == 1)
    require(optional_int(value["captured_at_epoch_ms"]) and optional_int(value["game_version_code"]))
    require(integer(value["catalog_id"], 1) and value["catalog_id"] <= 65535)
    require(id_or_hash(value["catalog_content_sha256"], HASH)
            and id_or_hash(value["assets_catalog_version"], HASH))
    label = value["display_label"]
    require(type(label) is str and len(label) <= 60
            and all(unicodedata.category(c) not in {"Cc", "Cs"} for c in label))

    wardrobe = value["wardrobe"]
    require(shape(wardrobe, "standard_complete full_complete diy_count items"))
    require(type(wardrobe["standard_complete"]) is bool and type(wardrobe["full_complete"]) is bool
            and optional_int(wardrobe["diy_count"]))
    require(type(wardrobe["items"]) is list and len(wardrobe["items"]) <= 20000)
    seen = set()
    for row in wardrobe["items"]:
        require(type(row) is list and len(row) == 7)
        item, kind, count, plate_count, plates, evolution, modeling = row
        require(integer(item, 1) and kind in ("standard", "diy_instance") and optional_int(count)
                and optional_int(plate_count) and mask(plates)
                and optional_int(evolution) and mask(modeling))
        require((item, kind) not in seen)
        seen.add((item, kind))

    pools = value["pools"]
    require(shape(pools, "complete draws_after_snapshot items"))
    require(type(pools["complete"]) is bool and type(pools["draws_after_snapshot"]) is bool)
    require(type(pools["items"]) is list and len(pools["items"]) <= 4096)
    seen.clear()
    for row in pools["items"]:
        require(type(row) is list and len(row) == 2 and integer(row[0], 1) and optional_int(row[1]))
        require(row[0] not in seen)
        seen.add(row[0])

    scenes = value["scenes"]
    require(shape(scenes, "complete owned_ids") and type(scenes["complete"]) is bool)
    require(type(scenes["owned_ids"]) is list and len(scenes["owned_ids"]) <= 20000
            and all(integer(item, 1) for item in scenes["owned_ids"]))
    require(len(set(scenes["owned_ids"])) == len(scenes["owned_ids"]))

    if "photo_observations" in value:
        # Protocol observations contain counts only, independent of ownership classifications.
        photo = value["photo_observations"]
        require(shape(photo, "complete response_count distinct_photo_count distinct_decoration_count"))
        require(type(photo["complete"]) is bool and integer(photo["response_count"], 1)
                and integer(photo["distinct_photo_count"]) and integer(photo["distinct_decoration_count"]))

    exports = value["exports"]
    require(type(exports) is dict and type(exports.get("include_import_code")) is bool)
    if exports["include_import_code"]:
        require(shape(exports, "include_import_code c2_base64") and type(exports["c2_base64"]) is str
                and 0 < len(exports["c2_base64"]) <= MAX_C2_CHARS)
    else:
        require(shape(exports, "include_import_code"))
    return value


def read_bounded(path: Path, limit: int) -> bytes:
    with path.open("rb") as source:
        content = source.read(limit + 1)
    if len(content) > limit:
        raise ValueError("asset exceeds size limit")
    return content


def catalog_version(data: bytes) -> str:
    obj = parse_json(data)
    if type(obj) is not dict:
        raise ValueError("invalid asset catalog")
    version = obj.pop("version", None)
    if not id_or_hash(version, HASH) or hashlib.sha256(json_bytes(obj)).hexdigest() != version:
        raise ValueError("asset catalog checksum does not match")
    return version


def atomic_write(path: Path, content: bytes):
    staging = path.with_suffix(path.suffix + ".tmp")
    with staging.open("wb") as writer:
        writer.write(content)
        writer.flush()
        os.fsync(writer.fileno())
    os.replace(staging, path)


class Assets:
    def __init__(self, static_dir: Path, state_dir: Path, c2_dir: Path | None):
        self.files = {name: read_bounded(static_dir / name, MAX_CATALOG) for name in STATIC_TYPES}
        self.source_archive = static_dir / "source.tar.gz"
        data = self.files["catalog.json"]
        self.current = catalog_version(data)
        self.catalog_dir = state_dir / "catalogs"
        self.catalog_dir.mkdir(mode=0o700, exist_ok=True)
        archived = self.catalog_dir / (self.current + ".json")
        if archived.exists():
            data = self.historical(self.current)
            self.files["catalog.json"] = data
        else:
            atomic_write(archived, data)
        self.current_sha256 = hashlib.sha256(data).hexdigest()
        self.c2 = None
        if c2_dir is not None:
            sys.path.insert(0, str(Path(__file__).resolve().parent if
                                   (Path(__file__).resolve().parent / "reference").is_dir()
                                   else Path(__file__).resolve().parents[2]))
            from reference import yka_c2
            from reference.yka_c2_codec import load_catalog

            files = sorted(c2_dir.glob("YKACompactCatalog*.json"))
            if not files:
                raise ValueError("no C2 catalogs installed")
            self.c2 = yka_c2
            self.c2_catalogs = {}
            for path in files:
                catalog = load_catalog(path)
                key = catalog["catalog_id"], catalog["content_sha256"].lower()
                self.c2_catalogs[key] = catalog

    def historical(self, version: str) -> bytes:
        path = self.catalog_dir / (version + ".json")
        try:
            data = read_bounded(path, MAX_CATALOG)
        except FileNotFoundError as error:
            raise ApiError(404, "asset catalog was not found") from error
        if catalog_version(data) != version:
            raise ValueError("catalog file name does not match its content")
        return data

    def validate(self, snapshot: dict):
        version = snapshot["assets_catalog_version"]
        if version != self.current:
            try:
                self.historical(version)
            except ApiError as error:
                raise ApiError(422, "snapshot catalog is not available") from error
        code = snapshot["exports"].get("c2_base64")
        if code is None:
            return
        if self.c2 is None:
            raise ApiError(422, "public C2 is not enabled on this service")
        try:
            wire = base64.b64decode(code, validate=True)
            if base64.b64encode(wire).decode("ascii") != code:
                raise ValueError("noncanonical base64")
            compact_id = snapshot["catalog_id"]
            if self.c2.wire_header(wire)[1] != compact_id:
                raise ValueError("unmatched catalog")
            compact = self.c2_catalogs[(compact_id, snapshot["catalog_content_sha256"])]
            self.c2.decode(wire, compact)
        except (KeyError, ValueError) as error:
            raise ApiError(422, "C2 does not validate against the declared compact catalog") from error


@contextlib.contextmanager
def db(path: Path):
    connection = sqlite3.connect(path, timeout=3)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA secure_delete=ON")
    connection.execute("PRAGMA synchronous=FULL")
    try:
        with connection:
            yield connection
    finally:
        connection.close()


@contextlib.contextmanager
def exclusive_state(state: Path, name: str = "process.lock"):
    """Keep the restore command separate from the serving process."""
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (state / name).open("a+b") as lock:
        if os.name == "nt":
            import msvcrt

            if lock.tell() == 0:
                lock.write(b"\0")
                lock.flush()
            lock.seek(0)
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


class Store:
    def __init__(self, state: Path, max_records: int, max_bytes: int):
        self.path = state / "assets.sqlite3"
        self.guard = state / "revocations.sqlite3"
        self.backups = state / "backups"
        self.max_records = max_records
        self.max_bytes = max_bytes
        self.lock = threading.Lock()
        self.last_sweep = -1
        self.backups.mkdir(mode=0o700, exist_ok=True)
        if not self.guard.is_file() and (self.path.exists() or any(self.backups.iterdir())):
            raise ValueError("revocation database is required")
        with db(self.guard) as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("""CREATE TABLE IF NOT EXISTS guards (
                id TEXT PRIMARY KEY, deleted INTEGER NOT NULL, hidden_through INTEGER NOT NULL,
                expires_at INTEGER NOT NULL
            )""")
        with db(self.path) as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("""CREATE TABLE IF NOT EXISTS snapshots (
                id TEXT PRIMARY KEY, token_hash BLOB NOT NULL, idem_hash BLOB NOT NULL,
                body_hash BLOB NOT NULL, revision INTEGER NOT NULL, payload BLOB,
                size INTEGER NOT NULL, has_c2 INTEGER NOT NULL, deleted_at INTEGER,
                UNIQUE(token_hash, idem_hash)
            )""")

    def raw(self, share: str):
        with db(self.path) as conn:
            return conn.execute("SELECT * FROM snapshots WHERE id=?", (share,)).fetchone()

    def guarded(self, share: str):
        with db(self.guard) as conn:
            return conn.execute("SELECT * FROM guards WHERE id=?", (share,)).fetchone()

    def read(self, share: str) -> dict | None:
        with self.lock:
            row = self.raw(share)
            if row is None or row["payload"] is None:
                return None
            guard = self.guarded(share)
            if guard is not None and guard["deleted"]:
                return None
        snapshot = parse_json(row["payload"])
        if guard is not None and row["revision"] <= guard["hidden_through"]:
            snapshot["exports"] = {"include_import_code": False}
        return {"revision": row["revision"], "snapshot": snapshot}

    def _record_guard(self, share: str, deleted: bool, hidden_through: int, moment: int):
        with db(self.guard) as conn:
            conn.execute("""INSERT INTO guards VALUES (?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET deleted=max(deleted, excluded.deleted),
                hidden_through=max(hidden_through, excluded.hidden_through),
                expires_at=excluded.expires_at""",
                         (share, int(deleted), hidden_through, moment + GUARD_RETENTION))

    def _read_guards(self, expired_before: int | None = None):
        query = "SELECT * FROM guards"
        args = ()
        if expired_before is not None:
            query += " WHERE expires_at<=?"
            args = (expired_before,)
        with db(self.guard) as conn:
            return conn.execute(query, args).fetchall()

    @staticmethod
    def _apply_guards(candidate, guards):
        for guard in guards:
            row = candidate.execute("SELECT revision, payload FROM snapshots WHERE id=?",
                                    (guard["id"],)).fetchone()
            if row is None or row["payload"] is None:
                continue
            if guard["deleted"]:
                deleted = guard["expires_at"] - GUARD_RETENTION
                candidate.execute("""UPDATE snapshots SET payload=NULL, size=0, has_c2=0,
                                     deleted_at=? WHERE id=?""", (deleted, guard["id"]))
            elif row["revision"] <= guard["hidden_through"]:
                snapshot = parse_json(row["payload"])
                snapshot["exports"] = {"include_import_code": False}
                payload = json_bytes(snapshot)
                candidate.execute("""UPDATE snapshots SET payload=?, size=?, has_c2=0,
                                     revision=? WHERE id=?""",
                                  (payload, len(payload), guard["hidden_through"] + 1, guard["id"]))

    def compact(self, now: int):
        # Commit sanitization before removing guards. A crash between commits keeps the guard.
        # New backups are also sanitized, so no restorable backup can revive an expired guard.
        with self.lock:
            if self.last_sweep == now // DAY:
                return
            with db(self.path) as conn:
                self._apply_guards(conn, self._read_guards(now))
                conn.execute("DELETE FROM snapshots WHERE deleted_at<=?", (now - GUARD_RETENTION,))
            with db(self.guard) as conn:
                conn.execute("DELETE FROM guards WHERE expires_at<=?", (now,))
            self.last_sweep = now // DAY

    def save_new(self, token_hash: bytes, idem_hash: bytes, body: bytes, snapshot: dict):
        now = int(time.time())
        self.compact(now)
        body_hash = hashlib.sha256(body).digest()
        with self.lock, db(self.path) as conn:
            previous = conn.execute("""SELECT id, body_hash, revision, deleted_at FROM snapshots
                                       WHERE token_hash=? AND idem_hash=?""",
                                    (token_hash, idem_hash)).fetchone()
            if previous is not None:
                guard = self.guarded(previous["id"])
                if previous["deleted_at"] is not None or (guard is not None and guard["deleted"]):
                    raise ApiError(410, "share was deleted")
                if not hmac.compare_digest(previous["body_hash"], body_hash):
                    raise ApiError(409, "the create key was already used with a different snapshot")
                return previous["id"], previous["revision"], False
            count, used = conn.execute("SELECT count(*), coalesce(sum(size),0) FROM snapshots").fetchone()
            if count >= self.max_records or used + len(body) > self.max_bytes:
                raise ApiError(507, "snapshot storage is at capacity")
            share = secrets.token_urlsafe(16)
            conn.execute("INSERT INTO snapshots VALUES (?, ?, ?, ?, 1, ?, ?, ?, NULL)",
                         (share, token_hash, idem_hash, body_hash, body, len(body),
                          int(snapshot["exports"]["include_import_code"])))
        return share, 1, True

    def _authorized(self, share: str, token_hash: bytes):
        row = self.raw(share)
        if row is None or not hmac.compare_digest(token_hash, row["token_hash"]):
            raise ApiError(404, "share was not found")
        return row

    def replace(self, share: str, token_hash: bytes, expected: int, body: bytes, snapshot: dict) -> int:
        with self.lock:
            row = self._authorized(share, token_hash)
            guard = self.guarded(share)
            if row["deleted_at"] is not None or (guard is not None and guard["deleted"]):
                raise ApiError(404, "share was not found")
            if row["revision"] != expected:
                raise ApiError(412, "snapshot revision changed")
            with db(self.path) as conn:
                used = conn.execute("SELECT coalesce(sum(size),0) FROM snapshots").fetchone()[0]
                if used - row["size"] + len(body) > self.max_bytes:
                    raise ApiError(507, "snapshot storage is at capacity")
            if row["has_c2"]:
                self._record_guard(share, False, expected, int(time.time()))
            with db(self.path) as conn:
                conn.execute("""UPDATE snapshots SET revision=?, payload=?, size=?, has_c2=?
                                WHERE id=?""", (expected + 1, body, len(body),
                                               int(snapshot["exports"]["include_import_code"]), share))
            return expected + 1

    def delete(self, share: str, token_hash: bytes):
        with self.lock:
            row = self._authorized(share, token_hash)
            if row["deleted_at"] is not None:
                return
            now = int(time.time())
            self._record_guard(share, True, row["revision"], now)
            with db(self.path) as conn:
                conn.execute("""UPDATE snapshots SET payload=NULL, size=0, has_c2=0, deleted_at=?
                                WHERE id=?""", (now, share))

    def _available_backups(self):
        for path in self.backups.iterdir():
            match = BACKUP_NAME.fullmatch(path.name)
            if match and path.is_file():
                yield int(match[1]), path

    def backup(self):
        now = int(time.time())
        target = self.backups / f"assets-{now}.sqlite3"
        staging = target.with_suffix(".tmp")
        if target.exists() or staging.exists():
            raise ValueError("backup timestamp or staging file already exists")
        before = self._read_guards()
        try:
            with db(self.path) as source, db(staging) as destination:
                source.backup(destination)
                if destination.execute("PRAGMA quick_check").fetchone()[0] != "ok":
                    raise ValueError("backup integrity check failed")
                # A concurrently compacted guard may be absent after the snapshot.
                self._apply_guards(destination, before)
                self._apply_guards(destination, self._read_guards())
            os.replace(staging, target)
        finally:
            if staging.exists():
                staging.unlink()
        for index, (timestamp, path) in enumerate(sorted(self._available_backups(), reverse=True)):
            if index >= 7 or now - timestamp >= BACKUP_RETENTION:
                path.unlink()
        print(target.name)

    def restore(self, name: str):
        match = BACKUP_NAME.fullmatch(name)
        now = int(time.time())
        if not match or not 0 <= now - int(match[1]) < BACKUP_RETENTION:
            raise ValueError("choose a backup in the last seven days")
        source_path = self.backups / name
        if not source_path.is_file():
            raise ValueError("backup file is not available")
        # Build and sanitize a staging database before replacing any live contents.
        # SQLite's backup operation then installs it into the live database atomically.
        work = self.path.with_suffix(".restore")
        if work.exists():
            raise ValueError("restore staging file already exists")
        try:
            with db(source_path) as source, db(work) as candidate:
                source.backup(candidate)
                if candidate.execute("PRAGMA quick_check").fetchone()[0] != "ok":
                    raise ValueError("backup integrity check failed")
                self._apply_guards(candidate, self._read_guards())
            with db(work) as candidate, db(self.path) as destination:
                candidate.backup(destination)
        finally:
            if work.exists():
                work.unlink()
        self.compact(now)


class WriteLimit:
    def __init__(self):
        self.lock = threading.Lock()
        self.hour = 0
        self.ip_counts = {}
        self.total = 0

    def check(self, address: str, create: bool):
        hour = int(time.time()) // 3600
        with self.lock:
            if hour != self.hour:
                self.hour = hour
                self.ip_counts.clear()
                self.total = 0
            if self.total >= 240 or (address not in self.ip_counts and len(self.ip_counts) >= 1024):
                raise ApiError(429, "write rate limit reached")
            counts = self.ip_counts.setdefault(address, [0, 0])
            slot = 0 if create else 1
            if counts[slot] >= (10 if create else 60):
                raise ApiError(429, "write rate limit reached")
            counts[slot] += 1
            self.total += 1


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 16

    def __init__(self, address, store: Store, assets: Assets, public_base: str, trust_proxy: bool):
        super().__init__(address, Handler)
        self.store = store
        self.assets = assets
        self.public_base = public_base
        self.trust_proxy = trust_proxy
        self.write_limit = WriteLimit()
        self.slots = threading.BoundedSemaphore(8)

    def get_request(self):
        request, address = super().get_request()
        request.settimeout(5)
        return request, address

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()

    def handle_error(self, request, client_address):
        print("asset service request handling failed", file=sys.stderr)


class Handler(BaseHTTPRequestHandler):
    server_version = "YKA-Assets"
    sys_version = ""

    def log_message(self, *_):
        pass

    def send_error(self, code, message=None, explain=None):
        # BaseHTTPRequestHandler's default message can echo request paths or headers.
        self._json(code, {"error": "request was not accepted"})

    def _response(self, code: int, data: bytes = b"", mime: str | None = None,
                  immutable: bool = False, revision: int | None = None):
        self.send_response(code)
        if mime:
            self.send_header("Content-Type", mime)
        if code != 204:
            self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "public, max-age=31536000, immutable" if immutable else "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("X-Robots-Tag", "noindex, nofollow, noarchive")
        if code == 429:
            self.send_header("Retry-After", str(3600 - int(time.time()) % 3600))
        if revision is not None:
            self.send_header("ETag", f'"{revision}"')
        self.end_headers()
        if data and self.command != "HEAD":
            self.wfile.write(data)

    def _json(self, code: int, value: dict, revision: int | None = None):
        self._response(code, json_bytes(value), STATIC_TYPES["catalog.json"], revision=revision)

    def _header(self, name: str) -> str:
        values = self.headers.get_all(name) or []
        if len(values) > 1:
            raise ApiError(400, "duplicate request header")
        return values[0] if values else ""

    def _body(self) -> tuple[bytes, dict]:
        content_type = self._header("Content-Type").split(";", 1)[0].lower().strip()
        encoding = self._header("Content-Encoding").lower() or "identity"
        if content_type != "application/json" or encoding not in {"identity", "gzip"}:
            raise ApiError(415, "send JSON with identity or gzip encoding")
        size = self._header("Content-Length")
        if not re.fullmatch(r"[0-9]{1,10}", size) or self._header("Transfer-Encoding"):
            raise ApiError(411, "a fixed content length is required")
        limit = MAX_REQUEST if encoding == "gzip" else MAX_EXPANDED
        if int(size) == 0:
            raise ApiError(400, "request body is empty")
        if int(size) > limit:
            raise ApiError(413, "snapshot exceeds the upload limit")
        try:
            data = self.rfile.read(int(size))
            if len(data) != int(size):
                raise ApiError(400, "incomplete request body")
            if encoding == "gzip":
                decoder = zlib.decompressobj(31)
                data = decoder.decompress(data, MAX_EXPANDED + 1)
                if len(data) > MAX_EXPANDED or decoder.unconsumed_tail:
                    raise ApiError(413, "expanded snapshot exceeds the upload limit")
                if not decoder.eof or decoder.unused_data:
                    raise ValueError("invalid gzip member")
            snapshot = validate_snapshot(parse_json(data))
            self.server.assets.validate(snapshot)
            return json_bytes(snapshot), snapshot
        except (UnicodeError, ValueError, zlib.error, RecursionError) as error:
            raise ApiError(400, "invalid JSON or gzip body") from error
        except TimeoutError as error:
            raise ApiError(408, "request body read timed out") from error

    def _token_hash(self) -> bytes:
        value = self._header("Authorization")
        scheme, _, token = value.partition(" ")
        if scheme.lower() != "bearer" or not id_or_hash(token, TOKEN):
            raise ApiError(401, "a management token is required")
        binary = base64.urlsafe_b64decode(token + "=")
        if base64.urlsafe_b64encode(binary).decode("ascii").rstrip("=") != token:
            raise ApiError(401, "a management token is required")
        return hashlib.sha256(binary).digest()

    def _rate(self, create: bool):
        client = self.client_address[0]
        if self.server.trust_proxy and ipaddress.ip_address(client).is_loopback:
            try:
                client = str(ipaddress.ip_address(self._header("X-Real-IP")))
            except ValueError as error:
                raise ApiError(400, "proxy client address is missing or invalid") from error
        self.server.write_limit.check(client, create)

    def _receipt(self, status: int, share: str, revision: int):
        self._json(status, {"share_id": share, "share_url": self.server.public_base + "s/" + share,
                            "revision": revision}, revision)

    def _read(self, path: str):
        if path == PREFIX + "healthz":
            self._json(200, {"status": "ok",
                             "assets_catalog_version": self.server.assets.current,
                             "assets_catalog_sha256": self.server.assets.current_sha256})
            return
        if path == PREFIX:
            self._response(200, self.server.assets.files["index.html"], STATIC_TYPES["index.html"])
            return
        public = path.removeprefix(PREFIX + "s/")
        endpoint = path.removeprefix(API + "/")
        share = public if id_or_hash(public, ID) else endpoint
        if id_or_hash(share, ID):
            read = self.server.store.read(share)
            if share == public:
                self._response(404 if read is None else 200, self.server.assets.files["index.html"],
                               STATIC_TYPES["index.html"])
                return
            if read is None:
                raise ApiError(404, "share was not found")
            if self.server.assets.c2 is None:
                read["snapshot"]["exports"] = {"include_import_code": False}
            self._json(200, read, read["revision"])
            return
        name = path.removeprefix(PREFIX)
        if name == "source.tar.gz" and self.server.assets.source_archive.is_file():
            self._response(200, read_bounded(self.server.assets.source_archive, MAX_CATALOG),
                           "application/gzip")
            return
        if name in STATIC_TYPES and name != "index.html":
            self._response(200, self.server.assets.files[name], STATIC_TYPES[name])
            return
        catalog = CATALOG.fullmatch(path)
        if catalog:
            self._response(200, self.server.assets.historical(catalog[1]),
                           STATIC_TYPES["catalog.json"], immutable=True)
            return
        raise ApiError(404, "page was not found")

    def _write(self, path: str):
        create = self.command == "POST" and path == API
        share = path.removeprefix(API + "/")
        if not create and (self.command not in {"PUT", "DELETE"} or not id_or_hash(share, ID)):
            raise ApiError(404, "page was not found")
        token = self._token_hash()
        self._rate(create)
        if create:
            idem = self._header("Idempotency-Key")
            if not id_or_hash(idem, KEY):
                raise ApiError(400, "a valid create key is required")
            body, snapshot = self._body()
            share, revision, created = self.server.store.save_new(
                token, hashlib.sha256(idem.encode("ascii")).digest(), body, snapshot)
            self._receipt(201 if created else 200, share, revision)
        elif self.command == "PUT":
            expected = MATCH.fullmatch(self._header("If-Match"))
            if expected is None:
                raise ApiError(428, "a snapshot revision is required")
            body, snapshot = self._body()
            revision = self.server.store.replace(share, token, int(expected[1]), body, snapshot)
            self._receipt(200, share, revision)
        else:
            self.server.store.delete(share, token)
            self._response(204)

    def _dispatch(self):
        try:
            path = self.path.split("?", 1)[0]
            if not path.startswith(PREFIX):
                raise ApiError(404, "page was not found")
            if self.command in {"GET", "HEAD"}:
                self._read(path)
            else:
                self._write(path)
        except ApiError as error:
            self._json(error.status, {"error": str(error)})
        except (OSError, ValueError, sqlite3.Error):
            print("asset service storage or request processing failed", file=sys.stderr)
            self._json(503, {"error": "service is temporarily unavailable"})

    do_GET = do_HEAD = do_POST = do_PUT = do_DELETE = _dispatch


def run():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("serve", "backup", "restore"))
    parser.add_argument("backup_name", nargs="?")
    args = parser.parse_args()
    if (args.command == "restore") != bool(args.backup_name):
        parser.error("restore requires one backup filename; serve/backup require none")
    os.umask(0o077)
    state = Path(os.environ.get("YKA_ASSETS_STATE_DIR", "/var/lib/yka-assets"))
    static = Path(os.environ.get("YKA_ASSETS_STATIC_DIR", "/opt/yka-assets/current/static"))
    public_base = os.environ.get("YKA_ASSETS_PUBLIC_BASE_URL", "http://127.0.0.1:23140/yka/")
    url = urlsplit(public_base)
    if (url.scheme not in {"http", "https"} or not url.hostname or url.username is not None
            or url.path != PREFIX or url.query or url.fragment
            or (url.scheme == "http" and url.hostname not in {"localhost", "127.0.0.1", "::1"})):
        parser.error("public base URL must be HTTPS and end in /yka/ (HTTP only for loopback)")
    try:
        max_records = int(os.environ.get("YKA_ASSETS_MAX_RECORDS", "1000"))
        max_bytes = int(os.environ.get("YKA_ASSETS_MAX_PAYLOAD_BYTES", str(32 * 1024 * 1024)))
        if max_records < 1 or max_bytes < 1:
            raise ValueError("storage budgets must be positive")
        if args.command == "backup":
            with exclusive_state(state, "backup.lock"):
                Store(state, max_records, max_bytes).backup()
            return
        with exclusive_state(state):
            store = Store(state, max_records, max_bytes)
            if args.command == "restore":
                with exclusive_state(state, "backup.lock"):
                    store.restore(args.backup_name)
                return
            c2_value = os.environ.get("YKA_ASSETS_C2_CATALOG_DIR")
            assets = Assets(static, state, Path(c2_value) if c2_value else None)
            store.compact(int(time.time()))
            port = int(os.environ.get("YKA_ASSETS_PORT", "23140"))
            server = Server(("127.0.0.1", port), store, assets, public_base,
                            os.environ.get("YKA_ASSETS_TRUST_PROXY") == "1")
            with server:
                print("asset service listening on 127.0.0.1", flush=True)
                server.serve_forever()
    except (OSError, ValueError, sqlite3.Error) as error:
        parser.exit(1, f"asset service command failed: {error}\n")


if __name__ == "__main__":
    run()
