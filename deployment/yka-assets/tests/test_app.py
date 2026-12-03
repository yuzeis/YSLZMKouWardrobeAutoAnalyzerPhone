# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

import base64
import concurrent.futures
from contextlib import closing, redirect_stdout
import copy
import gzip
import hashlib
import http.client
import io
import json
from pathlib import Path
import secrets
import sqlite3
import sys
import tempfile
import threading
import unittest


ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import API, MAX_EXPANDED, MAX_REQUEST, ApiError, Assets, Server, Store, json_bytes, validate_snapshot


class AssetServerTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.state = Path(temp.name)
        self.static = self.state / "static"
        self.static.mkdir()
        for name in ("index.html", "style.css", "app.js"):
            (self.static / name).write_text(f"sample {name}", encoding="utf-8")
        catalog = {"fashions": [[5, "合成时装"]], "pools": [], "scenes": []}
        self.version = hashlib.sha256(json_bytes(catalog)).hexdigest()
        (self.static / "catalog.json").write_bytes(json_bytes({**catalog, "version": self.version}))
        self.store = Store(self.state, 20, MAX_EXPANDED)
        self.assets = Assets(self.static, self.state, ROOT / "data")
        self.server = Server(("127.0.0.1", 0), self.store, self.assets,
                             "https://assets.example.test/yka/", False)
        self.addCleanup(self.server.server_close)
        worker = threading.Thread(target=self.server.serve_forever)
        worker.start()
        self.addCleanup(worker.join)
        self.addCleanup(self.server.shutdown)
        self.token = secrets.token_urlsafe(32)
        self.key = secrets.token_urlsafe(18)
        self.snapshot = {
            "schema_version": 1,
            "captured_at_epoch_ms": 1775934000000,
            "game_version_code": None,
            "catalog_id": 7,
            "catalog_content_sha256": next(digest for catalog_id, digest in self.assets.c2_catalogs
                                           if catalog_id == 7),
            "assets_catalog_version": self.version,
            "display_label": "模拟衣柜",
            "wardrobe": {"standard_complete": False, "full_complete": False, "diy_count": None,
                         "items": [[5, "standard", 0, None, "4294967295", 0, None]]},
            "pools": {"complete": False, "draws_after_snapshot": False, "items": [[11, None]]},
            "scenes": {"complete": False, "owned_ids": []},
            "exports": {"include_import_code": False},
        }

    def request(self, method, path, body=None, headers=None):
        request_headers = dict(headers or {})
        if type(body) is dict:
            request_headers.setdefault("Content-Type", "application/json; charset=utf-8")
            body = json_bytes(body)
        with closing(http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=4)) as client:
            client.request(method, path, body, request_headers)
            response = client.getresponse()
            data = response.read()
            if "application/json" in (response.getheader("Content-Type") or "") and data:
                data = json.loads(data)
            return response.status, {k.lower(): v for k, v in response.getheaders()}, data

    def management(self, token=None, **headers):
        return {"Authorization": f"Bearer {token or self.token}", **headers}

    def post(self, snapshot=None, key=None):
        return self.request("POST", API, self.snapshot if snapshot is None else snapshot,
                            self.management(**{"Idempotency-Key": key or self.key}))

    def create(self, snapshot=None):
        status, headers, receipt = self.post(snapshot)
        self.assertEqual(status, 201)
        self.assertEqual(headers["cache-control"], "no-store")
        return receipt, API + "/" + receipt["share_id"]

    def code(self, version=1):
        compact = self.assets.c2_catalogs[(self.snapshot["catalog_id"],
                                           self.snapshot["catalog_content_sha256"])]
        rows = [[pool["key"], 0, 0] for pool in compact["ordinary"]]
        return base64.b64encode(self.assets.c2.encode(rows, compact, format_version=version)).decode("ascii")

    def test_routes_are_closed_and_shared_data_is_not_cached(self):
        manifest = self.request("GET", "/yka/healthz")[2]
        self.assertEqual(manifest, {"status": "ok", "assets_catalog_version": self.version,
                                    "assets_catalog_sha256": hashlib.sha256(
                                        (self.static / "catalog.json").read_bytes()).hexdigest()})
        self.assertEqual(self.request("GET", "/yka/catalogs/" + self.version + ".json")[2],
                         json.loads((self.static / "catalog.json").read_bytes()))
        self.assertEqual(self.request("GET", "/yka/")[2], b"sample index.html")
        self.assertEqual(self.request("GET", "/yka/app.js")[0], 200)
        self.assertEqual(self.request("GET", "/yka/source.tar.gz")[0], 404)
        (self.static / "source.tar.gz").write_bytes(b"test source archive")
        status, headers, archive = self.request("GET", "/yka/source.tar.gz")
        self.assertEqual((status, headers["content-type"], archive),
                         (200, "application/gzip", b"test source archive"))
        self.assertEqual(self.request("GET", "/yka/other.js")[0], 404)
        self.assertEqual(self.request("GET", "/healthz")[0], 404)
        status, headers, missing = self.request("GET", "/yka/s/" + secrets.token_urlsafe(16))
        self.assertEqual((status, headers["cache-control"], missing), (404, "no-store", b"sample index.html"))
        code, headers, catalog = self.request("GET", f"/yka/catalogs/{self.version}.json")
        self.assertEqual(code, 200)
        self.assertIn("immutable", headers["cache-control"])
        self.assertEqual(catalog["version"], self.version)
        _, path = self.create()
        status, headers, data = self.request("GET", path)
        self.assertEqual(status, 200)
        self.assertEqual(headers["referrer-policy"], "no-referrer")
        self.assertEqual(headers["cache-control"], "no-store")
        self.assertIn("frame-ancestors 'none'", headers["content-security-policy"])
        self.assertEqual(headers["etag"], '"1"')
        self.assertEqual(data, {"revision": 1, "snapshot": self.snapshot})

    def test_catalog_manifest_matches_bytes_already_archived_for_version(self):
        archived = self.assets.historical(self.version)
        formatted = json.dumps(json.loads(archived), indent=2).encode()
        self.assertNotEqual(formatted, archived)
        (self.static / "catalog.json").write_bytes(formatted)
        updated = Assets(self.static, self.state, None)
        self.assertEqual(updated.current, self.version)
        self.assertEqual(updated.current_sha256, hashlib.sha256(archived).hexdigest())
        self.assertEqual(updated.files["catalog.json"], updated.historical(self.version))

    def test_creation_is_replayable_without_storing_management_token(self):
        first, path = self.create()
        status, _, replay = self.post()
        self.assertEqual((status, replay), (200, first))
        self.assertEqual(first["share_url"], f"https://assets.example.test/yka/s/{first['share_id']}")
        self.assertEqual(self.post({**self.snapshot, "display_label": "改变"}, self.key)[0], 409)
        with closing(sqlite3.connect(self.state / "assets.sqlite3")) as conn:
            row = conn.execute("SELECT token_hash, idem_hash FROM snapshots").fetchone()
        self.assertEqual(row, (hashlib.sha256(base64.urlsafe_b64decode(self.token + "=")).digest(),
                               hashlib.sha256(self.key.encode("ascii")).digest()))
        wrong = self.management(secrets.token_urlsafe(32))
        self.assertEqual(self.request("DELETE", path, headers=wrong)[0], 404)
        self.assertEqual(self.request("DELETE", path)[0], 401)

    def test_updates_require_the_current_revision(self):
        _, path = self.create()
        self.assertEqual(self.request("PUT", path, self.snapshot, self.management())[0], 428)

        def update(label):
            return self.request("PUT", path, {**self.snapshot, "display_label": label},
                                self.management(**{"If-Match": '"1"'}))[0]

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sorted(pool.map(update, ("重试一", "重试二"))), [200, 412])
        self.assertEqual(self.request("GET", path)[2]["revision"], 2)

    def test_delete_is_repeatable_and_does_not_allow_original_create_to_revive(self):
        receipt, path = self.create()
        self.assertEqual(self.request("DELETE", path, headers=self.management())[0], 204)
        self.assertEqual(self.request("DELETE", path, headers=self.management())[0], 204)
        self.assertEqual(self.request("GET", path)[0], 404)
        self.assertEqual(self.request("GET", "/yka/s/" + receipt["share_id"])[0], 404)
        self.assertEqual(self.post()[0], 410)
        with closing(sqlite3.connect(self.state / "assets.sqlite3")) as conn:
            self.assertEqual(conn.execute("SELECT payload, size FROM snapshots").fetchone(), (None, 0))

    def test_payload_schema_rejects_extra_fields_and_invalid_rows(self):
        self.assertEqual(self.post({**self.snapshot, "report": {"ignored": 1}})[0], 422)
        duplicate = copy.deepcopy(self.snapshot)
        duplicate["pools"]["items"] *= 2
        self.assertEqual(self.post(duplicate)[0], 422)
        invalid_mask = copy.deepcopy(self.snapshot)
        invalid_mask["wardrobe"]["items"][0][4] = "18446744073709551616"
        self.assertEqual(self.post(invalid_mask)[0], 422)
        self.assertEqual(self.post({**self.snapshot, "assets_catalog_version": "0" * 64})[0], 422)
        body = b'{"schema_version":1,"schema_version":1}'
        self.assertEqual(self.request("POST", API, body,
                                      self.management(**{"Content-Type": "application/json",
                                                         "Idempotency-Key": self.key}))[0], 400)

    def test_photo_observation_counts_are_optional_and_round_trip(self):
        _, path = self.create()
        self.assertNotIn("photo_observations", self.request("GET", path)[2]["snapshot"])
        photo = {"complete": True, "response_count": 1,
                 "distinct_photo_count": 0, "distinct_decoration_count": 0}
        observed = {**self.snapshot, "photo_observations": photo}
        self.assertEqual(self.request("PUT", path, observed,
                                      self.management(**{"If-Match": '"1"'}))[0], 200)
        self.assertEqual(self.request("GET", path)[2], {"revision": 2, "snapshot": observed})
        partial = {**self.snapshot, "photo_observations": {
            **photo, "complete": False, "response_count": 3, "distinct_photo_count": 2,
        }}
        self.assertEqual(self.request("PUT", path, partial,
                                      self.management(**{"If-Match": '"2"'}))[0], 200)
        self.assertEqual(self.request("GET", path)[2], {"revision": 3, "snapshot": partial})
        self.assertEqual(self.request("PUT", path, self.snapshot,
                                      self.management(**{"If-Match": '"3"'}))[0], 200)
        self.assertEqual(self.request("GET", path)[2], {"revision": 4, "snapshot": self.snapshot})

    def test_photo_observation_schema_rejects_records_ids_and_invalid_counts(self):
        photo = {"complete": False, "response_count": 2,
                 "distinct_photo_count": 29, "distinct_decoration_count": 10}
        invalid = (None, {**photo, "records": []}, {**photo, "photo_ids": [77]},
                   {**photo, "photo_decos": [88]}, {**photo, "image": ""},
                   {**photo, "complete": 0}, {**photo, "response_count": 0},
                   {**photo, "distinct_photo_count": -1},
                   {**photo, "distinct_photo_count": 1 << 53},
                   {key: value for key, value in photo.items() if key != "distinct_decoration_count"})
        for value in invalid:
            with self.subTest(value=value):
                with self.assertRaises(ApiError) as error:
                    validate_snapshot({**self.snapshot, "photo_observations": value})
                self.assertEqual(error.exception.status, 422)
        self.assertEqual(self.post({**self.snapshot,
                                    "photo_observations": {**photo, "photo_ids": [77]}})[0], 422)
        self.assertEqual(self.post({**self.snapshot, "photo_info": {"records": []}})[0], 422)

    def test_valid_gzip_and_wire_and_expanded_limits(self):
        headers = self.management(**{"Content-Type": "application/json", "Content-Encoding": "gzip",
                                   "Idempotency-Key": self.key})
        self.assertEqual(self.request("POST", API, b"x" * (MAX_REQUEST + 1), headers)[0], 413)
        self.assertEqual(self.request("POST", API, gzip.compress(b" " * (MAX_EXPANDED + 1)), headers)[0], 413)
        valid = gzip.compress(json_bytes(self.snapshot))
        self.assertEqual(self.request("POST", API, valid + b"\0", headers)[0], 400)
        self.assertEqual(self.request("POST", API, valid, headers)[0], 201)

    def test_c2_is_validated_against_the_declared_compact_catalog(self):
        code = self.code(1)
        attached = {**self.snapshot, "exports": {"include_import_code": True, "c2_base64": code}}
        self.assertEqual(self.post({**attached, "catalog_content_sha256": "0" * 64})[0], 422)
        self.assertEqual(self.post({**attached, "catalog_id": 6})[0], 422)
        _, path = self.create(attached)
        self.assertEqual(self.request("GET", path)[2]["snapshot"]["exports"]["c2_base64"], code)
        attached["exports"]["c2_base64"] = self.code(2)
        self.assertEqual(self.request("PUT", path, attached, self.management(**{"If-Match": '"1"'}))[0], 200)
        self.assertEqual(self.request("GET", path)[2]["snapshot"]["exports"], attached["exports"])
        self.assets.c2 = None
        self.assertEqual(self.request("GET", path)[2]["snapshot"]["exports"], {"include_import_code": False})
        self.assertEqual(self.post(attached, secrets.token_urlsafe(18))[0], 422)

    def test_backup_restore_does_not_resurrect_deleted_share_or_c2(self):
        attached = {**self.snapshot, "exports": {"include_import_code": True, "c2_base64": self.code()}}
        _, retained = self.create(attached)
        self.key = secrets.token_urlsafe(18)
        _, removed = self.create(attached)
        with redirect_stdout(io.StringIO()) as output:
            self.store.backup()
        saved = output.getvalue().strip()
        self.assertEqual(self.request("PUT", retained, self.snapshot,
                                      self.management(**{"If-Match": '"1"'}))[0], 200)
        self.assertEqual(self.request("DELETE", removed, headers=self.management())[0], 204)
        self.store.restore(saved)
        self.assertEqual(self.request("GET", removed)[0], 404)
        self.assertEqual(self.request("DELETE", removed, headers=self.management())[0], 204)
        status, _, read = self.request("GET", retained)
        self.assertEqual(status, 200)
        self.assertEqual(read["snapshot"]["exports"], {"include_import_code": False})
        self.assertGreater(read["revision"], 1)

    def test_capacity_and_proxy_rate_limit_do_not_block_reads(self):
        self.store.max_records = 1
        _, path = self.create()
        self.assertEqual(self.post(key=secrets.token_urlsafe(18))[0], 507)
        self.server.trust_proxy = True
        self.assertEqual(self.post()[0], 400)
        for _ in range(10):
            status = self.request("POST", API, self.snapshot, self.management(
                **{"Idempotency-Key": self.key, "X-Real-IP": "192.0.2.8"}))[0]
            self.assertEqual(status, 200)
        status, headers, _ = self.request("POST", API, self.snapshot, self.management(
            **{"Idempotency-Key": self.key, "X-Real-IP": "192.0.2.8"}))
        self.assertEqual(status, 429)
        self.assertGreater(int(headers["retry-after"]), 0)
        self.assertEqual(self.request("GET", path)[0], 200)


if __name__ == "__main__":
    unittest.main()
