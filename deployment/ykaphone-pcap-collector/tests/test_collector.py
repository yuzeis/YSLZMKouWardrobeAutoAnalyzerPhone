from __future__ import annotations

import email.message
import errno
import hashlib
import http.client
import json
import os
import socket
import ssl
import stat
import sys
import tempfile
import threading
import time
import unittest
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import collector  # noqa: E402

TEST_TLS_SERVER_NAME = "collector.example.invalid"
TEST_ENV = {"YKAPCAP_TLS_SERVER_NAME": TEST_TLS_SERVER_NAME}


class LocalSettings:
    pass


class CollectorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.settings = LocalSettings()
        self.settings.trust_loopback_proxy = False
        self.settings.root = self.root; self.settings.parts = self.root / "parts"; self.settings.cases = self.root / "cases"; self.settings.retained = self.root / "retained"; self.settings.state = self.root / "state"
        self.settings.max_archive_bytes = 1024 * 1024; self.settings.max_uncompressed_bytes = 1024 * 1024; self.settings.chunk_bytes = 64 * 1024; self.settings.daily_sessions = 1; self.settings.daily_bytes = 1024 * 1024; self.settings.global_daily_sessions = 4; self.settings.global_daily_bytes = 4 * 1024 * 1024; self.settings.ip_daily_sessions = 2; self.settings.ip_daily_bytes = 2 * 1024 * 1024; self.settings.session_seconds = 60; self.settings.session_idle_seconds = 30; self.settings.idle_seconds = 5; self.settings.handshake_seconds = 2; self.settings.first_request_seconds = 2; self.settings.request_seconds = 10; self.settings.rate_grace_seconds = 0; self.settings.min_rate_bps = 1; self.settings.max_connections = 2; self.settings.metadata_retention_seconds = 10 * 86400; self.settings.max_storage_bytes = 8 * 1024 * 1024; self.settings.max_entries = 64; self.settings.max_manifest_bytes = 128 * 1024; self.settings.max_metadata_json_bytes = 256 * 1024; self.settings.max_capture_bytes = 768 * 1024; self.settings.max_auxiliary_bytes = 256 * 1024; self.settings.max_file_bytes = 1024 * 1024; self.settings.max_compression_ratio = 100
        for path in (self.settings.parts, self.settings.cases, self.settings.retained, self.settings.state): path.mkdir(mode=0o700)
        self.store = collector.Store(self.settings)

    @staticmethod
    def sample_files(include_success_files: bool = True) -> dict[str, bytes]:
        capture = (b"\x0a\x0d\x0d\x0a" + (28).to_bytes(4, "little")
                   + b"\x4d\x3c\x2b\x1a" + (1).to_bytes(2, "little")
                   + (0).to_bytes(2, "little") + b"\xff" * 8
                   + (28).to_bytes(4, "little") + (1).to_bytes(4, "little")
                   + (20).to_bytes(4, "little") + (101).to_bytes(2, "little")
                   + b"\x00\x00" + (0).to_bytes(4, "little")
                   + (20).to_bytes(4, "little"))
        encode = lambda value: json.dumps(value, separators=(",", ":")).encode()
        files = {
            "capture.pcapng": capture,
            "device.json": encode({
                "manufacturer": "test", "brand": "test", "model": "test",
                "device": "test", "product": "test", "hardware": "test",
                "board": "test", "display": "test", "fingerprint": "test/fingerprint",
                "build_id": "TEST", "build_incremental": "1", "security_patch": "2026-01-01",
                "sdk_int": 35, "release": "15", "supported_abis": ["arm64-v8a"],
                "page_size_bytes": 16384, "android_id": "raw-test-android-id",
                "locale": "zh-CN", "time_zone": "Asia/Shanghai",
                "heap_max_bytes": 1, "heap_total_bytes": 1, "heap_free_bytes": 1,
                "private_storage_available_bytes": 1, "background_restricted": False,
                "battery_optimization_ignored": True, "notifications_enabled": True,
            }),
            "app.json": encode({
                "package_name": "cn.yka.phone.preview", "version_name": "Ver1.3-rc1-Geschlossenheit",
                "version_code": 10302, "build_type": "release", "debug": False,
                "dump_mode": "TCP_EXPORTER", "capture_interface": "@inet",
                "ip_mode": "BOTH", "pcapng": True, "full_payload": True,
                "dump_extensions": False, "max_dump_size": 268435456,
                "collector_host": TEST_TLS_SERVER_NAME, "collector_port": 443,
                "selected_packages": ["com.zulong.yslzm"],
            }),
            "game.json": encode({"installed_targets": [{
                "package_name": "com.zulong.yslzm", "version_name": "2.4.8",
                "version_code": 1072, "first_install_time": 1, "last_update_time": 2,
                "label": "Life Makeover", "source_dir": "/data/app/game/base.apk",
                "target_sdk": 35, "min_sdk": 23, "installer_package": "com.android.vending",
                "signatures": [{"certificate_base64": "AA==", "sha256": "A" * 64}],
            }]}),
            "config/effective.json": encode({
                "schema_version": 1, "config_id": "test_config_12345678", "config_version": 2,
                "issued_at_millis": 1, "expires_at_millis": 2, "min_shell_version": 1,
                "target_package": "com.zulong.yslzm", "minimum_game_version": 1049,
                "maximum_game_version": 2147483647, "signed_payload_sha256": "B" * 64,
                "compatibility_profiles": {"profiles": []}, "compact_catalog": {"entries": []},
                "compact_registry": {"entries": []}, "pool_catalog": {"pools": []},
                "dictionary_id": "test_dictionary_12345678",
                "dictionary_version": 2, "dictionary_payload_sha256": "C" * 64,
            }),
            "streams/index.json": b"{}", "frames.ndjson": b"",
            "analysis-report.json": encode({"analysis_status": "readable", "export_allowed": True}),
            "runtime.log": b"runtime", "exceptions.log": b"none",
            "consent.json": encode({
                "consent_scope": "complete_unredacted_yka_diagnostic_upload_v4",
                "accepted": True, "accepted_at_epoch_ms": 1, "disclosure_version": 4,
                "consented_primary_host": TEST_TLS_SERVER_NAME, "consented_primary_port": 443,
                "consented_fallback_host": "", "consented_fallback_port": 0,
                "capture_scope": {"scope": "selected_android_uid",
                                  "selected_packages": ["com.zulong.yslzm"]},
                "unrelated_device_data_collection_possible": True,
                "includes_full_raw_pcapng": True,
                "includes_device_app_game_config_metadata": True,
                "includes_protocol_analysis_and_import_code": True,
                "analysis_succeeded": True,
                "includes_runtime_logs_and_exceptions": True,
                "redacted": False,
                "raw_part_retention_policy": "no_time_based_expiry",
                "completed_bundle_retention_policy": "no_time_based_expiry",
                "user_deletion_supported": False,
            }),
        }
        if include_success_files:
            files.update({"canonical.json": b"{}", "import-code.json": b"{}"})
        return files

    @staticmethod
    def sample_manifest(files: dict[str, bytes], analysis_status: object = "success",
                        failure_reason: str | None = None) -> dict[str, object]:
        manifest: dict[str, object] = {"schemaVersion": 1, "sessionId": "session_12345678", "createdAtEpochMillis": 1, "files": [{"path": key, "sizeBytes": len(value), "sha256": hashlib.sha256(value).hexdigest()} for key, value in files.items()], "analysis_status": analysis_status}
        if failure_reason is not None:
            manifest["failure_reason"] = failure_reason
        return manifest

    def pack(self, files: dict[str, bytes], manifest: object,
             *, include_manifest: bool = True,
             method: int = zipfile.ZIP_DEFLATED) -> tuple[bytes, str, str]:
        manifest_raw = json.dumps(manifest, separators=(",", ":")).encode()
        archive = self.root / "bundle.zip"
        with zipfile.ZipFile(archive, "w", method) as output:
            for key, value in files.items():
                output.writestr(key, value)
            if include_manifest:
                output.writestr("manifest.json", manifest_raw)
        data = archive.read_bytes()
        manifest_hash = hashlib.sha256(manifest_raw).hexdigest() if include_manifest else "0" * 64
        return data, hashlib.sha256(data).hexdigest(), manifest_hash

    def bundle(self, analysis_status: str = "success", *,
               include_success_files: bool = True,
               failure_reason: str | None = None) -> tuple[bytes, str, str]:
        files = self.sample_files(include_success_files)
        if analysis_status == "failed":
            reason = failure_reason or "automatic analysis failed"
            files["analysis-report.json"] = json.dumps({
                "analysis_status": "failed", "failure_reason": reason,
                "pcap_status": "captured_data_present",
            }, separators=(",", ":")).encode()
            consent = json.loads(files["consent.json"])
            consent["analysis_succeeded"] = False
            consent["includes_protocol_analysis_and_import_code"] = False
            files["consent.json"] = json.dumps(consent, separators=(",", ":")).encode()
        manifest = self.sample_manifest(files, analysis_status, failure_reason)
        return self.pack(files, manifest)

    def initialize(self, data: bytes, archive_hash: str, manifest_hash: str, *, token: str = "t" * 32) -> dict:
        body = {"idempotency_key": "idem_12345678", "session_id": "session_12345678", "archive_size_bytes": len(data), "archive_sha256": archive_hash, "manifest_sha256": manifest_hash}
        return self.store.initialize(body, {"Idempotency-Key": body["idempotency_key"], "X-YKA-Install-Token": token})

    def multichunk_bundle(self) -> tuple[bytes, str, str]:
        files = self.sample_files()
        files["runtime.log"] = b"diagnostic fixture line\n" * 2300
        data, archive_hash, manifest_hash = self.pack(
            files, self.sample_manifest(files), method=zipfile.ZIP_STORED,
        )
        self.assertLess(48 * 1024, len(data))
        self.assertLess(len(data), 64 * 1024)
        return data, archive_hash, manifest_hash

    def test_https_api_lifecycle_with_hashes_and_commit_ack(self) -> None:
        data, archive_hash, manifest_hash = self.bundle(); init = self.initialize(data, archive_hash, manifest_hash)
        self.assertIn("upload_id", init); self.assertEqual(64 * 1024, init["chunk_size_bytes"])
        upload_id = init["upload_id"]
        headers = {"X-YKA-Install-Token": "t" * 32}
        self.store.put_chunk(upload_id, 0, 0, data, hashlib.sha256(data).hexdigest(), headers)
        committed = self.store.finalize(upload_id, {"archive_sha256": archive_hash, "manifest_sha256": manifest_hash}, headers)
        self.assertTrue(committed["case_code"].startswith("YKA-")); self.assertEqual(archive_hash, committed["archive_sha256"])
        self.assertTrue((self.settings.cases / committed["case_code"] / "bundle.zip").is_file())

    def test_authenticated_upload_survives_source_ip_changes(self) -> None:
        data, archive_hash, manifest_hash = self.bundle()
        body = {
            "idempotency_key": "mobile_ip_12345678",
            "session_id": "session_12345678",
            "archive_size_bytes": len(data),
            "archive_sha256": archive_hash,
            "manifest_sha256": manifest_hash,
        }
        headers = {
            "Idempotency-Key": body["idempotency_key"],
            "X-YKA-Install-Token": "t" * 32,
        }
        first_ip = "198.51.100.9"
        init = self.store.initialize(body, headers, first_ip)
        replay = self.store.initialize(body, headers, "203.0.113.7")
        self.assertEqual(init["upload_id"], replay["upload_id"])

        with self.assertRaisesRegex(collector.ApiError, "installation token"):
            self.store.put_chunk(init["upload_id"], 0, 0, data,
                                 hashlib.sha256(data).hexdigest(),
                                 {"X-YKA-Install-Token": "x" * 32},
                                 "203.0.113.7")

        upload_headers = {"X-YKA-Install-Token": "t" * 32}
        self.store.put_chunk(init["upload_id"], 0, 0, data,
                             hashlib.sha256(data).hexdigest(), upload_headers,
                             "203.0.113.7")
        committed = self.store.finalize(init["upload_id"], {
            "archive_sha256": archive_hash,
            "manifest_sha256": manifest_hash,
        }, upload_headers, "192.0.2.44")
        self.assertTrue(committed["case_code"].startswith("YKA-"))

        quota = collector.read_json(self.settings.state / "quota.json", {})
        ip_entries = quota["days"][collector.utc_day()]["_ips"]
        first_identity = hashlib.sha256(first_ip.encode()).hexdigest()
        self.assertEqual(1, ip_entries[first_identity]["sessions"])
        self.assertNotIn(hashlib.sha256(b"203.0.113.7").hexdigest(), ip_entries)
        self.assertNotIn(hashlib.sha256(b"192.0.2.44").hexdigest(), ip_entries)

    def test_failed_analysis_bundle_is_accepted_without_export_files(self) -> None:
        data, archive_hash, manifest_hash = self.bundle(
            "failed", include_success_files=False, failure_reason="no stable candidate")
        init = self.initialize(data, archive_hash, manifest_hash)
        headers = {"X-YKA-Install-Token": "t" * 32}
        self.store.put_chunk(init["upload_id"], 0, 0, data,
                             hashlib.sha256(data).hexdigest(), headers)
        committed = self.store.finalize(init["upload_id"], {
            "archive_sha256": archive_hash, "manifest_sha256": manifest_hash}, headers)
        self.assertTrue(committed["case_code"].startswith("YKA-"))

    def test_success_bundle_still_requires_canonical_and_import_code(self) -> None:
        data, archive_hash, manifest_hash = self.bundle(include_success_files=False)
        init = self.initialize(data, archive_hash, manifest_hash)
        headers = {"X-YKA-Install-Token": "t" * 32}
        self.store.put_chunk(init["upload_id"], 0, 0, data,
                             hashlib.sha256(data).hexdigest(), headers)
        with self.assertRaisesRegex(collector.ApiError, "missing required diagnostic files"):
            self.store.finalize(init["upload_id"], {
                "archive_sha256": archive_hash,
                "manifest_sha256": manifest_hash}, headers)

    def test_failed_analysis_bundle_requires_failure_reason(self) -> None:
        data, archive_hash, manifest_hash = self.bundle(
            "failed", include_success_files=False)
        init = self.initialize(data, archive_hash, manifest_hash)
        headers = {"X-YKA-Install-Token": "t" * 32}
        self.store.put_chunk(init["upload_id"], 0, 0, data,
                             hashlib.sha256(data).hexdigest(), headers)
        with self.assertRaisesRegex(collector.ApiError, "missing its failure reason"):
            self.store.finalize(init["upload_id"], {
                "archive_sha256": archive_hash,
                "manifest_sha256": manifest_hash}, headers)

    def test_http_missing_manifest_returns_422_instead_of_disconnecting(self) -> None:
        files = self.sample_files()
        data, archive_hash, manifest_hash = self.pack(
            files, self.sample_manifest(files), include_manifest=False)
        server = collector.Server(("127.0.0.1", 0), collector.Handler, self.settings)
        worker = threading.Thread(target=server.serve_forever, daemon=True); worker.start()
        connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=5)
        try:
            init = {"idempotency_key": "idem_12345678", "session_id": "session_12345678", "archive_size_bytes": len(data), "archive_sha256": archive_hash, "manifest_sha256": manifest_hash}
            headers = {"Content-Type": "application/json", "Idempotency-Key": init["idempotency_key"], "X-YKA-Install-Token": "t" * 32}
            connection.request("POST", "/v1/uploads/init", json.dumps(init).encode(), headers)
            response = connection.getresponse(); self.assertEqual(201, response.status)
            started = json.loads(response.read()); upload_id = started["upload_id"]
            self.assertEqual((0, 0), (started["received_bytes"], started["next_part"]))
            connection.request("PUT", f"/v1/uploads/{upload_id}/chunks/0", data, {"Content-Type": "application/octet-stream", "X-YKA-Chunk-SHA256": hashlib.sha256(data).hexdigest(), "X-YKA-Chunk-Offset": "0", "X-YKA-Install-Token": "t" * 32})
            response = connection.getresponse(); self.assertEqual(200, response.status); response.read()
            connection.request("POST", f"/v1/uploads/{upload_id}/finalize", json.dumps({"archive_sha256": archive_hash, "manifest_sha256": manifest_hash}).encode(), {"Content-Type": "application/json", "X-YKA-Install-Token": "t" * 32})
            response = connection.getresponse(); body = json.loads(response.read())
            self.assertEqual(422, response.status)
            self.assertIn("missing manifest.json", body["error"])
        finally:
            connection.close(); server.shutdown(); server.server_close(); worker.join(timeout=2)

    def test_http_rate_limit_uses_json_response_headers(self) -> None:
        with collector.Server(("127.0.0.1", 0), collector.Handler, self.settings) as server:
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=5)
            try:
                limit = collector.ApiError(429, "daily upload limit reached", 25_507, 0)
                with mock.patch.object(server.collector, "initialize", side_effect=limit):
                    connection.request("POST", "/v1/uploads/init", b"{}", {
                        "Idempotency-Key": "idem_12345678", "X-YKA-Install-Token": "t" * 32,
                    })
                    response = connection.getresponse()
                    raw = response.read()
                self.assertEqual(429, response.status)
                self.assertEqual("25507", response.getheader("Retry-After"))
                self.assertEqual("application/json", response.getheader("Content-Type"))
                self.assertEqual(str(len(raw)), response.getheader("Content-Length"))
                self.assertEqual("no-store", response.getheader("Cache-Control"))
                self.assertEqual("close", response.getheader("Connection"))
                self.assertTrue(response.will_close)
                self.assertEqual({
                    "error": "daily upload limit reached",
                    "remaining_daily_uploads": 0,
                    "retry_after_seconds": 25_507,
                }, json.loads(raw))

                connection.request("GET", "/v1/uploads/init")
                response = connection.getresponse()
                self.assertEqual(404, response.status)
                self.assertIsNone(response.getheader("Retry-After"))
                self.assertEqual({"error": "not found"}, json.loads(response.read()))
            finally:
                connection.close()
                server.shutdown()
                worker.join(timeout=2)

    def test_loopback_proxy_setting_requires_numeric_loopback_bind(self) -> None:
        with mock.patch.dict(os.environ, TEST_ENV, clear=True):
            self.assertFalse(collector.Settings().trust_loopback_proxy)
            os.environ["YKAPCAP_TRUST_LOOPBACK_PROXY"] = "1"
            for host in ("0.0.0.0", "::", "localhost", "192.0.2.10", "::1%zone"):
                with self.subTest(host=host), mock.patch.dict(os.environ, {"YKAPCAP_BIND_HOST": host}):
                    with self.assertRaisesRegex(collector.ApiError, "numeric loopback bind host"):
                        collector.Settings()
            for host in ("127.0.0.1", "::1"):
                with self.subTest(host=host), mock.patch.dict(os.environ, {"YKAPCAP_BIND_HOST": host}):
                    self.assertTrue(collector.Settings().trust_loopback_proxy)
            with mock.patch.dict(os.environ, {"YKAPCAP_TRUST_LOOPBACK_PROXY": "true"}):
                with self.assertRaisesRegex(collector.ApiError, "invalid server setting"):
                    collector.Settings()

    def test_http_uses_only_trusted_source_ip_for_quota(self) -> None:
        self.settings.ip_daily_sessions = 1
        data, archive_hash, manifest_hash = self.bundle()
        with collector.Server(("127.0.0.1", 0), collector.Handler, self.settings) as server:
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=5)

            def initialize(index: int, values: tuple[str, ...]) -> tuple[int, str]:
                body = json.dumps({
                    "idempotency_key": f"test_idem_{index}", "session_id": "session_12345678",
                    "archive_size_bytes": len(data), "archive_sha256": archive_hash,
                    "manifest_sha256": manifest_hash,
                }).encode()
                connection.putrequest("POST", "/v1/uploads/init")
                connection.putheader("Content-Length", str(len(body)))
                connection.putheader("Idempotency-Key", f"test_idem_{index}")
                connection.putheader("X-YKA-Install-Token", f"{index:032d}")
                connection.putheader("X-Forwarded-For", f"192.0.2.{index}")
                for value in values:
                    connection.putheader("X-Real-IP", value)
                connection.endheaders(body)
                response = connection.getresponse()
                return response.status, json.loads(response.read()).get("error", "")

            try:
                self.assertEqual((201, ""), initialize(1, ("invalid", "198.51.100.1")))
                self.assertEqual((429, "source IP daily upload limit reached"),
                                 initialize(2, ("198.51.100.2",)))
                self.settings.trust_loopback_proxy = True
                for values in ((), ("",), ("localhost",), ("198.51.100.1:443",),
                               ("198.51.100.1, 198.51.100.2",), ("198.51.100.1", "198.51.100.1"),
                               ("[2001:db8::1]",), ("2001:db8::1%zone",)):
                    with self.subTest(values=values):
                        self.assertEqual((400, "loopback proxy requires one valid X-Real-IP"),
                                         initialize(3, values))
                self.assertEqual((201, ""), initialize(3, ("198.51.100.1",)))
                self.assertEqual((201, ""), initialize(4, ("2001:db8::2",)))
                self.assertEqual((429, "source IP daily upload limit reached"),
                                 initialize(5, ("::ffff:198.51.100.1",)))
                self.assertEqual((429, "source IP daily upload limit reached"),
                                 initialize(6, ("2001:0db8:0:0:0:0:0:2",)))
            finally:
                connection.close()
                server.shutdown()
                worker.join(timeout=2)

    def test_nonloopback_peer_cannot_override_its_address(self) -> None:
        self.settings.trust_loopback_proxy = True
        handler = object.__new__(collector.Handler)
        handler.server = mock.Mock(settings=self.settings)
        handler.client_address = ("192.0.2.10", 12345)
        handler.headers = email.message.Message()
        handler.headers["X-Real-IP"] = "192.0.2.20"
        handler.headers["X-Forwarded-For"] = "192.0.2.30"
        self.assertEqual("192.0.2.10", handler._source_ip())

    def test_manifest_must_be_json_object(self) -> None:
        files = self.sample_files()
        _, _, manifest_hash = self.pack(files, [])
        archive = self.root / "bundle.zip"
        with self.assertRaises(collector.ApiError) as raised:
            collector.validate_archive(archive, manifest_hash, self.settings)
        self.assertEqual(422, raised.exception.status)
        self.assertIn("JSON object", str(raised.exception))

    def test_archive_preflights_compression_method(self) -> None:
        files = self.sample_files()
        archive = self.root / "bundle.zip"
        manifest = self.sample_manifest(files)
        _, _, digest = self.pack(files, manifest, method=zipfile.ZIP_STORED)
        collector.validate_archive(archive, digest, self.settings)

        _, _, digest = self.pack(files, manifest, method=zipfile.ZIP_BZIP2)
        with mock.patch.object(zipfile.ZipFile, "open", side_effect=AssertionError("entry opened")):
            with self.assertRaisesRegex(collector.ApiError, "unsupported compression method") as raised:
                collector.validate_archive(archive, digest, self.settings)
        self.assertEqual(422, raised.exception.status)

    def test_capture_minimum_section_header_length(self) -> None:
        capture = self.sample_files()["capture.pcapng"][:28]
        path = self.root / "one-section.pcapng"
        path.write_bytes(capture)
        self.assertEqual("pcapng", collector.validate_capture(path))

        path.write_bytes(capture[:4] + (24).to_bytes(4, "little") + capture[8:])
        with self.assertRaisesRegex(collector.ApiError, "invalid PCAPNG block length"):
            collector.validate_capture(path)

    def test_capture_validates_legacy_pcap_and_mixed_endian_sections(self) -> None:
        path = self.root / "capture.bin"
        pcap = bytes.fromhex(
            "d4c3b2a1 02000400 00000000 00000000 ffff0000 65000000"
            " 00000000 00000000 04000000 04000000 01020304")
        path.write_bytes(pcap)
        self.assertEqual("pcap", collector.validate_capture(path))

        first = self.sample_files()["capture.pcapng"]
        second = bytes.fromhex(
            "0a0d0d0a 0000001c 1a2b3c4d 00010000 ffffffffffffffff 0000001c"
            " 00000001 00000014 00650000 ffff0000 00000014")
        path.write_bytes(first + second)
        self.assertEqual("pcapng", collector.validate_capture(path))

    def test_pcapng_large_block_is_validated_incrementally(self) -> None:
        path = self.root / "large.pcapng"
        length = 1024 * 1024
        with path.open("wb") as output:
            output.write(b"\x0a\x0d\x0d\x0a" + length.to_bytes(4, "little"))
            output.write(b"\x4d\x3c\x2b\x1a")
            output.write(b"\x01\x00\x00\x00")
            output.write(b"\x00" * (length - 20))
            output.write(length.to_bytes(4, "little"))
        self.assertEqual("pcapng", collector.validate_capture(path))

    def test_pcapng_unknown_section_version_is_rejected(self) -> None:
        path = self.root / "unknown-version.pcapng"
        capture = bytearray(self.sample_files()["capture.pcapng"])
        capture[12:16] = b"\x00\x00\x01\x00"
        path.write_bytes(capture)
        with self.assertRaises(collector.ApiError) as raised:
            collector.validate_capture(path)
        self.assertEqual(422, raised.exception.status)
        self.assertIn("section version", str(raised.exception))

    def test_settings_reject_storage_smaller_than_archive(self) -> None:
        with mock.patch.dict(os.environ, {
            **TEST_ENV, "YKAPCAP_MAX_STORAGE_BYTES": str(128 * 1024 * 1024 - 1),
        }, clear=True):
            with self.assertRaisesRegex(collector.ApiError, "max storage cannot be smaller"):
                collector.Settings()

    def test_default_limits_bound_one_128_mib_diagnostic_bundle(self) -> None:
        with mock.patch.dict(os.environ, TEST_ENV, clear=True):
            settings = collector.Settings()
        self.assertEqual(128 * 1024 * 1024, settings.max_archive_bytes)
        self.assertEqual(128 * 1024 * 1024, settings.max_uncompressed_bytes)
        self.assertEqual(112 * 1024 * 1024, settings.max_capture_bytes)
        self.assertEqual(16 * 1024 * 1024, settings.max_auxiliary_bytes)
        self.assertEqual(16 * 1024 * 1024, settings.max_metadata_json_bytes)
        self.assertEqual(112 * 1024 * 1024, settings.max_file_bytes)
        self.assertGreaterEqual(settings.daily_bytes, settings.max_archive_bytes)

    def test_settings_reject_limits_above_hard_bundle_budget(self) -> None:
        for name, value in (
                ("YKAPCAP_MAX_ARCHIVE_BYTES", 128 * 1024 * 1024 + 1),
                ("YKAPCAP_MAX_UNCOMPRESSED_BYTES", 128 * 1024 * 1024 + 1),
                ("YKAPCAP_MAX_CAPTURE_BYTES", 112 * 1024 * 1024 + 1),
                ("YKAPCAP_MAX_AUXILIARY_BYTES", 16 * 1024 * 1024 + 1),
                ("YKAPCAP_MAX_METADATA_JSON_BYTES", 16 * 1024 * 1024 + 1),
                ("YKAPCAP_MAX_MANIFEST_BYTES", 1024 * 1024 + 1),
                ("YKAPCAP_MAX_ARCHIVE_ENTRIES", 65)):
            with self.subTest(name=name), mock.patch.dict(
                    os.environ, {**TEST_ENV, name: str(value)}, clear=True):
                with self.assertRaises(collector.ApiError):
                    collector.Settings()

    def test_settings_reject_non_decimal_integer_text(self) -> None:
        for value in ("", "not-a-number", "+1", "1.5"):
            with self.subTest(value=value), mock.patch.dict(
                    os.environ, {**TEST_ENV, "YKAPCAP_MAX_ARCHIVE_BYTES": value}, clear=True):
                with self.assertRaisesRegex(collector.ApiError,
                                            "YKAPCAP_MAX_ARCHIVE_BYTES"):
                    collector.Settings()

    def test_effective_config_uses_metadata_limit_not_manifest_limit(self) -> None:
        files = self.sample_files()
        builtin_path = (HERE.parents[2] / "app" / "src" / "main" / "assets"
                        / "yka" / "YKAConfigBuiltin.json")
        builtin = json.loads(builtin_path.read_text(encoding="utf-8"))
        config = json.loads(files["config/effective.json"])
        for key in ("compatibility_profiles", "compact_catalog", "compact_registry",
                    "pool_catalog"):
            config[key] = builtin[key]
        config_raw = json.dumps(config, ensure_ascii=False, indent=2).encode()
        with mock.patch.dict(os.environ, TEST_ENV, clear=True):
            production = collector.Settings()
        self.assertGreater(len(config_raw), production.max_manifest_bytes)
        self.assertLess(len(config_raw), production.max_metadata_json_bytes)
        files["config/effective.json"] = config_raw
        _, _, manifest_hash = self.pack(files, self.sample_manifest(files))
        collector.validate_archive(
            self.root / "bundle.zip", manifest_hash, production)

        production.max_metadata_json_bytes = len(config_raw) - 1
        with self.assertRaisesRegex(collector.ApiError,
                                    "config/effective.json exceeds its server limit"):
            collector.validate_archive(
                self.root / "bundle.zip", manifest_hash, production)

    def test_manifest_keeps_its_separate_one_file_limit(self) -> None:
        files = self.sample_files()
        manifest = self.sample_manifest(files)
        manifest["padding"] = [
            hashlib.sha256(f"manifest-{index}".encode()).hexdigest()
            for index in range(2500)
        ]
        _, _, manifest_hash = self.pack(files, manifest)
        with self.assertRaisesRegex(collector.ApiError,
                                    "manifest.json exceeds its server limit"):
            collector.validate_archive(
                self.root / "bundle.zip", manifest_hash, self.settings)

    def test_storage_admission_counts_one_global_reservation_per_upload(self) -> None:
        self.settings.max_archive_bytes = 6 * 1024 * 1024
        self.settings.max_storage_bytes = 10 * 1024 * 1024
        self.settings.daily_sessions = self.settings.global_daily_sessions = 4
        self.settings.ip_daily_sessions = 4
        self.settings.daily_bytes = self.settings.global_daily_bytes = 24 * 1024 * 1024
        self.settings.ip_daily_bytes = 24 * 1024 * 1024
        size = 6 * 1024 * 1024
        headers = {"X-YKA-Install-Token": "t" * 32}
        first = {"idempotency_key": "reserve_one_12345678", "session_id": "reserve_session_one",
                 "archive_size_bytes": size, "archive_sha256": "1" * 64,
                 "manifest_sha256": "2" * 64}
        headers["Idempotency-Key"] = first["idempotency_key"]
        self.store.initialize(first, headers)
        self.assertEqual(size, self.store._reserved_storage_bytes())
        second = dict(first, idempotency_key="reserve_two_12345678",
                      session_id="reserve_session_two", archive_sha256="3" * 64)
        headers["Idempotency-Key"] = second["idempotency_key"]
        with self.assertRaises(collector.ApiError) as raised:
            self.store.initialize(second, headers)
        self.assertEqual(507, raised.exception.status)

    def test_chunk_rechecks_runtime_storage_limit(self) -> None:
        data, archive_hash, manifest_hash = self.bundle()
        init = self.initialize(data, archive_hash, manifest_hash)
        with mock.patch.object(self.store, "_storage_usage_bytes",
                               return_value=self.settings.max_storage_bytes):
            with self.assertRaises(collector.ApiError) as raised:
                self.store.put_chunk(init["upload_id"], 0, 0, data,
                                     hashlib.sha256(data).hexdigest(),
                                     {"X-YKA-Install-Token": "t" * 32})
        self.assertEqual(507, raised.exception.status)

    def _upload_complete_archive(self) -> tuple[bytes, str, dict[str, str], dict[str, str]]:
        data, archive_hash, manifest_hash = self.bundle()
        upload_id = self.initialize(data, archive_hash, manifest_hash)["upload_id"]
        body = {"archive_sha256": archive_hash, "manifest_sha256": manifest_hash}
        headers = {"X-YKA-Install-Token": "t" * 32}
        self.store.put_chunk(upload_id, 0, 0, data, archive_hash, headers)
        return data, upload_id, body, headers

    def test_finalize_retries_after_root_waterline_recovers(self) -> None:
        data, upload_id, body, headers = self._upload_complete_archive()
        self.settings.min_free_bytes = 4096
        part = self.settings.parts / upload_id
        with mock.patch.object(collector.shutil, "disk_usage",
                               return_value=mock.Mock(free=4095)):
            with self.assertRaisesRegex(collector.ApiError, "disk waterline") as raised:
                self.store.finalize(upload_id, body, headers)
        self.assertEqual(507, raised.exception.status)
        self.assertEqual("uploading", collector.read_json(part / "state.json", {})["status"])
        self.assertEqual(data, (part / "archive.zip.part").read_bytes())
        self.assertEqual([], list(self.settings.cases.iterdir()))

        ack = self.store.finalize(upload_id, body, headers)
        published = self.settings.cases / ack["case_code"] / "bundle.zip"
        self.assertEqual(data, published.read_bytes())
        with mock.patch.object(collector.shutil, "disk_usage",
                               return_value=mock.Mock(free=0)):
            self.assertEqual(ack, self.store.finalize(upload_id, body, headers))

    @unittest.skipUnless(os.name == "posix", "requires POSIX file modes")
    def test_sealed_case_grants_reader_access_without_requesting_setid(self) -> None:
        self.settings.cases.chmod(0o2750)
        _, upload_id, body, headers = self._upload_complete_archive()
        ack = self.store.finalize(upload_id, body, headers)
        case = self.settings.cases / ack["case_code"]
        self.assertEqual(stat.S_IMODE(case.stat().st_mode), 0o750)
        self.assertEqual(case.stat().st_gid, self.settings.cases.stat().st_gid)
        for output in (case / "bundle.zip", case / "manifest.json"):
            self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o640)
            self.assertEqual(output.stat().st_gid, case.stat().st_gid)

    def test_finalize_copy_checks_destination_space_and_is_resumable(self) -> None:
        data, upload_id, body, headers = self._upload_complete_archive()
        self.settings.min_free_bytes = 4096
        part = self.settings.parts / upload_id

        def disk_usage(path: Path) -> mock.Mock:
            if path == self.settings.cases:
                return mock.Mock(free=self.settings.min_free_bytes + len(data) - 1)
            self.assertEqual(self.settings.root, path)
            return mock.Mock(free=1024 * 1024)

        with mock.patch.object(collector.os, "link",
                               side_effect=OSError(errno.EXDEV, "different filesystem")):
            with mock.patch.object(collector.shutil, "disk_usage", side_effect=disk_usage):
                with mock.patch.object(collector.shutil, "copy2") as copy:
                    with self.assertRaisesRegex(collector.ApiError, "disk waterline") as raised:
                        self.store.finalize(upload_id, body, headers)
                    copy.assert_not_called()
            self.assertEqual(507, raised.exception.status)
            self.assertEqual("uploading", collector.read_json(part / "state.json", {})["status"])
            self.assertEqual(data, (part / "archive.zip.part").read_bytes())
            self.assertEqual([], list(self.settings.cases.iterdir()))
            ack = self.store.finalize(upload_id, body, headers)

        self.assertEqual(data, (self.settings.cases / ack["case_code"] / "bundle.zip").read_bytes())
        self.assertFalse(part.exists())

    def test_finalize_rejects_copy_that_would_use_another_upload_reservation(self) -> None:
        data, upload_id, body, headers = self._upload_complete_archive()
        self.settings.daily_sessions = 2
        reservation_size = len(data)
        other = {"idempotency_key": "other_12345678", "session_id": "other_session_12345678",
                 "archive_size_bytes": reservation_size, **body}
        self.store.initialize(other, {**headers, "Idempotency-Key": other["idempotency_key"]})
        self.assertEqual(reservation_size, self.store._reserved_storage_bytes())
        self.settings.max_storage_bytes = self.store._storage_usage_bytes() + len(data) + 512

        with mock.patch.object(collector.os, "link",
                               side_effect=OSError(errno.EXDEV, "different filesystem")):
            with mock.patch.object(collector.shutil, "copy2") as copy:
                with self.assertRaisesRegex(collector.ApiError, "storage limit") as raised:
                    self.store.finalize(upload_id, body, headers)
                copy.assert_not_called()
        self.assertEqual(507, raised.exception.status)
        self.assertEqual(reservation_size, self.store._reserved_storage_bytes())
        self.assertEqual([], list(self.settings.cases.iterdir()))

        with mock.patch.object(collector.shutil, "copy2") as copy:
            ack = self.store.finalize(upload_id, body, headers)
            copy.assert_not_called()
        self.assertEqual(data, (self.settings.cases / ack["case_code"] / "bundle.zip").read_bytes())
        self.assertEqual(reservation_size, self.store._reserved_storage_bytes())

    def test_finalize_rechecks_waterline_after_staging_before_publication(self) -> None:
        data, upload_id, body, headers = self._upload_complete_archive()
        self.settings.min_free_bytes = 4096
        part = self.settings.parts / upload_id

        def disk_usage(path: Path) -> mock.Mock:
            if path == self.settings.cases and list(path.glob(".*.part/bundle.zip")):
                return mock.Mock(free=4095)
            return mock.Mock(free=1024 * 1024)

        with mock.patch.object(collector.shutil, "disk_usage", side_effect=disk_usage):
            with self.assertRaisesRegex(collector.ApiError, "disk waterline") as raised:
                self.store.finalize(upload_id, body, headers)
        self.assertEqual(507, raised.exception.status)
        self.assertEqual([], list(self.settings.cases.iterdir()))
        self.assertEqual(data, (part / "archive.zip.part").read_bytes())
        self.assertEqual("uploading", collector.read_json(part / "state.json", {})["status"])

    def test_finalize_discards_partial_copy_after_destination_runs_out_of_space(self) -> None:
        data, upload_id, body, headers = self._upload_complete_archive()
        part = self.settings.parts / upload_id

        def partial_copy(source: Path, target: Path) -> None:
            target.write_bytes(source.read_bytes()[:12])
            raise OSError(errno.ENOSPC, "destination is full")

        with mock.patch.object(collector.os, "link",
                               side_effect=OSError(errno.EXDEV, "different filesystem")):
            with mock.patch.object(collector.shutil, "copy2", side_effect=partial_copy):
                with self.assertRaisesRegex(collector.ApiError, "could not stage case") as raised:
                    self.store.finalize(upload_id, body, headers)
        self.assertEqual(507, raised.exception.status)
        self.assertEqual([], list(self.settings.cases.iterdir()))
        self.assertEqual(data, (part / "archive.zip.part").read_bytes())
        self.assertEqual("uploading", collector.read_json(part / "state.json", {})["status"])
        self.assertEqual(body["archive_sha256"], self.store.finalize(upload_id, body, headers)["archive_sha256"])

    def test_storage_counts_one_inode_for_two_links_and_counts_a_separate_copy(self) -> None:
        data = b"archive payload"
        original = self.settings.parts / "original"
        original.write_bytes(data)
        os.link(original, self.settings.cases / "hardlink")
        (self.settings.retained / "copy").write_bytes(data)

        self.assertEqual(len(data) * 2, self.store._storage_usage_bytes())

    def test_slow_header_has_hard_deadline_and_releases_connection_slot(self) -> None:
        self.settings.max_connections = 1
        self.settings.first_request_seconds = 0.3
        server = collector.Server(("127.0.0.1", 0), collector.Handler, self.settings)
        worker = threading.Thread(target=server.serve_forever, daemon=True); worker.start()
        slow = socket.create_connection(("127.0.0.1", server.server_port), timeout=2)
        try:
            slow.sendall(b"POST /v1/uploads/init HTTP/1.1\r\nHost: localhost\r\n")
            time.sleep(0.7)
            self._assert_http_slot_recovers(server.server_port)
        finally:
            slow.close(); server.shutdown(); server.server_close(); worker.join(timeout=2)

    def test_slow_body_cannot_extend_total_request_deadline(self) -> None:
        self.settings.max_connections = 1
        self.settings.first_request_seconds = 1
        self.settings.request_seconds = 0.4
        self.settings.idle_seconds = 1
        self.settings.rate_grace_seconds = 10
        server = collector.Server(("127.0.0.1", 0), collector.Handler, self.settings)
        worker = threading.Thread(target=server.serve_forever, daemon=True); worker.start()
        slow = socket.create_connection(("127.0.0.1", server.server_port), timeout=2)
        try:
            slow.sendall(b"POST /v1/uploads/init HTTP/1.1\r\nHost: localhost\r\n"
                         b"X-YKA-Install-Token: tttttttttttttttttttttttttttttttt\r\n"
                         b"Idempotency-Key: idem_12345678\r\n"
                         b"Content-Length: 100\r\nConnection: close\r\n\r\na")
            for _ in range(10):
                time.sleep(0.08)
                try:
                    slow.sendall(b"b")
                except OSError:
                    break
            self._assert_http_slot_recovers(server.server_port)
        finally:
            slow.close(); server.shutdown(); server.server_close(); worker.join(timeout=2)

    def _assert_http_slot_recovers(self, port: int) -> None:
        deadline = time.monotonic() + 2
        last_error: Exception | None = None
        while time.monotonic() < deadline:
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=1)
            try:
                connection.request("GET", "/")
                response = connection.getresponse()
                response.read()
                self.assertEqual(404, response.status)
                return
            except Exception as error:
                last_error = error
                time.sleep(0.05)
            finally:
                connection.close()
        self.fail(f"collector slot did not recover: {last_error}")

    def test_analysis_status_must_be_supported_string(self) -> None:
        files = self.sample_files()
        manifest = self.sample_manifest(files, ["success"])
        _, _, manifest_hash = self.pack(files, manifest)
        with self.assertRaises(collector.ApiError) as raised:
            collector.validate_archive(self.root / "bundle.zip", manifest_hash, self.settings)
        self.assertEqual(422, raised.exception.status)
        self.assertIn("analysis status", str(raised.exception))

    def test_metadata_rejects_empty_signatures_and_noncontainer_config(self) -> None:
        for name in ("empty-signatures", "string-catalog"):
            with self.subTest(name=name):
                files = self.sample_files()
                if name == "empty-signatures":
                    game = json.loads(files["game.json"])
                    game["installed_targets"][0]["signatures"] = []
                    files["game.json"] = json.dumps(game, separators=(",", ":")).encode()
                else:
                    config = json.loads(files["config/effective.json"])
                    config["compact_catalog"] = ""
                    files["config/effective.json"] = json.dumps(
                        config, separators=(",", ":")).encode()
                _, _, manifest_hash = self.pack(files, self.sample_manifest(files))
                with self.assertRaises(collector.ApiError) as raised:
                    collector.validate_archive(self.root / "bundle.zip", manifest_hash,
                                               self.settings)
                self.assertEqual(422, raised.exception.status)

    def test_malformed_manifest_entries_are_stable_422_errors(self) -> None:
        files = self.sample_files()
        baseline = self.sample_manifest(files)
        baseline_entries = baseline["files"]
        self.assertIsInstance(baseline_entries, list)
        cases: dict[str, list[object]] = {
            "entry-not-object": ["capture.pcapng", *baseline_entries[1:]],
            "path-not-string": [{**baseline_entries[0], "path": ["capture.pcapng"]}, *baseline_entries[1:]],
            "unsafe-path": [{**baseline_entries[0], "path": "../capture.pcapng"}, *baseline_entries[1:]],
            "duplicate-path": [*baseline_entries, dict(baseline_entries[0])],
            "size-not-integer": [{**baseline_entries[0], "sizeBytes": "28"}, *baseline_entries[1:]],
            "size-is-boolean": [{**baseline_entries[0], "sizeBytes": True}, *baseline_entries[1:]],
            "size-is-negative": [{**baseline_entries[0], "sizeBytes": -1}, *baseline_entries[1:]],
            "hash-not-string": [{**baseline_entries[0], "sha256": ["0" * 64]}, *baseline_entries[1:]],
            "hash-not-lowercase-sha256": [{**baseline_entries[0], "sha256": "A" * 64}, *baseline_entries[1:]],
        }
        for name, entries in cases.items():
            with self.subTest(name=name):
                manifest = dict(baseline); manifest["files"] = entries
                _, _, manifest_hash = self.pack(files, manifest)
                with self.assertRaises(collector.ApiError) as raised:
                    collector.validate_archive(self.root / "bundle.zip", manifest_hash, self.settings)
                self.assertEqual(422, raised.exception.status)

    def test_chunk_hash_mismatch_is_rejected(self) -> None:
        data, archive_hash, manifest_hash = self.bundle(); upload_id = self.initialize(data, archive_hash, manifest_hash)["upload_id"]
        with self.assertRaises(collector.ApiError): self.store.put_chunk(upload_id, 0, 0, data, "0" * 64, {"X-YKA-Install-Token": "t" * 32})

    def test_idempotency_replay_returns_same_upload(self) -> None:
        data, archive_hash, manifest_hash = self.bundle(); first = self.initialize(data, archive_hash, manifest_hash); second = self.initialize(data, archive_hash, manifest_hash)
        self.assertEqual(first["upload_id"], second["upload_id"])
        for response in (first, second):
            self.assertEqual((0, 0), (response["received_bytes"], response["next_part"]))

    def test_init_replays_committed_offsets_for_the_same_upload(self) -> None:
        data, archive_hash, manifest_hash = self.bundle()
        self.settings.chunk_bytes = len(data) // 6 + 4
        first = self.initialize(data, archive_hash, manifest_hash)
        upload_id = first["upload_id"]
        headers = {"X-YKA-Install-Token": "t" * 32}
        chunk_size = first["chunk_size_bytes"]
        offset = 0
        for index, size in enumerate((chunk_size - 1, chunk_size, chunk_size, chunk_size, chunk_size)):
            chunk = data[offset:offset + size]
            self.store.put_chunk(upload_id, index, offset, chunk, hashlib.sha256(chunk).hexdigest(), headers)
            offset += size

        archive = self.settings.parts / upload_id / "archive.zip.part"
        with archive.open("ab") as output:
            output.write(data[offset:offset + 1])
        self.store = collector.Store(self.settings)

        replay = self.initialize(data, archive_hash, manifest_hash)
        self.assertEqual(upload_id, replay["upload_id"])
        self.assertEqual((5 * chunk_size - 1, 5), (replay["received_bytes"], replay["next_part"]))
        with self.assertRaisesRegex(collector.ApiError, "idempotency key was reused"):
            self.initialize(data, "0" * 64, manifest_hash)
        other = self.initialize(data, archive_hash, manifest_hash, token="u" * 32)
        self.assertNotEqual(upload_id, other["upload_id"])
        self.assertEqual((0, 0), (other["received_bytes"], other["next_part"]))

        last_chunk = data[offset:]
        self.assertGreater(len(last_chunk), 0)
        self.assertLess(len(last_chunk), chunk_size)
        self.store.put_chunk(upload_id, 5, offset, last_chunk, hashlib.sha256(last_chunk).hexdigest(), headers)
        received = self.initialize(data, archive_hash, manifest_hash)
        self.assertEqual(upload_id, received["upload_id"])
        self.assertEqual((len(data), 6), (received["received_bytes"], received["next_part"]))
        self.assertNotIn("commit_ack", received)
        body = {"archive_sha256": archive_hash, "manifest_sha256": manifest_hash}
        ack = self.store.finalize(upload_id, body, headers)
        self.assertEqual(archive_hash, ack["archive_sha256"])

    def test_existing_upload_keeps_chunk_size_after_reconfiguration(self) -> None:
        data, archive_hash, manifest_hash = self.multichunk_bundle()
        original_size = 32 * 1024
        for token_prefix, configured_size, legacy in (
            ("a", 64 * 1024, False),
            ("b", 16 * 1024, False),
            ("c", 64 * 1024, True),
        ):
            with self.subTest(configured_size=configured_size, legacy=legacy):
                token = token_prefix * 32
                headers = {"X-YKA-Install-Token": token}
                self.settings.ip_daily_sessions = 4
                self.settings.chunk_bytes = original_size
                first = self.initialize(data, archive_hash, manifest_hash, token=token)
                upload_id = first["upload_id"]
                prefix = data[:original_size]
                digest = hashlib.sha256(prefix).hexdigest()
                self.store.put_chunk(upload_id, 0, 0, prefix, digest, headers)
                if legacy:
                    state_path = self.settings.parts / upload_id / "state.json"
                    state = collector.read_json(state_path, {})
                    state.pop("chunk_size_bytes", None)
                    collector.atomic_json(state_path, state)
                    mapping_path = self.settings.state / "idempotency.json"
                    mappings = collector.read_json(mapping_path, {})
                    mappings[state["idempotency_hash"]].pop("chunk_size_bytes", None)
                    collector.atomic_json(mapping_path, mappings)

                self.settings.chunk_bytes = configured_size
                self.store = collector.Store(self.settings)
                resumed = self.initialize(data, archive_hash, manifest_hash, token=token)
                self.assertEqual(upload_id, resumed["upload_id"])
                self.assertEqual(original_size, resumed["chunk_size_bytes"])
                self.assertEqual((original_size, 1), (resumed["received_bytes"], resumed["next_part"]))

                oversized = prefix + b"\x00"
                with self.assertRaises(collector.ApiError) as error:
                    self.store.preflight_chunk(upload_id, 0, 0, len(oversized), headers)
                self.assertEqual(413, error.exception.status)
                with self.assertRaises(collector.ApiError) as error:
                    self.store.put_chunk(
                        upload_id, 0, 0, oversized, hashlib.sha256(oversized).hexdigest(), headers,
                    )
                self.assertEqual(413, error.exception.status)

                remaining = data[original_size:]
                self.store.preflight_chunk(upload_id, 1, original_size, len(remaining), headers)
                self.store.put_chunk(
                    upload_id, 1, original_size, remaining, hashlib.sha256(remaining).hexdigest(), headers,
                )
                request = {"archive_sha256": archive_hash, "manifest_sha256": manifest_hash}
                ack = self.store.finalize(upload_id, request, headers)
                self.assertEqual(archive_hash, ack["archive_sha256"])

                self.store = collector.Store(self.settings)
                self.store.preflight_chunk(upload_id, 0, 0, original_size, headers)
                self.store.put_chunk(upload_id, 0, 0, prefix, digest, headers)
                replay = self.initialize(data, archive_hash, manifest_hash, token=token)
                self.assertEqual(ack, replay["commit_ack"])

    def test_completed_idempotency_replay_returns_same_ack_without_new_quota(self) -> None:
        data, archive_hash, manifest_hash = self.bundle()
        first = self.initialize(data, archive_hash, manifest_hash)
        headers = {"X-YKA-Install-Token": "t" * 32}
        self.store.put_chunk(first["upload_id"], 0, 0, data, hashlib.sha256(data).hexdigest(), headers)
        ack = self.store.finalize(first["upload_id"], {"archive_sha256": archive_hash, "manifest_sha256": manifest_hash}, headers)

        restarted = collector.Store(self.settings)
        body = {"idempotency_key": "idem_12345678", "session_id": "session_12345678", "archive_size_bytes": len(data), "archive_sha256": archive_hash, "manifest_sha256": manifest_hash}
        replay = restarted.initialize(body, {"Idempotency-Key": body["idempotency_key"], "X-YKA-Install-Token": "t" * 32})
        self.assertEqual(first["upload_id"], replay["upload_id"])
        self.assertTrue(replay["completed"])
        self.assertEqual(ack, replay["commit_ack"])
        self.assertNotIn("received_bytes", replay)
        self.assertNotIn("next_part", replay)
        restarted.put_chunk(first["upload_id"], 0, 0, data, hashlib.sha256(data).hexdigest(), headers)
        self.assertEqual(ack, restarted.finalize(first["upload_id"], {"archive_sha256": archive_hash, "manifest_sha256": manifest_hash}, headers))

        quota = collector.read_json(self.settings.state / "quota.json", {})
        identity = hashlib.sha256(("t" * 32).encode()).hexdigest()
        entry = quota["days"][collector.utc_day()][identity]
        self.assertEqual(1, entry["sessions"])
        self.assertEqual(len(data), entry["bytes"])
        self.assertEqual({}, entry["reservations"])
        self.assertEqual(1, len(list(self.settings.cases.iterdir())))

    def test_completed_case_and_ack_have_no_time_based_expiry(self) -> None:
        data, archive_hash, manifest_hash = self.bundle()
        first = self.initialize(data, archive_hash, manifest_hash)
        headers = {"X-YKA-Install-Token": "t" * 32}
        self.store.put_chunk(first["upload_id"], 0, 0, data, hashlib.sha256(data).hexdigest(), headers)
        ack = self.store.finalize(first["upload_id"], {"archive_sha256": archive_hash, "manifest_sha256": manifest_hash}, headers)
        case = self.settings.cases / ack["case_code"]
        old = os.path.getmtime(case) - 30 * 86400
        os.utime(case, (old, old))
        self.store.cleanup()
        self.assertTrue(case.exists())
        self.assertEqual(0, ack["expires_at_epoch_ms"])

        body = {"idempotency_key": "idem_12345678", "session_id": "session_12345678", "archive_size_bytes": len(data), "archive_sha256": archive_hash, "manifest_sha256": manifest_hash}
        replay = self.store.initialize(body, {"Idempotency-Key": body["idempotency_key"], "X-YKA-Install-Token": "t" * 32})
        self.assertEqual(ack, replay["commit_ack"])
        self.store.put_chunk(first["upload_id"], 0, 0, data, hashlib.sha256(data).hexdigest(), headers)
        self.assertEqual(ack, self.store.finalize(first["upload_id"], {"archive_sha256": archive_hash, "manifest_sha256": manifest_hash}, headers))

    def test_completed_multichunk_replay_uses_persisted_chunk_receipts(self) -> None:
        self.settings.chunk_bytes = 128
        data, archive_hash, manifest_hash = self.bundle()
        first = self.initialize(data, archive_hash, manifest_hash)
        headers = {"X-YKA-Install-Token": "t" * 32}
        for index, offset in enumerate(range(0, len(data), self.settings.chunk_bytes)):
            chunk = data[offset:offset + self.settings.chunk_bytes]
            self.store.put_chunk(first["upload_id"], index, offset, chunk, hashlib.sha256(chunk).hexdigest(), headers)
        ack = self.store.finalize(first["upload_id"], {"archive_sha256": archive_hash, "manifest_sha256": manifest_hash}, headers)

        case = self.settings.cases / ack["case_code"]
        import shutil
        shutil.rmtree(case)
        for index, offset in enumerate(range(0, len(data), self.settings.chunk_bytes)):
            chunk = data[offset:offset + self.settings.chunk_bytes]
            self.store.put_chunk(first["upload_id"], index, offset, chunk, hashlib.sha256(chunk).hexdigest(), headers)
        self.assertEqual(ack, self.store.finalize(first["upload_id"], {"archive_sha256": archive_hash, "manifest_sha256": manifest_hash}, headers))

    def test_finalize_recovers_same_ack_after_case_commit_mapping_failure(self) -> None:
        data, archive_hash, manifest_hash = self.bundle()
        first = self.initialize(data, archive_hash, manifest_hash)
        headers = {"X-YKA-Install-Token": "t" * 32}
        self.store.put_chunk(first["upload_id"], 0, 0, data, hashlib.sha256(data).hexdigest(), headers)
        with mock.patch.object(self.store, "_save_mappings", side_effect=OSError("simulated mapping failure")):
            with self.assertRaisesRegex(OSError, "simulated"):
                self.store.finalize(first["upload_id"], {"archive_sha256": archive_hash, "manifest_sha256": manifest_hash}, headers)

        committed_cases = list(self.settings.cases.iterdir())
        self.assertEqual(1, len(committed_cases))
        replay = self.initialize(data, archive_hash, manifest_hash)
        self.assertTrue(replay["completed"])
        self.assertEqual(first["upload_id"], replay["upload_id"])
        recovered = collector.Store(self.settings).finalize(first["upload_id"], {"archive_sha256": archive_hash, "manifest_sha256": manifest_hash}, headers)
        self.assertEqual(replay["commit_ack"], recovered)
        self.assertEqual(committed_cases[0].name, recovered["case_code"])
        self.assertEqual(1, len(list(self.settings.cases.iterdir())))
        quota = collector.read_json(self.settings.state / "quota.json", {})
        identity = hashlib.sha256(("t" * 32).encode()).hexdigest()
        self.assertEqual({}, quota["days"][collector.utc_day()][identity]["reservations"])

    def test_put_chunk_state_commit_failure_rolls_back_appended_bytes(self) -> None:
        data, archive_hash, manifest_hash = self.bundle()
        upload_id = self.initialize(data, archive_hash, manifest_hash)["upload_id"]
        state_path = self.settings.parts / upload_id / "state.json"
        archive_path = self.settings.parts / upload_id / "archive.zip.part"
        original_atomic_json = collector.atomic_json

        def fail_state(path: Path, value: object) -> None:
            if path == state_path:
                raise OSError("simulated state persistence failure")
            original_atomic_json(path, value)

        with mock.patch.object(collector, "atomic_json", side_effect=fail_state):
            with self.assertRaisesRegex(OSError, "simulated"):
                self.store.put_chunk(upload_id, 0, 0, data, hashlib.sha256(data).hexdigest(), {"X-YKA-Install-Token": "t" * 32})

        self.assertEqual(0, archive_path.stat().st_size)
        state = collector.read_json(state_path, {})
        self.assertEqual(0, state["received"])
        self.assertEqual(0, state["next_part"])

    def test_replayed_chunk_repairs_uncommitted_archive_tail(self) -> None:
        data, archive_hash, manifest_hash = self.bundle()
        upload_id = self.initialize(data, archive_hash, manifest_hash)["upload_id"]
        headers = {"X-YKA-Install-Token": "t" * 32}
        digest = hashlib.sha256(data).hexdigest()
        self.store.put_chunk(upload_id, 0, 0, data, digest, headers)
        archive_path = self.settings.parts / upload_id / "archive.zip.part"
        with archive_path.open("ab") as output:
            output.write(b"uncommitted-tail")

        self.store.put_chunk(upload_id, 0, 0, data, digest, headers)
        self.assertEqual(len(data), archive_path.stat().st_size)
        self.assertEqual(
            archive_hash,
            self.store.finalize(upload_id, {"archive_sha256": archive_hash, "manifest_sha256": manifest_hash}, headers)["archive_sha256"],
        )

    def test_stale_mapping_releases_quota_before_reinitializing(self) -> None:
        data, archive_hash, manifest_hash = self.bundle()
        first = self.initialize(data, archive_hash, manifest_hash)
        import shutil
        shutil.rmtree(self.settings.parts / first["upload_id"])

        second = self.initialize(data, archive_hash, manifest_hash)
        self.assertNotEqual(first["upload_id"], second["upload_id"])
        self.assertEqual((0, 0), (second["received_bytes"], second["next_part"]))
        quota = collector.read_json(self.settings.state / "quota.json", {})
        identity = hashlib.sha256(("t" * 32).encode()).hexdigest()
        entry = quota["days"][collector.utc_day()][identity]
        self.assertEqual(1, entry["sessions"])
        self.assertEqual(len(data), entry["bytes"])
        self.assertEqual({second["upload_id"]: len(data)}, entry["reservations"])

    def test_init_does_not_resume_retention_marked_upload(self) -> None:
        self.settings.daily_sessions = 2
        data, archive_hash, manifest_hash = self.bundle()
        upload_id = self.initialize(data, archive_hash, manifest_hash)["upload_id"]
        headers = {"X-YKA-Install-Token": "t" * 32}
        self.store.put_chunk(upload_id, 0, 0, data, hashlib.sha256(data).hexdigest(), headers)
        part = self.settings.parts / upload_id
        collector.atomic_json(part / "retention.json", {"reason": "interrupted_retention"})

        replay = self.initialize(data, archive_hash, manifest_hash)
        self.assertNotEqual(upload_id, replay["upload_id"])
        self.assertEqual((0, 0), (replay["received_bytes"], replay["next_part"]))
        self.assertFalse(part.exists())
        self.assertEqual(data, (self.settings.retained / upload_id / "archive.zip.part").read_bytes())

    def test_cleanup_corrupt_state_does_not_abort_and_releases_quota(self) -> None:
        data, archive_hash, manifest_hash = self.bundle()
        first = self.initialize(data, archive_hash, manifest_hash)
        state_path = self.settings.parts / first["upload_id"] / "state.json"
        state_path.write_text("{not-json", encoding="utf-8")

        self.store.cleanup()
        self.assertFalse((self.settings.parts / first["upload_id"]).exists())
        self.assertTrue((self.settings.retained / first["upload_id"]).exists())
        quota = collector.read_json(self.settings.state / "quota.json", {})
        identity = hashlib.sha256(("t" * 32).encode()).hexdigest()
        entry = quota["days"][collector.utc_day()][identity]
        self.assertEqual(0, entry["sessions"])
        self.assertEqual(0, entry["bytes"])
        self.assertEqual({}, entry["reservations"])

        body = {"idempotency_key": "different_12345678", "session_id": "session_12345678", "archive_size_bytes": len(data), "archive_sha256": archive_hash, "manifest_sha256": manifest_hash}
        retried = self.store.initialize(body, {"Idempotency-Key": body["idempotency_key"], "X-YKA-Install-Token": "t" * 32})
        self.assertIn("upload_id", retried)

    def test_cleanup_structurally_invalid_state_does_not_abort(self) -> None:
        data, archive_hash, manifest_hash = self.bundle()
        first = self.initialize(data, archive_hash, manifest_hash)
        state_path = self.settings.parts / first["upload_id"] / "state.json"
        state = collector.read_json(state_path, {})
        state["updated_at"] = "not-a-timestamp"
        collector.atomic_json(state_path, state)

        self.store.cleanup()
        self.assertFalse((self.settings.parts / first["upload_id"]).exists())
        self.assertTrue((self.settings.retained / first["upload_id"]).exists())
        quota = collector.read_json(self.settings.state / "quota.json", {})
        identity = hashlib.sha256(("t" * 32).encode()).hexdigest()
        self.assertEqual(0, quota["days"][collector.utc_day()][identity]["sessions"])

    def test_cleanup_restores_missing_mapping_from_live_state(self) -> None:
        data, archive_hash, manifest_hash = self.bundle()
        first = self.initialize(data, archive_hash, manifest_hash)
        collector.atomic_json(self.settings.state / "idempotency.json", {})
        self.store.cleanup()
        replay = self.initialize(data, archive_hash, manifest_hash)
        self.assertEqual(first["upload_id"], replay["upload_id"])

    def test_startup_cleanup_reopens_interrupted_finalization_and_retains_temp_case(self) -> None:
        data, archive_hash, manifest_hash = self.bundle()
        first = self.initialize(data, archive_hash, manifest_hash)
        headers = {"X-YKA-Install-Token": "t" * 32}
        self.store.put_chunk(first["upload_id"], 0, 0, data,
                             hashlib.sha256(data).hexdigest(), headers)
        state_path = self.settings.parts / first["upload_id"] / "state.json"
        state = collector.read_json(state_path, {})
        state["status"] = "finalizing"
        collector.atomic_json(state_path, state)
        temporary = self.settings.cases / ".YKA-INTERRUPTED.part"
        temporary.mkdir(mode=0o700)
        (temporary / "bundle.zip").write_bytes(data)

        replay = self.initialize(data, archive_hash, manifest_hash)
        self.assertEqual(first["upload_id"], replay["upload_id"])
        self.assertFalse(replay.get("completed", False))
        self.assertEqual("finalizing", collector.read_json(state_path, {})["status"])
        self.store.cleanup(recover_interrupted=True)

        recovered = collector.read_json(state_path, {})
        self.assertEqual("uploading", recovered["status"])
        self.assertFalse(temporary.exists())
        self.assertTrue(any(path.name.startswith(".YKA-INTERRUPTED.part")
                            for path in self.settings.retained.iterdir()))

    def test_daily_limit_returns_429(self) -> None:
        data, archive_hash, manifest_hash = self.bundle()
        body = {"idempotency_key": "different_12345678", "session_id": "session_12345678", "archive_size_bytes": len(data), "archive_sha256": archive_hash, "manifest_sha256": manifest_hash}
        headers = {"Idempotency-Key": body["idempotency_key"], "X-YKA-Install-Token": "t" * 32}
        self.settings.metadata_retention_seconds = 30 * 86400
        with mock.patch.object(collector, "datetime", wraps=datetime) as clock:
            clock.now.return_value = datetime(2026, 12, 3, 16, 54, 53, 298707, timezone.utc)
            self.initialize(data, archive_hash, manifest_hash)
            for instant, retry_seconds in (
                (datetime(2026, 12, 3, 16, 54, 53, 298707, timezone.utc), 25_507),
                (datetime(2026, 12, 3, 23, 59, 59, 250000, timezone.utc), 1),
            ):
                with self.subTest(instant=instant):
                    clock.now.return_value = instant
                    with self.assertRaisesRegex(collector.ApiError, "daily upload limit") as error:
                        self.store.initialize(body, headers)
                    self.assertEqual(429, error.exception.status)
                    self.assertEqual(retry_seconds, error.exception.retry_after)

            clock.now.return_value = datetime(2026, 12, 4, tzinfo=timezone.utc)
            accepted = self.store.initialize(body, headers)
            self.assertEqual(0, accepted["received_bytes"])
            self.assertEqual(0, accepted["remaining_daily_uploads"])
            # A further request immediately after this day's quota is used waits a full day.
            new_key = "midnight_12345678"
            with self.assertRaises(collector.ApiError) as error:
                self.store.initialize({**body, "idempotency_key": new_key},
                                      {**headers, "Idempotency-Key": new_key})
            self.assertEqual((429, 86_400), (error.exception.status, error.exception.retry_after))

    def test_new_tokens_are_still_limited_by_source_ip_and_global_quota(self) -> None:
        data, archive_hash, manifest_hash = self.bundle()
        self.settings.daily_sessions = 9; self.settings.ip_daily_sessions = 1; self.settings.global_daily_sessions = 1
        first = {"idempotency_key": "iplimit_12345678", "session_id": "session_12345678", "archive_size_bytes": len(data), "archive_sha256": archive_hash, "manifest_sha256": manifest_hash}
        self.store.initialize(first, {"Idempotency-Key": first["idempotency_key"], "X-YKA-Install-Token": "a" * 32}, "198.51.100.9")
        second = {**first, "idempotency_key": "iplimit_87654321"}
        with self.assertRaisesRegex(collector.ApiError, "global daily upload limit"):
            self.store.initialize(second, {"Idempotency-Key": second["idempotency_key"], "X-YKA-Install-Token": "b" * 32}, "198.51.100.9")

    def test_expired_idle_session_releases_all_quota_reservations(self) -> None:
        data, archive_hash, manifest_hash = self.bundle(); init = self.initialize(data, archive_hash, manifest_hash)
        state_path = self.settings.parts / init["upload_id"] / "state.json"
        state = collector.read_json(state_path, {}); state["updated_at"] = 0; collector.atomic_json(state_path, state)
        with self.assertRaisesRegex(collector.ApiError, "expired"):
            self.store.put_chunk(init["upload_id"], 0, 0, data, hashlib.sha256(data).hexdigest(), {"X-YKA-Install-Token": "t" * 32})
        self.assertTrue((self.settings.retained / init["upload_id"]).exists())
        quota = collector.read_json(self.settings.state / "quota.json", {})["days"][collector.utc_day()]
        self.assertEqual(0, quota[hashlib.sha256(("t" * 32).encode()).hexdigest()]["sessions"])
        self.assertEqual(0, quota["_global"]["sessions"])
        self.assertEqual(0, quota["_ips"][hashlib.sha256(b"127.0.0.1").hexdigest()]["sessions"])

    def test_expired_session_keeps_retained_bytes_charged_once(self) -> None:
        data, archive_hash, manifest_hash = self.bundle()
        init = self.initialize(data, archive_hash, manifest_hash)
        upload_id = init["upload_id"]
        headers = {"X-YKA-Install-Token": "t" * 32}
        chunk = data[:len(data) // 2]
        self.store.put_chunk(upload_id, 0, 0, chunk, hashlib.sha256(chunk).hexdigest(), headers)
        part = self.settings.parts / upload_id
        state_path = part / "state.json"
        state = collector.read_json(state_path, {})
        state["updated_at"] = 0
        collector.atomic_json(state_path, state)

        self.store.cleanup()
        self.store.cleanup()
        self.assertFalse(part.exists())
        archived = self.settings.retained / upload_id / "archive.zip.part"
        self.assertEqual(chunk, archived.read_bytes())
        quota = collector.read_json(self.settings.state / "quota.json", {})["days"][collector.utc_day()]
        identity = hashlib.sha256(("t" * 32).encode()).hexdigest()
        address = hashlib.sha256(b"127.0.0.1").hexdigest()
        for counter in (quota[identity], quota["_global"], quota["_ips"][address]):
            self.assertEqual({"sessions": 1, "bytes": len(chunk), "reservations": {}}, counter)

    def expired_bundle_fixture(self, token: str) -> tuple[bytes, str, str, str]:
        self.settings.chunk_bytes = 32 * 1024
        self.settings.daily_sessions = self.settings.ip_daily_sessions = 8
        self.settings.global_daily_sessions = 8
        data, archive_hash, manifest_hash = self.multichunk_bundle()
        old_id = self.initialize(data, archive_hash, manifest_hash, token=token)["upload_id"]
        prefix = data[:self.settings.chunk_bytes]
        self.store.put_chunk(old_id, 0, 0, prefix, hashlib.sha256(prefix).hexdigest(),
                             {"X-YKA-Install-Token": token})
        state_path = self.settings.parts / old_id / "state.json"
        state = collector.read_json(state_path, {})
        state["updated_at"] -= self.settings.session_idle_seconds + 1
        collector.atomic_json(state_path, state)
        return data, archive_hash, manifest_hash, old_id

    def test_init_recovers_committed_prefix_after_expiry(self) -> None:
        for token_prefix, cleanup_before_resume in (("a", False), ("b", True)):
            with self.subTest(cleanup_before_resume=cleanup_before_resume):
                token = token_prefix * 32
                headers = {"X-YKA-Install-Token": token}
                data, archive_hash, manifest_hash, old_id = self.expired_bundle_fixture(token)
                if cleanup_before_resume:
                    self.store.cleanup()
                    self.store = collector.Store(self.settings)
                resumed = self.initialize(data, archive_hash, manifest_hash, token=token)
                self.assertNotEqual(old_id, resumed["upload_id"])
                prefix_size = 32 * 1024
                self.assertEqual((prefix_size, 1), (resumed["received_bytes"], resumed["next_part"]))
                remainder = data[prefix_size:]
                with self.assertRaises(collector.ApiError) as error:
                    self.store.preflight_chunk(old_id, 1, prefix_size, len(remainder), headers)
                self.assertIn(error.exception.status, (404, 408))

                upload_id = resumed["upload_id"]
                self.store.put_chunk(upload_id, 1, prefix_size, remainder,
                                     hashlib.sha256(remainder).hexdigest(), headers)
                request = {"archive_sha256": archive_hash, "manifest_sha256": manifest_hash}
                count_before_finalize = sum(path.is_dir() for path in self.settings.cases.iterdir())
                ack = self.store.finalize(upload_id, request, headers)
                case = self.settings.cases / ack["case_code"] / "bundle.zip"
                self.assertEqual(data, case.read_bytes())
                self.assertEqual(ack, self.store.finalize(upload_id, request, headers))
                replay = self.initialize(data, archive_hash, manifest_hash, token=token)
                self.assertEqual(ack, replay["commit_ack"])
                self.assertEqual(count_before_finalize + 1,
                                 sum(path.is_dir() for path in self.settings.cases.iterdir()))

    def test_recovery_reuses_only_the_original_slot_and_never_another_installation(self) -> None:
        data, archive_hash, manifest_hash, original = self.expired_bundle_fixture("t" * 32)
        self.settings.daily_sessions = 1
        self.store.cleanup()
        self.store.cleanup()
        other = self.initialize(data, archive_hash, manifest_hash, token="s" * 32)
        self.assertEqual(0, other["received_bytes"])
        same = self.initialize(data, archive_hash, manifest_hash)
        self.assertEqual((32768, 0), (same["received_bytes"], same["remaining_daily_uploads"]))
        self.assertNotEqual(original, same["upload_id"])
        day = self.store._quota()["days"][collector.utc_day()]
        owner = day[hashlib.sha256(b"t" * 32).hexdigest()]
        self.assertEqual((1, len(data) + 32768), (owner["sessions"], owner["bytes"]))
        self.assertEqual(2, day["_global"]["sessions"])
        # Repeated expiry with no new acknowledged bytes cannot renew a slot indefinitely.
        state_path = self.settings.parts / same["upload_id"] / "state.json"
        state = collector.read_json(state_path, {})
        state["updated_at"] -= self.settings.session_idle_seconds + 1
        collector.atomic_json(state_path, state)
        with self.assertRaises(collector.ApiError) as error:
            self.initialize(data, archive_hash, manifest_hash)
        self.assertEqual(429, error.exception.status)

    def test_recovery_reservation_preserves_original_slot_after_interrupted_init(self) -> None:
        data, archive_hash, manifest_hash, _ = self.expired_bundle_fixture("t" * 32)
        self.store.cleanup()
        with mock.patch.object(collector.shutil, "copyfileobj", side_effect=OSError("disk error")):
            with self.assertRaises(OSError):
                self.initialize(data, archive_hash, manifest_hash)
        day = self.store._quota()["days"][collector.utc_day()]
        for counter in (day["_global"], day[hashlib.sha256(b"t" * 32).hexdigest()],
                        *day["_ips"].values()):
            self.assertEqual({"bytes": 32768, "sessions": 1, "reservations": {}}, counter)
        result = self.initialize(data, archive_hash, manifest_hash)
        self.assertEqual(32768, result["received_bytes"])
        self.assertEqual(len(data) - 32768, self.store._reserved_storage_bytes())

    def test_expired_index_no_longer_advances_the_offset_after_retention_window(self) -> None:
        data, archive_hash, manifest_hash, original = self.expired_bundle_fixture("t" * 32)
        path = self.settings.parts / original / "state.json"
        state = collector.read_json(path, {})
        state["updated_at"] -= self.settings.metadata_retention_seconds
        collector.atomic_json(path, state)
        self.store.cleanup()
        result = self.initialize(data, archive_hash, manifest_hash)
        self.assertNotEqual(original, result["upload_id"])
        self.assertEqual((0, 0), (result["received_bytes"], result["next_part"]))

    def test_init_does_not_reuse_damaged_expired_prefix(self) -> None:
        token = "t" * 32
        data, archive_hash, manifest_hash, old_id = self.expired_bundle_fixture(token)
        self.store.cleanup()
        retained = self.settings.retained / old_id / "archive.zip.part"
        with retained.open("r+b") as archive:
            first_byte = archive.read(1)
            archive.seek(0)
            archive.write(bytes([first_byte[0] ^ 1]))
        self.store = collector.Store(self.settings)

        resumed = self.initialize(data, archive_hash, manifest_hash, token=token)
        self.assertNotEqual(old_id, resumed["upload_id"])
        self.assertEqual((0, 0), (resumed["received_bytes"], resumed["next_part"]))

    def test_failed_bundle_cannot_smuggle_export_files(self) -> None:
        data, _, manifest_hash = self.bundle("failed", include_success_files=True, failure_reason="test")
        with self.assertRaisesRegex(collector.ApiError, "must not include exports"):
            collector.validate_archive(self.root / "bundle.zip", manifest_hash, self.settings)

    def test_manifest_session_must_match_init_session(self) -> None:
        data, archive_hash, manifest_hash = self.bundle(); init = self.initialize(data, archive_hash, manifest_hash)
        headers = {"X-YKA-Install-Token": "t" * 32}
        self.store.put_chunk(init["upload_id"], 0, 0, data, hashlib.sha256(data).hexdigest(), headers)
        state_path = self.settings.parts / init["upload_id"] / "state.json"
        state = collector.read_json(state_path, {}); state["session_id"] = "different_12345678"; collector.atomic_json(state_path, state)
        with self.assertRaisesRegex(collector.ApiError, "sessionId does not match"):
            self.store.finalize(init["upload_id"], {"archive_sha256": archive_hash, "manifest_sha256": manifest_hash}, headers)

    def test_missing_installation_token_is_rejected(self) -> None:
        data, archive_hash, manifest_hash = self.bundle()
        body = {"idempotency_key": "idem_12345678", "session_id": "session_12345678", "archive_size_bytes": len(data), "archive_sha256": archive_hash, "manifest_sha256": manifest_hash}
        with self.assertRaisesRegex(collector.ApiError, "Install-Token"):
            self.store.initialize(body, {"Idempotency-Key": body["idempotency_key"]})

    def test_dispatch_checks_installation_before_reading_body(self) -> None:
        data, archive_hash, manifest_hash = self.bundle()
        upload_id = self.initialize(data, archive_hash, manifest_hash)["upload_id"]
        routes = (
            ("POST", "/v1/uploads/init", {"Idempotency-Key": "idem_12345678"}),
            ("PUT", f"/v1/uploads/{upload_id}/chunks/0", {
                "Content-Length": str(len(data)),
                "X-YKA-Chunk-Offset": "0",
                "X-YKA-Chunk-SHA256": archive_hash,
                "X-YKA-Install-Token": "u" * 32,
            }),
            ("POST", f"/v1/uploads/{upload_id}/finalize", {"X-YKA-Install-Token": "u" * 32}),
        )
        for command, path, headers in routes:
            with self.subTest(path=path):
                handler = object.__new__(collector.Handler)
                handler.server = mock.Mock(collector=self.store, settings=self.settings)
                handler.client_address = ("127.0.0.1", 0)
                handler.command, handler.path, handler.headers = command, path, headers
                handler._body = mock.Mock(side_effect=AssertionError("body read"))
                handler._json = mock.Mock()
                handler._dispatch()
                handler._body.assert_not_called()
                self.assertEqual(401, handler._json.call_args.args[0])

    def test_missing_tls_refuses_startup(self) -> None:
        settings = LocalSettings(); settings.root = self.root; settings.parts = self.root / "parts"; settings.cases = self.root / "cases"; settings.retained = self.root / "retained"; settings.state = self.root / "state"; settings.cert = self.root / "missing.crt"; settings.key = self.root / "missing.key"; settings.min_free_bytes = 0
        with self.assertRaises(collector.ApiError): collector.prepare(settings)

    def test_tls_server_name_is_required(self) -> None:
        for environment in ({}, {"YKAPCAP_TLS_SERVER_NAME": ""}):
            with self.subTest(environment=environment), mock.patch.dict(os.environ, environment, clear=True):
                with self.assertRaisesRegex(collector.ApiError, "YKAPCAP_TLS_SERVER_NAME is required"):
                    collector.Settings()

    def test_tls_server_name_validates_dns_hostname(self) -> None:
        for name in (
                "localhost", "127.0.0.1", "::1", "collector.123", "https://collector.example.invalid",
                "collector.example.invalid:443", "collector.example.invalid/path", "*.example.invalid",
                " collector.example.invalid", "collector.example.invalid\n", "collector.example.invalid.",
                "collector..invalid", "-collector.example.invalid", "collector-.example.invalid",
                "collector_node.example.invalid", "tést.example.invalid",
                f"{'a' * 64}.invalid", ".".join(["a" * 63] * 4)):
            with self.subTest(name=name), mock.patch.dict(
                    os.environ, {"YKAPCAP_TLS_SERVER_NAME": name}, clear=True):
                with self.assertRaisesRegex(collector.ApiError, "invalid YKAPCAP_TLS_SERVER_NAME"):
                    collector.Settings()

    def test_tls_server_name_normalizes_case(self) -> None:
        with mock.patch.dict(os.environ, {"YKAPCAP_TLS_SERVER_NAME": "1-Collector.Example.INVALID"}, clear=True):
            self.assertEqual("1-collector.example.invalid", collector.Settings().tls_server_name)

    def _tls_settings(self) -> LocalSettings:
        settings = LocalSettings(); settings.root = self.root; settings.parts = self.root / "tls-parts"; settings.cases = self.root / "tls-cases"; settings.retained = self.root / "tls-retained"; settings.state = self.root / "tls-state"
        settings.cert = self.root / "server.crt"; settings.key = self.root / "server.key"; settings.min_free_bytes = 0; settings.port = 23406
        settings.tls_server_name = TEST_TLS_SERVER_NAME
        settings.cert.write_bytes(b"certificate"); settings.key.write_bytes(b"private-key")
        return settings

    def test_tls_preflight_requires_exact_dns_san(self) -> None:
        settings = self._tls_settings()
        certificate = {
            "subject": ((("commonName", TEST_TLS_SERVER_NAME),),),
            "subjectAltName": [("DNS", "old-collector.example.invalid"), ("DNS", "*.example.invalid")],
        }
        with mock.patch.object(ssl.SSLContext, "load_cert_chain"), mock.patch.object(collector.ssl._ssl, "_test_decode_cert", return_value=certificate):
            with self.assertRaisesRegex(collector.ApiError, "SAN must include the DNS name in YKAPCAP_TLS_SERVER_NAME"):
                collector.prepare(settings)

    def test_tls_preflight_accepts_matching_key_and_dns_san(self) -> None:
        settings = self._tls_settings()
        certificate = {"subjectAltName": [("DNS", TEST_TLS_SERVER_NAME.upper())]}
        with mock.patch.object(ssl.SSLContext, "load_cert_chain") as load_chain, mock.patch.object(collector.ssl._ssl, "_test_decode_cert", return_value=certificate):
            context = collector.prepare(settings)
        self.assertIsInstance(context, ssl.SSLContext)
        self.assertEqual(ssl.TLSVersion.TLSv1_2, context.minimum_version)
        load_chain.assert_called_once_with(settings.cert, settings.key)

    def test_tls_preflight_rejects_nonstandard_https_port(self) -> None:
        settings = self._tls_settings(); settings.port = 443
        with self.assertRaisesRegex(collector.ApiError, "23406"):
            collector.prepare(settings)

    def test_shutdown_cleanup_preserves_resumable_part(self) -> None:
        data, archive_hash, manifest_hash = self.bundle(); init = self.initialize(data, archive_hash, manifest_hash)
        self.store.cleanup()
        self.assertTrue((self.settings.parts / init["upload_id"]).exists())
        replay = self.initialize(data, archive_hash, manifest_hash)
        self.assertEqual(init["upload_id"], replay["upload_id"])

    def test_http_api_routes_match_android_transport(self) -> None:
        data, archive_hash, manifest_hash = self.multichunk_bundle()
        self.settings.chunk_bytes = 32 * 1024
        server = collector.Server(("127.0.0.1", 0), collector.Handler, self.settings)
        worker = threading.Thread(target=server.serve_forever, daemon=True); worker.start()
        connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=5)
        try:
            init = {"idempotency_key": "idem_12345678", "session_id": "session_12345678", "archive_size_bytes": len(data), "archive_sha256": archive_hash, "manifest_sha256": manifest_hash}
            headers = {"Content-Type": "application/json", "Idempotency-Key": init["idempotency_key"], "X-YKA-Install-Token": "t" * 32}
            connection.request("POST", "/v1/uploads/init", json.dumps(init).encode(), headers)
            response = connection.getresponse(); self.assertEqual(201, response.status); accepted = json.loads(response.read())
            upload_id = accepted["upload_id"]
            chunk_size = accepted["chunk_size_bytes"]
            self.assertEqual(32 * 1024, chunk_size)
            # The HTTP body limit must also honor the already negotiated old size.
            self.settings.chunk_bytes = 16 * 1024
            for index, offset in enumerate(range(0, len(data), chunk_size)):
                chunk = data[offset:offset + chunk_size]
                connection.request("PUT", f"/v1/uploads/{upload_id}/chunks/{index}", chunk, {
                    "Content-Type": "application/octet-stream",
                    "X-YKA-Chunk-SHA256": hashlib.sha256(chunk).hexdigest(),
                    "X-YKA-Chunk-Offset": str(offset),
                    "X-YKA-Install-Token": "t" * 32,
                })
                response = connection.getresponse(); self.assertEqual(200, response.status); response.read()
            connection.request("POST", f"/v1/uploads/{upload_id}/finalize", json.dumps({"archive_sha256": archive_hash, "manifest_sha256": manifest_hash}).encode(), {"Content-Type": "application/json", "X-YKA-Install-Token": "t" * 32})
            response = connection.getresponse(); self.assertEqual(200, response.status); ack = json.loads(response.read()); self.assertTrue(ack["case_code"].startswith("YKA-"))

            connection.request("POST", "/v1/uploads/init", json.dumps(init).encode(), headers)
            response = connection.getresponse(); self.assertEqual(201, response.status); replay = json.loads(response.read())
            self.assertEqual(upload_id, replay["upload_id"]); self.assertEqual(ack, replay["commit_ack"])
            connection.request("POST", f"/v1/uploads/{upload_id}/finalize", json.dumps({"archive_sha256": archive_hash, "manifest_sha256": manifest_hash}).encode(), {"Content-Type": "application/json", "X-YKA-Install-Token": "t" * 32})
            response = connection.getresponse(); self.assertEqual(200, response.status); self.assertEqual(ack, json.loads(response.read()))
        finally:
            connection.close(); server.shutdown(); server.server_close(); worker.join(timeout=2)

    def test_installer_disables_legacy_tcp_and_preserves_state_ownership(self) -> None:
        installer = (HERE.parent / "install.sh").read_text(encoding="utf-8")
        self.assertIn("systemctl disable --now ykaphone-pcap.socket", installer)
        self.assertIn('for unit in ykaphone-pcap.socket ykaphone-pcap@.service; do', installer)
        self.assertIn('ln -sfn /dev/null "$unit_path"', installer)
        self.assertNotRegex(installer, r"rm\s+-[^\n]*[rf][^\n]*\$STATE_DIR")
        self.assertIn('install -d -m 0755 -o root -g root "$APP_DIR"', installer)
        self.assertIn('install -d -m 0750 -o "$USER_NAME" -g "$USER_NAME" "$STATE_DIR"', installer)
        self.assertIn('install -d -m 0750 -o root -g "$USER_NAME" "$CONFIG_DIR" "$CONFIG_DIR/tls"', installer)
        self.assertIn('refusing to deploy an offline root CA private key', installer)
        service = (HERE.parent / "ykaphone-pcap-tls.service").read_text(
            encoding="utf-8")
        self.assertIn(
            "ExecStartPre=/usr/local/lib/ykaphone-pcap/collector.py --check-config",
            service,
        )
        self.assertIn("systemctl enable ykaphone-pcap-tls.service", installer)
        self.assertIn("systemctl restart ykaphone-pcap-tls.service", installer)
        self.assertNotIn("systemctl enable --now ykaphone-pcap-tls.service", installer)
        self.assertIn('collector TLS/endpoint preflight failed', installer)
        tmpfiles = (HERE.parent / "ykaphone-pcap.tmpfiles").read_text(encoding="utf-8")
        self.assertIn("d /var/lib/ykaphone-pcap 0750 ykapcap ykapcap -", tmpfiles)


if __name__ == "__main__": unittest.main()
