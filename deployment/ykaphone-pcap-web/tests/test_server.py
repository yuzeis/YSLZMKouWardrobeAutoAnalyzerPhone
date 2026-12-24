from __future__ import annotations

import importlib.util
import io
import json
import os
import sys
import tempfile
import unittest
import zipfile
from http import HTTPStatus
from pathlib import Path
from unittest import mock


MODULE_PATH = Path(__file__).resolve().parents[1] / "server.py"
SPEC = importlib.util.spec_from_file_location("ykaphone_pcap_web", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
server = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = server
SPEC.loader.exec_module(server)


class WebViewerTests(unittest.TestCase):
    def test_utc_timestamp_is_rendered_as_china_standard_time(self) -> None:
        self.assertEqual(
            "2026-08-04 11:21:36 UTC+8",
            server.display_time("2026-08-04T03:21:36+00:00"),
        )
        self.assertEqual(
            "2026-08-04 11:21:36 UTC+8",
            server.display_time("2026-08-04T03:21:36Z"),
        )

    def test_invalid_timestamp_fails_closed(self) -> None:
        self.assertEqual("-", server.display_time(None))
        self.assertEqual("-", server.display_time("not-a-time"))

    def test_case_payload_keeps_utc_and_adds_utc8_display(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            bundle = directory / "bundle.zip"
            with zipfile.ZipFile(bundle, "w") as archive:
                archive.writestr("capture.pcapng", b"x" * 123)
            record = server.CaseRecord(
                code="YKA-TEST",
                directory=directory,
                bundle=bundle,
                manifest={
                    "received_at": "2026-08-04T03:21:36+00:00",
                    "archive_sha256": "a" * 64,
                    "manifest_sha256": "b" * 64,
                    "expires_at_epoch_ms": 0,
                },
                bundle_size=bundle.stat().st_size,
                modified_ns=bundle.stat().st_mtime_ns,
            )
            payload = server.case_payload(record)

        self.assertEqual("2026-08-04T03:21:36+00:00", payload["received_at"])
        self.assertEqual("2026-08-04 11:21:36 UTC+8", payload["received_at_display"])

    def test_start_removes_captures_of_an_interrupted_analysis(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            work = root / "work"
            left = work / "YKA-TEST-interrupted" / "capture.pcapng"
            left.parent.mkdir(parents=True)
            left.write_bytes(b"capture")
            (work / "tool-output").write_bytes(b"output")
            at_bind: list[bool] = []

            class Listener:
                def __init__(self, *_: object) -> None:
                    at_bind.append(left.exists())

                def serve_forever(self) -> None:
                    at_bind.append(any(work.iterdir()))

            with mock.patch.multiple(server, PASSWORD="local-test", WORK_ROOT=work,
                                     RESULT_ROOT=root / "results", HOST_STATS=mock.Mock(),
                                     ReusableThreadingHTTPServer=Listener):
                server.main()
        # A second instance fails to bind and so never touches a running analysis.
        self.assertEqual([True, False], at_bind)

    def test_page_has_polling_and_visible_new_package_notice(self) -> None:
        self.assertIn('id="new-package-banner"', server.PAGE)
        self.assertIn("新诊断包已接收", server.PAGE)
        self.assertIn("ykap-last-seen-case", server.PAGE)
        self.assertIn("pendingNewCaseCode", server.PAGE)
        self.assertIn("pendingNewCaseCode=latest.code", server.PAGE)
        self.assertIn("&amp;", server.PAGE)
        self.assertIn("window.setInterval(refreshDashboard,8000)", server.PAGE)
        self.assertIn("Received (UTC+8)", server.PAGE)


class CaseLookupTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        case_root = mock.patch.object(server, "CASE_ROOT", self.root)
        case_root.start()
        self.addCleanup(case_root.stop)

    def make_case(
        self, code: str, received_at: str, capture: bytes | None = b"pcapng",
        metadata: dict[str, dict] | None = None,
    ) -> Path:
        directory = self.root / code
        directory.mkdir()
        (directory / "manifest.json").write_text(
            json.dumps({"received_at": received_at}), encoding="utf-8",
        )
        bundle = directory / "bundle.zip"
        with zipfile.ZipFile(bundle, "w") as archive:
            if capture is not None:
                archive.writestr("capture.pcapng", capture)
            for relative, value in (metadata or {}).items():
                archive.writestr(relative, json.dumps(value), compress_type=zipfile.ZIP_DEFLATED)
        return bundle

    def get(self, path: str) -> tuple[HTTPStatus, dict]:
        handler = object.__new__(server.ApplicationHandler)
        handler.path = path
        with (
            mock.patch.object(handler, "_authorized", return_value=True),
            mock.patch.object(handler, "_send_json") as response,
        ):
            handler.do_GET()
        response.assert_called_once()
        return response.call_args.args

    def post(self, path: str, headers: dict) -> tuple[HTTPStatus, dict]:
        handler = object.__new__(server.ApplicationHandler)
        handler.path = path
        handler.headers = headers
        with (
            mock.patch.object(handler, "_authorized", return_value=True),
            mock.patch.object(handler, "_send_json") as response,
        ):
            handler.do_POST()
        response.assert_called_once()
        return response.call_args.args

    def test_single_case_only_reads_its_manifest_and_consumed_zip(self) -> None:
        received_at = "2026-08-04T03:21:36Z"
        target = self.make_case("YKA-TARGET", received_at, b"test capture")
        self.make_case("YKA-OTHER", "2026-08-05T00:00:00Z")
        manifest_path = target.parent / "manifest.json"
        metadata_path = target.parent / "device.json"
        metadata_path.write_text('{"model":"fixture"}', encoding="utf-8")

        with (
            mock.patch.object(Path, "iterdir") as scan,
            mock.patch.object(server, "read_json", wraps=server.read_json) as read_json,
            mock.patch.object(zipfile, "ZipFile", wraps=zipfile.ZipFile) as open_zip,
        ):
            status, detail = self.get("/api/cases/YKA-TARGET")
            self.assertEqual(HTTPStatus.OK, status)
            self.assertEqual({"received_at": received_at}, detail["manifest"])
            self.assertEqual("YKA-TARGET", detail["case"]["code"])
            self.assertEqual(12, detail["case"]["capture_size"])
            self.assertEqual("12.0 B", detail["case"]["capture_size_human"])
            self.assertTrue(detail["case"]["has_capture"])
            read_json.assert_called_once_with(manifest_path)
            open_zip.assert_called_once_with(target)
            read_json.reset_mock()
            open_zip.reset_mock()

            self.assertEqual(
                (HTTPStatus.OK, {"case_code": "YKA-TARGET", "metadata": {"model": "fixture"}}),
                self.get("/api/cases/YKA-TARGET/metadata/device"),
            )
            self.assertEqual([mock.call(manifest_path), mock.call(metadata_path, server.MAX_METADATA_BYTES)],
                             read_json.call_args_list)
            scan.assert_not_called()
            open_zip.assert_called_once_with(target)

    def test_published_zip_exposes_only_allowlisted_metadata(self) -> None:
        bundle = self.make_case("YKA-PUBLISHED", "2026-08-04T03:21:36Z", metadata={
            "config/effective.json": {"version": 13},
            "app.json": {"version": "1.7.0"},
            "consent.json": {"status": "granted"},
        })
        # The collector publishes only a bundle and its external manifest.
        self.assertEqual({"bundle.zip", "manifest.json"}, {path.name for path in bundle.parent.iterdir()})
        path = "/api/cases/YKA-PUBLISHED"
        status, detail = self.get(path)
        self.assertEqual(HTTPStatus.OK, status)
        self.assertEqual(["app", "effective-config"], detail["case"]["metadata"])
        self.assertEqual((HTTPStatus.OK, {"case_code": "YKA-PUBLISHED", "metadata": {"version": 13}}),
                         self.get(path + "/metadata/effective-config"))
        self.assertEqual(HTTPStatus.NOT_FOUND, self.get(path + "/metadata/consent")[0])

        # Verify the inclusive boundary using the same small, ordinary payload.
        with mock.patch.object(server, "MAX_METADATA_BYTES", len(b'{"version": 13}')):
            self.assertEqual({"version": 13}, self.get(path + "/metadata/effective-config")[1]["metadata"])
        with mock.patch.object(server, "MAX_METADATA_BYTES", len(b'{"version": 13}') - 1):
            self.assertEqual({}, self.get(path + "/metadata/effective-config")[1]["metadata"])

    def test_analysis_route_requires_browser_action_and_reports_busy(self) -> None:
        self.make_case("YKA-PUBLISHED", "2026-08-04T03:21:36Z")
        path = "/api/cases/YKA-PUBLISHED/analyze"
        headers = {server.ANALYZE_HEADER: "analyze", "Sec-Fetch-Site": "same-origin"}
        with mock.patch.object(server, "start_analysis", return_value={"state": "running"}) as start:
            self.assertEqual(HTTPStatus.NOT_FOUND, self.post("/api/other/YKA-PUBLISHED/analyze", headers)[0])
            self.assertEqual(HTTPStatus.FORBIDDEN, self.post(path, {})[0])
            start.assert_not_called()
            self.assertEqual(HTTPStatus.ACCEPTED, self.post(path, headers)[0])
            self.assertEqual("YKA-PUBLISHED", start.call_args.args[0].code)
            start.return_value = {"state": "busy"}
            self.assertEqual(HTTPStatus.SERVICE_UNAVAILABLE, self.post(path, headers)[0])

    def test_analysis_uses_one_slot_and_reuses_running_case(self) -> None:
        self.make_case("YKA-FIRST", "2026-08-04T03:21:36Z")
        self.make_case("YKA-SECOND", "2026-08-04T03:21:36Z")
        first = server.find_case("YKA-FIRST")
        second = server.find_case("YKA-SECOND")
        assert first is not None and second is not None
        with (
            mock.patch.object(server, "read_result", return_value=None),
            mock.patch.object(server, "JOBS", {}),
            mock.patch.object(server.threading, "Thread") as thread,
        ):
            job = server.start_analysis(first)
            self.assertEqual("running", job["state"])
            self.assertEqual(job, server.start_analysis(first))
            self.assertEqual("busy", server.start_analysis(second)["state"])
            thread.assert_called_once()

    def test_download_preserves_body_and_closes_after_stream_error(self) -> None:
        path = "/api/cases/YKA-PUBLISHED/download/capture"
        self.make_case("YKA-PUBLISHED", "2026-08-04T03:21:36Z", capture=b"ordinary fixture")
        handler = object.__new__(server.ApplicationHandler)
        handler.path = path
        handler.close_connection = False
        handler.wfile = io.BytesIO()
        with (
            mock.patch.object(handler, "_authorized", return_value=True),
            mock.patch.object(handler, "send_response") as response,
            mock.patch.object(handler, "send_header"),
            mock.patch.object(handler, "end_headers"),
            mock.patch.object(handler, "_send_json") as json_response,
        ):
            handler.do_GET()
            self.assertEqual(b"ordinary fixture", handler.wfile.getvalue())
            self.assertFalse(handler.close_connection)
            response.assert_called_once_with(HTTPStatus.OK)
            response.reset_mock()

            with mock.patch.object(zipfile.ZipFile, "open", return_value=io.BytesIO(b"short")):
                handler.do_GET()
            self.assertTrue(handler.close_connection)
            response.assert_called_once_with(HTTPStatus.OK)
            json_response.assert_not_called()

    def test_list_order_and_status_summary_only_open_zips_for_case_payloads(self) -> None:
        latest = "2026-08-05T00:00:00Z"
        older = self.make_case("YKA-OLDER", "2026-08-04T03:21:36Z")
        latest_first = self.make_case("YKA-LATEST-FIRST", latest)
        latest_last = self.make_case("YKA-LATEST-LAST", latest)
        order = [latest_first, latest_last, older]
        for bundle, mtime in ((older, 1_780_000_003), (latest_first, 1_780_000_002),
                              (latest_last, 1_780_000_001)):
            os.utime(bundle, (mtime, mtime))

        host_stats = mock.Mock()
        host_stats.cpu_percent.return_value = None
        host_stats.network_rate.return_value = (None, None)
        with (
            mock.patch.object(zipfile, "ZipFile", wraps=zipfile.ZipFile) as open_zip,
            mock.patch.object(server.os, "getloadavg", return_value=(1.0, 2.0, 3.0), create=True),
            mock.patch.multiple(
                server,
                HOST_STATS=host_stats,
                memory_payload=mock.Mock(return_value={}),
                disk_payload=mock.Mock(return_value={}),
                unit_state=mock.Mock(return_value="active"),
            ),
        ):
            status, summary = self.get("/api/status")
            self.assertEqual(HTTPStatus.OK, status)
            self.assertEqual({
                "count": 3,
                "bundle_bytes_human": f"{sum(bundle.stat().st_size for bundle in order):.1f} B",
                "latest_received_at": latest,
                "latest_received_at_display": "2026-08-05 08:00:00 UTC+8",
            }, summary["captures"])
            open_zip.assert_not_called()

            status, listing = self.get("/api/cases")
            self.assertEqual(HTTPStatus.OK, status)
            self.assertEqual([bundle.parent.name for bundle in order],
                             [case["code"] for case in listing["cases"]])
            self.assertEqual([mock.call(bundle) for bundle in order], open_zip.call_args_list)

    def test_invalid_paths_and_missing_capture_preserve_api_responses(self) -> None:
        no_capture = self.make_case("YKA-NOCAPTURE", "2026-08-04T03:21:36Z", capture=None)
        bad_zip = self.make_case("YKA-BADZIP", "2026-08-04T03:21:36Z")
        bad_zip.write_bytes(b"corrupt archive")
        (self.root / "YKA-MISSING").mkdir()
        (self.root / "YKA-DIRECTORY" / "bundle.zip").mkdir(parents=True)

        for code in ("YKA-MISSING%2F..%2FYKA-NOCAPTURE", "YKA-nocapture",
                     "YKA-MISSING", "YKA-DIRECTORY"):
            with self.subTest(code=code):
                self.assertEqual((HTTPStatus.NOT_FOUND, {"error": "case not found"}),
                                 self.get(f"/api/cases/{code}"))

        alias = self.root / "YKA-ALIAS"
        alias.mkdir()
        bundle_alias = self.make_case("YKA-BUNDLE-ALIAS", "2026-08-04T03:21:36Z")
        escaped = self.root / "nested" / "YKA-ESCAPED"
        escaped.mkdir(parents=True)
        escaped_bundle = escaped / "bundle.zip"
        escaped_bundle.write_bytes(no_capture.read_bytes())
        destinations = {alias: escaped, bundle_alias: escaped_bundle}
        resolve = Path.resolve

        def resolve_alias(path: Path, strict: bool = False) -> Path:
            return destinations[path] if path in destinations else resolve(path, strict=strict)

        with mock.patch.object(Path, "resolve", autospec=True, side_effect=resolve_alias):
            for code in ("YKA-ALIAS", "YKA-BUNDLE-ALIAS"):
                with self.subTest(code=code):
                    self.assertIsNone(server.find_case(code))
            self.assertEqual({"YKA-NOCAPTURE", "YKA-BADZIP"},
                             {record.code for record in server.case_records()})

        for bundle in (no_capture, bad_zip):
            path = f"/api/cases/{bundle.parent.name}"
            with self.subTest(path=path):
                status, detail = self.get(path)
                self.assertEqual(HTTPStatus.OK, status)
                self.assertIsNone(detail["case"]["capture_size"])
                self.assertEqual("-", detail["case"]["capture_size_human"])
                self.assertFalse(detail["case"]["has_capture"])
                self.assertEqual(
                    (HTTPStatus.NOT_FOUND, {"error": "capture artifact is unavailable"}),
                    self.get(f"{path}/download/capture"),
                )


if __name__ == "__main__":
    unittest.main()
