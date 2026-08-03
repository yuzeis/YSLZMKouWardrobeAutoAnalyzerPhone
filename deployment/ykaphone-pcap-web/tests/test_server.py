from __future__ import annotations

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path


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
            bundle.write_bytes(b"zip-placeholder")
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
                capture_size=123,
            )
            payload = server.case_payload(record)

        self.assertEqual("2026-08-04T03:21:36+00:00", payload["received_at"])
        self.assertEqual("2026-08-04 11:21:36 UTC+8", payload["received_at_display"])

    def test_page_has_polling_and_visible_new_package_notice(self) -> None:
        self.assertIn('id="new-package-banner"', server.PAGE)
        self.assertIn("新诊断包已接收", server.PAGE)
        self.assertIn("ykap-last-seen-case", server.PAGE)
        self.assertIn("pendingNewCaseCode", server.PAGE)
        self.assertIn("pendingNewCaseCode=latest.code", server.PAGE)
        self.assertIn("&amp;", server.PAGE)
        self.assertIn("window.setInterval(refreshDashboard,8000)", server.PAGE)
        self.assertIn("Received (UTC+8)", server.PAGE)


if __name__ == "__main__":
    unittest.main()
