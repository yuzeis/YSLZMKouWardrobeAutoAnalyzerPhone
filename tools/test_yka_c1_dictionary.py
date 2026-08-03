from __future__ import annotations

import json
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

from yka_c1_dictionary import (  # noqa: E402
    CODEC_CONTRACTS,
    DictionaryError,
    load_dictionary,
    load_dictionary_bytes,
)


DICTIONARY = ROOT / "app" / "src" / "main" / "assets" / "yka" / "YKAC1Dictionary.json"
TRUST = ROOT / "app" / "src" / "main" / "assets" / "yka" / "YKAConfigTrust.json"


class C1DictionaryTest(unittest.TestCase):
    def test_real_dictionary_is_self_contained_and_signed(self) -> None:
        dictionary = load_dictionary(DICTIONARY, TRUST)
        self.assertEqual("00000103", dictionary.active_catalog_id)
        self.assertEqual(
            ["00000100", "00000101", "00000102", "00000103"],
            list(dictionary.catalogs),
        )
        self.assertEqual(
            "00000100",
            dictionary.catalog_for_wire(bytes.fromhex("00000100")).get("catalog_id"),
        )
        self.assertEqual(
            "00000103",
            dictionary.catalog_for_wire(bytes.fromhex("00000103")).get("catalog_id"),
        )
        self.assertEqual(
            {"codec_id": 4, "profile": "C1-D2-OE-v1"},
            CODEC_CONTRACTS[-1],
        )

    def test_unknown_catalog_does_not_fall_back_to_active(self) -> None:
        dictionary = load_dictionary(DICTIONARY, TRUST)
        with self.assertRaisesRegex(DictionaryError, "not in the dictionary"):
            dictionary.catalog_for_wire(bytes.fromhex("99999999"))

    def test_payload_tampering_is_rejected(self) -> None:
        value = json.loads(DICTIONARY.read_text(encoding="utf-8"))
        value["payload"]["active_catalog_id"] = "00000101"
        tampered = json.dumps(value, ensure_ascii=False).encode("utf-8")
        with self.assertRaisesRegex(DictionaryError, "payload hash"):
            load_dictionary_bytes(tampered, TRUST.read_bytes())

    def test_signature_tampering_is_rejected(self) -> None:
        value = json.loads(DICTIONARY.read_text(encoding="utf-8"))
        signature = value["signature"]["value"]
        value["signature"]["value"] = (
            ("A" if signature[0] != "A" else "B") + signature[1:]
        )
        tampered = json.dumps(value, ensure_ascii=False).encode("utf-8")
        with self.assertRaisesRegex(DictionaryError, "signature"):
            load_dictionary_bytes(tampered, TRUST.read_bytes())


if __name__ == "__main__":
    unittest.main()
