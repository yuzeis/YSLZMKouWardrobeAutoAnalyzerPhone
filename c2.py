"""Encode canonical rows or decode C2 Base64 with the bundled signed dictionary."""
from __future__ import annotations

import argparse
import base64
from pathlib import Path

from reference import yka_c2 as codec
from reference.yka_c2_codec import MAX_WIRE_BYTES
from reference.yka_c2_dictionary import load_dictionary

ROOT = Path(__file__).resolve().parent
MAX_INPUT_JSON_BYTES = 16 * 1024 * 1024
MAX_INPUT_BASE64_BYTES = 4 * ((MAX_WIRE_BYTES + 2) // 3)


def read_input(path: Path, limit: int) -> bytes:
    with path.open("rb") as source:
        data = source.read(limit + 1)
    if len(data) > limit:
        raise ValueError("input exceeds the size limit")
    return data


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("encode", "decode"))
    parser.add_argument("input", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--format", type=int, choices=codec.FORMAT_VERSIONS,
                        default=codec.DEFAULT_FORMAT_VERSION,
                        help="wire format written by encode (default: %(default)s)")
    args = parser.parse_args()
    try:
        dictionary = load_dictionary(ROOT / "data/YKAC1Dictionary.json",
                                     ROOT / "data/YKAConfigTrust.json")
        if args.operation == "encode":
            text = read_input(args.input, MAX_INPUT_JSON_BYTES).decode("utf-8")
            wire = codec.encode(text, dictionary.active_catalog, format_version=args.format)
            result = base64.b64encode(wire)
        else:
            encoded = read_input(args.input, MAX_INPUT_BASE64_BYTES).strip()
            wire = base64.b64decode(encoded, validate=True)
            if base64.b64encode(wire) != encoded:
                raise ValueError("Base64 is not in canonical padded form")
            result = codec.decode(wire, dictionary.catalog_for_wire(wire)).encode("utf-8")
        args.output.write_bytes(result)
    except (OSError, ValueError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
