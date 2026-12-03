"""Format routing for C2 wires: format 1 (frozen) and format 2."""
from __future__ import annotations

from typing import Any

try:
    import yka_c2_codec as format1
    import yka_c2_f2 as format2
except ImportError:  # pragma: no cover
    from . import yka_c2_codec as format1
    from . import yka_c2_f2 as format2


CodecError = format1.CodecError
DEFAULT_FORMAT_VERSION = 2
FORMAT_VERSIONS = (1, 2)


def wire_header(wire: bytes | bytearray | memoryview) -> tuple[int, int]:
    """Return ``(format_version, catalog_id)`` without decoding the payload."""

    if not isinstance(wire, (bytes, bytearray, memoryview)):
        raise TypeError("wire must be bytes")
    raw = bytes(wire)
    if not raw:
        raise CodecError("wire is empty")
    if raw[0] == format1.FORMAT_VERSION:
        if not format1.MIN_WIRE_BYTES <= len(raw) <= format1.MAX_WIRE_BYTES:
            raise CodecError("wire length is invalid")
        catalog_id = int.from_bytes(raw[1:3], "big")
        if catalog_id == 0:
            raise CodecError("wire catalog id is invalid")
        return 1, catalog_id
    if raw[0] == format2.FORMAT_VERSION:
        return 2, format2.wire_catalog_id(raw)
    raise CodecError("wire format version is unsupported")


def encode(code: str | list[Any], catalog: dict[str, Any], *,
           format_version: int = DEFAULT_FORMAT_VERSION,
           target_width: int | None = None) -> bytes:
    if format_version == 1:
        return format1.encode(code, catalog, target_width=target_width)
    if format_version == 2:
        return format2.encode(code, catalog, target_width=target_width)
    raise CodecError("wire format version is unsupported")


def decode(wire: bytes | bytearray | memoryview, catalog: dict[str, Any]) -> str:
    version, _ = wire_header(wire)
    return (format1 if version == 1 else format2).decode(wire, catalog)


__all__ = [
    "CodecError",
    "DEFAULT_FORMAT_VERSION",
    "FORMAT_VERSIONS",
    "decode",
    "encode",
    "wire_header",
]
