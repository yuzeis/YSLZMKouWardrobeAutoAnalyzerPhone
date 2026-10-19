"""Azure File Package (.png) reader: magic ef23ca4d | u64le length | 4 bytes | zlib streams | name trailer."""
import zlib

MAGIC = bytes.fromhex("ef23ca4d")


def _inflate(raw, offset):
    decoder = zlib.decompressobj()
    out = decoder.decompress(raw[offset:]) + decoder.flush()
    if not decoder.eof:
        raise ValueError("truncated zlib stream at %d" % offset)
    return out, len(raw) - len(decoder.unused_data)


def read_pack(raw):
    """Return list of (name, data) in pack order. Raises ValueError on format mismatch."""
    if raw[:4] != MAGIC:
        raise ValueError("not an Azure package (magic)")
    if int.from_bytes(raw[4:12], "little") != len(raw):
        raise ValueError("declared length != file size")
    streams, offset = [], 16
    while offset < len(raw):
        if raw[offset] != 0x78:
            break
        try:
            data, offset_next = _inflate(raw, offset)
        except (zlib.error, ValueError):
            break
        streams.append(data)
        offset = offset_next
    names = []
    while offset + 10 < len(raw):
        # each trailer entry: 8 opaque bytes, then a zlib-compressed fixed-width name
        if raw[offset + 8] != 0x78:
            break
        try:
            name, offset_next = _inflate(raw, offset + 8)
        except (zlib.error, ValueError):
            break
        names.append(name.split(b"\x00", 1)[0].decode("utf-8", "replace"))
        offset = offset_next
    if len(names) != len(streams):
        raise ValueError("stream/name count mismatch: %d streams, %d names" % (len(streams), len(names)))
    return list(zip(names, streams))
