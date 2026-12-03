#!/usr/bin/env python3
"""YKA-SLOT-D2: name-independent extraction of the game tables YKA needs, plus raw copies and
header/trailer slices for format diagnosis. Read-only on the game folder; writes only under --out.
ASCII-only source."""
import argparse
import datetime
import json
import shutil
import struct
import sys
import traceback
import zlib
from pathlib import Path

GAME_ROOT = Path(r"D:\Game\LifeMakeoverGame_ob_zh_504\Azure")
MAGIC = bytes.fromhex("ef23ca4d")
TABLES = {b"FASHION_ESSENCE": "fashion_essence.bcfg",
          b"FASHION_SUITE_ESSENCE": "fashion_suite_essence.bcfg",
          b"SHOT_SRC_UNLOCK_CONFIG": "shot_src_unlock_config.bcfg",
          b"LOTTERY_ESSENCE": "lottery_essence.bcfg"}
LUA = {b"local _lottery_cfg_": "lottery_cfg.lua", b"local shot_cfg = {}": "shot_cfg.lua"}
RAW_COPY_LIMIT = 16 * 1024 * 1024
SLICE = 256 * 1024


def pack_dirs(root):
    return [("output", root / "Output" / "package"),
            ("res_base", root / "StreamingAssets" / "win" / "res_base" / "package")]


def zlib_header(b0, b1):
    return b0 == 0x78 and ((b0 << 8) | b1) % 31 == 0


def scan_streams(raw, start=16):
    """Yield (offset, compressed_len, data). Consecutive zlib streams; gaps are skipped by
    searching forward for the next header that decompresses to a complete stream."""
    offset, gaps = start, []
    end = len(raw)
    while offset < end - 2:
        if zlib_header(raw[offset], raw[offset + 1]):
            decoder = zlib.decompressobj()
            try:
                data = decoder.decompress(raw[offset:]) + decoder.flush()
                if decoder.eof and data:
                    used = len(raw) - offset - len(decoder.unused_data)
                    yield offset, used, data, gaps
                    gaps = []
                    offset += used
                    continue
            except zlib.error:
                pass
        gap_start = offset
        offset = raw.find(b"\x78", offset + 1)
        if offset < 0:
            break
        gaps.append((gap_start, offset - gap_start))


def classify(data):
    if data[:2] == b"cx" and len(data) >= 20:
        version, count, data_length, schema_length = struct.unpack_from(">HIIH", data, 2)
        schema = data[20 + data_length:20 + data_length + 64]
        for name, file_name in TABLES.items():
            if schema.startswith(b"\x00" + bytes([len(name)]) + name):
                return file_name, {"version": version, "count": count}
        return None, None
    head = data[:64].lstrip(b"\xef\xbb\xbf \t\r\n")
    for prefix, file_name in LUA.items():
        if head.startswith(prefix):
            return file_name, {"bytes": len(data)}
    return None, None


def process_pack(label, path, out, extracted):
    raw = path.read_bytes()
    info = {"size": len(raw), "head_hex": raw[:64].hex(),
            "magic_ok": raw[:4] == MAGIC,
            "length_ok": int.from_bytes(raw[4:12], "little") == len(raw)}
    streams, found, first_gaps, last_end = 0, [], [], 16
    for offset, used, data, gaps in scan_streams(raw):
        if gaps and len(first_gaps) < 12:
            first_gaps += [{"at": g[0], "len": g[1], "hex": raw[g[0]:g[0] + min(g[1], 24)].hex()} for g in gaps[:3]]
        streams += 1
        last_end = offset + used
        name, meta = classify(data)
        if name:
            target = out / "game" / label
            target.mkdir(parents=True, exist_ok=True)
            dest = target / name
            if (label, name) in extracted:
                dest = target / ("%s.%d" % (name, offset))
            dest.write_bytes(data)
            extracted.add((label, name))
            found.append({"file": str(dest.relative_to(out)), "stream_offset": offset, "bytes": len(data),
                          "meta": meta})
    info.update({"streams": streams, "first_stream_gaps": first_gaps, "last_stream_end": last_end,
                 "trailer_len": len(raw) - last_end,
                 "trailer_head_hex": raw[last_end:last_end + 512].hex(),
                 "tail_hex": raw[-512:].hex(), "found": found})
    slices = out / "raw"
    slices.mkdir(parents=True, exist_ok=True)
    stem = "%s_%s" % (label, path.stem)
    if not found and len(raw) <= RAW_COPY_LIMIT:
        shutil.copyfile(path, slices / (stem + ".png"))
        info["raw_copy"] = stem + ".png"
    else:
        (slices / (stem + ".head.bin")).write_bytes(raw[:SLICE])
        (slices / (stem + ".tail.bin")).write_bytes(raw[-SLICE:])
        info["slices"] = [stem + ".head.bin", stem + ".tail.bin"]
    return info


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--game-root", type=Path, default=GAME_ROOT)
    args = parser.parse_args()
    out = args.out
    out.mkdir(parents=True, exist_ok=True)
    report = {"batch": "YKA-SLOT-D2", "started": datetime.datetime.now().isoformat(timespec="seconds"), "packs": {}}
    extracted = set()
    for label, folder in pack_dirs(args.game_root):
        for name in ("data.png", "configs.png", "lua.png"):
            key = "%s/%s" % (label, name)
            path = folder / name
            if not path.is_file():
                report["packs"][key] = {"missing": True}
                continue
            try:
                report["packs"][key] = process_pack(label, path, out, extracted)
            except Exception:
                report["packs"][key] = {"error": traceback.format_exc()[-1500:]}
            p = report["packs"][key]
            print("[pack] %s size=%s magic=%s streams=%s trailer=%s found=%s error=%s"
                  % (key, p.get("size"), p.get("magic_ok"), p.get("streams"), p.get("trailer_len"),
                     [(f["file"], f["bytes"], f["meta"]) for f in p.get("found", [])],
                     (p.get("error") or "")[-200:]), flush=True)
    wanted = set(TABLES.values()) | set(LUA.values())
    have = {name for _, name in extracted}
    report["missing"] = sorted(wanted - have)
    report["extracted"] = sorted(f"{label}/{name}" for label, name in extracted)
    print("[summary] found=%s missing=%s" % (sorted(have), report["missing"]), flush=True)
    report["finished"] = datetime.datetime.now().isoformat(timespec="seconds")
    (out / "d2.json").write_text(json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
    status = 1 if report["missing"] or any(p.get("error") for p in report["packs"].values()) else 0
    (out / "d2.exit.txt").write_text(f"{status}\n", encoding="ascii")
    print(("D2 FAILED " if status else "D2 DONE ") + str(out / "d2.json"), flush=True)
    return status


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        text = traceback.format_exc()
        print(text, file=sys.stderr)
        if "--out" in sys.argv:
            out = Path(sys.argv[sys.argv.index("--out") + 1])
            out.mkdir(parents=True, exist_ok=True)
            (out / "d2.exit.txt").write_text("1\n" + text, encoding="utf-8")
        sys.exit(1)
