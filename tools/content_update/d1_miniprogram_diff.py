#!/usr/bin/env python3
"""d1: copy + decrypt the newest cached KouChiJiLu mini-program package, diff its pool table against
the current pool catalog (keys) and the previous release's pools.json (fields), download pool images for
new, changed and still-unresolved pools, and copy the game version files. gen_release.py --d1 <out>
consumes the output. Read-only on every source; writes only under --out. ASCII-only source.
Usage: d1_miniprogram_diff.py --out <d1> --catalog <tree>/app/src/main/assets/yka/YKAPoolCatalog.json
       --base-pools <previous d1>/mp/rev<N>/pools.json --game-root <game>/Azure"""
import argparse
import datetime
import glob
import hashlib
import json
import os
import re
import shutil
import struct
import sys
import traceback
import urllib.parse
import urllib.request
from pathlib import Path

APPID = "wx8a31dd13ac2ab523"
FIELDS = ("name", "attType", "bjs", "dgs", "notz", "xm", "imgUrl", "imgPopup")
UNRESOLVED = ("version_absent", "unmapped")


def decrypt_v1mmwx(raw, appid):
    if raw[:6] != b"V1MMWX":
        return raw
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    key = hashlib.pbkdf2_hmac("sha1", appid.encode(), b"saltiest", 1000, 32)
    body = raw[6:]
    dec = Cipher(algorithms.AES(key), modes.CBC(b"the iv: 16 bytes")).decryptor()
    head = dec.update(body[:1024]) + dec.finalize()
    xor = ord(appid[-2])
    return head[:1023] + bytes(b ^ xor for b in body[1024:])


def unpack_wxapkg(plain):
    if plain[0] != 0xBE or plain[13] != 0xED:
        raise ValueError("not a wxapkg after decryption (first byte 0x%02x)" % plain[0])
    count = struct.unpack(">I", plain[14:18])[0]
    offset, files = 18, {}
    for _ in range(count):
        name_len = struct.unpack(">I", plain[offset:offset + 4])[0]
        name = plain[offset + 4:offset + 4 + name_len].decode("utf-8")
        file_off, size = struct.unpack(">II", plain[offset + 4 + name_len:offset + 12 + name_len])
        offset += 12 + name_len
        files[name] = plain[file_off:file_off + size]
    return files


STR = r'(?:"((?:[^"\\]|\\.)*)"|\'((?:[^\'\\]|\\.)*)\')'
FIELD_RE = {
    "key": re.compile(r'\bkey\s*:\s*' + STR),
    "name": re.compile(r'\bname\s*:\s*' + STR),
    "attType": re.compile(r'\battType\s*:\s*' + STR),
    "bjs": re.compile(r'\bbjs\s*:\s*(-?\d+)'),
    "dgs": re.compile(r'\bdgs\s*:\s*(-?\d+)'),
    "notz": re.compile(r'\bnotz\s*:\s*(!0|!1|\d+|true|false)'),
    "xm": re.compile(r'\bxm\s*:\s*(!0|!1|\d+|true|false)'),
    "imgUrl": re.compile(r'\bimgUrl\s*:\s*(?:""\.concat\(\s*\w+\s*,\s*' + STR + r'\s*\)|' + STR + ')'),
    "imgPopup": re.compile(r'\bimgPopup\s*:\s*(?:""\.concat\(\s*\w+\s*,\s*' + STR + r'\s*\)|' + STR + ')'),
}
OBJ_START = re.compile(r'\{\s*key\s*:\s*["\']')
FLAG = {"!0": 1, "!1": 0, "true": 1, "false": 0}


def parse_pools(js):
    rows = []
    for start in OBJ_START.finditer(js):
        depth, i, in_str = 0, start.start(), None
        while i < len(js):
            c = js[i]
            if in_str:
                if c == "\\":
                    i += 2
                    continue
                if c == in_str:
                    in_str = None
            elif c in "\"'":
                in_str = c
            elif c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    break
            i += 1
        body = js[start.start():i + 1]
        if "attType" not in body:
            continue
        row = {}
        for field, pattern in FIELD_RE.items():
            m = pattern.search(body)
            value = next((g for g in m.groups() if g is not None), None) if m else None
            if field in ("bjs", "dgs"):
                value = int(value) if value is not None else None
            elif field in ("notz", "xm"):
                value = FLAG.get(value, int(value) if value else 0)
            row[field] = value
        rows.append(row)
    base = re.search(r'"(https://[^"]+myqcloud\.com/static)"', js)
    version = re.search(r'currentVersion\s*:\s*(\w+)', js)
    app_version = None
    if version:
        v = re.search(r'\b' + re.escape(version.group(1)) + r'\s*=\s*"([0-9.]+)"', js)
        app_version = v.group(1) if v else None
    return rows, (base.group(1) if base else None), app_version


def find_packages(appdata):
    found = []
    patterns = [os.path.join(appdata, "Tencent", "xwechat", "radium", "users", "*", "applet", "packages", APPID, "*", "__APP__.wxapkg"),
                os.path.join(appdata, "Tencent", "xwechat", "radium", "Applet", "packages", APPID, "*", "__APP__.wxapkg")]
    for pattern in patterns:
        for path in glob.glob(pattern):
            rev = Path(path).parent.name
            if rev.isdigit():
                st = os.stat(path)
                found.append({"path": path, "revision": int(rev), "size": st.st_size,
                              "mtime": datetime.datetime.fromtimestamp(st.st_mtime).isoformat(timespec="seconds")})
    return sorted(found, key=lambda p: (p["revision"], p["mtime"]))


def section_mini_program(out, appdata, catalog_path, base_pools_path):
    mp = out / "mp"
    mp.mkdir(parents=True, exist_ok=True)
    packages = find_packages(appdata)
    result = {"packages": packages, "revisions": {}}
    if not packages:
        result["error"] = "no __APP__.wxapkg found for " + APPID
        return result
    pkg = packages[-1]
    newest = pkg["revision"]
    info = {}
    raw = Path(pkg["path"]).read_bytes()
    info["sha256"] = hashlib.sha256(raw).hexdigest()
    shutil.copyfile(pkg["path"], mp / ("rev%d.wxapkg" % newest))
    info["head"] = raw[:6].decode("latin-1")
    files = unpack_wxapkg(decrypt_v1mmwx(raw, APPID))
    info["file_count"] = len(files)
    target = mp / ("rev%d" % newest)
    target.mkdir(exist_ok=True)
    js_with_pools = []
    for name, data in files.items():
        base = name.lstrip("/").replace("/", "__")
        if name.endswith("app-config.json") or name.endswith("app-service.js"):
            (target / base).write_bytes(data)
        if name.endswith(".js") and b"attType" in data:
            js_with_pools.append(name)
            (target / base).write_bytes(data)
    info["js_with_pools"] = js_with_pools
    rows, cdn, app_version = [], None, None
    for name in js_with_pools:
        r, c, v = parse_pools(files[name].decode("utf-8", "replace"))
        if len(r) > len(rows):
            rows, cdn, app_version = r, c, v
    if not rows:
        result["error"] = "no pool rows found in the newest mini-program package"
        return result
    info.update({"pool_rows": len(rows), "ordinary": sum(1 for r in rows if r["attType"] != "attbg"),
                 "background": sum(1 for r in rows if r["attType"] == "attbg"),
                 "cdn_base": cdn, "embedded_app_version": app_version})
    (target / "pools.json").write_text(json.dumps(rows, ensure_ascii=False, indent=1), encoding="utf-8")
    result["revisions"][str(newest)] = info

    catalog = json.loads(Path(catalog_path).read_text(encoding="utf-8"))
    cat = {p["key"]: p for p in catalog.get("pools", [])}
    base_rows = {r["key"]: r for r in json.loads(Path(base_pools_path).read_text(encoding="utf-8"))}
    keys = [r["key"] for r in rows]
    new_keys = [k for k in keys if k not in cat]
    removed = [k for k in cat if k not in set(keys)]
    changed = []
    for r in rows:
        old = base_rows.get(r["key"])
        if old and any(old.get(f) != r.get(f) for f in FIELDS):
            changed.append({"key": r["key"], "base": old, "newest": r,
                            "fields": [f for f in FIELDS if old.get(f) != r.get(f)]})
    unresolved = [k for k, p in cat.items()
                  if p.get("mapping_confidence") in UNRESOLVED or p.get("unavailable_in_installed_version")]
    base_order = [k for k in base_rows if k in set(keys)]
    kept = [k for k in keys if k in base_rows]
    diff = {"newest_revision": newest, "base_revision": int(catalog.get("mini_program", {}).get("package_revision") or 0),
            "new_keys": new_keys, "new_rows": [r for r in rows if r["key"] in set(new_keys)],
            "removed_keys": removed, "changed": changed, "unresolved_in_catalog": unresolved,
            "old_relative_order_preserved": kept == base_order,
            "newest_positions": {k: i for i, k in enumerate(keys) if k in set(new_keys)}}
    (mp / "mp_diff.json").write_text(json.dumps(diff, ensure_ascii=False, indent=1), encoding="utf-8")
    result["diff_summary"] = {"new": new_keys, "removed": removed,
                              "changed": ["%s:%s" % (c["key"], "/".join(c["fields"])) for c in changed],
                              "unresolved_in_catalog": unresolved,
                              "old_order_preserved": diff["old_relative_order_preserved"]}

    images = mp / "images"
    images.mkdir(exist_ok=True)
    downloads = []
    host_ok = bool(cdn) and urllib.parse.urlparse(cdn).scheme == "https" and \
        (urllib.parse.urlparse(cdn).hostname or "").endswith(".myqcloud.com")
    result["cdn_allowed"] = host_ok
    targets = set(new_keys) | set(c["key"] for c in changed) | set(unresolved)
    for r in rows:
        if r["key"] not in targets or not host_ok:
            continue
        for field in ("imgUrl", "imgPopup"):
            rel = r.get(field)
            if not rel:
                continue
            url = cdn + rel
            dest = images / ("%s__%s" % (r["key"], Path(rel).name))
            entry = {"key": r["key"], "field": field, "url": url, "file": dest.name}
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
                with urllib.request.urlopen(req, timeout=20) as resp:
                    data = resp.read(20 * 1024 * 1024)
                    entry["status"] = resp.status
                dest.write_bytes(data)
                entry["bytes"] = len(data)
            except Exception as error:
                entry["error"] = repr(error)[:300]
            downloads.append(entry)
    result["downloads"] = downloads
    return result


def section_game(out, game_root):
    game = out / "game"
    game.mkdir(parents=True, exist_ok=True)
    result = {"root_exists": game_root.is_dir(), "versions": {}}
    for path in (game_root / "StreamingAssets" / "win" / "config" / "version.xml",
                 game_root / "StreamingAssets" / "win" / "config" / "local_version.xml",
                 game_root / "StreamingAssets" / "win" / "res_base" / "res_base_version.xml"):
        if path.is_file():
            text = path.read_text(encoding="utf-8", errors="replace")[:2000]
            result["versions"][path.name] = {"values": re.findall(r"(?:revision|value)='(\d+)'", text),
                                             "mtime": datetime.datetime.fromtimestamp(path.stat().st_mtime)
                                             .isoformat(timespec="seconds")}
            shutil.copyfile(path, game / path.name)
    packs = {}
    for label, folder in (("output", game_root / "Output" / "package"),
                          ("res_base", game_root / "StreamingAssets" / "win" / "res_base" / "package")):
        for name in ("data.png", "configs.png", "lua.png"):
            path = folder / name
            if path.is_file():
                st = path.stat()
                packs["%s/%s" % (label, name)] = [st.st_size, datetime.datetime.fromtimestamp(st.st_mtime)
                                                  .isoformat(timespec="seconds")]
    result["packs"] = packs
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--appdata", default=os.environ.get("APPDATA", ""))
    parser.add_argument("--catalog", type=Path, required=True)
    parser.add_argument("--base-pools", type=Path, required=True)
    parser.add_argument("--game-root", type=Path, required=True)
    args = parser.parse_args()
    out = args.out
    out.mkdir(parents=True, exist_ok=True)
    report = {"tool": "d1_miniprogram_diff", "started": datetime.datetime.now().isoformat(timespec="seconds")}
    for key, func, fargs in (("mini_program", section_mini_program, (out, args.appdata, args.catalog, args.base_pools)),
                             ("game", section_game, (out, args.game_root))):
        try:
            report[key] = func(*fargs)
        except Exception:
            report[key] = {"error": traceback.format_exc()[-2000:]}
    mp, game = report["mini_program"], report["game"]
    print("[1] mini-program packages: %s" % [(p["revision"], p["size"], p["mtime"]) for p in mp.get("packages", [])], flush=True)
    for rev, info in mp.get("revisions", {}).items():
        print("[2] rev%s: head=%s files=%s pools=%s ordinary=%s background=%s app_version=%s sha256=%s"
              % (rev, info.get("head"), info.get("file_count"), info.get("pool_rows"), info.get("ordinary"),
                 info.get("background"), info.get("embedded_app_version"), info.get("sha256")), flush=True)
    print("[3] mini-program error: %s" % (mp.get("error") or "")[-300:], flush=True)
    print("[4] diff: %s" % json.dumps(mp.get("diff_summary"), ensure_ascii=False), flush=True)
    downloads = mp.get("downloads", [])
    print("[5] images: %d requested, %d ok, cdn_allowed=%s" % (len(downloads), sum(1 for d in downloads if "bytes" in d),
                                                            mp.get("cdn_allowed")), flush=True)
    print("[6] game versions: %s" % json.dumps(game.get("versions"), ensure_ascii=False), flush=True)
    print("[7] game packs: %s error=%s" % (json.dumps(game.get("packs")), (game.get("error") or "")[-300:]), flush=True)
    report["finished"] = datetime.datetime.now().isoformat(timespec="seconds")
    (out / "d1.json").write_text(json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
    status = 1 if mp.get("error") or game.get("error") else 0
    (out / "d1.exit.txt").write_text(f"{status}\n", encoding="ascii")
    print(("D1 FAILED " if status else "D1 DONE ") + str(out / "d1.json"), flush=True)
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
            (out / "d1.exit.txt").write_text("1\n" + text, encoding="utf-8")
        sys.exit(1)
