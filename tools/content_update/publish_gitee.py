#!/usr/bin/env python3
"""YKA Gitee tree update: copy the signed pair into the publish clone and rewrite
release/index.json and release/SHA256SUMS.txt in their existing layout. No git. ASCII-only."""
import argparse, datetime, hashlib, json, re, shutil
from pathlib import Path


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tree", type=Path, required=True)
    ap.add_argument("--clone", type=Path, required=True)
    args = ap.parse_args()
    pairs = [("config/latest.json", "config"), ("config/YKAC1Dictionary.json", "dictionary")]
    for rel, _ in pairs:
        shutil.copyfile(args.tree / rel, args.clone / rel)
    index_path = args.clone / "release/index.json"
    raw = index_path.read_text(encoding="utf-8")
    index = json.loads(raw)
    config = json.loads((args.clone / "config/latest.json").read_text(encoding="utf-8"))
    dictionary = json.loads((args.clone / "config/YKAC1Dictionary.json").read_text(encoding="utf-8"))
    upper = index["config"]["sha256"].isupper()
    def digest(rel):
        h = hashlib.sha256((args.clone / rel).read_bytes()).hexdigest()
        return h.upper() if upper else h
    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    index["release_id"] = "config-v%d-%s" % (config["config_version"], now.strftime("%Y%m%d"))
    index["generated_at_utc"] = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    index["config"].update({"config_id": config["config_id"], "config_version": config["config_version"],
                            "bytes": (args.clone / "config/latest.json").stat().st_size,
                            "sha256": digest("config/latest.json")})
    index["dictionary"].update({"dictionary_id": dictionary["dictionary_id"],
                                "dictionary_version": dictionary["dictionary_version"],
                                "bytes": (args.clone / "config/YKAC1Dictionary.json").stat().st_size,
                                "sha256": digest("config/YKAC1Dictionary.json")})
    indent = 2 if "\n" in raw.strip() else None
    text = json.dumps(index, ensure_ascii=False, indent=indent,
                      separators=None if indent else (",", ":"))
    newline = "\r\n" if "\r\n" in raw else "\n"
    if indent:
        text = text.replace("\n", newline)
    if raw.endswith(("\n", "\r\n")):
        text += newline
    index_path.write_bytes(text.encode("utf-8"))
    sums_path = args.clone / "release/SHA256SUMS.txt"
    sums_raw = sums_path.read_bytes().decode("utf-8")
    newline = "\r\n" if "\r\n" in sums_raw else "\n"
    out, seen = [], set()
    for line in sums_raw.splitlines():
        m = re.match(r"^([0-9A-Fa-f]{64})(\s+\*?)(.+?)\s*$", line)
        if m and (args.clone / m.group(3)).is_file():
            h = hashlib.sha256((args.clone / m.group(3)).read_bytes()).hexdigest()
            h = h.upper() if m.group(1).isupper() else h
            out.append(h + m.group(2) + m.group(3))
            seen.add(m.group(3))
        else:
            out.append(line)
    sums_path.write_bytes((newline.join(out) + (newline if sums_raw.endswith(("\n", "\r\n")) else "")).encode("utf-8"))
    print("index release_id=%s config=%s dictionary=%s" % (index["release_id"], index["config"]["config_version"],
                                                          index["dictionary"]["dictionary_version"]))
    print("SHA256SUMS paths=%s" % sorted(seen))
    print("PUBLISH TREE OK")


if __name__ == "__main__":
    main()
