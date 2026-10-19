#!/usr/bin/env python3
"""YKA read-back: fetch the live Gitee raw files the way the app does and compare
bytes with the local signed files. Retries for up to --minutes. ASCII-only."""
import argparse, hashlib, sys, time, urllib.error, urllib.parse, urllib.request
from pathlib import Path

URLS = [("https://gitee.com/yuzeis/yka/raw/main/config/latest.json", "config/latest.json"),
        ("https://gitee.com/yuzeis/yka/raw/main/config/YKAC1Dictionary.json", "config/YKAC1Dictionary.json")]


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def fetch(url):
    opener = urllib.request.build_opener(NoRedirect)
    headers = {"Accept": "application/json", "Accept-Encoding": "identity", "User-Agent": "YKAPhone-config/1"}
    for _ in range(6):
        try:
            resp = opener.open(urllib.request.Request(url, headers=headers), timeout=30)
            return resp.status, resp.read()
        except urllib.error.HTTPError as e:
            if e.code in (301, 302, 303, 307, 308) and e.headers.get("Location"):
                url = urllib.parse.urljoin(url, e.headers.get("Location"))
                continue
            return e.code, b""
    return None, b""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tree", type=Path, required=True)
    ap.add_argument("--minutes", type=int, default=10)
    args = ap.parse_args()
    deadline = time.time() + args.minutes * 60
    while True:
        ok = True
        for url, rel in URLS:
            local = (args.tree / rel).read_bytes()
            status, body = fetch(url)
            same = body == local
            ok &= same
            print("%s status=%s bytes=%d match=%s local_sha=%s" % (url, status, len(body), same,
                                                                 hashlib.sha256(local).hexdigest()[:16]))
        if ok:
            print("READBACK OK")
            return
        if time.time() > deadline:
            print("READBACK NOT MATCHED within %d minutes" % args.minutes)
            sys.exit(5)
        time.sleep(60)


if __name__ == "__main__":
    main()
