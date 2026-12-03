#!/usr/bin/env python3
"""YKA read-back: fetch the live Gitee raw files the way the app does and compare
bytes with the local signed files. Retries for up to --minutes. ASCII-only."""
import argparse, hashlib, sys, time, urllib.error, urllib.parse, urllib.request
from pathlib import Path

URLS = [("https://gitee.com/yuzeis/yka/raw/main/config/latest.json", "config/latest.json"),
        ("https://gitee.com/yuzeis/yka/raw/main/config/YKAC1Dictionary.json", "config/YKAC1Dictionary.json")]
ALLOWED_HOSTS = {"gitee.com", "raw.giteeusercontent.com"}
REDIRECT_STATUSES = {301, 302, 303, 307, 308}
MAX_RESPONSE_BYTES = 4 * 1024 * 1024


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def fetch(url):
    opener = urllib.request.build_opener(NoRedirect)
    headers = {"Accept": "application/json", "Accept-Encoding": "identity", "User-Agent": "YKAPhone-config/1"}
    for _ in range(6):
        parsed = urllib.parse.urlsplit(url)
        if (parsed.scheme != "https" or parsed.hostname not in ALLOWED_HOSTS
                or parsed.port not in (None, 443) or parsed.username is not None or parsed.password is not None):
            raise ValueError("read-back URL is not an allowed HTTPS origin")
        try:
            with opener.open(urllib.request.Request(url, headers=headers), timeout=30) as response:
                if response.status != 200:
                    return response.status, b""
                body = response.read(MAX_RESPONSE_BYTES + 1)
                if len(body) > MAX_RESPONSE_BYTES:
                    raise ValueError("read-back response exceeds the 4 MiB limit")
                return response.status, body
        except urllib.error.HTTPError as e:
            with e:
                target = e.headers.get("Location") if e.headers is not None else None
                if e.code not in REDIRECT_STATUSES or not target:
                    return e.code, b""
                url = urllib.parse.urljoin(url, target)
    raise ValueError("read-back redirect limit exceeded")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tree", type=Path, required=True)
    ap.add_argument("--minutes", type=int, default=10)
    args = ap.parse_args()
    if args.minutes < 0:
        ap.error("--minutes cannot be negative")
    local_files = [(url, (args.tree / rel).read_bytes()) for url, rel in URLS]
    deadline = time.monotonic() + args.minutes * 60
    while True:
        ok = True
        for url, local in local_files:
            try:
                status, body = fetch(url)
            except ValueError as error:
                print(f"READBACK REJECTED: {error}", file=sys.stderr)
                return 5
            except (urllib.error.URLError, TimeoutError) as error:
                print(f"READBACK RETRY {url}: {error}", file=sys.stderr)
                ok = False
                continue
            same = status == 200 and body == local
            ok &= same
            print("%s status=%s bytes=%d match=%s local_sha=%s" % (url, status, len(body), same,
                                                                 hashlib.sha256(local).hexdigest()[:16]))
        if ok:
            print("READBACK OK")
            return 0
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            print("READBACK NOT MATCHED within %d minutes" % args.minutes)
            return 5
        time.sleep(min(60, remaining))


if __name__ == "__main__":
    sys.exit(main())
