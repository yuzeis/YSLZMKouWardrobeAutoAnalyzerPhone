"""WeChat PC wxapkg (V1MMWX) decrypt + unpack, and 抠池记录 pool-table parser."""
import hashlib
import re
import struct


def decrypt_v1mmwx(raw, appid):
    if raw[:6] != b"V1MMWX":
        return raw  # already plain
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    key = hashlib.pbkdf2_hmac("sha1", appid.encode(), b"saltiest", 1000, 32)
    body = raw[6:]
    decryptor = Cipher(algorithms.AES(key), modes.CBC(b"the iv: 16 bytes")).decryptor()
    head = decryptor.update(body[:1024]) + decryptor.finalize()
    xor = ord(appid[-2]) if len(appid) >= 2 else 0x66
    tail = bytes(b ^ xor for b in body[1024:])
    return head[:1023] + tail


def unpack(plain):
    if plain[0] != 0xBE or plain[13] != 0xED:
        raise ValueError("not a wxapkg after decryption (first byte %02x)" % plain[0])
    _, _, index_len, body_len = struct.unpack(">BIII", plain[:13])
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
    "imgUrl": re.compile(r'\bimgUrl\s*:\s*(?:""\.concat\(\s*\w+\s*,\s*' + STR + r'\s*\)|' + STR + ')'),
    "imgPopup": re.compile(r'\bimgPopup\s*:\s*(?:""\.concat\(\s*\w+\s*,\s*' + STR + r'\s*\)|' + STR + ')'),
}
OBJ_START = re.compile(r'\{\s*key\s*:\s*["\']')


def _first(match):
    return next((g for g in match.groups() if g is not None), None) if match else None


def parse_pools(js):
    """Return the ordered pool rows: every object literal that starts with key:"..." and has attType."""
    rows = []
    for start in OBJ_START.finditer(js):
        depth, i = 0, start.start()
        in_str = None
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
            value = _first(m)
            if field in ("bjs", "dgs"):
                value = int(value) if value is not None else None
            elif field == "notz":
                value = {"!0": 1, "!1": 0, "true": 1, "false": 0}.get(value, int(value) if value else 0)
            row[field] = value
        rows.append(row)
    base = re.search(r'(\w+)\s*=\s*"(https://[^"]+myqcloud\.com/static)"', js)
    return rows, (base.group(2) if base else None)
