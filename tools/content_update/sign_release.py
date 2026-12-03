#!/usr/bin/env python3
"""Install generator outputs into a YkaPhone tree, then sign the next config (and dictionary,
when the generator produced one) with the RSA-3072 config key and write every copy.
Verifies each signature against data/YKAConfigTrust.json. Never prints key material."""
import argparse, base64, hashlib, json, shutil, sys
from pathlib import Path
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from catalog_contract import validate_pool_subset

KEY_ID = "yka-config-rsa3072-779ca0289b257eef"
ALGORITHM = "RSA-3072-PKCS1-v1_5-SHA256"
DICT_PREFIX = b"YKA-C1-DICTIONARY-V1\x00"
ASSETS = "app/src/main/assets/yka/"
CONFIG_TARGETS = [ASSETS + "YKAConfigBuiltin.json", "config/latest.json"]
DICT_TARGETS = [ASSETS + "YKAC1Dictionary.json", "config/YKAC1Dictionary.json",
                "data/YKAC1Dictionary.json", "app/src/test/resources/yka/YKAC1Dictionary.json"]
PUBLISHED_TARGETS = ("config/latest.json", "config/YKAC1Dictionary.json")


def canonical(v): return json.dumps(v, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
def compact(v): return json.dumps(v, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
def sha(b): return hashlib.sha256(b).hexdigest()


def verify(public, blob, prefix):
    root = json.loads(blob.decode("utf-8"))
    sig = root.pop("signature")
    if sig["algorithm"] != ALGORITHM or sig["key_id"] != KEY_ID:
        raise ValueError("unexpected release signature metadata")
    public.verify(base64.b64decode(sig["value"], validate=True), prefix + canonical(root), padding.PKCS1v15(), hashes.SHA256())
    return root


def release_checksums(tree):
    return "".join(f"{sha((tree / rel).read_bytes())} *{rel}\n" for rel in PUBLISHED_TARGETS)


def validate_pair(config, active):
    if canonical(config["compact_catalog"]) != canonical(active):
        raise ValueError("config compact catalog does not match the dictionary active catalog")
    validate_pool_subset(config["pool_catalog"], active)


def check_release(tree, public):
    roots = {}
    try:
        for label, targets, prefix in (("config", CONFIG_TARGETS, b""), ("dictionary", DICT_TARGETS, DICT_PREFIX)):
            blob = (tree / targets[0]).read_bytes()
            if any((tree / target).read_bytes() != blob for target in targets[1:]):
                raise ValueError(f"{label} copies differ")
            try:
                root = verify(public, blob, prefix)
            except InvalidSignature as error:
                raise ValueError(f"{label} signature is invalid") from error
            roots[label] = root
            print(f"CHECK OK {label} version={root[label + '_version']} sha256={sha(blob)}")

        cfg, dic = roots["config"], roots["dictionary"]
        active_id = dic["payload"]["active_catalog_id"]
        active = next(c for c in dic["payload"]["catalogs"] if c["catalog_id"] == active_id)
        validate_pair(cfg, active)
        derived = {
            ASSETS + "YKAPoolCatalog.json": cfg["pool_catalog"],
            ASSETS + "YKACompactCatalog.json": active,
            ASSETS + "YKACompactRegistry.json": cfg["compact_registry"],
            ASSETS + "YKACompatibilityProfiles.json": cfg["compatibility_profiles"],
            f"data/YKACompactCatalog{active_id}.json": active,
        }
        for rel, expected in derived.items():
            if canonical(json.loads((tree / rel).read_bytes())) != canonical(expected):
                raise ValueError(f"{rel} does not match the signed release")
        if (tree / "SHA256SUMS.txt").read_text(encoding="ascii") != release_checksums(tree):
            raise ValueError("SHA256SUMS.txt does not match the published config and dictionary")
    except (OSError, ValueError, KeyError, TypeError, StopIteration) as error:
        print(f"CHECK FAIL: {error}", file=sys.stderr)
        return 4
    print("CHECK OK config/dictionary pairing, source-pool subset, derived assets and SHA256SUMS.txt")
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--tree", type=Path, required=True)
    ap.add_argument("--gen-out", type=Path, help="gen_release.py --out directory")
    ap.add_argument("--key", type=Path, help="PEM private key (RSA-3072)")
    ap.add_argument("--check", action="store_true", help="only verify the copies already in the tree")
    args = ap.parse_args()
    trust = json.loads((args.tree / "data/YKAConfigTrust.json").read_text(encoding="utf-8"))
    entry = next(k for k in trust["keys"] if k["key_id"] == KEY_ID)
    public = serialization.load_der_public_key(base64.b64decode(entry["spki_base64"]))

    if args.check:
        return check_release(args.tree, public)
    if args.gen_out is None or args.key is None:
        ap.error("--gen-out and --key are required when signing")

    gen = args.gen_out
    cfg = json.loads((gen / "config.unsigned.json").read_text(encoding="utf-8"))
    dic_path = gen / "dictionary.unsigned.json"
    dic = json.loads(dic_path.read_text(encoding="utf-8")) if dic_path.is_file() else None
    current_dic = verify(public, (args.tree / DICT_TARGETS[0]).read_bytes(), DICT_PREFIX)
    pair_dic = dic or current_dic
    active = next(c for c in pair_dic["payload"]["catalogs"] if c["catalog_id"] == pair_dic["payload"]["active_catalog_id"])
    try:
        validate_pair(cfg, active)
    except (ValueError, KeyError, TypeError) as error:
        print(f"SIGN STOP: {error}", file=sys.stderr)
        return 2
    current_cfg = verify(public, (args.tree / CONFIG_TARGETS[0]).read_bytes(), b"")
    if cfg["config_version"] <= current_cfg["config_version"]:
        print("SIGN STOP: config_version does not advance"); sys.exit(2)
    if dic and dic["dictionary_version"] <= current_dic["dictionary_version"]:
        print("SIGN STOP: dictionary_version does not advance"); sys.exit(2)

    private = serialization.load_pem_private_key(args.key.read_bytes(), password=None)
    spki = private.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    if sha(spki).lower() != entry["spki_sha256"].lower():
        print("SIGN STOP: private key does not belong to " + KEY_ID); sys.exit(3)

    # derived assets first
    shutil.copyfile(gen / "YKAPoolCatalog.json", args.tree / (ASSETS + "YKAPoolCatalog.json"))
    installed = [ASSETS + "YKAPoolCatalog.json"]
    if dic:
        new_id = dic["payload"]["active_catalog_id"]
        shutil.copyfile(gen / ("YKACompactCatalog%d.json" % new_id), args.tree / ("data/YKACompactCatalog%d.json" % new_id))
        shutil.copyfile(gen / ("YKACompactCatalog%d.json" % new_id), args.tree / (ASSETS + "YKACompactCatalog.json"))
        shutil.copyfile(gen / "YKACompactRegistry.json", args.tree / (ASSETS + "YKACompactRegistry.json"))
        shutil.copyfile(gen / "YKACompatibilityProfiles.json", args.tree / (ASSETS + "YKACompatibilityProfiles.json"))
        installed += ["data/YKACompactCatalog%d.json" % new_id, ASSETS + "YKACompactCatalog.json",
                      ASSETS + "YKACompactRegistry.json", ASSETS + "YKACompatibilityProfiles.json"]
    for rel in installed:
        print("INSTALLED %s sha256=%s" % (rel, sha((args.tree / rel).read_bytes())))

    jobs = [("config", cfg, b"", CONFIG_TARGETS)] + ([("dictionary", dic, DICT_PREFIX, DICT_TARGETS)] if dic else [])
    for label, root, prefix, targets in jobs:
        signature = private.sign(prefix + canonical(root), padding.PKCS1v15(), hashes.SHA256())
        root = dict(root)
        root["signature"] = {"algorithm": ALGORITHM, "key_id": KEY_ID, "value": base64.b64encode(signature).decode("ascii")}
        blob = compact(root)
        verify(public, blob, prefix)
        for t in targets:
            (args.tree / t).write_bytes(blob)
        print("SIGNED %s version=%s bytes=%d sha256=%s copies=%d"
              % (label, root.get("config_version", root.get("dictionary_version")), len(blob), sha(blob), len(targets)))
    (args.tree / "SHA256SUMS.txt").write_bytes(release_checksums(args.tree).encode("ascii"))
    result = check_release(args.tree, public)
    if result == 0:
        print("SIGN OK")
    return result


if __name__ == "__main__":
    sys.exit(main())
