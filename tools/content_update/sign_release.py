#!/usr/bin/env python3
"""Install generator outputs into a YkaPhone tree, then sign the next config (and dictionary,
when the generator produced one) with the RSA-3072 config key and write every copy.
Verifies each signature against data/YKAConfigTrust.json. Never prints key material."""
import argparse, base64, hashlib, json, shutil, sys
from pathlib import Path
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

KEY_ID = "yka-config-rsa3072-779ca0289b257eef"
ALGORITHM = "RSA-3072-PKCS1-v1_5-SHA256"
DICT_PREFIX = b"YKA-C1-DICTIONARY-V1\x00"
ASSETS = "app/src/main/assets/yka/"
CONFIG_TARGETS = [ASSETS + "YKAConfigBuiltin.json", "config/latest.json"]
DICT_TARGETS = [ASSETS + "YKAC1Dictionary.json", "config/YKAC1Dictionary.json",
                "data/YKAC1Dictionary.json", "app/src/test/resources/yka/YKAC1Dictionary.json"]


def canonical(v): return json.dumps(v, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
def compact(v): return json.dumps(v, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
def sha(b): return hashlib.sha256(b).hexdigest()


def verify(public, blob, prefix):
    root = json.loads(blob.decode("utf-8"))
    sig = root.pop("signature")
    public.verify(base64.b64decode(sig["value"]), prefix + canonical(root), padding.PKCS1v15(), hashes.SHA256())
    return root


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
        for label, targets, prefix in (("config", CONFIG_TARGETS, b""), ("dictionary", DICT_TARGETS, DICT_PREFIX)):
            blobs = {t: (args.tree / t).read_bytes() for t in targets}
            if len(set(blobs.values())) != 1:
                print("CHECK FAIL: %s copies differ" % label); sys.exit(4)
            root = verify(public, blobs[targets[0]], prefix)
            print("CHECK OK %s version=%s sha256=%s" % (label, root.get("config_version", root.get("dictionary_version")),
                                                      sha(blobs[targets[0]])))
        cfg = verify(public, (args.tree / CONFIG_TARGETS[0]).read_bytes(), b"")
        dic = verify(public, (args.tree / DICT_TARGETS[0]).read_bytes(), DICT_PREFIX)
        active = next(c for c in dic["payload"]["catalogs"] if c["catalog_id"] == dic["payload"]["active_catalog_id"])
        pool = json.loads((args.tree / (ASSETS + "YKAPoolCatalog.json")).read_text(encoding="utf-8"))
        print("CHECK pairing=%s pool_catalog_equals_asset=%s" % (cfg["compact_catalog"] == active, cfg["pool_catalog"] == pool))
        return

    gen = args.gen_out
    cfg = json.loads((gen / "config.unsigned.json").read_text(encoding="utf-8"))
    dic_path = gen / "dictionary.unsigned.json"
    dic = json.loads(dic_path.read_text(encoding="utf-8")) if dic_path.is_file() else None
    current_dic = verify(public, (args.tree / DICT_TARGETS[0]).read_bytes(), DICT_PREFIX)
    pair_dic = dic or current_dic
    active = next(c for c in pair_dic["payload"]["catalogs"] if c["catalog_id"] == pair_dic["payload"]["active_catalog_id"])
    if cfg["compact_catalog"] != active:
        print("SIGN STOP: config compact catalog does not match the dictionary active catalog"); sys.exit(2)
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
    print("SIGN OK")


if __name__ == "__main__":
    main()
