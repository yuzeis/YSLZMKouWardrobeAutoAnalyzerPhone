#!/usr/bin/env python3
"""Generate the shared asset-page catalog from an issued YKA pool catalog."""

from __future__ import annotations

import argparse
import hashlib
import json
import unicodedata
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from pathlib import Path
from tempfile import NamedTemporaryFile

from catalog_ref import CatalogDecodeError
from d2_game_tables import MAGIC, classify, pack_dirs, scan_streams
from gamecat import load as load_game_tables


ROOT = Path(__file__).resolve().parents[2]
POOL_CATALOG = ROOT / "app/src/main/assets/yka/YKAPoolCatalog.json"
DISPLAY_REFERENCE = Path(__file__).with_name("assets_pr1_reference.json")
DISPLAY_REFERENCE_COMMIT = "3baaa6a35bf667f899a88b64ff7ed04e5797522d"
MAX_SAFE_INTEGER = (1 << 53) - 1
FASHION_TABLE = "fashion_essence.bcfg"
SUITE_TABLE = "fashion_suite_essence.bcfg"
# Issued metadata binds the fashion table. These are the independently verified
# Output suite bytes for that build, distinct from the res_base suite candidate.
SUITE_SHA256_BY_FASHION = {
    "b80ac4eadad3e04f9bac93e0fb3bba189bd35226d56dc2d42c7fa4a68b541a65":
        "4d4b90c43df5ff1256c679e353f119b1a8809165d9fcdc175a9a04178e8c07b1",
}
SCENE_EVIDENCE = {
    "manual_confirmation",
    "mini_program_image_label_exact_lock_name",
    "unique_ocr_to_installed_lock_name",
}


def canonical(value: dict) -> bytes:
    return json.dumps(
        value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")


def positive_id(value: object) -> bool:
    return type(value) is int and 0 < value <= MAX_SAFE_INTEGER


def ids(values: list) -> list[int]:
    if not all(positive_id(value) for value in values) or len(set(values)) != len(values):
        raise ValueError("invalid or duplicate catalog IDs")
    return list(values)


def display_name(value: object) -> str | None:
    return (value.strip() or None) if isinstance(value, str) else None


def game_table_blobs(game_root: Path, game: dict, digests: dict[str, str]) -> dict[str, bytes]:
    win = game_root / "StreamingAssets/win"
    branch = ET.parse(win / "config/version.xml").find("./branch")
    resource = ET.parse(win / "res_base/res_base_version.xml").getroot()
    if (branch is None or branch.get("revision") != str(game["branch_revision"])
            or resource.get("value") != str(game["resource_version"])):
        raise ValueError("game branch or resource version differs from the pool catalog")

    matching: dict[str, bytes] = {}
    for _, directory in pack_dirs(game_root):
        package = directory / "data.png"
        if not package.is_file():
            continue
        raw = package.read_bytes()
        if raw[:4] != MAGIC or int.from_bytes(raw[4:12], "little") != len(raw):
            raise ValueError(f"invalid game table package: {package}")
        for _, _, table, _ in scan_streams(raw):
            table_kind, _ = classify(table)
            if table_kind in digests and table_kind not in matching:
                if hashlib.sha256(table).hexdigest() == digests[table_kind]:
                    matching[table_kind] = table
                    if matching.keys() == digests.keys():
                        return matching
    missing = ", ".join(sorted(digests.keys() - matching.keys()))
    raise ValueError(f"no extracted table matches the expected SHA-256: {missing}")


def read_game_catalog(game_root: Path, game: dict) -> tuple[dict[int, dict], dict[int, dict]]:
    fashion_digest = game["sha256"].lower()
    suite_digest = SUITE_SHA256_BY_FASHION.get(fashion_digest)
    if suite_digest is None:
        raise ValueError("no verified suite table SHA-256 for this fashion table")
    blobs = game_table_blobs(game_root, game, {
        FASHION_TABLE: fashion_digest, SUITE_TABLE: suite_digest,
    })
    fashions, suits, metadata = load_game_tables(blobs[FASHION_TABLE], blobs[SUITE_TABLE])
    for field in ("fashion_table_version", "fashion_catalog_count",
                  "suite_table_version", "suite_catalog_count"):
        if metadata[field] != game[field]:
            raise ValueError(f"{field} differs from the pool catalog")
    if (len(fashions) != game["fashion_catalog_count"] or not all(map(positive_id, fashions))
            or len(suits) != game["suite_catalog_count"]):
        raise ValueError("game tables contain an unexpected set of IDs")

    suites = {
        suite_id: suite_entry(suite_id, row["suite_name"], sorted({
            item["fashion_index"] for item in row["items"]
        }))
        for suite_id, row in suits.items()
    }
    if sum(len(suite["pieces"]) for suite in suites.values()) != game["suite_relation_count"]:
        raise ValueError("suite relation count differs from the pool catalog")
    return fashions, suites


def suite_entry(suite_id: int, value: object, pieces: list[int]) -> dict:
    name = display_name(value)
    if not positive_id(suite_id) or name is None or not pieces:
        raise ValueError(f"incomplete suite metadata: {suite_id}")
    return {"id": suite_id, "name": name, "pieces": sorted(pieces)}


def verified_suite_pieces(row: dict) -> list[int]:
    if row.get("mapping_confidence") != "verified" or row.get("suite_mapping_confidence") != "verified":
        return []
    pieces = ids(row["suite_fashion_ids"])
    status = ids([item["fashion_id"] for item in row["status_fashions"]])
    if not pieces or set(pieces) != set(status):
        raise ValueError(f"inconsistent suite members: {row['key']}")
    return pieces


def pool_pieces(row: dict, known_names: dict[int, str], suite_pieces: list[int]) -> list[int]:
    if row.get("mapping_confidence") != "verified":
        return []
    evidence = row.get("mapping_evidence", {})
    if row.get("piece_mapping_confidence") == "verified_complete":
        pieces = ids(row["piece_fashion_ids"])
        names = row["piece_mapping_evidence"]["fashion_names"]
        if not pieces or len(pieces) != len(names):
            raise ValueError(f"complete piece mapping lacks labels: {row['key']}")
        # Detail images can omit suite members that the pool does not sell.
        pairs = zip(pieces, names)
    else:
        status_ids = ids([item["fashion_id"] for item in row.get("status_fashions", [])])
        if (row.get("single_fashion_status") is True
                and evidence.get("basis") == "pool_name_exact_single_fashion"
                and len(status_ids) == 1
                and status_ids == row.get("main_fashion_ids")):
            pieces = status_ids
            pairs = zip(pieces, [evidence.get("fashion_name")])
        else:
            return suite_pieces
    for fashion_id, label in pairs:
        name = display_name(label)
        if name and known_names.setdefault(fashion_id, name) != name:
            raise ValueError(f"conflicting names for fashion ID {fashion_id}")
    return pieces


def match_name(value: object) -> str:
    return unicodedata.normalize("NFKC", display_name(value) or "")


def gift_entries(reference: list[dict], game_fashions: dict[int, dict]) -> list[dict]:
    by_description: dict[tuple, list[int]] = defaultdict(list)
    for fashion_id, row in game_fashions.items():
        by_description[(match_name(row["name"]), row["part"], row["quality"])].append(fashion_id)
    gifts = []
    for row in reference:
        name = display_name(row["name"])
        if not name:
            raise ValueError("gift display name is missing")
        part = display_name(row["part"])
        stars = row["stars"]
        if stars is not None and (type(stars) is not int or not 0 <= stars <= 6):
            raise ValueError("invalid gift star value")
        stars = stars or None
        matches = by_description.get((match_name(name), part, stars), []) if part and stars else []
        gifts.append({
            "group": display_name(row["group"]),
            "offer": display_name(row["offer"]),
            "name": name,
            "part": part,
            "stars": stars,
            "fashion_id": matches[0] if len(matches) == 1 else None,
        })
    return gifts


def add_display_metadata(reference: dict, suites: dict[int, dict], scenes: list[dict]) -> None:
    by_suite: dict[int, list[dict]] = defaultdict(list)
    for row in reference["suits"]:
        suite = suites.get(row["id"])
        if suite and match_name(suite["name"]) == match_name(row["name"]):
            by_suite[row["id"]].append(row)
    for suite_id, rows in by_suite.items():
        if len(rows) == 1 and (category := display_name(rows[0]["category"])):
            suites[suite_id]["category"] = category

    mapped = Counter(match_name(scene["name"]) for scene in scenes if scene["ids"])
    by_scene: dict[str, list[dict]] = defaultdict(list)
    for row in reference["scenes"]:
        by_scene[match_name(row["name"])].append(row)
    for scene in scenes:
        name = match_name(scene["name"])
        rows = by_scene.get(name, [])
        if scene["ids"] and name and mapped[name] == 1 and len(rows) == 1:
            if channel := display_name(rows[0]["channel"]):
                scene["channel"] = channel


def add_pool_metadata(reference: list[dict], pools: list[dict],
                      signed_names: dict[int, set[str]]) -> None:
    confirmed: dict[int, dict] = {}
    seen: set[int] = set()
    for group in reference:
        group_id = group["id"]
        if not positive_id(group_id) or group_id in seen:
            raise ValueError(f"invalid or duplicate reference pool ID: {group_id}")
        seen.add(group_id)
        name = group["name"]
        aliases = group["aliases"]
        group_names = {name, *aliases, *group["suit_names"]}
        if not name or not signed_names.get(group_id, set()).intersection(group_names):
            continue
        extra = {"group_name": name, "aliases": aliases}
        for field in ("release_version", "release_date"):
            if value := display_name(group[field]):
                extra[field] = value
        confirmed[group_id] = extra

    for pool in pools:
        if extra := confirmed.get(pool["id"]):
            pool.update(extra)


def build_catalog(source: dict, game_root: Path | None = None, reference: dict | None = None) -> dict:
    game = source["game_catalog"]
    fashion_total = game["fashion_catalog_count"]
    if not positive_id(fashion_total):
        raise ValueError("invalid fashion catalog total")
    known_names: dict[int, str] = {}
    suites: dict[int, dict] = {}
    signed_pool_names: dict[int, set[str]] = defaultdict(set)
    pools, scenes = [], []
    keys: set[str] = set()
    scene_locks: set[int] = set()
    for row in source["pools"]:
        key = row["key"]
        if not display_name(key) or key in keys:
            raise ValueError(f"invalid or duplicate pool key: {key!r}")
        keys.add(key)
        name = display_name(row.get("name"))
        if row.get("pool_type") == "background":
            evidence = row.get("mapping_evidence", {})
            locks = []
            if (row.get("unavailable_in_installed_version") is False
                    and row.get("mapping_confidence") in {"verified", "manual_confirmed"}
                    and evidence.get("basis") in SCENE_EVIDENCE):
                locks = ids(row["shot_src_ids"])
                if (not locks or locks != evidence.get("source_lock_ids")
                        or scene_locks.intersection(locks)):
                    raise ValueError(f"inconsistent scene lock evidence: {key}")
            scene_locks.update(locks)
            scenes.append({"key": key, "name": name, "ids": locks})
        else:
            pool_id = row.get("lottery_pool_id")
            if row.get("mapping_confidence") != "verified":
                pool_id = None
            if pool_id is not None and not positive_id(pool_id):
                raise ValueError(f"invalid lottery pool ID: {key}")
            if pool_id is not None:
                signed_pool_names[pool_id].update(
                    row[field] for field in ("name", "suite_name") if row.get(field)
                )
            suite_pieces = verified_suite_pieces(row)
            # Legacy decompose-group pseudo-suites have strings in the pool
            # catalog and cannot stand for game FashionSuite IDs.
            if suite_pieces and positive_id(row.get("suite_id")):
                suite = suite_entry(row["suite_id"], row["suite_name"], suite_pieces)
                if suites.setdefault(suite["id"], suite) != suite:
                    raise ValueError(f"conflicting rows for suite ID {suite['id']}")
            pools.append({
                "key": key, "name": name or key, "id": pool_id,
                "pieces": pool_pieces(row, known_names, suite_pieces),
            })
    game_fashions = {}
    if game_root is not None:
        game_fashions, game_suites = read_game_catalog(game_root, game)
        for suite_id, suite in suites.items():
            if game_suites.get(suite_id) != suite:
                raise ValueError(f"suite {suite_id} differs from the issued pool catalog")
        suites = game_suites
        known_names = {
            fashion_id: name for fashion_id, row in game_fashions.items()
            if (name := display_name(row["name"]))
        }
    result = {
        "fashion_total": fashion_total,
        "fashions": [[fashion_id, known_names[fashion_id]] for fashion_id in sorted(known_names)],
        "pools": pools,
        "scenes": scenes,
        # This list defines the denominator, including in a pool-only catalog.
        "suits": [suites[suite_id] for suite_id in sorted(suites)],
    }
    if reference is not None:
        if reference["source_commit"] != DISPLAY_REFERENCE_COMMIT:
            raise ValueError("display metadata must use the cleaned PR #1 revision")
        add_display_metadata(reference, suites, scenes)
        add_pool_metadata(reference.get("pools", []), pools, signed_pool_names)
        result["gifts"] = gift_entries(reference["gifts"], game_fashions)
    return {"version": hashlib.sha256(canonical(result)).hexdigest(), **result}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pool-catalog", type=Path, default=POOL_CATALOG, help="issued YKA pool JSON")
    parser.add_argument("--display-reference", type=Path, default=DISPLAY_REFERENCE,
                        help="cleaned PR #1 display metadata JSON")
    parser.add_argument("--game-root", type=Path, help="matching local Azure directory for full fashion and suite lists")
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--output", type=Path)
    action.add_argument("--check", type=Path, help="require the target to match without writing it")
    args = parser.parse_args()
    try:
        source = json.loads(args.pool_catalog.read_text(encoding="utf-8"))
        reference = json.loads(args.display_reference.read_text(encoding="utf-8"))
        result = build_catalog(source, args.game_root, reference)
        encoded = canonical(result) + b"\n"
        if args.check is not None:
            if args.check.read_bytes() != encoded:
                raise ValueError(f"catalog differs from generated bytes: {args.check}")
        else:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            out = NamedTemporaryFile(dir=args.output.parent, delete=False)
            temporary = Path(out.name)
            try:
                with out:
                    out.write(encoded)
                temporary.replace(args.output)
            finally:
                temporary.unlink(missing_ok=True)
    except (CatalogDecodeError, ET.ParseError, KeyError, OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
