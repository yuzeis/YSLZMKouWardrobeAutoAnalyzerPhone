#!/usr/bin/env python3
"""Build the schema-v3 release pool catalog from pinned local evidence."""
from __future__ import annotations

import argparse
import copy
import difflib
import hashlib
import json
import os
import re
import struct
import sys
import tempfile
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.build_pool_catalog import parse_pools
from yslzm_audit.catalog import CatalogDecodeError, _read_octets, _read_text, _read_uint


DEFAULT_V2 = ROOT / "runtime" / "release_pool_catalog_v2.json"
DEFAULT_APP_SERVICE = ROOT / "unpacked" / "app-service.js"
DEFAULT_OCR = ROOT / "runtime" / "background_ocr_v3.json"
DEFAULT_BASE = ROOT / "runtime" / "base_package_extract_20260720"
DEFAULT_LOTTERY = DEFAULT_BASE / "base_configs" / "lottery_cfg.lua"
DEFAULT_SHOT = DEFAULT_BASE / "base_configs" / "shot_cfg.lua"
DEFAULT_UNLOCK = DEFAULT_BASE / "base_data" / "shot_src_unlock_config.bcfg"
DEFAULT_OUTPUT = ROOT / "runtime" / "release_pool_catalog_v3.json"

SPECIAL_LOTTERY_POOL_IDS = {
    "fuxue": 11,
    "pp2": 11,
    "cz3": 1,
    "cz4": 1,
    "cz1": 3,
    "cz2": 3,
    "cz5": 30,
    "cz6": 30,
    "cz7": 49,
    "cz8": 49,
    "cz9": 71,
    "cz10": 71,
}

MANUAL_BACKGROUND_SCENES = {
    "bg7": (122, "落樱的约定-晴"),
    "bg12": (135, "灯月良宵-悬月"),
    "bg15": (118, "心蔷童话-邃夜"),
    "bg76": (266, "叠影画囚"),
    "bg119": (320, "沐风雅堂"),
}
VERSION_ABSENT_BACKGROUNDS = {f"bg{index}" for index in range(121, 127)}


def load_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"JSON root must be an object: {path}")
    return value


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def write_json_atomic(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(value, ensure_ascii=False, indent=2) + "\n"
    temporary: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            handle.write(payload)
            temporary = Path(handle.name)
        os.replace(temporary, path)
    finally:
        if temporary is not None and temporary.exists():
            temporary.unlink()


def lua_code_mask(text: str) -> str:
    """Mask comments and string contents while retaining source offsets."""
    chars = list(text)
    index = 0
    size = len(text)
    long_comment_pattern = re.compile(r"--\[(=*)\[")
    long_string_pattern = re.compile(r"\[(=*)\[")

    def mask(start: int, end: int) -> None:
        for position in range(start, end):
            if chars[position] not in "\r\n":
                chars[position] = " "

    while index < size:
        if text.startswith("--", index):
            long_comment = long_comment_pattern.match(text, index)
            if long_comment:
                equals = long_comment.group(1)
                end_marker = "]" + equals + "]"
                end = text.find(end_marker, long_comment.end())
                end = size if end < 0 else end + len(end_marker)
            else:
                end = text.find("\n", index + 2)
                end = size if end < 0 else end
            mask(index, end)
            index = end
            continue
        long_string = long_string_pattern.match(text, index)
        if long_string:
            equals = long_string.group(1)
            end_marker = "]" + equals + "]"
            end = text.find(end_marker, long_string.end())
            end = size if end < 0 else end + len(end_marker)
            mask(index, end)
            index = end
            continue
        if text[index] in {'"', "'"}:
            quote = text[index]
            end = index + 1
            while end < size:
                if text[end] == "\\":
                    end += 2
                    continue
                if text[end] == quote:
                    end += 1
                    break
                end += 1
            mask(index, min(end, size))
            index = end
            continue
        index += 1
    return "".join(chars)


def matching_brace(mask: str, opening: int) -> int:
    if opening < 0 or opening >= len(mask) or mask[opening] != "{":
        raise ValueError("Lua table opening brace was not found")
    depth = 0
    for index in range(opening, len(mask)):
        if mask[index] == "{":
            depth += 1
        elif mask[index] == "}":
            depth -= 1
            if depth == 0:
                return index
    raise ValueError("unterminated Lua table")


def parse_lottery_cfg(path: Path) -> dict[int, tuple[int, ...]]:
    text = path.read_text(encoding="utf-8")
    mask = lua_code_mask(text)
    result: dict[int, tuple[int, ...]] = {}
    pattern = re.compile(r"(?m)^\s*lottery_cfg\[(\d+)\]\s*=\s*\{")
    for match in pattern.finditer(mask):
        pool_id = int(match.group(1))
        opening = mask.find("{", match.start(), match.end())
        closing = matching_brace(mask, opening)
        suit_ids = tuple(
            int(value)
            for value in re.findall(
                r"\bsuit_id\s*=\s*(\d+)", mask[opening : closing + 1]
            )[:3]
        )
        if pool_id in result:
            raise ValueError(f"duplicate active lottery_cfg[{pool_id}]")
        result[pool_id] = suit_ids
    if not result:
        raise ValueError(f"no active lottery_cfg blocks found: {path}")
    return result


def pool_suite_id(pool: dict[str, Any]) -> int | None:
    for field in ("mapping_evidence", "piece_mapping_evidence"):
        value = pool.get(field)
        if isinstance(value, dict) and isinstance(value.get("suite_id"), int):
            return value["suite_id"]
    return None


def add_lottery_pool_ids(
    pools: list[dict[str, Any]], lottery: dict[int, tuple[int, ...]]
) -> int:
    by_suite: dict[int, set[int]] = {}
    for lottery_pool_id, suit_ids in lottery.items():
        for suit_id in suit_ids:
            by_suite.setdefault(suit_id, set()).add(lottery_pool_id)
    mapped = 0
    for pool in pools:
        key = str(pool.get("key") or "")
        lottery_pool_id = SPECIAL_LOTTERY_POOL_IDS.get(key)
        if lottery_pool_id is None:
            candidates = by_suite.get(pool_suite_id(pool), set())
            if len(candidates) == 1:
                lottery_pool_id = next(iter(candidates))
        pool["lottery_pool_id"] = lottery_pool_id
        if lottery_pool_id is not None:
            mapped += 1
    return mapped


def _indexed_table_blocks(mask: str, opening: int, closing: int) -> dict[int, tuple[int, int]]:
    result: dict[int, tuple[int, int]] = {}
    depth = 1
    index = opening + 1
    pattern = re.compile(r"\[(\d+)\]\s*=\s*\{")
    while index < closing:
        character = mask[index]
        if character == "{":
            depth += 1
            index += 1
            continue
        if character == "}":
            depth -= 1
            index += 1
            continue
        if depth == 1:
            match = pattern.match(mask, index)
            if match:
                child_opening = mask.find("{", match.start(), match.end())
                child_closing = matching_brace(mask, child_opening)
                result[int(match.group(1))] = (child_opening, child_closing)
                index = child_closing + 1
                continue
        index += 1
    return result


def parse_shot_cfg(path: Path) -> tuple[dict[int, int], dict[int, int]]:
    text = path.read_text(encoding="utf-8")
    mask = lua_code_mask(text)

    relation_marker = mask.find("shot_cfg.scene_id_to_cfg")
    relation_opening = mask.find("{", relation_marker)
    relation_closing = matching_brace(mask, relation_opening)
    scene_id_to_cfg = {
        int(scene_id): int(cfg_index)
        for scene_id, cfg_index in re.findall(
            r"\[(\d+)\]\s*=\s*(\d+)",
            mask[relation_opening : relation_closing + 1],
        )
    }

    scene_marker = mask.find("shot_cfg.Scene", relation_closing)
    scene_opening = mask.find("{", scene_marker)
    scene_closing = matching_brace(mask, scene_opening)
    scene_tabs = _indexed_table_blocks(mask, scene_opening, scene_closing)
    if 1 not in scene_tabs:
        raise ValueError("shot_cfg.Scene[1] was not found")
    tab_opening, tab_closing = scene_tabs[1]
    list_match = re.search(r"\blist\s*=\s*\{", mask[tab_opening:tab_closing])
    if not list_match:
        raise ValueError("shot_cfg.Scene[1].list was not found")
    list_opening = mask.find(
        "{", tab_opening + list_match.start(), tab_opening + list_match.end()
    )
    list_closing = matching_brace(mask, list_opening)
    cfg_to_lock: dict[int, int] = {}
    for cfg_index, (entry_opening, entry_closing) in _indexed_table_blocks(
        mask, list_opening, list_closing
    ).items():
        lock_match = re.search(
            r"\block_id\s*=\s*(\d+)", mask[entry_opening:entry_closing]
        )
        if lock_match:
            cfg_to_lock[cfg_index] = int(lock_match.group(1))
    if not scene_id_to_cfg or not cfg_to_lock:
        raise ValueError(f"shot scene tables are empty: {path}")
    return scene_id_to_cfg, cfg_to_lock


def _bcfg_row_index(
    schema: bytes, count: int, data_length: int
) -> list[tuple[int, int]]:
    candidates: list[tuple[int, list[tuple[int, int]]]] = []
    latest_start = max(0, len(schema) - 2 * (count + 1))
    for start in range(latest_start + 1):
        offset = start
        rows: list[tuple[int, int]] = []
        try:
            first_key, offset = _read_uint(schema, offset)
            first_row_offset, offset = _read_uint(schema, offset)
            if first_row_offset != 0:
                continue
            rows.append((first_key, first_row_offset))
            preflight_rows = min(count, 3)
            for _ in range(preflight_rows):
                key, offset = _read_uint(schema, offset)
                row_offset, offset = _read_uint(schema, offset)
                if key <= rows[-1][0] or row_offset <= rows[-1][1]:
                    break
                rows.append((key, row_offset))
            if len(rows) != preflight_rows + 1:
                continue
            for _ in range(count - preflight_rows):
                key, offset = _read_uint(schema, offset)
                row_offset, offset = _read_uint(schema, offset)
                if key <= rows[-1][0] or row_offset <= rows[-1][1]:
                    break
                rows.append((key, row_offset))
            if (
                len(rows) == count + 1
                and rows[-1] == (data_length, data_length)
                and offset == len(schema)
            ):
                candidates.append((start, rows))
        except (EOFError, CatalogDecodeError):
            continue
    if not candidates:
        raise CatalogDecodeError("unable to locate BCFG row index")
    return min(candidates, key=lambda candidate: candidate[0])[1]


def parse_shot_unlock_names(path: Path) -> dict[int, str]:
    blob = path.read_bytes()
    if len(blob) < 20 or blob[:2] != b"cx":
        raise CatalogDecodeError("shot unlock BCFG has no cx header")
    _, count, data_length, schema_length = struct.unpack_from(">HIIH", blob, 2)
    data_end = 20 + data_length
    schema_end = data_end + schema_length
    if schema_end > len(blob):
        raise CatalogDecodeError("truncated shot unlock BCFG")
    data = blob[20:data_end]
    schema = blob[data_end:schema_end]
    if b"SHOT_SRC_UNLOCK_CONFIG" not in schema[:128]:
        raise CatalogDecodeError("unexpected shot unlock BCFG schema")
    index = _bcfg_row_index(schema, count, data_length)
    names: dict[int, str] = {}
    for position, (lock_id, start) in enumerate(index[:-1]):
        row = data[start : index[position + 1][1]]
        try:
            offset = 0
            _, offset = _read_uint(row, offset)  # panel_type
            _, offset = _read_octets(row, offset)  # unlock_way
            _, offset = _read_uint(row, offset)  # unlock_score_reward
            _, offset = _read_uint(row, offset)  # file_icon_0
            _, offset = _read_uint(row, offset)  # file_icon_1
            name, _ = _read_text(row, offset)
        except (EOFError, UnicodeDecodeError, CatalogDecodeError) as error:
            raise CatalogDecodeError(
                f"unable to parse shot unlock row {lock_id}: {error}"
            ) from error
        if name:
            names[lock_id] = name
    return names


def normalize_name(value: str) -> str:
    return re.sub(r"[^0-9A-Za-z\u3400-\u9fff]+", "", value or "").casefold()


def _ocr_text_by_key(ocr: dict[str, Any]) -> dict[str, list[str]]:
    result: dict[str, list[str]] = {}
    for record in ocr.get("records", []):
        if not isinstance(record, dict):
            continue
        key = str(record.get("key") or "")
        texts = [
            str(value).strip()
            for value in record.get("texts", [])
            if str(value).strip()
        ]
        if key:
            result[key] = texts
    return result


def _background_match(
    observed: list[str], candidates: dict[int, str]
) -> tuple[int, str, float, float]:
    scored: list[tuple[float, int, str]] = []
    for scene_id, name in candidates.items():
        expected = normalize_name(name)
        score = 0.0
        for text in observed:
            actual = normalize_name(text)
            if not actual or not expected:
                continue
            if actual == expected:
                score = 1.0
            else:
                ratio = difflib.SequenceMatcher(None, actual, expected).ratio()
                if len(actual) >= 3 and (actual in expected or expected in actual):
                    ratio = max(ratio, 0.92)
                score = max(score, ratio)
        scored.append((score, scene_id, name))
    scored.sort(key=lambda item: (-item[0], item[1]))
    if not scored:
        raise ValueError("no installed background scene candidates")
    best = scored[0]
    second_score = scored[1][0] if len(scored) > 1 else 0.0
    if best[0] < 0.74 or best[0] - second_score < 0.08:
        raise ValueError(
            f"background OCR has no unique match: {observed!r}; "
            f"best={best[2]!r}/{best[0]:.3f}, margin={best[0] - second_score:.3f}"
        )
    return best[1], best[2], best[0], best[0] - second_score


def build_background_pools(
    app_service: Path,
    ocr: dict[str, Any],
    scene_id_to_cfg: dict[int, int],
    cfg_to_lock: dict[int, int],
    lock_names: dict[int, str],
) -> list[dict[str, Any]]:
    raw_backgrounds = [
        pool for pool in parse_pools(app_service) if pool.get("attType") == "attbg"
    ]
    observed_by_key = _ocr_text_by_key(ocr)
    candidates = {
        scene_id: lock_names[lock_id]
        for scene_id, cfg_index in scene_id_to_cfg.items()
        if (lock_id := cfg_to_lock.get(cfg_index)) in lock_names
    }
    results: list[dict[str, Any]] = []
    used_scene_ids: set[int] = set()
    for raw in raw_backgrounds:
        key = str(raw["key"])
        if key in VERSION_ABSENT_BACKGROUNDS:
            results.append(
                {
                    "key": key,
                    "name": None,
                    "att_type": "attbg",
                    "pool_type": "background",
                    "img_url": raw.get("imgUrl"),
                    "scene_ids": [],
                    "mapping_confidence": "version_absent",
                    "unavailable_in_installed_version": True,
                }
            )
            continue
        if key in MANUAL_BACKGROUND_SCENES:
            scene_id, name = MANUAL_BACKGROUND_SCENES[key]
            installed_name = candidates.get(scene_id)
            if normalize_name(installed_name or "") != normalize_name(name):
                raise ValueError(
                    f"manual background {key} expects scene {scene_id} "
                    f"named {name!r}, found {installed_name!r}"
                )
            confidence = "manual_confirmed"
            evidence: dict[str, Any] = {
                "basis": "manual_confirmation",
                "ocr_texts": observed_by_key.get(key, []),
            }
        else:
            scene_id, name, score, margin = _background_match(
                observed_by_key.get(key, []), candidates
            )
            confidence = "verified"
            evidence = {
                "basis": "unique_ocr_to_installed_lock_name",
                "ocr_texts": observed_by_key.get(key, []),
                "score": round(score, 4),
                "margin": round(margin, 4),
            }
        if scene_id in used_scene_ids:
            raise ValueError(f"background scene_id {scene_id} is mapped more than once")
        used_scene_ids.add(scene_id)
        results.append(
            {
                "key": key,
                "name": name,
                "att_type": "attbg",
                "pool_type": "background",
                "img_url": raw.get("imgUrl"),
                "scene_ids": [scene_id],
                "mapping_confidence": confidence,
                "mapping_evidence": evidence,
                "unavailable_in_installed_version": False,
            }
        )
    return results


def source_record(path: Path, **counts: int) -> dict[str, Any]:
    return {
        "file": path.name,
        "sha256": sha256_file(path),
        **counts,
    }


def validate_release_catalog(catalog: dict[str, Any]) -> None:
    pools = catalog.get("pools", [])
    ordinary = [pool for pool in pools if pool.get("pool_type") != "background"]
    backgrounds = [pool for pool in pools if pool.get("pool_type") == "background"]
    keys = [pool.get("key") for pool in pools]
    mapped_lottery = sum(pool.get("lottery_pool_id") is not None for pool in ordinary)
    installed_backgrounds = [pool for pool in backgrounds if pool.get("scene_ids")]
    scene_ids = [pool["scene_ids"][0] for pool in installed_backgrounds]
    checks = {
        "ordinary pool count": (len(ordinary), 199),
        "background pool count": (len(backgrounds), 126),
        "total pool count": (len(pools), 325),
        "unique pool key count": (len(set(keys)), 325),
        "lottery mapped count": (mapped_lottery, 146),
        "installed background count": (len(installed_backgrounds), 120),
        "unique background scene_id count": (len(set(scene_ids)), 120),
    }
    failures = [
        f"{label}: {actual} != {expected}"
        for label, (actual, expected) in checks.items()
        if actual != expected
    ]
    if failures:
        raise ValueError("catalog validation failed: " + "; ".join(failures))


def build_release_catalog(
    *,
    v2_path: Path,
    app_service_path: Path,
    ocr_path: Path,
    lottery_path: Path,
    shot_path: Path,
    unlock_path: Path,
) -> dict[str, Any]:
    v2 = load_json(v2_path)
    ocr = load_json(ocr_path)
    ordinary = copy.deepcopy(v2.get("pools", []))
    lottery = parse_lottery_cfg(lottery_path)
    lottery_mapped = add_lottery_pool_ids(ordinary, lottery)
    scene_id_to_cfg, cfg_to_lock = parse_shot_cfg(shot_path)
    lock_names = parse_shot_unlock_names(unlock_path)
    backgrounds = build_background_pools(
        app_service_path, ocr, scene_id_to_cfg, cfg_to_lock, lock_names
    )

    result = copy.deepcopy(v2)
    result["schema_version"] = 3
    result.setdefault("mapping_policy", {}).update(
        {
            "lottery_pool_id": (
                "first three active lottery_cfg suit_id values matched uniquely "
                "to the release suite_id, plus explicit legacy exceptions"
            ),
            "lottery_count_basis": (
                "146 = 142 unique suite matches (including two current pool 81 "
                "matches) + 4 newly resolved special exceptions"
            ),
            "background_scene_id": (
                "unique OCR-to-installed lock name, or explicit manual confirmation"
            ),
        }
    )
    result["pool_count"] = len(ordinary) + len(backgrounds)
    result["pool_counts"] = {
        "ordinary": len(ordinary),
        "background": len(backgrounds),
        "total": len(ordinary) + len(backgrounds),
        "lottery_mapped": lottery_mapped,
        "background_mapped": sum(bool(pool["scene_ids"]) for pool in backgrounds),
        "background_version_absent": sum(
            bool(pool["unavailable_in_installed_version"])
            for pool in backgrounds
        ),
    }
    result["sources"] = {
        "pool_catalog_v2": source_record(v2_path, pool_count=len(ordinary)),
        "app_service": source_record(
            app_service_path,
            pool_count=len(parse_pools(app_service_path)),
            background_count=len(backgrounds),
        ),
        "background_ocr": source_record(
            ocr_path, record_count=len(ocr.get("records", []))
        ),
        "lottery_cfg": source_record(
            lottery_path, active_pool_count=len(lottery)
        ),
        "shot_cfg": source_record(
            shot_path,
            scene_id_count=len(scene_id_to_cfg),
            free_scene_cfg_count=len(cfg_to_lock),
        ),
        "shot_src_unlock_config": source_record(
            unlock_path, named_lock_count=len(lock_names)
        ),
    }
    result["pools"] = ordinary + backgrounds
    validate_release_catalog(result)
    return result


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Build the reproducible schema-v3 release pool catalog"
    )
    parser.add_argument("--v2", type=Path, default=DEFAULT_V2)
    parser.add_argument("--app-service", type=Path, default=DEFAULT_APP_SERVICE)
    parser.add_argument("--background-ocr", type=Path, default=DEFAULT_OCR)
    parser.add_argument("--lottery-cfg", type=Path, default=DEFAULT_LOTTERY)
    parser.add_argument("--shot-cfg", type=Path, default=DEFAULT_SHOT)
    parser.add_argument("--shot-unlock", type=Path, default=DEFAULT_UNLOCK)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    catalog = build_release_catalog(
        v2_path=args.v2,
        app_service_path=args.app_service,
        ocr_path=args.background_ocr,
        lottery_path=args.lottery_cfg,
        shot_path=args.shot_cfg,
        unlock_path=args.shot_unlock,
    )
    write_json_atomic(args.output, catalog)
    print(
        json.dumps(
            {
                "output": str(args.output.resolve()),
                "sha256": sha256_file(args.output),
                **catalog["pool_counts"],
            },
            ensure_ascii=False,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
