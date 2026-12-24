#!/usr/bin/env python3
"""YKA online-update generator.

Reads the current signed pair from a YkaPhone tree, the D1 mini-program diff and the D2 game
tables, and writes the next unsigned config (and, when the C2 domain grows, the next unsigned
dictionary with a new catalog id) plus every derived asset. Nothing is signed or published here.
"""
import argparse, copy, datetime, hashlib, json, math, re, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "lib"))
sys.path.insert(0, str(HERE))
import gamecat  # noqa: E402
from catalog_contract import validate_pool_subset  # noqa: E402
from tools.build_release_catalog_v3 import parse_lottery_cfg, parse_shot_cfg, parse_shot_unlock_names  # noqa: E402

SCALE, DEFAULT_WIDTH = 1_000_000, 261
CDN = "https://kcjl-1413803122.cos.ap-guangzhou.myqcloud.com/static"
SECTIONS = ("compatibility_profiles", "compact_catalog", "compact_registry", "pool_catalog")
TIMEHALL = "timehall_catalog"
TIMEHALL_REMINDER = ("this config carries timehall_catalog: clients before Ver1.9-beta1 (10901) reject the whole "
                     "config and stop receiving updates; do not publish it while they are still in use")
EXCLUDED_REASON = "\u65e0\u540c\u540d\u6e38\u620f\u6570\u636e\uff0c\u65e0\u6cd5\u5224\u5b9a\u62e5\u6709\u72b6\u6001"


def compact(v): return json.dumps(v, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
def canonical(v): return json.dumps(v, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
def sha(b): return hashlib.sha256(b).hexdigest()
def round_half_up(n, d): return (n + d // 2) // d


def catalog_hash(c):
    v = copy.deepcopy(c)
    v["content_sha256"] = ""
    return sha(compact(v))


def grid_centers(n):
    rows, out, left = math.ceil(n / 4), [], n
    for r in range(rows):
        c = min(4, left)
        xs = (0.125, 0.375, 0.625, 0.875) if c == 4 else tuple(0.5 - (c - 1) * 0.125 + i * 0.25 for i in range(c))
        y = (r + 0.42) / rows
        out.extend([[round(x, 6), round(y, 6)] for x in xs])
        left -= c
    return out


def compact_entry(pool):
    g = pool["image_geometry"]
    centers = g["slot_centers"] if pool.get("piece_mapping_confidence") == "verified_complete" else []
    ints = [[int(round(a * SCALE)), int(round(b * SCALE))] for a, b in centers]
    sw, sh = int(g.get("source_width") or 0), int(g.get("source_height") or 0)
    marker = sw // 20
    slots = [[round_half_up(2 * cx * DEFAULT_WIDTH - marker * SCALE, 2 * SCALE),
              round_half_up(2 * cy * sh * DEFAULT_WIDTH - marker * SCALE * sw, 2 * SCALE * sw)] for cx, cy in ints]
    return {"key": pool["key"], "name": pool.get("name") or "", "n": len(ints), "slots": slots,
            "source": [sw, sh], "center_integer_pairs": ints}


def status_row(e):
    return {"fashion_id": int(e["fashion_index"]), "color_plate_count": int(e.get("color_plate_count") or 0),
            "fashion_evolution_item_id": int(e.get("fashion_evolution_item_id") or 0)}


def base_row(raw):
    return {"key": raw["key"], "name": raw["name"], "att_type": raw["attType"], "piece_count": None,
            "configured_piece_count": raw.get("bjs"), "notz": bool(raw.get("notz")), "main_fashion_ids": [],
            "main_requirement": "any", "mapping_confidence": "unmapped", "mapping_evidence": {},
            "piece_fashion_ids": [], "piece_mapping_confidence": "unmapped", "piece_mapping_evidence": {"basis": "none"},
            "piece_marks": [], "image_geometry": {"source_width": None, "source_height": None,
                                                  "source": "unavailable", "slot_centers": []},
            "suite_id": None, "suite_name": None, "suite_fashion_ids": [], "status_fashions": [],
            "suite_piece_count": None, "suite_mapping_confidence": "unmapped",
            "suite_mapping_evidence": {"basis": "none", "slot_order": "unavailable"}, "lottery_pool_id": None}


def lottery_for(suite_id, lottery):
    ids = [pid for pid, s in lottery.items() if suite_id in s]
    return ids[0] if len(ids) == 1 else None


# The detail images and the game spell a few part names differently.
PART_ALIASES = {"\u659c\u630e": "\u659c\u8de8"}  # crossbody bag: image spelling -> game spelling


def build_suite(raw, labels, entries, suites, lottery, image_size):
    """Suite pool with a detail image: labels (read from the image) must equal one game suite. When no
    suite matches exactly, the labels may be a proper subset of exactly one suite that also contains the
    suite main item (the image omits pieces the pool does not sell); the row then maps the pictured
    pieces and keeps the whole suite as status members."""
    names = [n for n, _ in labels]
    def member_names(s):
        return sorted(entries[i["fashion_index"]]["name"] for i in s["items"])
    cands = [s for s in suites.values() if len(s["items"]) == len(names) and member_names(s) == sorted(names)]
    resolution = "mini_program_detail_labels_equal_game_suite"
    if not cands and len(set(names)) == len(names):
        cands = [s for s in suites.values() if len(s["items"]) > len(names)
                 and set(names) <= set(member_names(s)) and len(member_names(s)) == len(set(member_names(s)))
                 and int(s["main_fashion_id"]) in entries and entries[int(s["main_fashion_id"])]["name"] in names]
        resolution = "mini_program_detail_labels_subset_of_game_suite"
    if len(cands) != 1:
        raise SystemExit("suite for %s not resolved from labels (%d candidates)" % (raw["key"], len(cands)))
    suite = cands[0]
    members = [i["fashion_index"] for i in suite["items"]]
    by_name = {entries[f]["name"]: f for f in members}
    visual = [by_name[n] for n in names]
    for (n, part), f in zip(labels, visual):
        if part and entries[f]["part"] != PART_ALIASES.get(part, part):
            raise SystemExit("%s: label %s part %s != game part %s" % (raw["key"], n, part, entries[f]["part"]))
    main = int(suite["main_fashion_id"])
    if main not in members:
        raise SystemExit("%s: suite main item %s is not a member (decode error?)" % (raw["key"], main))
    w, h = image_size
    row = base_row(raw)
    row.update({
        "piece_count": len(visual), "main_fashion_ids": [main], "mapping_confidence": "verified",
        "mapping_evidence": {"basis": "fashion_suite_main_item", "suite_id": suite["suite_id"],
                             "suite_name": suite["suite_name"], "suite_resolution": resolution},
        "piece_fashion_ids": visual, "piece_mapping_confidence": "verified_complete",
        "piece_mapping_evidence": {"basis": "mini_program_detail_labels_and_game_suite_membership",
                                   "fashion_names": names, "mapped_count": len(visual), "expected_count": len(visual),
                                   "suite_id": suite["suite_id"], "suite_name": suite["suite_name"],
                                   "suite_resolution": "current_game_catalog_and_pool_image"},
        "piece_marks": [{"slot_index": i, "fashion_ids": [f], "fashion_name": entries[f]["name"],
                         "part": entries[f]["part"], "ocr_text": entries[f]["name"],
                         "part_ocr_text": entries[f]["part"], "score": 1.0, "margin": 1.0,
                         "basis": "mini_program_detail_label_and_game_suite_membership"}
                        for i, f in enumerate(visual)],
        "image_geometry": {"source_width": w, "source_height": h, "source": "cached_pool_image",
                           "slot_centers": grid_centers(len(visual))},
        "suite_id": suite["suite_id"], "suite_name": suite["suite_name"], "suite_fashion_ids": members,
        "status_fashions": [status_row(entries[f]) for f in members], "suite_piece_count": len(members),
        "suite_mapping_confidence": "verified",
        "suite_mapping_evidence": {"basis": resolution, "slot_order": "verified_pool_image_order"},
        "lottery_pool_id": lottery_for(suite["suite_id"], lottery)})
    return row


def build_single(raw, entries, suites, override=None):
    """Pool without detail labels: exact suite name -> suite main item, else exact fashion name,
    else excluded from C2 (near-name matches are never accepted). A user-confirmed override
    {"suite_id": N} or {"fashion_id": N} from the labels file replaces the name lookup."""
    row = base_row(raw)
    name = raw["name"]
    exact_suites = [s for s in suites.values() if s["suite_name"] == name]
    exact_fashions = [f for f, e in entries.items() if e["name"] == name]
    if override:
        exact_suites = [suites[int(override["suite_id"])]] if "suite_id" in override else []
        exact_fashions = [int(override["fashion_id"])] if "fashion_id" in override else []
    if len(exact_suites) == 1 and int(exact_suites[0]["main_fashion_id"]) in entries:
        s = exact_suites[0]
        members = [i["fashion_index"] for i in s["items"]]
        row.update({"main_fashion_ids": [int(s["main_fashion_id"])], "mapping_confidence": "verified",
                    "mapping_evidence": {"basis": "fashion_suite_main_item", "suite_id": s["suite_id"],
                                         "suite_name": s["suite_name"], "suite_resolution": "pool_name_exact_suite"},
                    "suite_id": s["suite_id"], "suite_name": s["suite_name"], "suite_fashion_ids": members,
                    "status_fashions": [status_row(entries[f]) for f in members], "suite_piece_count": len(members),
                    "suite_mapping_confidence": "verified",
                    "suite_mapping_evidence": {"basis": "pool_name_exact_suite", "slot_order": "unavailable"}})
        return row
    if len(exact_fashions) == 1:
        f = exact_fashions[0]
        e = entries[f]
        row.update({"main_fashion_ids": [f], "mapping_confidence": "verified",
                    "mapping_evidence": {"basis": "pool_name_exact_single_fashion", "fashion_name": e["name"],
                                         "part": e["part"], "quality": e["quality"]},
                    "piece_mapping_evidence": {"basis": "no_detail_image"},
                    "status_fashions": [status_row(e)],
                    "suite_mapping_evidence": {"basis": "single_fashion_pool", "slot_order": "unavailable"},
                    "single_fashion_status": True})
        return row
    row.update({"mapping_evidence": {"basis": "no_exact_current_game_fashion_or_suite", "match_count": 0},
                "piece_mapping_evidence": {"basis": "no_detail_image"},
                "suite_mapping_evidence": {"basis": "unresolved", "slot_order": "unavailable"},
                "c2_excluded_reason": EXCLUDED_REASON})
    return row


def build_background(raw, name, lock_names, scene_to_cfg, cfg_to_lock, used_scenes):
    img = CDN + (raw.get("imgUrl") or "")
    if not name:
        return {"key": raw["key"], "name": None, "att_type": "attbg", "pool_type": "background", "img_url": img,
                "scene_ids": [], "shot_src_ids": [], "mapping_confidence": "version_absent",
                "unavailable_in_installed_version": True}
    locks = [lid for lid, n in lock_names.items() if n == name]
    if len(locks) != 1:
        raise SystemExit("background %s %s: %d lock names match" % (raw["key"], name, len(locks)))
    scenes = sorted(s for s, c in scene_to_cfg.items() if cfg_to_lock.get(c) == locks[0])
    if not scenes or set(scenes) & used_scenes:
        raise SystemExit("background %s: no scene, or scene already used" % raw["key"])
    return {"key": raw["key"], "name": name, "att_type": "attbg", "pool_type": "background", "img_url": img,
            "scene_ids": scenes, "shot_src_ids": locks, "mapping_confidence": "verified",
            "mapping_evidence": {"basis": "mini_program_image_label_exact_lock_name", "ocr_texts": [name],
                                 "score": 1.0, "margin": 1.0, "source_lock_ids": locks},
            "unavailable_in_installed_version": False}


def check_batch(out, batch):
    status_path = out / f"{batch}.exit.txt"
    if status_path.is_file() and status_path.read_text(encoding="utf-8").strip() != "0":
        raise SystemExit(f"{batch} failed; see {out / (batch + '.json')}")


def pick(game, name, extracted):
    for folder in ("output", "res_base"):
        rel = f"{folder}/{name}"
        path = game / rel
        if path.is_file() and (extracted is None or rel in extracted):
            return path
    raise SystemExit(f"required game table missing in {game}: {name}")


def apply_timehall(cfg, path, drop):
    """Optional section: --timehall sets it, --drop-timehall removes it, neither keeps the previous release's."""
    if drop:
        cfg.pop(TIMEHALL, None)
    elif path is not None:
        payload = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(payload, dict) or not payload:
            raise SystemExit("--timehall payload must be a non-empty JSON object")
        cfg[TIMEHALL] = payload


def section_hashes(cfg):
    return {k: sha(canonical(cfg[k])).upper() for k in SECTIONS + ((TIMEHALL,) if TIMEHALL in cfg else ())}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--tree", type=Path, required=True, help="YkaPhone tree holding the current signed pair")
    ap.add_argument("--d1", type=Path, required=True, help="d1_miniprogram_diff.py --out directory")
    ap.add_argument("--d2-game", type=Path, required=True, help="d2_game_tables.py --out directory + /game")
    ap.add_argument("--labels", type=Path, required=True, help="visual labels json (see README)")
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--issued-at", default=None, help="UTC like 2026-10-01T08:00:00Z (default: now - 1h)")
    timehall = ap.add_mutually_exclusive_group()
    timehall.add_argument("--timehall", type=Path, help="timehall_catalog payload JSON (see TOOL.md); "
                          "omitted = keep the section of the current config, if it has one")
    timehall.add_argument("--drop-timehall", action="store_true", help="remove the section from the config")
    args = ap.parse_args()
    now = datetime.datetime.now(datetime.timezone.utc).replace(minute=0, second=0, microsecond=0)
    issued = args.issued_at or (now - datetime.timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    stamp = issued.replace("-", "").replace(":", "")
    assets = args.tree / "app/src/main/assets/yka"

    check_batch(args.d1, "d1")
    d1 = json.loads((args.d1 / "d1.json").read_text(encoding="utf-8"))
    if d1["mini_program"].get("error"):
        raise SystemExit("D1 did not produce usable mini-program data")

    game = args.d2_game
    check_batch(game.parent, "d2")
    d2_report = game.parent / "d2.json"
    extracted = None
    if d2_report.is_file():
        d2 = json.loads(d2_report.read_text(encoding="utf-8"))
        if d2.get("missing") or any(p.get("error") for p in d2.get("packs", {}).values()):
            raise SystemExit(f"D2 did not extract the required data; see {d2_report}")
        if "extracted" in d2:
            extracted = set(d2["extracted"])
    fashion_blob = pick(game, "fashion_essence.bcfg", extracted)
    entries, suites, meta = gamecat.load(fashion_blob.read_bytes(), pick(game, "fashion_suite_essence.bcfg", extracted).read_bytes())
    lottery = parse_lottery_cfg(pick(game, "lottery_cfg.lua", extracted))
    scene_to_cfg, cfg_to_lock = parse_shot_cfg(pick(game, "shot_cfg.lua", extracted))
    lock_names = parse_shot_unlock_names(pick(game, "shot_src_unlock_config.bcfg", extracted))

    rev = int(json.loads((args.d1 / "mp/mp_diff.json").read_text(encoding="utf-8"))["newest_revision"])
    rows = json.loads((args.d1 / ("mp/rev%d/pools.json" % rev)).read_text(encoding="utf-8"))
    app_version = d1["mini_program"]["revisions"].get(str(rev), {}).get("embedded_app_version")
    raw = {r["key"]: r for r in rows}
    labels = json.loads(args.labels.read_text(encoding="utf-8"))

    base = json.loads((assets / "YKAPoolCatalog.json").read_text(encoding="utf-8"))
    config = json.loads((assets / "YKAConfigBuiltin.json").read_text(encoding="utf-8"))
    config.pop("signature")
    dictionary = json.loads((assets / "YKAC1Dictionary.json").read_text(encoding="utf-8"))
    dictionary.pop("signature")
    active_id = dictionary["payload"]["active_catalog_id"]
    active = next(c for c in dictionary["payload"]["catalogs"] if c["catalog_id"] == active_id)
    if active != config["compact_catalog"]:
        raise SystemExit("config compact catalog != dictionary active catalog")
    old = {p["key"]: p for p in base["pools"]}
    removed = [k for k in old if k not in raw]
    if removed:
        raise SystemExit("mini-program removed pools %s: handle manually (catalogs are append-only)" % removed)
    new_keys = [r["key"] for r in rows if r["key"] not in old]

    new_rows = {}
    used = {s for p in base["pools"] if p.get("pool_type") == "background" for s in (p.get("scene_ids") or [])}
    bg_names = labels.get("_backgrounds", {})
    for key in new_keys:
        r = raw[key]
        if r["attType"] == "attbg":
            new_rows[key] = build_background(r, bg_names.get(key), lock_names, scene_to_cfg, cfg_to_lock, used)
            used |= set(new_rows[key]["scene_ids"])
        elif key in labels:
            from PIL import Image
            with Image.open(args.d1 / ("mp/images/%s__%skc.webp" % (key, key))) as im:
                size = im.size
            new_rows[key] = build_suite(r, labels[key], entries, suites, lottery, size)
        else:
            new_rows[key] = build_single(r, entries, suites, labels.get("_overrides", {}).get(key))

    # Existing rows. A row that was unresolved is resolved again against the newest mini-program row,
    # the current game tables and the labels file; an ordinary row that becomes resolvable joins the
    # next catalog. A resolved row keeps its mapping, takes the newest name / bjs / notz, and has its
    # status metadata (colour plates, evolution item) refreshed from the current game tables. Only the
    # raw fields that changed between the baseline and the newest mini-program revision are taken over;
    # older deliberate differences (e.g. pp29 configured 10 vs bjs 9) are kept.
    active_keys = {e["key"] for e in active["ordinary"]}
    raw_changes = {}
    for c in json.loads((args.d1 / "mp/mp_diff.json").read_text(encoding="utf-8")).get("changed", []):
        before = c.get("base") or c.get("rev23") or {}
        raw_changes[c["key"]] = {f for f in ("name", "bjs", "notz") if before.get(f) != c["newest"].get(f)}
    replaced, reresolved, newly_included, refreshed, drift = {}, [], [], [], []
    for p in base["pools"]:
        key = p["key"]
        r = raw.get(key)
        if r is None:
            continue
        if p.get("pool_type") == "background":
            if p.get("unavailable_in_installed_version") and bg_names.get(key):
                row = build_background(r, bg_names[key], lock_names, scene_to_cfg, cfg_to_lock, used)
                used |= set(row["scene_ids"])
                replaced[key] = row
                reresolved.append(key)
            continue
        if p.get("mapping_confidence") == "unmapped" or p.get("c2_excluded_reason"):
            if key in labels:
                from PIL import Image
                with Image.open(args.d1 / ("mp/images/%s__%skc.webp" % (key, key))) as im:
                    size = im.size
                row = build_suite(r, labels[key], entries, suites, lottery, size)
            else:
                row = build_single(r, entries, suites, labels.get("_overrides", {}).get(key))
            if row.get("mapping_confidence") != "unmapped":
                replaced[key] = row
                reresolved.append(key)
                if not row.get("c2_excluded_reason") and key not in active_keys:
                    newly_included.append(key)
                continue
        q = copy.deepcopy(p)
        changes = []
        for source, field, value in (("name", "name", r.get("name") or p.get("name")),
                                     ("bjs", "configured_piece_count", r.get("bjs")),
                                     ("notz", "notz", bool(r.get("notz")))):
            if source in raw_changes.get(key, ()) and q.get(field) != value:
                q[field] = value
                changes.append(field)
        sid = q.get("suite_id")
        if isinstance(sid, int) and q.get("suite_fashion_ids"):
            members = [i["fashion_index"] for i in suites[sid]["items"]] if sid in suites else None
            if members is None or sorted(members) != sorted(q["suite_fashion_ids"]):
                drift.append({"key": key, "suite_id": sid, "old": q["suite_fashion_ids"], "new": members})
        if q.get("status_fashions"):
            fresh = [status_row(entries[s["fashion_id"]]) if s["fashion_id"] in entries else s
                     for s in q["status_fashions"]]
            if fresh != q["status_fashions"]:
                q["status_fashions"] = fresh
                changes.append("status_fashions")
        if changes:
            replaced[key] = q
            refreshed.append({"key": key, "fields": changes})
    if drift:
        raise SystemExit("existing suite membership changed in the game tables: %s" % drift)

    new_ord = [k for k in new_keys if raw[k]["attType"] != "attbg"]
    new_bg = [k for k in new_keys if raw[k]["attType"] == "attbg"]
    included = [k for k in new_ord if not new_rows[k].get("c2_excluded_reason")]
    excluded = [k for k in new_ord if new_rows[k].get("c2_excluded_reason")]
    by_lottery = {}
    for k in included:
        by_lottery.setdefault(new_rows[k].get("lottery_pool_id"), []).append(k)
    paired = [k for k in included
              if new_rows[k].get("lottery_pool_id") is not None and len(by_lottery[new_rows[k]["lottery_pool_id"]]) == 2]
    unpaired = [k for k in included if k not in paired]
    moved = set(newly_included)
    ordinary_order = (paired + [p["key"] for p in base["pools"]
                                if p.get("pool_type") != "background" and p["key"] not in moved]
                      + newly_included + unpaired + excluded)
    bg_order = [p["key"] for p in base["pools"] if p.get("pool_type") == "background"] + new_bg
    pools = [copy.deepcopy(new_rows.get(k) or replaced.get(k) or old[k]) for k in ordinary_order + bg_order]

    pc = copy.deepcopy(base)
    pc["mini_program"].update({"package_revision": rev,
                               "embedded_app_version": app_version or pc["mini_program"].get("embedded_app_version")})
    versions = d1.get("game", {}).get("versions", {})
    branch = next((int(v) for v in versions.get("version.xml", {}).get("values", []) if len(v) >= 5),
                  pc["game_catalog"].get("branch_revision"))
    resource = next((int(v) for v in versions.get("res_base_version.xml", {}).get("values", []) if len(v) >= 5),
                    pc["game_catalog"].get("resource_version"))
    suite_items = sum(len(s["items"]) for s in suites.values())
    pc["game_catalog"] = {"channel": pc["game_catalog"].get("channel", 504), "branch_revision": branch,
                          "resource_version": resource, "sha256": sha(fashion_blob.read_bytes()).upper(),
                          "fashion_table_version": meta["fashion_table_version"],
                          "fashion_catalog_count": meta["fashion_catalog_count"],
                          "suite_table_version": meta["suite_table_version"],
                          "suite_catalog_count": meta["suite_catalog_count"],
                          "suite_item_count": suite_items, "suite_relation_count": suite_items,
                          "unmatched_suite_item_count": 0}
    lottery_mapped = sum(1 for p in pools if p.get("pool_type") != "background" and p.get("lottery_pool_id") is not None)
    pc["mapping_policy"]["lottery_count_basis"] = "%d current mappings" % lottery_mapped
    conf = {}
    for p in pools:
        if p.get("pool_type") != "background":
            conf[p["mapping_confidence"]] = conf.get(p["mapping_confidence"], 0) + 1
    bgp = [p for p in pools if p.get("pool_type") == "background"]
    pc.update({"pool_count": len(pools), "confidence_counts": conf, "pools": pools,
               "pool_counts": {"ordinary": len(ordinary_order), "background": len(bg_order), "total": len(pools),
                               "lottery_mapped": lottery_mapped,
                               "background_mapped": sum(1 for p in bgp if not p.get("unavailable_in_installed_version")),
                               "background_version_absent": sum(1 for p in bgp if p.get("unavailable_in_installed_version"))}})
    src = pc["sources"]
    src["app_service"] = {"file": "wxapkg-r%d/app-service.js" % rev, "package_revision": rev,
                          "pool_count": len(pools), "background_count": len(bg_order)}
    src["game_data_package"] = {"file": "data.png", "branch_revision": branch, "resource_version": resource,
                                "extraction": "zlib stream content signature (Output overrides res_base)",
                                "fashion_table_version": meta["fashion_table_version"],
                                "fashion_record_count": meta["fashion_catalog_count"],
                                "suite_table_version": meta["suite_table_version"],
                                "suite_record_count": meta["suite_catalog_count"]}
    src["lottery_cfg"] = {"file": "lottery_cfg.lua", "active_pool_count": len(lottery)}
    src["shot_src_unlock_config"] = {"file": "shot_src_unlock_config.bcfg", "named_lock_count": len(lock_names)}

    compact_background = [{"key": p["key"], "name": p["name"]} for p in bgp]
    grows = bool(included or newly_included or compact_background != active["background"])
    cfg = copy.deepcopy(config)
    cfg["config_version"] += 1
    cfg["config_id"] = "%s-v%08d" % (stamp, cfg["config_version"])
    cfg["issued_at"] = issued
    cfg["pool_catalog"] = pc
    apply_timehall(cfg, args.timehall, args.drop_timehall)
    report = {"issued_at": issued, "mini_program_revision": rev, "new_keys": new_keys, "included": included,
              "excluded": excluded, "new_backgrounds": new_bg, "paired_front": paired, "tail": unpaired,
              "reresolved": reresolved, "newly_included": newly_included, "refreshed": refreshed,
              "still_unresolved": [p["key"] for p in pools if p.get("mapping_confidence") in ("unmapped", "version_absent")],
              "config_version": cfg["config_version"], "catalog_changed": grows}
    outputs = {"YKAPoolCatalog.json": pc}
    if grows:
        new_id = max(c["catalog_id"] for c in dictionary["payload"]["catalogs"]) + 1
        by_key = {e["key"]: e for e in active["ordinary"]}
        cat = copy.deepcopy(active)
        cat["catalog_id"] = new_id
        cat["ordinary"] = [copy.deepcopy(by_key[k]) if k in by_key else compact_entry(new_rows.get(k) or replaced[k])
                           for k in paired + [e["key"] for e in active["ordinary"]] + newly_included + unpaired]
        cat["background"] = compact_background
        if max(e["n"] for e in cat["ordinary"]) > cat["params"]["max_n"]:
            raise SystemExit("a new pool exceeds max_n %d" % cat["params"]["max_n"])
        cat["content_sha256"] = ""
        cat["content_sha256"] = catalog_hash(cat)
        registry = copy.deepcopy(cfg["compact_registry"])
        registry["catalogs"][str(new_id)] = cat["content_sha256"]
        for p in cfg["compatibility_profiles"]["profiles"]:
            p["catalog_bundle_id"] = "%08d" % new_id
        cfg["compact_catalog"], cfg["compact_registry"] = cat, registry
        dic = copy.deepcopy(dictionary)
        dic["dictionary_version"] += 1
        dic["dictionary_id"] = "%s-v%08d" % (stamp, dic["dictionary_version"])
        dic["issued_at"] = issued
        dic["payload"]["catalogs"].append(cat)
        dic["payload"]["active_catalog_id"] = new_id
        dic["payload_sha256"] = sha(canonical(dic["payload"])).upper()
        outputs.update({"YKACompactCatalog%d.json" % new_id: cat, "YKACompactRegistry.json": registry,
                        "YKACompatibilityProfiles.json": cfg["compatibility_profiles"],
                        "dictionary.unsigned.json": dic})
        report.update({"catalog_id": new_id, "catalog_sha256": cat["content_sha256"],
                       "dictionary_version": dic["dictionary_version"],
                       "catalog_counts": [len(cat["ordinary"]), len(cat["background"])],
                       "REMINDER": "new catalog id %d: update the test pins in README section 6 before building an APK"
                                   % new_id})
    validate_pool_subset(cfg["pool_catalog"], cfg["compact_catalog"])
    cfg["content_sha256"] = section_hashes(cfg)
    if TIMEHALL in cfg:
        report["timehall_catalog_sha256"] = cfg["content_sha256"][TIMEHALL]
        report["REMINDER_TIMEHALL"] = TIMEHALL_REMINDER
    outputs["config.unsigned.json"] = cfg
    args.out.mkdir(parents=True, exist_ok=True)
    for name, value in outputs.items():
        (args.out / name).write_bytes(compact(value))
    report["pool_catalog_sha256"] = sha(compact(pc)).upper()
    report["unsigned_config_canonical_sha256"] = sha(canonical(cfg))
    (args.out / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
