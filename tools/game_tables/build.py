"""Compress the extracted game tables into app/src/main/assets/yka/YKAGameItems.json.

usage: python build.py --tables <folder with poses.json, ... recharge.json> [--resource 363576] [--out <asset>]
"""
import argparse
import json
from pathlib import Path

ITEMS = ["poses", "photo_frames", "scenes", "cute_shots", "effects",
         "avatars", "avatar_frames", "chat_bubbles", "furniture"]
CARDS = {4: "甄选", 375: "至臻"}


def load(folder, name):
    return json.loads((folder / (name + ".json")).read_text(encoding="utf-8"))


def activity(row):
    period = row.get("period") or {}
    ids = [period.get("activity_id"), period.get("actual_activity_id")]
    return [i for i in ids if i]


def label(row):
    period = row.get("period") or {}
    if period.get("start") and period.get("end"):
        return period["start"] + "-" + period["end"]
    return (period.get("label") or "").replace("活动时间：", "")


def recharge(rows):
    out = {"packages": [], "timed": [], "festival": [], "month_cards": [], "passes": [],
           "first_recharge": []}
    timed = {}
    for row in rows:
        kind = row["type"]
        limit = row.get("limit") or {}
        if kind in ("直购礼包", "一键礼包", "VIP等级"):
            if not limit.get("id"):
                continue
            name = ("VIP" + str(row["tier"]) + " " + row["name"]) if kind == "VIP等级" else row["name"]
            kind = "VIP礼包" if kind == "VIP等级" else kind
            out["packages"].append([limit["id"], row["id"], kind, name, activity(row)])
        elif kind == "限时累充":
            event = timed.setdefault(row["period"]["activity_id"],
                                     [row["period"]["activity_id"], row["name"], label(row), []])
            assert event[1] == row["name"]
            event[3].append([row["tier"], row["id"], row["vip_exp"]])
        elif kind == "节日充值":
            out["festival"].append([row["achievement_id"], row["id"], row["name"], label(row)])
        elif kind == "月卡":
            out["month_cards"].append([row["reward_type"], CARDS[row["reward_type"]]])
        elif kind == "首充":
            out["first_recharge"].append([row["reward_type"], row["name"]])
        elif kind in ("潮流密码", "时光回音", "通行证"):
            out["passes"].append([row["reward_type"], row["free_reward_type"], kind,
                                  row.get("preview_name") or row["name"], activity(row), label(row)])
    out["timed"] = [timed[key] for key in sorted(timed)]
    for event in out["timed"]:
        event[3].sort()
    ids = [row[0] for row in out["packages"]]
    assert len(ids) == len(set(ids)), "a limit ID belongs to two packages"
    out["packages"].sort()
    return out


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--tables", type=Path, required=True)
    parser.add_argument("--resource", type=int, default=363576)
    parser.add_argument("--out", type=Path, default=Path(__file__).resolve().parents[2]
                        / "app/src/main/assets/yka/YKAGameItems.json")
    args = parser.parse_args()
    items = {}
    for name in ITEMS:
        rows = [[row["id"], row["name"]] for row in load(args.tables, name)]
        assert len({row[0] for row in rows}) == len(rows), name
        items[name] = sorted(rows)
    data = {"schema_version": 1, "game_resource": args.resource, "items": items,
            "recharge": recharge(load(args.tables, "recharge"))}
    args.out.write_text(json.dumps(data, ensure_ascii=False, separators=(",", ":")) + "\n",
                        encoding="utf-8", newline="\n")
    print({name: len(rows) for name, rows in items.items()},
          {name: len(rows) for name, rows in data["recharge"].items()}, args.out.stat().st_size)


if __name__ == "__main__":
    main()
