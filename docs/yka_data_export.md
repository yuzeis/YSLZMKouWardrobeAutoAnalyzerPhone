# YKAPhone data export

The export screen (opened from a successful auto capture result or from
"抓包分析" → "生成导出") offers three views of the same capture:

- **Raw data** (`yka.raw`, version 1): a plain JSON document built directly
  from the analysis report. It records game facts (game fashion IDs, counts,
  draw counts per lottery pool ID, photo IDs, scene lock IDs) and never stores
  destination-specific IDs or derived status codes. It is intended as the
  stable base for new importers.
- **Lizhi**: the existing compact import code. JSON is always available; C2
  Base64 is generated only when the matching verified compact catalog is
  present, and is lossless relative to the canonical JSON.
- **Miaomiao**: a backup JSON for the limited-time wardrobe summary page
  (`yslz-handbook` v2). It is computed from the raw document with the bundled
  catalog `app/src/main/assets/yka/YKAWebExportCatalog.json` and the verified
  pool catalog. The set names and numbers of the bundled catalog come from that
  page and are included with the consent of its author. Item ownership comes
  from the raw document's `items`, and recharge entries are written only when
  **Miaomiao backup also includes recharge records** is ticked there. Entries
  that the game did not send (old cumulative recharge events, closed passes and
  the 6-yuan dresses) stay out instead of being guessed.
  **Import Miaomiao catalog** on that tab picks another catalog of the same
  format, from any tool, without rebuilding the APK. The file may have at most
  4 MiB and must contain the objects `pools`, `banners` (not empty) and
  `fashionIdsByName`, plus `account.id` and `account.name`; `generated_at`
  (`YYYY-MM-DD`) is optional and shown on the page. The optional objects
  `decoIds` and `rcIds` connect web item IDs to game IDs; catalogs without
  them still convert clothes, sets and backgrounds. The app converts the current
  result with it first and only then stores it as
  `files/yka/miaomiao_catalog.json`, so a file that does not work leaves the
  catalog in use alone. An imported catalog stays in use after an app update;
  the page says so when the bundled one is newer, and **Use bundled catalog**
  switches back. The numbered pools come from the verified pool catalog, so a
  pool that is missing there does not appear with another web catalog either.

The page shows at most the first 20,000 characters; copying, saving and sharing
always use the full text. When a snapshot is incomplete, the status names the
section: an entry missing there is unknown, not unowned.

## Raw document layout

```
{
  "schema": "yka.raw",
  "version": 1,
  "generated_at": "2026-12-25T00:00:00+08:00",
  "source": { "app": "YKAPhone", "capture_sha256": "...", "packet_count": 12,
              "observed_opcodes": [143, 576, 637, 722, 737, 740] },
  "catalog": { "fashion_catalog_count": 100, "fashion_catalog_sha256": "...",
               "pool_catalog_sha256": "...", "pool_catalog_schema_version": 5,
               "compact_catalog_id": "..." },
  "wardrobe": {
    "snapshot_complete": true,
    "standard_complete": true,
    "full_complete": false,
    "diy_status": "...",
    "standard_count": 2,
    "diy_count": 1,
    "fashions": [
      { "fashion_id": 101, "owned": true, "ui_owned": true, "count": 1,
        "source_command": 722, "evolution": 2,
        "unlocked_plate_count": 3, "unlocked_plate_mask": 7,
        "modeling_unlock_mask": 1 }
    ],
    "diy_instances": [
      { "id": 9001, "owned": true, "ui_owned": true, "count": 1,
        "source_command": 737, "unlocked_plate_count": 1 }
    ]
  },
  "gacha": {
    "draw_observed": true,
    "scope": "account",
    "draws": [ { "lottery_pool_id": 91, "amount": 38 } ]
  },
  "photo": { "complete": true, "photo_ids": [11], "photo_decos": [21] },
  "shot_src": { "complete": true, "owned_lock_ids": [900] },
  "items": {
    "names_from_game_resource": 363576,
    "captured_at": 1798200000,
    "poses": { "complete": true, "owned": [
      { "id": 3948, "name": "可爱攻势", "unlocked_at": 1700000000 } ] },
    "photo_frames": {}, "scenes": {}, "cute_shots": {}, "effects": {},
    "avatars": {},
    "avatar_frames": { "complete": true, "owned": [
      { "id": 3, "name": "芷兰玉树", "expires_at": 1799000000 } ] },
    "chat_bubbles": {},
    "furniture": { "complete": true, "owned": [
      { "id": 1787, "name": "测试家具1", "count": 3, "placed": 1 } ] }
  }
}
```

The document is made to be passed on, so it contains neither the account ID nor
the channel or server.

Optional fields are omitted when the report does not contain them. A fashion
entry is emitted only for `standard` and `diy_instance` kinds. `draws` is
ordered by `lottery_pool_id` and is populated from the complete per-pool draw
snapshot, falling back to the observed pool presence list when the complete
snapshot is unavailable.

### Items other than clothes

Experimental: read from the CN client only, and checked with one account. The
section is missing in results saved before Ver1.9-beta4-experimental, for the
SEA server, and when no single connection could be selected.

- Every type has the same form; the empty objects above stand for it. An entry
  missing from `owned` is not owned only if `complete` is `true`.
- `id` is the game's own ID. For poses, photo frames, scenes, cute shots and
  effects it equals the lock ID in `shot_src.owned_lock_ids`; locks of other
  kinds (stickers and so on) are only listed there. `name` is absent for an ID
  that is newer than the bundled tables.
- Times are seconds since 1970. Avatar frames and bubbles that had expired at
  `captured_at` are left out; the others have `expires_at` if they expire.
- Furniture counts pieces: `count` in all, `placed` of them standing in the home.
  The game sends the buildings of the home in the same list. IDs that the
  furniture table does not have are therefore not in `owned` but in
  `furniture.unlisted`, in the same form without a name: buildings, or furniture
  that is newer than the table. The key is absent when there are none.
  The game sends it only when the player enters the own home, so it is complete
  only in a capture with the setting **Also capture furniture**, or in an
  imported PCAPNG file that covers that moment.

### Recharge records

Experimental, and only in the document when **Include recharge records** is
ticked on the page. The game keeps states and counters, not a list of payments.
There is no amount and no date of a purchase, and nothing here proves that
something was *not* bought in the past.

```
"recharge": {
  "packages": { "complete": true, "bought": [
    { "limit_id": 102963, "gift_id": 579, "kind": "直购礼包", "name": "…",
      "activity_ids": [102959], "count": 1, "count_resets_at": 1799000000 } ] },
  "timed": { "activity_id": 134122, "name": "幻羽栖光", "period": "12.15-01.04",
             "points": 130, "tiers": [
    { "tier": 1, "id": 134125, "points_needed": 1, "reached": true } ] },
  "festival": { "complete": true, "reached": [
    { "achievement_id": 2481, "activity_id": 57225, "name": "…", "period": "7.17-8.6" } ] },
  "month_cards": [ { "reward_type": 4, "name": "甄选", "starts_at": 0, "ends_at": 0 } ],
  "passes": [ { "reward_type": 283, "kind": "通行证", "name": "…",
                "activity_ids": [134359, 134358], "period": "12.25~1.23", "paid": true } ],
  "first_recharge": true,
  "vip": { "level": 3, "experience": 200 }
}
```

- `packages` has the purchases that the game still counts. A daily or weekly
  count disappears once `count_resets_at` has passed.
- `timed` is the cumulative recharge event that is running, or `null` when none
  or more than one is open: one counter serves all of them, so points of earlier
  events are not known.
- `passes` lists the seasons that are open. `paid` is `null` when the client
  would need more information to tell.
- `first_recharge` and `vip` are `null` when they were not received.

The analysis report that can be saved, shared or sent for a diagnosis never has
this section. A diagnostic upload also contains the raw capture, which holds
everything the game sent.

The names come from `app/src/main/assets/yka/YKAGameItems.json`; see
`tools/game_tables/TOOL.md`.

## Adding a new export target

Add a converter next to `YkaMiaomiaoExport` that consumes the raw JSON object
(plus any target-specific catalog asset) and returns a `Result` with its
serialized output and summary counts. Register a button in
`yka_data_export_activity.xml`, then wire it in `YkaDataExportActivity`
without changing the raw document. Destinations that need additional game
data should request it as a new fact section in `yka.raw`; they must not store
their own numbering or status codes in the raw layer.

## Miaomiao catalog fields

`pools` maps a pool key of the verified catalog to a set of the page (`gid`,
`sid`), with its part names in slot order and the slots of the main parts.
`extraSets` lists the 4-star sets that have no pool of their own; `extraBg` maps
further backgrounds of the page to a scene lock ID. Dyeing (evolution 1) and
Qianhuan (evolution 2) are reported per part in every set.

`decoIds` maps a web deco ID (`g63d0` and so on) to the game ID of a non-clothing
deco item. The type comes from the prefix of its name in `mainDeco` (`动作` →
`poses`, `相框` → `photo_frames`, `场景` → `scenes`, `萌拍` → `cute_shots`,
`特效` → `effects`, `头像` → `avatars`, `头像框` → `avatar_frames`, `气泡` →
`chat_bubbles`, `家具` → `furniture`); the item is owned only when that ID is
listed under `items.<type>.owned`. Two web names differ from the game table:
`头像框·梦园飞鸢` maps to game ID 20 (`梦园飞鸢[动态]`), and `动作·心动讯号2`
maps to game ID 123409 (the newer of two game poses named `心动讯号`).

`rcIds` maps a web recharge ID (`rc001`…) to `{"kind", "id"}`:
`package` uses a package `limit_id` from `recharge.packages.bought`;
`timed_tier` uses a tier `id` from `recharge.timed.tiers` with `reached=true`;
`festival` uses an `achievement_id` from `recharge.festival.reached`; `pass`
uses a pass `reward_type` with `paid=true`. `fc` is the list of matched free
suits (`fr`) and `fx` the list of matched free items (`fx`); `gal` is their
sorted union. `rc` contains the confirmed `rcIds` entries in catalog order.
The bundled catalog maps 71 of the 115 web recharge entries: all 39 18-yuan
packages, 24 current-type cumulative tiers, 5 festival events and 3 open
passes. The raw data only has the cumulative event and the passes that are open
at the time of the capture, and all of the mapped ones have ended. A new capture
can therefore confirm the 39 packages and the 5 festival events; the other 27 IDs
only serve a capture made during their event. The remaining 44 entries have no
game ID: 1 old cumulative event (`rc027`), 14 6-yuan dresses (no game record),
and 29 closed passes from before the seasons in the game table.
