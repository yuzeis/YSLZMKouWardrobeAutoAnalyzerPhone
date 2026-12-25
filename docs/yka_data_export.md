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
  page and are included with the consent of its author. Recharge records and
  items other than clothes are not captured, so they stay empty in the backup.
  **Import Miaomiao catalog** on that tab picks another catalog of the same
  format, from any tool, without rebuilding the APK. The file may have at most
  4 MiB and must contain the objects `pools`, `banners` (not empty) and
  `fashionIdsByName`, plus `account.id` and `account.name`; `generated_at`
  (`YYYY-MM-DD`) is optional and shown on the page. The app converts the current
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
  "shot_src": { "complete": true, "owned_lock_ids": [900] }
}
```

The document is made to be passed on, so it contains neither the account ID nor
the channel or server.

Optional fields are omitted when the report does not contain them. A fashion
entry is emitted only for `standard` and `diy_instance` kinds. `draws` is
ordered by `lottery_pool_id` and is populated from the complete per-pool draw
snapshot, falling back to the observed pool presence list when the complete
snapshot is unavailable.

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
