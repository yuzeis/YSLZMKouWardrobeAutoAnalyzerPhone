# game_tables — names and IDs for items and recharge records

## 1. What it is
`python build.py --tables <folder>` compresses the tables that were extracted from the installed Windows game into `app/src/main/assets/yka/YKAGameItems.json`: nine item types as `[id, name]`, and the recharge rows that a client message can be joined to. The app uses it in `YkaAccountExport` to sort photo locks by type and to name what `YkaAccountFacts` reads from a capture. The message layouts in `YkaAccountFacts` come from the same batch and are listed here too, because they age with the same client.

## 2. What it was derived from
- Batch YKA-23, 2026-12-25. Windows client branch 90709, resource 363576, base 362002. `output/data.png` sha256 `458130287127f38632ab82fdb507b613fb11a7a63ea817a3d51f6dd5b8e2e930`, `output/configs.png` `a5a9852dceeab42d4cbfcd8110e4ec9a132fe7e16dc2fb993b18f488553719c0`, `res_base/configs.png` `0bb0a98a62dc7dc8d28393315b4325f15ac3c63b8550b3631320f643d992e0c6`, `res_base/lua.png` `1a65163025748d164a698b7f84aca11597a471d94c4f8c5d7fd8e051e552d0a8`. In the CN Android client 2.4.8 (1072, resource 363577), 19 of 21 compared files were identical; `fest_recharge.lua` and `pay_product_cfg.lua` are not part of its update pack.
- Items: `shot_src_unlock_config.bcfg` (`panel_type` 1 poses, 2 scenes, 4 cute shots, 5 effects, 8 photo frames), `idphoto_config.bcfg`, `idphoto_frame_config.bcfg`, `home_furniture_config.bcfg`, `chat_decorate.lua` `bubble_cfg`.
- Recharge: `shop_cfg.lua`, `shop_discount_package.lua`, `player_return.lua`, `vip_cfg.lua`, `timelimit_recharge.lua`, `fest_recharge.lua`, `wel_pass2.lua`, `autoreward.lua`, `cmn_uselimit_config.bcfg`.
- Layouts: protobuf descriptors in `res_base/lua.png/pb/data/net_common.pb`, legacy records in `res_base/lua.png/s2c/cmd_common_use_limit.lua:23-105` and `s2c/achievement.lua:110-231`, activities in `protocol/campaigninfoforclient.lua:25-59`. The extraction reproduced the ten commands that the app already knew. One recorded CN session agreed with an independent decoder in all 1,555 messages; the player confirmed 54 item lines and 10 recharge lines, 0 wrong.

| Command | Meaning | Reader in `YkaAccountFacts` |
|---|---|---|
| 740 op 1 field 6; ops 2, 3, 4, 5, 8 | photo locks: ID, count, time; later one new count | `photo` |
| 637 fields 2, 3, 4 | avatars, avatar frames with end time, partial flag | `profile` |
| 648 field 2 (type 0) | chat bubbles with end time | `bubbles` |
| 544 field 2; 521 op 9 field 13, op 18 field 21 | own role; furniture and buildings of a home in one list; `YkaAccountExport` separates them by the furniture table | `home` |
| 341, 342 | purchase counts by limit ID, whole map and one change | `limits`, `limitChange` |
| 512 field 2 | reward states: type, reward, 64-bit data | `rewards` |
| 148, 151 | completed achievements | `achievements`, `achievement` |
| 513 fields 2, 10 | VIP level and experience | `command` |
| 5517 (own frame, big-endian) | activities that are open | `activities` |

## 3. How it was built
- `extract/` holds the scripts of YKA-23 as they ran there. In a folder that has `out/tools/` (these files), `out/tables/`, an empty `work/` and a copy of this repository's `tools/content_update` as `ro/content_update`, run `python -B out/tools/unpack.py`, then `items.py` and `recharge.py`. They read the game folder configured in `d2_game_tables.py` and write `out/tables/*.json`.
- `python build.py --tables out/tables --resource 363576`, Python 3 without packages → 175,943 bytes, sha256 `99a07b62d8c2af841e05af66a0188e48e3d32234d536660aff382588b5400d5f`.

## 4. Where it writes and what reads it
- Writes only the asset. `YkaAccountExport` reads it; `YkaAccountExportTest` pins 6,111 item rows and some names.
- `YkaAccountFacts` is called by `YkaCaptureAnalyzer` for one selected CN connection. Its sections `items` and `recharge` are part of the saved result; `withoutRecharge` removes the latter from every report that leaves the app.

## 5. What must be redone when the client build changes
- **New resource version.** Extract and build again. Stale when `StreamingAssets\win\res_base\res_base_version.xml` or `Output` names a newer resource than `game_resource` in the asset. Until then new IDs are exported without a name, new furniture under `furniture.unlisted` beside the buildings, new photo items only as lock IDs, and new packages, events and pass seasons not at all.
- **Panel numbers, reward types** (4, 70, 73, 282, 283, 375, 443, 608, 612, 613 in the asset and in `YkaAccountExport`). Stale when `panel_type` counts change by more than new rows, or when `ecnetdef.lua` names another symbol for a type.
- **Command numbers and fields** in `YkaAccountFacts`. Stale when a section stays incomplete in a capture that has a complete wardrobe (furniture excepted). Derive again from `net_common.pb` and the Lua handlers above; check with the ten known commands first.
- **Month card names** are set by hand in `build.py` (`CARDS`), because the client only has the texts 甄选可领 and 至臻可领.

## 6. What it deliberately does not do
- No prices and no limits per package: the numbers in the binary tables have an encoding that was not settled.
- No purchase history. The client receives counters and states only.
- No SEA server; its messages were not recorded.
- No match with the numbers of the Miaomiao web page.
