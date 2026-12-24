# content_update — mini-program / game content update for the C2 catalog

## 1. What it is
A chain that turns a new 抠池记录 package and the installed Windows game into the next signed config (and, when the C2 domain grows, the next signed dictionary), then publishes them to Gitee:

1. `python d1_miniprogram_diff.py --out <d1> --catalog <tree>/app/src/main/assets/yka/YKAPoolCatalog.json --base-pools <previous d1>/mp/rev<N>/pools.json --game-root <game>/Azure` decrypts the newest cached `__APP__.wxapkg`, parses the pool table, diffs keys against the pool catalog and fields against the previous release's rows, downloads images for new, changed and still-unresolved pools, and copies the game version files.
2. `python d2_game_tables.py --out <d2> --game-root <game>/Azure` extracts the six game tables by content signature.
3. `python gen_release.py --tree <tree> --d1 <d1> --d2-game <d2>/game --labels visual_labels_rev<N>.json --out <gen> [--issued-at <UTC hour>] [--timehall <timehall_catalog.json> | --drop-timehall]` writes the unsigned config, the unsigned dictionary (new catalog id only) and every derived asset, plus `report.json`.
4. `python sign_release.py --tree <tree> --gen-out <gen> --key <private PEM>` installs the derived assets, signs, and writes all copies and the root `SHA256SUMS.txt` for the two published content-update files. `python sign_release.py --tree <tree> --check` verifies the signatures, matching copies, pair, ordered source-pool subset, derived assets, and checksum manifest.
5. `python publish_gitee.py --tree <tree> --clone <YKA-Gitee-Publish>` copies the pair into the publish clone and rewrites `release/index.json` and `release/SHA256SUMS.txt`; `python readback_gitee.py --tree <tree> --minutes 10` compares the live raw files byte for byte.

`gen_catalog_release.py` is the rev-26 one-off generator, kept as the record of catalog 2; `gen_release.py` replaces it.

D1 reports a failure when mini-program data cannot be read or yields no pools. Image download issues are recorded individually. A missing optional game-version XML file is allowed. D2 reports a failure when any required table is missing across both package locations or an existing pack fails to process. A missing individual pack is allowed if the other packs supply all required tables. The generator rejects failed extraction runs.

## 2. What it was derived from
- Mini-program `wx8a31dd13ac2ab523` revision 27 (embedded 1.1.7), `__APP__.wxapkg` 484,291 B, sha256 `B6205BE549B11D0F8AB099B5F0F4E786E1B95AF78C7481361DC7485D389AE16B`, 351 rows (219 ordinary + 132 background). V1MMWX envelope: PBKDF2-SHA1(appid, "saltiest", 1000), AES-CBC IV "the iv: 16 bytes" over the first 1024 bytes, XOR `appid[-2]` over the rest. Package path `%APPDATA%\Tencent\xwechat\radium\users\<hash>\applet\packages\wx8a31dd13ac2ab523\<rev>\__APP__.wxapkg`.
- Game channel 504, branch 89224 (`Azure\StreamingAssets\win\config\version.xml`), resource 351856 (`...\res_base\res_base_version.xml`). `FASHION_ESSENCE` v9 / 10057 rows and `SHOT_SRC_UNLOCK_CONFIG` v4 / 4832 from `Output\package\data.png`; `FASHION_SUITE_ESSENCE` v2 / 995 and `LOTTERY_ESSENCE` v3 / 1062 from `res_base\package\data.png`; `lottery_cfg.lua` and `shot_cfg.lua` from `Output\package\configs.png`. `Output` overrides `res_base`.
- Pack layout: magic `ef23ca4d`, u64le length, 4 bytes, zlib streams, 8-byte + zlib-name trailer, 284-byte footer. Tables are found by schema name (`\x00<len>FASHION_ESSENCE` …) and Lua files by their first line, not by entry names.
- Suite piece order and backgrounds come from the labels printed on the mini-program detail images and thumbnails, read by eye into `visual_labels_rev27.json` (no OCR).

## 3. How it was built
All scripts are standalone Python 3 (stdlib + `cryptography`, `Pillow`). The shared BCFG parser lives in `lib/yslzm_audit/catalog.py`. The older `catalog_ref` import still resolves to that parser.

Rev-27 run (YKA-SLOT-F5, inputs from YKA-SLOT-D3 `d1-rev27\` and `d2\`): `gen_release.py --issued-at 2026-10-19T06:00:00Z` → catalog 3 `content_sha256` `c9b721f8e9e59f50e255e83489957c17a10d6acb97cce08f92bcccfcac8f3ef6` (218 ordinary + 132 background), `YKAPoolCatalog.json` sha256 `3DF8658BA73B6EA6B123CBD7EFADD04110EFCAD2531ADDB35D0918E42798C358`, config v9, dictionary v6. Rerunning it on the rev-26 inputs reproduces every rev-26 pool row; only the descriptive `mapping_policy.lottery_count_basis` text differs.

## 4. Where it writes and what reads it
- `sign_release.py` writes `app/src/main/assets/yka/{YKAPoolCatalog,YKACompactCatalog,YKACompactRegistry,YKACompatibilityProfiles}.json`, `data/YKACompactCatalog<N>.json`, the config (`assets/yka/YKAConfigBuiltin.json`, `config/latest.json`) and the dictionary (`assets/yka/`, `config/`, `data/`, `app/src/test/resources/yka/` — `YKAC1Dictionary.json`).
- `tools/build_mp_dictionary.py` reads the signed dictionary and writes `sdk/miniprogram/dictionary.js`.
- `publish_gitee.py` writes `config/latest.json`, `config/YKAC1Dictionary.json`, `release/index.json`, `release/SHA256SUMS.txt` in the publish clone. The app downloads the two config files from `https://gitee.com/yuzeis/yka/raw/main/config/`.
- `data/YKACompactCatalog.json` stays catalog 1 (frozen S1–S5 vectors).
- **Optional `timehall_catalog` section (限时阁).** `--timehall <file>` puts the payload into the config root as `timehall_catalog`, adds `content_sha256.timehall_catalog` (same canonical SHA-256 rule as the four required sections) and lets the existing root signature cover it. The section is optional: a config without it verifies exactly as before. Without either option the generator keeps the section of the config it starts from, so once released it is carried into every later config until `--drop-timehall`. Clients accept it from Ver1.9-beta1 (10901) on. Older clients match the root keys exactly, reject the whole config and stay on their last valid one, so they also miss every later pool and profile update: publish the section only when they no longer matter. The app verifies the section and exposes it as `YkaConfigBundle.timehallCatalogJson()`; no screen reads it yet. The payload in this folder names its images as `assets/...` paths, which are not part of the repository. With it the config grows from 954,592 to about 1,390,000 bytes (limit `MAX_BUNDLE_BYTES`, 4 MiB).
- Test pins that read these outputs: `YkaConfigVerifierTest` (config version, `catalog_bundle_id`, `REAL_BUILTIN_NOW` ≥ `issued_at`), `YkaCompatibilityProfileTest` (`catalog_bundle_id`), `YkaCaptureAnalyzerTest` (`game_catalog.sha256`, `fashion_catalog_count`, pool catalog file sha256, the bundle id it swaps in), `YkaCatalogBundleTest` and `tests/test_c2_rebase_validation.py` (row counts, excluded keys, current catalog file), `YkaAutoCaptureProcessorBundleRaceTest` (new keys, newly mapped keys, clock), `sdk/miniprogram/yka-c2.js` `OUT_OF_SCOPE`.

## 5. What must be redone when the client build or mini-program changes
- **New wxapkg revision.** Rerun d1 with `--base-pools` = the previous release's `pools.json`. Stale when `[1]` lists a revision newer than `mini_program.package_revision`.
- **Game resource update.** Rerun d2. Stale when `res_base_version.xml` differs from `game_catalog.resource_version`. `gen_release.py` stops if a mapped suite's membership changed.
- **New suite pools.** Read the detail-image labels into `visual_labels_rev<N>.json`. Pools without a detail image map by exact suite or fashion name; `_overrides` only after the user confirms a mapping.
- **New catalog id.** Update the test pins in section 4. `YkaCompatibilityProfile.builtIn()` is unbound since Ver1.6 and needs no change. New catalogs include current background names, including newly resolved names in existing pool rows. Previously published catalogs remain in the dictionary.
- **Part spelling.** `PART_ALIASES` in `gen_release.py` maps image spellings to game spellings (斜挎 → 斜跨). Add an entry when a label's part differs only in spelling.
- **BCFG schema change.** If `find_index` fails or the fashion row parser rejects rows, re-derive `_parse_fashion` in `lib/yslzm_audit/catalog.py` (pinned to table v9).
- **Suite main item.** `main_fashion_id` uses the `2 * fashion_index` encoding; `gamecat.load` decodes it.
- **Pack layout change.** d2 reports `found=[]` and writes raw slices; derive the new layout from them.

## 6. What it deliberately does not do
- No OCR and no near-name matching. 暗鸦军令 stayed excluded until the mini-program renamed `cl31` to the exact game name 暗鸦巡令 (rev 27).
- A detail image may show fewer pieces than the game suite (`pp31`: 9 of 10, suite 35601); the row maps the pictured pieces and keeps all members as status fashions. This is accepted only when exactly one suite contains every label and its main item.
- Rows mapped earlier keep their mapping; only fields that changed in the newest revision (name, bjs, notz) and status metadata are refreshed. Older deliberate differences (`pp29` configured 10 vs bjs 9) stay.
- Backgrounds without an image stay `version_absent` (`bg131`, `bg132` in rev 27).
- Pools are never removed; d1 reports `removed` and gen stops.
- It does not bump the APK version, build an APK or publish to GitHub.
