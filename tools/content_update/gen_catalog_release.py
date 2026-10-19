"""Build Ver1.5-beta1 content: 348-row source pool table, C2 catalog 2, registry, profiles,
unsigned config v7 and unsigned dictionary v5 (catalogs 1 and 2, active 2)."""
import argparse, copy, hashlib, json, math, pickle, sys
from pathlib import Path
from PIL import Image
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / 'lib'))
sys.path.insert(0, str(HERE))
from tools.build_release_catalog_v3 import parse_lottery_cfg, parse_shot_cfg, parse_shot_unlock_names

_ap = argparse.ArgumentParser(description='Build the source pool table, next C2 catalog, unsigned config and dictionary')
_ap.add_argument('--tree', required=True, help='YkaPhone tree holding the previous signed pair')
_ap.add_argument('--d1', required=True, help='d1_miniprogram_diff.py --out directory')
_ap.add_argument('--d2-game', required=True, help='d2_game_tables.py --out directory + /game')
_ap.add_argument('--labels', required=True, help='visual_labels.json (piece labels read from detail images)')
_ap.add_argument('--out', required=True)
_ARGS = _ap.parse_args()
YKA = Path(_ARGS.tree)
A = YKA / 'app/src/main/assets/yka'
D1 = Path(_ARGS.d1)
G = Path(_ARGS.d2_game)
OUT = Path(_ARGS.out)
ISSUED_AT = '2026-09-30T08:00:00Z'
STAMP = '20260930T080000Z'
CONFIG_VERSION, DICTIONARY_VERSION, CATALOG_ID = 7, 5, 2
SCALE, DEFAULT_WIDTH = 1_000_000, 261
SUITE_IDS = {'wxz31': 35219, 'wxf31': 35218, 'lx30': 34707, 'pp30': 34708, 'mh11': 35221}
FRONT = ['wxz31', 'wxf31', 'lx30', 'pp30']      # even block at index 0, pairs share lottery pools
TAIL = ['mh11', 'cl31']                           # mh11 pairs with the old odd singleton; cl31 excluded
EXCLUDED_REASON = '无同名游戏数据，无法判定拥有状态'


def compact(v): return json.dumps(v, ensure_ascii=False, separators=(',', ':')).encode()
def canonical(v): return json.dumps(v, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode()
def catalog_hash(c):
    v = copy.deepcopy(c); v['content_sha256'] = ''
    return hashlib.sha256(compact(v)).hexdigest()
def round_half_up(n, d): return (n + d // 2) // d


def grid_centers(n):
    rows, out, left = math.ceil(n / 4), [], n
    for r in range(rows):
        c = min(4, left)
        xs = (0.125, 0.375, 0.625, 0.875) if c == 4 else tuple(0.5 - (c - 1) * 0.125 + i * 0.25 for i in range(c))
        y = (r + 0.42) / rows
        out.extend([[round(x, 6), round(y, 6)] for x in xs]); left -= c
    return out


def compact_entry(pool):
    g = pool['image_geometry']
    centers = g['slot_centers'] if pool.get('piece_mapping_confidence') == 'verified_complete' else []
    ints = [[int(round(a * SCALE)), int(round(b * SCALE))] for a, b in centers]
    sw, sh = int(g.get('source_width') or 0), int(g.get('source_height') or 0)
    marker = sw // 20
    slots = [[round_half_up(2 * cx * DEFAULT_WIDTH - marker * SCALE, 2 * SCALE),
              round_half_up(2 * cy * sh * DEFAULT_WIDTH - marker * SCALE * sw, 2 * SCALE * sw)] for cx, cy in ints]
    return {'key': pool['key'], 'name': pool.get('name') or '', 'n': len(ints), 'slots': slots,
            'source': [sw, sh], 'center_integer_pairs': ints}


def status_row(e):
    return {'fashion_id': int(e['fashion_index']), 'color_plate_count': int(e.get('color_plate_count') or 0),
            'fashion_evolution_item_id': int(e.get('fashion_evolution_item_id') or 0)}


def main():
    import gamecat
    entries, suites, meta = gamecat.load((G / 'output/fashion_essence.bcfg').read_bytes() if (G / 'output/fashion_essence.bcfg').is_file() else (G / 'res_base/fashion_essence.bcfg').read_bytes(),
                                         (G / 'res_base/fashion_suite_essence.bcfg').read_bytes())
    labels = json.load(open(_ARGS.labels, encoding='utf-8'))
    lottery = parse_lottery_cfg(G / 'res_base/lottery_cfg.lua')
    scene_to_cfg, cfg_to_lock = parse_shot_cfg(G / 'res_base/shot_cfg.lua')
    lock_names = parse_shot_unlock_names(G / 'res_base/shot_src_unlock_config.bcfg')
    rev26 = json.load(open(D1 / 'mp/rev26/pools.json', encoding='utf-8'))
    raw = {r['key']: r for r in rev26}
    base = json.load(open(A / 'YKAPoolCatalog.json', encoding='utf-8'))
    cat1 = json.load(open(YKA / 'data/YKACompactCatalog.json', encoding='utf-8'))
    assert cat1['catalog_id'] == 1 and cat1['content_sha256'] == catalog_hash(cat1)
    config = json.load(open(A / 'YKAConfigBuiltin.json', encoding='utf-8'))
    dictionary = json.load(open(A / 'YKAC1Dictionary.json', encoding='utf-8'))
    old = {p['key']: p for p in base['pools']}
    old_ord = [p['key'] for p in base['pools'] if p.get('pool_type') != 'background']
    old_bg = [p['key'] for p in base['pools'] if p.get('pool_type') == 'background']
    new_keys = [k for k in raw if k not in old]
    assert sorted(new_keys) == sorted(FRONT + TAIL + [f'bg{i}' for i in range(127, 133)]), new_keys

    rows = {}
    for key in FRONT + ['mh11']:
        r, suite = raw[key], suites[SUITE_IDS[key]]
        members = [it['fashion_index'] for it in suite['items']]
        by_name = {entries[f]['name']: f for f in members}
        visual = [by_name[n] for n, _ in labels[key]]
        assert sorted(visual) == sorted(members) and len(set(visual)) == len(visual), key
        for (n, part), f in zip(labels[key], visual):
            assert entries[f]['part'] == part, (key, n, part, entries[f]['part'])
        assert int(suite['main_fashion_id']) in members, (key, 'main item is not a suite member')
        lids = [pid for pid, s in lottery.items() if suite['suite_id'] in s]
        assert len(lids) == 1, (key, lids)
        with Image.open(D1 / f'mp/images/{key}__{key}kc.webp') as im:
            w, h = im.size
        names = [entries[f]['name'] for f in visual]
        rows[key] = {
            'key': key, 'name': r['name'], 'att_type': r['attType'], 'piece_count': len(visual),
            'configured_piece_count': r['bjs'], 'notz': bool(r['notz']),
            'main_fashion_ids': [int(suite['main_fashion_id'])], 'main_requirement': 'any',
            'mapping_confidence': 'verified',
            'mapping_evidence': {'basis': 'fashion_suite_main_item', 'suite_id': suite['suite_id'],
                                 'suite_name': suite['suite_name'],
                                 'suite_resolution': 'mini_program_detail_labels_equal_game_suite'},
            'piece_fashion_ids': visual, 'piece_mapping_confidence': 'verified_complete',
            'piece_mapping_evidence': {'basis': 'mini_program_detail_labels_and_game_suite_membership',
                                       'fashion_names': names, 'mapped_count': len(visual),
                                       'expected_count': len(visual), 'suite_id': suite['suite_id'],
                                       'suite_name': suite['suite_name'],
                                       'suite_resolution': 'current_game_catalog_and_pool_image'},
            'piece_marks': [{'slot_index': i, 'fashion_ids': [f], 'fashion_name': entries[f]['name'],
                             'part': entries[f]['part'], 'ocr_text': entries[f]['name'],
                             'part_ocr_text': entries[f]['part'], 'score': 1.0, 'margin': 1.0,
                             'basis': 'mini_program_detail_label_and_game_suite_membership'}
                            for i, f in enumerate(visual)],
            'image_geometry': {'source_width': w, 'source_height': h, 'source': 'cached_pool_image',
                               'slot_centers': grid_centers(len(visual))},
            'suite_id': suite['suite_id'], 'suite_name': suite['suite_name'], 'suite_fashion_ids': members,
            'status_fashions': [status_row(entries[f]) for f in members], 'suite_piece_count': len(members),
            'suite_mapping_confidence': 'verified',
            'suite_mapping_evidence': {'basis': 'mini_program_detail_labels_equal_game_suite',
                                       'slot_order': 'verified_pool_image_order'},
            'lottery_pool_id': lids[0]}
    # cl31: exact fashion or suite name required (xmcl5 precedent); none exists
    r = raw['cl31']
    exact_f = [f for f, e in entries.items() if e['name'] == r['name']]
    exact_s = [s for s, v in suites.items() if v['suite_name'] == r['name']]
    assert not exact_f and not exact_s
    rows['cl31'] = copy.deepcopy(old['xmcl5'])
    rows['cl31'].update({'key': 'cl31', 'name': r['name'], 'att_type': r['attType'], 'notz': bool(r['notz']),
                         'configured_piece_count': r['bjs'],
                         'mapping_evidence': {'basis': 'no_exact_current_game_fashion_or_suite', 'match_count': 0},
                         'c2_excluded_reason': EXCLUDED_REASON})
    # backgrounds
    bg_names = labels['_backgrounds']
    for i in range(127, 133):
        key = f'bg{i}'
        img = 'https://kcjl-1413803122.cos.ap-guangzhou.myqcloud.com/static' + raw[key]['imgUrl']
        name = bg_names[key]
        if name is None:
            rows[key] = {'key': key, 'name': None, 'att_type': 'attbg', 'pool_type': 'background', 'img_url': img,
                         'scene_ids': [], 'shot_src_ids': [], 'mapping_confidence': 'version_absent',
                         'unavailable_in_installed_version': True}
            continue
        locks = [lid for lid, n in lock_names.items() if n == name]
        assert len(locks) == 1, (key, locks)
        scenes = sorted(s for s, c in scene_to_cfg.items() if cfg_to_lock.get(c) == locks[0])
        assert scenes, (key, 'no scene for lock', locks)
        rows[key] = {'key': key, 'name': name, 'att_type': 'attbg', 'pool_type': 'background', 'img_url': img,
                     'scene_ids': scenes, 'shot_src_ids': locks, 'mapping_confidence': 'verified',
                     'mapping_evidence': {'basis': 'mini_program_image_label_exact_lock_name', 'ocr_texts': [name],
                                          'score': 1.0, 'margin': 1.0, 'source_lock_ids': locks},
                     'unavailable_in_installed_version': False}
    used = [s for p in base['pools'] if p.get('pool_type') == 'background' for s in (p.get('scene_ids') or [])]
    for i in (127, 128, 129):
        assert not set(rows[f'bg{i}']['scene_ids']) & set(used), f'bg{i} scene reused'

    # ---- source pool table ----
    ordinary_order = FRONT + old_ord + TAIL
    bg_order = old_bg + [f'bg{i}' for i in range(127, 133)]
    pools = [copy.deepcopy(rows.get(k) or old[k]) for k in ordinary_order + bg_order]
    pc = copy.deepcopy(base)
    pc['mini_program'].update({'embedded_app_version': '1.1.7', 'package_revision': 26})
    suite_items = sum(1 for s in suites.values() for _ in s['items'])
    pc['game_catalog'] = {'channel': 504, 'branch_revision': 88758, 'resource_version': 349970,
                          'sha256': hashlib.sha256((G / 'output/fashion_essence.bcfg').read_bytes()).hexdigest().upper(),
                          'fashion_table_version': meta['fashion_table_version'],
                          'fashion_catalog_count': meta['fashion_catalog_count'],
                          'suite_table_version': meta['suite_table_version'],
                          'suite_catalog_count': meta['suite_catalog_count'],
                          'suite_item_count': suite_items, 'suite_relation_count': suite_items,
                          'unmatched_suite_item_count': 0}
    lottery_mapped = sum(1 for p in pools if p.get('pool_type') != 'background' and p.get('lottery_pool_id') is not None)
    pc['mapping_policy']['lottery_count_basis'] = (
        f'{lottery_mapped} current mappings, including new suites 35218/35219 in pool 86, '
        f'34707/34708 in pool 84 and 35221 in pool 85')
    pc['mapping_policy']['background_scene_id'] = (
        pc['mapping_policy'].get('background_scene_id', '') +
        '; bg127-bg129 use the exact label printed on the mini-program thumbnail')
    pc['pool_count'] = len(pools)
    conf = {}
    for p in pools:
        if p.get('pool_type') != 'background':
            conf[p['mapping_confidence']] = conf.get(p['mapping_confidence'], 0) + 1
    pc['confidence_counts'] = conf
    bgp = [p for p in pools if p.get('pool_type') == 'background']
    pc['pool_counts'] = {'ordinary': len(ordinary_order), 'background': len(bg_order), 'total': len(pools),
                         'lottery_mapped': lottery_mapped,
                         'background_mapped': sum(1 for p in bgp if not p.get('unavailable_in_installed_version')),
                         'background_version_absent': sum(1 for p in bgp if p.get('unavailable_in_installed_version'))}
    pc['pools'] = pools
    s = pc['sources']
    s['base_pool_catalog'] = {'file': 'YKAPoolCatalog.json', 'pool_count': 336}
    s['app_service'] = {'file': 'wxapkg-r26/app-service.js', 'package_revision': 26, 'pool_count': len(pools),
                        'background_count': len(bg_order)}
    s['game_data_package'] = {'file': 'data.png', 'branch_revision': 88758, 'resource_version': 349970,
                              'extraction': 'zlib stream content signature (Output overrides res_base)',
                              'fashion_table_version': meta['fashion_table_version'],
                              'fashion_record_count': meta['fashion_catalog_count'],
                              'suite_table_version': meta['suite_table_version'],
                              'suite_record_count': meta['suite_catalog_count']}
    s['game_config_package'] = {'file': 'configs.png', 'branch_revision': 88758, 'resource_version': 349970}
    s['lottery_cfg'] = {'file': 'lottery_cfg.lua', 'active_pool_count': len(lottery)}
    s['shot_cfg'] = {'file': 'shot_cfg.lua', 'scene_id_count': len(scene_to_cfg), 'free_scene_cfg_count': len(cfg_to_lock)}
    s['shot_src_unlock_config'] = {'file': 'shot_src_unlock_config.bcfg', 'named_lock_count': len(lock_names)}

    # ---- compact catalog 2 ----
    c1 = {e['key']: e for e in cat1['ordinary']}
    c1bg = {e['key']: e for e in cat1['background']}
    cat2 = copy.deepcopy(cat1)
    cat2['catalog_id'] = CATALOG_ID
    cat2['ordinary'] = [copy.deepcopy(c1[k]) if k in c1 else compact_entry(rows[k])
                        for k in ordinary_order if not (rows.get(k) or old[k]).get('c2_excluded_reason')]
    cat2['background'] = [copy.deepcopy(c1bg[k]) if k in c1bg else {'key': k, 'name': rows[k]['name']}
                          for k in bg_order]
    assert [e['key'] for e in cat2['ordinary']] == FRONT + [e['key'] for e in cat1['ordinary']] + ['mh11']
    assert max(e['n'] for e in cat2['ordinary']) <= cat2['params']['max_n']
    cat2['content_sha256'] = ''
    cat2['content_sha256'] = catalog_hash(cat2)
    registry = {'schema_version': 2, 'catalogs': {'1': cat1['content_sha256'], '2': cat2['content_sha256']}}
    profiles = copy.deepcopy(config['compatibility_profiles'])
    for p in profiles['profiles']:
        p['catalog_bundle_id'] = '%08d' % CATALOG_ID

    # ---- config v7 (unsigned) ----
    cfg = copy.deepcopy(config)
    cfg.pop('signature')
    cfg['config_version'] = CONFIG_VERSION
    cfg['config_id'] = f'{STAMP}-v{CONFIG_VERSION:08d}'
    cfg['issued_at'] = ISSUED_AT
    cfg['compatibility_profiles'] = profiles
    cfg['compact_catalog'] = cat2
    cfg['compact_registry'] = registry
    cfg['pool_catalog'] = pc
    cfg['content_sha256'] = {k: hashlib.sha256(canonical(cfg[k])).hexdigest().upper()
                             for k in ('compatibility_profiles', 'compact_catalog', 'compact_registry', 'pool_catalog')}
    assert cfg['schema_version'] == 1

    # ---- dictionary v5 (unsigned) ----
    dic = copy.deepcopy(dictionary)
    dic.pop('signature')
    dic['dictionary_version'] = DICTIONARY_VERSION
    dic['dictionary_id'] = f'{STAMP}-v{DICTIONARY_VERSION + 1:08d}'
    dic['issued_at'] = ISSUED_AT
    dic['payload']['active_catalog_id'] = CATALOG_ID
    assert [c['catalog_id'] for c in dic['payload']['catalogs']] == [1]
    assert dic['payload']['catalogs'][0] == cat1
    dic['payload']['catalogs'] = [cat1, cat2]
    dic['payload_sha256'] = hashlib.sha256(canonical(dic['payload'])).hexdigest().upper()
    assert dic['schema_version'] == 2

    OUT.mkdir(parents=True, exist_ok=True)
    for name, value in (('YKAPoolCatalog.json', pc), ('YKACompactCatalog2.json', cat2),
                        ('YKACompactRegistry.json', registry), ('YKACompatibilityProfiles.json', profiles),
                        ('config.unsigned.json', cfg), ('dictionary.unsigned.json', dic)):
        (OUT / name).write_bytes(compact(value))
    summary = {'pools': len(pools), 'ordinary': len(ordinary_order), 'background': len(bg_order),
               'catalog2': [len(cat2['ordinary']), len(cat2['background'])], 'cat2_sha': cat2['content_sha256'],
               'confidence': conf, 'pool_counts': pc['pool_counts'],
               'new': {k: {kk: rows[k].get(kk) for kk in ('suite_id', 'lottery_pool_id', 'piece_count', 'scene_ids', 'shot_src_ids', 'mapping_confidence')} for k in new_keys}}
    print(json.dumps(summary, ensure_ascii=False, indent=1))


if __name__ == '__main__':
    main()
