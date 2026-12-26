"""Make public name tables from the effective Windows packs, never from device state."""
import re,json,sys,bisect
from pathlib import Path
from collections import Counter,defaultdict
sys.path[:0]=['work','ro/content_update/lib']
from bcfg import read,parse
from tools.build_release_catalog_v3 import lua_code_mask,matching_brace,_indexed_table_blocks,parse_shot_cfg,parse_shot_unlock_names
base=Path('work/active')
dest=Path('out/tables')
index=json.loads(Path('work/index.json').read_bytes())
manifest={}
def table(key,rows,source):
 assert rows and len({row['id'] for row in rows})==len(rows)
 assert all(isinstance(r['name'],str) and r['name'] for r in rows)
 rows.sort(key=lambda r:r['id'])
 (dest/(key+'.json')).write_text('[\n'+',\n'.join(json.dumps(r,ensure_ascii=False,separators=(',',':')) for r in rows)+'\n]\n',encoding='utf8')
 manifest[key]=dict(rows=len(rows),distinct_names=len(set(r['name'] for r in rows)),source=source)
 print(key,len(rows),manifest[key]['distinct_names'])
def loc(name):
 p,o,c,u=index[name]
 return dict(path=p+'/'+name.split('/',1)[1],offset=o,compressed_bytes=c,bytes=u)
def text_field(chunk,name):
 m=re.search(r'\b'+name+r'''\s*=\s*["'](.*?)["']''',chunk)
 return m[1] if m else None
def n_field(chunk,name):
 m=re.search(r'\b'+name+r'\s*=\s*(-?\d+)',chunk)
 return int(m[1]) if m else None
def write_items():
 locks=dict(parse('shot_src_unlock_config','relate_unlock_id'))
 assert parse_shot_unlock_names(base/'data/shot_src_unlock_config.bcfg')=={k:v['name'] for k,v in locks.items() if v['name']}
 path=base/'configs/shot_cfg.lua'
 txt=path.read_text(encoding='utf-8-sig')
 mask=lua_code_mask(txt)
 nl=[i for i,c in enumerate(mask) if c=='\n']
 lines=lambda x:bisect.bisect_left(nl,x)+1
 start=mask.index('{',mask.index('shot_cfg.relevance_unlock'))
 end=matching_brace(mask,start)
 refs={int(a):int(b) for a,b in re.findall(r'\[(\d+)\]\s*=\s*(\d+)',mask[start:end])}
 scene_to_cfg,cfg_to_lock=parse_shot_cfg(path)
 scenes=defaultdict(list)
 for scene,cfg in scene_to_cfg.items():
  if cfg in cfg_to_lock:scenes[cfg_to_lock[cfg]].append(scene)
 details={}
 for en,cn,panel,section in [('poses','动作',1,'Motion'),('scenes','场景',2,'Scene'),('photo_frames','相框',8,'Frame'),('cute_shots','萌拍',4,'Cutie'),('effects','特效',5,'Effect')]:
  i=mask.index('{',mask.index('shot_cfg.'+section+' ='));j=matching_brace(mask,i)
  places=defaultdict(list)
  for q in re.finditer(r'\block_id\s*=\s*(\d+)',mask[i:j]):places[int(q[1])].append(lines(i+q.start()))
  rows=[]
  for k,v in locks.items():
   if v['panel_type']!=panel:continue
   row=dict(id=k,name=v['name'],type=cn,lock_id=k,panel_type=panel,shot_cfg_lines=places.get(k,[]))
   if k in refs:row['alternate_lock_id']=refs[k]
   if en=='scenes' and k in scenes:row['scene_ids']=sorted(scenes[k])
   rows.append(row)
  missing=[{'lock_id':k,'cfg_lines':ls} for k,ls in places.items() if k not in locks]
  assert all(locks[k]['panel_type']==panel for k in places if k in locks)
  table(en,rows,[loc('data/shot_src_unlock_config.bcfg'),loc('configs/shot_cfg.lua')])
  details[en]=dict(panel_type=panel,section=section,section_line_range=[lines(i),lines(j)],direct_cfg_ids=len(places),in_table=len(set(places)&set(locks)),catalog_rows_not_listed=sum(not r['shot_cfg_lines'] for r in rows),cfg_only_no_authoritative_name=missing)
 (dest/'shot_links.json').write_text(json.dumps(dict(panel_counts=dict(Counter(v['panel_type'] for v in locks.values())),alternate_lock_id=refs,sections=details),ensure_ascii=False,indent=2),encoding='utf8')
 for key,kind,name,extras in [
  ('avatars','头像','idphoto_config',['id_func','is_hide','tag_type']),
  ('avatar_frames','头像框','idphoto_frame_config',['id_func','is_hide','tag_type']),
  ('furniture','家具','home_furniture_config',['func_class','room_class','unlock_item_id','shopsell_item_id','sellshop_item_id','switch_id','hide_in_list'])]:
  rows=[dict(id=k,name=v['name'],type=kind,lock_id=None,**{q:v[q] for q in extras}) for k,v in parse(name)]
  table(key,rows,[loc('data/'+name+'.bcfg')])
 t=(base/'configs/chat_decorate.lua').read_text(encoding='utf-8-sig')
 m=lua_code_mask(t);i=m.index('{',m.index('chat_decorate.bubble_cfg'));j=matching_brace(m,i)
 rows=[]
 for k,(a,b) in _indexed_table_blocks(m,i,j).items():
  block=t[a:b];code=m[a:b]
  name_pos=re.search(r'\bname\s*=',code)
  assert name_pos
  nm=text_field(block[name_pos.start():],'name')
  rows.append(dict(id=k,type='气泡',name=nm,lock_id=None,source_line=t.count('\n',0,a)+1,unlock_tool_id=n_field(code,'unlock_tool_id')))
 table('chat_bubbles',rows,[loc('configs/chat_decorate.lua')])
 (dest/'items_index.json').write_text(json.dumps(manifest,indent=2),encoding='utf8')
if __name__=='__main__':write_items()
