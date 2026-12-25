from items import *
from items import _indexed_table_blocks
from luaread import load
def reward_types():
 obj=load(base/'lua/common/ecnetdef.lua')
 state={};rows=[];flag=False
 def rk(x):return obj.k[x-256] if x>=256 else state.get(x)
 for ordinal,line,op,a,b,c,bx in obj.ins():
  if op=='LOADK':
   state[a]=obj.k[bx]
   if state[a]=='REWARDS_TYPE':flag=True
  elif flag and op=='SETTABLE' and a==3:
   name=rk(b);value=rk(c)
   assert type(value)==int and isinstance(name,str),(ordinal,line)
   rows.append(dict(id=value,symbol=name,line=line))
  elif flag and op=='SETTABLE' and a==1:break
 assert next(v['id'] for v in rows if v['symbol']=='REWARD_TIME_LIMIT_VIP_EXP')==613
 return rows
def save(name,rows):
 print(name,len(rows))
 (dest/(name+'.json')).write_text('[\n'+',\n'.join(json.dumps(r,ensure_ascii=False,separators=(',',':')) for r in rows)+'\n]\n',encoding='utf8')
def active(name):
 t=(base/'configs'/(name+'.lua')).read_text(encoding='utf-8-sig')
 return t,lua_code_mask(t)
def text_value(t,m,name):
 k=re.search(r'\b'+name+r'\s*=',m)
 return text_field(t[k.start():],name) if k else None
def events(stem):
 t,m=active(stem)
 for q in re.finditer(r'(?m)^\s*('+stem+r':addConfig\()',m):
  ip=q.start(1)
  i=m.index('{',q.end());j=matching_brace(m,i)
  args=re.search(r'addConfig\(\s*["\'](\d+)["\']\s*,\s*["\']([^"\']+)["\']',t[ip:i])
  assert args,(stem,ip)
  yield int(args[1]),args[2],t.count('\n',0,ip)+1,t.count('\n',0,i)+1,t[i:j+1],m[i:j+1]
def decimal_field(m,key):
 q=re.search(r'\b'+key+r'\s*=\s*(-?\d+(?:\.\d+)?)\s*[,}]',m)
 if q:return float(q[1]) if '.' in q[1] else int(q[1])
def extra(rows):
 limits=dict(parse('cmn_uselimit_config'))
 used=set()
 def limit_data(k):
  if not k:return None
  used.add(k)
  if k not in limits:return dict(id=k,missing=True)
  obj=limits[k]
  return dict(id=k,limit_type=obj['type'],max_count=obj['max_count'],modifier_id=obj['max_count_modifier_vipseq_id'])
 for nm in ['shop_cfg','shop_discount_package','player_return']:
  t,m=active(nm)
  stack=[]
  for q in re.finditer(r'[{}]|\bcmn_uselimit_to_buy\s*=',m):
   if q[0]=='{':stack.append(q.start());continue
   if q[0]=='}':stack.pop();continue
   i=stack[-1];j=matching_brace(m,i)
   sub=m[i:j+1];raw=t[i:j+1]
   key=n_field(sub,'cmn_uselimit_to_buy')
   gift=n_field(sub,'gift_id');name=text_value(raw,sub,'name')
   line=t.count('\n',0,i)+1
   row=dict(id=gift if gift else key,id_kind='gift_id' if gift else 'cmn_uselimit_to_buy',type='直购礼包',source=nm+'.lua',source_line=line,period=dict(activity_id=n_field(sub,'activity_id')),price_raw=decimal_field(sub,'current_price'),original_price_raw=decimal_field(sub,'original_price'),buy_template=n_field(sub,'charge_tmp'),limit=limit_data(key),cmn_uselimit_to_buy=key)
   if not name:
    assert re.search(r'one_button_gift\s*=\s*$',m[i-64:i])
    name=text_value(t[stack[-2]:i],m[stack[-2]:i],'name')
    row.update(type='一键礼包',name_source='parent',parent_gift_id=n_field(m[stack[-2]:i],'gift_id'))
   if nm=='shop_discount_package':
    x=stack[-2];y=matching_brace(m,x)
    body=m[x:y+1];orig=t[x:y+1]
    row['period'].update(start=text_value(orig,body,'begin_time'),end=text_value(orig,body,'end_time'))
    row['discount_choices']=[dict(repu_value=int(u),buy_template=int(v)) for u,v in re.findall(r'\brepu_value\s*=\s*(\d+)\s*,\s*charge_tmp\s*=\s*(\d+)',body)]
    row['repu_index']=n_field(body,'repu_index')
   row.update(name=name)
   rows.append(row)
 t,m=active('vip_cfg')
 i=m.index('{',m.index('vip_cfgs.vip_recharge'));j=matching_brace(m,i)
 for k,(a,b) in _indexed_table_blocks(m,i,j).items():
  sub=m[a:b]
  rows.append(dict(id=k,tier=k,name=text_value(t[a:b],sub,'vip_name'),type='VIP等级',source='vip_cfg.lua',source_line=t.count('\n',0,a)+1,period=None,vip_exe=n_field(sub,'vip_exe'),reward_id=n_field(sub,'reward_id'),buy_template=n_field(sub,'charge_tmp'),price_raw=decimal_field(sub,'recharge_money'),original_price_raw=decimal_field(sub,'recharge_original_money'),limit=limit_data(n_field(sub,'cmn_uselimit_to_buy'))))
 print('limits',len(used),'missing',len(used-set(limits)))
 t,m=active('pay_product_cfg')
 i=m.index('{',m.index('local pay_product_cfg'));j=matching_brace(m,i)
 pair_list=[dict(reward_type=int(q[1]),buy_template=int(q[2]),line=t.count('\n',0,i+q.start())+1) for q in re.finditer(r'\[(\d+)\]\s*=\s*(\d+)',m[i:j])]
 save('pay_product_links',pair_list)
 t,m=active('autoreward')
 for section,kind in [('season_card','潮流密码'),('season_card_replica','时光回音')]:
  i=m.index('{',m.index('local '+section+' ='));j=matching_brace(m,i)
  for k,(a,b) in _indexed_table_blocks(m,i,j).items():
   sub=m[a:b];raw=t[a:b]
   free,paid=({1:(71,73),2:(442,443)}[k] if section=='season_card' else (n_field(sub,'free_card_reward_type'),n_field(sub,'paid_card_reward_type')))
   rows.append(dict(id=k,id_kind='config_slot',name=text_value(raw,sub,'card_name'),preview_name=text_value(raw,sub,'name'),type=kind,source='autoreward.lua',source_line=t.count('\n',0,a)+1,period=dict(label=text_value(raw,sub,'end_date')),repu_id=n_field(sub,'repu_id'),free_reward_type=free,reward_type=paid,buy_template=n_field(sub,'buy_card_tmp')))
 buy=n_field(m,'first_recharge_tid')
 i=m.index('{',m.index('local topup_firsttime'));j=matching_brace(m,i)
 for k,(a,b) in _indexed_table_blocks(m,i,j).items():
  sub=m[a:b]
  rows.append(dict(id=k,type='首充',name=text_value(t[m.index('local first_recharge_preview'):],m[m.index('local first_recharge_preview'):],'name'),name_source='first_recharge_preview.name',source='autoreward.lua',source_line=t.count('\n',0,a)+1,period=dict(activity_id=n_field(sub,'activity_id')),minimum_raw=n_field(sub,'charge_num'),reward_type=k,buy_template=buy))
 for key,rt in [('month_card',4),('big_month_card',375)]:
  i=m.index('{',m.index('local '+key+' ='));j=matching_brace(m,i)
  sub=m[i:j+1];orig=t[i:j+1]
  tpl=n_field(sub,'recharge_id')
  rows.append(dict(id=tpl,type='月卡',name=text_value(orig,sub,'reward_state'),name_source='reward_state',source='autoreward.lua',source_line=t.count('\n',0,i)+1,period=dict(activity_id=n_field(sub,'activity_id')),price_yuan=int(text_value(orig,sub,'money')),reward_type=rt,buy_template=tpl))

def make():
 types=reward_types()
 save('auto_reward_types',types)
 t,m=active('recharge_cfg')
 links=[];by_tid=defaultdict(set);by_template=defaultdict(set)
 for q in re.finditer(r'recharge_cfg:AddRechargeTidCfg\(\s*(\d+)\s*\)',m):
  template=int(q[1]);i=m.index('{',q.end());j=matching_brace(m,i)
  for v in re.finditer(r'\{([^{}]+)\}',m[i:j+1]):
   tid=n_field(v[1],'tid');reward=n_field(v[1],'reward_type')
   if tid is None:continue
   key=(template,tid,reward)
   by_tid[tid].add(key);by_template[template].add(key)
   links.append(dict(template_id=template,tid=tid,reward_type=reward,line=t.count('\n',0,i+v.start())+1))
 save('store_links',links)
 active_products=dict(parse('recharge_config'));services=dict(parse('recharge_service_config'))
 rows=[]
 for k,v in active_products.items():
  rows.append(dict(id=k,type='充值商品',name=v['name'],source='recharge_config.bcfg',period={'activity_id':v['limit_activity_id'] or None,'time_limit_activity_id':v['time_limit_activity_id'] or None,'month_card_days':v['month_card_expiration_days'] or None},price_raw=v['price'],display_price_raw=[v['price_show01'],v['price_show02']],vip_exp=v['add_vip_exp'],service_id=v['tss_recharge_service_id'] or None,double_first=v['is_double_recharge_first_time'],product_templates=sorted(set(v[0] for v in by_tid[k])),reward_types=sorted(set(v[2] for v in by_tid[k] if v[2] is not None))))
 for k,v in services.items():
  rows.append(dict(id=k,type='充值服务',name=v['name'],source='recharge_service_config.bcfg',period={'duration_days':v['duration_days']},service_type=v['type']))
 for stem,kind in [('timelimit_recharge','限时累充'),('fest_recharge','节日充值'),('wel_pass2','通行证')]:
  for id,name,line,brace_line,t,m in events(stem):
   period=dict(activity_id=n_field(m,'activityId'),actual_activity_id=n_field(m,'actual_activity_id') or n_field(m,'true_activityId'),start=text_value(t,m,'start_time'),end=text_value(t,m,'end_time'),label=text_value(t,m,'activity_duration'))
   common=dict(type=kind,name=name,source=stem+'.lua',source_line=line,period=period)
   if stem=='timelimit_recharge':
    i=m.index('{',m.index('rewards'));j=matching_brace(m,i)
    tiers=_indexed_table_blocks(m,i,j)
    assert len(tiers)>0
    for level,(x,y) in tiers.items():
     reward=n_field(m[x:y],'reward_id');threshold=n_field(m[x:y],'vip_exp')
     assert reward and threshold is not None
     rows.append(dict(id=reward,tier=level,vip_exp=threshold,config_id=id,reward_type=613,tier_line=brace_line+t.count('\n',0,x),**common))
   elif stem=='fest_recharge':
    rows.append(dict(id=id,achievement_id=n_field(m,'achievement_id'),**common))
   else:
    rows.append(dict(id=id,buy_template=n_field(m,'buy_card_tmp'),free_reward_type=n_field(m,'free_reward_type'),reward_type=n_field(m,'recharge_reward_type'),**common))
 t,m=active('timelimit_giftpackage')
 i=m.index('{',m.index('local timelimit_giftpackage'));j=matching_brace(m,i)
 for rt,(a,b) in _indexed_table_blocks(m,i,j).items():
  sub=m[a:b]
  rows.append(dict(id=rt,type='限时礼包',name=text_value(t[a:b],sub,'name'),source='timelimit_giftpackage.lua',source_line=t.count('\n',0,a)+1,period={'activity_id':n_field(sub,'activity_id'),'pool_activity_id':n_field(sub,'pool_activity_id')},ahead_sec=n_field(sub,'ahead_sec'),price_raw=decimal_field(sub,'current_price'),original_price_raw=decimal_field(sub,'original_price'),reward_type=rt,buy_template=n_field(sub,'charge_tmp'),reward_id=n_field(sub,'reward_id')))
 extra(rows)
 assert all(r['name'] for r in rows)
 save('recharge',rows)
 print(Counter(v['type'] for v in rows))
 print('data coverage',len(set(l['tid'] for l in links)-set(active_products)),len(set(l['template_id'] for l in links)),len(set(l['tid'] for l in links)))
 sources={k:loc(k) for k in ['data/recharge_config.bcfg','data/recharge_service_config.bcfg','configs/recharge_cfg.lua','configs/timelimit_recharge.lua','configs/fest_recharge.lua','configs/wel_pass2.lua','configs/timelimit_giftpackage.lua','lua/common/ecnetdef.lua','configs/autoreward.lua','configs/pay_product_cfg.lua','configs/shop_cfg.lua','configs/shop_discount_package.lua','configs/player_return.lua','configs/vip_cfg.lua','data/cmn_uselimit_config.bcfg']}
 (dest/'recharge_index.json').write_text(json.dumps(dict(counts=Counter(r['type'] for r in rows),source=sources),ensure_ascii=False,indent=2),encoding='utf8')
if __name__=='__main__':make()
