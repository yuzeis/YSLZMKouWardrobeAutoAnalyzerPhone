from packlib import *
base=Path('work/active')
index={}
packs={}
for label,name,raw,n in inputs():
    rows=list(scan(raw))
    assert len(raw)-sum(rows[-1][:2])==284
    pname=label+'/'+name+'.png'
    packs[pname]=dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),indexed=n)
    names=set()
    for p,size,meta in rows[-n:]:
        assert len(meta)==280
        rel=meta[:260].split(b'\0',1)[0].decode('utf8').replace('\\','/')
        offset,usize,csize=struct.unpack_from('<QII',meta,260)
        assert not rel.startswith('/') and ':' not in rel and '..' not in rel.split('/')
        assert rel not in names
        names.add(rel)
        if usize==csize: payload=raw[offset:offset+csize]
        else:
            payload,end=inflate(raw,offset)
            assert end==offset+csize,(rel,offset,usize,csize,end)
        assert len(payload)==usize,(rel,usize,len(payload))
        key=name+'/'+rel
        if key in index:continue
        index[key]=[pname,offset,csize,usize]
        f=base/key
        f.parent.mkdir(parents=True,exist_ok=True)
        f.write_bytes(payload)
    print(pname,n,len(names))
Path('work/index.json').write_text(json.dumps(index,ensure_ascii=False),encoding='utf8')
Path('out/pack-versions.json').write_text(json.dumps(packs,indent=2),encoding='utf8')
print('active',collections.Counter(n.split('/')[0] for n in index))
