from pathlib import Path
import sys,struct,zlib,hashlib,collections,json,re
sys.path.insert(0,'ro/content_update')
from d2_game_tables import GAME_ROOT,pack_dirs,zlib_header
def inflate(raw,pos):
    d=zlib.decompressobj()
    parts=[]
    while not d.eof:
        part=raw[pos:pos+8192]
        if not part:raise ValueError('missing end')
        parts.append(d.decompress(part))
        pos+=len(part)-len(d.unused_data)
    return b''.join(parts)+d.flush(),pos
def scan(raw):
    pos=16
    while pos<len(raw)-2:
        if zlib_header(raw[pos],raw[pos+1]):
            try:
                value,end=inflate(raw,pos)
                if value:
                    yield pos,end-pos,value
                    pos=end
                    continue
            except (ValueError,zlib.error):pass
        pos=raw.find(b'\x78',pos+1)
        if pos==-1:break
def inputs():
    for label,base in pack_dirs(GAME_ROOT):
        for name in ['lua','data','configs']:
            path=base/(name+'.png')
            raw=path.read_bytes()
            assert raw[:4]==bytes.fromhex('ef23ca4d') and int.from_bytes(raw[4:12],'little')==len(raw)
            count=int.from_bytes(raw[-8:-4],'little')
            yield label,name,raw,count

