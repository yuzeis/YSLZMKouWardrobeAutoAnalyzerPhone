"""Extract named BCFG columns. Uses the repo's compact integers, row-index sentinel and string readers."""
from pathlib import Path
import struct,sys,collections
sys.path.insert(0,'ro/content_update/lib')
from yslzm_audit.catalog import _parse_table
from yslzm_audit.catalog import _read_uint as uint,_read_text as text,_read_octets as octets
def read(name):
 f=Path('work/active/data')/(name.lower()+'.bcfg')
 raw=f.read_bytes()
 assert raw[:2]==b'cx'
 version,count,dl,sl=struct.unpack_from('>HIIH',raw,2)
 data=raw[20:20+dl]
 schema=raw[20+dl:20+dl+sl]
 i=0;types={}
 while i<len(schema):
  tag,end=uint(schema,i)
  if types and tag!=len(types)*256+160:break
  i=end
  title,i=text(schema,i)
  size,i=uint(schema,i)
  fields=[]
  for _ in range(size):
   k,i=uint(schema,i)
   fname,i=text(schema,i)
   fields.append((fname,k))
  types[tag]=(title,fields)
 data,index=_parse_table(raw,index_offset=i,expected=(version,count),table_name=types[0][0].encode())
 return version,types,data,index
def parse(name,stop=None,report=False):
 version,types,data,index=read(name)
 def val(k,x,i):
  if k&15==15:return octets(x,i)
  if k in (0x40,0x50,0x10):return uint(x,i)
  if k==0x90:return text(x,i)
  if k==0x80:return struct.unpack_from('>f',x,i)[0],i+4
  if k in types:
   obj={}
   for field,typ in types[k][1]:obj[field],i=val(typ,x,i)
   return obj,i
  raise ValueError(('type',hex(k)))
 intervals=[]
 for (id,start),(n,finish) in zip(index,index[1:]):
  x=data[start:finish]
  i=0;obj={}
  for column,k in types[0][1]:
   try:obj[column],i=val(k,x,i)
   except Exception as error:raise ValueError((name,id,column,hex(k),i,len(x),type(error).__name__)) from None
   if column==stop:break
  if stop is None and len(x)!=i:
   if report:intervals.append(len(x)-i)
   else:raise ValueError((name,id,'unread',len(x)-i))
  yield id,obj
 if report:print('residual',collections.Counter(intervals).most_common(5))

