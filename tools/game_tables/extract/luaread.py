"""Read-only Lua 5.1 chunk inspection for the 32-bit size_t Windows resource build."""
from pathlib import Path
from dataclasses import dataclass
import sys,struct,re
OPS='MOVE LOADK LOADBOOL LOADNIL GETUPVAL GETGLOBAL GETTABLE SETGLOBAL SETUPVAL SETTABLE NEWTABLE SELF ADD SUB MUL DIV MOD POW UNM NOT LEN CONCAT JMP EQ LT LE TEST TESTSET CALL TAILCALL RETURN FORLOOP FORPREP TFORLOOP SETLIST CLOSE CLOSURE VARARG'.split()
class Reader:
 def __init__(self,b):self.b=b;self.i=0
 def get(self,n):
  i=self.i;self.i+=n
  if self.i>len(self.b):raise ValueError('truncated chunk')
  return self.b[i:self.i]
 def int(self):return int.from_bytes(self.get(4),'little')
 def string(self):
  n=self.int()
  return self.get(n)[:-1].decode('utf8','replace') if n else ''
 def vector(self):
  n=self.int();return struct.unpack('<%dI'%n,self.get(4*n))
 def const(self):
  k=self.get(1)[0]
  if k==0:return None
  if k==1:return bool(self.get(1)[0])
  if k==3:
   v=struct.unpack('<d',self.get(8))[0]
   return int(v) if v.is_integer() else v
  if k==4:return self.string()
  raise ValueError(('bad constant',self.i,k))
 def func(self,key='0'):
  source=self.string()
  first,last=self.int(),self.int()
  nup,nargs,vararg,stack=self.get(4)
  code=self.vector()
  constants=[self.const() for _ in range(self.int())]
  subs=[self.func(key+'.'+str(i)) for i in range(self.int())]
  lines=self.vector()
  locals_=[(self.string(),self.int(),self.int()) for _ in range(self.int())]
  ups=[self.string() for _ in range(self.int())]
  return Fn(key,first,last,code,constants,subs,lines,locals_,ups,nargs,source)
@dataclass
class Fn:
 key:str;first:int;last:int;code:tuple;k:list;subs:list;lines:tuple;locals:list;ups:list;nargs:int;source:str
 def walk(self):
  yield self
  for child in self.subs:yield from child.walk()
 def ins(self):
  for i,w in enumerate(self.code):
   op=w&63;a=(w>>6)&255;b=(w>>23)&511;c=(w>>14)&511;bx=w>>14
   yield i,self.lines[i] if self.lines else -1,OPS[op] if op<len(OPS) else '?',a,b,c,bx
 def dis(self,pattern=None):
  for i,line,op,a,b,c,bx in self.ins():
   def rk(x):return 'R'+str(x) if x<256 else repr(self.k[x-256])[:150] if x-256<len(self.k) else '?'
   args=f'R{a} {b} {c}'
   if op in ('LOADK','GETGLOBAL','SETGLOBAL') and bx<len(self.k):args=f'R{a} '+repr(self.k[bx])[:160]
   elif op in ('SETTABLE','ADD','SUB','MUL','DIV','MOD','POW','EQ','LE','LT'):args=f'R{a} {rk(b)} {rk(c)}'
   elif op in ('GETTABLE','SELF'):args=f'R{a} R{b} {rk(c)}'
   elif op in ('GETUPVAL','SETUPVAL'):args=f'R{a} U{b} '+(self.ups[b] if b<len(self.ups) else '')
   elif op=='CLOSURE':args=f'R{a} F{self.key}.{bx}'
   elif op in ('JMP','FORLOOP','FORPREP'):args=f'R{a} ->{i+1+bx-131071}'
   s=f'{self.key} pc{i} L{line} {op} {args}'
   if pattern is None or re.search(pattern,s,re.I):yield s
def load(p):
 b=Path(p).read_bytes()
 if b[:12]!=b'\x1bLuaQ\x00\x01\x04\x04\x04\x08\x00':raise ValueError('not expected 5.1')
 r=Reader(b);r.get(12);f=r.func()
 if r.i!=len(b):raise ValueError(('trailing data',r.i,len(b)))
 return f
if __name__=='__main__':
 for f in load(sys.argv[1]).walk():
  for s in f.dis(sys.argv[2] if len(sys.argv)>2 else None):print(s)

