"""SPTM adapter: one authoritative frozen-v1 physical store from initial input."""
import hashlib,importlib.util,pathlib,sys,gzip,json,atexit
MODULE=pathlib.Path(__file__).resolve().parents[2]/'firmware-runtime/apfs-vnode-pagein-r77/physical.py'
EXPECTED='f3fc5e809b6350a073ad4c727b933527cecec9bbf948dd07753f615017bcf39e'
assert hashlib.sha256(MODULE.read_bytes()).hexdigest()==EXPECTED
spec=importlib.util.spec_from_file_location('r78_shared_physical_v1',MODULE)
physical=importlib.util.module_from_spec(spec);sys.modules[spec.name]=physical;spec.loader.exec_module(physical)
assert physical.API_VERSION=='r77-physical-v1'
class DurableHistory:
 """v1 uses history only by append/len; preserve every row without RAM growth."""
 def __init__(self,path):self.stream=gzip.open(path,'wt',encoding='utf-8');self.count=0;self.digest=hashlib.sha256();atexit.register(self.stream.close)
 def __len__(self):return self.count
 def append(self,row):
  raw=json.dumps(row,separators=(',',':'))+'\n';self.stream.write(raw);self.digest.update(raw.encode());self.count+=1
 def close(self):self.stream.close()
class PhysicalRAM:
 def __init__(self,size,base=0x800000000,history_path=None):
  self.size=size;self.base=base;self.store=physical.PhysicalStore();self.domain='sptm-pa';self.actor={'phase':'initial-resource'};self.faults=[]
  if history_path is not None:self.store.history=DurableHistory(history_path)
  self.store.reserve(base,size,'declared finite RAM; unavailable until supplied/written')
  self.store.alias(self.domain,base,base,size,'rw','SPTM PA domain',0)
  self.pages={};self.valid={}
 def __len__(self):return self.size
 def _bounds(self,start,size):
  if start<0 or size<0 or start+size>self.size:raise KeyError(('physical-bounds',start,size))
 def _span(self,key):
  a,b,c=key.indices(self.size) if isinstance(key,slice) else (key,key+1,1)
  assert c==1;self._bounds(a,b-a);return a,b
 def peekpage(self,page):
  return bytes(self.pages[page]) if page in self.pages else bytes([0xa5])*4096
 def __getitem__(self,key):
  a,b=self._span(key);out=bytearray()
  for pos in range(a,b,8):
   width=min(8,b-pos)
   try:out.extend(self.store.read(self.domain,self.base+pos,width,self.actor.copy()))
   except KeyError as exc:
    self.faults.append({'logicalEA':self.base+a,'logicalWidth':b-a,'completed':pos-a,'beatEA':self.base+pos,'beatWidth':width,'actor':self.actor.copy(),'cause':repr(exc)});raise
  return out if isinstance(key,slice) else out[0]
 def __setitem__(self,key,value):
  a,b=self._span(key);value=bytes(value) if isinstance(key,slice) else bytes([value]);assert len(value)==b-a
  for offset in range(0,len(value),8):
   raw=value[offset:offset+8];pa=self.base+a+offset
   try:self.store.write(self.domain,pa,raw,self.actor.copy())
   except KeyError as exc:
    self.faults.append({'logicalEA':self.base+a,'logicalWidth':len(value),'completed':offset,'beatEA':pa,'beatWidth':len(raw),'actor':self.actor.copy(),'cause':repr(exc)});raise
   for page in range((a+offset)//4096,(a+offset+len(raw)-1)//4096+1):
    self.pages[page]=memoryview(self.store.regions[self.base])[page*4096:(page+1)*4096]
    self.valid[page]=memoryview(self.store.availability[self.base])[page*4096:(page+1)*4096]
 def snapshot(self):return {p:(bytes(self.pages[p]),bytes(self.valid[p])) for p in self.pages}
 def declare_alias(self,domain,va,pa,width,source,generation=0,permissions='rw'):
  return self.store.alias(domain,va,pa,width,permissions,source,generation)
 def atomic(self,address,width,operation,operand,order):
  try:return self.store.atomic(self.domain,address,width,operation,operand,self.actor.copy(),order)
  except (KeyError,ValueError) as exc:
   self.faults.append({'operation':'atomic','logicalEA':address,'logicalWidth':width,'completed':0,'actor':self.actor.copy(),'cause':repr(exc)});raise
