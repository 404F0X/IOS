"""Independent data algorithm for pinned m1n1's post-image loader tail.

The input is an explicit continuation ABI, not a native loader snapshot.
Copy/read/write/service callbacks operate on the recipient's own storage.
The end of this stage is an allocation-end candidate, before final BootArgs.
"""
from __future__ import annotations
import copy,struct
from pathlib import Path
import sptm_loader_plan as plan

PIN=plan.PIN;SOURCE=plan.SOURCE_ROOT/'hv/__init__.py'
ALIGN=0x4000;MASK64=(1<<64)-1
BOOT_BLOBS=('SEPFW','SEPPatches','uStuff','preoslog','RTBuddySeg','RAMDisk','SPTMDebug','ExclaveOSIntegrityCatalog','ExclaveOSTrustCache','TrustCache')
REQUIRED=('RTBuddySeg','SEPFW','preoslog')
FILES=('ExclaveOSTrustCache','ExclaveOSIntegrityCatalog')
def align(n,a=ALIGN):return(n+a-1)&~(a-1)

class MissingInput(RuntimeError):pass
class MissingService(RuntimeError):pass
class ProviderFailure(RuntimeError):pass

class TailEffects:
 """Observable storage/property/service ABI shared with the source adapter.

 No allocation selection or alignment is performed by these callbacks.
 write must preserve its own retired prefix if it raises. service returns
 only for operations explicitly implemented by the caller's source domain.
 """
 def __init__(self,c,read,write,service=None,publish=None):
  self.c=c;self.read=read;self.write=write;self.service=service;self.publisher=publish;self.events=[];self.line=2117
  p=c['prefix'];self.guest_base=p['allocation_abi']['guest_base'];self.image_size=p['used'];self.cursor=self.guest_base+self.image_size
  self.map=copy.deepcopy(p['memory_map']);self.rows=[];self.memcpy_name=None;self.pool_size=None;self.pool_base=None
 def at(self,line):self.line=line
 def mode(self):
  value=self.c.get('mode')
  if value is None:raise MissingInput('sptm_mode')
  if value not in(0,1,2):raise ValueError('explicit source SPTM_MODE required')
  return value
 def pool_input(self):
  value=self.c.get('sprr_pool_size')
  if value is None:raise MissingInput('sprr_pool_size')
  if type(value)is not int or value<0:raise ValueError('explicit nonnegative pool size required')
  return value
 def prop(self,name,method):
  values=self.c['runtime_properties'];raw=values.get(name)
  self.events.append(dict(kind='property-read',line=self.line,name=name,method=method,raw=raw,inventory_complete=self.c['runtime_inventory_complete']))
  if name not in values and not self.c['runtime_inventory_complete']:raise MissingInput('runtime memory-map inventory: '+name)
  if raw is None:
   if method=='getattr':raise AttributeError(name)
   return None
  return struct.unpack('<QQ',bytes.fromhex(raw))
 def copy(self,name,start,base,n):
  self.events.append(dict(kind='memcpy8',line=self.line,name=name,source=start,destination=base,length=n))
  data=bytes(self.read(start,n))
  if len(data)!=n:raise ProviderFailure('short raw blob read')
  self.write(base,data)
 def executable(self,name,base,data):
  self.events.append(dict(kind='load-executable-raw',line=self.line,name=name,destination=base,length=len(data)))
  self.write(base,bytes(data))
 def commit_size(self,size,name):
  self.image_size=size;self.cursor=self.guest_base+size
  self.events.append(dict(kind='cursor-commit',line=2157,name=name,image_size=size,cursor=self.cursor))
 def publish(self,name,pair,*,source_line=None):
  line=self.line if source_line is None else source_line
  self.events.append(dict(kind='memory-map-write-attempt',line=line,name=name,pair=list(pair)))
  if self.c.get('reject_publication')==name:raise ProviderFailure('explicit memory-map publication rejected: '+name)
  if self.publisher is not None:self.publisher(name,tuple(pair))
  self.map[name]=list(pair);self.rows.append(dict(name=name,base=pair[0],length=pair[1],allocation=align(pair[1]),line=line))
  self.events.append(dict(kind='memory-map-committed',line=line,name=name,pair=list(pair)))
 def zero(self,base,n):
  self.events.append(dict(kind='memset8',line=self.line,destination=base,value=0,length=n));self.write(base,bytes(n))
 def request(self,name,*args):
  self.events.append(dict(kind='source-service-request',line=self.line,name=name,arguments=list(args)))
  if self.service is None:raise MissingService(name)
  self.service(name,*args)
 def result(self,pending=None):
  return dict(status='PENDING'if pending else'ALLOCATION_STAGE_COMPLETE',pending=pending,
   source_commit=PIN,source_file=str(SOURCE),source_ranges=[[2117,2161],[1778,1796]],
   prefix_cursor=self.guest_base+self.c['prefix']['used'],cursor=self.cursor,image_size=self.image_size,
   rows=copy.deepcopy(self.rows),memory_map=copy.deepcopy(self.map),events=copy.deepcopy(self.events),
   pool_size=self.pool_size,pool_base=self.pool_base,
   allocation_end_candidate=None if pending else self.cursor,
   top_of_kernel_data=None,final_bootargs_published=False,
   next_stage=None if pending else'late fields2163..2205, conditional LPOL2214..2240, oslog2242, BootArgs2252',
   native_boot_admission=False)

def prepare(c):
 """Validate only this new continuation ABI; prior source scopes stay cached."""
 p=c['prefix']
 if p['source_commit']!=PIN or p['next_required_input']!='RTBuddySeg':raise ValueError('source21 RTBuddySeg frontier required')
 if p['complete']or p['published_late_fields']:raise ValueError('unpublished prefix input required')
 if not isinstance(c['runtime_inventory_complete'],bool):raise ValueError('explicit runtime inventory completeness required')
 for value in c['runtime_properties'].values():
  if value is not None and len(bytes.fromhex(value))!=16:raise ValueError('raw property must be16B PA,length or explicit absent')
 return c

def run_tail(c,read,write,*,publish=None,service=None):
 """Run from the declared source21 cursor; return exact partial retirement.

 This stage never names its cursor final top. The actual2252 BootArgs writer
 and preceding LPOL/late-field conditions belong to the subsequent stage.
 """
 prepare(c);e=TailEffects(c,read,write,service,publish);pending=None
 try:
  entries=[(name,None)for name in REQUIRED]
  for line,name in[(2117,FILES[0]),(2121,FILES[1])]:
   e.at(line)
   data=c.get('file_inputs',{}).get(name)
   if data is not None:
    e.at(line+1);e.events.append(dict(kind='file-open',line=line+1,name=name));entries.append((name,bytes.fromhex(data)))
  done=set(e.map)|set(REQUIRED)|{name for name,_ in entries}
  e.at(2126)
  if e.mode()==1:done.add('SPTMDebug')
  for name in BOOT_BLOBS:
   if name in done:continue
   e.at(2131);value=e.prop(name,'getprop')
   if value is None:continue
   start,n=value
   if(start,n)==(MASK64,MASK64)or not n:continue
   entries.append((name,None))
  entries.append(('BootArgs',None))
  for name,data in entries:
   base=e.guest_base+e.image_size
   if data is not None:
    n=len(data);e.at(2147);e.executable(name,base,data)
   elif name=='BootArgs':n=0x4000
   else:
    e.at(2153);start,n=e.prop(name,'getattr');e.at(2155);e.copy(name,start,base,n)
   e.commit_size(e.image_size+align(n),name);e.at(2158);e.publish(name,(base,n))
  e.at(2160)
  if e.mode()==1:
   base=e.guest_base+e.image_size;e.at(1780);size=align(e.pool_input(),0x200000);pool_base=base+0x4000;e.pool_size=size;e.pool_base=pool_base
   e.at(1791);e.zero(base,0x4000);e.at(1792);e.publish('SPTMDebug',(base,0x4000+size))
   e.at(1793);e.request('unmap',pool_base,size)
   e.at(1794);e.request('add_tracer',pool_base,size,'SPRR POOL','RESERVED')
   e.at(1795);e.request('hv_sprr_set_pool',pool_base,size)
   e.image_size+=size+0x4000;e.cursor=e.guest_base+e.image_size;e.events.append(dict(kind='pool-cursor-commit',line=2161,image_size=e.image_size,cursor=e.cursor))
 except Exception as ex:pending=dict(type=type(ex).__name__,detail=str(ex),line=e.line)
 return e.result(pending)
