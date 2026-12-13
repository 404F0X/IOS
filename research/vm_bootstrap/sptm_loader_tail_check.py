"""Execute only new pinned-source loader tail scopes, then independent Python."""
from __future__ import annotations
import argparse,ast,contextlib,copy,dataclasses,io,json,struct,sys
from pathlib import Path
from types import MethodType,SimpleNamespace
import sptm_loader_tail as tail
Q=tail.plan.RESULT_ROOT

def save(p,v):p.write_text(json.dumps(v,indent=2)+'\n')
def load(p):return json.loads(p.read_text())
def packed(pa,n):return struct.pack('<QQ',pa,n).hex()
def source_align():
 path=tail.plan.SOURCE_ROOT/'utils.py';tree=ast.parse(path.read_text());fn=next(n for n in tree.body if isinstance(n,ast.FunctionDef)and n.name=='align_up');ns={}
 exec(compile(ast.Module(body=[fn],type_ignores=[]),str(path),'exec'),ns);return ns['align_up']

class RawMemory:
 """Explicit synchronous byte-provider ABI, independently fresh per runner."""
 def __init__(self,c):
  self.c=c;self.base=c['prefix']['allocation_abi']['guest_base']+c['prefix']['used'];self.data=bytearray(b'\xa5'*c['destination_capacity']);self.events=[]
  self.blocks=[(v['address'],bytes.fromhex(v['data']))for v in c['raw_blob_blocks']]
 def read(self,a,n):
  for base,data in self.blocks:
   if base<=a and a+n<=base+len(data):
    out=data[a-base:a-base+n];self.events.append(dict(kind='read',address=a,length=n,data=out.hex()));return out
  self.events.append(dict(kind='read-missing',address=a,length=n));raise tail.ProviderFailure('raw read unavailable: 0x%x/%d'%(a,n))
 def write(self,a,data):
  data=bytes(data);off=a-self.base
  if off<0 or off+len(data)>len(self.data):raise tail.ProviderFailure('raw output capacity unavailable')
  bad=self.c.get('partial_write');retired=bad['retire']if bad and bad['address']==a else len(data)
  self.data[off:off+retired]=data[:retired];self.events.append(dict(kind='write',address=a,length=retired,data=data[:retired].hex()))
  if retired!=len(data):raise tail.ProviderFailure('explicit byte provider stopped after%d retired bytes'%retired)
 def state(self):return dict(base=self.base,bytes=len(self.data),data=self.data.hex(),events=self.events)

def original(c,read,write,*,publish=None,service=None):
 """Unchanged AST nodes, resumed for-iterator/raw cursor, actual source pool."""
 tail.prepare(c);text=tail.SOURCE.read_text();tree=ast.parse(text);hv=next(n for n in tree.body if isinstance(n,ast.ClassDef)and n.name=='HV');method=next(n for n in hv.body if isinstance(n,ast.FunctionDef)and n.name=='load_macos_sptm')
 order=[n for n in method.body if 2117<=n.lineno<=2139];loop=next(n for n in method.body if n.lineno==2143);pool_if=next(n for n in method.body if n.lineno==2160);pool=next(n for n in hv.body if isinstance(n,ast.FunctionDef)and n.name=='_reserve_sprr_pool');entry_class=next(n for n in method.body if isinstance(n,ast.ClassDef)and n.name=='MemoryMapEntry')
 assert(order[0].lineno,order[-1].end_lineno,loop.end_lineno,pool_if.end_lineno,pool.end_lineno)==(2117,2139,2158,2161,1796)
 blobs=ast.parse((tail.plan.SOURCE_ROOT/'bootmem.py').read_text());names=next(ast.literal_eval(n.value)for n in blobs.body if isinstance(n,ast.Assign)and any(isinstance(t,ast.Name)and t.id=='BOOT_BLOBS'for t in n.targets))
 e=tail.TailEffects(c,read,write,service,publish);pending=None;ns={};pool_locals={}
 class Properties:
  def getprop(self,name):return e.prop(name,'getprop')
  def __getattr__(self,name):return e.prop(name,'getattr')
 class Output:
  def __setattr__(self,name,pair):
   if e.line==2158:e.commit_size(ns['image_size'],name)
   e.publish(name,pair)
 class Context(SimpleNamespace):
  @property
  def sptm_mode(self):return e.mode()
  @property
  def sprr_pool_size(self):return e.pool_input()
 ctx=Context(guest_base=e.guest_base,u=SimpleNamespace(adt={'chosen':{'memory-map':Properties()}}),adt={'chosen':{'memory-map':Output()}})
 def memcpy(base,start,n):e.copy(ns['entry'].name,start,base,n)
 ctx.p=SimpleNamespace(memcpy8=memcpy,memset8=lambda base,value,n:e.zero(base,n),hv_sprr_set_pool=lambda base,n:e.request('hv_sprr_set_pool',base,n))
 ctx._load_executable_raw=lambda data,base,label:e.executable(label,base,data)
 ctx.unmap=lambda base,n:e.request('unmap',base,n)
 ctx.add_tracer=lambda r,label,mode:e.request('add_tracer',*r,label,mode)
 def source_open(name,mode):
  assert mode=='rb';e.events.append(dict(kind='file-open',line=e.line,name=name));return io.BytesIO(bytes.fromhex(c['file_inputs'][name]))
 ns.update(self=ctx,SPTM_MODE=SimpleNamespace(SPTM_EMULATION=1),align=source_align(),BOOT_BLOBS=names,dataclass=dataclasses.dataclass,open=source_open,irange=lambda base,n:(base,n),TraceMode=SimpleNamespace(RESERVED='RESERVED'),__name__=__name__)
 exec(compile(ast.Module(body=[entry_class,pool],type_ignores=[]),str(tail.SOURCE),'exec'),ns)
 ctx._reserve_sprr_pool=MethodType(ns['_reserve_sprr_pool'],ctx)
 prefix_entries=[ns['MemoryMapEntry'](r['name'],None)for r in c['prefix']['rows']]
 ns.update(memory_map=prefix_entries+[ns['MemoryMapEntry'](name,None)for name in tail.REQUIRED],image_size=e.image_size,
  exclave_trustcache_path=tail.FILES[0]if c['file_inputs'].get(tail.FILES[0])is not None else None,
  exclave_integrity_catalog_path=tail.FILES[1]if c['file_inputs'].get(tail.FILES[1])is not None else None)
 def trace(frame,event,arg):
  if frame.f_code.co_filename==str(tail.SOURCE)and event=='line':
   e.line=frame.f_lineno
   if frame.f_code.co_name=='_reserve_sprr_pool':
    pool_locals.update(frame.f_locals)
    if'size'in pool_locals:e.pool_size=pool_locals['size']
    if'pool_base'in pool_locals:e.pool_base=pool_locals['pool_base']
  return trace
 log=io.StringIO();old_trace=sys.gettrace()
 try:
  sys.settrace(trace)
  with contextlib.redirect_stdout(log):
   exec(compile(ast.Module(body=order,type_ignores=[]),str(tail.SOURCE),'exec'),ns)
   # The prefix's21 loop iterations already committed; resume only its suffix.
   ns['memory_map']=ns['memory_map'][len(prefix_entries):]
   exec(compile(ast.Module(body=[loop,pool_if],type_ignores=[]),str(tail.SOURCE),'exec'),ns)
   if ns['image_size']!=e.image_size:
    e.image_size=ns['image_size'];e.cursor=e.guest_base+e.image_size;e.events.append(dict(kind='pool-cursor-commit',line=2161,image_size=e.image_size,cursor=e.cursor))
 except Exception as ex:pending=dict(type=type(ex).__name__,detail=str(ex),line=e.line)
 finally:sys.settrace(old_trace)
 return e.result(pending),log.getvalue(),dict(commit=tail.PIN,file=str(tail.SOURCE),original_ranges=[[2117,2139],[2143,2161],[1778,1796]],original_nodes_unchanged=True,resumed_prefix_entries=len(prefix_entries),initial_image_size=c['prefix']['used'],image_size_zero_initializer_not_reexecuted=True,BOOT_BLOBS_source=str(tail.plan.SOURCE_ROOT/'bootmem.py'))

def fixture(prefix=None):
 prefix=load(Q/'sptm-loader-plan/large-prefix.json')if prefix is None else copy.deepcopy(prefix)
 return dict(name='source-prefix-missing-mode',prefix=prefix,mode=None,sprr_pool_size=None,runtime_properties={},runtime_inventory_complete=False,file_inputs={name:None for name in tail.FILES},raw_blob_blocks=[],destination_capacity=0x40000,native_boot_admission=False,ABI='analysis continuation: raw16B runtime properties and byte providers, prior21 source rows and cursor; no native loader admission')
def present_fixture(prefix=None):
 c=fixture(prefix);c.update(name='software-complete-allocation-tail',mode=2,runtime_inventory_complete=True)
 for j,(name,n)in enumerate([('RTBuddySeg',17),('SEPFW',0x4001),('preoslog',9),('SEPPatches',7),('RAMDisk',33),('SPTMDebug',24),('ExclaveOSIntegrityCatalog',6)]):
  pa=0x4000000000+j*0x10000;c['runtime_properties'][name]=packed(pa,n);c['raw_blob_blocks'].append(dict(address=pa,data=bytes((0x31+j*17+k*19)&255 for k in range(n)).hex()))
 c['runtime_properties'].update(uStuff=packed(0x4000f00000,0),ExclaveOSTrustCache=packed(tail.MASK64,tail.MASK64))
 c['file_inputs']['ExclaveOSTrustCache']=b'fileTC!'.hex();return c
def cases(prefix=None):
 missing_mode=fixture(prefix);missing_inventory=fixture(prefix);missing_inventory.update(name='explicit-mode-native-inventory-missing',mode=2)
 missing_required=fixture(prefix);missing_required.update(name='software-empty-inventory-missing-RTBuddySeg',mode=2,runtime_inventory_complete=True)
 full=present_fixture(prefix);partial=copy.deepcopy(full);partial.update(name='software-SEPFW-partial-copy',partial_write=dict(address=full['prefix']['allocation_abi']['guest_base']+full['prefix']['used']+0x4000,retire=7))
 publish=copy.deepcopy(full);publish.update(name='software-SEPFW-cursor-before-publication-failure',reject_publication='SEPFW')
 pool=copy.deepcopy(full);pool.update(name='software-emulation-pool-strict-unmap',mode=1,sprr_pool_size=0x210001)
 return[missing_mode,missing_inventory,missing_required,full,partial,publish,pool]

def execute(c,which):
 memory=RawMemory(c)
 if which=='source':r,log,receipt=original(c,memory.read,memory.write)
 else:r=tail.run_tail(c,memory.read,memory.write);log='';receipt=None
 return dict(result=r,memory=memory.state(),stdout=log,source=receipt)
def cached_alignment_proof(items,sources,out):
 """Bind saved source executions' helper calls to original utils.align_up.

 The first source capture used the equal pure alignment expression supplied
 by the adapter. Evaluate only the newly bound original helper on every
 recorded argument; never rerun the tail or its previous source scopes.
 """
 fn=source_align();rows=[]
 for c,t in zip(items,sources):
  prior=c['prefix']['used'];r=t['result']
  for event in r['events']:
   if event['kind']=='cursor-commit':
    name=event['name'];raw=c['file_inputs'].get(name)
    n=len(bytes.fromhex(raw))if raw is not None else 0x4000 if name=='BootArgs'else struct.unpack('<QQ',bytes.fromhex(c['runtime_properties'][name]))[1]
    increment=event['image_size']-prior;actual=fn(n);assert increment==actual,(c['name'],name,increment,actual)
    rows.append(dict(case=c['name'],name=name,input=n,alignment=0x4000,source_value=actual,recorded_increment=increment));prior=event['image_size']
  if r['pool_size']is not None:
   actual=fn(c['sprr_pool_size'],0x200000);assert actual==r['pool_size'];rows.append(dict(case=c['name'],name='SPRR-pool',input=c['sprr_pool_size'],alignment=0x200000,source_value=actual,recorded_increment=r['pool_size']))
 proof=dict(status='PASS',source=str(tail.plan.SOURCE_ROOT/'utils.py'),source_function='align_up:25..26',calls=rows,tail_scopes_reexecuted=0,original_source_targets_unchanged=True)
 save(out/'source-alignment-read-proof.json',proof);return proof
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Q/'sptm-loader-tail');p.add_argument('--source-only',action='store_true');p.add_argument('--reference-name',default='Python-v1');a=p.parse_args();out=a.output.resolve();assert out.is_dir(),'Q-to-G result junction required'
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='an explicit source21 continuation plus raw runtime properties yields the exact pinned loader tail copy/map/cursor sequence; failure retains preceding writes and cursor commits; optional pool preserves its service boundary',expected='unknown mode/inventory and missing mandatory region stop exactly; complete small software inventory reaches allocation end only; failed copy and failed publication differ in cursor retirement; emulation pool rounds size and stops at unmap after zero/map',reject='prefixcursor called finaltop, guessed native blobs/LPOL/mode, discarded partial writes, source baseline using new allocation algorithm, old guest/C reexecution',native_boot_admission=False))
 items=cases();ip=out/'inputs.json'
 if not ip.exists():save(ip,items)
 assert load(ip)==items;sources=[]
 for c in items:
  d=out/c['name'];d.mkdir(exist_ok=True);sp=d/'source-original.json'
  if not sp.exists():save(sp,execute(c,'source'))
  t=load(sp);sources.append(t);print(dict(name=c['name'],source_status=t['result']['status'],pending=t['result']['pending'],new_rows=len(t['result']['rows'])),flush=True)
 if a.source_only:return
 alignment_proof=cached_alignment_proof(items,sources,out)
 co=out/a.reference_name;co.mkdir(exist_ok=True)
 for name in('sptm_loader_tail.py','sptm_loader_tail_check.py'):
  src=Path(__file__).parent/name;dest=co/name
  if not dest.exists():dest.write_bytes(src.read_bytes())
  assert dest.read_bytes()==src.read_bytes(),'changed implementation/checker requires new --reference-name'
 rows=[]
 for c,t in zip(items,sources):
  cp=co/(c['name']+'.json')
  if not cp.exists():save(cp,execute(c,'new'))
  own=load(cp);errors=[key for key in('result','memory')if t[key]!=own[key]]
  r=own['result'];row=dict(name=c['name'],status='FAIL'if errors else'PASS',errors=errors,source_status=r['status'],pending=r['pending'],new_rows=len(r['rows']),cursor=hex(r['cursor']),allocation_end_candidate=None if r['allocation_end_candidate']is None else hex(r['allocation_end_candidate']),compared_RAM_bytes=own['memory']['bytes'],events=len(r['events']),memory_events=len(own['memory']['events']),final_top_published=r['final_bootargs_published']);rows.append(row)
  if errors:save(co/(c['name']+'-difference.json'),dict(source=t,implementation=own))
  print(row,flush=True)
 result=dict(status='FAIL'if any(r['errors']for r in rows)else'PASS_SPTM_LOADER_TAIL',cases=rows,pinned_original_source_executions=len(items),source_alignment_calls_proved=len(alignment_proof['calls']),cached_source_tail_scopes_reexecuted=0,old_guest_instructions_reexecuted=0,old_C_checks_reexecuted=0,source_results_saved_before_independent_implementation=True,native_boot_admission=False)
 save(co/'checks.json',result);save(out/'checks.json',result)
 if result['status']=='FAIL':raise SystemExit(1)
if __name__=='__main__':main()
