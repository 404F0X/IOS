"""New pinned-source late-loader scopes; saved AST baseline precedes Python/C."""
from __future__ import annotations
import argparse,ast,contextlib,copy,ctypes as C,io,json,struct,sys
from pathlib import Path
from types import SimpleNamespace
import sptm_loader_late as late
import sptm_loader_tail_check as tc
import sptm_bootargs_source_check as bc
import sptm_adt_oslog_source_check as oc
import sptm_adt_oslog_source as osource

Q=tc.Q
def save(p,v):p.write_text(json.dumps(v,indent=2)+'\n')
def load(p):return json.loads(p.read_text())

def der(tag,data):
 n=len(data);length=bytes([n])if n<128 else bytes([128+(n.bit_length()+7)//8])+n.to_bytes((n.bit_length()+7)//8,'big')
 return bytes([tag])+length+data
def software_lpol(magic='IM4M'):
 def text(s):return der(22,s.encode())
 def entry(k,v):return der(48,der(48,text(k)+v))
 love=der(49,entry('love',der(2,b'\x01')))
 manp=der(49,entry('MANP',love));manb=der(49,entry('MANB',manp))
 return der(48,text(magic)+der(2,b'\0')+manb)

def raw_tree(*,love=False,lpol=None,missing_ranges=False):
 def node(name,props=None,children=()):return late.adt_source.encode_node(dict(name=name.encode()+b'\0',**(props or{})),children)
 manifests={'love':struct.pack('<I',1)}if love else{}
 objects={'lpol':struct.pack('<QQ',*lpol)}if lpol else{}
 chosen=node('chosen',children=[node('memory-map'),node('asmb'),node('manifest-properties',manifests),node('boot-object-manifests',objects)])
 firmware={'segment-names':b'A;__OS_LOG;B\0'}
 if not missing_ranges:firmware['segment-ranges']=bytes(range(96))
 return node('device-tree',children=[chosen,node('product'),node('arm-io',children=[node('fw0',firmware)])])

def fixture(tail_input=None):
 """All unresolved runtime fields and entropy are explicit software raw ABI."""
 t=tc.present_fixture()if tail_input is None else copy.deepcopy(tail_input)
 raw=late.ba.schema(2).parse(bc.raw_input(2));raw.version=0;raw.devtree_size=0x4c000;raw.cmdline='late software -v'
 return dict(name='software-existing-love-published',tail_input=t,mode=t['mode'],cl4_present=True,
  raw_tree=raw_tree(love=True).hex(),bootargs_raw=late.ba.schema(2).build(raw).hex(),
  entropy=[bytes((0x41+i*23+j*7)&255 for j in range(n)).hex()for i,n in enumerate((192,48,48))],
  raw_lpol_blocks=[],reject_BootArgs=False,ABI='explicit resolved software ADT/private BootArgs plus source21 and raw tail runtime inventory; not native admission')

def cases():
 full=fixture();entropy=copy.deepcopy(full);entropy.update(name='software-missing-entropy',entropy=[])
 missing=copy.deepcopy(full);missing.update(name='software-missing-LPOL',raw_tree=raw_tree().hex())
 pa=0x5000000000;raw=software_lpol();lpol=copy.deepcopy(full);lpol.update(name='software-raw-IM4M-published',raw_tree=raw_tree(lpol=(pa,len(raw))).hex(),raw_lpol_blocks=[dict(address=pa,data=raw.hex())])
 raw=software_lpol('BAD!');bad=copy.deepcopy(lpol);bad.update(name='software-raw-LPOL-bad-magic',raw_tree=raw_tree(lpol=(pa,len(raw))).hex(),raw_lpol_blocks=[dict(address=pa,data=raw.hex())])
 oslog=copy.deepcopy(full);oslog.update(name='software-oslog-partial-name',raw_tree=raw_tree(love=True,missing_ranges=True).hex())
 reject=copy.deepcopy(full);reject.update(name='software-BootArgs-publication-rejected',reject_BootArgs=True)
 # A new, explicitly empty emulation pool is not the old mode2 predecessor.
 # Its source service domain only admits zero-length operations; no hardware
 # operation or unknown AMCC construction is treated as successful.
 emulation=copy.deepcopy(full);emulation.update(name='software-zero-pool-AMCC-pending',mode=1)
 emulation['tail_input'].update(mode=1,sprr_pool_size=0)
 return[entropy,missing,full,lpol,bad,oslog,reject,emulation]

def empty_pool_service(name,*args):
 if name not in('unmap','add_tracer','hv_sprr_set_pool')or args[1]!=0:raise late.MissingService('nonempty emulation pool source service')

def predecessor(c,out,which):
 """Original resumes its own saved tail; new runner recomputes from raw."""
 t=c['tail_input'];m=tc.RawMemory(t)
 if which=='source':
  if t['mode']==2:
   saved=load(Q/'sptm-loader-tail/inputs.json');old=next(x for x in saved if x['name']=='software-complete-allocation-tail')
   assert t==old,'saved tail source cannot cover changed raw inputs'
   parent=Q/'sptm-loader-tail/software-complete-allocation-tail/source-original.json';p=load(parent)
   receipt=dict(kind='unchanged-raw-source-parent-reuse',path=str(parent),source_stage_reexecuted=False)
  else:
   pp=out/'new-zero-pool-source-tail.json'
   if not pp.exists():
    r,log,source=tc.original(t,m.read,m.write,service=empty_pool_service)
    save(pp,dict(result=r,memory=m.state(),stdout=log,source=source))
   p=load(pp);receipt=dict(kind='new-raw-zero-pool-source-tail',path=str(pp),source_stage_reexecuted=False)
  m.data[:]=bytes.fromhex(p['memory']['data']);m.events=copy.deepcopy(p['memory']['events']);allocation=p['result']
 else:
  allocation=late.tail.run_tail(t,m.read,m.write,service=empty_pool_service if t['mode']==1 else None)
  receipt=dict(kind='own-raw-tail-algorithm',target_bytes_imported=False)
 for block in c['raw_lpol_blocks']:m.blocks.append((block['address'],bytes.fromhex(block['data'])))
 assert allocation['status']=='ALLOCATION_STAGE_COMPLETE',allocation['pending']
 return m,allocation,receipt

def randomness(c):
 def get(i,n):
  if i>=len(c['entropy']):raise late.MissingInput('raw entropy index '+str(i))
  return bytes.fromhex(c['entropy'][i])
 return get

def original(c,m,allocation):
 """Execute untouched 2163..2252 AST and existing original component bodies."""
 sys.path.insert(0,str((Q/'sptm-loader-late/python-deps').resolve()))
 import asn1
 e=late.LateEffects(c,allocation,read=m.read,write=m.write,random_bytes=randomness(c),oslog=None,bootargs=None)
 text=late.tail.SOURCE.read_text();tree=ast.parse(text);hv=next(n for n in tree.body if isinstance(n,ast.ClassDef)and n.name=='HV');fn=next(n for n in hv.body if isinstance(n,ast.FunctionDef)and n.name=='load_macos_sptm')
 nodes=[n for n in fn.body if 2163<=n.lineno<=2252];assert(nodes[0].lineno,nodes[-1].end_lineno)==(2163,2252)
 source_oslog=osource.original_method()[0];source_ba=late.ba.original_functions()[0]['_write_boot_args']
 class Context(SimpleNamespace):
  def __setattr__(self,k,v):
   object.__setattr__(self,k,v)
   if k in('entry','adt_base','bootargs_off'):e.set_context(k,v)
 ctx=Context(adt=e.adt,tba=e.tba,phys_base=e.phys_base,guest_base=e.guest_base,mem_size=e.mem_size,sptm_mode=c['mode'])
 def publication(address,data):
  if c['reject_BootArgs']:
   def reject(a,d):raise RuntimeError('explicit late BootArgs publication rejected')
   prior=e.write;e.write=reject
   try:e.publication_write(address,data)
   finally:e.write=prior
  else:e.publication_write(address,data)
 ctx.iface=SimpleNamespace(readmem=e.lpol_read,writemem=publication)
 def oslog():e.events.append(dict(kind='oslog-call',line=e.line));source_oslog(SimpleNamespace(adt=e.tree))
 def writer(top):
  e.writer_called=True;e.events.append(dict(kind='BootArgs-writer-call',line=e.line,top=top));source_ba(ctx,top)
  if e.published:e.final_top=top
 ctx._remove_oslog=oslog;ctx._write_boot_args=writer;ctx.add_tracer=e.tracer
 p=c['tail_input']['prefix'];images=p['images']
 ns=dict(self=ctx,struct=struct,secrets=SimpleNamespace(token_bytes=e.token),asn1=asn1,
  cl4_map=object()if c['cl4_present']else None,memory_map=[SimpleNamespace(name=k)for k in e.entry_order],
  txm_entry=images['TXM']['entry'],xnu_entry=images['BootKC']['entry'],sptm_entry=images['SPTM']['entry'],image_size=allocation['image_size'],
  SPTM_MODE=SimpleNamespace(SPTM_EMULATION=1),VirtualAMCC=lambda unused,ranges:e.amcc_create(ranges),irange=lambda a,n:(a,n),TraceMode=SimpleNamespace(HOOK='HOOK'))
 def trace(frame,event,arg):
  if frame.f_code.co_filename==str(late.tail.SOURCE)and event=='line':e.line=frame.f_lineno
  return trace
 pending=None;log=io.StringIO();prior=sys.gettrace()
 try:
  sys.settrace(trace)
  with contextlib.redirect_stdout(log):exec(compile(ast.Module(body=nodes,type_ignores=[]),str(late.tail.SOURCE),'exec'),ns)
 except Exception as ex:pending=dict(type=type(ex).__name__,detail=str(ex),line=e.line)
 finally:sys.settrace(prior)
 return e.result(pending),log.getvalue(),dict(commit=late.tail.PIN,path=str(late.tail.SOURCE),unchanged_AST_range=[2163,2252],original_components=['HV._remove_oslog:1804..1821','HV._write_boot_args:1823..1837'],ASN1_decoder=dict(package='asn1',version='3.1.0',scope_local=True,pinned_m1n1_dependency_version_unknown=True))

def components():
 """Independent existing C services; they receive only their own live data."""
 olib=oc.load_library(Q/'sptm-adt-oslog-source/build/adt_oslog_source.so')
 blib=C.CDLL(str(Q/'sptm-bootargs-source/build/bootargs_source.so'))
 blib.vm_sptm_bootargs_source_reference.argtypes=[C.POINTER(C.c_uint8),C.c_size_t,C.POINTER(bc.LayoutC),bc.Write,C.c_void_p,C.POINTER(bc.Result)]
 blib.vm_sptm_bootargs_source_reference.restype=C.c_int
 def oslog(e):
  r=oc.reference(e.tree.build(),olib)
  if r['snapshots']:
   e.tree=e.codec.ADTNode(e.codec.ADTNodeStruct.parse(bytes.fromhex(r['snapshots'][-1])));e.adt=late.Node(e,e.tree)
  status=r['result']['status']
  if status==4:e.line=1814;raise AttributeError('segment-ranges')
  if status==5:e.line=1814;raise TypeError("'NoneType' object is not subscriptable")
  if status:raise late.MissingService('oslog C status '+str(status))
 def bootargs(e,top):
  raw=late.ba.schema(e.revision).build(e.tba);a=(C.c_uint8*len(raw)).from_buffer_copy(raw)
  layout=bc.LayoutC(e.phys_base,e.mem_size,e.context['adt_base'],e.guest_base,e.context['bootargs_off'],top)
  result=bc.Result();prepared=[];failed=[]
  @bc.Write
  def write(unused,address,data,n):
   value=C.string_at(data,n);prepared.append(value);e.line=1833 if e.revision<=1 else 1835 if e.revision==2 else 1837
   try:
    if e.c['reject_BootArgs']:
     def reject(a,d):raise RuntimeError('explicit late BootArgs publication rejected')
     before=e.write;e.write=reject
     try:e.publication_write(address,value)
     finally:e.write=before
    else:e.publication_write(address,value)
    return 1
   except Exception as ex:failed.append(ex);return 0
  blib.vm_sptm_bootargs_source_reference(a,len(raw),C.byref(layout),write,None,C.byref(result))
  if prepared:e.tba=late.ba.schema(e.revision).parse(prepared[-1])
  if failed:raise failed[0]
  if result.status:raise late.MissingService('BootArgs C status '+str(result.status))
 return oslog,bootargs

def execute(c,out,which,services=None):
 m,allocation,receipt=predecessor(c,out,which)
 if which=='source':r,log,source=original(c,m,allocation)
 else:
  oslog,bootargs=services
  def write(a,data):
   if c['reject_BootArgs']:raise RuntimeError('explicit late BootArgs publication rejected')
   m.write(a,data)
  r=late.run_late(c,allocation,read=m.read,write=write,random_bytes=randomness(c),oslog=oslog,bootargs=bootargs);log='';source=None
 return dict(result=r,memory=m.state(),allocation=allocation,predecessor=receipt,stdout=log,source=source)

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Q/'sptm-loader-late');p.add_argument('--source-only',action='store_true');p.add_argument('--reference-name',default='Python-C-v1');a=p.parse_args();out=a.output.resolve();assert out.is_dir(),'Q-to-G junction required'
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='fixed late AST and independent data algorithm, using own unchanged raw allocation lineage and existing original/C components, retain identical late-field/service/publication order and exact failure prefix',expected='mode2 software complete allocation produces top only after actual2252 BootArgs writer publication; entropy/LPOL/oslog/backing stop at real line with prior updates retained; mode1 empty-pool control stops at unknown AMCC constructor',reject='prefix cursor called finaltop, target completed tree/BootArgs imported into new implementation, guessed LPOL/native random or hardware AMCC completion, old guest/source checks rerun',native_boot_admission=False))
 items=cases();ip=out/'inputs.json'
 if not ip.exists():save(ip,items)
 assert load(ip)==items
 sources=[]
 for c in items:
  d=out/c['name'];d.mkdir(exist_ok=True);sp=d/'source-original.json'
  if not sp.exists():save(sp,execute(c,out,'source'))
  t=load(sp);sources.append(t);print(dict(name=c['name'],source=t['result']['status'],pending=t['result']['pending']),flush=True)
 if a.source_only:return
 services=components();co=out/a.reference_name;co.mkdir(exist_ok=True)
 for name in('sptm_loader_late.py','sptm_loader_late_check.py'):
  src=Path(__file__).parent/name;dest=co/name
  if not dest.exists():dest.write_bytes(src.read_bytes())
  assert dest.read_bytes()==src.read_bytes(),'changed code requires new --reference-name'
 rows=[]
 for c,t in zip(items,sources):
  cp=co/(c['name']+'.json')
  if not cp.exists():save(cp,execute(c,out,'new',services))
  own=load(cp);errors=[key for key in('result','allocation','memory')if t[key]!=own[key]]
  r=own['result'];row=dict(name=c['name'],status='FAIL'if errors else'PASS',errors=errors,pending=r['pending'],events=len(r['events']),RAM_bytes=own['memory']['bytes'],BootArgs_published_bytes=sum(w['length']for w in r['BootArgs_published']),top_of_kernel_data=r['top_of_kernel_data'],final_DT_published=False);rows.append(row);print(row,flush=True)
  if errors:save(co/(c['name']+'-difference.json'),dict(source=t,implementation=own))
 result=dict(status='FAIL'if any(r['errors']for r in rows)else'PASS_SPTM_LOADER_LATE',cases=rows,new_late_original_AST_scopes=len(items),new_zero_pool_tail_original_scopes=1,old_passed_source_scopes_reexecuted=0,guest_words_executed=0,old_C_checks_reexecuted=0,originals_saved_before_independent_algorithm=True,final_DT_published=False,native_boot_admission=False)
 save(co/'checks.json',result);save(out/'checks.json',result)
 if result['status']=='FAIL':raise SystemExit(1)
if __name__=='__main__':main()
