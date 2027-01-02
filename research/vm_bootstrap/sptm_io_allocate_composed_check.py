"""One Bus: real88-row DT query -> allocator -> permission writer/leaf walker."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess
from pathlib import Path
import sptm_io_ranges_check as io
import sptm_boot_allocate_check as alloc
import sptm_page_permissions_check as perm
from early_map_inventory_check import replay_read_proof
from zone_submap_producer_check import blocks
from vnode_reference_check import U,Bus,Invoke,Read,Write,Action,load,save,compressed,memory
HERE=Path(__file__).resolve().parent;B=io.B
PARENT=Path('../../sptm-io-ranges')

def bind(k=None):
 w={};d={};sources=[]
 for module in(io,alloc,perm):
  a,b,s=module.bind(k);sources.append(dict(module=module.__name__,source=s))
  for pc,raw in a.items():
   if pc in w:assert w[pc]==raw and d[pc]==b[pc],('inconsistent words',hex(pc))
   w[pc]=raw;d[pc]=b[pc]
 return w,d,dict(components=sources,source_domain='SPTM21G101; fresh software input; no old LAB inventory')

def inputs(k=None,parent=PARENT):
 """Only pre-execution component inputs are merged; each overlap must agree."""
 original_input=parent/'firmware-88-row-query-input.json.gz';base=load(original_input);rows=[]
 for name in ['88-row-to-missing-root']:
  c=copy.deepcopy(base);c['name']=name;c['composed_sources']=[dict(path=str(original_input),role='original raw DT/literals/wrapper/caller ABI; no completed producer state')]
  a=alloc.fixture(k,kind=2,pages=1,pool=2)
  cells=memory(c['blocks']);overlaps=[]
  for block in a['blocks']:
   address=block['address'];raw=bytes.fromhex(block['data']);same=0
   for j,v in enumerate(raw):
    if address+j in cells:assert cells[address+j]==v,('raw source overlap differs',hex(address+j));same+=1
    else:cells[address+j]=v
   overlaps.append(dict(address=address,bytes=len(raw),identical_overlap_bytes=same))
  c['blocks']=blocks(cells);c['private_ranges']+=a['private_ranges'];c['sptm_allocate_geometry']=a['sptm_allocate_geometry']
  c['composed_sources'].append(dict(producer='sptm_boot_allocate_check.fixture(kind=2,pages=1,pool=2)',role='raw software cursors/metadata/PA-VA rows/backing and immutable diagnostic bytes',attribute=0x2d,overlap_checks=overlaps,native_inventory=False))
  perm.declare_inputs(k,c)
  c['composed_sources'].append(dict(producer='sptm_page_permissions_check.declare_inputs',role='only original immutable shift/mask geometry'))
  c.update(native_boot_admission=False,native_loader_handoff=False,old_LAB_state_imported=False,successful_callee_services=0,
           composition='same software byte Bus; IO/allocator/permission stages retain original caller Frame; C uses own pending arguments')
  rows.append(c)
 return rows

def cached_query(c,w,parent,out):
 old=load(parent/'firmware-88-row-query-input.json.gz');t=load(parent/'firmware-88-row-query-target.json.gz');source=load(parent/'source.json')
 cpu_keys=['entry','registers','sp','initial_q','initial_nzcv','unicorn_cpu_model','profile','software_profile','architecture']
 assert all(c[n]==old[n]for n in cpu_keys)
 oldwords={row[0]:bytes.fromhex(row[1])for row in source['words']}
 assert all(w[pc]==oldwords[pc]for pc in t['trace'])
 recipient=copy.deepcopy(c);proof=replay_read_proof(recipient,t['accesses']);t=copy.deepcopy(t);t['blocks']=recipient['blocks']
 t.update(cached_original_prefix=True,original_source=str(parent/'firmware-88-row-query-target.json.gz'))
 save(out/(c['name']+'-query-read-proof.json'),dict(CPU_keys_equal=cpu_keys,all_executed_words_equal=True,all_ordered_reads_equal=True,accesses=len(proof),original_words_reexecuted=0,reused_words=t['instructions']))
 return t

def raw_stages(c,k,parent,out):
 """Every new original stage receives the preceding original's exact Frame."""
 wi,di,_=io.bind(k);wa,da,_=alloc.bind(k);wp,dp,_=perm.bind(k);targets=[];previous=None
 for label,module,w,d in [('query',io,wi,di),('allocate',alloc,wa,da),('permissions',perm,wp,dp)]:
  q=copy.deepcopy(c)
  if previous:
   f=previous['frame'];q.update(entry=f['pc'],registers=f['x'],sp=f['sp'],initial_q=f['q'],initial_nzcv=f['nzcv']<<28,blocks=copy.deepcopy(previous['blocks']))
   q.pop('stop_pc',None)
  ip=out/(c['name']+'-'+label+'-input.json.gz');tp=out/(c['name']+'-'+label+'-target.json.gz')
  if not ip.exists():compressed(ip,q)
  q=load(ip)
  if not tp.exists():compressed(tp,cached_query(q,wi,parent,out)if label=='query'else module.original(q,w,d))
  t=load(tp)
  if previous:assert t['initial_frame']==previous['frame'],('actual original Frame continuity',label)
  targets.append(t);previous=t
  if label=='query':assert t['frame']['pc']==alloc.ENTRY and t['pending'][-1]['target']==alloc.ENTRY
  if label=='allocate':assert t['frame']['pc']==perm.ENTRY and t['pending'][-1]['target']==perm.ENTRY
 return targets

def reference(lib,c):
 """The C side computes child arguments itself and retains the same cells."""
 cells=memory(c['blocks']);accesses=[];strict=[];events=[];calls=[];stages=[];stage_inputs=[]
 @Read
 def read(_,pc,a,n,out):
  if any(a+j not in cells for j in range(n)):strict.append([1,pc,a,n]);return 0
  raw=bytes(cells[a+j]for j in range(n));out[0]=int.from_bytes(raw,'little');accesses.append(['r',pc,a,n,raw.hex()]);return 1
 @Write
 def write(_,pc,a,n,v):
  if any(a+j not in cells for j in range(n)):strict.append([2,pc,a,n]);return 0
  raw=(v&((1<<(n*8))-1)).to_bytes(n,'little');cells.update(enumerate(raw,a));accesses.append(['w',pc,a,n,raw.hex()]);return 1
 @Action
 def action(_,kind,pc,word,out):events.append(dict(kind=kind,pc=pc,operand=word,known=False));strict.append([3,pc,word,0]);return 0
 @Invoke
 def invoke(_,p,out):
  calls.append(io.vr.pl.serial(p.contents));out.contents.status=4;out.contents.stop=p.contents.target;out.contents.missing=p.contents.target;return 0
 bus=Bus(None,read,read,write,action)
 def run(module,symbol,a):
  before=len(accesses);r=module.Result();stage_inputs.append(copy.deepcopy(a));getattr(lib,symbol)(C.byref(bus),a['entry'],(U*31)(*a['registers']),a['sp'],a['registers'][30],7,invoke,None,C.byref(r));stages.append(dict(result=io.vr.pl.serial(r),accesses=[before,len(accesses)]));return r
 a=io.abi(c);r=run(io,'vm_sptm_io_ranges_reference',a);p=r.pending
 assert r.status==4 and p.target==alloc.ENTRY and p.defined_argument_mask==7
 # The fragment's SP and callee-saved X29 are unchanged. Only the three
 # defined allocator arguments are admitted; no target Frame is consulted.
 x=list(a['registers']);x[25]=B+0x59000;x[27]=B+0x59000;x[30]=p.return_pc
 for j in range(8):
  if p.defined_argument_mask>>j&1:x[j]=p.arguments[j]
 allocator_abi=dict(entry=p.target,registers=x,sp=a['sp'],source='own IO pending arguments plus explicit actual caller ABI')
 r=run(alloc,'vm_sptm_boot_allocate_reference',allocator_abi);p=r.pending
 assert r.status==4 and p.target==perm.ENTRY and p.defined_argument_mask==3
 # Actual87334 frame: SP=callerSP-80, FP=callerSP-10. Permission
 # semantics require X0/X1 and this call ABI; private saved GPRs stay opaque.
 x=list(allocator_abi['registers']);x[29]=allocator_abi['sp']-0x10;x[30]=p.return_pc
 for j in range(8):
  if p.defined_argument_mask>>j&1:x[j]=p.arguments[j]
 permission_abi=dict(entry=p.target,registers=x,sp=allocator_abi['sp']-0x80,source='own allocator pending arguments and actual87334 prologue geometry')
 r=run(perm,'vm_sptm_page_permissions_reference',permission_abi)
 if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
 return dict(status=r.status,stop=r.stop,result=io.vr.pl.serial(r),stages=stages,stage_inputs=stage_inputs,strict=strict,calls=calls,architecture_events=events,accesses=accesses,blocks=blocks(cells),successful_callee_services=0,target_output_parameters_used=False)

def compare(c,ts,g,path):
 private=lambda a:any(lo<=a<hi for lo,hi in c['private_ranges'])
 def beats(rows):return[[m,pc,a+j,min(8,n-j),data[j*2:(j+min(8,n-j))*2]]for m,pc,a,n,data in rows if not private(a)for j in range(0,n,8)]
 ta=beats([row for t in ts for row in t['accesses']]);ga=beats(g['accesses']);diff={}
 if ta!=ga:
  j=next((j for j,(x,y)in enumerate(zip(ta,ga))if x!=y),min(len(ta),len(ga)));diff=dict(index=j,original=ta[max(0,j-2):j+8],C=ga[max(0,j-2):j+8],counts=[len(ta),len(ga)])
 tm,gm=memory(ts[-1]['blocks']),memory(g['blocks']);ram=[hex(a)for a in tm if not private(a)and tm[a]!=gm[a]]
 save(path,dict(accesses=diff,RAM=ram[:24],original_strict=ts[-1]['strict'],C_result=g['result'],C_stage_inputs=g['stage_inputs']))
 assert not diff and not ram,(c['name'],diff,ram[:24])
 final=ts[-1];assert(g['status'],g['stop'],g['strict'])==(final['status'],final['stop'],final['strict'])
 assert g['architecture_events']==[e for t in ts for e in t['architecture_events']]
 for stage,t in zip(g['stages'],ts):
  p=stage['result']['pending']
  if t['pending']:
   raw=t['pending'][-1];assert all(p[n]==raw[n]for n in('pc','target','return_pc'))
   assert all(p['arguments'][j]==raw['arguments'][j]for j in range(8)if p['defined_argument_mask']>>j&1)
  else:assert not p['target']
 def value(a,n):return int.from_bytes(bytes(gm[a+j]for j in range(n)),'little')
 assert value(B+0x59138,4)==88 and value(B+0x59204,4)==1 and value(alloc.META+128*16+2,1)==2
 assert all(gm[alloc.ARENA+128*0x4000+j]==0 for j in range(0x4000))
 assert value(B+0x59130,8)==0xcccccccccccccccc
 assert final['stop']==B+0x8713c and final['strict']==[[1,B+0x8713c,B+0x5bb30,8]]
 return dict(name=c['name'],status='PASS',new_original_words=sum(t['instructions']for t in ts if not t.get('cached_original_prefix')),reused_original_words=sum(t['instructions']for t in ts if t.get('cached_original_prefix')),logical_words=sum(t['instructions']for t in ts),public_accesses=len(ta),RAM_bytes=sum(not private(a)for a in tm),strict=final['strict'],io_count=88,pool2_used=1,kind=2,zero_bytes=0x4000,leaf_slot=g['result']['leaf_slot'],new_pte=g['result']['new_pte'])

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--firmware',type=Path,default=Path('../recovered-artifacts/firmware'));p.add_argument('--parent',type=Path,default=PARENT);p.add_argument('--output',type=Path,default=Path('../../sptm-io-allocate-composed'));p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C');a=p.parse_args();out=a.output;out.mkdir(parents=True,exist_ok=True)
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='real88-row query pending87334 can enter actual allocator and permission/leaf functions on a single fresh input Bus',expected='count88 -> pool2used1/kind2/16KiB zero ->8713C missingroot; no supplied root PA or completed PTE',reject='any raw-input overlap disagreement, CPU/read-proof mismatch, public ordered access/RAM/strict/pending/architecture difference or C parameters taken from target output',native_boot_admission=False,old_LAB_state_imported=False,successful_callee_services=0))
 _,_,source=bind(a.firmware)
 if not(out/'source.json').exists():save(out/'source.json',source)
 ip=out/'inputs.json.gz'
 if not ip.exists():compressed(ip,inputs(a.firmware,a.parent))
 cases=load(ip);targets=[raw_stages(c,a.firmware,a.parent,out)for c in cases]
 if a.targets_only:print([dict(name=c['name'],stages=[dict(words=t['instructions'],reused=t.get('cached_original_prefix',False),stop=hex(t['stop']),strict=t['strict'])for t in ts])for c,ts in zip(cases,targets)]);return
 co=out/a.reference_name;co.mkdir(exist_ok=True);so=co/'reference.so';sources=['sptm_io_ranges.c','sptm_debug_header.c','sptm_boot_allocate.c','sptm_page_permissions.c']
 build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*[str(HERE/s)for s in sources],'-o',str(so)],capture_output=True,text=True);(co/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
 lib=C.CDLL(str(so.resolve()))
 for symbol,module in [('vm_sptm_io_ranges_reference',io),('vm_sptm_boot_allocate_reference',alloc),('vm_sptm_page_permissions_reference',perm)]:getattr(lib,symbol).argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(module.Result)]
 checks=[]
 for c,ts in zip(cases,targets):
  cp=co/(c['name']+'-C.json.gz')
  if not cp.exists():compressed(cp,reference(lib,c))
  checks.append(compare(c,ts,load(cp),co/(c['name']+'-difference.json')))
 result=dict(status='PASS_SAME_BUS_SPTM_IO_ALLOCATOR_PERMISSION',cases=checks,new_original_words=sum(r['new_original_words']for r in checks),reused_original_words=sum(r['reused_original_words']for r in checks),successful_callee_services=0,target_output_parameters_used=False,native_boot_admission=False,old_LAB_state_imported=False)
 save(out/'checks.json',result);save(co/'checks.json',result);print(result)
if __name__=='__main__':main()
