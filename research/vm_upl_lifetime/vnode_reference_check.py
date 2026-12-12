"""Actual VFS vnode I/O-reference methods on one explicit component Bus."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess,sys
from pathlib import Path
import page_lifecycle_check as pl
from page_lifecycle_check import B,KC,U,Call,Bus,Invoke,Read,Write,Action,load,save,compressed,memory,put
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'vm_bootstrap'))
RETURN=0x110000;STACK=0x8e00000;SP=STACK+0x3f00
VNODE=B+0x16a00000;THREAD=B+0x16b00000;CPU=THREAD+0x10000
GET=B+0x81a50d4;GETIO=B+0x819df64
PUT=B+0x81a8f78
TRO_PAGE=B+0x16c00000;TRO=TRO_PAGE+0x3fa0;META=B+0x16d00000
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in 'value stop missing width reads writes actions vnode thread iocount holds'.split()]+[
  ('status',C.c_uint),('returned',C.c_uint)]

def fresh():
 c=dict(name='vnode-reference-ordinary-live-component',entry=GET,sp=SP,
  registers=[VNODE]+[0]*29+[RETURN],blocks=[],boundaries=[],method_return=RETURN,
  architecture=dict(tpidr_el1=THREAD),unicorn_cpu_model=3,
  provenance=['explicit live vnode/usecount/iocount and same-thread software function ABI',
   'zero-initialized declared vnode/thread/CPU backing; PAuth-inactive opaque function returns',
   'real methods must acquire/release the lock and change reference state; no successful callee service',
   'native vnode allocation, physical backing and filesystem operations are separate dependencies'])
 for a,n in [(STACK,0x4000),(VNODE,0x300),(THREAD,0x600),(CPU,0x100)]:
  c['blocks'].append(dict(address=a,data=bytes(n).hex()))
 for a,v,n in [(VNODE,0x22000000,4),(VNODE+0x60,1,4),(VNODE+0x64,1,4),
  (THREAD+0x1a0,CPU,8),(THREAD+0x4a0,0x1234,4)]:put(c,a,v,n)
 return c

def pager_input(k,c):
 c=copy.deepcopy(c)
 # The actual startup declaration is threads_ro/zone3/0x60, not uthread.
 # These are explicit software function inputs, before any get/put executes.
 row=META+((TRO>>14)&0xffffffff)*16
 for addr,n in [(TRO_PAGE,0x4000),(B+0x79d3ac0,16),(B+0x79d8850,8),
  (B+0x79d3b18,8),(row,16),(B+0xabed448,4)]:
  c['blocks'].append(dict(address=addr,data=bytes(n).hex()))
 for addr,value,n in [(THREAD+0x3e0,TRO,8),(TRO,THREAD,8),
  (B+0x79d3ac0,TRO_PAGE,8),(B+0x79d3ac8,TRO_PAGE+0x4000,8),
  (B+0x79d8850,0x02aaaaab,4),(B+0x79d8854,0x60,4),(B+0x79d3b18,META,8),(row,3,2)]:put(c,addr,value,n)
 from early_map_zone_check import section
 data,proof=section(k,B+0xabed448,4);put(c,B+0xabed448,int.from_bytes(data,'little'),4)
 c['provenance']+=['thread+0x3e0 is actual thread_ro pointer, projected to vfs_context',
  'explicit software zone3 typed range/metadata and last valid 0x60-byte element; native zone3 allocation is a dependency',
  'reciprocal is UINT32_MAX/0x60+1, as target zone_create_ext computes at 808A800..808A874']
 c['thread_ro_input']=dict(zone=3,element_size=0x60,reciprocal=0x02aaaaab,
  element=hex(TRO),metadata_row=hex(row),startup_record=hex(B+0xac70728),
  declaration=hex(B+0xac15cf8),native_allocator=False)
 c['cold_declarations']=[dict(address=hex(B+0xabed448),data=data.hex(),source=proof,name='vn_dealloc_level')]
 return c

def source(k,entries):
 words={};decoded={};scopes=[];cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
 for entry in entries:
  f=k.function(entry,k.section(entry)['member']);lo=int(f['entry'],16);hi=int(f['end'],16)
  scopes.append(f)
  for pc in range(lo,hi,4):
   w=k.word(pc)[0];i=next(cs.disasm(w,pc));words[pc]=w;decoded[pc]=(i.mnemonic,i.op_str)
 return words,decoded,dict(functions=scopes,words=[[pc,w.hex(),*decoded[pc]]for pc,w in sorted(words.items())])

def geometry_source(k,out):
 path=out/'thread-ro-geometry-source.json'
 if path.exists():return
 from early_map_zone_check import section
 declarations=[]
 for a,n,role in [(B+0xac70728,24,'zone3 startup record'),(B+0xac15cf8,48,'threads_ro startup specification')]:
  data,proof=section(k,a,n);declarations.append(dict(address=hex(a),data=data.hex(),source=proof,role=role))
 cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);words=[]
 for low,high in [(0x808a7f0,0x808a80c),(0x808a868,0x808a878)]:
  for pc in range(B+low,B+high,4):
   raw=k.word(pc)[0];insn=next(cs.disasm(raw,pc));words.append([pc,raw.hex(),insn.mnemonic,insn.op_str])
 save(path,dict(declarations=declarations,words=words,zone=3,element_size=0x60,reciprocal=0x02aaaaab,
  source_files=['osfmk/kern/thread.c:182,348..356','osfmk/kern/thread.h:180..208',
   'bsd/vfs/kpi_vfs.c:1590..1597','osfmk/kern/zalloc.c:9511..9514,9540..9541'],
  new_guest_executions=0,native_thread_ro_allocation=False))

def reference(lib,c,stages):
 cells=memory(c['blocks']);accesses=[];events=[];strict=[];results=[];status=0;stop=RETURN
 @Read
 def read(_,pc,a,n,out):
  if any(a+j not in cells for j in range(n)):strict.append([1,pc,a,n]);return 0
  d=bytes(cells[a+j]for j in range(n));out[0]=int.from_bytes(d,'little');accesses.append(['r',pc,a,n,d.hex()]);return 1
 @Write
 def write(_,pc,a,n,v):
  if any(a+j not in cells for j in range(n)):strict.append([2,pc,a,n]);return 0
  d=(v&((1<<(8*n))-1)).to_bytes(n,'little');cells.update(enumerate(d,a));accesses.append(['w',pc,a,n,d.hex()]);return 1
 @Action
 def action(_,kind,pc,word,out):
  if kind!=8 or word&~31!=0xd538d080 or'tpidr_el1'not in c['architecture']:
   strict.append([3,pc,word,0]);return 0
  out[0]=c['architecture']['tpidr_el1'];events.append(dict(kind=kind,pc=pc,operand=word,value=out[0]));return 1
 @Invoke
 def invoke(_,p,out):
  out.contents.status=4;out.contents.stop=p.contents.target;out.contents.missing=p.contents.target
  strict.append([4,p.contents.target,p.contents.target,0]);return 0
 bus=Bus(None,read,read,write,action)
 for name,entry in stages:
  r=Result();lib.vfs_vnode_reference(C.byref(bus),entry,VNODE,RETURN,1,invoke,None,C.byref(r))
  results.append(dict(name=name,result=pl.serial(r)));status=r.status;stop=r.stop
  if status or not r.returned:break
 if status and not strict:
  r=results[-1]['result'];strict.append([status,r['stop'],r['missing'],r['width']])
 return dict(status=status,stop=stop,strict=strict,results=results,accesses=accesses,architecture_events=events,
  blocks=[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in c['blocks']])

def main():
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
 p.add_argument('--output',type=Path,default=Path('../../vfs-vnode-reference'))
 p.add_argument('--targets-only',action='store_true');p.add_argument('--get-only',action='store_true')
 p.add_argument('--pager',action='store_true');p.add_argument('--reference-name')
 p.add_argument('--put-entry',type=lambda s:int(s,0));a=p.parse_args()
 out=a.output;out.mkdir(parents=True,exist_ok=True)
 pager=a.pager or a.put_entry is not None
 if a.put_entry is not None:assert a.put_entry==PUT,'only exact bound pager entry is implemented'
 entries=[GET,GETIO,B+0x802ca00];stages=[('01-getwithref',GET)]
 if pager:
  entries.extend([PUT,B+0x819e554,B+0x819e1b4,B+0x8090af4])
  stages=[('01-getwithref-pager',GET),('02-put-retained',PUT),('03-put-last-io',PUT),('04-get-after-last-io',GET)]
 k=KC(a.kernel);words,decoded,receipt=source(k,entries)
 if pager:geometry_source(k,out)
 sourcepath=out/('source-get.json'if a.get_only else'source.json')
 if not sourcepath.exists():save(sourcepath,receipt)
 ip=out/('pager-input.json.gz'if pager else'input.json.gz')
 if not ip.exists():
  base=load(out/'input.json.gz')if(out/'input.json.gz').exists()else fresh()
  compressed(ip,pager_input(k,base)if pager else base)
 c=load(ip);previous=None;targets=[]
 for name,entry in stages:
  inp=out/(name+'-input.json.gz');tp=out/(name+'-target.json.gz')
  if not inp.exists():compressed(inp,pl.stage_input(c,previous,entry,[VNODE]+[0]*29+[RETURN],SP))
  if not tp.exists():
   if pager and name=='01-getwithref-pager'and(out/'01-getwithref-target.json.gz').exists():
    from early_map_inventory_check import replay_read_proof
    t=copy.deepcopy(load(out/'01-getwithref-target.json.gz'));extended=load(inp)
    proof=replay_read_proof(extended,t['accesses'])
    assert all(e['value']==c['architecture']['tpidr_el1']for e in t['architecture_events'])
    save(out/'pager-get-prefix-read-proof.json',dict(passed=True,accesses=proof,original_words_reexecuted=0,
     source='01-getwithref-target.json.gz',new_inputs='pager-input.json.gz'))
    t['blocks']=extended['blocks'];t['cached_original_prefix']=True;compressed(tp,t)
   else:compressed(tp,pl.raw(load(inp),words,decoded))
  t=load(tp);targets.append(t);previous=t
  if t['status']:break
 if a.targets_only:
  print(dict(status='TARGETS_SAVED',stages=len(targets),words=sum(t['instructions']for t in targets),stop=hex(targets[-1]['stop']),strict=targets[-1]['strict']));return
 co=out/(a.reference_name or('C-pager'if pager else'C'));co.mkdir(exist_ok=True);so=co/'reference.so'
 build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*[str(HERE/(n+'.c'))for n in ['vnode_reference','page_release','delayed_queue','delayed_work']],'-o',str(so)],capture_output=True,text=True)
 (co/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
 lib=C.CDLL(str(so.resolve()));lib.vfs_vnode_reference.argtypes=[C.POINTER(Bus),U,U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
 cp=co/'C-target.json.gz'
 if not cp.exists():compressed(cp,reference(lib,c,stages))
 g=load(cp);last=targets[-1]
 private=lambda a:STACK<=a<STACK+0x4000
 def beats(rows):return[[mode,pc,addr+j,min(8,n-j),data[j*2:(j+min(8,n-j))*2]]for mode,pc,addr,n,data in rows if not private(addr)for j in range(0,n,8)]
 ga=beats(g['accesses']);ta=beats([row for t in targets for row in t['accesses']]);difference={}
 if ga!=ta:
  j=next((j for j,(x,y)in enumerate(zip(ga,ta))if x!=y),min(len(ga),len(ta)))
  difference=dict(index=j,C=ga[max(0,j-2):j+6],original=ta[max(0,j-2):j+6],counts=[len(ga),len(ta)])
 gm,tm=memory(g['blocks']),memory(last['blocks']);ram=[hex(a)for a in gm if not private(a)and gm[a]!=tm[a]]
 save(co/'difference.json',dict(accesses=difference,RAM=ram[:24],C=g['results'],original_strict=last['strict']))
 assert not difference,difference
 assert not ram,ram[:24]
 assert(g['status'],g['stop'],g['strict'])==(last['status'],last['stop'],last['strict'])
 assert g['architecture_events']==[e for t in targets for e in t['architecture_events']]
 if not last['status']:
  assert len(g['results'])==len(targets)==len(stages)
  for result,target in zip(g['results'],targets):
   r=result['result'];assert(r['value'],r['returned'],r['stop'])==(target['frame']['x'][0],1,target['stop'])
 value=lambda a,n:int.from_bytes(bytes(tm[a+j]for j in range(n)),'little')
 checks=dict(status='PASS_VNODE_REFERENCE_METHODS'if not last['status']else'PASS_EXACT_VNODE_BOUNDARY',words=sum(t['instructions']for t in targets),stages=len(targets),
  new_original_words=sum(t['instructions']for t in targets if not t.get('cached_original_prefix')),
  reads=sum(x[0]=='r'for x in ga),writes=sum(x[0]=='w'for x in ga),RAM_bytes=sum(not private(a)for a in gm),
  iocount=value(VNODE+0x64,4),usecount=value(VNODE+0x60,4),holds=value(VNODE+0xb4,4),mutex=hex(value(VNODE+8,8)),preemption=value(THREAD+0x1a8,4),
  stop=hex(last['stop']),strict=last['strict'],native_vnode_allocator=False,successful_callee_services=0,old_passed_scopes_reexecuted=0)
 save(co/'checks.json',checks);save(out/('pager-checks.json'if pager else'checks.json'),checks)
 compressed(out/('pager-checkpoint.json.gz'if pager else'checkpoint.json.gz'),dict(frame=last['frame'],blocks=last['blocks'],architecture=c['architecture'],checks=checks));print(checks)

if __name__=='__main__':main()
