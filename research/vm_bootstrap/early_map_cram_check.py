"""Changed-input same-Bus early-cram: explicit software DCZID4/EL1 profile."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,subprocess,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
for d in ('ane_ap_notify','vm_upl_lifetime','typed_heap'):sys.path.insert(0,str(HERE.parent/d))
from driver_shared_resource import B,KC,RETURN
from mmu_runtime_callbacks_check import load,save
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,compressed
from mmu_runtime_environment_check import Call,Invoke
from mmu_runtime_device_chain_check import plain
from abort_range_check import memory,add,put
from zone_submap_producer_check import blocks
import object_lock_check as harness
from context_free_check import CPUProfile,Zva
from early_map_zone_check import section
from early_map_inventory_check import replay_read_proof
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM

WINDOWS=((0x8731890,0x8731918),(0x80870f8,0x8087b80),
 (0x802f57c,0x802f5d0),(0x7fc0c00,0x7fc0c80))
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in
  'value stop missing width reads writes actions zone memory size metadata bitmap thread free_elements pages'.split()]+[
  ('status',C.c_uint),('returned',C.c_uint)]

def original(c,words,decoded):
 text=inspect.getsource(harness.original).replace('for _ in range(500):','for _ in range(40000):')
 text=text.replace("if pc==c['registers'][30]:break","if pc==c.get('stop_pc',c['registers'][30]):break")
 marker="    initial=frame()"
 text=text.replace(marker,"""    assert c['cpu_profile']==dict(dczid_el0=4,zva_el1_allowed=True,native_observation=False)
    assert machine.cpr_read(3,3,0,0,7)==4
    assert machine.reg_read(ar.UC_ARM64_REG_PSTATE)>>2&3==1
    zva_seen=set()
"""+marker)
 marker="            data=(value&((1<<(8*n))-1)).to_bytes(n,'little');cells.update(enumerate(data,address));accesses.append(['w',pc,address,n,data.hex()])"
 assert marker in text
 text=text.replace(marker,"""            data=(value&((1<<(8*n))-1)).to_bytes(n,'little')
            if pc==B+0x7fc0c48:
                assert not any(data)
                for j,b in enumerate(data):
                    if address+j not in zva_seen:
                        cells[address+j]=b;accesses.append(['w',pc,address+j,1,'00']);zva_seen.add(address+j)
            else:cells.update(enumerate(data,address));accesses.append(['w',pc,address,n,data.hex()])""")
 marker="        elif op=='paciza':"
 text=text.replace(marker,"""        elif op=='dc':
            assert word==0xd50b7423
            operand=machine.reg_read(GPR[3]);aligned=operand&~63;zva_seen.clear()
            if any(aligned+j not in cells for j in range(64)):
                status=2;missing=aligned;width=64;break
            events.append(dict(kind='dc_zva',pc=pc,word=word,operand=operand,aligned=aligned,bytes=64))
            try:machine.emu_start(pc,0,count=1)
            except Fault:break
"""+marker)
 ns=dict(vars(harness));exec(compile(text,__file__+':actual-ZVA','exec'),ns)
 return ns['original'](c,words,decoded)

def bind(a,k):
 cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);words={};decoded={}
 for lo,hi in WINDOWS:
  for pc in range(B+lo,B+hi,4):
   w=k.word(pc)[0];i=next(cs.disasm(w,pc));words[pc]=w;decoded[pc]=(i.mnemonic,i.op_str)
 if not(a.output/'source.json').exists():
  rows=[[pc,w.hex(),*decoded[pc]]for pc,w in words.items()]
  save(a.output/'source.json',dict(windows=WINDOWS,words=rows,
   public_source='zalloc.c:3905..4095 zcram_and_lock / zone_cram_early',
   original_unknown_CPU_checkpoint=str(a.parent/'checkpoint.json.gz')))
  (a.output/'source.asm').write_text('\n'.join(' '.join(map(str,r))for r in rows)+'\n')
 return words,decoded

def reference(lib,c):
 cells=memory(c['blocks']);accesses=[];strict=[];events=[];calls=[]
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
  assert kind==8 and word&0xffffffe0==0xd538d080
  known='tpidr_el1'in c['architecture'];e=dict(kind=kind,pc=pc,operand=word,known=known)
  if known:e['value']=c['architecture']['tpidr_el1'];out[0]=e['value']
  else:strict.append([3,pc,word,0])
  events.append(e);return int(known)
 @Zva
 def zva(_,pc,word,operand,aligned,n):
  if any(aligned+j not in cells for j in range(n)):strict.append([2,pc,aligned,n]);return 0
  events.append(dict(kind='dc_zva',pc=pc,word=word,operand=operand,aligned=aligned,bytes=n))
  for j in range(n):assert write(None,pc,aligned+j,1,0)
  return 1
 @Invoke
 def invoke(_,p,out):
  calls.append(plain(p.contents));out.contents.status=4;out.contents.stop=p.contents.target;out.contents.missing=p.contents.target
  strict.append([4,p.contents.target,p.contents.target,0]);return 0
 bus=Bus(None,read,read,write,action);r=Result();p=c['cpu_profile'];cpu=CPUProfile(p['dczid_el0'],p['zva_el1_allowed'],zva,None)
 lib.vm_early_map_cram_reference(C.byref(bus),c['entry'],(U*31)(*c['registers']),c['registers'][30],C.byref(cpu),c['profile'],invoke,None,C.byref(r))
 if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
 return dict(result=plain(r),accesses=accesses,strict=strict,architecture_events=events,calls=calls,blocks=blocks(cells))

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Path('../../vm-early-map-cram'))
 p.add_argument('--parent',type=Path,default=Path('../../vm-early-map-inventory'))
 p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
 p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C');a=p.parse_args()
 out=a.output;out.mkdir(exist_ok=True,parents=True);k=KC(a.kernel)
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(
  hypothesis='explicit software zero-block CPU profile permits real static map pages to enter actual zcram metadata/availability algorithm on the earlier sameBus ancestor',
  expected='zero pages, real bitmap/list and availability writers or first strict sameBus missing input; no zone/helper successful callee service',
  CPU=dict(dczid_el0=4,zva_el1_allowed=True,native_observation=False),old_passed_cases_reexecuted=0,foreign_RAM=0,
  unknown_native_CPU_retained=str(a.parent/'checkpoint.json.gz'),retained_initializer='ID16 constructor Frame and stack unchanged'))
 words,decoded=bind(a,k);ip=out/'input.json.gz'
 if not ip.exists():
  c=copy.deepcopy(load(a.parent/'cram-input.json.gz'));c.update(name='actual-map-cram-explicit-CPU',
   cpu_profile=dict(dczid_el0=4,zva_el1_allowed=True,native_observation=False),new_RAM_inputs=0,
   changed_input='new explicit software DCZID4/EL1 zero-block profile; same actual producer/constructor RAM')
  compressed(ip,c)
 c=load(ip);path=out/'target.json.gz'
 if not path.exists():compressed(path,original(c,words,decoded))
 t=load(path)
 # A distinct cold-first-use declaration branch, on the earlier ancestor.
 # Reuse the saved zero/metadata prefix by its ordered read proof; execute
 # only the previously faulting mutex and following instructions.
 full=out/'cold-declarations-input.json.gz'
 if not full.exists():
  q=copy.deepcopy(c);q['name']='actual-map-cram-explicit-CPU-cold-declarations'
  for addr,n,role in[(B+0xabe43b0,16,'zba_mtx first-use S_ZEROFILL declaration'),
   (B+0xab56ae8,8,'zone_pages_wired first-use C declaration')]:
   data,proof=section(k,addr,n);assert not any(data)
   cells=memory(q['blocks']);assert not any(addr+j in cells for j in range(n))
   add(q,addr,n);put(q,addr,0,n);q['admissions'].append(dict(address=hex(addr),bytes=n,role=role,source=proof))
  compressed(full,q)
 q=load(full);joined=out/'cold-declarations-target.json.gz'
 if not joined.exists():
  resume=copy.deepcopy(q);proof=replay_read_proof(resume,t['accesses'])
  save(out/'cold-declarations-prefix-read-proof.json',dict(passed=True,accesses=proof,old_prefix_executed=0))
  f=t['frame'];resume.update(entry=f['pc'],registers=f['x'],sp=f['sp'],initial_q=f['q'],initial_nzcv=f['nzcv']<<28,stop_pc=c['registers'][30])
  compressed(out/'cold-declarations-suffix-input.json.gz',resume)
  tail=original(resume,words,decoded);compressed(out/'cold-declarations-suffix-target.json.gz',tail)
  combined=copy.deepcopy(tail);combined['initial_frame']=t['initial_frame']
  for key in('accesses','architecture_events'):combined[key]=t[key]+tail[key]
  combined['trace']=t['trace'][:-1]+tail['trace'];combined['instructions']+=t['instructions']
  combined['new_suffix_words']=tail['instructions'];compressed(joined,combined)
 c=q;t=load(joined)
 if a.targets_only:print(dict(status='TARGET_STORED',new_words=t['instructions'],stop=hex(t['stop']),strict=t['strict']));return
 co=out/a.reference_name;co.mkdir(exist_ok=True);so=co/'reference.so'
 build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(HERE/'early_map_cram.c'),str(HERE.parent/'vm_upl_lifetime/context_free.c'),'-o',str(so)],capture_output=True,text=True)
 (co/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
 lib=C.CDLL(str(so.resolve()));lib.vm_early_map_cram_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,C.POINTER(CPUProfile),C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
 cp=co/'C-target.json.gz'
 if not cp.exists():compressed(cp,reference(lib,c))
 g=load(cp);private=lambda a:any(lo<=a<hi for lo,hi in c['private_ranges'])
 ga=[r for r in g['accesses']if not private(r[2])];ta=[r for r in t['accesses']if not private(r[2])];diff={}
 if ga!=ta:
  j=next((j for j,(x,y)in enumerate(zip(ga,ta))if x!=y),min(len(ga),len(ta)))
  diff=dict(index=j,C=ga[max(0,j-2):j+6],original=ta[max(0,j-2):j+6],counts=[len(ga),len(ta)])
 gm,tm=memory(g['blocks']),memory(t['blocks']);ram=[hex(a)for a in gm if not private(a)and gm[a]!=tm[a]]
 save(co/'difference.json',dict(accesses=diff,RAM=ram[:24],C_result=g['result'],original_strict=t['strict']))
 assert not diff,diff
 assert not ram,ram[:16]
 r=g['result'];assert(r['status'],r['stop'])==(t['status'],t['stop'])
 assert g['strict']==t['strict'],(g['strict'],t['strict'])
 assert g['architecture_events']==t['architecture_events']and not t['Device']
 checks=dict(status='PASS_EARLY_MAP_CRAM',new_original_words=t['instructions'],reads=sum(r[0]=='r'for r in ga),
  writes=sum(r[0]=='w'for r in ga),RAM_bytes=sum(not private(a)for a in gm),stop=hex(t['stop']),missing=hex(r['missing']),
  free_elements=r['free_elements'],metadata=hex(r['metadata']),bitmap=hex(r['bitmap']),
  DC_ZVA=sum(e.get('kind')=='dc_zva'for e in g['architecture_events']),old_passed_scopes_reexecuted=0,successful_callee_services=0)
 save(out/'checks.json',checks)
 compressed(out/'checkpoint.json.gz',dict(frame=t['frame'],blocks=t['blocks'],architecture=c['architecture'],cpu_profile=c['cpu_profile'],strict=t['strict'],
  retained_initializer_frame=c['retained_initializer_frame'],retained_initializer_stack=c['retained_initializer_stack'],retained_original_caller=c['retained_caller'],
  source_target='cold-declarations-target.json.gz',ABI=c['changed_input'],
  cold_first_use_declarations=c['admissions'][-2:],free_elements=r['free_elements'],pages=r['pages']))
 print(checks)

def restore_checkpoint(directory):
 """Host-only same-Bus restoration; preserves constructor/caller live stacks."""
 c=load(Path(directory)/'checkpoint.json.gz')
 return c,memory(c['blocks']),copy.deepcopy(c['frame']),copy.deepcopy(c['architecture'])
if __name__=='__main__':main()
