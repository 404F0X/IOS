"""Actual map-create consumes the earlier Bus's crammed zone inventory."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
for d in ('ane_ap_notify','vm_upl_lifetime','typed_heap'):sys.path.insert(0,str(HERE.parent/d))
from driver_shared_resource import B,KC,RETURN
from mmu_runtime_callbacks_check import load,save
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,compressed
from mmu_runtime_environment_check import Call,Invoke
from mmu_runtime_device_chain_check import plain
from abort_range_check import memory,add,put
from early_map_zone_check import original,section
from zone_submap_producer_check import blocks
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
WINDOWS=((0x80d4ed8,0x80d5084),(0x8088eb0,0x8089050),(0x8089564,0x8089ad0),
 (0x8089b54,0x8089d3c),(0x8138c34,0x8138e8c),(0x802f57c,0x802f5d0),(0x7fc6720,0x7fc67bc))
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in'value stop missing width reads writes actions zone stats thread metadata bitmap element bit free_before free_after'.split()]+[('status',C.c_uint),('returned',C.c_uint)]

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
 @Invoke
 def invoke(_,p,out):
  calls.append(plain(p.contents));out.contents.status=4;out.contents.stop=p.contents.target;out.contents.missing=p.contents.target
  strict.append([4,p.contents.target,p.contents.target,0]);return 0
 bus=Bus(None,read,read,write,action);r=Result()
 ret=c['registers'][30]
 if c['entry']==B+0x8089888:
  ret=int.from_bytes(bytes(cells[c['sp']+0x78+j]for j in range(8)),'little')
  assert ret==c['stop_pc'],'actual saved uncached return LR defines this function ABI; live X30 is last inner call'
 lib.vm_early_map_allocate_reference(C.byref(bus),c['entry'],(U*31)(*c['registers']),ret,c['profile'],invoke,None,C.byref(r))
 if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
 return dict(result=plain(r),accesses=accesses,strict=strict,architecture_events=events,calls=calls,blocks=blocks(cells))

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Path('../../vm-early-map-allocate'))
 p.add_argument('--parent',type=Path,default=Path('../../vm-early-map-cram'));p.add_argument('--results',type=Path,default=Path('../..'))
 p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
 p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C');p.add_argument('--case',choices=['native','cache','bit','return','map','seed'],default='native');a=p.parse_args();out=a.output;out.mkdir(exist_ok=True,parents=True);k=KC(a.kernel)
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='actual map-create can consume a real bit from crammed map-zone on that same earlier Bus; no late held-expander state or allocator return is input',
  expected='real bitmap/metadata/count consumption and map fields or exact next live input',ABI='map_create_options(pmapNULL,min0,max100000,options8), independent private stack',
  native_BootArgs=False,native_pmap_supplied=False,foreign_RAM=0,successful_callee_services=0,old_passed_scopes_reexecuted=0))
 cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);words={};decoded={}
 for lo,hi in WINDOWS:
  for pc in range(B+lo,B+hi,4):
   raw=k.word(pc)[0];i=next(cs.disasm(raw,pc));words[pc]=raw;decoded[pc]=(i.mnemonic,i.op_str)
 if not(out/'source.json').exists():save(out/'source.json',dict(windows=WINDOWS,words=[[pc,w.hex(),*decoded[pc]]for pc,w in words.items()],
  public_sources=['vm_map.c:vm_map_create_options','zalloc.c:zalloc_ext,zalloc_item,zone_meta_find_and_clear_bit']))
 ip=out/'input.json.gz'
 if not ip.exists():
  parent=load(a.parent/'checkpoint.json.gz');old=load(a.results/'vm-early-map-zone/consumer-input.json.gz')
  c=copy.deepcopy(old);c.update(name='real-crammed-map-zone-to-map-create',blocks=parent['blocks'],architecture=parent['architecture'],
   retained_initializer_frame=parent['retained_initializer_frame'],retained_initializer_stack=parent['retained_initializer_stack'],
   retained_original_caller=parent['retained_original_caller'],inherited_CPU_profile=parent['cpu_profile'],
   parent_checkpoint=str(a.parent/'checkpoint.json.gz'),new_RAM='new private caller stack only',admissions=[],profile=1)
  c['registers']=parent['frame']['x'];c['registers'][:4]=old['registers'][:4];c['registers'][30]=RETURN
  base=0x8c00000;assert base not in memory(c['blocks']);add(c,base,0x2000);c['sp']=base+0x1f00;c['private_ranges']=[[base,base+0x2000]]
  c['initial_q']=parent['frame']['q'];c['initial_nzcv']=parent['frame']['nzcv']<<28;compressed(ip,c)
 c=load(ip);tp=out/'target.json.gz'
 if not tp.exists():compressed(tp,original(c,words,decoded))
 t=load(tp)
 if a.case!='native':
  suffix='-address-restored'if a.case in('return','map')else''
  ip=out/(a.case+suffix+'-input.json.gz');tp=out/(a.case+suffix+'-target.json.gz')
  if not ip.exists():
   if a.case in('return','map'):
    prior='bit'if a.case=='return'else'return-address-restored';c=load(out/(prior+'-input.json.gz'));t=load(out/(prior+'-target.json.gz'))
   q=copy.deepcopy(c);f=t['frame'];q.update(entry=f['pc'],registers=f['x'],sp=f['sp'],initial_q=f['q'],initial_nzcv=f['nzcv']<<28,blocks=t['blocks'],stop_pc=c['registers'][30])
   if a.case=='seed':
    q=copy.deepcopy(load(a.results/'vm-early-map-zone/corrected-C-declaration-inputs.json.gz')[1])
    q.update(entry=B+0x8138c34,stop_pc=RETURN,ABI='real zone_bootstrap8731784 -> random_bool_init8138C34 on earlier pre-zone ancestor, actual CPU0 state destination; native PRNG input remains absent',
     retained_initializer_frame=None,retained_initializer_stack=[],retained_original_caller=c['retained_original_caller'],
     future_initializer_reference='parent artifacts only, not produced in this earlier seed branch')
    q['registers'][0]=B+0xabe4498;q['registers'][30]=RETURN
   elif a.case=='cache':
    addr=B+0xab2e278;data,proof=section(k,addr,1);assert data==b'\xff'
    add(q,addr,1);put(q,addr,255,1);q['admissions'].append(dict(address=hex(addr),bytes=1,data=data.hex(),source=proof,role='original cold C zone_caching_disabled=-1 declaration, before native random cache exists'))
   elif a.case=='bit':
    q['entry']=B+0x8089604;q['ABI']='explicit post-randomizer interior function ABI at8089604; actual live uncached/map caller stack, no claimed successful PRNG or full allocator entry'
    addr=q['registers'][25];data,proof=section(k,addr,32);assert not any(data)
    assert not any(addr+j in memory(q['blocks'])for j in range(32))
    add(q,addr,32);put(q,addr,0,32);q['admissions'].append(dict(address=hex(addr),bytes=32,source=proof,role='first-use zone_stats_startup C declaration including allocation round-robin0; supplied raw storage, not a randomizer return'))
   elif a.case=='return':
    # Unicorn's faulting LDRB W9,[X9,#6F8] cleared its destination/base in
    # the saved after-fault machine. Reconstruct X9 solely from the immediately
    # preceding actually retired ADRP9884, before issuing the original read.
    assert t['trace'][-2:]==[B+0x8089884,B+0x8089888]
    w=int.from_bytes(words[B+0x8089884],'little');imm=((w>>29)&3)|(((w>>5)&0x7ffff)<<2)
    if imm&(1<<20):imm-=1<<21
    q['registers'][9]=((B+0x8089884)&~4095)+(imm<<12)
    q['fault_register_reconstruction']=dict(register='X9',writer=hex(B+0x8089884),word=hex(w),value=hex(q['registers'][9]),source='last actually retired ADRP, no future target RAM/register input')
    addr=B+0xabe46f8;data,proof=section(k,addr,1);assert data==bytes(1)
    add(q,addr,1);put(q,addr,0,1);q['admissions'].append(dict(address=hex(addr),bytes=1,source=proof,role='cold first-use zone logging disabled declaration; real prior bit consumption is retained'))
    q['stop_pc']=B+0x80d4f14
   else:q['stop_pc']=RETURN
   compressed(ip,q)
  c=load(ip)
  if not tp.exists():compressed(tp,original(c,words,decoded))
  t=load(tp)
 if a.targets_only:print(dict(status='TARGET_STORED',words=t['instructions'],stop=hex(t['stop']),strict=t['strict']));return
 co=out/a.reference_name/a.case;co.mkdir(exist_ok=True,parents=True);so=co/'reference.so'
 build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(HERE/'early_map_allocate.c'),str(HERE.parent/'typed_heap/iomalloc_allocator.c'),'-o',str(so)],capture_output=True,text=True)
 (co/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
 lib=C.CDLL(str(so.resolve()));lib.vm_early_map_allocate_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
 path=co/('C-saved-return-ABI-fixed.json.gz'if a.case=='return'else'C-target.json.gz')
 if not path.exists():compressed(path,reference(lib,c))
 g=load(path);private=lambda a:any(lo<=a<hi for lo,hi in c['private_ranges'])
 def beats(rows):
  return [[mode,pc,addr+j,min(8,n-j),data[j*2:(j+min(8,n-j))*2]]for mode,pc,addr,n,data in rows if not private(addr)for j in range(0,n,8)]
 ga=beats(g['accesses']);ta=beats(t['accesses']);diff={}
 if ga!=ta:
  j=next((j for j,(x,y)in enumerate(zip(ga,ta))if x!=y),min(len(ga),len(ta)))
  diff=dict(index=j,C=ga[max(0,j-2):j+5],original=ta[max(0,j-2):j+5],counts=[len(ga),len(ta)])
 gm,tm=memory(g['blocks']),memory(t['blocks']);ram=[hex(a)for a in gm if not private(a)and gm[a]!=tm[a]]
 save(co/'difference.json',dict(accesses=diff,RAM=ram[:24],C_result=g['result'],original_strict=t['strict']))
 assert not diff,diff
 assert not ram,ram[:16]
 r=g['result'];assert(r['status'],r['stop'])==(t['status'],t['stop'])
 assert g['strict']==t['strict'],(g['strict'],t['strict'])
 assert g['architecture_events']==t['architecture_events']and not t['Device']
 if a.case=='return':assert r['value']==t['frame']['x'][0]
 if a.case=='bit':assert r['element']==t['frame']['x'][24]
 checks=dict(status='PASS_EARLY_MAP_ALLOCATE',new_original_words=t['instructions'],reads=sum(r[0]=='r'for r in ga),writes=sum(r[0]=='w'for r in ga),
  RAM_bytes=sum(not private(a)for a in gm),stop=hex(t['stop']),missing=hex(r['missing']),element=hex(r['element']),bit=r['bit'],
  free_before=r['free_before'],free_after=r['free_after'],old_passed_scopes_reexecuted=0,successful_callee_services=0)
 save(out/(a.case+'-checks.json'),checks)
 compressed(out/(a.case+'-checkpoint.json.gz'),dict(frame=t['frame'],blocks=t['blocks'],architecture=c['architecture'],strict=t['strict'],
  retained_initializer_frame=c['retained_initializer_frame'],retained_initializer_stack=c['retained_initializer_stack'],
  retained_original_caller=c['retained_original_caller'],source_target=tp.name,ABI=c['ABI']))
 print(checks)
if __name__=='__main__':main()
