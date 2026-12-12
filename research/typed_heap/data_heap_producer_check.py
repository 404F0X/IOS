"""Real permanent-zone prerequisite on the complete early-map component Bus."""
from __future__ import annotations
import argparse,copy,ctypes as C,sys,subprocess,inspect
from pathlib import Path
HERE=Path(__file__).resolve().parent
for d in('vm_bootstrap','vm_upl_lifetime','ane_ap_notify'):sys.path.insert(0,str(HERE.parent/d))
from driver_shared_resource import B,KC,RETURN,sign,auth
from mmu_runtime_callbacks_check import load,save
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,compressed
from mmu_runtime_environment_check import Call,Invoke
from mmu_runtime_device_chain_check import plain
from abort_range_check import memory,add,put
from early_map_zone_check import section,Result as Zone
from early_map_constructor_check import AUTH,PAC,original
from zone_submap_producer_check import blocks
import vnode_reference_check as vr

ENTRY=B+0x8731b5c;ZONE=B+0xab61000;STACK=0x9800000;SP=STACK+0x3f00
class Result(C.Structure):
 _fields_=[('constructor',Zone),('pending',Call)]+[(n,U)for n in 'value stop missing width reads writes actions zone stats thread'.split()]+[('status',C.c_uint),('returned',C.c_uint)]

class VA(C.Structure):
 _fields_=[(n,U)for n in 'runs pages guards mask lead bytes random_calls counter'.split()]+[('samples',U*64),('key',C.c_ubyte*32),('value',C.c_ubyte*32)]
class ExpandResult(C.Structure):
 _fields_=[('execution',Result),('placement',VA)]+[(n,U)for n in 'first submap kma context sp prefix_accesses'.split()]
def bind(k):
 words,decoded,receipt=vr.source(k,[B+0x808a2f8,B+0x808adb0,B+0x802fb84,B+0x802f57c,B+0x8085140])
 for pc in range(ENTRY,ENTRY+0x28,4):
  raw=k.word(pc)[0];i=next(vr.Cs(vr.CS_ARCH_ARM64,vr.CS_MODE_ARM).disasm(raw,pc));words[pc]=raw;decoded[pc]=(i.mnemonic,i.op_str)
 receipt['words']=[[pc,w.hex(),*decoded[pc]]for pc,w in sorted(words.items())]
 receipt.update(callback='actual compiler block79D3C38 field+10 ->808ADB0, inherited early-map software LAB IA; no foreign runtime pointers',
  existing_shared_prefix='vm_early_map_zone_reference through808A6E4, then actual permanent flag/callback tail',
  missing_heap_prerequisite='zone1 permanent slab inventory; zone15..18 stock does not satisfy it',
  native_order='vm_map_init incomplete at87351A0; native zone_init remains after BootArgs/kernel_map/metadata')
 return words,decoded,receipt

def initial(a,k):
 parent=load(a.parent/'checkpoint.json.gz');f=parent['frame'];c=dict(name='same-early-map-real-permanent-zone-unknown-IA',
  entry=ENTRY,registers=list(f['x']),sp=SP,initial_q=f['q'],initial_nzcv=f['nzcv']<<28,blocks=copy.deepcopy(parent['blocks']),
  architecture=copy.deepcopy(parent['architecture']),profile=1,software_IA_auth=False,stop_pc=ENTRY+0x28,
  private_ranges=[[STACK,STACK+0x4000]],parent_checkpoint=str(a.parent/'checkpoint.json.gz'),admissions=[],
  retained_vm_map_init_frame=parent['retained_vm_map_init_frame'],retained_vm_map_init_strict=parent['retained_vm_map_init_strict'],
  successful_callee_services=0,foreign_RAM=0,old_scopes_reexecuted=0,
  ABI='independent actual zone_init permanent-call block on same earlier map Bus; native startup ordering remains pending')
 c['registers'][30]=RETURN;add(c,STACK,0x4000)
 # Immutable target compiler policy/fixup only; no completed producer RAM.
 addr=B+0x79d69ac;data,proof=section(k,addr,4);cells=memory(c['blocks']);assert not any(addr+j in cells for j in range(4))
 add(c,addr,4);put(c,addr,int.from_bytes(data,'little'),4);c['admissions'].append(dict(address=hex(addr),data=data.hex(),source=proof,role='reserved zone1 compiler-security declaration'))
 record=load(a.results/'typed-permanent-zone-init/source.json')['callback']
 assert (int(record['target'],16)if isinstance(record['target'],str)else record['target'])==B+0x808adb0
 field=B+0x79d3c48;pointer=sign(B+0x808adb0,field,'IA');add(c,field,8);put(c,field,pointer,8)
 c['admissions'].append(dict(address=hex(field),data=pointer.to_bytes(8,'little').hex(),role='actual immutable format8 relocation signed in inherited early-map software IA domain',format8=record,native_key=False))
 return c

def after(c,t,**changes):
 f=t['frame'];q=copy.deepcopy(c);q.update(entry=f['pc'],registers=f['x'],sp=f['sp'],initial_q=f['q'],initial_nzcv=f['nzcv']<<28,blocks=t['blocks']);q.update(changes);return q

def reference(lib,c):
 cells=memory(c['blocks']);accesses=[];events=[];strict=[];calls=[]
 @Read
 def rd(_,pc,a,n,out):
  if any(a+j not in cells for j in range(n)):strict.append([1,pc,a,n]);return 0
  d=bytes(cells[a+j]for j in range(n));out[0]=int.from_bytes(d,'little');accesses.append(['r',pc,a,n,d.hex()]);return 1
 @Write
 def wr(_,pc,a,n,v):
  if any(a+j not in cells for j in range(n)):strict.append([2,pc,a,n]);return 0
  d=(v&((1<<(8*n))-1)).to_bytes(n,'little');cells.update(enumerate(d,a));accesses.append(['w',pc,a,n,d.hex()]);return 1
 @Action
 def action(_,kind,pc,word,out):
  assert kind==8 and word&~31==0xd538d080
  known='tpidr_el1'in c['architecture'];e=dict(kind=kind,pc=pc,operand=word,known=known)
  if known:out[0]=c['architecture']['tpidr_el1'];e['value']=out[0]
  else:strict.append([3,pc,word,0])
  events.append(e);return int(known)
 @AUTH
 def authenticate(_,pc,word,pointer,modifier,out):
  if not c['software_IA_auth']:return 0
  out[0]=auth(word,pointer,modifier);events.append(dict(kind='pauth',pc=pc,word=word,pointer=pointer,modifier=modifier,value=out[0]));return 1
 @Invoke
 def invoke(_,p,out):
  calls.append(plain(p.contents));out.contents.status=4;out.contents.stop=p.contents.target;out.contents.missing=p.contents.target
  strict.append([4,p.contents.target,p.contents.target,0]);return 0
 bus=Bus(None,rd,rd,wr,action);r=ExpandResult()if c.get('expand_reference')else Result();p=PAC(None,authenticate)
 if c.get('expand_reference'):
  lib.typed_data_heap_expand_reference(C.byref(bus),(U*31)(*c['registers']),c['sp'],c['stop_pc'],c['profile'],invoke,None,C.byref(r));state=r.execution
 else:
  lib.typed_data_heap_producer_reference(C.byref(bus),c['entry'],(U*31)(*c['registers']),c['sp'],c['stop_pc'],C.byref(p),c['profile'],invoke,None,C.byref(r));state=r
 if state.status and not strict:strict.append([state.status,state.stop,state.missing,state.width])
 return dict(result=plain(r),accesses=accesses,architecture_events=events,strict=strict,calls=calls,blocks=blocks(cells))

def compare(co,c,g,t):
 private=lambda a:any(lo<=a<hi for lo,hi in c['private_ranges'])
 ga=[r for r in g['accesses']if not private(r[2])];ta=[r for r in t['accesses']if not private(r[2])];diff={}
 if ga!=ta:
  j=next((j for j,(x,y)in enumerate(zip(ga,ta))if x!=y),min(len(ga),len(ta)))
  diff=dict(index=j,C=ga[max(0,j-3):j+7],original=ta[max(0,j-3):j+7],counts=[len(ga),len(ta)])
 gm,tm=memory(g['blocks']),memory(t['blocks']);ram=[hex(a)for a,v in gm.items()if not private(a)and tm[a]!=v]
 save(co/(c['name']+'-difference.json'),dict(accesses=diff,RAM=ram[:24],C_result=g['result'],target_strict=t['strict']))
 assert not diff,(c['name'],diff)
 assert not ram,(c['name'],ram[:24])
 r=g['result'];assert(r['status'],r['stop'],g['strict'])==(t['status'],t['stop'],t['strict']),(c['name'],r,g['strict'],t['strict'])
 assert g['architecture_events']==t['architecture_events'],(c['name'],'architecture')
 if r['pending']['target']:
  p=r['pending'];f=t['frame'];assert(p['target'],p['return_pc'])==(t['stop'],f['x'][30])
  for j in range(8):
   if p['defined_argument_mask']&(1<<j):assert p['arguments'][j]==f['x'][j]
 if not t['status']:assert r['returned']and r['value']==t['frame']['x'][0]
 return dict(name=c['name'],status='PASS',words=t['instructions'],ordered_public_accesses=len(ga),RAM_bytes=sum(not private(a)for a in gm),stop=hex(t['stop']),strict=t['strict'])

def prefix_proof(out,full,t0):
 cells=memory(full['blocks']);reads=writes=0
 for mode,pc,addr,n,h in t0['accesses']:
  data=bytes.fromhex(h);assert all(addr+j in cells for j in range(n))
  if mode=='r':assert bytes(cells[addr+j]for j in range(n))==data;reads+=1
  else:cells.update(enumerate(data,addr));writes+=1
 for e in t0['architecture_events']:assert e['known']and e['value']==full['architecture']['tpidr_el1']
 save(out/'constructor-prefix-read-proof.json',dict(status='PASS_ALL_ORDERED_READS_AND_ARCHITECTURE',reads=reads,writes=writes,cached_words_not_reexecuted=t0['instructions'],all_private_stack_reads_included=True,foreign_RAM=0))
def expand_original(c,k,path):
 # Existing complete per-word PRNG oracle; add only this real expander and
 # ticket unlock to its code binding. No foreign state or result is loaded.
 import early_map_prng_check as prng
 text=inspect.getsource(prng.original)
 text=text.replace('entries={0x81383c4,','entries={0x808534c,0x802f57c,0x81383c4,')
 text=text.replace('  if not allowed:return False','  allowed &= not (B+0x79d3b40 <= a < B+0x79d3b78)\n  if not allowed:return False')
 text=text.replace('first=frame();retired=0','first=frame();before=first;retired=0').replace('op,args=decoded[pc];','before=frame();op,args=decoded[pc];').replace('initial_frame=first,frame=final,','initial_frame=first,frame=final,strict_before_frame=before,')
 ns=dict(vars(prng));exec(compile(text,__file__+':sameBus-expander-CPU','exec'),ns)
 return ns['original'](c,k,path)

def expand(a,k):
 out=a.output
 if not(out/'expand-experiment.json').exists():save(out/'expand-experiment.json',dict(
  hypothesis='actual zone1 empty-head branch enters the expander on its retained caller-owned ticket; determine its real earlyboot/steal versus VM/submap path on this Bus',
  expected='create its actual context, balance unlock, consume inherited DRBG if requested, then stop on the first absent resource; no page/BootArgs/kernel_map admission',
  reject='changed saved caller Frame/SP/args, supplied allocation result, foreign live state or unexplained C persistent-state mismatch',
  input='allocator-target.json.gz actual808534C Frame; no prior scope executes again',
  immutable_policy='target readonly constants/actual format8 fixups only, inherited software IA and BTI-disabled crypto profile',old_passed_scopes_reexecuted=0))
 ip=out/'expand-input.json.gz';tp=out/'expand-target.json.gz'
 if not ip.exists():
  old=load(out/'allocator-input.json.gz');t=load(out/'allocator-target.json.gz');assert t['stop']==B+0x808534c
  c=after(old,t,name='actual-zone1-expander-from-real-name-allocator',cold_crypto_image=True,software_BTI_disabled=True)
  assert c['sp']==t['frame']['sp']and c['registers']==t['frame']['x']
  compressed(ip,c)
 c=load(ip)
 if not tp.exists():expand_original(c,k,tp)
 t=load(tp)
 save(out/'expand-source.json',dict(functions=t['source_functions'],words=[[pc,k.word(pc)[0].hex()]for lo,hi in t['source_functions']for pc in range(lo,hi,4)],
  actual_entry=t['initial_frame'],source='same exact target KC code; PRNG oracle/crypto code reused without any foreign Bus',immutable_admissions=t['image_admissions']))
 if a.targets_only:
  print(dict(status='NEW_EXPAND_TARGET_SAVED',words=t['instructions'],stop=hex(t['stop']),strict=t['strict']));return
 ci=out/'expand-C-input.json.gz'
 if not ci.exists():
  q=copy.deepcopy(c);q.update(blocks=t['initial_image_blocks'],expand_reference=True);compressed(ci,q)
 c=load(ci);co=out/a.reference_name/'expand';co.mkdir(exist_ok=True,parents=True);so=co/'reference.so'
 units=[HERE/'data_heap_producer.c',HERE.parent/'vm_bootstrap/early_map_zone.c',HERE/'iomalloc_allocator.c',HERE.parent/'vm_bootstrap/permanent_inventory_readable.c']
 b=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*map(str,units),'-o',str(so)],capture_output=True,text=True);(co/'build.log').write_text(b.stdout+b.stderr);assert not b.returncode,b.stderr
 lib=C.CDLL(str(so.resolve()));lib.typed_data_heap_expand_reference.argtypes=[C.POINTER(Bus),C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(ExpandResult)]
 cp=co/'C-target.json.gz'
 if not cp.exists():compressed(cp,reference(lib,c))
 g=load(cp);r=g['result'];e=r['execution'];context=c['sp']-0xe0
 private=lambda a:any(lo<=a<hi for lo,hi in c['private_ranges'])and not context<=a<context+24
 gp=[x for x in g['accesses'][:r['prefix_accesses']]if not private(x[2])]
 boundary=next(j for j,row in enumerate(t['accesses'])if B+0x81383c4<=row[1]<B+0x8138c34)
 tp=[x for x in t['accesses'][:boundary]if not private(x[2])]
 diff={}
 if gp!=tp:
  j=next((j for j,(x,y)in enumerate(zip(gp,tp))if x!=y),min(len(gp),len(tp)));diff=dict(index=j,C=gp[max(0,j-2):j+7],original=tp[max(0,j-2):j+7],counts=[len(gp),len(tp)])
 gm,tm=memory(g['blocks']),memory(t['blocks']);ram=[hex(a)for a,v in gm.items()if not private(a)and tm[a]!=v]
 save(co/'difference.json',dict(prefix_accesses=diff,RAM=ram[:32],C_result=r,target_strict=t['strict']))
 assert not diff,diff
 assert not ram,ram[:32]
 assert(e['status'],e['stop'],g['strict'])==(t['status'],t['stop'],t['strict']),(e,g['strict'],t['strict'])
 assert g['architecture_events']==t['architecture_events'],(g['architecture_events'],t['architecture_events'])
 value=lambda a,n:int.from_bytes(bytes(tm[a+j]for j in range(n)),'little')
 p=r['placement'];frame=t['strict_before_frame'];local=frame['sp']
 for offset,expected in [(0x84,r['kma']),(0x94,p['lead']),(0x98,p['pages']),(0xa0,p['guards']),(0xc0,p['runs'])]:assert value(local+offset,4)==expected,(hex(offset),value(local+offset,4),expected)
 assert frame['x'][26]==p['mask']and frame['x'][21]==p['bytes']and frame['x'][27]==0
 no_steal_or_cram=not any(B+pc in t['trace']for pc in(0x8106340,0x8731890,0x80870f8));assert no_steal_or_cram
 checks=dict(status='PASS_ACTUAL_ZONE1_EXPANDER_TO_MISSING_VM_SUBMAP',new_original_words=t['instructions'],ordered_public_prefix_accesses=len(gp),
  full_applicable_RAM_bytes=sum(not private(a)for a in gm),escaped_expander_context=[hex(context),hex(context+24)],context_bytes=bytes(tm[context+j]for j in range(24)).hex(),
  placement={n:p[n]for n in 'runs pages guards mask lead bytes random_calls counter'.split()},first_random=hex(r['first']),KMA=hex(r['kma']),
  stop=hex(e['stop']),strict=t['strict'],thread_options=value(e['thread']+0xc0,2),preemption=value(e['thread']+0x1a8,4),
  crypto_access_comparison='existing independent SHA256/HMAC/DRBG and guard algorithm; complete persistent RAM and real geometry, not inner crypto memory beats',
  no_steal_or_cram_before_VM=no_steal_or_cram,foreign_RAM=0,successful_callee_services=0,old_passed_scopes_reexecuted=0)
 save(out/'expand-checks.json',checks);compressed(out/'expand-checkpoint.json.gz',dict(frame=t['strict_before_frame'],blocks=t['blocks'],architecture=c['architecture'],retained_allocator_frame=t['initial_frame'],retained_vm_map_init_frame=c['retained_vm_map_init_frame'],retained_vm_map_init_strict=c['retained_vm_map_init_strict'],check=checks));print(checks)
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--results',type=Path,default=Path('../..'));p.add_argument('--parent',type=Path,default=Path('../../vm-early-map-runtime'))
 p.add_argument('--output',type=Path,default=Path('../../typed-data-heap-producer'));p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
 p.add_argument('--expand',action='store_true');p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C');a=p.parse_args();out=a.output;out.mkdir(exist_ok=True,parents=True)
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(
  hypothesis='existing same-Bus reserved defaults and startup stats can produce real zone1 permanent identity/callback, the earliest missing prerequisite for data/shared heap name allocation',
  expected='actual permanent callback sets flag100 and esize1, publishes zone1 self with balanced locks; subsequent10B name request needs real permanent expansion inventory',
  reject='any changed cached prefix read, foreign runtime RAM/CPU/PAC, fabricated zone/slab or allocator return, or C ordered-state mismatch',
  parent='complete early-map component Bus; original vm_map_init remains pending87351A0; no native BootArgs/kernel_map completion',
  old_passed_scopes_reexecuted=0,native_boot_order=False,successful_callee_services=0))
 k=KC(a.kernel)
 if a.expand:expand(a,k);return
 words,decoded,receipt=bind(k)
 if not(out/'source.json').exists():save(out/'source.json',receipt)
 ip=out/'input.json.gz'
 if not ip.exists():compressed(ip,initial(a,k))
 c=load(ip);strict_path=out/'unknown-IA-target.json.gz'
 if not strict_path.exists():compressed(strict_path,original(c,words,decoded))
 t0=load(strict_path);full=copy.deepcopy(c);full.update(name='same-early-map-real-permanent-zone-callback',software_IA_auth=True)
 suffix_path=out/'callback-suffix-target.json.gz'
 if not suffix_path.exists():
  resumed=after(full,t0);compressed(out/'callback-suffix-input.json.gz',resumed);compressed(suffix_path,original(resumed,words,decoded))
 if not(out/'constructor-prefix-read-proof.json').exists():prefix_proof(out,full,t0)
 suffix=load(suffix_path);joined=copy.deepcopy(suffix);joined['initial_frame']=t0['initial_frame']
 for key in('accesses','architecture_events'):joined[key]=t0[key]+suffix[key]
 joined['trace']=t0['trace'][:-1]+suffix['trace'];joined['instructions']+=t0['instructions']
 if not(out/'constructor-target.json.gz').exists():compressed(out/'constructor-target.json.gz',joined)
 ai=out/'allocator-input.json.gz'
 if not ai.exists():
  ac=after(full,joined,name='real-permanent-zone-first10B-name-request',entry=B+0x8085140,sp=SP,stop_pc=RETURN)
  ac['registers']=[ZONE,10,0]+[0]*27+[RETURN];compressed(ai,ac)
 ac=load(ai);at=out/'allocator-target.json.gz'
 if not at.exists():compressed(at,original(ac,words,decoded))
 targets=[t0,joined,load(at)];inputs=[c,full,ac]
 if a.targets_only:print([dict(name=c['name'],words=t['instructions'],stop=hex(t['stop']),strict=t['strict'])for c,t in zip(inputs,targets)]);return
 co=out/a.reference_name;co.mkdir(exist_ok=True);so=co/'reference.so'
 units=[HERE/'data_heap_producer.c',HERE.parent/'vm_bootstrap/early_map_zone.c',HERE/'iomalloc_allocator.c',HERE.parent/'vm_bootstrap/permanent_inventory_readable.c']
 b=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*map(str,units),'-o',str(so)],capture_output=True,text=True);(co/'build.log').write_text(b.stdout+b.stderr);assert not b.returncode,b.stderr
 lib=C.CDLL(str(so.resolve()));lib.typed_data_heap_producer_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,U,C.POINTER(PAC),C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
 rows=[]
 for c,t in zip(inputs,targets):
  cp=co/(c['name']+'-C.json.gz')
  if not cp.exists():compressed(cp,reference(lib,c))
  rows.append(compare(co,c,load(cp),t))
 value=lambda a,n:int.from_bytes(bytes(memory(joined['blocks'])[a+j]for j in range(n)),'little')
 checks=dict(status='PASS_REAL_PERMANENT_ZONE_UPSTREAM_PRODUCER',cases=rows,new_original_words=t0['instructions']+suffix['instructions']+targets[-1]['instructions'],
  zone=hex(value(ZONE,8)),stats=hex(value(ZONE+8,8)),flags=hex(value(ZONE+0x3c,4)),element_size=value(ZONE+0x34,2),
  old_passed_scopes_reexecuted=0,foreign_RAM=0,successful_callee_services=0,kh_zstart_produced=False,native_BootArgs=False,native_kernel_map=False)
 save(out/'checks.json',checks);compressed(out/'checkpoint.json.gz',dict(frame=joined['frame'],blocks=joined['blocks'],architecture=c['architecture'],retained_vm_map_init_frame=full['retained_vm_map_init_frame'],retained_vm_map_init_strict=full['retained_vm_map_init_strict'],check=checks));print(checks)
if __name__=='__main__':main()







