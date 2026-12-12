"""Only the saved ID16 constructor suffix, true callbacks, ID17/18 and cram call."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,struct,subprocess,sys,types
from pathlib import Path
HERE=Path(__file__).resolve().parent
for d in ('ane_ap_notify','vm_upl_lifetime','typed_heap'):sys.path.insert(0,str(HERE.parent/d))
sys.path.insert(0,str(HERE.parents[1]))
from driver_shared_resource import B,KC,RETURN,PROFILE,auth,sign
from mmu_runtime_callbacks_check import load,save
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,compressed
from mmu_runtime_environment_check import Call,Invoke
from mmu_runtime_device_chain_check import plain
from abort_range_check import memory,add,put
from early_map_zone_check import section,Result as ZoneResult
from zone_submap_producer_check import blocks
from kernelcache_image import format8_members
from rebind_21g93 import commands
import object_lock_check as harness
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM

AUTH=C.CFUNCTYPE(C.c_int,C.c_void_p,U,C.c_uint32,U,U,C.POINTER(U))
class PAC(C.Structure):_fields_=[('opaque',C.c_void_p),('authenticate',AUTH)]
class Result(C.Structure):
 _fields_=[('zone',ZoneResult),('pending',Call)]+[(n,U)for n in
  'value stop missing width reads writes actions published_mask'.split()]+[('status',C.c_uint),('returned',C.c_uint)]
WINDOWS=((0x808a2f8,0x808aa10),(0x808aa10,0x808aaa4),
 (0x802fb84,0x802fbd0),(0x802f57c,0x802f5d0),(0x87350ec,0x873514c),
 (0x80cc058,0x80cc090))

def original(c,words,decoded):
 text=inspect.getsource(harness.original).replace('for _ in range(500):','for _ in range(20000):')
 text=text.replace("if pc==c['registers'][30]:break","if pc==c.get('stop_pc',c['registers'][30]):break")
 marker="        elif op=='paciza':"
 assert marker in text
 text=text.replace(marker,"""        elif op=='blraa':
            pointer=machine.reg_read(GPR[word>>5&31]);modifier=machine.reg_read(GPR[word&31])
            if not c.get('software_IA_auth',False):status=3;missing=word;break
            target=auth(word,pointer,modifier)
            events.append(dict(kind='pauth',pc=pc,word=word,pointer=pointer,modifier=modifier,value=target))
            machine.reg_write(ar.UC_ARM64_REG_LR,pc+4);machine.reg_write(ar.UC_ARM64_REG_PC,target)
"""+marker)
 ns=dict(vars(harness),auth=auth);exec(compile(text,__file__+':real-BLRAA','exec'),ns)
 return ns['original'](c,words,decoded)

def inputs(a,k):
 # This is the earlier pre-cram ancestor. Do not use the later successful ID15
 # cramming output and then initialize ID16/17/18 behind its startup order.
 parent=load(a.parent/'cram-input.json.gz');f=parent['retained_initializer_frame']
 c=copy.deepcopy(parent);c.update(name='ID16-resume-before-first-cram-unknown-IA',entry=f['pc'],
  registers=f['x'],sp=f['sp'],initial_q=f['q'],initial_nzcv=f['nzcv']<<28,
  software_IA_auth=False,stop_pc=B+0x8731890,old_scope_reexecuted=0,foreign_RAM=0,successful_callee_services=0,
  source_parent=str(a.parent/'cram-input.json.gz'),
  private_ranges=[[f['sp']-0x100,f['sp']+0x90]],
  ordering='retained ID16 constructor from pre-cram ancestor; phase5 was already read; ID15 cramming has not run')
 assert c['entry']==B+0x808a8b8 and c['registers'][8]==5
 # Original compiler-security declarations and explicit unpatched early-CPU
 # file initializer. The latter is an independent cold-file component input,
 # not a claimed native runtime topology publication.
 for address,n,role in[(B+0x79d69e8,12,'reserved IDs16..18 compiler security initializers'),
  (B+0x7a65240,4,'explicit cold-file ml_early_cpu_max_number value; native topology unknown')]:
  raw,proof=section(k,address,n);cells=memory(c['blocks'])
  assert not any(address+j in cells for j in range(n))
  add(c,address,n);put(c,address,int.from_bytes(raw,'little'),n)
  c['admissions'].append(dict(address=hex(address),bytes=n,data=raw.hex(),role=role,source=proof))
 # The outer KC format8 walker uses file-relative cache addresses (same
 # binding as avd/general_descriptor_build.image_binding), not a costly
 # section search for every link in every chained-fixup page.
 base=next(struct.unpack_from('<Q',k.raw,pos+24)[0]for cmd,pos,_ in commands(k.raw,0)
  if cmd==0x19 and struct.unpack_from('<Q',k.raw,pos+40)[0]==0)
 fixups=format8_members(types.SimpleNamespace(data=k.raw,read=lambda address,n:k.raw[address-base:address-base+n]),cache_base=base)
 records=[]
 for address in (B+0x79d6768,B+0x79d67a8):
  record=fixups[address];assert(record['auth'],record['addrdiv'],record['key'],record['diversity'])==(1,1,0,0)
  pointer=sign(record['target'],address,'IA');add(c,address,8);put(c,address,pointer,8)
  records.append(dict(field=hex(address),format8=record,signed_pointer=hex(pointer),modifier=hex(address)))
 c['PAC']=copy.deepcopy(PROFILE);c['software_loader_fixups']=records
 c['native_callback_pointer_and_key_unknown']=True
 q=copy.deepcopy(c);q.update(name='ID16-through-ID18-real-callbacks-software-IA',software_IA_auth=True)
 return c,q

def after(c,t):
 f=t['frame'];q=copy.deepcopy(c);q.update(entry=f['pc'],registers=f['x'],sp=f['sp'],
  initial_q=f['q'],initial_nzcv=f['nzcv']<<28,blocks=t['blocks']);return q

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
 @AUTH
 def authenticate(_,pc,word,pointer,modifier,out):
  if not c.get('software_IA_auth'):return 0
  value=auth(word,pointer,modifier);out[0]=value
  events.append(dict(kind='pauth',pc=pc,word=word,pointer=pointer,modifier=modifier,value=value));return 1
 @Invoke
 def invoke(_,p,out):
  calls.append(plain(p.contents));out.contents.status=4;out.contents.stop=p.contents.target;out.contents.missing=p.contents.target
  strict.append([4,p.contents.target,p.contents.target,0]);return 0
 bus=Bus(None,read,read,write,action);r=Result();p=PAC(None,authenticate)
 lib.vm_early_map_constructor_reference(C.byref(bus),(U*31)(*c['registers']),c['sp'],C.byref(p),c['profile'],invoke,None,C.byref(r))
 if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
 return dict(result=plain(r),accesses=accesses,strict=strict,architecture_events=events,calls=calls,blocks=blocks(cells))

def main():
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument('--output',type=Path,default=Path('../../vm-early-map-constructor'))
 p.add_argument('--parent',type=Path,default=Path('../../vm-early-map-inventory'))
 p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
 p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C');a=p.parse_args()
 a.output.mkdir(exist_ok=True,parents=True);out=a.output;k=KC(a.kernel)
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(
  hypothesis='saved ID16 808A8B8 suffix can finish real callback and IDs17/18 before original vm_map_init first cram; exact format8/explicit software IA required',
  expected='retain unknown IA boundary, then actual reserve/self/stats/ticket writes and original8735148 cram arguments',
  old_ID15_prefix_reexecuted=0,late_phase_read=False,foreign_RAM=0,successful_callee_services=0,
  source='pre-cram inventory ancestor; no successful cramming RAM imported',
  software_inputs='cold security and early CPU file declarations, two actual format8 records signed under explicit non-native IA profile'))
 cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);words={};decoded={}
 for lo,hi in WINDOWS:
  for pc in range(B+lo,B+hi,4):
   raw=k.word(pc)[0];i=next(cs.disasm(raw,pc));words[pc]=raw;decoded[pc]=(i.mnemonic,i.op_str)
 if not(out/'source.json').exists()or load(out/'source.json')['windows']!=[list(w)for w in WINDOWS]:save(out/'source.json',dict(windows=WINDOWS,words=[[pc,w.hex(),*decoded[pc]]for pc,w in words.items()],
  public_sources=['vm_map.c:1165..1200','zalloc.c:9434 zone_create_ext'],
  entry='resume808A8B8: W8 already contains phase5',callback_algorithms='apfs_pageout/map_entry_zone_readable.c zone_create_reserved(entry_setup)',
  first_cram='8735148 ->8731890(zone_array[15],map_data,map_data_size)'))
 ip=out/'inputs.json.gz'
 if not ip.exists():compressed(ip,inputs(a,k))
 cases=load(ip)
 for c in cases:c['stop_pc']=B+0x8731890
 strict_path=out/'unknown-IA-target.json.gz'
 if not strict_path.exists():compressed(strict_path,original(cases[0],words,decoded))
 t0=load(strict_path);tp=out/'callback-and-constructors-suffix-target.json.gz'
 if not tp.exists():
  q=after(cases[1],t0);q['entry']=t0['stop']
  compressed(out/'callback-resume-input.json.gz',q);compressed(tp,original(q,words,decoded))
 suffix=load(tp)
 # A paused mid-constructor X30 names a transient helper return, not this
 # scope's ABI exit. Preserve an already-saved earlier prefix and continue
 # its exact Frame instead of replaying it after correcting the host stop.
 if suffix['status']==0 and suffix['stop']!=B+0x8731890:
  continuation=out/'remaining-constructors-suffix-target.json.gz'
  if not continuation.exists():
   q=after(cases[1],suffix);q['entry']=suffix['stop'];q['stop_pc']=B+0x8731890
   compressed(out/'remaining-constructors-resume-input.json.gz',q)
   compressed(continuation,original(q,words,decoded))
  rest=load(continuation);all_suffix=copy.deepcopy(rest);all_suffix['initial_frame']=suffix['initial_frame']
  for key in ('accesses','architecture_events','trace'):all_suffix[key]=suffix[key]+rest[key]
  all_suffix['instructions']+=suffix['instructions'];suffix=all_suffix
 part=2
 while suffix['status']==4 and suffix['stop']in words:
  continuation=out/('remaining-constructors-suffix-'+str(part)+'-target.json.gz')
  if not continuation.exists():
   q=after(cases[1],suffix);q['entry']=suffix['stop'];q['stop_pc']=B+0x8731890
   compressed(out/('remaining-constructors-resume-'+str(part)+'-input.json.gz'),q)
   compressed(continuation,original(q,words,decoded))
  rest=load(continuation);all_suffix=copy.deepcopy(rest);all_suffix['initial_frame']=suffix['initial_frame']
  for key in ('accesses','architecture_events'):all_suffix[key]=suffix[key]+rest[key]
  all_suffix['trace']=suffix['trace'][:-1]+rest['trace']
  all_suffix['instructions']+=suffix['instructions'];suffix=all_suffix;part+=1
 if suffix['status']==0 and suffix['stop']==B+0x8731890:
  path=out/'actual-first-cram-entry-target.json.gz'
  if not path.exists():
   q=after(cases[1],suffix);q['entry']=suffix['stop'];q['stop_pc']=0
   compressed(out/'actual-first-cram-entry-input.json.gz',q);compressed(path,original(q,words,decoded))
  rest=load(path);all_suffix=copy.deepcopy(rest);all_suffix['initial_frame']=suffix['initial_frame']
  for key in ('accesses','architecture_events','trace'):all_suffix[key]=suffix[key]+rest[key]
  all_suffix['instructions']+=suffix['instructions'];suffix=all_suffix
 joined=out/'complete-target.json.gz'
 if not joined.exists()or load(joined)['stop']in words or load(joined)['status']==0:
  t=copy.deepcopy(suffix);t['initial_frame']=t0['initial_frame']
  for key in ('accesses','architecture_events'):t[key]=t0[key]+suffix[key]
  t['trace']=t0['trace'][:-1]+suffix['trace'];t['instructions']+=t0['instructions']
  t['cached_strict_prefix_words_not_reexecuted']=t0['instructions'];compressed(joined,t)
 t1=load(joined)
 if a.targets_only:print(dict(status='TARGETS_SAVED',strict_words=t0['instructions'],suffix_words=suffix['instructions'],stop=hex(t1['stop']),strict=t1['strict']));return
 co=out/a.reference_name;co.mkdir(exist_ok=True);so=co/'reference.so'
 cmd=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(HERE/'early_map_constructor.c'),str(HERE/'early_map_zone.c'),str(HERE.parent/'typed_heap/iomalloc_allocator.c'),'-o',str(so)]
 build=subprocess.run(cmd,capture_output=True,text=True);(co/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
 lib=C.CDLL(str(so.resolve()));lib.vm_early_map_constructor_reference.argtypes=[C.POINTER(Bus),C.POINTER(U),U,C.POINTER(PAC),C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
 rows=[]
 for c,t in zip(cases,(t0,t1)):
  path=co/(c['name']+'-C.json.gz')
  if not path.exists():compressed(path,reference(lib,c))
  g=load(path);private=lambda addr:any(lo<=addr<hi for lo,hi in c['private_ranges'])
  ga=[r for r in g['accesses']if not private(r[2])];ta=[r for r in t['accesses']if not private(r[2])]
  diff={}
  if ga!=ta:
   j=next((j for j,(x,y)in enumerate(zip(ga,ta))if x!=y),min(len(ga),len(ta)))
   diff=dict(index=j,C=ga[max(0,j-2):j+5],original=ta[max(0,j-2):j+5],counts=[len(ga),len(ta)])
  gm,tm=memory(g['blocks']),memory(t['blocks']);ram=[hex(a)for a in gm if not private(a)and gm[a]!=tm[a]]
  save(co/(c['name']+'-difference.json'),dict(accesses=diff,RAM=ram[:24],C_result=g['result'],original_strict=t['strict']))
  assert not diff,diff
  assert not ram,ram[:16]
  r=g['result'];assert(r['status'],r['stop'])==(t['status'],t['stop'])
  assert g['strict']==t['strict'],(g['strict'],t['strict'])
  assert g['architecture_events']==t['architecture_events'],(g['architecture_events'],t['architecture_events'])
  rows.append(dict(name=c['name'],status='PASS',scope_original_words=t['instructions'],ordered_nonprivate_accesses=len(ga),RAM_bytes=sum(not private(a)for a in gm),stop=hex(t['stop'])))
 checks=dict(status='PASS_EARLY_MAP_CONSTRUCTOR',rows=rows,new_original_words=t0['instructions']+suffix['instructions'],
  sameBus_ID16_17_18_complete=t1['stop']==B+0x8731890,published_mask=hex(g['result']['published_mask']),
  first_cram_pending=g['result']['pending'],old_ID15_prefix_reexecuted=0,foreign_RAM=0,successful_callee_services=0,
  native_IA_and_early_CPU_topology_unknown=True)
 save(out/'checks.json',checks)
 compressed(out/'checkpoint.json.gz',dict(frame=t1['frame'],blocks=t1['blocks'],architecture=cases[1]['architecture'],
  strict=t1['strict'],PAC=cases[1]['PAC'],admissions=cases[1]['admissions'],
  software_loader_fixups=cases[1]['software_loader_fixups'],retained_original_caller=cases[1]['retained_caller'],
  retained_initializer_frame=cases[1]['retained_initializer_frame'],
  retained_initializer_stack=cases[1]['retained_initializer_stack'],
  source='actual constructor continuation, pre-cram inventory ancestor; no old cramming output',check=checks))
 print(checks)
def restore_checkpoint(directory):
 """Restore only this saved constructor/caller Bus, without running prefixes."""
 saved=load(Path(directory)/'checkpoint.json.gz')
 return saved,memory(saved['blocks']),copy.deepcopy(saved['frame']),copy.deepcopy(saved['architecture'])
if __name__=='__main__':main()
