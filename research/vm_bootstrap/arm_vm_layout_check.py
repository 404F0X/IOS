"""Same software handoff Bus: original kernel Mach-O segment/section discovery."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,struct,subprocess,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'vm_upl_lifetime'))
import vnode_reference_check as vr
import object_lock_check as oracle
import arm_vm_handoff_check as handoff
from early_map_zone_check import section
from early_map_inventory_check import replay_read_proof
from zone_submap_producer_check import blocks
from vnode_reference_check import B,KC,U,Call,Bus,Invoke,Read,Write,Action,load,save,compressed,memory
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
ENTRY=B+0x8150028
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in'value stop missing width reads writes actions segments_found sections_found fileset_header'.split()]+[(n,C.c_uint)for n in'status returned reached_protection'.split()]

NAMES=[0x70a0dcd,0x70a18a5,0x70a1886,0x70a221a,0x70a1752,0x709e331,0x709f151,
 0x705b87a,0x709d1d5,0x709d1a1,0x709d1a7,0x70a1896,0x709d101,0x70a18b6,
 0x70a18c5,0x705b885,0x705b88c,0x705b89d,0x705b8a8,0x705b8b4]
OUTPUTS=[0x7a92d28,0x7a92d10,0x79d90d0,0x79d9118,0x79d90d8,0x79d9120,
 0x79d9128,0x79d9010,0x79d9130,0x79d9138,0x79d9140,0x79d9148,0x79d9150,0x79d9158,
 0x79d90a0,0x79d9098,0x79d90a8,0x7a92d18,0x79d9160,0x79d9168,0x79d9090,0x79d9088,
 0x79d9170,0x79d9178,0x79d90c8,0x79d90c0,0x79d89d0,0x79d89c8,0x79d90b0,0x79d90b8,
 0x79d9180,0x79d9188,0x79d9190,0x79d9198,0x79d91a0,0x79d91a8,0x79d91b0,0x79d91b8,0x79d91c0,0x79d91c8]

def bind(k):
 w,d,receipt=vr.source(k,[B+0x7fc6950,B+0x85cf034]);cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
 for pc in range(ENTRY,B+0x8150e04,4):
  raw=k.word(pc)[0];i=next(cs.disasm(raw,pc));w[pc]=raw;d[pc]=(i.mnemonic,i.op_str)
 receipt.update(partial_layout=[ENTRY,B+0x8150e04],words=[[pc,raw.hex(),*d[pc]]for pc,raw in sorted(w.items())],
  public_source='xnu10063.141.1 osfmk/arm64/sptm/arm_init_sptm.c:1617..1688')
 return w,d,receipt

def original(c,w,d,*,system=None):
 text=inspect.getsource(oracle.original).replace('for _ in range(500):','for _ in range(200000):')
 text=text.replace("if pc==c['registers'][30]:break","if pc==c.get('stop_pc',c['registers'][30]):break")
 text=text.replace('initial=frame()','initial=frame();before=initial')
 text=text.replace('op,args=decoded[pc];','before=frame();op,args=decoded[pc];')
 text=text.replace('initial_frame=initial,frame=frame(),','initial_frame=initial,frame=frame(),strict_before_frame=before,')
 if system is not None:
  # Explicit device/CPU boundary for callers that continue through system
  # instructions. The handler advances PC only when the operation succeeds.
  marker="if op=='mrs':"
  assert text.count(marker)==1
  text=text.replace(marker,"""if op in ('mrs','msr','isb') or (op=='pacibsp' and pc in c.get('cpu_sign_sites',())):
            if not system(machine,pc,op,word,events):
                status=3;missing=word;break
        elif op=='mrs':""")
 ns=dict(vars(oracle),system=system);exec(compile(text,__file__+':original-layout-CPU','exec'),ns)
 return ns['original'](c,w,d)

def prepare(k,parent,out):
 c=copy.deepcopy(load(parent/'uncapped-copy-input.json.gz'));cells=memory(c['blocks']);admissions=[]
 def admit(a,data,role,proof):
  for j,v in enumerate(data):
   if a+j in cells:assert cells[a+j]==v,(hex(a+j),role)
   else:cells[a+j]=v
  admissions.append(dict(address=hex(a),bytes=len(data),role=role,source=proof))
 member=k.members['com.apple.kernel'];offset=member['header'];n=32+struct.unpack_from('<I',k.raw,offset+20)[0]
 admit(member['va'],k.raw[offset:offset+n],'actual target kernel Mach-O header and load commands',dict(file_offset=offset,member='com.apple.kernel'))
 for name in NAMES:
  data,proof=section(k,B+name,32);assert not proof['zero_fill'];admit(B+name,data,'immutable target query literal including original vector read window',proof)
 for a in OUTPUTS:
  assert not any(B+a+j in cells for j in range(8)),hex(a)
  admit(B+a,bytes([0xcc])*8,'raw output storage, written by target before any consumption',None)
 c['blocks']=blocks(cells);c['name']='actual-handoff-to-kernel-layout';c['admissions']=admissions
 c.update(native_boot_admission=False,physical_backing_installed=False,foreign_RAM=0,successful_callee_services=0)
 compressed(out/'producer-input.json.gz',c)
 working=copy.deepcopy(c);prefix=[];proofs=[]
 for label,entry in [('copy',handoff.COPY),('physical-prefix',handoff.VM)]:
  old=load(parent/('uncapped-'+label+'-input.json.gz'));t=load(parent/('uncapped-'+label+'-target.json.gz'))
  a=handoff.abi(c,entry)
  assert all(a[key]==old[key]for key in('entry','registers','sp','initial_q','initial_nzcv'))
  proof=replay_read_proof(working,t['accesses']);prefix.append(t)
  proofs.append(dict(stage=label,all_ordered_reads_equal=True,accesses=len(proof),original_words_reexecuted=0))
 save(out/'producer-read-proof.json',proofs)
 checkpoint=load(parent/'uncapped-checkpoint.json.gz');f=checkpoint['frame'];assert f['pc']==ENTRY
 layout=copy.deepcopy(c);layout.update(entry=ENTRY,registers=f['x'],sp=f['sp'],initial_q=f['q'],initial_nzcv=f['nzcv']<<28,
  blocks=working['blocks'],private_ranges=c['private_ranges'],method_return=c['registers'][30])
 assert layout['registers'][30]!=ENTRY
 compressed(out/'layout-input.json.gz',layout)
 save(out/'composition.json',dict(source_parent=str(parent/'uncapped-checkpoint.json.gz'),
  prefix_words=sum(t['instructions']for t in prefix),prefix_reexecuted=0,native_boot_admission=False,
  CPU='exact same saved function Frame, initial GPR/SP/NZCV/SIMD unchanged',successful_callee_services=0))

def vector_mask(a,k,w,d):
 out=a.output;cp=out/'producer-input-with-mask.json.gz';ip=out/'layout-input-with-mask.json.gz'
 tp=out/'layout-target-with-mask.json.gz'
 if not ip.exists():
  data,proof=section(k,B+0x7fc6940,16);assert not proof['zero_fill']
  c=load(out/'producer-input.json.gz');layout=load(out/'layout-input.json.gz')
  for q in(c,layout):
   cells=memory(q['blocks']);assert not any(B+0x7fc6940+j in cells for j in range(16))
   q['blocks'].append(dict(address=B+0x7fc6940,data=data.hex()))
   q['admissions'].append(dict(address=hex(B+0x7fc6940),bytes=16,role='actual immutable strncmp vector lane-index constant',source=proof))
  compressed(cp,c);compressed(ip,layout)
 c=load(cp);layout=load(ip)
 if not tp.exists():
  before=load(out/'layout-target.json.gz');assert before['strict']==[[1,B+0x7fc6a8c,B+0x7fc6940,8]]
  work=copy.deepcopy(layout);proof=replay_read_proof(work,before['accesses'])
  save(out/'vector-mask-prefix-read-proof.json',dict(all_ordered_reads_equal=True,accesses=len(proof),original_words_reexecuted=0))
  f=before['strict_before_frame'];resume=copy.deepcopy(work);resume.update(entry=f['pc'],registers=f['x'],sp=f['sp'],
   initial_q=f['q'],initial_nzcv=f['nzcv']<<28,stop_pc=layout['registers'][30])
  compressed(out/'layout-mask-resume-input.json.gz',resume)
  suffix=original(resume,w,d);compressed(out/'layout-mask-suffix-target.json.gz',suffix)
  combined=copy.deepcopy(suffix)
  for key in('accesses','trace','architecture_events'):combined[key]=before[key]+suffix[key]
  combined.update(instructions=before['instructions']+suffix['instructions'],initial_frame=before['initial_frame'],
   reused_prefix_instructions=before['instructions'],new_suffix_instructions=suffix['instructions'])
  compressed(tp,combined)
 return c,layout,load(tp)

def collection(a,k,w,d):
 import kernel_collection_check as kc
 out=a.output;label='collection-'+a.collection
 cp=out/(label+'-producer-input.json.gz');ip=out/(label+'-layout-input.json.gz');tp=out/(label+'-target.json.gz')
 entries=[kc.SET]+([kc.ADJUST]if a.collection=='adjust'else[])
 if not cp.exists():
  c=load(out/'producer-input-with-mask.json.gz');initial=kc.inputs(k)[0]
  cells=memory(c['blocks'])
  for b in initial['blocks']:
   for j,v in enumerate(bytes.fromhex(b['data'])):
    address=b['address']+j
    if a.collection=='setter'and B+0x79d8960<=address<B+0x79d8980:continue
    if address in cells:assert cells[address]==v,hex(address)
    else:cells[address]=v
  for off,n in [(0x79d91d0,48),(0x79d9200,0x70),(0x79d9070,8),(0xaba3a70,8),(0xaba2ab8,8),(0xab82148,4),(0x7a9aa30,8)]:
   assert not any(B+off+j in cells for j in range(n)),hex(off)
   cells.update((B+off+j,0xcc)for j in range(n))
  c['blocks']=blocks(cells);c['kc_geometry']=initial['geometry'];c['kc_entries']=entries
  c['private_ranges']+=initial['private_ranges'];c['kc_source_blocks']=initial['source_blocks']
  compressed(cp,c)
 c=load(cp)
 if not ip.exists():
  working=copy.deepcopy(c);prefix=[];proofs=[]
  for entry in entries:
   name='setter'if entry==kc.SET else'adjust';old=next(q for q in load(a.collection_parent/'inputs.json.gz')if q['entry']==entry)
   contract=dict(c,geometry=c['kc_geometry']);abi=kc.abi(contract,entry)
   assert all(abi[key]==old[key]for key in('entry','registers','sp','initial_q','initial_nzcv'))
   t=load(a.collection_parent/(name+'-target.json.gz'));assert not t['status']
   proof=replay_read_proof(working,t['accesses']);prefix.append(t)
   proofs.append(dict(stage=name,accesses=len(proof),all_ordered_reads_equal=True,original_words_reexecuted=0))
  for name,entry in [('copy',handoff.COPY),('physical-prefix',handoff.VM)]:
   t=load(a.parent/('uncapped-'+name+'-target.json.gz'));old=load(a.parent/('uncapped-'+name+'-input.json.gz'));abi=handoff.abi(c,entry)
   assert all(abi[key]==old[key]for key in('entry','registers','sp','initial_q','initial_nzcv'))
   proof=replay_read_proof(working,t['accesses']);prefix.append(t);proofs.append(dict(stage=name,accesses=len(proof),all_ordered_reads_equal=True,original_words_reexecuted=0))
  layout=load(out/'layout-input-with-mask.json.gz');layout['blocks']=working['blocks'];layout['private_ranges']=c['private_ranges']
  compressed(ip,layout);save(out/(label+'-read-proof.json'),proofs)
 layout=load(ip)
 if not tp.exists():
  before=load(out/'layout-target-with-mask.json.gz');assert before['strict']==[[1,B+0x8150950,B+0x7ad5400,8]]
  working=copy.deepcopy(layout);proof=replay_read_proof(working,before['accesses'])
  save(out/(label+'-layout-read-proof.json'),dict(accesses=len(proof),all_ordered_reads_equal=True,original_words_reexecuted=0))
  f=before['strict_before_frame'];resume=copy.deepcopy(working);resume.update(entry=f['pc'],registers=f['x'],sp=f['sp'],initial_q=f['q'],initial_nzcv=f['nzcv']<<28,stop_pc=layout['registers'][30])
  compressed(out/(label+'-resume-input.json.gz'),resume)
  suffix=original(resume,w,d);compressed(out/(label+'-suffix-target.json.gz'),suffix)
  combined=copy.deepcopy(suffix)
  for key in('accesses','trace','architecture_events'):combined[key]=before[key]+suffix[key]
  combined.update(instructions=before['instructions']+suffix['instructions'],initial_frame=before['initial_frame'],reused_prefix_instructions=before['instructions'],new_suffix_instructions=suffix['instructions'])
  compressed(tp,combined)
 return c,layout,load(tp)

def reference(lib,c,layout):
 cells=memory(c['blocks']);accesses=[];strict=[];calls=[];events=[];results=[]
 @Read
 def read(_,pc,a,n,out):
  if any(a+j not in cells for j in range(n)):strict.append([1,pc,a,n]);return 0
  data=bytes(cells[a+j]for j in range(n));out[0]=int.from_bytes(data,'little');accesses.append(['r',pc,a,n,data.hex()]);return 1
 @Write
 def write(_,pc,a,n,v):
  if any(a+j not in cells for j in range(n)):strict.append([2,pc,a,n]);return 0
  data=(v&((1<<(n*8))-1)).to_bytes(n,'little');cells.update(enumerate(data,a));accesses.append(['w',pc,a,n,data.hex()]);return 1
 @Action
 def action(_,kind,pc,word,out):strict.append([3,pc,word,0]);return 0
 @Invoke
 def invoke(_,p,out):
  q=p.contents;calls.append(vr.pl.serial(q));out.contents.status=4;out.contents.stop=q.target;out.contents.missing=q.target;strict.append([4,q.target,q.target,0]);return 0
 bus=Bus(None,read,read,write,action)
 if c.get('kc_entries'):
  import kernel_collection_check as kc
  contract=dict(c,geometry=c['kc_geometry'])
  for entry in c['kc_entries']:
   a=kc.abi(contract,entry);q=kc.Result()
   lib.vm_kernel_collection_reference(C.byref(bus),entry,(U*31)(*a['registers']),a['sp'],a['registers'][30],7,invoke,None,C.byref(q))
   results.append(vr.pl.serial(q));assert not q.status and q.returned
 for entry in(handoff.COPY,handoff.VM):
  a=handoff.abi(c,entry);h=handoff.Result()
  lib.vm_arm_vm_handoff_reference(C.byref(bus),entry,(U*31)(*a['registers']),a['sp'],a['registers'][30],7,invoke,None,C.byref(h))
  results.append(vr.pl.serial(h));assert not h.status
 # Recompute the physical producer on this same recipient Bus. The one live
 # callee-saved value the layout stores is taken from that C producer result.
 x=list(layout['registers']);x[23]=h.physmap_end;r=Result()
 lib.vm_arm_vm_layout_reference(C.byref(bus),ENTRY,(U*31)(*x),layout['sp'],layout['registers'][30],7,invoke,None,C.byref(r))
 if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
 return dict(status=r.status,stop=r.stop,result=vr.pl.serial(r),producer_results=results,accesses=accesses,strict=strict,calls=calls,
  architecture_events=events,Device=[],blocks=blocks(cells))

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Path('../../arm-vm-layout'))
 p.add_argument('--parent',type=Path,default=Path('../../arm-vm-handoff'))
 p.add_argument('--collection',choices=['setter','adjust']);p.add_argument('--collection-parent',type=Path,default=Path('../../kernel-collection-producer'))
 p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
 p.add_argument('--targets-only',action='store_true');p.add_argument('--mask',action='store_true');p.add_argument('--reference-name',default='C');a=p.parse_args();out=a.output;out.mkdir(parents=True,exist_ok=True)
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='same software arm_vm_init Frame discovers actual target kernel segments and sections before consuming missing earlier fileset-header publication',
  expected='target stores parsed header ranges then strictly requests loader KC-header, independent C recomputes handoff and all layout writes',
  rejected_if='runtime fields or successful helper outputs must be installed on the host',native_boot_admission=False,old_passed_scopes_reexecuted=0))
 k=KC(a.kernel);w,d,receipt=bind(k)
 if not(out/'source.json').exists():save(out/'source.json',receipt)
 if a.collection and not(out/'source-collection.json').exists():save(out/'source-collection.json',receipt)
 if not(out/'layout-input.json.gz').exists():prepare(k,a.parent,out)
 c=load(out/'producer-input.json.gz');layout=load(out/'layout-input.json.gz');tp=out/'layout-target.json.gz'
 if not tp.exists():compressed(tp,original(layout,w,d))
 t=load(tp)
 if a.mask or a.collection:c,layout,t=vector_mask(a,k,w,d)
 if a.collection:c,layout,t=collection(a,k,w,d)
 if a.targets_only:print(dict(status='TARGET_STORED',instructions=t['instructions'],stop=hex(t['stop']),strict=t['strict']));return
 co=out/a.reference_name;co.mkdir(exist_ok=True);so=co/'reference.so'
 units=[str(HERE/name)for name in('arm_vm_layout.c','arm_vm_handoff.c','macho_query.c')]
 if a.collection:units.append(str(HERE/'kernel_collection.c'))
 build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*units,'-o',str(so)],capture_output=True,text=True)
 (co/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
 lib=C.CDLL(str(so.resolve()))
 lib.vm_arm_vm_handoff_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(handoff.Result)]
 lib.vm_arm_vm_layout_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
 if a.collection:
  import kernel_collection_check as kc
  lib.vm_kernel_collection_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(kc.Result)]
 cp=co/'C-target.json.gz'
 if not cp.exists():compressed(cp,reference(lib,c,layout))
 g=load(cp);prefix=[load(a.parent/('uncapped-'+label+'-target.json.gz'))for label in('copy','physical-prefix')]
 if a.collection:prefix=[load(a.collection_parent/('setter-target.json.gz'if entry==kc.SET else'adjust-target.json.gz'))for entry in c['kc_entries']]+prefix
 private=lambda addr:any(lo<=addr<hi for lo,hi in c['private_ranges'])
 def beats(rows):return[[mode,pc,a+j,min(8,n-j),data[j*2:(j+min(8,n-j))*2]]for mode,pc,a,n,data in rows if not private(a)for j in range(0,n,8)]
 ta=beats([row for q in prefix+[t]for row in q['accesses']]);ga=beats(g['accesses']);diff={}
 if ta!=ga:
  i=next((i for i,(x,y)in enumerate(zip(ta,ga))if x!=y),min(len(ta),len(ga)));diff=dict(index=i,original=ta[max(0,i-2):i+6],C=ga[max(0,i-2):i+6],counts=[len(ta),len(ga)])
 gm,tm=memory(g['blocks']),memory(t['blocks']);ram=[hex(addr)for addr in tm if not private(addr)and gm[addr]!=tm[addr]]
 save(co/'difference.json',dict(accesses=diff,RAM=ram[:24],C_result=g['result'],original_strict=t['strict']))
 assert not diff and not ram,(diff,ram[:24])
 assert(g['status'],g['stop'],g['strict'])==(t['status'],t['stop'],t['strict']),(g['strict'],t['strict'])
 assert not t['Device']and g['architecture_events']==[e for q in prefix+[t]for e in q['architecture_events']]
 assert all(call['target']==B+0x8151668 and call['defined_argument_mask']==0 for call in g['calls'])
 if g['calls']:
  assert len(g['calls'])==len(t['pending'])==1
  assert all(g['calls'][0][key]==t['pending'][0][key]for key in('pc','target','return_pc'))
 checks=dict(status='PASS_ACTUAL_KERNEL_MACHO_LAYOUT_ON_SAME_HANDOFF_BUS',new_original_words=t['instructions'],
  reused_prefix_words=sum(q['instructions']for q in prefix),composed_words=sum(q['instructions']for q in prefix)+t['instructions'],
  ordered_public_accesses=len(ta),applicable_RAM_bytes=sum(not private(addr)for addr in tm),
  segments_found=g['result']['segments_found'],sections_found=g['result']['sections_found'],stop=hex(t['stop']),strict=t['strict'],
  native_boot_admission=False,physical_backing_installed=False,successful_callee_services=0,old_passed_scopes_reexecuted=0)
 if a.collection:checks.update(collection=a.collection,new_layout_suffix_words=t['new_suffix_instructions'],reached_protection=g['result']['reached_protection'])
 name='collection-'+a.collection if a.collection else'layout'
 save(out/(name+'-checks.json'),checks);save(out/'checks.json',checks)
 target_name='collection-'+a.collection+'-target.json.gz'if a.collection else'layout-target-with-mask.json.gz'if a.mask else'layout-target.json.gz'
 f=t['strict_before_frame']if t['strict']and t['strict'][0][0]in(1,2,3)else t['frame']
 compressed(out/(name+'-checkpoint.json.gz'),dict(frame=f,blocks=t['blocks'],architecture=layout['architecture'],native_boot_admission=False,source_target=target_name,check=checks));print(checks)
if __name__=='__main__':main()
