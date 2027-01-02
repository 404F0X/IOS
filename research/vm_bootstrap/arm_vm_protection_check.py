"""Continue the saved same-Bus arm_vm_init into protected range discovery."""
from __future__ import annotations
import argparse,ast,copy,ctypes as C,struct,subprocess,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'vm_upl_lifetime'))
import arm_vm_layout_check as layout
import arm_vm_handoff_check as handoff
import kernel_collection_check as kc
from vnode_reference_check import B,KC,U,Call,Bus,Invoke,Read,Write,Action,load,save,compressed,memory
from early_map_inventory_check import replay_read_proof
from early_map_zone_check import section
from zone_submap_producer_check import blocks
ENTRY=B+0x8151668
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in'value stop missing width reads writes actions lowest lowest_ro extra_base extra_size trust_base trust_size'.split()]+[(n,C.c_uint)for n in'status returned'.split()]

def bind(k):
 w,d,r=layout.vr.source(k,[ENTRY,B+0x8726c8c])
 helper=HERE/'secure_dt_check.py'
 if helper.exists():
  import secure_dt_check as dt
  dw,dd,dr=dt.bind(k);w.update(dw);d.update(dd);r['SecureDT']=dr
 return w,d,r

def prefixes(q,out=None):
 copyfile=out/'dt-copy-target.json.gz'if out and(out/'dt-copy-target.json.gz').exists()else q/'arm-vm-handoff'/'uncapped-copy-target.json.gz'
 rows=[load(q/'kernel-collection-producer'/name)for name in('setter-target.json.gz','adjust-target.json.gz')]+[
  load(copyfile),load(q/'arm-vm-handoff'/'uncapped-physical-prefix-target.json.gz'),load(q/'arm-vm-layout'/'collection-adjust-target.json.gz')]
 if out and(out/'pe-target.json.gz').exists():rows.append(load(out/'pe-target.json.gz'))
 return rows

def prepare(k,a):
 out=a.output;q=a.q;parent=q/'arm-vm-layout'
 c=load(parent/'collection-adjust-producer-input.json.gz');cells=memory(c['blocks']);admissions=[]
 def admit(addr,data,role,source=None):
  for j,v in enumerate(data):
   if addr+j in cells:assert cells[addr+j]==v,(hex(addr+j),role)
   else:cells[addr+j]=v
  admissions.append(dict(address=hex(addr),bytes=len(data),role=role,source=source))
 # Cold declaration: only this read-before-write scalar is initialized here.
 data,proof=section(k,B+0x79d9048,8);assert data==bytes(8)
 admit(B+0x79d9048,data,'original cold segHIGHESTRO declaration',proof)
 for start,n in[(0x79d9018,0x30),(0x79d9050,0x20),(0x79d9078,8),(0x7ad5490,8)]:
  admit(B+start,bytes([0xcc])*n,'new raw protection output storage')
 c['blocks']=blocks(cells);c['protection_admissions']=admissions
 c.update(native_boot_admission=False,physical_backing_installed=False)
 compressed(out/'producer-input.json.gz',c)
 work=copy.deepcopy(c);proofs=[]
 for i,t in enumerate(prefixes(q)):
  proof=replay_read_proof(work,t['accesses']);proofs.append(dict(stage=i,ordered_accesses=len(proof),original_words_reexecuted=0))
 # At an unknown-callee boundary the terminal Frame has retired the BL.
 # strict_before_frame is appropriate for missing data, and still precedes
 # that BL here. Consume the saved terminal Frame, not a synthesized LR.
 f=load(parent/'collection-adjust-target.json.gz')['frame'];assert f['pc']==ENTRY
 p=copy.deepcopy(c);p.update(entry=ENTRY,registers=f['x'],sp=f['sp'],initial_q=f['q'],initial_nzcv=f['nzcv']<<28,
  stop_pc=f['x'][30],blocks=work['blocks'],architecture={})
 compressed(out/'protection-input.json.gz',p);save(out/'prefix-read-proof.json',proofs)

def tree_input(k,a):
 import secure_dt_check as dt
 if a.dt=='template':
  path=a.kernel.parents[2]/'DeviceTree.j717ap.im4p.payload'
  source=HERE.parent/'sptm_startup_memory'/'device_tree.py'
  node=next(n for n in ast.parse(source.read_text()).body if isinstance(n,ast.FunctionDef)and n.name=='project_template')
  ns=dict(struct=struct);exec(compile(ast.fix_missing_locations(ast.Module(body=[node],type_ignores=[])),str(source)+':input-adapter','exec'),ns)
  tree,changes,_=ns['project_template'](path.read_bytes())
  proof=dict(path=str(path),input_adapter='existing project_template clears property-length bit31 only',changes=changes)
 else:
  props={'name':b'memory-map\0','TrustCache':struct.pack('<QQ',handoff.PHYS+0x180000,0x4000),
   'AuxKC':bytes(16),'AuxKC-mach_header':bytes(16)}
  for name,off,size in[('ro',0x400000,0x8000),('rx',0x408000,0x4000),('bx',0x40c000,0x4000),('rw',0x410000,0x8000),('le',0x418000,0x4000)]:
   props['BootKC-'+name]=struct.pack('<QQ',handoff.PHYS+off,size)
  tree=dt.encode_node({'name':b'device-tree\0'},[dt.encode_node({'name':b'chosen\0'},[dt.encode_node(props)])])
  proof=dict(source='new explicit software ADT function input',native_boot_admission=False,physical_backing_installed=False)
 return tree,proof

def prepare_dt(k,a):
 import pe_bootstrap_check as pe
 import secure_dt_check as dt
 out=a.output;q=a.q;parent=q/'arm-vm-protection'
 c=load(parent/'producer-input.json.gz');tree,proof=tree_input(k,a);address=B+0x6f00000
 def admit(addr,data):
  cells=memory(c['blocks'])
  for j,v in enumerate(data):
   if addr+j in cells:assert cells[addr+j]==v,hex(addr+j)
   else:cells[addr+j]=v
  c['blocks']=blocks(cells)
 admit(address,tree)
 # These are new raw function inputs before COPY, not published PE/DT state.
 layout.vr.put(c,handoff.BOOT+0x60,address,8);layout.vr.put(c,handoff.BOOT+0x68,len(tree),4)
 c.update(tree_address=address,tree_size=len(tree),dt_input=proof)
 pe.declare_inputs(k,c)
 admit(pe.STACK,bytes([0xcc])*0x4000);c['private_ranges'].append([pe.STACK,pe.STACK+0x4000])
 admit(dt.GUARD,struct.pack('<Q',0x7431534741524454))
 name,source=section(k,dt.NAME,5);assert name==b'name\0';admit(dt.NAME,name)
 c['dt_input']['stack_canary']='explicit software 0x7431534741524454; supplied before all producers'
 for addr,n in[(0x708dc6f,18),(0x708dc81,11),(0x705b806,6),(0x705b80c,18)]:
  data,source=section(k,B+addr,n);assert not source['zero_fill'];admit(B+addr,data)
 c['dt_input']['query_bytes']='immutable strings from target KC';compressed(out/'producer-input.json.gz',c)
 work=copy.deepcopy(c);proofs=[];pre=prefixes(q)
 for index,t in enumerate(pre[:2]):
  p=replay_read_proof(work,t['accesses']);proofs.append(dict(stage=index,ordered_accesses=len(p),original_words_reexecuted=0))
 # COPY inputs changed at +60/+68, so execute this affected producer once.
 ci=handoff.abi(c,handoff.COPY);ci.update(blocks=work['blocks'],architecture=c['architecture'],unicorn_cpu_model=3)
 ci['private_ranges']=c['private_ranges'];compressed(out/'dt-copy-input.json.gz',ci)
 cw,cd,_=handoff.bind(k);copytarget=layout.original(ci,cw,cd);compressed(out/'dt-copy-target.json.gz',copytarget)
 assert not copytarget['status'];work['blocks']=copytarget['blocks']
 for index,t in enumerate(pre[3:],3):
  p=replay_read_proof(work,t['accesses']);proofs.append(dict(stage=index,ordered_accesses=len(p),original_words_reexecuted=0))
 # PE has an explicit, separate function-call stack; it publishes all PE and
 # SecureDT fields in the same recipient memory before the waiting consumer.
 pa=pe.abi(c,boot_args=handoff.BOOT_COPY,sp=pe.SP);pa.update(blocks=work['blocks'],architecture=c['architecture'],private_ranges=c['private_ranges'],unicorn_cpu_model=3,stop_pc=dt.PUBLISHED)
 compressed(out/'pe-input.json.gz',pa);pw,pd,_=pe.bind(k)
 target=layout.original(pa,pw,pd);compressed(out/'pe-target.json.gz',target)
 assert not target['status']and target['stop']==dt.PUBLISHED,(target['strict'],hex(target['stop']))
 old=load(parent/'protection-input.json.gz');p=copy.deepcopy(old);p['blocks']=target['blocks']
 compressed(out/'protection-input.json.gz',p);save(out/'prefix-read-proof.json',proofs)

def target_dt(k,a,w,d,p):
 out=a.output;before=load(a.q/'arm-vm-protection'/'target.json.gz')
 assert before['strict']==[[1,B+0x815174c,B+0x7ad5560,8]]
 work=copy.deepcopy(p);proof=replay_read_proof(work,before['accesses'])
 save(out/'protection-prefix-read-proof.json',dict(ordered_accesses=len(proof),original_words_reexecuted=0))
 f=before['strict_before_frame'];resume=copy.deepcopy(work);resume.update(entry=f['pc'],registers=f['x'],sp=f['sp'],initial_q=f['q'],initial_nzcv=f['nzcv']<<28,stop_pc=p['registers'][30])
 compressed(out/'resume-input.json.gz',resume);suffix=layout.original(resume,w,d);compressed(out/'suffix-target.json.gz',suffix)
 combined=copy.deepcopy(suffix)
 for name in('accesses','trace','architecture_events'):combined[name]=before[name]+suffix[name]
 combined.update(instructions=before['instructions']+suffix['instructions'],initial_frame=before['initial_frame'],
  reused_prefix_instructions=before['instructions'],new_suffix_instructions=suffix['instructions'])
 return combined

def protection_reference(lib,p,symbol='vm_arm_vm_protection_reference',result_type=Result):
 cells=memory(p['blocks']);accesses=[];strict=[];calls=[]
 @Read
 def read(_,pc,a,n,out):
  if any(a+j not in cells for j in range(n)):strict.append([1,pc,a,n]);return 0
  data=bytes(cells[a+j]for j in range(n));out[0]=int.from_bytes(data,'little');accesses.append(['r',pc,a,n,data.hex()]);return 1
 @Write
 def write(_,pc,a,n,v):
  if any(a+j not in cells for j in range(n)):strict.append([2,pc,a,n]);return 0
  data=(v&((1<<(8*n))-1)).to_bytes(n,'little');cells.update(enumerate(data,a));accesses.append(['w',pc,a,n,data.hex()]);return 1
 @Action
 def action(_,kind,pc,word,out):strict.append([3,pc,word,0]);return 0
 @Invoke
 def invoke(_,ptr,out):
  call=ptr.contents;calls.append(layout.vr.pl.serial(call));out.contents.status=4;out.contents.stop=call.target;out.contents.missing=call.target
  strict.append([4,call.target,call.target,0]);return 0
 bus=Bus(None,read,read,write,action);r=result_type()
 getattr(lib,symbol)(C.byref(bus),p['entry'],(U*31)(*p['registers']),p['sp'],p['registers'][30],7,invoke,None,C.byref(r))
 if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
 return dict(status=r.status,stop=r.stop,result=layout.vr.pl.serial(r),strict=strict,accesses=accesses,calls=calls,
  architecture_events=[],Device=[],blocks=blocks(cells))

def main():
 ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--output',type=Path,default=Path('../../arm-vm-protection'))
 ap.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
 ap.add_argument('--targets-only',action='store_true');ap.add_argument('--reference-name',default='C');ap.add_argument('--dt',choices=['software','template']);a=ap.parse_args()
 a.q=a.output.parent
 if a.dt:a.output=a.output/a.dt
 out=a.output;out.mkdir(parents=True,exist_ok=True);k=KC(a.kernel);w,d,r=bind(k)
 if a.dt:
  import pe_bootstrap_check as pe
  pw,pd,pr=pe.bind(k);w.update(pw);d.update(pd);r['PE']=pr
 if not(out/'source.json').exists():save(out/'source.json',r)
 if not(out/'protection-input.json.gz').exists():(prepare_dt if a.dt else prepare)(k,a)
 c=load(out/'producer-input.json.gz');p=load(out/'protection-input.json.gz');tp=out/'target.json.gz'
 if not tp.exists():compressed(tp,target_dt(k,a,w,d,p)if a.dt else layout.original(p,w,d))
 t=load(tp)
 if a.targets_only:print(dict(instructions=t['instructions'],stop=hex(t['stop']),strict=t['strict']));return
 co=out/a.reference_name;co.mkdir(exist_ok=True);so=co/'reference.so'
 units=['arm_vm_protection.c','arm_vm_layout.c','arm_vm_handoff.c','kernel_collection.c','macho_query.c','secure_dt.c']
 if a.dt:units.append('pe_bootstrap.c')
 build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*[str(HERE/u)for u in units],'-o',str(so)],capture_output=True,text=True)
 (co/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
 lib=C.CDLL(str(so.resolve()))
 for name,typ in[('arm_vm_handoff',handoff.Result),('arm_vm_layout',layout.Result),('kernel_collection',kc.Result),('arm_vm_protection',Result)]:
  getattr(lib,'vm_'+name+'_reference').argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(typ)]
 if a.dt:lib.vm_pe_bootstrap_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(pe.Result)]
 cp=co/'C-target.json.gz'
 if not cp.exists():
  lc=load(a.q/'arm-vm-layout'/'collection-adjust-layout-input.json.gz');g0=layout.reference(lib,c,lc)
  assert g0['strict']==[[4,ENTRY,ENTRY,0]]
  own=copy.deepcopy(p);own['blocks']=g0['blocks']
  if a.dt:
   pa=load(out/'pe-input.json.gz');pa['blocks']=g0['blocks'];pg=protection_reference(lib,pa,'vm_pe_bootstrap_reference',pe.Result)
   assert not pg['status']and pg['result']['reached_dt'];own['blocks']=pg['blocks']
   g0['accesses']+=pg['accesses'];g0['architecture_events']+=pg['architecture_events']
  g=protection_reference(lib,own)
  g['accesses']=g0['accesses']+g['accesses'];g['architecture_events']=g0['architecture_events']+g['architecture_events']
  compressed(cp,g)
 g=load(cp);pre=prefixes(a.q,out)
 private=lambda addr:any(lo<=addr<hi for lo,hi in c['private_ranges'])
 # Escaped DT result slots are public for this new helper/consumer scope.
 slots=(p['sp']-0xb0+0x28,p['sp']-0xb0+0x50)
 def beats(rows):
  return [[mode,pc,addr+j,min(8,n-j),data[2*j:2*(j+min(8,n-j))]]for mode,pc,addr,n,data in rows
   if not private(addr)or(ENTRY<=pc<B+0x8151a08 or B+0x8700000<=pc<B+0x8702000)and slots[0]<=addr<slots[1]
   for j in range(0,n,8)]
 ta=beats([row for s in pre+[t]for row in s['accesses']]);ga=beats(g['accesses']);diff={}
 if ta!=ga:
  i=next((i for i,(x,y)in enumerate(zip(ta,ga))if x!=y),min(len(ta),len(ga)))
  diff=dict(index=i,original=ta[max(0,i-2):i+5],C=ga[max(0,i-2):i+5],counts=[len(ta),len(ga)])
 gm,tm=memory(g['blocks']),memory(t['blocks']);ram=[hex(addr)for addr in tm if not private(addr)and gm[addr]!=tm[addr]]
 save(co/'difference.json',dict(accesses=diff,RAM=ram[:20],C=g['result'],original_strict=t['strict']))
 assert not diff and not ram,(diff,ram[:20])
 assert(g['status'],g['stop'],g['strict'])==(t['status'],t['stop'],t['strict'])
 assert g['architecture_events']==[e for s in pre+[t]for e in s['architecture_events']]and not t['Device']
 if not t['status']:
  assert g['result']['returned']and t['frame']['sp']==p['sp']and t['frame']['pc']==p['registers'][30]
  assert t['frame']['x'][19:30]==p['registers'][19:30]
 own_new=t.get('new_suffix_instructions',t['instructions'])
 if a.dt:own_new+=load(out/'dt-copy-target.json.gz')['instructions']+load(out/'pe-target.json.gz')['instructions']
 composed=sum(s['instructions']for s in pre)+t['instructions']
 checks=dict(status='PASS_PROTECTED_RANGE_DISCOVERY_ON_SAME_BUS'if not t['status']else'PASS_PROTECTED_RANGE_PREFIX_ON_SAME_BUS',
  new_original_words=own_new,protected_original_words=t['instructions'],composed_words=composed,
  reused_prefix_words=composed-own_new,ordered_public_accesses=len(ta),
  applicable_RAM_bytes=sum(not private(addr)for addr in tm),strict=t['strict'],native_boot_admission=False,successful_callee_services=0)
 save(out/'checks.json',checks);compressed(out/'checkpoint.json.gz',dict(frame=t['strict_before_frame']if t['strict']and t['strict'][0][0]in(1,2,3)else t['frame'],
  blocks=t['blocks'],architecture=p['architecture'],native_boot_admission=False));print(checks)
if __name__=='__main__':main()
