"""Continue the restored PA-backed SPTM ancestor, never reconstruct lost RAM."""
from __future__ import annotations
import argparse,copy,hashlib,json,sys,traceback
from pathlib import Path
from types import SimpleNamespace
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from research.recovery.sptm_loader_restore import restore_base
from research.recovery.sptm_boot_base import jsonable
from research.apfs_pageout.available_retype import AvailableRetypeArch,B,ENTRY,RETURN
from research.sptm_startup_memory.boot_caller_words import WORDS as CALLER
from research.sptm_startup_memory.shared_export_words import WORDS as EXPORT
from research.sptm_startup_memory.boot_layout import resume
from research.sptm_startup_memory.counter_setup import synchronize_component_pstate

def prepare(a):
 p,old,saved=restore_base(SimpleNamespace(artifact_root=a.artifact_root,checkpoint=a.ancestor/'continued.json'))
 arch=AvailableRetypeArch.__new__(AvailableRetypeArch);arch.__dict__.update(old.__dict__)
 arch.code_words=dict(old.code_words);arch.code_words.update(CALLER);arch.code_words.update(EXPORT)
 p.route.a=arch
 names=[]
 for i in range(p.backing.integer(B+0xa5410,4)):
  ptr=p.backing.integer(B+0xa5418+40*i)
  if p.backing.read(0,ptr,10)==b'AVAILABLE\0':names.append(ptr)
 if len(names)!=1:raise ValueError('actual AVAILABLE descriptor missing or ambiguous')
 original=copy.deepcopy(p.state)
 # Explicit component call, preserving the entire existing physical/domain state.
 p.state.update(pc=ENTRY)
 p.state['x'][0:3]=[names[0],0,11];p.state['x'][30]=RETURN
 return p,arch,saved,original

def produce(a):
 out=a.out;out.mkdir(parents=True,exist_ok=True)
 if (out/'producer-target.json').exists():raise FileExistsError('new original target already saved')
 (out/'experiment.json').write_text(json.dumps(dict(hypothesis='existing rebuilt PA-backed ancestor can execute actual884c8 AVAILABLE retype without any metadata/flags input writes',expected='real87b68 producer creates kind11 rows and authenticated return or exact first missing source',origin='old apfs-available-retype continued.ram.bin is lost; only four exact rebuilt boot-base archive members are used',abi='explicit function884c8 on restored complete same-domain state; native890b0 loader gap retained',new_memory_inputs=[]),indent=2)+'\n')
 p,arch,saved,original=prepare(a);initial=copy.deepcopy(p.state)
 (out/'producer-input.physical.bin').write_bytes(p.backing.data)
 (out/'producer-input.stack.bin').write_bytes(p.backing.storages[0]['data'])
 (out/'producer-input.json').write_text(json.dumps(jsonable(dict(frame=initial,original_frame=original,mapped_view_abi=p.backing.abi,ancestor=str(a.ancestor/'continued.json'))),indent=2)+'\n')
 first=len(p.domain.events);request_first=len(p.finite.requests)
 try:
  result=resume(p.route,p.token,boundary=RETURN,limit=1000000)
  stop=dict(pc=p.state['pc'],reason='RETURNED',result=result)
 except Exception as exc:
  if not hasattr(exc,'pc') or not hasattr(exc,'why'):raise
  stop=dict(pc=p.state['pc'],reported_pc=exc.pc,reason=exc.why)
 finally:synchronize_component_pstate(arch)
 events=p.domain.events[first:]
 (out/'producer-target.physical.bin').write_bytes(p.backing.data)
 (out/'producer-target.stack.bin').write_bytes(p.backing.storages[0]['data'])
 (out/'producer-events.json').write_text(json.dumps(jsonable(events))+'\n')
 snapshot=copy.deepcopy(saved);snapshot.update(frame=p.state,execution_context=p.context,stack_banks=p.bank_arch.stack_context,fetch_token=p.token,finite_context=p.finite.context,finite_entries=p.finite.entries,finite_accesses=p.finite.accesses,finite_requests=p.finite.requests,pipeline=arch.pipeline_arch.pipeline)
 snapshot['ram']=dict(saved['ram'],path='producer-target.physical.bin');snapshot['ram'].pop('sha256',None)
 snapshot['separate_storage'][0]['path']='producer-target.stack.bin'
 snapshot['maintenance']={name:getattr(arch,name)for name in saved['maintenance']}
 (out/'producer-target.json').write_text(json.dumps(jsonable(snapshot),indent=2)+'\n')
 receipt=dict(stop=stop,events=len(events),new_requests=p.finite.requests[request_first:],flags=hex(p.backing.integer(B+0xa53f8)),component_entry=hex(ENTRY),component_return=hex(RETURN),old_ram_missing=True,ancestor_members=['continued.json','continued.physical.bin','continued.caller-stack.bin','production-receipt.json'])
 (out/'producer-receipt.json').write_text(json.dumps(jsonable(receipt),indent=2)+'\n')
 print(json.dumps(jsonable(dict(stop=stop,events=len(events),requests=len(receipt['new_requests'])))),flush=True)
 return p,arch,receipt

def args():
 x=argparse.ArgumentParser();x.add_argument('--artifact-root',type=Path,default=ROOT.parent/'recovered-artifacts');x.add_argument('--out',type=Path,default=ROOT.parent.parent/'vm-owned-page-lifecycle');x.add_argument('--ancestor',type=Path,default=ROOT.parent.parent/'vm-owned-page-lifecycle/ancestor');x.add_argument('--phase',choices=['producer','export','ap'],default='producer');return x.parse_args()

def ap_prepare(a):
 """Virgin AP software receiver plus read-only projections of this producer."""
 sys.path.insert(0,str(ROOT/'research/vm_upl_lifetime'))
 import page_lookup_check as lk
 from page_lifecycle_check import INSERT_SP
 from page_release_check import HEAD
 from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
 out=a.out/'ap';out.mkdir(exist_ok=True)
 c=copy.deepcopy(lk.load(a.out.parent/'vm-page-lifecycle/input.json.gz'))
 c.update(name='restored-SPTM-owned-page-insert-full-free-grab',boundaries=[],opaque_return_pac=True,unicorn_cpu_model=3)
 c['architecture']=copy.deepcopy(c['architecture']);thread=c['architecture']['tpidr_el1']
 physical=(a.out/'export/original-target.physical.bin').read_bytes();saved=json.loads((a.out/'producer-target.json').read_text())
 from research.sptm_startup_memory.mapped_view import PABackedMappedView
 v=PABackedMappedView(physical,saved['mapped_view_abi'],[])
 old=(a.out/'producer-input.physical.bin').read_bytes();before=PABackedMappedView(old,saved['mapped_view_abi'],[])
 dense=v.integer(B+0x594e0);start=v.integer(B+0x5bb40);available=v.integer(B+0xa5428+2*40);pages=v.integer(B+0xa5438+2*40,4)
 candidates=[]
 for i in range(pages):
  pa=available+(i<<14);row=dense+((pa-start)>>14)*16
  if before.integer(row+2,1)==0 and v.integer(row+2,1)==11 and v.integer(row+8,4)==v.integer(row+12,4)==0:candidates.append((pa,row))
 if not candidates:raise ValueError('actual producer created no zero-count AVAILABLE kind11 resource')
 pa,row=candidates[0];args=B+0xa50e8;projections=[]
 for addr,n in[(args,0x90),(row,16)]:
  data,offset,space,physical_address=v.resolve(0,addr,n)
  c['blocks'].append(dict(address=addr,data=bytes(data[offset:offset+n]).hex()))
  projections.append(dict(address=addr,bytes=n,source='../export/original-target.physical.bin',file_offset=offset,physical=physical_address,access='read-only producer-source projection'))
 def declare(addr,n,value=0):
  if any(addr+i in lk.memory(c['blocks'])for i in range(n)):raise ValueError(('overlapping new ABI declaration',hex(addr)))
  c['blocks'].append(dict(address=addr,data=value.to_bytes(n,'little').hex()))
 c['explicit_software_inputs']=[]
 for addr,n,value in[(lk.B+0xab81e08,8,0),(lk.B+0xab81e48,8,0),(lk.B+0xab5dbcc,4,0),(lk.B+0xaba0fa4,4,0),(lk.B+0xab9a420,4,1),
  (lk.B+0xab60ef0,4,0),(HEAD,8,lk.pack(HEAD)|(lk.pack(HEAD)<<32)),(lk.B+0xab60314,4,0),(lk.B+0xab60318,4,0),(lk.B+0xab60310,4,0),
  (lk.B+0xaba0b98,8,0),(lk.B+0xaba0ad8,4,16),(lk.B+0xaba0bfc,4,0),(lk.B+0xaba0db4,4,1),(lk.B+0xaba0fc0,4,99),
  (lk.B+0xab35b60,4,0),(lk.B+0xab5d8d8,4,0),(lk.B+0xab9aa6c,4,0),(lk.B+0xab35b5c,1,0),
  (lk.B+0xab481a0,8,0),(lk.B+0xab48198,4,0),(lk.B+0xab5dc14,4,0),(lk.B+0xab5dbe4,4,2),
  (lk.B+0xab2e410,8,lk.B+0x16800000),(lk.B+0x16800000,8,0),(lk.B+0x7a92e04,4,0)]:
  declare(addr,n,value);c['explicit_software_inputs'].append(dict(address=addr,width=n,value=value))
 for addr,n,val in[(thread+0x198,8,0),(thread+0x4a0,4,0x02345678),(thread+0x3e0,8,0)]:
  lk.put(c,addr,val,n);c['explicit_software_inputs'].append(dict(address=addr,width=n,value=val,source='new software entry field replaces virgin raw backing'))
 # This is only raw receiver storage: init is the sole metadata-global writer.
 c['blocks'].append(dict(address=lk.B+0x7ad6468,data=(b'\xcc'*0x90).hex()))
 from rebind_data_21g93 import Image
 k=lk.KC(a.artifact_root/'firmware/build-21G93/kernel/kernelcache.release.ipad16.payload');data_image=Image(a.artifact_root/'firmware/build-21G93/kernel/kernelcache.release.ipad16.payload');constants=[]
 for addr,n in[(lk.B+0x700e780,16),(lk.B+0x700eae0,16),(lk.B+0x8108f78,60)]:
  data=data_image.read(addr,n);c['blocks'].append(dict(address=addr,data=data.hex()));constants.append(dict(address=addr,size=n,source='original21G93 KC immutable bytes'))
 c.update(owned_physical=pa,owned_metadata_row=row,libsptm_args=args,source_projections=projections,constants=constants)
 c['provenance']=['new joint function ABI: restored whole SPTM domain actual884c8 retype, then actual76024 export, then this virgin AP receiver',
  'AP software object/thread/hash/page/storage state is vm-page-lifecycle/input.json.gz virgin INPUT; queue/percpu/policy values explicitly re-declared before all AP calls',
  'only exported Args and one actual retyped dense row are projected read-only with original physical file offsets; no finished AP page/hash/queue copied',
  'explicit one-PE synchronous Normal-memory DMB ISHLD receiver; no outstanding async/device operations',
  'native890b0 loader/TTBR/BootArgs dependencies remain separate from these explicit function ABI calls']
 lk.compressed(out/'input.json.gz',c)
 words={};decoded={}
 for name in('vm-page-lifecycle','vm-page-free','vm-page-grab'):
  for pc,h,op,operands in lk.load(a.out.parent/name/'source.json')['words']:
   raw=bytes.fromhex(h)
   if pc in words and words[pc]!=raw:raise ValueError('immutable word disagreement')
   words[pc]=raw;decoded[pc]=(op,operands)
 cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
 for lo,hi in[(0x87268b0,0x8726990),(0x810680c,0x810683c)]:
  for pc in range(lk.B+lo,lk.B+hi,4):
   raw=k.word(pc)[0];i=next(cs.disasm(raw,pc));words[pc]=raw;decoded[pc]=(i.mnemonic,i.op_str)
 lk.save(out/'source.json',dict(words=[[pc,w.hex(),*decoded[pc]]for pc,w in words.items()],projections=projections,constants=constants,actual_physical=hex(pa),actual_row=hex(row),old_lost_RAM_used=False))
 return c,words,decoded

def ap_raw(a):
 sys.path.insert(0,str(ROOT/'research/vm_upl_lifetime'))
 import page_lookup_check as lk
 from page_lifecycle_check import INSERT_SP,stage_input
 out=a.out/'ap'
 if(out/'input.json.gz').exists():
  c=lk.load(out/'input.json.gz');s=lk.load(out/'source.json');words={r[0]:bytes.fromhex(r[1])for r in s['words']};decoded={r[0]:(r[2],r[3])for r in s['words']}
 else:c,words,decoded=ap_prepare(a)
 lk.save(out/'experiment.json',dict(hypothesis='newly retyped same-domain kind11 physical page survives real AP init/insert/full-free/grab with actual libsptm queries',expected='actual page returned after refill+pop and two zero-inflight/last-mapping checks; preserve any first missing source',native_physical_allocator_claim=False,producer_words_reexecuted=0))
 ret=0x110000;page=lk.PAGE;obj=lk.UPL_OBJECT
 xzero=lambda:[0]*30+[ret]
 init=xzero();init[8]=c['owned_physical']>>14;init[10]=lk.ARRAY+0x90;init[11]=page;init[12]=lk.ARRAY
 ins=list(c['insert_registers'][0]);ins[30]=ret
 stages=[('01-libsptm-init',lk.B+0x87268b0,[c['libsptm_args']]+[0]*29+[ret],ret),('02-page-init',lk.B+0x810680c,init,lk.B+0x810683c),
  ('03-object-lock',lk.B+0x80e9f58,[obj]+[0]*29+[ret],ret),('04-insert',lk.B+0x8107f68,ins,ret),
  ('05-full-free',lk.B+0x810a520,[page,1]+[0]*28+[ret],ret),('06-object-unlock',lk.B+0x802e72c,[obj+8]+[0]*29+[ret],ret),
  ('07-grab',lk.B+0x810c2f0,xzero(),ret)]
 prev=None;reports=[]
 for name,entry,x,boundary in stages:
  ip=out/(name+'-input.json.gz');tp=out/(name+'-target.json.gz')
  if not ip.exists():lk.compressed(ip,stage_input(c,prev,entry,x,INSERT_SP))
  if tp.exists():t=lk.load(tp)
  else:
   inp=lk.load(ip);inp['boundaries']=[boundary]if boundary!=ret else[]
   # The immutable driver stops before each real DMB; an explicit finite
   # synchronous one-PE receiver consumes that exact operation and resumes
   # the live Frame. No instruction or GPR value is synthesized.
   dmbs=[pc for pc,(op,ops)in decoded.items()if op=='dmb']
   inp['boundaries']+=dmbs;parts=[]
   while True:
    raw=copy.deepcopy(inp)
    for block in raw['blocks']:block['data']=bytes.fromhex(block['data'])
    part=lk.original(raw,words,decoded);parts.append(part)
    pc=part['stop']
    if part['status']==4 and pc in dmbs:
     word=int.from_bytes(words[pc],'little')
     if pc not in(lk.B+0x810c638,lk.B+0x810c83c)or word!=0xd50339bf:raise ValueError('undeclared Normal-memory barrier')
     part['architecture_events'].append(dict(kind=11,pc=pc,operand=word,value=0));part['trace'].append(pc);part['instructions']+=1
     part['accepted_DMB']=dict(profile='one-PE synchronous Normal-memory; no async/device requests',pc=pc,word=word)
     f=part['frame'];inp.update(entry=pc+4,registers=f['x'],sp=f['sp'],initial_q=f['q'],initial_nzcv=f['nzcv']<<28,blocks=part['blocks']);continue
    break
   t=dict(parts[-1]);t.update(accesses=[v for p in parts for v in p['accesses']],architecture_events=[v for p in parts for v in p['architecture_events']],trace=[v for p in parts for v in p['trace']],instructions=sum(p['instructions']for p in parts),parts=len(parts))
   lk.compressed(tp,t)
  scopeok=t['status']==0 or(name=='02-page-init'and t['status']==4 and t['stop']==boundary)
  reports.append(dict(stage=name,status=t['status'],stop=hex(t['stop']),instructions=t['instructions'],scope_returned=scopeok))
  prev=t
  if not scopeok:break
 lk.save(out/'raw-checkpoint.json',dict(stages=reports,final_target=str(tp),producer_original_words_reexecuted=0));print(json.dumps(reports,indent=2))
 return c,reports


def ap_continue(a):
 """Continue only the new last-mapping code dependency, preserving live SP."""
 sys.path.insert(0,str(ROOT/'research/vm_upl_lifetime'))
 import page_lookup_check as lk
 from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
 out=a.out/'ap';c=lk.load(out/'input.json.gz');saved=lk.load(out/'07-grab-target.json.gz')
 if saved['stop']!=lk.B+0x8726e18 or saved['status']!=4:raise ValueError('unexpected original missing helper')
 s=lk.load(out/'source.json');words={r[0]:bytes.fromhex(r[1])for r in s['words']};decoded={r[0]:(r[2],r[3])for r in s['words']}
 k=lk.KC(a.artifact_root/'firmware/build-21G93/kernel/kernelcache.release.ipad16.payload');cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
 for pc in range(lk.B+0x8726e18,lk.B+0x8726ff8,4):
  w=k.word(pc)[0];i=next(cs.disasm(w,pc));words[pc]=w;decoded[pc]=(i.mnemonic,i.op_str)
 lk.save(out/'source-last-mapping.json',dict(words=[[pc,w.hex(),*decoded[pc]]for pc,w in words.items()],new_window=['8726e18','8726ff8'],original_missing_code_target='07-grab-target.json.gz'))
 ip=out/'08-grab-complete-input.json.gz';tp=out/'08-grab-complete-target.json.gz'
 if not ip.exists():
  f=saved['frame'];inp=copy.deepcopy(c);inp.update(entry=f['pc'],registers=f['x'],sp=f['sp'],initial_q=f['q'],initial_nzcv=f['nzcv']<<28,blocks=saved['blocks'],boundaries=[lk.B+0x810c638,lk.B+0x810c83c]);lk.compressed(ip,inp)
 else:inp=lk.load(ip)
 if tp.exists():return lk.load(tp)
 parts=[]
 while True:
  raw=copy.deepcopy(inp)
  for block in raw['blocks']:block['data']=bytes.fromhex(block['data'])
  t=lk.original(raw,words,decoded);parts.append(t);pc=t['stop']
  if t['status']==4 and pc in(lk.B+0x810c638,lk.B+0x810c83c):
   word=int.from_bytes(words[pc],'little');assert word==0xd50339bf
   t['architecture_events'].append(dict(kind=11,pc=pc,operand=word,value=0));t['trace'].append(pc);t['instructions']+=1
   f=t['frame'];inp.update(entry=pc+4,registers=f['x'],sp=f['sp'],initial_q=f['q'],initial_nzcv=f['nzcv']<<28,blocks=t['blocks']);continue
  break
 result=dict(parts[-1]);result.update(accesses=[v for t in parts for v in t['accesses']],architecture_events=[v for t in parts for v in t['architecture_events']],trace=[v for t in parts for v in t['trace']],instructions=sum(t['instructions']for t in parts),parts=len(parts))
 lk.compressed(tp,result);print(dict(status=result['status'],stop=hex(result['stop']),new_instructions=result['instructions'],value=hex(result['frame']['x'][0])))
 return result

def seal(a):
 """Package already completed targets; this executes no ISA or C."""
 sys.path.insert(0,str(ROOT/'research/vm_upl_lifetime'))
 import page_lookup_check as lk
 out=a.out;c=lk.load(out/'ap/input.json.gz');ap=lk.load(out/'ap/08-grab-complete-target.json.gz');passed=lk.load(out/'ap/checks.json')
 s=json.loads((out/'producer-target.json').read_text());e=json.loads((out/'export/original-target.json').read_text())
 s.update(frame=dict(s['frame'],**e['frame']),source='restored canonical PA ancestor -> real884c8/87b68 -> real76024 metadata export; explicit function ABIs')
 s['ram'].update(path='export/original-target.physical.bin',sha256=hashlib.sha256((out/'export/original-target.physical.bin').read_bytes()).hexdigest());s['separate_storage'][0]['path']='producer-target.stack.bin'
 s['owned_page_resource']=dict(physical=c['owned_physical'],row=c['owned_metadata_row'],actual_retyped=True,libsptm_args=c['libsptm_args'])
 (out/'owned-source.json').write_text(json.dumps(s,indent=2)+'\n')
 fixed=dict(c,**{key:ap[key]for key in('frame','blocks','Device','status','stop','strict')})
 fixed.update(format='joint-SPTM-owned-AP-function-ABI-v1',entry=ap['frame']['pc'],registers=ap['frame']['x'],sp=ap['frame']['sp'],initial_q=ap['frame']['q'],initial_nzcv=ap['frame']['nzcv']<<28,
  SPTM_checkpoint='owned-source.json',AP_final_target='ap/08-grab-complete-target.json.gz',C_result='ap/C-corrected-grab-unlock-PC.json.gz',native_boot_completed=False,
  native_mapping_admissible=False,domain_classification='EXPLICIT_LAB_COMPONENT; EXCLUDED_NATIVE_VM_MAPPING_PCIe_CONFLICT',ancestor_classification='ancestor-classification.json')
 fixed['source_projections']=[dict(row,source='export/original-target.physical.bin')for row in c['source_projections']]
 lk.compressed(out/'checkpoint.json.gz',fixed)
 p,arch,_,_=prepare(a)
 for rel in('original-target.json','export/original-target.json'):
  t=json.loads((out/rel).read_text());path=(out/rel).with_name('source-visited.json')
  path.write_text(json.dumps(dict(words=[[pc,arch.code_words[pc-B][0].to_bytes(4,'little').hex(),arch.code_words[pc-B][1]]for pc in sorted(set(t['visited']))],source='restored PA bytes checked instruction-by-instruction against existing target-word closure',ancestor='ancestor/production-receipt.json'),indent=2)+'\n')
 # Correct only the candidate list's original label: it enumerated every
 # dense kind11 row, including PHYS_SLIDE. The AP selection above separately
 # requires membership in AVAILABLE and an actual0->11 producer transition.
 report=json.loads((out/'checks.json').read_text())
 if'available_kind11_zero_count_candidates'in report:
  report['all_dense_kind11_zero_count_candidates']=report.pop('available_kind11_zero_count_candidates');report['selected_new_AVAILABLE_resource']=hex(c['owned_physical'])
  (out/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
 original=(out/'producer-input.physical.bin').read_bytes();final=(out/'export/original-target.physical.bin').read_bytes()
 from research.sptm_startup_memory.mapped_view import PABackedMappedView
 before=PABackedMappedView(original,s['mapped_view_abi'],[]);after=PABackedMappedView(final,s['mapped_view_abi'],[])
 changed=[];start=after.integer(B+0x5bb40);dense=after.integer(B+0x594e0)
 for i in range(after.integer(B+0xa5438+2*40,4)):
  pa=after.integer(B+0xa5428+2*40)+(i<<14);row=dense+((pa-start)>>14)*16
  if before.integer(row+2,1)==0 and after.integer(row+2,1)==11:changed.append(hex(pa))
 lk.save(out/'resource-selection.json',dict(selected=hex(c['owned_physical']),selected_row=hex(c['owned_metadata_row']),rule='actual AVAILABLE descriptor range AND original kind0 -> actual producer kind11 AND both actual row counts0',newly_owned_available=changed,read_only_projections=c['source_projections']))
 lk.save(out/'result.json',dict(result=passed['result'],new_original_instructions=24453+51+passed['new_AP_original_instructions'],new_SPTM_retyped_pages=len(changed),selected_physical=hex(c['owned_physical']),returned_page=passed['returned_page'],checkpoint='checkpoint.json.gz',source_checkpoint='owned-source.json',checks=['checks.json','export/checks.json','ap/checks.json'],old_original_scopes_reexecuted=0,active_task_handles=[],remaining='native890b0 loader/SPTM-ro and real TTBR installation; AP boot/page allocator inputs remain separate explicit software function ABIs'))
 print(json.dumps(lk.load(out/'result.json'),indent=2))

if __name__=='__main__':
 a=args()
 try:
  if a.phase=='producer':produce(a)
  elif a.phase=='export':
   from research.vm_upl_lifetime.owned_page_lifecycle_check import export_check
   export_check(a)
  else:ap_raw(a);ap_continue(a)
 except BaseException:
  a.out.mkdir(parents=True,exist_ok=True);(a.out/('runner-'+a.phase+'-failure.txt')).write_text(traceback.format_exc());raise
