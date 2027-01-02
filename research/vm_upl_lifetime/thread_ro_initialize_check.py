"""New inline thread_ro_create prefix and explicit postallocator continuation.

Only new target scopes execute. The original missing-inventory Frame is kept;
the postallocator branch is a separately declared interior function ABI.
"""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,subprocess,sys
from pathlib import Path
import page_lifecycle_check as pl
from page_lifecycle_check import B,KC,U,Call,Bus,Read,Write,Action,load,save,compressed,memory,put
from object_lock_check import original
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM

HERE=Path(__file__).resolve().parent
PRE,POST,END=B+0x806c8a0,B+0x806c8b4,B+0x806c8d0
TASK=B+0x16e00000
STACK_INIT=B+0x8052c14
PRODUCER_STACK,PRODUCER_SP,SOFTWARE_BOOT=0x8f00000,0x8f03f00,0x920000
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in 'value stop missing width reads writes actions thread parent_task template_address element'.split()]+[(n,C.c_uint)for n in 'status returned template_owner_written thread_pointer_published'.split()]

def prepare(parent):
 c=copy.deepcopy(load(parent/'pager-input.json.gz'))
 th=c['architecture']['tpidr_el1'];tro=int(c['thread_ro_input']['element'],0)
 c.update(name='thread-ro-create-missing-zone-inventory',entry=PRE,registers=[0]*31,
  boundaries=[END],initial_q=bytes(512).hex(),initial_nzcv=0x20000000,profile=1)
 c['registers'][19]=th;c['registers'][20]=TASK;c['registers'][30]=0x110000
 # Remove the VFS fixture's completed owner/publication; keep declared raw
 # storage and zone geometry. No RO object output survives into this input.
 put(c,th+0x3e0,0xcccccccccccccccc)
 for j in range(0x60):put(c,tro+j,0xcc,1)
 # Credentials/ports originate in earlier uthread/ipc initialization. Here
 # their template bytes are explicit opaque caller data, not synthetic refs.
 template=bytes((0x41+j)%256 for j in range(0x60))
 for j,v in enumerate(template):put(c,c['sp']+0x10+j,v,1)
 c['provenance']=['new same-Bus thread_ro initialization function ABI on VFS declared input storage',
  'actual preallocator instructions alone overwrite template.owner and template.task',
  'template credentials/ports are opaque explicit caller bytes; thread/task are explicit caller parameters',
  'thread t_tro and the entire destination element start as raw CC; no owner or publication is supplied',
  'no allocator success service; native zone3/stats and protected-copy dependencies remain strict']
 c['native_allocator']=False;c['parent_input']=str(parent/'pager-input.json.gz')
 return c

def source(k):
 cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);words={};decoded={}
 # Inline caller plus complete allocator/validator/pmap functions; the query
 # prefix is included only up to its first real external metadata load.
 for lo,hi in [(0x806c8a0,0x806c8d0),(0x808de5c,0x808df14),
               (0x808df94,0x808e120),(0x814a678,0x814a7e0),
               (0x8726990,0x87269ac)]:
  for pc in range(B+lo,B+hi,4):
   w=k.word(pc)[0];i=next(cs.disasm(w,pc));words[pc]=w;decoded[pc]=(i.mnemonic,i.op_str)
 return words,decoded,dict(build='21G93',words=[[pc,w.hex(),*decoded[pc]]for pc,w in sorted(words.items())],
  source=['osfmk/kern/thread.c:348..356,1375..1385','osfmk/kern/zalloc.c:7132..7139,7200..7240'],
  inline_owner_writer=hex(PRE),inline_task_writer=hex(B+0x806c8a4),publication_writer=hex(B+0x806c8b8),
  thread_create_internal=hex(B+0x806c720),zalloc_ro=hex(B+0x808de5c),zalloc_ro_mut=hex(B+0x808df94),
  protected_copy=hex(B+0x814a678),native_inventory_stats=hex(B+0xab61188),
  kernel_stack_size=hex(B+0x7a8cb00),protected_copy_query_metadata=hex(B+0x7ad6468))

def reference(lib,c):
 cells=memory(c['blocks']);accesses=[];strict=[]
 @Read
 def read(_,pc,a,n,out):
  if any(a+j not in cells for j in range(n)):strict.append([1,pc,a,n]);return 0
  d=bytes(cells[a+j]for j in range(n));out[0]=int.from_bytes(d,'little');accesses.append(['r',pc,a,n,d.hex()]);return 1
 @Write
 def write(_,pc,a,n,v):
  if any(a+j not in cells for j in range(n)):strict.append([2,pc,a,n]);return 0
  d=v.to_bytes(n,'little');cells.update(enumerate(d,a));accesses.append(['w',pc,a,n,d.hex()]);return 1
 @Action
 def action(*_):raise AssertionError('unexpected architecture input')
 bus=Bus(None,read,read,write,action);r=Result()
 if c['entry']==STACK_INIT:
  lib.vm_thread_ro_stack_initialize_reference(C.byref(bus),c['sp'],c['registers'][30],C.byref(r))
 else:lib.vm_thread_ro_initialize_reference(C.byref(bus),c['entry'],(U*31)(*c['registers']),c['sp'],C.byref(r))
 if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
 return dict(status=r.status,stop=r.stop,strict=strict,result=pl.serial(r),accesses=accesses,architecture_events=[],
  blocks=[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in c['blocks']])

def compare(c,t,g):
 # Stack save slots are callee-private; the source template is escaped
 # semantic state and is compared along with every byte outside that stack.
 sp=c['sp'];lo=c.get('private_stack_base',sp&~0x3fff);hi=lo+0x4000
 escaped=c.get('escaped_ranges',[[sp+0x10,sp+0x70]])
 private=lambda a:lo<=a<hi and not any(x<=a<y for x,y in escaped)
 ta=[x for x in t['accesses']if not private(x[2])];ga=[x for x in g['accesses']if not private(x[2])]
 assert ga==ta,dict(original=ta,C=ga)
 tm,gm=memory(t['blocks']),memory(g['blocks']);diff=[hex(a)for a in tm if not private(a)and gm[a]!=tm[a]]
 assert not diff,diff[:8]
 assert(t['status'],t['stop'],t['strict'])==(g['status'],g['stop'],g['strict'])
 assert t['architecture_events']==g['architecture_events']
 return dict(name=c['name'],status='PASS_EXACT_PRODUCER_BOUNDARY',words=t['instructions'],
  stop=hex(t['stop']),strict=t['strict'],applicable_reads=sum(x[0]=='r'for x in ga),
  applicable_writes=sum(x[0]=='w'for x in ga),RAM_bytes=sum(not private(a)for a in tm),
  template_owner_written=g['result']['template_owner_written'],thread_pointer_published=g['result']['thread_pointer_published'])

def metadata(out):
 c=load(out/'01-preallocator-input.json.gz');a=load(out/'01-preallocator-target.json.gz')
 p=load(out/'02-postallocator-input.json.gz');b=load(out/'02-postallocator-target.json.gz')
 mi,ma,mb=map(lambda x:memory(x['blocks']),(c,a,b))
 value=lambda m,addr:int.from_bytes(bytes(m[addr+j]for j in range(8)),'little')
 th=c['registers'][19];tro=p['registers'][0];sp=c['sp']
 assert value(mi,th+0x3e0)==value(mi,tro)==0xcccccccccccccccc
 assert value(ma,sp+0x10)==th and value(ma,sp+0x38)==TASK
 assert value(ma,th+0x3e0)==0xcccccccccccccccc
 assert value(mb,th+0x3e0)==tro
 assert bytes(mb[tro+j]for j in range(0x60))==b'\xcc'*0x60
 assert len([r for r in b['accesses']if r[0]=='w'and r[2]==th+0x3e0])==1
 assert [r[2]for r in a['accesses']if r[0]=='w'and sp+0x10<=r[2]<sp+0x70]==[sp+0x10,sp+0x38]
 result=dict(status='PASS_ACTUAL_OWNER_TEMPLATE_AND_SINGLE_T_TRO_PUBLICATION',
  owner_template=hex(value(ma,sp+0x10)),parent_task_template=hex(value(ma,sp+0x38)),
  published_t_tro=hex(value(mb,th+0x3e0)),publication_writes=1,RO_element_unchanged_raw_CC=True,
  source_uthread_ipc_fields='opaque caller template inputs retained',protected_mutation_completed=False,
  native_allocator_stop=hex(a['stop']),postallocator_stop=hex(b['stop']),guest_or_C_executions=0)
 save(out/'metadata-checks.json',result);print(result)

def adrp_value(pc,raw):
 word=int.from_bytes(raw,'little');assert word&0x9f000000==0x90000000
 imm=((word>>5)&0x7ffff)<<2|((word>>29)&3)
 if imm&0x100000:imm-=0x200000
 return(word&31,(pc&~0xfff)+(imm<<12))

def precise_original(c,words,decoded):
 # The shared raw runner raises Python Fault inside a Unicorn memory hook.
 # Unicorn may then clobber the failed load's destination register. Preserve
 # the actual before-instruction Frame for this new strict data-abort scope;
 # retain the raw post-hook Frame as diagnostic evidence as well.
 text=inspect.getsource(original).replace('def original(', 'def precise_raw(',1)
 edits=[('status=missing=width=retired=0','status=missing=width=retired=0;precise_fault_frame=None'),
  ('pc=machine.reg_read(ar.UC_ARM64_REG_PC);stop=pc','pc=machine.reg_read(ar.UC_ARM64_REG_PC);stop=pc;before=frame()'),
  ('except Fault:break','except Fault:precise_fault_frame=before;break'),
  ('initial_frame=initial,frame=frame(),instructions=retired,','initial_frame=initial,frame=precise_fault_frame or frame(),raw_post_hook_frame=frame(),instructions=retired,')]
 for old,new in edits:
  assert text.count(old)==1,old
  text=text.replace(old,new,1)
 namespace=dict(vars(sys.modules[original.__module__]));exec(compile(text,__file__+':precise-raw','exec'),namespace)
 return namespace['precise_raw'](c,words,decoded)

def stack_producer(a):
 out=a.output;root=out/'stack-producer';root.mkdir(exist_ok=True)
 if not(root/'experiment.json').exists():save(root/'experiment.json',dict(
  hypothesis='actual earlier stack_init can produce kernel_stack_size, then unchanged inline producer and validator prefix can be read-proof reused to advance protected mutation',
  explicit_new_ABI='PE boot_args pointer and empty command line before stack_init; non-native function ABI',
  expected='complete stack_init emits size4000/masks; resumed actual source validation reaches first real pmap/libsptm dependency',
  old_original_words_reexecuted=0,allocator_success_services=0,new_hardware_inputs=0))
 k=KC(a.kernel);words,decoded,receipt=source(k);cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
 for lo,hi in[(0x8052c14,0x8052d28),(0x870136c,0x8701790)]:
  for pc in range(B+lo,B+hi,4):
   w=k.word(pc)[0];i=next(cs.disasm(w,pc));words[pc]=w;decoded[pc]=(i.mnemonic,i.op_str)
 receipt.update(words=[[pc,w.hex(),*decoded[pc]]for pc,w in sorted(words.items())],
  stack_init=hex(STACK_INIT),stack_init_startup_record=hex(B+0xac70530),
  startup_order='TUNABLES subsystem1, rank7fffffff',stack_init_source='osfmk/kern/stack.c:109..133',
  file_zero_is_not_runtime_stack_size=True)
 sys.path.insert(0,str(HERE.parent/'vm_bootstrap'))
 from early_map_zone_check import section
 declarations=[]
 for addr,n,role in[(B+0xac70530,24,'stack_init startup record'),(B+0x7a8cb00,8,'file declaration, not admitted as runtime value')]:
  data,proof=section(k,addr,n);declarations.append(dict(address=hex(addr),data=data.hex(),source=proof,role=role))
 receipt['stack_init_declarations']=declarations
 if not(root/'source.json').exists()or not load(root/'source.json').get('stack_init_declarations'):save(root/'source.json',receipt)
 if a.metadata_only:
  end=load(root/'04-protected-copy-target.json.gz');checkpoint=load(root/'checkpoint.json.gz')
  checkpoint.update(retained_native_stack_boundary='../02-postallocator-target.json.gz',
   raw_post_hook_frame=end.get('raw_post_hook_frame'),
   precise_fault_frame='saved before the unretired failed load; no destination-register update')
  compressed(root/'checkpoint.json.gz',checkpoint)
  checks=load(root/'checks.json');checks['excluded_diagnostic']=dict(
   target='diagnostic-imprecise-load-frame-target.json.gz',retired_words=0,
   reason='old shared raw runner saved failed LDR destination as zero; precise original ADRP result recovered without prefix execution')
  save(root/'checks.json',checks);print('UPDATED_STATIC_RECEIPTS_AND_FRAME_PROVENANCE; guest=0; C=0');return
 ip=root/'03-stack-init-input.json.gz';tp=root/'03-stack-init-target.json.gz'
 if not ip.exists():
  c=copy.deepcopy(load(out/'01-preallocator-input.json.gz'));c.update(name='earlier-stack-init-explicit-empty-bootargs',
   entry=STACK_INIT,sp=PRODUCER_SP,registers=[0]*30+[0x110000],boundaries=[],
   private_stack_base=PRODUCER_STACK,escaped_ranges=[])
  cells=memory(c['blocks'])
  for addr,n in[(PRODUCER_STACK,0x4000),(B+0x7a8cb00,8),(B+0x79d2f80,16),(B+0x7ad5568,8),(SOFTWARE_BOOT,0x6d)]:
   assert not any(addr+j in cells for j in range(n)),hex(addr)
   c['blocks'].append(dict(address=addr,data=(b'\xcc'*n).hex()))
  put(c,B+0x7ad5568,SOFTWARE_BOOT);put(c,SOFTWARE_BOOT+0x6c,0,1)
  c['explicit_stack_startup_ABI']=dict(boot_args_pointer=hex(SOFTWARE_BOOT),commandline='',
   source='independent caller-provided software boot policy; not native boot observations',
   size_masks='raw CC destinations; all values come from actual stack_init instructions',
   order='stack_init executes before inline thread_ro_create/postallocator branch')
  compressed(ip,c)
 c=load(ip)
 if not tp.exists():compressed(tp,original(c,words,decoded))
 producer=load(tp)
 # Reuse only existing accesses after proving every successful read under
 # the new earlier producer. Do not paste completed old RAM into this Bus.
 resumeip=root/'04-protected-copy-input.json.gz';resumetp=root/'04-protected-copy-target.json.gz'
 if resumeip.exists():
  old=load(resumeip)
  if old['entry']==B+0x808dff8 and old['registers'][8]==0:
   # Preserve the first failed attempt. It directly exposed the shared
   # runner's imprecise fault-register snapshot; no prefix is reexecuted.
   resumeip.rename(root/'diagnostic-imprecise-load-frame-input.json.gz')
   if resumetp.exists():resumetp.rename(root/'diagnostic-imprecise-load-frame-target.json.gz')
 if not resumeip.exists():
  sys.path.insert(0,str(HERE.parent/'vm_bootstrap'))
  from early_map_inventory_check import replay_read_proof
  ordered=copy.deepcopy(load(out/'01-preallocator-input.json.gz'));ordered['blocks']=copy.deepcopy(producer['blocks'])
  proofs=[]
  for name in('01-preallocator','02-postallocator'):
   target=load(out/(name+'-target.json.gz'))
   proofs.append(dict(source_target=name+'-target.json.gz',accesses=replay_read_proof(ordered,target['accesses']),
    cached_words=target['instructions'],architecture_events=target['architecture_events']))
  last=load(out/'02-postallocator-target.json.gz');f=last['frame'];origsp=ordered['sp']
  ordered.update(name='actual-validator-after-earlier-stack-init',entry=f['pc'],registers=f['x'],sp=f['sp'],
   initial_q=f['q'],initial_nzcv=f['nzcv']<<28,private_stack_base=origsp&~0x3fff,
   escaped_ranges=[[origsp+0x10,origsp+0x70]],retained_native_allocator_frame=load(out/'01-preallocator-target.json.gz')['frame'],
   ordered_producer=tp.name,postallocator_contract=load(out/'02-postallocator-input.json.gz')['postallocator_ABI'])
  writer=B+0x808dff4;reg,value=adrp_value(writer,words[writer]);assert reg==8
  assert last['trace'][-2:]==[writer,B+0x808dff8]
  # The failed LDR X8,[X8,#B00] has no architectural destination update.
  # Recover X8 from its immediately preceding retired ADRP, rather than
  # accepting Unicorn's post-fault zero as a valid architectural input.
  ordered['registers'][reg]=value
  ordered['precise_fault_frame_recovery']=dict(register='X8',value=hex(value),
   actual_retired_writer=hex(writer),word=words[writer].hex(),failed_load=hex(B+0x808dff8),
   raw_saved_value=hex(f['x'][8]),basis='retired ADRP result; failed LDR does not commit its destination',
   failed_attempt='diagnostic-imprecise-load-frame-target.json.gz')
  save(root/'cached-prefix-read-proof.json',dict(passed=True,prefixes=proofs,old_original_words_reexecuted=0,
   retained_native_stack_boundary=hex(last['stop']),no_donor_RAM=True))
  compressed(resumeip,ordered)
 resume=load(resumeip)
 if not resumetp.exists():compressed(resumetp,precise_original(resume,words,decoded))
 targets=[(c,producer),(resume,load(resumetp))]
 if a.targets_only:print([(x['name'],t['instructions'],hex(t['stop']))for x,t in targets]);return
 co=root/'C';co.mkdir(exist_ok=True);so=co/'reference.so'
 build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(HERE/'thread_ro_initialize.c'),'-o',str(so)],capture_output=True,text=True)
 (co/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
 lib=C.CDLL(str(so.resolve()));lib.vm_thread_ro_initialize_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,C.POINTER(Result)]
 lib.vm_thread_ro_stack_initialize_reference.argtypes=[C.POINTER(Bus),U,U,C.POINTER(Result)]
 rows=[]
 for i,(inp,t)in enumerate(targets,3):
  cp=co/(f'{i:02d}-target.json.gz')
  if not cp.exists():compressed(cp,reference(lib,inp))
  g=load(cp);rows.append(compare(inp,t,g))
 end=targets[-1][1];m=memory(end['blocks']);integer=lambda addr:int.from_bytes(bytes(m[addr+j]for j in range(8)),'little')
 assert producer['status']==0 and producer['stop']==0x110000
 assert(integer(B+0x7a8cb00),integer(B+0x79d2f80),integer(B+0x79d2f88))==(0x4000,0x3fff,0xffffffffffffc000)
 tro=int(c['thread_ro_input']['element'],0);assert bytes(m[tro+j]for j in range(0x60))==b'\xcc'*0x60
 assert(end['status'],end['stop'])==(1,B+0x87269a4)
 compressed(root/'checkpoint.json.gz',dict(frame=end['frame'],blocks=end['blocks'],architecture=resume['architecture'],
  retained_native_allocator_frame=resume['retained_native_allocator_frame'],
  retained_native_stack_boundary='../02-postallocator-target.json.gz',raw_post_hook_frame=end.get('raw_post_hook_frame'),
  precise_fault_frame='saved before the unretired failed load; no destination-register update',
  parent_input=resumeip.name,protected_mutation_completed=False,owner_copied_to_RO=False))
 checks=dict(status='PASS_REAL_STACK_INIT_TO_PROTECTED_COPY_BOUNDARY',cases=rows,
  new_original_words=sum(x['words']for x in rows),cached_old_original_words=39,old_original_words_reexecuted=0,
  kernel_stack_size=hex(integer(B+0x7a8cb00)),protected_copy_stop=hex(end['stop']),
  missing_libsptm_initialized=hex(B+0x7ad6468),RO_owner_initialized=False,successful_callee_services=0,
  excluded_diagnostic=dict(target='diagnostic-imprecise-load-frame-target.json.gz',retired_words=0,
   reason='old shared raw runner saved failed LDR destination as zero; precise original ADRP result recovered without prefix execution'))
 save(root/'checks.json',checks);print(checks)

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Path('../../thread-ro-initialize'))
 p.add_argument('--parent',type=Path,default=Path('../../vfs-vnode-reference'))
 p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
 p.add_argument('--targets-only',action='store_true');p.add_argument('--metadata-only',action='store_true');p.add_argument('--stack-producer',action='store_true')
 a=p.parse_args();out=a.output;out.mkdir(exist_ok=True,parents=True)
 if a.stack_producer:stack_producer(a);return
 if a.metadata_only:metadata(out);return
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(
  hypothesis='actual inline thread_ro_create produces template owner/task and postallocator t_tro before the protected mutation requires real stack/mapping state',
  expected='native allocation stops at missing zone3 stats; explicit fresh-storage postallocator branch publishes pointer and preserves first missing validation/global',
  allocator_success_services=0,old_passed_inputs_reexecuted=0,new_hardware_inputs=0))
 k=KC(a.kernel);words,decoded,receipt=source(k)
 if not(out/'source.json').exists():save(out/'source.json',receipt)
 ip=out/'01-preallocator-input.json.gz';tp=out/'01-preallocator-target.json.gz'
 if not ip.exists():compressed(ip,prepare(a.parent))
 c=load(ip)
 if not tp.exists():compressed(tp,original(c,words,decoded))
 t=load(tp)
 postip=out/'02-postallocator-input.json.gz';posttp=out/'02-postallocator-target.json.gz'
 if not postip.exists():
  post=copy.deepcopy(c);post.update(name='explicit-fresh-storage-postallocator-internal-ABI',entry=POST,blocks=copy.deepcopy(t['blocks']))
  post['registers'][0]=int(c['thread_ro_input']['element'],0)
  post['postallocator_ABI']=dict(entry=hex(POST),X0=hex(post['registers'][0]),storage_size=0x60,
   parent_original_strict_frame=tp.name,allocator_executed_successfully=False,
   caller_registers='explicit original caller X19/thread and X20/task; original caller SP; no unwind of suspended allocator',
   source_template='actual owner/task writes from this same Bus preallocator prefix')
  compressed(postip,post)
 post=load(postip)
 if not posttp.exists():compressed(posttp,original(post,words,decoded))
 pts=[(c,t),(post,load(posttp))]
 if a.targets_only:print([(c['name'],t['instructions'],hex(t['stop']))for c,t in pts]);return
 co=out/'C';co.mkdir(exist_ok=True);so=co/'reference.so'
 build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(HERE/'thread_ro_initialize.c'),'-o',str(so)],capture_output=True,text=True)
 (co/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
 lib=C.CDLL(str(so.resolve()));lib.vm_thread_ro_initialize_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,C.POINTER(Result)]
 rows=[]
 for i,(c,t)in enumerate(pts,1):
  cp=co/(f'{i:02d}-target.json.gz')
  if not cp.exists():compressed(cp,reference(lib,c))
  g=load(cp);rows.append(compare(c,t,g))
 # Save the exact pending Frame and both the changed thread pointer and
 # still-uninitialized RO element for an ordered future pmap continuation.
 final=pts[-1][1];compressed(out/'checkpoint.json.gz',dict(frame=final['frame'],blocks=final['blocks'],
  architecture=post['architecture'],pending_native_allocator_frame=pts[0][1]['frame'],
  parent_input=postip.name,protected_mutation_completed=False,owner_copied_to_RO=False))
 checks=dict(status='PASS_THREAD_RO_INITIALIZATION_PREFIX',cases=rows,new_original_words=sum(r['words']for r in rows),
  successful_allocator_services=0,old_passed_scopes_reexecuted=0,RO_owner_initialized=False)
 save(out/'checks.json',checks);print(checks)

if __name__=='__main__':main()
