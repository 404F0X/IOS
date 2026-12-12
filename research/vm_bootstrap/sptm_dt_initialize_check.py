"""Actual72924 DT initialization on explicit raw copied-BootArgs/whole-ADT ABI."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,struct,subprocess
from pathlib import Path
import sptm_io_ranges_check as io
import sptm_boot_post_ctrr_check as post
import sptm_boot_layout_from_main as main_layout
from research.sptm_startup_memory.dt_words import WORDS
from vnode_reference_check import U,Call,Bus,Invoke,Read,Write,Action,load,save,compressed,memory

HERE=Path(__file__).resolve().parent;B=io.B;ENTRY=B+0x72924;RETURN=0x1b0000
DT=0x1ce0000;WRAPPER=0x1cf0000;STACK=0xea00000;SP=STACK+0x3e00
ROOT=B+0x582b8;LENGTH=ROOT+8;NODE=B+0x586f8;FLAGS=B+0xa53f8;WRAPPER_PTR=B+0x589a0
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in'value stop missing width reads writes actions root length wrapper node old_phase phase_operand phase'.split()]+[('status',C.c_uint),('returned',C.c_uint)]

def bind(k=None,*,base=B):
 w,d,p=io.bind(k);im=io.debug.files(k)['sptm'];raw,proof=im.read(ENTRY,0xd4)
 for ins in io.vr.Cs(io.vr.CS_ARCH_ARM64,io.vr.CS_MODE_ARM).disasm(raw,ENTRY):
  assert int.from_bytes(ins.bytes,'little')==WORDS[ins.address-B][0]
  w[ins.address]=bytes(ins.bytes);d[ins.address]=(ins.mnemonic,ins.op_str)
 for a in(B+0x79418,B+0x94a44,B+0x94a84):w.pop(a,None);d.pop(a,None)
 if base!=B:
  w={base+pc-B:raw for pc,raw in w.items()};d={pc:(ins.mnemonic,ins.op_str)for pc,raw in w.items()for ins in io.vr.Cs(io.vr.CS_ARCH_ARM64,io.vr.CS_MODE_ARM).disasm(raw,pc)}
 return w,d,dict(helper=p,initializer=proof,entry=base+0x72924,end=base+0x729f8,base=base,source_linked_base=B,code_relocation='same original relative instruction bytes at base+linked_offset',words=[[pc,raw.hex(),*d[pc]]for pc,raw in sorted(w.items())])

def software_tree(*,missing=False):
 mm=io.adt.encode_node({'name':b'memory-map\0','SPTM-ro':struct.pack('<QQ',0x3000000000,0x4000)})
 unused=io.adt.encode_node({'name':b'unused\0'},[io.adt.encode_node({'name':b'grandchild\0'})])
 children=[unused]
 if not missing:children.append(io.adt.encode_node({'name':b'chosen\0'},[mm]))
 return io.adt.encode_node({'name':b'device-tree\0'},children)

def declare_inputs(k,c,*,tree=None,tree_address=DT,wrapper=WRAPPER,stack=STACK,phase=1,boot_fields=True,base=B):
 c.setdefault('blocks',[]);c.setdefault('source_blocks',[]);c.setdefault('private_ranges',[])
 add=post.ctrr.arm.runtime.optional.add;im=io.debug.files(k)['sptm']
 for a,n,role in[(B+0x6b10,0x90,'original directory path and missing-node diagnostics'),(B+0xcb40,0x60,'original phase diagnostic literals'),(B+0x9a40,0x30,'original name property/vector literal'),(B+0xfb40,8,'original stack guard'),(B+0x6be00,16,'original strcmp lane indices'),(B+0x9c000,4,'original strcmp configuration')]:
  data,proof=im.read(a,n);add(c,base+a-B,data,role,proof)
 if tree is not None:add(c,tree_address,bytes(tree),'explicit raw whole-root ADT bytes; no query result')
 add(c,wrapper,b'\xa5'*16,'raw root/length wrapper output storage; actual72954 writes both')
 add(c,base+NODE-B,b'\xa5'*8,'raw chosen/memory-map output storage; actual725FC writes it')
 add(c,base+WRAPPER_PTR-B,struct.pack('<Q',wrapper),'explicit function-environment wrapper storage address; no root/length result')
 add(c,base+FLAGS-B,struct.pack('<Q',phase),'explicit caller phase input; actual729A4 publishes selected bit')
 add(c,stack,b'\xcc'*0x4000,'raw private initializer/recursive-helper stack')
 if boot_fields:add(c,base+ROOT-B,struct.pack('<QI',tree_address,len(tree)if tree is not None else 0),'explicit software copied-BootArgs DT address/u32 length fields; complete BootArgs absent')
 c['private_ranges'].append([stack,stack+0x4000])
 g=dict(tree=tree_address,tree_bytes=len(tree)if tree is not None else None,wrapper=wrapper,sp=stack+0x3e00,stack=stack,bootargs_dt_address=base+ROOT-B,bootargs_dt_length=base+LENGTH-B,node=base+NODE-B,flags=base+FLAGS-B,base=base)
 c['dt_initialize_geometry']=g;return g

def abi(c,*,frame=None):
 if frame is not None:return dict(entry=ENTRY,registers=list(frame['x']),sp=frame['sp'],initial_q=frame['q'],initial_nzcv=frame['nzcv']<<28,stop_pc=frame['x'][30])
 x=[0x99660000+j for j in range(31)];x[30]=RETURN
 return dict(entry=c['dt_initialize_geometry']['base']+0x72924,registers=x,sp=c['dt_initialize_geometry']['sp'],initial_q=bytes(512).hex(),initial_nzcv=0x20000000,stop_pc=RETURN)

def fixture(k=None,*,tree=None,phase=1,boot_fields=True,base=B):
 c=dict(blocks=[],source_blocks=[],private_ranges=[],architecture={},profile=1,software_profile=7,unicorn_cpu_model=3,
  native_boot_admission=False,native_loader_handoff=False,old_LAB_state_imported=False,successful_callee_services=0,
  source_domain='explicit72924 copied-BootArgs DT fields and raw whole-tree function ABI; native finalDT/copy unavailable')
 declare_inputs(k,c,tree=software_tree()if tree is None else tree,phase=phase,boot_fields=boot_fields,base=base);c.update(abi(c));return c

def inputs(k=None):
 rows=[]
 def case(name,**kw):c=fixture(k,**kw);c['name']=name;rows.append(c);return c
 case('missing-native-copied-DT-fields',boot_fields=False)
 case('software-first-init-publishes-bit1')
 case('software-second-init-publishes-bit2',phase=3)
 case('software-third-init-duplicate-bit2',phase=7)
 case('software-chosen-memory-map-missing',tree=software_tree(missing=True))
 c=case('software-DT-address-overflow');post.ctrr.replace(c,ROOT,struct.pack('<QI',(1<<64)-8,16),'explicit invalid copied-DT address/length causing carry')
 c=case('software-DT-length-missing');post.ctrr.arm.runtime.optional.remove(c,LENGTH,4)
 c=case('software-node-output-missing');post.ctrr.arm.runtime.optional.remove(c,NODE,8)
 c=case('software-phase-input-missing');post.ctrr.arm.runtime.optional.remove(c,FLAGS,8)
 return rows

def build(out):
 out.mkdir(exist_ok=True);units=[HERE/n for n in('sptm_dt_initialize.c','sptm_io_ranges.c','sptm_debug_header.c','sptm_boot_post_ctrr.c','sptm_boot_ctrr.c','sptm_boot_descriptor.c')]
 units +=[HERE.parent/'sptm_startup_memory'/n for n in('boot_layout.c','allocator.c')]
 for p in units+[p.with_suffix('.h')for p in units]:
  dest=out/p.name
  if not dest.exists():dest.write_bytes(p.read_bytes())
  assert dest.read_bytes()==p.read_bytes(),'source changed: use new reference name'
 so=out/'reference.so'
 if not so.exists():
  r=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*map(str,units),'-o',str(so)],capture_output=True,text=True);(out/'build.log').write_text(r.stdout+r.stderr);assert not r.returncode,r.stderr
 lib=C.CDLL(str(so.resolve()))
 for name,typ in[('vm_sptm_dt_initialize_reference',Result),('vm_sptm_boot_ctrr_reference',post.ctrr.Result),('vm_sptm_boot_post_ctrr_reference',post.Result)]:getattr(lib,name).argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(typ)]
 lib.sptm_boot_layout_prefix.argtypes=[C.POINTER(main_layout.layout.Services),U,U,U,U,U,C.POINTER(main_layout.layout.Result)]
 return lib

def reference(lib,c,w,d):
 cells=memory(c['blocks']);accesses=[];strict=[];calls=[];domain=post.ctrr.Domain(c,w,d)
 @Read
 def read(_,pc,a,n,out):
  if any(a+j not in cells for j in range(n)):strict.append([1,pc,a,n]);return 0
  raw=bytes(cells[a+j]for j in range(n));out[0]=int.from_bytes(raw,'little');accesses.append(['r',pc,a,n,raw.hex()]);return 1
 @Write
 def write(_,pc,a,n,v):
  if any(a+j not in cells for j in range(n)):strict.append([2,pc,a,n]);return 0
  raw=(v&((1<<(8*n))-1)).to_bytes(n,'little');cells.update(enumerate(raw,a));accesses.append(['w',pc,a,n,raw.hex()]);return 1
 @Action
 def action(_,kind,pc,operand,out):
  if kind in(17,18):
   word=int.from_bytes(w[pc],'little');domain.events.append(dict(kind=kind,pc=pc,word=word,operand=operand,stack_pointer=out[0],known=False));strict.append([3,pc,word,0]);return 0
  known,v,event=domain.call(kind,pc,operand);out[0]=v;return int(known)
 @Invoke
 def invoke(_,p,out):calls.append(post.ctrr.arm.io.vr.pl.serial(p.contents));out.contents.status=4;out.contents.stop=p.contents.target;out.contents.missing=p.contents.target;return 0
 bus=Bus(None,read,read,write,action);a=abi(c);r=Result()
 lib.vm_sptm_dt_initialize_reference(C.byref(bus),a['entry'],(U*31)(*a['registers']),a['sp'],a['registers'][30],c.get('dt_initialize_profile',7),invoke,None,C.byref(r))
 if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
 initial_result=post.ctrr.arm.io.vr.pl.serial(r);chain=None
 if c.get('run_chain'):
  assert not r.status and r.returned and not strict
  chain=dict(initializer=initial_result,initializer_accesses=len(accesses));a=post.ctrr.abi(c);cr=post.ctrr.Result()
  lib.vm_sptm_boot_ctrr_reference(C.byref(bus),a['entry'],(U*31)(*a['registers']),a['sp'],a['registers'][30],7,invoke,None,C.byref(cr))
  chain['CTRR']=post.ctrr.arm.io.vr.pl.serial(cr);assert not cr.status
  a=post.abi(c);pr=post.Result()
  lib.vm_sptm_boot_post_ctrr_reference(C.byref(bus),a['entry'],(U*31)(*a['registers']),a['sp'],a['registers'][30],7,invoke,None,C.byref(pr))
  chain['post']=post.ctrr.arm.io.vr.pl.serial(pr);assert pr.status==4 and pr.pending.target==main_layout.ENTRY and not strict
  bulk=[]
  @main_layout.layout.Read
  def bulk_read(_,a,out,n):
   if any(a+j not in cells for j in range(n)):strict.append(dict(kind='read',address=a,bytes=n));return -1
   raw=bytes(cells[a+j]for j in range(n));C.memmove(out,raw,n);bulk.append(['r',a,n,raw.hex()]);return 0
  @main_layout.layout.Write
  def bulk_write(_,a,src,n):
   if any(a+j not in cells for j in range(n)):strict.append(dict(kind='write',address=a,bytes=n));return -1
   raw=C.string_at(src,n);cells.update(enumerate(raw,a));bulk.append(['w',a,n,raw.hex()]);return 0
  @main_layout.layout.Service
  def service(_,pc,a0,a1,out):calls.append(dict(target=pc,arguments=[a0,a1]));return 1
  services=main_layout.layout.Services(None,bulk_read,bulk_write,service);lr=main_layout.layout.Result()
  status=lib.sptm_boot_layout_prefix(C.byref(services),B,*list(pr.layout_arguments),C.byref(lr))
  chain.update(layout=dict(status=status,stop=lr.stop_pc,physical=lr.physical,arguments=list(pr.layout_arguments)),bulk_accesses=bulk,same_recipient_cells=True,target_outputs_used_as_C_inputs=False)
 domain.close()
 return dict(status=r.status,result=post.ctrr.arm.io.vr.pl.serial(r),strict=strict,calls=calls,accesses=accesses,architecture_events=domain.events,architecture_bank=domain.state(),
  chain=chain,
  blocks=[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in c['blocks']])

def compare(c,t,g,out):
 escaped=[]
 if t['pending']:
  pc=t['pending'][-1]['pc'];n=24 if pc==B+0x729f0 else 8 if pc==B+0x729c8 else 0
  if n:escaped=[[t['frame']['sp'],t['frame']['sp']+n]]
 private=lambda a:any(lo<=a<hi for lo,hi in c['private_ranges'])and not any(lo<=a<hi for lo,hi in escaped)
 def beats(rows):return[[m,pc,a+j,min(8,n-j),raw[j*2:(j+min(8,n-j))*2]]for m,pc,a,n,raw in rows if not private(a)for j in range(0,n,8)]
 ta,ga=beats(t['accesses']),beats(g['accesses']);errors=[];diff={}
 if ta!=ga:
  j=next((j for j,(a,b)in enumerate(zip(ta,ga))if a!=b),min(len(ta),len(ga)));errors.append('ordered public access');diff=dict(index=j,original=ta[max(0,j-3):j+8],C=ga[max(0,j-3):j+8],counts=[len(ta),len(ga)])
 tm,gm=memory(t['blocks']),memory(g['blocks']);ram=[hex(a)for a in tm if not private(a)and tm[a]!=gm[a]]
 if ram:errors.append('applicable RAM')
 r=g['result']
 if(t['status'],t['stop'],t['strict'])!=(g['status'],r['stop'],g['strict']):errors.append('strict/pending boundary')
 if t['architecture_events']!=g['architecture_events']or t['architecture_bank']!=g['architecture_bank']:errors.append('architecture')
 if len(t['pending'])!=len(g['calls']):errors.append('pending count')
 for a,b in zip(t['pending'],g['calls']):
  if any(a[n]!=b[n]for n in('pc','target','return_pc'))or any(a['arguments'][j]!=b['arguments'][j]for j in range(8)if b['defined_argument_mask']>>j&1):errors.append('pending arguments')
 save(out/(c['name']+'-difference.json'),dict(errors=errors,accesses=diff,RAM=ram[:32],strict=[t['strict'],g['strict']]))
 return dict(name=c['name'],status='FAIL'if errors else'PASS',errors=errors,new_original_words=t['instructions'],public_accesses=len(ta),applicable_RAM_bytes=sum(not private(a)for a in tm),stop=hex(t['stop']),strict=t['strict'],result=r,escaped_diagnostic_stack=escaped)

def prepare_composed(k,parent):
 c=main_layout.prepare(parent);g=c['image_descriptor_geometry'];leaf=bytes.fromhex(c['serialized_node']);node=g['node']
 chosen=io.adt.encode_node({'name':b'chosen\0'},[leaf]);whole=io.adt.encode_node({'name':b'device-tree\0'},[chosen])
 assert whole.endswith(leaf);root=node-(len(whole)-len(leaf));optional=post.ctrr.arm.runtime.optional
 # Keep the source21 memory-map node at its original address. The only new
 # tree bytes are its serialized ancestors, supplied as explicit raw ADT.
 optional.add(c,root,whole[:-len(leaf)],'raw explicit device-tree/chosen ancestor headers around unchanged source21 memory-map bytes')
 post.ctrr.replace(c,g['wrapper'],b'\xa5'*16,'raw wrapper output storage; prior completed query bounds removed')
 post.ctrr.replace(c,NODE,b'\xa5'*8,'raw memory-map pointer output; prior explicit query result removed')
 declare_inputs(k,c,tree_address=root,wrapper=g['wrapper'],phase=5,tree=None,boot_fields=False)
 optional.add(c,ROOT,struct.pack('<QI',root,len(whole)),'explicit software copied-BootArgs whole-root DT pointer/u32 length')
 c['dt_initialize_geometry'].update(tree_bytes=len(whole))
 # Only raw output carriers reached before the first workspace read are
 # declared. No workspace, page stock, assigned VA, root or metadata enters.
 for off,n in[(0x59200,0x18),(0x59220,0x10),(0x593e0,4),(0x594c8,4),(0x594d8,8),(0x5bb40,16),(0xa5408,8),(0xa5e20,8),(0xa7e38,4)]:
  optional.add(c,B+off,b'\xa5'*n,'raw88770 output carrier; actual target/data C own all writes')
 im=io.debug.files(k)['sptm'];a=B+0xa5e28
 for va,vs,off,fs,name in im.segments:
  if va<=a and a+8<=va+vs:
   n=min(8,max(0,va+fs-a));raw=im.raw[off+a-va:off+a-va+n]+bytes(8-n);assert not any(raw)
   optional.add(c,a,raw,'actual cold isolated-group cursor read before write',dict(file=str(im.path),segment=name,file_bytes=n,zerofill_bytes=8-n));break
 else:raise KeyError(hex(a))
 c.update(name='source21-initializer-CTRR-post-layout-workspace-missing',run_chain=True,
  function_scheduling='explicit initializer function ABI, explicit gather/caller live registers; actual74F8C dispatch enters88770',
  removed_completed_query_inputs=True,root_MMU_domain_joined=False)
 cells=memory(c['blocks']);assert all(cells[NODE+j]==0xa5 for j in range(8))and all(cells[g['wrapper']+j]==0xa5 for j in range(16))
 assert B+0x59250 not in cells and B+0x59218 not in cells and B+0x5bb30 not in cells
 return c

def chain_originals(c,w,d,out,parent):
 stages=[];previous=None
 for label in('initializer','CTRR','post'):
  q=copy.deepcopy(c)
  if label=='initializer':q.update(abi(c))
  elif label=='CTRR':q.update(post.ctrr.abi(c))
  else:q.update(post.abi(c,frame=previous['frame']))
  if previous:q.update(blocks=previous['blocks'],original_bank_checkpoint=previous['architecture_bank'])
  ip=out/(label+'-input.json.gz');tp=out/(label+'-target.json.gz')
  if not ip.exists():compressed(ip,q)
  assert load(ip)==q
  if not tp.exists():
   reused=False
   if label in('CTRR','post'):
    if label=='CTRR':directory=parent.parent/'sptm-boot-ctrr';stem='source21-gather-community-complete'
    else:directory=parent;stem=main_layout.NAME+'-suffix'
    old=load(directory/(stem+'-input.json.gz'));target=load(directory/(stem+'-target.json.gz'))
    # A changed stop boundary is not an executed CPU input. Keep the saved
    # boundary for a prefix proof, then continue its own Frame if it proves.
    try:
     src=load(directory/'source.json');proved=post.ctrr.arm.runtime.inventory.read_proof(q,target,old,w,src,out/(label+'-read-proof.json'))
     compressed(tp,proved);reused=True
    except AssertionError as failure:save(out/(label+'-reuse-rejected.json'),dict(reason=str(failure),old_input=str(directory/(stem+'-input.json.gz')),old_target=str(directory/(stem+'-target.json.gz')),new_recipient_only=True,old_domain_reexecuted=False))
   if not reused:
    if label=='CTRR':
     correction=out/'CTRR-action-oracle-experiment.json'
     if not correction.exists():save(correction,dict(hypothesis='the new recipient CTRR stage must use its existing explicit-action oracle, rather than the later ordinary-data post oracle',expected='fresh CTRR domain equals initializer unchanged bank, then all real MSR/ISB/DSB/TLBI go through established community/maintenance actions',reject='initializer changed bank or any original output is supplied to C',first_attempt='post ordinary-data oracle raised UC_ERR_EXCEPTION on CTRR system instructions before target serialization; no C ran',old_passed_scopes_reexecuted=0))
     expected=post.ctrr.Domain(q,w,d)
     try:assert expected.state()==previous['architecture_bank']
     finally:expected.close()
     target=post.ctrr.original(q,w,d)
    else:target=post.original(q,w,d)
    compressed(tp,target)
  target=load(tp);stages.append(dict(stage=label,target=target));previous=target
  if label in('initializer','CTRR'):assert not target['status']
  else:assert target['status']==1 and target['strict'][0][2:]==[B+0x59250,8]
 combined=copy.deepcopy(previous)
 for key in('accesses','trace','architecture_events'):combined[key]=sum([s['target'][key]for s in stages],[])
 combined['pending']=[];combined['instructions']=sum(s['target']['instructions']for s in stages)
 combined['initial_frame']=stages[0]['target']['initial_frame'];combined['reused_words']=sum(s['target']['instructions']for s in stages if s['target'].get('cached_original_prefix'))
 tp=out/'target.json.gz'
 if not tp.exists():compressed(tp,combined)
 assert load(tp)==combined
 return stages,combined

def composed(k,out,parent,lib):
 out.mkdir(exist_ok=True)
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='real72924 on raw ancestors of unchanged source21 node publishes phase5->7 and actual node; independent CTRR/post then produce phase15 and two descriptors, so actual88770 crosses the old phase guard and first requires unproduced workspace59250',expected='new recipient only; reject old proof whenever CPU/ordered read changes; same raw Bus C computes all four producers, matching PC-aware ordered public accesses plus final RAM and actual missing workspace dependency',reject='completed query/phase/workspace/root installed, successful callee service, old domain replayed as guest, original output to C or changed producer public/RAM/strict state',old_passed_scopes_reexecuted=0,root_MMU_domain_joined=False))
 iw,id,init_source=bind(k);w,d,main_source=main_layout.bind(k)
 for pc,raw in iw.items():
  if pc in w:assert w[pc]==raw and d[pc]==id[pc]
  w[pc]=raw;d[pc]=id[pc]
 source=dict(initializer=init_source,main=main_source,words=[[pc,raw.hex(),*d[pc]]for pc,raw in sorted(w.items())])
 if not(out/'source.json').exists():save(out/'source.json',source)
 c=prepare_composed(k,parent);ip=out/'input.json.gz'
 if not ip.exists():compressed(ip,c)
 assert load(ip)==c
 stages,t=chain_originals(c,w,d,out,parent);cp=out/'C-result.json.gz'
 if not cp.exists():compressed(cp,reference(lib,c,w,d))
 g=load(cp);private=lambda a:any(lo<=a<hi for lo,hi in c['private_ranges'])
 def beats(rows):return[[m,pc,a+j,min(8,n-j),raw[j*2:(j+min(8,n-j))*2]]for m,pc,a,n,raw in rows if not private(a)for j in range(0,n,8)]
 continuous=stages[-1]['target'];cut=next(j for j,row in enumerate(continuous['accesses'])if main_layout.ENTRY<=row[1]<B+0x89d2c)
 word_cut=continuous['trace'].index(main_layout.ENTRY)
 save(out/'continuous-dispatch.json',dict(original_post_words=word_cut,original_layout_words=continuous['instructions']-word_cut,
  actual_BL_to_bound_88770_executed_continuously=True,original_post_target_retained=True,extra_original_instructions_for_stage_split=0))
 ta=beats(sum([s['target']['accesses']for s in stages[:2]],[])+continuous['accesses'][:cut]);ga=beats(g['accesses']);errors=[];diff={}
 if ta!=ga:
  j=next((j for j,(a,b)in enumerate(zip(ta,ga))if a!=b),min(len(ta),len(ga)));errors.append('PC-aware ordered public access');diff=dict(index=j,original=ta[max(0,j-3):j+8],C=ga[max(0,j-3):j+8],counts=[len(ta),len(ga)])
 tm,gm=memory(t['blocks']),memory(g['blocks']);ram=[hex(a)for a in tm if not private(a)and tm[a]!=gm[a]]
 if ram:errors.append('applicable RAM')
 if g['strict']!=[dict(kind='read',address=B+0x59250,bytes=8)]:errors.append('existing layout C missing workspace')
 if g['architecture_events']!=t['architecture_events']or g['architecture_bank']!=t['architecture_bank']:errors.append('architecture bank/events')
 integer=lambda a,n=8:int.from_bytes(bytes(gm[a+j]for j in range(n)),'little')
 if g['chain']['initializer']['phase']!=7 or g['chain']['post']['old_phase']!=7 or integer(FLAGS)!=63 or integer(post.COUNT,4)!=2:errors.append('real phase/descriptor chain')
 if len(g['calls'])!=1 or g['calls'][0]['target']!=main_layout.ENTRY:errors.append('resolved real dispatch/no service')
 result=dict(status='FAIL'if errors else'PASS_SPTM_DT_INITIALIZE_TO_LAYOUT',errors=errors,new_original_words=t['instructions']-t['reused_words'],reused_original_words=t['reused_words'],
  stages=[dict(stage=s['stage'],words=s['target']['instructions'],stop=hex(s['target']['stop']),strict=s['target']['strict'],reused=bool(s['target'].get('cached_original_prefix')))for s in stages],
  original_strict=t['strict'],C_strict=g['strict'],phase_after_initializer=g['chain']['initializer']['phase'],phase_before_post=g['chain']['post']['old_phase'],phase_at_workspace_missing=integer(FLAGS),descriptor_count=integer(post.COUNT,4),
  PC_aware_public_accesses=len(ta),continuous_post_words=word_cut,continuous_layout_words=continuous['instructions']-word_cut,layout_original_public_accesses=len(beats(continuous['accesses'][cut:])),layout_C_bulk_accesses=len(g['chain']['bulk_accesses']),applicable_RAM_bytes=sum(not private(a)for a in tm),
  differences=ram[:32],access_difference=diff,same_recipient_cells=True,C_uses_original_Frame_or_RAM=False,old_passed_scopes_reexecuted=0,successful_callee_services=0,root_MMU_domain_joined=False,
  layout_data_semantics_only=True,workspace_required_writer=hex(B+0x738cc),workspace_end_writer=hex(B+0x738d8),completed_workspace_or_page_inventory_added=False)
 save(out/'checks.json',result);print(result);assert not errors,errors

def active_unknown_original(c,w,d):
 # This architecture boundary executes no PAC word: the actual bound PACIBSP
 # requests an unavailable active-PAuth action and remains at that exact PC.
 domain=post.ctrr.Domain(c,w,d);text=inspect.getsource(post.ctrr.layout.oracle.original)
 text=text.replace("elif op=='pacibsp':machine.reg_write(ar.UC_ARM64_REG_PC,pc+4)","elif op=='pacibsp':\n            events.append(dict(kind=17,pc=pc,word=word,operand=machine.reg_read(GPR[30]),stack_pointer=machine.reg_read(ar.UC_ARM64_REG_SP),known=False));status=3;missing=word;break")
 ns=dict(vars(post.ctrr.layout.oracle));exec(compile(text,__file__+':active-action-unknown','exec'),ns)
 try:r=ns['original'](c,w,d);r.update(architecture_bank=domain.state(),opaque_return_PAC_ABI=False,active_PAuth_action_unknown=True);return r
 finally:domain.close()

def active_unknown(k,out,reference_name):
 out.mkdir(exist_ok=True)
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='relocated initializer profile8 requests actual PACIBSP before its prologue stores or any copied-DT read; absent active bank must stop on that exact word',expected='original bound-word architecture boundary and C action17 agree in PC/raw word/rawLR/SP, zero memory access and unchanged RAM',reject='profile7 opaque signing substituted, an output/prologue/DT read occurs after unknown PAC, or any original output reaches C',old_passed_scopes_reexecuted=0,scope='unknown active-PAuth boundary only; no claimed successful sign/auth execution'))
 base=0x3000000000;w,d,source=bind(k,base=base)
 if not(out/'source.json').exists():save(out/'source.json',source)
 c=fixture(k,base=base);c.update(name='relocated-active-PAuth-bank-unknown',dt_initialize_profile=8,software_profile=8)
 ip=out/(c['name']+'-input.json.gz');tp=out/(c['name']+'-target.json.gz')
 if not ip.exists():compressed(ip,c)
 assert load(ip)==c
 if not tp.exists():compressed(tp,active_unknown_original(c,w,d))
 t=load(tp);co=out/reference_name;lib=build(co);cp=co/(c['name']+'-C.json.gz')
 if not cp.exists():compressed(cp,reference(lib,c,w,d))
 row=compare(c,t,load(cp),co);save(out/'checks.json',dict(status='PASS_SPTM_DT_INITIALIZE_ACTIVE_UNKNOWN'if not row['errors']else'FAIL',case=row));print(row);assert not row['errors']

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--firmware',type=Path,default=Path('../recovered-artifacts/firmware'));p.add_argument('--output',type=Path,default=Path('../../sptm-dt-initialize'));p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C');p.add_argument('--composed',action='store_true');p.add_argument('--active-unknown',action='store_true');p.add_argument('--parent',type=Path,default=Path('../../sptm-boot-post-ctrr'));a=p.parse_args();out=a.output;out.mkdir(exist_ok=True)
 if a.active_unknown:active_unknown(a.firmware,out/'active-unknown',a.reference_name);return
 if a.composed:composed(a.firmware,out/'composed',a.parent,build(out/a.reference_name));return
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='real72924 publishes whole-root wrapper, calls linked72440/726A0/strcmp/skip bodies, discovers chosen/memory-map and atomically publishes bit1 then bit2',expected='new raw copied-DT function ABI matches original public ordered access, applicable RAM, strict diagnostics and architecture; missing native copied-DT address strictly stops7293C',reject='query result or completed root/phase installed, service success replacing a helper, public order/RAM/strict/architecture mismatch',old_passed_scopes_reexecuted=0,native_final_DT_or_complete_BootArgs_available=False))
 w,d,source=bind(a.firmware)
 if not(out/'source.json').exists():save(out/'source.json',source)
 cs=inputs(a.firmware);ts=[]
 for c in cs:
  ip=out/(c['name']+'-input.json.gz');tp=out/(c['name']+'-target.json.gz')
  if not ip.exists():compressed(ip,c)
  assert load(ip)==c
  if not tp.exists():compressed(tp,post.original(c,w,d))
  ts.append(load(tp))
 if a.targets_only:print([dict(name=c['name'],words=t['instructions'],stop=hex(t['stop']),strict=t['strict'])for c,t in zip(cs,ts)]);return
 co=out/a.reference_name;lib=build(co);rows=[]
 for c,t in zip(cs,ts):
  cp=co/(c['name']+'-C.json.gz')
  if not cp.exists():compressed(cp,reference(lib,c,w,d))
  rows.append(compare(c,t,load(cp),co))
 result=dict(status='FAIL'if any(r['errors']for r in rows)else'PASS_SPTM_DT_INITIALIZE',cases=rows,new_original_words=sum(r['new_original_words']for r in rows),public_accesses=sum(r['public_accesses']for r in rows),old_passed_scopes_reexecuted=0,successful_callee_services=0)
 save(co/'checks.json',result)
 if result['status']!='FAIL':save(out/'checks.json',result)
 print(result);assert result['status']!='FAIL'
if __name__=='__main__':main()
