"""Same physical/MMU/full438/copy Bus -> genuine active-PAuth DT initializer."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect
from pathlib import Path
import sptm_main_bootargs_check as boot
import sptm_dt_initialize_check as dt
import sptm_boot_publication_check as publication
from sptm_loader_backing import LoaderBacking,Unbacked
from vnode_reference_check import U,Bus,Read,Write,Action,Invoke,load,save,compressed
fixups=boot.fixups;Q=boot.Q;M=boot.M

def fixture():
 c=boot.full_fixture();a=c['plan']['allocation_abi']
 c['publication']=publication.fixture(capacity=c['plan']['memory_map']['DeviceTree'][1],bootargs_address=c['bootargs_address'],dt_address=c['plan']['memory_map']['DeviceTree'][0],top_of_kernel_data=a['ram_end'],plan=c['plan'])
 assert c['publication']['bootargs_raw']==c['complete_source_input']['raw'] and c['publication']['bootargs_layout']==c['complete_source_input']['layout']
 return c

def bind(c):
 w,d,old=boot.bind(c);iw,id,source=dt.bind(base=fixups.base(c));reader=LoaderBacking(c['plan']);bindings=[]
 try:
  for pc,raw in iw.items():
   physical=fixups.pa(c,pc-fixups.base(c));assert reader.read(physical,4)==raw;w[pc]=raw;d[pc]=id[pc];bindings.append([pc,physical,raw.hex()])
  raw=reader.read(fixups.pa(c,0x73698),0x20)
  for i in fixups.main.image.vr.Cs(fixups.main.image.vr.CS_ARCH_ARM64,fixups.main.image.vr.CS_MODE_ARM).disasm(raw,fixups.base(c)+0x73698):w[i.address]=bytes(i.bytes);d[i.address]=(i.mnemonic,i.op_str)
 finally:reader.close()
 # Preserve the next actual call as the unresolved boundary of this slice.
 w.pop(fixups.base(c)+0x6dc30,None);d.pop(fixups.base(c)+0x6dc30,None)
 return w,d,dict(ancestor=old,initializer=source,actual_PA_bindings=bindings,next_call=fixups.base(c)+0x736b4,next_target=fixups.base(c)+0x6dc30)

def original_publication(c,out):
 old=load(Q/'sptm-boot-publication/inputs.json')[0];saved=load(Q/'sptm-boot-publication/source-original.json')[0]
 keys=['bootargs_raw','bootargs_layout','adt_layout']if c.get('software_tree_control')else['bootargs_raw','tree_raw','edits','bootargs_layout','adt_layout']
 for key in keys:assert c['publication'][key]==old[key]
 assert not saved['status'] and saved['bootargs_retired'] and saved['adt_retired']
 if c.get('software_tree_control'):
  p=out/'software-ADT-source-original.json';q=c['publication']
  original=load(p)if p.exists()else publication.ds.source_publish(bytes.fromhex(q['tree_raw']),q['edits'],address=q['adt_layout']['address'],capacity=q['adt_layout']['capacity'])
  if not p.exists():save(p,original)
  assert original['status']=='PUBLISHED';return [saved['writes'][0],*original['writes']]
 save(out/'source-publication-read-proof.json',dict(status='PASS',source_input=str(Q/'sptm-boot-publication/inputs.json'),original=str(Q/'sptm-boot-publication/source-original.json'),unchanged_raw_fields=keys,source_writers_reexecuted=0,publication_bytes=[e['length']for e in saved['writes']]))
 return saved['writes']

def original_parent(c,out):
 # Original-only replay: validate every read and preserve its own writes.
 full=copy.deepcopy(c);writes=original_publication(c,out);wire=bytes.fromhex(writes[0]['data'])+bytes.fromhex(c['complete_source_input']['trailer']);assert wire[:32].hex()==c['partial_bootargs'];full['partial_bootargs']=wire.hex()
 stages,parent=boot.replay_prefix(full,out);reader=LoaderBacking(c['plan'])
 for span in parent['overlays']:reader.write(span['address'],bytes.fromhex(span['data']))
 for e in writes:reader.write(e['address'],bytes.fromhex(e['data']))
 t=load(Q/'sptm-main-bootargs/full-source/target.json.gz');reads=0
 for mode,pc,a,n,data in t['accesses']:
  physical,path=fixups.mmu.tables.walk(reader,parent['architecture']['registers']['ttbr1_el1'if a>>63 else'ttbr0_el1'],a);raw=bytes.fromhex(data)
  if mode=='r':assert reader.read(physical,n)==raw;reads+=1
  else:reader.write(physical,raw)
 own=copy.deepcopy(parent);own['overlays']=reader.state()['overlays'];own['frame'].update(t['frame']);own['frame']['PSTATE']=(parent['frame']['PSTATE']&~(15<<28))|(t['frame']['nzcv']<<28);own['frame']['nzcv']=t['frame']['nzcv']<<28;own['frame']['standard_pauth_keys']=t['standard_pauth_keys'];reader.close()
 save(out/'copy245-read-proof.json',dict(status='PASS',reused_words=t['instructions'],ordered_reads=reads,accesses=len(t['accesses']),guest_words_reexecuted=0))
 return full,stages,own

def original(c,parent,out,resume=None):
 text=inspect.getsource(fixups.original)
 text=text.replace('boundary=base(c)+0x73670','boundary=base(c)+0x73698')
 text=text.replace("u.reg_write(A.UC_ARM64_REG_SP,f['sp']);u.reg_write(A.UC_ARM64_REG_PC,f['pc'])","u.reg_write(A.UC_ARM64_REG_SP,f['sp']);u.reg_write(A.UC_ARM64_REG_PC,f['pc'])\n for j in range(32):u.reg_write(A.UC_ARM64_REG_Q0+j,int.from_bytes(bytes.fromhex(f.get('q',bytes(512).hex()))[j*16:j*16+16],'little'))")
 begin=text.index("   inst=instructions[pc];operands=");end=text.index("   if access==uc.UC_MEM_READ:",begin)
 text=text[:begin]+'''   inst=instructions[pc];operands=[op.mem for op in inst.operands if op.type==3]
   if operands:
    assert len(operands)==1;mem=operands[0];name=inst.reg_name(mem.base)
    start=before['sp']if name=='sp'else before['x'][29 if name=='fp'else 30 if name=='lr'else int(name[1:])]
    index=0
    if mem.index:
     name=inst.reg_name(mem.index);index=before['x'][int(name[1:])];operand=next(o for o in inst.operands if o.type==3)
     if operand.ext in(3,7):index&=0xffffffff
     if operand.ext==7 and index>>31:index-=1<<32
     if operand.ext==8 and index>>63:index-=1<<64
     index<<=operand.shift.value
    virtual=(start+index+mem.disp+(0 if inst.mnemonic=='ldsetl'else beat))&M
   else:
    immediates=[op.imm for op in inst.operands if op.type==2];assert len(immediates)==1 and inst.mnemonic.startswith('ldr');virtual=(immediates[0]+beat)&M
   beat+=0 if inst.mnemonic=='ldsetl'else n;physical,path=translate(virtual);assert physical==a,(hex(pc),hex(virtual),hex(physical),hex(a))
'''+text[end:]
 text=text.replace("if op in('pacibsp','pacia1716'):","if op in('pacibsp','pacia1716','retab'):")
 text=text.replace("kind=17 if op=='pacibsp'else 16;target=u.reg_read(rid(30 if kind==17 else 17))","kind=18 if op=='retab'else 17 if op=='pacibsp'else 16;target=u.reg_read(rid(30 if kind in(17,18)else 17))")
 text=text.replace("modifier=u.reg_read(A.UC_ARM64_REG_SP)if kind==17 else","modifier=u.reg_read(A.UC_ARM64_REG_SP)if kind in(17,18)else")
 text=text.replace("if event:event['value']=u.reg_read(rid(30 if event['kind']==17 else 17));events.append(event)","if event:event['value']=u.reg_read(A.UC_ARM64_REG_PC)if event['kind']==18 else u.reg_read(rid(30 if event['kind']==17 else 17));events.append(event)")
 text=text.replace(" def bad(_,kind,a,n,value,user):invalid.append(dict(kind=kind,pc=u.reg_read(A.UC_ARM64_REG_PC),address=a,width=n));return False",''' def bad(_,kind,a,n,value,user):
  if kind==uc.UC_MEM_READ_UNMAPPED:
   reader.read(a,n);page=a&~0xfff;u.mem_map(page,0x1000)
   for item in range(page,page+0x1000,8):
    try:raw=reader.read(item,8)
    except Unbacked:continue
    u.mem_write(item,raw)
   return True
  invalid.append(dict(kind=kind,pc=u.reg_read(A.UC_ARM64_REG_PC),address=a,width=n));return False''')
 # Capture the full original Frame at helper return; no C volatile register claim.
 text=text.replace('reused=len(trace)','reused=len(trace);helper_return=None')
 text=text.replace("  if pc==boundary:break","  if pc==base(c)+0x73698 and helper_return is None:helper_return=frame()\n  if pc==boundary:break")
 text=text.replace('result=dict(status=', 'result=dict(helper_return=helper_return,status=')
 text=text.replace('except uc.UcError as error:', 'except Exception as error:')
 text=text.replace("out/'MMU-main-Unicorn-failure.json.gz'","out/'adapter-v2-failure.json.gz'")
 text=text.replace("error=str(error),pc=pc,frame=frame(),strict=strict", "error=str(error),pc=pc,frame=frame(),strict_before_frame=before,architecture_events=events,translated_accesses=translated,overlays=reader.state()['overlays'],strict=strict")
 ns=dict(vars(fixups));ns['bind']=bind;exec(compile(text,__file__+':original','exec'),ns)
 return ns['original'](c,parent,out,resume=resume)

def saved_failure_checkpoint(c,parent,out):
 path=out/'53-word-adapter-checkpoint.json.gz'
 if path.exists():return load(path)
 failed=out/'MMU-main-Unicorn-failure.json.gz'
 if not failed.exists():return None
 t=load(failed);assert len(t['trace'])==53 and t['pc']==fixups.base(c)+0x724cc
 reader=LoaderBacking(c['plan'])
 for span in parent['overlays']:reader.write(span['address'],bytes.fromhex(span['data']))
 translated=[]
 for mode,pc,a,n,data in t['accesses']:
  physical,walk=fixups.mmu.tables.walk(reader,parent['architecture']['registers']['ttbr1_el1'if a>>63 else'ttbr0_el1'],a);raw=bytes.fromhex(data)
  if mode=='r':assert reader.read(physical,n)==raw
  else:reader.write(physical,raw)
  translated.append(dict(mode=mode,pc=pc,VA=a,PA=physical,bytes=n,path=walk))
 events=[]
 for off,store,operand,modifier in[(0x72924,0x7292c,parent['frame']['x'][30],parent['frame']['sp']),(0x72440,0x72458,fixups.base(c)+0x72974,parent['frame']['sp']-0x30)]:
  rows=[row for row in t['accesses']if row[0]=='w'and row[1]==fixups.base(c)+store];assert len(rows)==2
  events.append(dict(kind=17,pc=fixups.base(c)+off,word=0xd503237f,operand=operand,modifier=modifier,value=int.from_bytes(bytes.fromhex(rows[1][4]),'little'),execution='actual original Unicorn PAuth instruction'))
 initial=copy.deepcopy(parent['frame']);initial['nzcv']>>=28
 checkpoint=dict(accesses=t['accesses'],translated_accesses=translated,architecture_events=events,trace=t['trace'],fetches=t['fetches'][:53],strict_before_frame=t['frame'],initial_frame=initial,standard_pauth_keys=parent['frame']['standard_pauth_keys'],overlays=reader.state()['overlays']);reader.close();compressed(path,checkpoint)
 save(out/'adapter-experiment.json',dict(hypothesis='address annotation uses architectural before-Frame including fp/lr aliases, preindex stores, indexed loads and literal LDR',expected='resume53 saved retired words at724CC indexedLDRB; two retired PACIBSP events recovered from their actual signed-LR stores',reject='53 old words rerun or any successful read/write changes',first_attempt='fp alias ValueError escaped before target serialization; no completed case/C existed',preserved_attempt='MMU-main-Unicorn-failure.json.gz includes53-word Frame/access/fetch state',reexecuted_passed_scope_words=0))
 return checkpoint

def reference(c,stages,out,*,continuation=None,copy_source=None):
 co=out;co.mkdir(parents=True,exist_ok=True);blib=boot.build(co/'bootargs');dlib=dt.build(co/'dt');plib=publication.load_library(publication.build(co/'publication'))
 # First source producer: C whole BootArgs writer from raw caller/layout.
 own=boot.complete_source(c,co,False) if copy_source is None else c
 def run(ctx):
  reader=ctx['reader'];domain=ctx['domain'];w,d,_=bind(c);domain.main_words.update(w);domain.main_decoded.update(d)
  publications=[]
  def publish(a,data):reader.write(a,data);publications.append(dict(address=a,length=len(data),data=data.hex()));return True
  # Whole source component independently rebuilds and publishes raw ADT. Its
  # repeated BootArgs publication must equal the already consumed own C bytes.
  if copy_source is None:
   previous=reader.read(c['bootargs_address'],736);pr=publication.reference(c['publication'],publish,plib);assert not pr['status'] and reader.read(c['bootargs_address'],736)==previous
  else:
   pr=dict(stage='published by copy source before 73670',status=0)
  accesses=[];translated=[];events=[];strict=[];calls=[];errors=[]
  def translate(a,n):
   physical,path=fixups.mmu.tables.walk(reader,domain.regs['ttbr1_el1'if a>>63 else'ttbr0_el1'],a)
   if physical is None:raise Unbacked(a,n,'actual C-produced page-table entry missing')
   return physical,path
  @Read
  def read(_,pc,a,n,outp):
   physical=a
   try:physical,path=translate(a,n);data=reader.read(physical,n)
   except Unbacked as e:strict.append([1,pc,physical,n,str(e)]);return 0
   outp[0]=int.from_bytes(data,'little');accesses.append(['r',pc,a,n,data.hex()]);translated.append(dict(mode='r',pc=pc,VA=a,PA=physical,bytes=n,path=path));return 1
  @Write
  def write(_,pc,a,n,v):
   physical=a
   try:physical,path=translate(a,n);data=(v&((1<<(n*8))-1)).to_bytes(n,'little');domain.write_physical(physical,data)
   except Unbacked as e:strict.append([2,pc,physical,n,str(e)]);return 0
   accesses.append(['w',pc,a,n,data.hex()]);translated.append(dict(mode='w',pc=pc,VA=a,PA=physical,bytes=n,path=path));return 1
  @Action
  def action(_,kind,pc,operand,outp):
   modifier=outp[0]
   try:
    if kind==17:outp[0]=domain.pac(kind,pc,operand,modifier);events.append(copy.deepcopy(domain.pac_events[-1]))
    elif kind in(18,19):
     assert d[pc][0]=='retab';u=domain.cpu;u.reg_write(fixups.rid(30),operand);u.reg_write(fixups.A.UC_ARM64_REG_SP,modifier);u.emu_start(pc,0,count=1);outp[0]=u.reg_read(fixups.A.UC_ARM64_REG_PC);events.append(dict(kind=kind,pc=pc,word=int.from_bytes(w[pc],'little'),operand=operand,modifier=modifier,value=outp[0],execution='actual original Unicorn PAuth instruction'))
    else:raise ValueError('unknown action '+str(kind))
    return 1
   except Exception as e:errors.append(str(e));strict.append([3,pc,int.from_bytes(w[pc],'little'),0]);return 0
  @Invoke
  def invoke(_,p,outp):q=p.contents;calls.append(fixups.main.image.vr.pl.serial(q));outp.contents.status=4;outp.contents.stop=q.target;outp.contents.missing=q.target;return 0
  bus=Bus(None,read,read,write,action);r=dt.Result();p=ctx['bootargs_result'];assert p.status==4 and p.pending.target==fixups.base(c)+0x72924
  dlib.vm_sptm_dt_initialize_reference(C.byref(bus),p.pending.target,p.x,p.sp,p.x[30],8,invoke,None,C.byref(r))
  if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
  preserved_mask=sum(1<<n for n in range(19,30));entry_frame=dict(x=list(p.x),sp=p.sp,pc=p.pending.target)
  phase_after=int.from_bytes(reader.read(fixups.pa(c,0xa53f8),8),'little')
  data=dict(result=fixups.main.image.vr.pl.serial(r),phase_after=phase_after,errors=errors,strict=strict,calls=calls,accesses=accesses,translated_accesses=translated,architecture_events=events,overlays=reader.state()['overlays'],publication=pr,publication_writes=publications,entry_sp=p.sp,entry_registers=list(p.x),defined_preserved_mask=preserved_mask,retab_signed_lr=domain.cpu.reg_read(fixups.rid(30)),full_volatile_CPU_comparison=False,target_RAM_or_Frame_imported=False)
  data=copy.deepcopy(data)
  if continuation is not None:data['continuation']=continuation(dict(ctx,dt_bus=bus,dt_result=r,dt_accesses=accesses,dt_callbacks=(read,write,action,invoke),entry_frame=entry_frame,defined_preserved_mask=preserved_mask,dt_signed_lr=data['retab_signed_lr']))
  return data
 return boot.reference(blib,own,stages,co/'lineage',continuation=run,copy_source=copy_source)

def compare(c,t,g,out):
 own=g['continuation']['continuation']['continuation'];r=own['result'];errors=list(own['errors']);diff={};sp=own['entry_sp'];private=lambda a:sp-0x4000<=a<sp
 def public(rows):return[row for row in rows if not private(row[2])]
 a,b=t['accesses'],own['accesses']
 if a!=b:
  j=next((j for j,(x,y)in enumerate(zip(a,b))if x!=y),min(len(a),len(b)));errors.append('all ordered accesses including helper stack');diff['accesses']=dict(index=j,original=a[max(0,j-3):j+8],C=b[max(0,j-3):j+8],counts=[len(a),len(b)])
 # Real produced roots live in overlays, so derive the physical stack interval
 # from this stage's actual original VA/PA proof rather than assume an alias.
 excluded=set()
 for row in t['translated_accesses']:
  if private(row['VA']):excluded.update(range(row['PA'],row['PA']+row['bytes']))
 def cells(spans):return{v['address']+j:x for v in spans for j,x in enumerate(bytes.fromhex(v['data']))}
 tm,cm=cells(t['overlays']),cells(own['overlays']);ram=[a for a in tm.keys()|cm.keys()if tm.get(a)!=cm.get(a)]
 if ram:errors.append('all mutable physical RAM including helper stack');diff['RAM']=[hex(a)for a in ram[:24]]
 if t['translated_accesses']!=own['translated_accesses']:errors.append('all actual VA/PA walk proofs')
 if t['architecture_events']!=own['architecture_events']:errors.append('actual PAuth events');diff['events']=[t['architecture_events'],own['architecture_events']]
 if t['status']:
  if own['strict']!=t['strict']or (r['status'],r['stop'],r['missing'],r['width'])!=(t['status'],t['stop'],t['strict'][0][2],t['strict'][0][3]):errors.append('strict/pending boundary')
  if len(t['pending'])!=1 or any(t['pending'][0][k]!=r['pending'][k]for k in ['pc','target','return_pc']):errors.append('actual pending call')
  for j in range(8):
   if r['pending']['defined_argument_mask']>>j&1 and r['pending']['arguments'][j]!=t['pending'][0]['arguments'][j]:errors.append('pending argument '+str(j))
 else:
  if own['strict']or own['calls']or r['status']or not r['returned']or r['stop']!=fixups.base(c)+0x73698:errors.append('initializer return')
  if t['helper_return']is None or t['helper_return']['pc']!=r['stop']:errors.append('original helper return')
  if t['pending']or t['stop']!=fixups.base(c)+0x73698:errors.append('caller return boundary')
  if r['phase']!=3 or r['root']==0 or r['node']==0:errors.append('root/node/phase')
  entry=t['initial_frame'];returned=t['helper_return'];bad_preserved=[j for j in range(19,30)if entry['x'][j]!=returned['x'][j]or own['entry_registers'][j]!=entry['x'][j]]
  if bad_preserved or entry['sp']!=returned['sp']or own['entry_sp']!=returned['sp']:errors.append('actual callee-saved/SP preservation')
  if own['retab_signed_lr']!=returned['x'][30]:errors.append('restored signed LR')
  save(out/'callee-saved-return-proof.json',dict(status='FAIL'if bad_preserved else'PASS',registers=list(range(19,30)),SP=returned['sp'],entry_registers=entry['x'][19:30],returned_registers=returned['x'][19:30],C_entry_registers=own['entry_registers'][19:30],original_return_Frame=t['helper_return'],full_volatile_CPU_comparison=False))
 save(out/'difference.json',dict(errors=errors,difference=diff,C_result=r))
 phase_pa=fixups.pa(c,0xa53f8);actual_phase=int.from_bytes(bytes(cm[phase_pa+j]for j in range(8)),'little')
 result=dict(status='FAIL'if errors else'PASS_SAME_MMU_MAIN_DT_INITIALIZE',errors=errors,new_original_words=t['instructions'],reused_saved_adapter_words=t['reused_current_scope_words'],newly_executed_after_checkpoint=t['newly_executed_words'],reused_original_words=24945+7289+245,all_ordered_accesses=len(a),public_accesses=len(public(a)),applicable_mutable_physical_bytes=len(tm.keys()|cm.keys()),helper_stack_mutable_bytes=len(excluded),excluded_private_stack_bytes=0,architecture_actions=len(own['architecture_events']),root=hex(r['root']),node=hex(r['node']),phase=actual_phase,helper_return=hex(r['stop'])if r['returned']else None,stop=hex(r['stop']),actual_pending=t['pending'],full_volatile_GPR_SIMD_compared=False,source_DT_rebuilt_independently=True,successful_services=0,C_imports_target_RAM_or_Frame=False)
 save(out/'checks.json',result);return result

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Q/'sptm-main-dt-initialize');p.add_argument('--reference-name',default='C-v1');p.add_argument('--targets-only',action='store_true');p.add_argument('--software-tree',action='store_true');a=p.parse_args();out=a.output.resolve();assert out.is_dir()
 if a.software_tree:out=out/'software-tree';out.mkdir(exist_ok=True)
 ep=out/'experiment.json'
 if not ep.exists():save(ep,dict(hypothesis='explicit recursive no-template raw software tree is separately parsed/built by whole original and C ADT publishers, then real active-PAuth72924 returns to73698'if a.software_tree else'whole source template plus21 edits publishes the DT consumed by actual72924 after the same MMU/full438/BootArgs-copy ancestor',expected='unchanged ancestor reads; software control returns and publishes phase3, original IPSW template retains its actual template-length range diagnostic',reject='old guest scope rerun, target output/RAM/key bank into C, opaque PAC success, input template flags cleared, changed public access/RAM or lost strict Frame',native_boot_admission=False))
 c=fixture()
 if a.software_tree:
  c['software_tree_control']=True;c['publication']['tree_raw']=dt.software_tree().hex();c['publication']['edits']=[];c['publication']['tree_origin']='explicit recursive unused/grandchild plus chosen/memory-map software raw ADT, no template flag'
 ip=out/'input.json.gz'
 if not ip.exists():compressed(ip,c)
 assert load(ip)==c;full,stages,parent=original_parent(c,out);w,d,source=bind(c)
 if not(out/'source.json').exists():save(out/'source.json',source)
 tp=out/'target.json.gz'
 if not tp.exists():compressed(tp,original(full,parent,out,resume=saved_failure_checkpoint(full,parent,out)))
 t=load(tp)
 if a.targets_only:print(dict(words=t['instructions'],stop=hex(t['stop']),strict=t['strict']));return
 co=out/a.reference_name;co.mkdir(exist_ok=True);cp=co/'C.json.gz'
 if not cp.exists():compressed(cp,reference(c,stages,co))
 result=compare(c,t,load(cp),co)
 if not result['errors']:save(out/'checks.json',result)
 print(result);assert not result['errors'],result['errors']
if __name__=='__main__':main()
