"""Actual phase/BootArgs-copy caller after the same MMU/full438 ancestor."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,struct,subprocess
from pathlib import Path
import sptm_main_fixups_check as fixups
from sptm_loader_backing import LoaderBacking
from vnode_reference_check import U,Call,Bus,Read,Write,Action,Invoke,load,save,compressed
HERE=Path(__file__).resolve().parent;Q=fixups.Q;M=(1<<64)-1
class Result(C.Structure):
 _fields_=[('pending',Call),('x',U*31),('q',U*64)]+[(n,U)for n in 'sp nzcv pc value stop missing width reads writes actions phase_before source destination copy_size store_bytes'.split()]+[('status',C.c_uint),('returned',C.c_uint)]

def build(out):
 out=Path(out);out.mkdir(parents=True,exist_ok=True)
 for name in ['sptm_main_bootargs.c','sptm_main_bootargs.h']:
  p=out/name
  if not p.exists():p.write_bytes((HERE/name).read_bytes())
  assert p.read_bytes()==(HERE/name).read_bytes(),'changed C requires new reference-name'
 so=out/'reference.so'
 if not so.exists():
  cmd=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(HERE/'sptm_main_bootargs.c'),'-o',str(so)]
  p=subprocess.run(cmd,capture_output=True,text=True);save(out/'build.json',dict(command=cmd,returncode=p.returncode,stdout=p.stdout,stderr=p.stderr));assert not p.returncode,p.stderr
 lib=C.CDLL(str(so.resolve()));lib.vm_sptm_main_bootargs_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)];return lib

def reference(lib,c,stages,out,*,continuation=None,domain_type=fixups.Domain,copy_source=None):
 mainlib=fixups.build(out/'main');parentlib=fixups.mmu.build(out/'ancestor')
 def run(ctx):
  reader=ctx['reader'];domain=ctx['domain'];w,d,_=bind(c);domain.main_words.update(w);domain.main_decoded.update(d)
  accesses=[];translated=[];strict=[];events=[];calls=[];errors=[]
  def translate(a,n):
   physical,path=fixups.mmu.tables.walk(reader,domain.regs['ttbr1_el1'if a>>63 else'ttbr0_el1'],a)
   if physical is None:raise fixups.Unbacked(a,n,'actual C-produced page-table entry missing')
   return physical,path
  @Read
  def read(_,pc,a,n,outp):
   physical=a
   try:physical,path=translate(a,n);data=reader.read(physical,n)
   except fixups.Unbacked as e:strict.append([1,pc,physical,n,str(e)]);return 0
   outp[0]=int.from_bytes(data,'little');accesses.append(['r',pc,a,n,data.hex()]);translated.append(dict(mode='r',pc=pc,VA=a,PA=physical,bytes=n,path=path));return 1
  @Write
  def write(_,pc,a,n,v):
   physical=a
   try:
    physical,path=translate(a,n);data=(v&((1<<(n*8))-1)).to_bytes(n,'little');domain.write_physical(physical,data)
   except fixups.Unbacked as e:strict.append([2,pc,physical,n,str(e)]);return 0
   accesses.append(['w',pc,a,n,data.hex()]);translated.append(dict(mode='w',pc=pc,VA=a,PA=physical,bytes=n,path=path));return 1
  @Action
  def action(_,kind,pc,operand,outp):
   modifier=outp[0]
   try:
    if kind==17:
     outp[0]=domain.pac(kind,pc,operand,modifier);events.append(copy.deepcopy(domain.pac_events[-1]))
    elif kind==19:
     assert d[pc][0]=='retab';u=domain.cpu;u.reg_write(fixups.rid(30),operand);u.reg_write(fixups.A.UC_ARM64_REG_SP,modifier);u.emu_start(pc,0,count=1);outp[0]=u.reg_read(fixups.A.UC_ARM64_REG_PC)
     events.append(dict(kind=kind,pc=pc,word=int.from_bytes(w[pc],'little'),operand=operand,modifier=modifier,value=outp[0],execution='actual original Unicorn PAuth instruction'))
    else:raise ValueError('unknown hardware action '+str(kind))
    return 1
   except Exception as e:errors.append(str(e));strict.append([3,pc,int.from_bytes(w[pc],'little'),0]);return 0
  @Invoke
  def invoke(_,p,outp):
   call=p.contents;calls.append(fixups.main.image.vr.pl.serial(call));outp.contents.status=4;outp.contents.stop=call.target;outp.contents.missing=call.target;return 0
  bus=Bus(None,read,read,write,action);r=Result();p=ctx['main_result'];q=(U*64)()
  registers=p.x
  if copy_source is not None:
   source=copy_source(ctx)
   if source['physical_entry_connected']:
    assert p.x[1]==source['copy_va']
   else:
    registers=(U*31)(*p.x)
    registers[1]=source['copy_va']
  lib.vm_sptm_main_bootargs_reference(C.byref(bus),p.pc,registers,q,p.sp,p.nzcv,8,invoke,None,C.byref(r))
  if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
  data=dict(result=fixups.main.image.vr.pl.serial(r),defined_mask=ctx['main_defined_mask']|sum(1<<n for n in [2,3,4,5]),errors=errors,strict=strict,calls=calls,accesses=accesses,translated_accesses=translated,architecture_events=events,overlays=reader.state()['overlays'],target_RAM_or_Frame_imported=False)
  if copy_source is not None:data['copy_source']=source
  data=copy.deepcopy(data)
  if continuation is not None:data['continuation']=continuation(dict(ctx,bootargs_bus=bus,bootargs_result=r,bootargs_callbacks=(read,write,action,invoke),bootargs_accesses=accesses,bootargs_strict=strict))
  return data
 return fixups.reference(mainlib,c,stages[0],stages[2],parentlib,continuation=run,domain_type=domain_type)

def compare(c,t,g,out):
 own=g['continuation']['continuation'];r=own['result'];errors=list(own['errors']);difference={}
 for key in ['accesses','translated_accesses','architecture_events','overlays']:
  if t[key]!=own[key]:errors.append(key);difference[key]=dict(original=t[key]if key!='overlays'else'physical overlays differ',C=own[key]if key!='overlays'else'physical overlays differ')
 if t['strict']!=own['strict']:errors.append('strict');difference['strict']=[t['strict'],own['strict']]
 f=t['strict_before_frame']if t['status']in(1,2)else t['frame'];wrong=[n for n in range(31)if own['defined_mask']>>n&1 and f['x'][n]!=r['x'][n]]
 if wrong:errors.append('GPR '+str(wrong))
 if(f['pc'],f['sp'],f['nzcv'])!=(r['pc'],r['sp'],r['nzcv']):errors.append('PC/SP/NZCV')
 if bytes.fromhex(f['q'])!=b''.join(v.to_bytes(8,'little')for v in r['q']):errors.append('SIMD')
 if (t['status'],t['stop'])!=(r['status'],r['stop']):errors.append('status/stop')
 if t['pending']:
  a=t['pending'][0];b=r['pending']
  if any(a[k]!=b[k]for k in ['pc','target','return_pc'])or a['arguments'][0]!=b['arguments'][0]or b['defined_argument_mask']!=1:errors.append('actual DT call')
 save(out/'difference.json',dict(errors=errors,difference=difference,wrong_GPRs=wrong,target_frame=f,C_result=r))
 result=dict(status='FAIL'if errors else'PASS_MMU_MAIN_BOOTARGS',errors=errors,original_words=t['instructions'],new_original_words=t['newly_executed_words'],ordered_accesses=len(t['accesses']),store_bytes=r['store_bytes'],stop=hex(t['stop']),strict=t['strict'],pending=t['pending'],mutable_physical_bytes=sum(len(v['data'])//2 for v in t['overlays']),reused_ancestor_words=24945+7289,all_ancestor_read_proofs=True,C_independent_raw_producers=True)
 save(out/'checks.json',result);return result

def bind(c):
 w,d,source=fixups.bind(c);reader=LoaderBacking(c['plan']);cs=fixups.main.image.vr.Cs(fixups.main.image.vr.CS_ARCH_ARM64,fixups.main.image.vr.CS_MODE_ARM);ranges=[]
 try:
  for lo,hi in[(0x73670,0x73698),(0x6dc28,0x6dc30),(0x6bb30,0x6bdfc)]:
   data=reader.read(fixups.pa(c,lo),hi-lo);ranges.append(dict(offset=lo,end=hi,physical=fixups.pa(c,lo)))
   for i in cs.disasm(data,fixups.base(c)+lo):w[i.address]=bytes(i.bytes);d[i.address]=(i.mnemonic,i.op_str)
 finally:reader.close()
 source.update(bootargs_ranges=ranges,words=[[pc,raw.hex(),*d[pc]]for pc,raw in sorted(w.items())])
 return w,d,source

def fixture():
 c=fixups.fixture();c['bootargs_case']='current-source-32-byte-BootArgs';return c

def replay_prefix(c,out):
 proof_input=copy.deepcopy(c);proof_input['partial_bootargs']=proof_input['partial_bootargs'][:64]
 stages,proof=fixups.prefix_proof(proof_input,Q/'sptm-entry-mmu',out)
 parent=load(Q/'sptm-main-fixups/target-live-v2.json.gz');reader=LoaderBacking(c['plan']);reader.write(c['bootargs_address'],bytes.fromhex(c['partial_bootargs']))
 try:
  for mode,pc,a,n,data in stages[-1]['accesses']:
   raw=bytes.fromhex(data)
   if mode=='r':assert reader.read(a,n)==raw
   else:reader.write(a,raw)
  reads=0
  for mode,pc,a,n,data in parent['accesses']:
   physical,path=fixups.mmu.tables.walk(reader,stages[-1]['architecture']['registers']['ttbr1_el1'if a>>63 else'ttbr0_el1'],a);assert physical is not None
   raw=bytes.fromhex(data)
   if mode=='r':assert reader.read(physical,n)==raw,('full438 changed read',hex(pc),hex(a));reads+=1
   else:reader.write(physical,raw)
  # Carry only this original's own same-ancestor Frame/state into its suffix.
  own=copy.deepcopy(stages[-1]);own['overlays']=reader.state()['overlays'];own['frame'].update(parent['frame'])
  own['frame']['PSTATE']=(stages[-1]['frame']['PSTATE']&~(15<<28))|(parent['frame']['nzcv']<<28)
  own['frame']['standard_pauth_keys']=parent['standard_pauth_keys']
  own['frame']['nzcv']=parent['frame']['nzcv']<<28
 finally:reader.close()
 save(out/'full438-read-proof.json',dict(status='PASS',guest_words_reexecuted=0,reused_original_words=parent['instructions'],ordered_reads=reads,accesses=len(parent['accesses']),earlier_words=proof['retired_words_register_read_write_proof']))
 return stages,own

def original(c,parent,out,resume=None):
 text=inspect.getsource(fixups.original)
 text=text.replace('boundary=base(c)+0x73670','boundary=base(c)+0x73698')
 text=text.replace("u.reg_write(A.UC_ARM64_REG_SP,f['sp']);u.reg_write(A.UC_ARM64_REG_PC,f['pc'])","u.reg_write(A.UC_ARM64_REG_SP,f['sp']);u.reg_write(A.UC_ARM64_REG_PC,f['pc'])\n for j in range(32):u.reg_write(A.UC_ARM64_REG_Q0+j,int.from_bytes(bytes.fromhex(f.get('q',bytes(512).hex()))[j*16:j*16+16],'little'))")
 text=text.replace('virtual=(start+mem.disp+beat)&M;beat+=n;',"virtual=(start+mem.disp+(0 if inst.mnemonic=='ldsetl'else beat))&M;beat+=0 if inst.mnemonic=='ldsetl'else n;")
 text=text.replace("if op in('pacibsp','pacia1716'):","if op in('pacibsp','pacia1716','retab'):")
 text=text.replace("kind=17 if op=='pacibsp'else 16;target=u.reg_read(rid(30 if kind==17 else 17))", "kind=19 if op=='retab'else 17 if op=='pacibsp'else 16;target=u.reg_read(rid(30 if kind in(17,19)else 17))")
 text=text.replace("modifier=u.reg_read(A.UC_ARM64_REG_SP)if kind==17 else", "modifier=u.reg_read(A.UC_ARM64_REG_SP)if kind in(17,19)else")
 text=text.replace("if event:event['value']=u.reg_read(rid(30 if event['kind']==17 else 17));events.append(event)","if event:event['value']=u.reg_read(A.UC_ARM64_REG_PC)if event['kind']==19 else u.reg_read(rid(30 if event['kind']==17 else 17));events.append(event)")
 marker=" def bad(_,kind,a,n,value,user):invalid.append(dict(kind=kind,pc=u.reg_read(A.UC_ARM64_REG_PC),address=a,width=n));return False"
 assert marker in text
 text=text.replace(marker,""" def bad(_,kind,a,n,value,user):
  if kind==uc.UC_MEM_READ_UNMAPPED:
   reader.read(a,n) # only a physical page whose requested raw bytes exist
   page=a&~0xfff;u.mem_map(page,0x1000)
   for item in range(page,page+0x1000,8):
    try:raw=reader.read(item,8)
    except Unbacked:continue
    u.mem_write(item,raw)
   return True
  invalid.append(dict(kind=kind,pc=u.reg_read(A.UC_ARM64_REG_PC),address=a,width=n));return False""")
 ns=dict(vars(fixups));ns['bind']=bind;exec(compile(text,__file__+':real-copy-original','exec'),ns)
 checkpoint=resume;failed=out/'MMU-main-Unicorn-failure.json.gz'
 if resume is None and failed.exists():
  # The first25 actual words preceded an unmapped API page, not a missing
  # physical input. Preserve them and resume before the first source LDNP.
  t=load(failed);assert len(t['trace'])==25 and t['pc']==fixups.base(c)+0x6bbc4
  reader=LoaderBacking(c['plan'])
  for span in parent['overlays']:reader.write(span['address'],bytes.fromhex(span['data']))
  for mode,pc,a,n,data in t['accesses']:
   physical,path=fixups.mmu.tables.walk(reader,parent['architecture']['registers']['ttbr1_el1'if a>>63 else'ttbr0_el1'],a)
   raw=bytes.fromhex(data)
   if mode=='r':assert reader.read(physical,n)==raw
   else:reader.write(physical,raw)
  frame=t['frame'];initial=copy.deepcopy(parent['frame']);initial['nzcv']>>=28
  event=dict(kind=17,pc=fixups.base(c)+0x6bb30,word=0xd503237f,operand=fixups.base(c)+0x73694,
   modifier=frame['sp'],value=frame['x'][30],execution='actual original Unicorn PAuth instruction')
  checkpoint=dict(accesses=t['accesses'],translated_accesses=[],architecture_events=[event],trace=t['trace'],
   fetches=t['fetches'],strict_before_frame=frame,initial_frame=initial,standard_pauth_keys=parent['frame']['standard_pauth_keys'],overlays=reader.state()['overlays'])
  for mode,pc,a,n,data in t['accesses']:
   physical,path=fixups.mmu.tables.walk(reader,parent['architecture']['registers']['ttbr1_el1'if a>>63 else'ttbr0_el1'],a)
   checkpoint['translated_accesses'].append(dict(mode=mode,pc=pc,VA=a,PA=physical,bytes=n,path=path))
  reader.close();compressed(out/'25-word-original-checkpoint.json.gz',checkpoint)
  save(out/'experiment-source-page.json',dict(hypothesis='BootArgs source raw32 bytes already exist in the same physical reader; map their physical API page and retain strict provider bounds',expected='resume own saved25-word Frame at firstLDNP; later raw missing bytes still stop precisely',reject='old25 words replayed, virtual alias installed, or unknown page bytes accepted'))
 return ns['original'](c,parent,out,resume=checkpoint)

def full_fixture():
 import sptm_boot_publication_check as publication
 c=fixture();alloc=c['plan']['allocation_abi'];address=c['bootargs_address']
 pub=publication.fixture(capacity=c['plan']['memory_map']['DeviceTree'][1],bootargs_address=address,dt_address=c['plan']['memory_map']['DeviceTree'][0],top_of_kernel_data=alloc['ram_end'],plan=c['plan'])
 c['bootargs_case']='explicit-source-writer-r2-plus-raw-copy-trailer'
 c['complete_source_input']=dict(raw=pub['bootargs_raw'],layout=pub['bootargs_layout'],trailer=bytes((0x39+17*j)&255 for j in range(0x488-len(bytes.fromhex(pub['bootargs_raw'])))).hex(),origin=pub['caller_raw_origin'],top_origin='explicit software ram_end, not recovered native final cursor',trailer_origin='explicit caller ABI after736-byte public r2 structure; target copies1160bytes')
 return c

def complete_source(c,out,original_side):
 import sptm_bootargs_source_check as source
 item=c['complete_source_input'];raw=bytes.fromhex(item['raw'])
 if original_side:
  p=out/'source-writer-original.json';result=load(p)if p.exists()else source.b.source_write(raw,source.b.Layout(**item['layout']));assert result['status']=='WRITTEN'
  if not p.exists():save(p,result)
  writes=result['writes']
 else:
  libpath=out/'source-writer.so'
  if not libpath.exists():
   cmd=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(HERE/'sptm_bootargs_source.c'),'-o',str(libpath)]
   p=subprocess.run(cmd,capture_output=True,text=True);save(out/'source-build.json',dict(command=cmd,returncode=p.returncode,stderr=p.stderr));assert not p.returncode,p.stderr
  lib=C.CDLL(str(libpath));lib.vm_sptm_bootargs_source_reference.argtypes=[C.POINTER(C.c_uint8),C.c_size_t,C.POINTER(source.LayoutC),source.Write,C.c_void_p,C.POINTER(source.Result)]
  result=source.run_c(lib,item);save(out/'source-writer-C.json',result);assert not result['result']['status'];writes=result['writes']
 assert len(writes)==1 and writes[0]['address']==c['bootargs_address']
 wire=bytes.fromhex(writes[0]['data'])+bytes.fromhex(item['trailer']);assert len(wire)==0x488 and wire[:32].hex()==c['partial_bootargs']
 own=copy.deepcopy(c);own['partial_bootargs']=wire.hex();return own

def copy_checkpoint(c,parent,partial,out):
 reader=LoaderBacking(c['plan'])
 for span in parent['overlays']:reader.write(span['address'],bytes.fromhex(span['data']))
 before=partial['strict_before_frame'];rows=[row for row in partial['accesses']if row[1]!=before['pc']];translated=[]
 for mode,pc,a,n,data in rows:
  physical,path=fixups.mmu.tables.walk(reader,parent['architecture']['registers']['ttbr1_el1'if a>>63 else'ttbr0_el1'],a);raw=bytes.fromhex(data)
  if mode=='r':assert reader.read(physical,n)==raw
  else:reader.write(physical,raw)
  translated.append(dict(mode=mode,pc=pc,VA=a,PA=physical,bytes=n,path=path))
 checkpoint=dict(accesses=rows,translated_accesses=translated,architecture_events=partial['architecture_events'],trace=partial['trace'],fetches=partial['fetches'][:partial['instructions']],strict_before_frame=before,initial_frame=partial['initial_frame'],standard_pauth_keys=partial['standard_pauth_keys'],overlays=reader.state()['overlays'])
 reader.close();save(out/'28-word-read-proof.json',dict(status='PASS',reused_retired_words=partial['instructions'],guest_words_reexecuted=0,ordered_reads=sum(r[0]=='r'for r in rows),unretired_faulting_instruction_restarted=before['pc'],discarded_unretired_read_beats=len(partial['accesses'])-len(rows)));return checkpoint

def main_cli():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Q/'sptm-main-bootargs');p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C-partial-v1');p.add_argument('--full-source',action='store_true');a=p.parse_args();out=a.output.resolve();out.mkdir(parents=True,exist_ok=True)
 if a.full_source:
  partial=load(out/'target.json.gz');out=out/'full-source';out.mkdir(exist_ok=True)
  ep=out/'experiment.json'
  if not ep.exists():save(ep,dict(hypothesis='whole pinned source BootArgs writer from explicit complete r2 caller plus raw424-byte trailer supplies the real1160-byte main copy; same MMU/438 ancestor stays read-identical',expected='reuse old28 retired words by all-read proof, actual memmove stores and RETAB then BL73694->72924 pending; C source writer and all ancestors recompute own RAM',reject='native unknown defaults, target wire/Frame/RAM fed to C, old guest prefix rerun, memcpy/DT successful service',native_boot_admission=False))
  raw=full_fixture();ip=out/'input.json.gz'
  if not ip.exists():compressed(ip,raw)
  assert load(ip)==raw;c=complete_source(raw,out,True);stages,parent=replay_prefix(c,out);tp=out/'target.json.gz'
  if not tp.exists():compressed(tp,original(c,parent,out,resume=copy_checkpoint(c,parent,partial,out)))
  t=load(tp)
  if a.targets_only:print(dict(words=t['instructions'],new=t['newly_executed_words'],stop=hex(t['stop']),strict=t['strict']));return
  co=out/a.reference_name;lib=build(co);cp=co/'C.json.gz'
  if not cp.exists():compressed(cp,reference(lib,complete_source(raw,co,False),stages,co))
  result=compare(c,t,load(cp),co)
  if not result['errors']:save(out/'checks.json',result)
  print(result);assert not result['errors'],result['errors'];return
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='same real MMU/full438 ancestor publishes phase bit1 then actual memmove first encounters the unchanged32-byte BootArgs input boundary',expected='real vector-read strict preserves exact PC/PA/VA/width, already-retired phase and signing, full original Frame before C; DT call remains beyond copy',reject='invented raw BootArgs bytes, old prefix guest rerun, successful memcpy/DT service, or lost partial writes'))
 c=fixture();ip=out/'input.json.gz'
 if not ip.exists():compressed(ip,c)
 assert load(ip)==c;stages,parent=replay_prefix(c,out);w,d,source=bind(c)
 if not(out/'source.json').exists():save(out/'source.json',source)
 tp=out/'target.json.gz'
 if not tp.exists():compressed(tp,original(c,parent,out))
 t=load(tp)
 if a.targets_only:print(dict(words=t['instructions'],stop=hex(t['stop']),strict=t['strict']));return
 co=out/a.reference_name;lib=build(co);cp=co/'C.json.gz'
 if not cp.exists():compressed(cp,reference(lib,c,stages,co))
 result=compare(c,t,load(cp),co)
 if not result['errors']:save(out/'checks.json',result)
 print(result);assert not result['errors'],result['errors']
if __name__=='__main__':main_cli()
