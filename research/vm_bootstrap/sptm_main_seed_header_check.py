"""Same real MMU/DT ancestor -> checked8-byte randseed header -> entropy call."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,subprocess
from pathlib import Path
import sptm_main_dt_initialize_check as dtmain
from vnode_reference_check import U,Bus,Read,Write,Action,load,save,compressed

boot=dtmain.boot;fixups=boot.fixups;HERE=boot.HERE;Q=boot.Q

def bind(c):
 w,d,source=dtmain.bind(c);r=fixups.LoaderBacking(c['plan']);ranges=[]
 try:
  for lo,hi in [(0x73698,0x736cc),(0x6dc30,0x6dc4c),(0x6bb30,0x6bdfc)]:
   raw=r.read(fixups.pa(c,lo),hi-lo);ranges.append([lo,hi,fixups.pa(c,lo)])
   for i in fixups.main.image.vr.Cs(fixups.main.image.vr.CS_ARCH_ARM64,fixups.main.image.vr.CS_MODE_ARM).disasm(raw,fixups.base(c)+lo):w[i.address]=bytes(i.bytes);d[i.address]=(i.mnemonic,i.op_str)
 finally:r.close()
 w.pop(fixups.base(c)+0x751f0,None);d.pop(fixups.base(c)+0x751f0,None)
 return w,d,dict(parent=source,ranges=ranges,boundary=fixups.base(c)+0x751f0,words=[[pc,raw.hex(),*d[pc]]for pc,raw in sorted(w.items())])

def original_parent(c,out):
 parentdir=Q/'sptm-main-dt-initialize/software-tree'
 full,stages,parent=dtmain.original_parent(c,parentdir);t=load(parentdir/'target.json.gz');assert not t['status'] and t['helper_return']['pc']==fixups.base(c)+0x73698
 r=fixups.LoaderBacking(c['plan'])
 for span in parent['overlays']:r.write(span['address'],bytes.fromhex(span['data']))
 reads=0
 try:
  for mode,pc,a,n,data in t['accesses']:
   physical,path=fixups.mmu.tables.walk(r,parent['architecture']['registers']['ttbr1_el1'if a>>63 else'ttbr0_el1'],a);assert physical is not None
   raw=bytes.fromhex(data)
   if mode=='r':assert r.read(physical,n)==raw;reads+=1
   else:r.write(physical,raw)
  assert r.state()['overlays']==t['overlays'];own=copy.deepcopy(parent);own['overlays']=r.state()['overlays']
 finally:r.close()
 own['frame'].update(t['helper_return']);own['frame']['PSTATE']=(parent['frame']['PSTATE']&~(15<<28))|(t['helper_return']['nzcv']<<28);own['frame']['nzcv']=t['helper_return']['nzcv']<<28;own['frame']['standard_pauth_keys']=t['standard_pauth_keys']
 save(out/'DT939-read-proof.json',dict(status='PASS',original_words=t['instructions'],accesses=len(t['accesses']),ordered_reads=reads,guest_words_reexecuted=0,all_private_stack_included=True))
 return full,stages,own

def original(c,parent,out):
 # Retain the actual CPU/physical-table/PAuth driver; only this slice's word
 # set and stop boundary differ. Register/PA annotation is unchanged.
 text=inspect.getsource(dtmain.original).replace('0x73698','0x736cc')
 ns=dict(vars(dtmain));ns['bind']=bind;exec(compile(text,__file__+':actual-original','exec'),ns)
 return ns['original'](c,parent,out)

def register_proof(c,t,out):
 cs=fixups.main.image.vr.Cs(fixups.main.image.vr.CS_ARCH_ARM64,fixups.main.image.vr.CS_MODE_ARM);cs.detail=True;w,_,_=bind(c)
 valid=set(range(19,30))|{0,30};flags=False;errors=[];vector=[]
 def number(name):
  if name in('fp','lr'):return 29 if name=='fp'else 30
  return int(name[1:])if name and name[0]in'xw'and name[1:].isdigit()else None
 for pc in t['trace']:
  ins=next(cs.disasm(w[pc],pc));reads,writes=ins.regs_access()
  for reg in reads:
   name=ins.reg_name(reg);n=number(name)
   if n is not None and n not in valid:errors.append([pc,name,ins.mnemonic,ins.op_str])
   if name=='nzcv'and not flags:errors.append([pc,'undefined NZCV',ins.mnemonic,ins.op_str])
   if name and name[0]in'bhdqsv'and name[1:].isdigit():vector.append([pc,name])
  for reg in writes:
   name=ins.reg_name(reg);n=number(name)
   if n is not None:valid.add(n)
   if name=='nzcv':flags=True
 result=dict(status='FAIL'if errors or vector else'PASS',undefined_register_reads=errors,SIMD_reads=vector,initial_known_GPRs=sorted(set(range(19,30))|{0,30}),final_known_GPRs=sorted(valid),final_NZCV_known=flags,SP_known=True,volatile_after_DT='unknown until actually redefined; input diagnostic poison is never consumed')
 save(out/'register-definition-proof.json',result);assert not errors and not vector,result;return valid

def build(out):
 out.mkdir(parents=True,exist_ok=True);units=[HERE/'sptm_main_seed_header.c',HERE/'sptm_main_bootargs.c']
 for p in units+[p.with_suffix('.h')for p in units]:
  dest=out/p.name
  if not dest.exists():dest.write_bytes(p.read_bytes())
  assert dest.read_bytes()==p.read_bytes(),'changed source needs new reference-name'
 so=out/'reference.so'
 if not so.exists():
  cmd=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*map(str,units),'-o',str(so)];p=subprocess.run(cmd,capture_output=True,text=True);save(out/'build.json',dict(command=cmd,returncode=p.returncode,stderr=p.stderr));assert not p.returncode,p.stderr
 lib=C.CDLL(str(so));lib.vm_sptm_main_seed_header_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),C.POINTER(U),U,U,C.c_uint,boot.Invoke,C.c_void_p,C.POINTER(boot.Result)];return lib

def reference(c,stages,out,*,continuation=None):
 lib=build(out/'header')
 def run(ctx):
  p=ctx['dt_result'];assert not p.status and p.returned;domain=ctx['domain'];reader=ctx['reader'];w,d,_=bind(c);domain.main_words.update(w);domain.main_decoded.update(d)
  parent_read,parent_write,parent_action,invoke=ctx['dt_callbacks'];events=[];errors=[];accesses=[]
  @Read
  def read(_,pc,a,n,outp):
   ok=parent_read(None,pc,a,n,outp)
   if ok:accesses.append(['r',pc,a,n,outp[0].to_bytes(n,'little').hex()])
   return ok
  @Write
  def write(_,pc,a,n,v):
   ok=parent_write(None,pc,a,n,v)
   if ok:accesses.append(['w',pc,a,n,(v&((1<<(n*8))-1)).to_bytes(n,'little').hex()])
   return ok
  @Action
  def action(_,kind,pc,operand,outp):
   modifier=outp[0];ok=parent_action(None,kind,pc,operand,outp)
   if ok:events.append(dict(kind=18 if kind==19 else kind,pc=pc,word=int.from_bytes(w[pc],'little'),operand=operand,modifier=modifier,value=outp[0],execution='actual original Unicorn PAuth instruction'))
   else:errors.append(['action',kind,pc])
   return ok
  bus=Bus(None,read,read,write,action);x=[0xd00d000000000000+j for j in range(31)]
  for j in range(19,30):x[j]=ctx['entry_frame']['x'][j]
  x[0]=p.value;x[30]=ctx['dt_signed_lr'];q=[0xd0d0d0d0d0d0d0d0]*64;r=boot.Result()
  lib.vm_sptm_main_seed_header_reference(C.byref(bus),p.stop,(U*31)(*x),(U*64)(*q),ctx['entry_frame']['sp'],0,8,invoke,None,C.byref(r))
  translated=[]
  for mode,pc,a,n,data in accesses:
   physical,path=fixups.mmu.tables.walk(reader,domain.regs['ttbr1_el1'if a>>63 else'ttbr0_el1'],a);translated.append(dict(mode=mode,pc=pc,VA=a,PA=physical,bytes=n,path=path))
  data=copy.deepcopy(dict(result=fixups.main.image.vr.pl.serial(r),errors=errors,accesses=accesses,translated_accesses=translated,architecture_events=events,overlays=reader.state()['overlays'],volatile_input='diagnostic poison; validity determined from actual source read/write proof',SIMD_valid_mask=0,target_RAM_or_Frame_imported=False))
  if continuation is not None:data['continuation']=continuation(dict(ctx,header_result=r,header_bus=bus,header_accesses=accesses,header_callbacks=(read,write,action,invoke),header_known_mask=sum(1<<j for j in set(range(19,30))|{0,1,2,3,6,16,30}),header_SIMD_valid_mask=0))
  return data
 return dtmain.reference(c,stages,out/'ancestor',continuation=run)

def compare(c,t,g,known,out):
 own=g['continuation']['continuation']['continuation']['continuation'];r=own['result'];errors=list(own['errors']);diff={}
 for key in ['accesses','translated_accesses','architecture_events','overlays']:
  if t[key]!=own[key]:errors.append(key);diff[key]=[t[key],own[key]]if key!='overlays'else'physical overlays differ'
 f=t['frame'];wrong=[j for j in known if f['x'][j]!=r['x'][j]]
 if wrong:errors.append(['defined GPR',wrong])
 if(f['pc'],f['sp'],f['nzcv'])!=(r['pc'],r['sp'],r['nzcv']):errors.append('PC/SP/NZCV')
 if(t['status'],t['stop'])!=(r['status'],r['stop']):errors.append('status/stop')
 if len(t['pending'])!=1 or any(t['pending'][0][k]!=r['pending'][k]for k in ['pc','target','return_pc'])or t['pending'][0]['arguments'][:3]!=r['pending']['arguments'][:3]:errors.append('actual entropy call')
 save(out/'difference.json',dict(errors=errors,difference=diff,wrong_GPRs=wrong,C_result=r))
 result=dict(status='FAIL'if errors else'PASS_SAME_MMU_POST_DT_SEED_HEADER',errors=errors,new_original_words=t['instructions'],reused_original_words=24945+7289+245+939,ordered_accesses=len(t['accesses']),mutable_physical_bytes=sum(len(s['data'])//2 for s in t['overlays']),known_GPRs=sorted(known),SIMD_claimed=False,all_stack_RAM_compared=True,actual_PAuth_events=len(t['architecture_events']),stop=hex(t['stop']),pending=t['pending'],header_bytes=8,native_boot_admission=False)
 save(out/'checks.json',result);return result

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Q/'sptm-main-seed-header');p.add_argument('--reference-name',default='C-v2');a=p.parse_args();out=a.output.resolve();assert out.is_dir()
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='real returned DT ancestor defines next8-byte checked-memmove arguments and calls the real751F0 entropy consumer',expected='new scalar memmove path authenticates return; all new accesses/RAM/defined CPU state match; volatile/SIMD poison is never consumed',reject='old guest prefix rerun, target outputs imported into C, wholevolatileCPU claimed, or missing seed serviced successfully'))
 c=load(Q/'sptm-main-dt-initialize/software-tree/input.json.gz');full,stages,parent=original_parent(c,out);w,d,source=bind(c)
 if not(out/'input.json.gz').exists():compressed(out/'input.json.gz',c)
 if not(out/'source.json').exists():save(out/'source.json',source)
 tp=out/'target.json.gz'
 if not tp.exists():compressed(tp,original(full,parent,out))
 t=load(tp);known=register_proof(c,t,out);co=out/a.reference_name;co.mkdir(exist_ok=True);cp=co/'C.json.gz'
 if not cp.exists():compressed(cp,reference(c,stages,co))
 result=compare(c,t,load(cp),known,co)
 if not result['errors']:save(out/'checks.json',result)
 print(result);assert not result['errors'],result['errors']
if __name__=='__main__':main()
