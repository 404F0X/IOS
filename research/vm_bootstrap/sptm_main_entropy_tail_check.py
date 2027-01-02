"""Actual main736CC seed-length publication and second entropy extraction."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,subprocess
from pathlib import Path
import sptm_boot_entropy_check as entropy
from vnode_reference_check import U,Call,Bus,Action,load,save,compressed
dtmain=entropy.dtmain;boot=entropy.boot;fixups=entropy.fixups;Q=entropy.Q;HERE=entropy.HERE
class Result(C.Structure):
 _fields_=[('pending',Call),('x',U*31)]+[(k,U)for k in 'defined_mask sp nzcv value stop missing width reads writes actions seed_total'.split()]+[('cl4',entropy.Result),('status',C.c_uint),('returned',C.c_uint)]

def fixture(name,*,extra_edits=()):
 c=entropy.fixture('seed64-copy-clear');c['tail_case']=name
 if name=='cl4-128':c['publication']['edits'].append(dict(path='/chosen',key='cl4-entropy',data=bytes((0x81+j)&255 for j in range(128)).hex()))
 c['publication']['edits'].extend(copy.deepcopy(list(extra_edits)))
 return c

def bind(c):
 w,d,parent=entropy.bind(c);reader=dtmain.LoaderBacking(c['plan'])
 try:
  raw=reader.read(fixups.pa(c,0x736cc),0x28)
  for i in fixups.main.image.vr.Cs(fixups.main.image.vr.CS_ARCH_ARM64,fixups.main.image.vr.CS_MODE_ARM).disasm(raw,fixups.base(c)+0x736cc):w[i.address]=bytes(i.bytes);d[i.address]=(i.mnemonic,i.op_str)
 finally:reader.close()
 return w,d,dict(parent=parent,tail=[fixups.base(c)+0x736cc,fixups.base(c)+0x736f4],words=[[pc,raw.hex(),*d[pc]]for pc,raw in sorted(w.items())])

def original_parent(c,out):
 out.mkdir(parents=True,exist_ok=True)
 raw=out/'raw-input.json.gz'
 if not raw.exists():compressed(raw,c)
 assert load(raw)==c,'changed raw tree/ABI needs a new prefix output directory'
 if c['tail_case']=='missing-cl4':
  cached=out/'DT-target.json.gz'
  if not cached.exists():compressed(cached,load(Q/'sptm-boot-entropy/seed64-prefix/DT-target.json.gz'))
  full,stages,parent=entropy.prepare(c,out);t=load(Q/'sptm-boot-entropy/seed64-copy-clear/target.json.gz')
  for key in('x','sp','pc','q'):assert parent['frame'][key]==t['initial_frame'][key]
  assert parent['frame']['nzcv']>>28==t['initial_frame']['nzcv']
  own,reads=entropy.replay(c,parent,t);own=entropy.frame_after(own,t)
  save(out/'entropy875-read-proof.json',dict(status='PASS',words=t['instructions'],ordered_reads=reads,all_CPU_inputs_identical=True,all_stack_bytes_included=True,guest_words_reexecuted=0))
 else:
  # This tree changes chosen's count before BOTH the DT initializer and the
  # first entropy property query. Each new producer scope executes once.
  full,stages,parent=entropy.prepare(c,out/'new-tree-prefix');tp=out/'first-entropy-target.json.gz'
  if not tp.exists():
   ep=out/'first-entropy-experiment.json'
   if not ep.exists():save(ep,dict(hypothesis='adding raw cl4-entropy128 changes chosen property count so old first-entropy875 cannot be transplanted',expected='new source-derived DT producer then first751F0 produces and clears its own random-seed before736CC',reject='old967 DT or875 entropy outputs reused despite changed reads, completed properties installed, or target state into C'))
   compressed(tp,entropy.original(full,parent,out))
  t=load(tp);assert not t['status'];own,reads=entropy.replay(c,parent,t);own=entropy.frame_after(own,t)
 assert own['frame']['pc']==fixups.base(c)+0x736cc and own['frame']['x'][0]==64
 if not(out/'original-parent.json.gz').exists():compressed(out/'original-parent.json.gz',own)
 if not(out/'original-full-input.json.gz').exists():compressed(out/'original-full-input.json.gz',full)
 return full,stages,own

def prepare(c,out):return original_parent(c,Path(out))

def read_parent(out):
 """Read saved original-only context; C always takes the raw case input."""
 paths=[Q/'sptm-entry-tables/aligned-target.json.gz',Q/'sptm-entry-source-control/source-SPRR-complete-host-target.json.gz',Q/'sptm-entry-pauth/cold-source-ready-target.json.gz',Q/'sptm-entry-mmu/community-shadow-target.json.gz']
 return load(out/'original-full-input.json.gz'),[load(p)for p in paths],load(out/'original-parent.json.gz')

def read_return_parent(out):
 """Original-only736F4 context after a saved successful tail target."""
 out=Path(out);full,stages,parent=read_parent(out/'prefix');t=load(out/'target.json.gz');assert not t['status'] and t['stop']==fixups.base(full)+0x736f4
 own,reads=entropy.replay(full,parent,t);own=entropy.frame_after(own,t)
 return full,stages,own

def original(c,parent,out):
 text=inspect.getsource(entropy.original);ns=dict(vars(entropy));ns['bind']=bind;exec(compile(text,__file__+':actual-tail','exec'),ns)
 return ns['original'](dict(c,entropy_return=fixups.base(c)+0x736f4),parent,out)

def build(out):
 out.mkdir(parents=True,exist_ok=True);units=[HERE/n for n in ['sptm_main_entropy_tail.c','sptm_boot_entropy.c','sptm_io_ranges.c','sptm_debug_header.c','sptm_main_bootargs.c','sptm_bzero.c']]
 for p in units+[p.with_suffix('.h')for p in units]:
  dest=out/p.name
  if not dest.exists():dest.write_bytes(p.read_bytes())
  assert dest.read_bytes()==p.read_bytes(),'changed C requires a new reference-name'
 so=out/'reference.so'
 if not so.exists():
  cmd=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*map(str,units),'-o',str(so)];p=subprocess.run(cmd,capture_output=True,text=True);save(out/'build.json',dict(command=cmd,returncode=p.returncode,stderr=p.stderr));assert not p.returncode,p.stderr
 lib=C.CDLL(str(so));lib.vm_sptm_main_entropy_tail_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,C.c_uint,boot.Invoke,C.c_void_p,C.POINTER(Result)];return lib

def reference(c,stages,out,*,continuation=None):
 lib=build(out/'tail')
 def run(ctx):
  p=ctx['entropy_result'];assert not p.status and p.returned and p.value==64;reader=ctx['reader'];domain=ctx['domain'];w,d,_=bind(c);domain.main_words.update(w);domain.main_decoded.update(d)
  read,write,parent_action,invoke=ctx['entropy_callbacks'];start=len(ctx['entropy_accesses']);events=[];errors=[]
  @Action
  def action(_,kind,pc,operand,outp):
   modifier=outp[0];ok=parent_action(None,kind,pc,operand,outp)
   if ok:events.append(dict(kind=18 if kind==19 else kind,pc=pc,word=int.from_bytes(w[pc],'little'),operand=operand,modifier=modifier,value=outp[0],execution='actual original Unicorn PAuth instruction'))
   else:errors.append(['unknown action',kind,pc])
   return ok
  bus=Bus(None,read,read,write,action);x=[0xe771000000000000+j for j in range(31)]
  for j in range(19,30):x[j]=ctx['entropy_entry_registers'][j]
  x[0]=p.value;x[30]=domain.cpu.reg_read(fixups.rid(30));r=Result()
  lib.vm_sptm_main_entropy_tail_reference(C.byref(bus),p.stop,(U*31)(*x),ctx['entropy_entry_sp'],8,invoke,None,C.byref(r))
  rows=ctx['entropy_accesses'][start:];translated=[]
  for mode,pc,a,n,data in rows:
   physical,path=fixups.mmu.tables.walk(reader,domain.regs['ttbr1_el1'if a>>63 else'ttbr0_el1'],a);translated.append(dict(mode=mode,pc=pc,VA=a,PA=physical,bytes=n,path=path))
  data=dict(result=fixups.main.image.vr.pl.serial(r),errors=errors,strict=[[r.status,r.stop,r.missing,r.width]]if r.status else[],accesses=rows,translated_accesses=translated,architecture_events=events,overlays=reader.state()['overlays'],entry_registers=x,entry_sp=ctx['entropy_entry_sp'],signed_lr=domain.cpu.reg_read(fixups.rid(30)),volatile_input='diagnostic poison except actual preserved X19..29, returned X0 and independently observed signed LR',full_volatile_CPU_compared=False,C_uses_target_state=False)
  snapshot=copy.deepcopy(data)
  if continuation is not None:
   frame=dict(x=list(r.x),known_mask=r.defined_mask|((1<<30)if not r.status else 0),sp=r.sp,nzcv=r.nzcv,pc=r.stop,sp_known=not r.status,nzcv_known=not r.status);frame['x'][30]=data['signed_lr']
   snapshot['continuation']=continuation(dict(ctx,tail_bus=bus,tail_result=r,tail_frame=frame,tail_known_mask=frame['known_mask'],tail_pc=r.stop,tail_accesses=rows,tail_callbacks=(read,write,action,invoke),tail_entry_registers=x,tail_entry_sp=ctx['entropy_entry_sp'],tail_signed_lr=data['signed_lr']))
  return snapshot
 return entropy.reference(c,stages,out/'lineage',continuation=run)

def compare(c,t,g,out):
 own=g['continuation']['continuation']['continuation']['continuation']['continuation']['continuation'];r=own['result'];errors=list(own['errors']);difference={}
 for key in ['accesses','translated_accesses','architecture_events','overlays']:
  if t[key]!=own[key]:
   errors.append(key)
   if key!='overlays':
    a,b=t[key],own[key];j=next((j for j,(x,y)in enumerate(zip(a,b))if x!=y),min(len(a),len(b)));difference[key]=dict(index=j,original=a[max(0,j-2):j+6],C=b[max(0,j-2):j+6],counts=[len(a),len(b)])
   else:difference[key]='complete mutable physical RAM differs'
 if t['strict']!=own['strict']or(t['status'],t['stop'])!=(r['status'],r['stop']):errors.append('strict/boundary')
 if t['pending']:
  a=t['pending'][0];b=r['pending']
  if any(a[k]!=b[k]for k in ['pc','target','return_pc'])or any(a['arguments'][j]!=b['arguments'][j]for j in range(8)if b['defined_argument_mask']>>j&1):errors.append('actual diagnostic args')
 else:
  f=t['frame'];bad=[j for j in range(31)if r['defined_mask']>>j&1 and f['x'][j]!=r['x'][j]]
  if bad:errors.append(['defined returned GPR',bad])
  if(f['sp'],f['nzcv'])!=(r['sp'],r['nzcv']):errors.append('SP/NZCV')
  if f['x'][30]!=own['signed_lr']:errors.append('signed LR')
  if r['value']!=128 or r['cl4']['copied']!=128 or r['cl4']['cleared']!=128 or r['returned']:errors.append('internal success boundary/copy/clear')
 if r['seed_total']!=72:errors.append('seed total publication')
 save(out/'difference.json',dict(errors=errors,difference=difference,C_result=r))
 result=dict(status='FAIL'if errors else'PASS_SPTM_MAIN_ENTROPY_TAIL',name=c['tail_case'],errors=errors,new_original_words=t['instructions'],all_ordered_accesses=len(t['accesses']),all_mutable_physical_bytes=sum(len(s['data'])//2 for s in t['overlays']),actual_PAuth_events=len(t['architecture_events']),stop=hex(t['stop']),strict=t['strict'],pending=t['pending'],seed_total=r['seed_total'],cl4_size=r['cl4']['seed_size'],cl4_copied=r['cl4']['copied'],cl4_cleared=r['cl4']['cleared'],all_stack_compared=True,full_volatile_GPR_SIMD_compared=False,old_guest_scopes_reexecuted=0)
 save(out/'checks.json',result);return result

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Q/'sptm-main-entropy-tail');p.add_argument('--case',choices=['missing-cl4','cl4-128'],default='missing-cl4');p.add_argument('--reference-name',default='C-v1');p.add_argument('--targets-only',action='store_true');a=p.parse_args();root=a.output.resolve();assert root.is_dir();out=root/a.case;out.mkdir(exist_ok=True)
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='actual main736CC publishes first seed total72 then queries cl4-entropy with cap128; missing retains diagnostic, new raw128 property copies/clears and passes CMP to736F4',expected='no old guest scope rerun; changed tree gets own true producer scopes, C independently recomputes raw tree/all ancestors; all accesses/RAM/stack/PAuth and defined CPU fields match',reject='old967 tree target forced onto changed input, target Frame/RAM into C, unknown volatile read, service success, changed signed stack or strict boundary'))
 c=fixture(a.case);ip=out/'input.json.gz'
 if not ip.exists():compressed(ip,c)
 assert load(ip)==c;full,stages,parent=original_parent(c,out/'prefix');w,d,source=bind(c)
 if not(out/'source.json').exists():save(out/'source.json',source)
 tp=out/'target.json.gz'
 if not tp.exists():compressed(tp,original(full,parent,out))
 t=load(tp)
 if a.targets_only:print(dict(words=t['instructions'],stop=hex(t['stop']),strict=t['strict']));return
 co=out/a.reference_name;co.mkdir(exist_ok=True);cp=co/'C.json.gz'
 if not cp.exists():compressed(cp,reference(c,stages,co))
 result=compare(c,t,load(cp),co)
 if not result['errors']:save(out/'checks.json',result)
 print(result);assert not result['errors'],result['errors']
if __name__=='__main__':main()
