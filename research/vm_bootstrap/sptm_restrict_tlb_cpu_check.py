"""Actual restricted retype -> same CPU TLBI -> distinct helper/outer returns."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,subprocess
from pathlib import Path
from types import SimpleNamespace
import sptm_permissions_tlb_cpu_check as previous
import sptm_boot_retype_restrict_check as old
import sptm_tlbi_cpu_domain as domain
from vnode_reference_check import U,Call,Bus,Invoke,load,save,compressed
live=old.live;HERE=old.HERE;Q=old.Q;State=old.State;OLD=Q/'sptm-boot-retype-restrict'
POST=dict(domain.POST_CONTEXT,scope='8789C restricted-retype barriers only')
POST_WORDS={0x8792c:0xd5033a9f,0x87994:0xd5033b9f,0x87998:0xd5033fdf}
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in 'value stop missing width reads writes actions stage restrict_returned'.split()]+[(n,C.c_uint)for n in ('status','returned')]+[('retype',old.Result),('dispatch',previous.prior.tlb.Result)]
def fixture():
 c=load(OLD/'input.json.gz');c['helper_ranges']+=[[0x86c4c,0x86f88]];c.update(name='same-retype-restrict-to-actual-TLBI',restrict_tlb_post_domain=copy.deepcopy(POST),tlbi_cpu_domain=copy.deepcopy(domain.CONTEXT));return c
def bind(c):return old.bind(c)
def event(c,base,kind,pc,word,operand):
 if kind==20:return domain.issue_event(c,base,kind,pc,word,operand)
 known=kind==11 and POST_WORDS.get(pc-base)==word and c.get('restrict_tlb_post_domain')==POST
 return dict(kind=kind,pc=pc,word=word,operand=operand,known=known,execution='actual original same-live-CPU instruction'if known else'unknown restricted-retype barrier domain',native_hardware_completion=False)
def replay_prefix(c,parent,out):
 text=inspect.getsource(previous.replay_writer).replace('def replay_writer(', 'def restored(').replace("assert t['instructions']==224 and t['stop']==live.fixups.base(c)+0x86ee0","assert t['instructions']==286 and t['stop']==live.fixups.base(c)+0x8792c")
 text=text.replace("('plan','fields','helper_abi','helper_blocks','helper_ranges','software_dsb_domain','permissions_tlb_known_mask')","('plan','fields','helper_abi','helper_blocks','atomic_domain','retype_known_mask')")
 text=text.replace("retired_words=224", "retired_words=286").replace("dict(kind=20,pc=t['stop'],operand=t['frame']['x'][9],word=0xd50883e9,known=False)","old.restrict.architecture_event(t['stop'],0xd5033a9f,False,False)")
 ns=dict(vars(previous),OLD=OLD,bind=bind,old=old);exec(compile(text,__file__+':read-proof','exec'),ns);return ns['restored'](c,parent,out)
def original(c,parent,out,*,resume):
 text=inspect.getsource(previous.original)
 text=text.replace("    text=text.replace('assert len(operands)","    text=text.replace('except uc.UcError as error:', 'except uc.UcError as error:\\n   if strict:break')\n    text=text.replace('   reader.read(a,n)\\n   page=a&~0xfff', \"   try:reader.read(a,n)\\n   except Unbacked as error:\\n    strict.append([1,u.reg_read(A.UC_ARM64_REG_PC),a,n,str(error)]);return False\\n   page=a&~0xfff\")\n    text=text.replace('assert len(operands)")
 ns=dict(vars(previous),bind=bind,cpu_domain=SimpleNamespace(issue_event=event));exec(compile(text,__file__+':actual-original','exec'),ns);t=ns['original'](c,parent,out,resume=resume)
 if t['status']==4 and t['trace']:
  pc=t['trace'][-1];_,d,_=bind(c)
  if d[pc][0]=='bl':t['pending']=[dict(pc=pc,target=t['stop'],return_pc=t['frame']['x'][30],arguments=t['frame']['x'][:8],defined_argument_mask=1)]
 return t

def extra_action(kind,pc,operand,out,h):
 B=live.fixups.base(h['domain'].c);c=h['domain'].c
 if kind==11 and pc==B+0x87918:return old.restrict.extra_action(kind,pc,operand,out,h)
 word=int.from_bytes(h['helper_words'][pc],'little')
 if kind==20:ok,ev=domain.step(h['domain'].cpu,c,B,kind,pc,word,operand)
 else:
  ev=event(c,B,kind,pc,word,operand);ok=ev['known']
  if ok:
   assert word==operand and kind==11;u=h['domain'].cpu;u.emu_start(pc,0,count=1);assert u.reg_read(live.fixups.A.UC_ARM64_REG_PC)==pc+4
 h['helper_events'].append(ev)
 if not ok:h['helper_strict'].append([3,pc,word,0])
 return ok

def build(out):
 out.mkdir(parents=True,exist_ok=True);units=('sptm_restrict_tlb_cpu.c','sptm_boot_retype.c','sptm_boot_restrict.c','sptm_page_permissions.c','sptm_tlb_dispatch.c')
 for name in [*units,*[n[:-2]+'.h'for n in units]]:
  p=out/name
  if not p.exists():p.write_bytes((HERE/name).read_bytes())
  assert p.read_bytes()==(HERE/name).read_bytes(),'changed C requires new reference-name'
 so=out/'reference.so'
 if not so.exists():
  cmd=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*[str(HERE/n)for n in units],'-o',str(so)];p=subprocess.run(cmd,capture_output=True,text=True);save(out/'build.json',dict(command=cmd,returncode=p.returncode,stdout=p.stdout,stderr=p.stderr));assert not p.returncode,p.stderr
 lib=C.CDLL(str(so.resolve()));lib.vm_sptm_restrict_tlb_cpu_state_at_reference.argtypes=[C.POINTER(Bus),U,U,C.POINTER(State),U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result),C.POINTER(State)];lib.vm_sptm_restrict_tlb_cpu_state_at_reference.restype=C.c_int;return lib

def rawcall(lib,h,*,state=None,entry=None,ret=None):
 c=h['domain'].c;f=h['helper_frame'];r=Result();s=State()
 if state is None:state=State((U*31)(*f['x']),c['retype_known_mask'],f['sp'],f['nzcv'],1,1)
 lib.vm_sptm_restrict_tlb_cpu_state_at_reference(C.byref(h['helper_bus']),live.fixups.base(c),f['pc']if entry is None else entry,C.byref(state),c['helper_abi']['ret']if ret is None else ret,8,h['helper_invoke'],None,C.byref(r),C.byref(s));return r,s

def reference(lib,c,stages,out):
 mainlib=live.fixups.build(out/'main');parentlib=live.fixups.mmu.build(out/'ancestor')
 def run(ctx):
  h=live.live_context(ctx,c,bind_fn=bind,extra_action=extra_action);r,s=rawcall(lib,h);data=copy.deepcopy(live.finish(h,r));data['final_state']=live.fixups.main.image.vr.pl.serial(s);return data
 return live.fixups.reference(mainlib,c,stages[0],stages[2],parentlib,continuation=run)

def compare(c,t,g,out):
 own=g['continuation']['continuation'];r=own['result'];s=own['final_state'];errors=list(own['errors']);diff={}
 for key in ('accesses','translated_accesses','architecture_events','overlays','standard_pauth_keys'):
  if t[key]!=own[key]:
   errors.append(key)
   if isinstance(t[key],list):
    j=next((j for j,(a,b)in enumerate(zip(t[key],own[key]))if a!=b),min(len(t[key]),len(own[key])));diff[key]=dict(index=j,counts=[len(t[key]),len(own[key])],target=t[key][max(0,j-1):j+3],C=own[key][max(0,j-1):j+3])
   else:diff[key]='different'
 if(t['status'],t['stop'],t['strict'])!=(r['status'],r['stop'],own['strict']):errors.append('strict/status')
 if len(t['pending'])!=len(own['calls']):errors.append('pending count')
 for a,b in zip(t['pending'],own['calls']):
  if any(a[k]!=b[k]for k in('pc','target','return_pc','defined_argument_mask')):errors.append('pending call')
  if any(a['arguments'][j]!=b['arguments'][j]for j in range(8)if b['defined_argument_mask']>>j&1):errors.append('pending defined args')
 f=t['strict_before_frame']if t['status']in(1,2)else t['frame'];wrong=[j for j in range(31)if s['known_mask']>>j&1 and f['x'][j]!=s['x'][j]]
 if wrong:errors.append('known GPR '+str(wrong))
 if s['sp_known']and s['sp']!=f['sp']:errors.append('known SP')
 if s['nzcv_known']and s['nzcv']!=f['nzcv']:errors.append('known NZCV')
 if s['known_mask']>>4&1:errors.append('unknown X4 promoted')
 if f['q']!=t['initial_frame']['q']:errors.append('preserved SIMD')
 if r['returned']and not(r['restrict_returned']and r['dispatch']['returned']and r['stage']==5 and r['stop']==c['helper_abi']['ret']):errors.append('outer return identity')
 row=dict(status='FAIL'if errors else'PASS_SPTM_RESTRICT_TLB_CPU',errors=errors,new_original_words=t['newly_executed_words'],reused_original_words=t['reused_current_scope_words'],total_words=t['instructions'],ordered_accesses=len(t['accesses']),PAuth_events=sum(e['kind']in(17,18)for e in t['architecture_events']),stop=hex(t['stop']),strict=t['strict'],known_mask=hex(s['known_mask']),TLBI_issued=r['dispatch']['emitted'],restrict_returned=r['restrict_returned'],outer_returned=r['returned'],stage=r['stage'],mutable_physical_bytes=sum(len(v['data'])//2 for v in t['overlays']),old_passed_guest_scopes_reexecuted=0,target_state_imported_into_C=False,native_completion=False)
 save(out/'difference.json',dict(**row,difference=diff,wrong_GPRs=wrong,final_state=s,original_frame=f));return row

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Q/'sptm-retype-restrict-tlb-cpu');p.add_argument('--reference-name',default='C-v1');p.add_argument('--targets-only',action='store_true');a=p.parse_args();out=a.output.resolve();assert out.is_dir(),'G-backed scope required'
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='same raw restricted retype after8792C real DSB reaches actual86C4C; own metadata chooses already-probed VAALE1IS or retains exact missing/provider/diagnostic; helper RET never substitutes outer RET',expected='actual same-CPU TLBI if selected; separate879B0 and87D74 authentication for complete return, or exact earlier strict; all RAM/VA-PA/PAuth/knownCPU match',reject='old286/612/316 guest rerun, post-checkpoint raw metadata fill, successful callee service, guessed TLBI/hardware completion, helper-only return claimed as outer',native_boot_admission=False))
 c=fixture();ip=out/'input.json.gz'
 if not ip.exists():compressed(ip,c)
 assert load(ip)==c
 stages,parent=live.boot.replay_prefix(c,out);resume=replay_prefix(c,parent,out);tp=out/'target.json.gz'
 if not tp.exists():
  _,_,source=bind(c);save(out/'source.json',source);compressed(tp,original(c,parent,out,resume=resume))
 t=load(tp);print(dict(new=t['newly_executed_words'],total=t['instructions'],stop=hex(t['stop']),strict=t['strict'],pending=t['pending']),flush=True)
 if a.targets_only:return
 co=out/a.reference_name;lib=build(co);cp=co/'C.json.gz'
 if not cp.exists():compressed(cp,reference(lib,c,stages,co))
 row=compare(c,t,load(cp),co);save(co/'checks.json',row);save(out/'checks.json',row);print(row,flush=True)
 if row['errors']:raise SystemExit(1)
if __name__=='__main__':main()
