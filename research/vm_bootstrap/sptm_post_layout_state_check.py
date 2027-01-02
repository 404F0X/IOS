"""Actual post-CTRR BL enters layout without replacing caller state."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess
from pathlib import Path
import sptm_boot_post_ctrr_relocated_check as post
import sptm_boot_layout_workspace_relocated_check as workspace
from vnode_reference_check import U,Call,Bus,Invoke,load,save,compressed
live=post.live;Q=live.Q;HERE=live.HERE;State=workspace.State
OLD=Q/'sptm-boot-post-ctrr-relocated/post-ctrr-to-layout'
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in ('stop','missing','width')]+[(n,C.c_uint)for n in('status','stage')]+[('post',post.Result),('layout',workspace.entry.Result)]
def fixture(phase=7):
 c=post.fixture(phase=phase);c['helper_ranges']+=[[0x88770,0x88a78],[0x87a74,0x87b68]];c['helper_abi']['ret']=live.fixups.base(c)+0x88a78;return c

def prefix(c,parent,out):
 if c['input_phase']!=5:
  pp=out/'post-prefix-target.json.gz'
  if not pp.exists():compressed(pp,post.original(c,parent,out))
  t=load(pp);assert t['status']==4 and t['stop']==live.fixups.base(c)+0x88770
  t=copy.deepcopy(t);t['strict_before_frame']=copy.deepcopy(t['frame']);return t
 t=load(OLD/'target.json.gz');old=post.fixture();same=copy.deepcopy(c);same['helper_ranges']=old['helper_ranges'];same['helper_abi']['ret']=old['helper_abi']['ret'];assert same==old
 w,_,_=workspace.bind(c);reader=live.LoaderBacking(c['plan']);reads=0
 try:
  for b in parent['overlays']:reader.write(b['address'],bytes.fromhex(b['data']))
  live.declare_raw(reader,c);regs=parent['architecture']['registers']
  f=parent['frame'];expected=live.caller_frame(c,f['x'],f['sp'],f['nzcv']>>28,f.get('q'));assert expected==t['initial_frame']
  assert t['standard_pauth_keys']==f['standard_pauth_keys']
  def walk(a):return live.fixups.mmu.tables.walk(reader,regs['ttbr1_el1'if a>>63 else'ttbr0_el1'],a)
  for v in t['fetches'][:t['instructions']]:
   pa,path=walk(v['pc']);assert(pa,path)==(v['physical'],v['path']);assert reader.read(pa,4).hex()==v['word']==w[v['pc']].hex()
  for a,tr in zip(t['accesses'],t['translated_accesses']):
   mode,pc,va,n,data=a;pa,path=walk(va);assert tr==dict(mode=mode,pc=pc,VA=va,PA=pa,bytes=n,path=path)
   if mode=='r':assert reader.read(pa,n).hex()==data;reads+=1
   else:reader.write(pa,bytes.fromhex(data))
  assert reader.state()['overlays']==t['overlays']
 finally:reader.close()
 save(out/'post-prefix-read-proof.json',dict(status='PASS',source=str(OLD/'target.json.gz'),retired_words=t['instructions'],ordered_reads=reads,old_guest_words_reexecuted=0,raw_input_same=True,own_keys_same=True,all_access_paths_same=True))
 t=copy.deepcopy(t);t['strict_before_frame']=copy.deepcopy(t['frame']);return t

def build(out):
 out.mkdir(parents=True,exist_ok=True);units=['sptm_post_layout_state','sptm_boot_post_ctrr','sptm_boot_descriptor','sptm_debug_header','sptm_boot_layout_entry']
 for n in units:
  for ext in('.c','.h'):
   p=out/(n+ext)
   if not p.exists():p.write_bytes((HERE/(n+ext)).read_bytes())
   assert p.read_bytes()==(HERE/(n+ext)).read_bytes(),'new reference name required'
 so=out/'reference.so'
 if not so.exists():
  cmd=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*[str(HERE/(n+'.c'))for n in units],'-o',str(so)];r=subprocess.run(cmd,capture_output=True,text=True);save(out/'build.json',dict(command=cmd,returncode=r.returncode,stdout=r.stdout,stderr=r.stderr));assert not r.returncode,r.stderr
 lib=C.CDLL(str(so.resolve()));lib.vm_sptm_post_layout_state_at_reference.argtypes=[C.POINTER(Bus),U,U,C.POINTER(State),C.c_uint,Invoke,C.c_void_p,C.POINTER(Result),C.POINTER(State)];return lib

def reference(lib,c,stages,out):
 main=live.fixups.build(out/'main');ancestor=live.fixups.mmu.build(out/'ancestor')
 def run(ctx):
  h=live.live_context(ctx,c,bind_fn=workspace.bind);f=h['helper_frame'];inp=State((U*31)(*f['x']),h['helper_defined_mask'],f['sp'],f['nzcv'],1,1);r=Result();s=State()
  lib.vm_sptm_post_layout_state_at_reference(C.byref(h['helper_bus']),live.fixups.base(c),f['pc'],C.byref(inp),8,h['helper_invoke'],None,C.byref(r),C.byref(s));d=copy.deepcopy(live.finish(h,r));d['final_state']=live.fixups.main.image.vr.pl.serial(s);return d
 return live.fixups.reference(main,c,stages[0],stages[2],ancestor,continuation=run)

def compare(c,t,g,out):
 out.mkdir(parents=True,exist_ok=True)
 own=g['continuation']['continuation'];r=own['result'];s=own['final_state'];errors=list(own['errors']);diff={}
 for key in('accesses','translated_accesses','architecture_events','overlays','standard_pauth_keys'):
  if t[key]!=own[key]:
   errors.append(key)
   if isinstance(t[key],list):
    j=next((j for j,(a,b)in enumerate(zip(t[key],own[key]))if a!=b),min(len(t[key]),len(own[key])));diff[key]=dict(index=j,counts=[len(t[key]),len(own[key])],target=t[key][max(0,j-1):j+3],C=own[key][max(0,j-1):j+3])
 if(t['status'],t['stop'],t['strict'])!=(r['status'],r['stop'],own['strict']):errors.append('strict/status')
 if t['pending']or own['calls']:errors.append('pending: actual74F8C must enter layout')
 f=t['frame']if not t['status']else t['strict_before_frame'];wrong=[i for i in range(31)if s['known_mask']>>i&1 and s['x'][i]!=f['x'][i]]
 if wrong:errors.append('known GPR '+str(wrong))
 if s['sp_known']and s['sp']!=f['sp']:errors.append('SP')
 if s['nzcv_known']and s['nzcv']!=f['nzcv']:errors.append('NZCV')
 if f['q']!=t['initial_frame']['q']:errors.append('SIMD preservation')
 if not t['status']and(t['stop']!=live.fixups.base(c)+0x88a78 or r['stage']!=3):errors.append('entry boundary')
 row=dict(status='FAIL'if errors else'PASS_POST_CTRR_ACTUAL_LAYOUT_CALLER',errors=errors,new_original_words=t['instructions']if c['input_phase']!=5 else t['newly_executed_words'],total_scope_words=t['instructions'],ordered_accesses=len(t['accesses']),PAuth_events=sum(e['kind']in(17,18)for e in t['architecture_events']),mutable_physical_bytes=sum(len(b['data'])//2 for b in t['overlays']),known_mask=hex(s['known_mask']),stop=hex(t['stop']),strict=t['strict'],same_Bus=True,actual_post_layout_caller=True,outer_layout_frame_active=not t['status'],ABI_register_reset=False,old_guest_words_reexecuted=0,native_boot_admission=False)
 save(out/'difference.json',dict(**row,difference=diff,final_state=s,original_frame=f));return row

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Q/'sptm-post-layout-state/phase-seven');p.add_argument('--phase',type=int,choices=[5,7],default=7);p.add_argument('--reference-name',default='C-v1');p.add_argument('--targets-only',action='store_true');a=p.parse_args();out=a.output.resolve();assert out.is_dir(),'G-backed output required';c=fixture(a.phase);ip=out/'input.json.gz'
 if not ip.exists():compressed(ip,c)
 assert load(ip)==c
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='actual74F8C BL consumes own post-produced arguments and preserved caller state, entering88770 without software register reset',expected='real layout prefix reaches88A78 or exact earlier dependency with allRAM/VA-PA/PAuth/knownCPU match',reject='old passed guest rerun, imported helperRAM/keys, resetSP/nonvolatileGPR, raw completedlayout state',native_boot_admission=False))
 stages,parent=live.boot.replay_prefix(c,out);resume=prefix(c,parent,out);tp=out/'target.json.gz'
 if not tp.exists():
  _,_,src=workspace.bind(c);save(out/'source.json',src);compressed(tp,workspace.original(c,parent,out,resume=resume))
 t=load(tp);print(dict(new=t['newly_executed_words'],stop=hex(t['stop']),strict=t['strict']),flush=True)
 if a.targets_only:return
 co=out/a.reference_name;lib=build(co);cp=co/'C.json.gz'
 if not cp.exists():compressed(cp,reference(lib,c,stages,co))
 row=compare(c,t,load(cp),co);save(co/'checks.json',row);save(out/'checks.json',row);print(row,flush=True);assert not row['errors'],row
if __name__=='__main__':main()
