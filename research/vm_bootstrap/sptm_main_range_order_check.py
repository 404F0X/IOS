"""Actual same-main73914 range continuation: own MMU/root/DT/workspace state."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess
from pathlib import Path
import sptm_main_workspace_check as mainws
import sptm_main_entropy_tail_check as tail
import sptm_boot_range_order_relocated_check as ranges
from sptm_loader_backing import LoaderBacking
from vnode_reference_check import U,Bus,Invoke,load,save,compressed
fixups=tail.fixups;Q=tail.Q;HERE=tail.HERE;Result=ranges.Result
SOURCE=Q/'sptm-main-workspace/same-main'

def fixture():
 c=mainws.composed_fixture();original=load(SOURCE/'input.json.gz');assert c==original,'changed main source input requires its own upstream producer'
 c['helper_ranges']=c['helper_ranges']+[[0x73914,0x73b4c],[0x74aac,0x74afc]]
 base=fixups.base(c)
 c.update(name='same-main-source21-range-order',range_abi=dict(entry=base+0x73914,ret=base+0x73b4c,x={}),range_blocks=[],
  actual_main_caller_continuity=True,native_boot_admission=False)
 return c

def read_parent(c,out):
 """Original-only saved context, then complete replay of its own producers."""
 full,stages,parent=tail.read_parent(SOURCE/'producer/prefix')
 raw=load(SOURCE/'producer/prefix/raw-input.json.gz');source=load(SOURCE/'input.json.gz');assert raw==source
 for key in ('plan','publication','complete_source_input','partial_bootargs','tail_case'):
  if key in source:assert source[key]==c[key],key
 tt=load(SOURCE/'producer/tail-target.json.gz');assert not tt['status']and tt['stop']==fixups.base(c)+0x736f4
 own,reads=tail.entropy.replay(full,parent,tt);own=tail.entropy.frame_after(own,tt)
 save(out/'tail-read-proof.json',dict(status='PASS',source=str(SOURCE/'producer/tail-target.json.gz'),words=tt['instructions'],ordered_reads=reads,guest_words_reexecuted=0))
 t=load(SOURCE/'target.json.gz');assert not t['status']and t['stop']==fixups.base(c)+0x73914
 assert own['frame']['pc']==fixups.base(c)+0x736f4
 for key in ('x','sp','pc','q'):assert own['frame'][key]==t['initial_frame'][key],key
 assert own['frame']['nzcv']>>28==t['initial_frame']['nzcv']
 assert own['frame']['standard_pauth_keys']==t['standard_pauth_keys']
 w,d,source=ranges.bind(c);reader=LoaderBacking(c['plan']);access_reads=0
 try:
  for row in own['overlays']:reader.write(row['address'],bytes.fromhex(row['data']))
  regs=own['architecture']['registers']
  for fetch in t['fetches']:
   pc=fetch['pc'];pa,path=fixups.mmu.tables.walk(reader,regs['ttbr1_el1'if pc>>63 else'ttbr0_el1'],pc)
   assert pa==fetch['physical']and path==fetch['path']and reader.read(pa,4)==w[pc]==bytes.fromhex(fetch['word'])
  assert len(t['accesses'])==len(t['translated_accesses'])
  for (mode,pc,va,n,hexdata),proof in zip(t['accesses'],t['translated_accesses']):
   pa,path=fixups.mmu.tables.walk(reader,regs['ttbr1_el1'if va>>63 else'ttbr0_el1'],va);raw=bytes.fromhex(hexdata)
   assert(pa,path)==(proof['PA'],proof['path'])
   if mode=='r':assert reader.read(pa,n)==raw,('changed main producer read',hex(pc),hex(va));access_reads+=1
   else:reader.write(pa,raw)
  assert reader.state()['overlays']==t['overlays']
  result=copy.deepcopy(own);result['overlays']=reader.state()['overlays'];result['frame'].update(t['frame']);result['frame']['nzcv']=t['frame']['nzcv']<<28
  result['frame']['PSTATE']=(own['frame']['PSTATE']&~(15<<28))|(t['frame']['nzcv']<<28);result['frame']['standard_pauth_keys']=t['standard_pauth_keys']
 finally:reader.close()
 assert not c['range_abi']['x']and not c['range_blocks']and result['frame']['pc']==c['range_abi']['entry']
 save(out/'main-workspace-read-proof.json',dict(status='PASS',source=str(SOURCE/'target.json.gz'),words=t['instructions'],fetches=len(t['fetches']),ordered_reads=access_reads,accesses=len(t['accesses']),all_initial_CPU_equal=True,all_VA_PA_paths_equal=True,all_RAM_equal=True,standard_keys_unchanged=True,guest_words_reexecuted=0,no_caller_register_or_query_global_overrides=True))
 save(out/'source.json',source)
 return stages,result

def build(out):
 out.mkdir(parents=True,exist_ok=True);units=['sptm_boot_range_order.c','sptm_debug_header.c']
 for name in units+[n[:-2]+'.h'for n in units]:
  p=out/name
  if not p.exists():p.write_bytes((HERE/name).read_bytes())
  assert p.read_bytes()==(HERE/name).read_bytes(),'changed source requires new reference name'
 so=out/'reference.so'
 if not so.exists():
  cmd=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*[str(HERE/n)for n in units],'-o',str(so)]
  r=subprocess.run(cmd,capture_output=True,text=True);save(out/'build.json',dict(command=cmd,returncode=r.returncode,stdout=r.stdout,stderr=r.stderr));assert not r.returncode,r.stderr
 lib=C.CDLL(str(so.resolve()));lib.vm_sptm_boot_range_order_at_reference.argtypes=[C.POINTER(Bus),U,U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)];return lib

def reference(lib,c,stages,out):
 def run(ctx):
  state=ctx['workspace_state'];prior=ctx['workspace_result'];base=fixups.base(c)
  assert not prior.status and state.pc==prior.stop==base+0x73914
  consumed=sum(1<<j for j in range(19,30));assert state.known_mask&consumed==consumed
  assert not c['range_abi']['x']and not c['range_blocks']
  rows=ctx['workspace_accesses'];translated=ctx['workspace_translated'];events=ctx['workspace_events'];errors=ctx['workspace_errors'];strict=ctx['workspace_strict'];calls=ctx['workspace_calls']
  assert not errors and not strict and not calls
  starts=[len(rows),len(translated),len(events),len(errors),len(strict),len(calls)]
  r=Result();invoke=ctx['workspace_callbacks'][-1]
  lib.vm_sptm_boot_range_order_at_reference(C.byref(ctx['workspace_bus']),base,state.pc,state.x,state.sp,base+0x73b4c,8,invoke,None,C.byref(r))
  if r.status and len(strict)==starts[4]:strict.append([r.status,r.stop,r.missing,r.width])
  return dict(scope='same-main-range-order',result=fixups.main.image.vr.pl.serial(r),
   accesses=rows[starts[0]:],translated_accesses=translated[starts[1]:],architecture_events=events[starts[2]:],errors=errors[starts[3]:],strict=strict[starts[4]:],calls=calls[starts[5]:],
   overlays=ctx['reader'].state()['overlays'],standard_pauth_keys={name:ctx['domain'].cpu.cpr_read(*enc)for name,enc in fixups.mmu.prior.KEY_ENCODINGS.items()},
   entry_state=fixups.main.image.vr.pl.serial(state),actual_main_caller_continuity=True,raw_register_overrides=0,query_global_overrides=0,target_RAM_or_Frame_imported_into_C=False)
 return mainws.composed_reference(c,stages,out/'main-lineage',continuation=run)

def find_result(g):
 while isinstance(g,dict):
  if g.get('scope')=='same-main-range-order':return g
  g=g.get('continuation')
 raise AssertionError('missing main range continuation')

def compare(c,t,g,out):
 own=find_result(g);r=own['result'];errors=list(own['errors']);diff={}
 for key in ('accesses','translated_accesses','architecture_events','overlays','standard_pauth_keys'):
  if t[key]!=own[key]:
   errors.append(key)
   if key=='overlays':diff[key]='all mutable physical RAM differs'
   elif isinstance(t[key],list):
    j=next((j for j,(a,b)in enumerate(zip(t[key],own[key]))if a!=b),min(len(t[key]),len(own[key])));diff[key]=dict(index=j,original=t[key][max(0,j-2):j+4],C=own[key][max(0,j-2):j+4],counts=[len(t[key]),len(own[key])])
   else:diff[key]=[t[key],own[key]]
 if([row[:4]for row in t['strict']],t['status'],t['stop'])!=([row[:4]for row in own['strict']],r['status'],r['stop']):errors.append('strict/status')
 if t['pending']or own['calls']:errors.append('unexpected callee')
 state=own['entry_state'];before=t['initial_frame'];bad=[j for j in range(31)if state['known_mask']>>j&1 and state['x'][j]!=before['x'][j]]
 if bad:errors.append('actual producer entry GPRs '+str(bad))
 if(state['sp'],state['pc'])!=(before['sp'],before['pc']):errors.append('actual producer entry SP/PC')
 if(r['checked'],r['skipped'],r['order_index'],r['stop'])!=(4,0,4,fixups.base(c)+0x73aa0):errors.append('source21 missing Aux boundary')
 row=dict(status='FAIL'if errors else'PASS_SAME_MAIN_RANGE_ORDER',errors=errors,new_original_words=t['newly_executed_words'],ordered_accesses=len(t['accesses']),PAuth_events=len(t['architecture_events']),all_mutable_physical_bytes=sum(len(s['data'])//2 for s in t['overlays']),stop=hex(t['stop']),strict=t['strict'],order_index=r['order_index'],checked=r['checked'],producer_entry_known_GPRs=[j for j in range(31)if state['known_mask']>>j&1],actual_main_caller_continuity=True,raw_register_overrides=0,query_global_overrides=0,old_guest_scopes_reexecuted=0,C_independent_raw_lineage=True,target_RAM_or_Frame_imported_into_C=False,native_boot_admission=False)
 save(out/'difference.json',dict(**row,difference=diff,C_result=r,C_strict=own['strict']));save(out/'checks.json',row);return row

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Q/'sptm-main-range-order');p.add_argument('--reference-name',default='C-v1');p.add_argument('--targets-only',action='store_true');a=p.parse_args();out=a.output;assert out.is_dir()
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='actual same-main entropy tail/asmb/workspace state reaches73914 range validator and source21 absentAux boundary with no function ABI register or DT-global installation',expected='read-only predecessor context and complete original fetch/read/VA-PA proof; only new range words executed before C recomputes raw complete lineage, all accesses/RAM/PAuth/strict match',reject='old producer guest rerun, helper ABI inputs transplanted into actual main, original RAM/CPU/keys given to C, Aux sentinel or roundedTrustCache source default',native_boot_admission=False))
 c=fixture();ip=out/'input.json.gz'
 if not ip.exists():compressed(ip,c)
 assert load(ip)==c
 stages,parent=read_parent(c,out);tp=out/'target.json.gz'
 if not tp.exists():compressed(tp,ranges.original(c,parent,out))
 t=load(tp);print(dict(words=t['newly_executed_words'],strict=t['strict'],stop=hex(t['stop'])),flush=True)
 if a.targets_only:return
 co=out/a.reference_name;co.mkdir(exist_ok=True);lib=build(co);cp=co/'C.json.gz'
 if not cp.exists():compressed(cp,reference(lib,c,stages,co))
 result=compare(c,t,load(cp),co);save(out/'checks.json',result);print(result,flush=True);assert not result['errors'],result
if __name__=='__main__':main()
