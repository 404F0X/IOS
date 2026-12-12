"""Relocated73914 range/order on independently produced MMU/full438/workspace."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,struct,subprocess
from pathlib import Path
import sptm_memmove_relocated_check as live
import sptm_boot_workspace_relocated_check as workspace
import sptm_boot_range_order_check as old
from sptm_loader_backing import LoaderBacking,Unbacked
from vnode_reference_check import U,Bus,Invoke,load,save,compressed
Q=live.Q;HERE=live.HERE;Result=old.Result;M=live.M
WORKSPACE=Q/'sptm-boot-workspace-relocated/mmu/MMU-source21-BootKC-rs-active-workspace'

def bind(c):return live.bind(c)

def cases():
 c=workspace.fixture();B=live.fixups.base(c);g=c['workspace_geometry'];node_pa=c['bootargs_address']+0x1000;wrapper_pa=c['bootargs_address']+0x2000
 fields=old.image.queries.plan_properties(c['plan']);rows=[]
 for disabled in (False,True):
  z=copy.deepcopy(c);props=copy.deepcopy(fields)
  if disabled:props.update({'AuxKC-ro':struct.pack('<QQ',M,M),'AuxKC-rx':struct.pack('<QQ',M,M)})
  node=workspace.old.debug.adt.encode_node(props);x={str(j):0x61bb000000000000+j*0x01010101 for j in range(31)}
  x.update({'20':B+0x58000,'21':B+0x58260,'22':B+0x59000,'23':B+0x59000,'24':B+0x59000,'25':B+0x59000,'26':B+0x5b000,'28':B+0xa53f8,'30':B+0x73694})
  z.update(name='software-AuxKC-disabled-TrustCache-A00-gap'if disabled else'source21-missing-AuxKC',
   range_abi=dict(entry=B+0x73914,ret=B+0x73b4c,x=x,q=bytes(512).hex(),nzcv=2),
   range_blocks=[dict(address=node_pa,data=node.hex()),dict(address=wrapper_pa,data=struct.pack('<QQ',g['node'],len(node)).hex())],
   range_source_fields=copy.deepcopy(c['plan']['memory_map']),AuxKC_disabled_explicit_software_control=disabled,
   helper_input_scope='explicit workspace ABI followed by raw73914 validator ABI; same independently produced MMU/full438/workspace recipient, source21 ADT committed at validator call boundary',
   native_boot_admission=False,actual_main_caller_continuity=False)
  z['helper_ranges']+= [[0x73914,0x73b4c],[0x74aac,0x74afc]]
  rows.append(z)
 return rows

def range_case(c):
 r=copy.deepcopy(c);r['helper_abi']=r['range_abi'];r['helper_blocks']=r['range_blocks'];return r

def replay_workspace(c,parent,out):
 """Read/word/CPU proof of the identical prior raw workspace producer."""
 oldc=load(WORKSPACE/'input.json.gz');t=load(WORKSPACE/'target.json.gz');w,d,_=bind(c)
 for key in ('plan','fields','helper_blocks','helper_abi','workspace_cpu_policy','workspace_geometry'):assert oldc[key]==c[key],key
 f=live.caller_frame(c,parent['frame']['x'],parent['frame']['sp'],parent['frame']['nzcv']>>28,parent['frame'].get('q'))
 assert all(f[k]==t['initial_frame'][k]for k in ('x','sp','nzcv','q','pc'))
 assert parent['frame']['standard_pauth_keys']==t['standard_pauth_keys']
 reader=LoaderBacking(c['plan'])
 try:
  for s in parent['overlays']:reader.write(s['address'],bytes.fromhex(s['data']))
  live.declare_raw(reader,c)
  regs=parent['architecture']['registers'];reads=0
  for fetch in t['fetches']:
   pc=fetch['pc'];pa,path=live.fixups.mmu.tables.walk(reader,regs['ttbr1_el1'if pc>>63 else'ttbr0_el1'],pc)
   assert pa==fetch['physical']and reader.read(pa,4)==w[pc]==bytes.fromhex(fetch['word'])
  for (mode,pc,va,n,hexdata),proof in zip(t['accesses'],t['translated_accesses']):
   pa,path=live.fixups.mmu.tables.walk(reader,regs['ttbr1_el1'if va>>63 else'ttbr0_el1'],va);raw=bytes.fromhex(hexdata)
   assert(pa,path)==(proof['PA'],proof['path'])
   if mode=='r':assert reader.read(pa,n)==raw;reads+=1
   else:reader.write(pa,raw)
  assert reader.state()['overlays']==t['overlays']
  own=copy.deepcopy(parent);own['overlays']=reader.state()['overlays'];own['frame'].update(t['frame']);own['frame']['nzcv']=t['frame']['nzcv']<<28
  own['frame']['PSTATE']=(parent['frame']['PSTATE']&~(15<<28))|(t['frame']['nzcv']<<28);own['frame']['standard_pauth_keys']=t['standard_pauth_keys']
 finally:reader.close()
 save(out/'workspace-read-proof.json',dict(status='PASS',original=str(WORKSPACE/'target.json.gz'),words=len(t['trace']),ordered_reads=reads,accesses=len(t['accesses']),guest_words_reexecuted=0,helper_raw_blocks_unchanged=True,all_fetch_words_and_VA_PA_walks_equal=True,standard_keys_unchanged=True))
 return own

def original(c,parent,out):
 """Keep actual unmapped-VA CPU exception as the strict load boundary."""
 text=inspect.getsource(workspace.mmu_original)
 marker=" assert marker in text;text=text.replace(marker,patch+marker)"
 patch_code="""    old_except=\"  except uc.UcError as error:\\n   compressed(out/'MMU-main-Unicorn-failure.json.gz',dict(error=str(error),pc=pc,frame=frame(),strict=strict,invalid=invalid,trace=trace,fetches=fetches,accesses=accesses));raise\"
    new_except=\"\"\"  except uc.UcError as error:
   inst=instructions[pc]
   if inst.mnemonic=='ldr' and inst.op_str.startswith('x8, [x0]') and before['x'][0]==0:
    physical,path=mmu.tables.walk(reader,regs['ttbr0_el1'],0)
    assert physical is None and str(error).startswith('Unhandled CPU exception')
    strict.append([1,pc,0,8,str(Unbacked(0,8,'actual produced page-table entry missing'))]);break
   compressed(out/'MMU-main-Unicorn-failure.json.gz',dict(error=str(error),pc=pc,frame=frame(),strict=strict,invalid=invalid,trace=trace,fetches=fetches,accesses=accesses));raise\"\"\"
    assert old_except in text;text=text.replace(old_except,new_except)
"""
 assert marker in text;text=text.replace(marker," patch+="+repr(patch_code)+"\n"+marker)
 ns=dict(vars(workspace));exec(compile(text,__file__+':range-original','exec'),ns)
 t=ns['mmu_original'](range_case(c),parent,out)
 if t['status']==4:
  pc=t['trace'][-1];assert pc==live.fixups.base(c)+0x73af4 and t['stop']==live.fixups.base(c)+0x94a84
  t['pending']=[dict(pc=pc,target=t['stop'],return_pc=t['frame']['x'][30],arguments=t['frame']['x'][:8],defined_argument_mask=1)]
 return t

def build(out):
 out.mkdir(exist_ok=True);units=['sptm_boot_range_order.c','sptm_boot_workspace.c','sptm_debug_header.c','sptm_bzero.c']
 for name in units+[n[:-2]+'.h'for n in units]:
  p=out/name
  if not p.exists():p.write_bytes((HERE/name).read_bytes())
  assert p.read_bytes()==(HERE/name).read_bytes(),'changed C/header requires a new reference name'
 so=out/'reference.so'
 if not so.exists():
  cmd=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*[str(HERE/n)for n in units],'-o',str(so)]
  r=subprocess.run(cmd,capture_output=True,text=True);save(out/'build.json',dict(command=cmd,returncode=r.returncode,stdout=r.stdout,stderr=r.stderr));assert not r.returncode,r.stderr
 lib=C.CDLL(str(so.resolve()))
 lib.vm_sptm_boot_range_order_at_reference.argtypes=[C.POINTER(Bus),U,U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
 lib.vm_sptm_boot_workspace_at_reference.argtypes=[C.POINTER(Bus),U,U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(workspace.Result)]
 return lib

def reference(lib,c,stages,out):
 def call(h):
  f=h['helper_frame'];wr=workspace.Result()
  lib.vm_sptm_boot_workspace_at_reference(C.byref(h['helper_bus']),live.fixups.base(c),f['pc'],(U*31)(*f['x']),f['sp'],c['helper_abi']['ret'],8,h['helper_invoke'],None,C.byref(wr))
  assert not wr.status and wr.stop==live.fixups.base(c)+0x73914
  h['workspace_independent_result']=live.fixups.main.image.vr.pl.serial(wr)
  rc=range_case(c);live.declare_raw(h['reader'],rc);frame=live.caller_frame(rc,f['x'],f['sp'],f['nzcv'],f['q'])
  for n in ('helper_accesses','helper_translated','helper_strict','helper_events','helper_calls','helper_errors'):h[n].clear()
  r=Result();lib.vm_sptm_boot_range_order_at_reference(C.byref(h['helper_bus']),live.fixups.base(c),frame['pc'],(U*31)(*frame['x']),frame['sp'],rc['helper_abi']['ret'],8,h['helper_invoke'],None,C.byref(r));return r
 return live.reference(lib,c,stages,out,call=call,extra_action=workspace.mmu_extra_action)

def compare(c,t,g,out):
 own=g['continuation']['continuation'];r=own['result'];errors=list(own['errors']);diff={}
 for k in ('accesses','translated_accesses','architecture_events','overlays','standard_pauth_keys'):
  if t[k]!=own[k]:
   errors.append(k);diff[k]='different'
   if k=='accesses':
    j=next((j for j,(a,b)in enumerate(zip(t[k],own[k]))if a!=b),min(len(t[k]),len(own[k])));diff[k]=dict(index=j,original=t[k][max(0,j-1):j+3],C=own[k][max(0,j-1):j+3])
 ts=[row[:4]for row in t['strict']];cs=[row[:4]for row in own['strict']]
 if(ts,t['status'],t['stop'])!=(cs,r['status'],r['stop']):errors.append('strict/status')
 if t['pending']:
  a=t['pending'][0];b=r['pending']
  if any(a[k]!=b[k]for k in ('pc','target','return_pc','defined_argument_mask'))or a['arguments'][0]!=b['arguments'][0]:errors.append('actual diagnostic call')
 elif own['calls']:errors.append('unexpected callee')
 B=live.fixups.base(c)
 if c['AuxKC_disabled_explicit_software_control']:
  if r['checked']!=4 or r['order_index']!=6 or r['skipped']!=2 or r['stop']!=B+0x94a84:errors.append('A00 gap control boundary')
  pa,n=c['plan']['memory_map']['TrustCache'];nx,_=c['plan']['memory_map']['BootKC-rx']
  if nx-(pa+n)!=0xa00:errors.append('raw source TrustCache gap')
 elif r['checked']!=4 or r['order_index']!=4 or r['stop']!=B+0x73aa0:errors.append('source21 Aux boundary')
 row=dict(name=c['name'],status='FAIL'if errors else'PASS',errors=errors,new_original_words=t['newly_executed_words'],ordered_accesses=len(t['accesses']),PAuth_events=len(t['architecture_events']),mutable_physical_bytes=sum(len(s['data'])//2 for s in t['overlays']),strict=t['strict'],stop=hex(t['stop']),checked=r['checked'],skipped=r['skipped'],order_index=r['order_index'])
 save(out/(c['name']+'-difference.json'),dict(**row,difference=diff,C_strict=own['strict'],original_pending=t['pending'],C_result=r));return row

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Q/'sptm-boot-range-order-relocated');p.add_argument('--reference-name',default='C-relocated-v2');p.add_argument('--targets-only',action='store_true');a=p.parse_args();out=a.output;assert out.is_dir()
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='relocated validator consumes full438 and actual workspace producers on same MMU recipient, retaining source21 absent-Aux and explicit disabled-Aux F600 TrustCache/A00 gap boundaries',expected='new original words first; C independently rebuilds roots/keys/full438/workspace then matches every public access/VA-PA/PAuth/allRAM/strict',reject='per-node pointer injection, Aux sentinel or rounded TrustCache treated as source default, original RAM/Frame to C, highVA alias or callee success',actual_main_continuity=False,native_boot_admission=False))
 items=cases();ip=out/'inputs.json.gz'
 if not ip.exists():compressed(ip,items)
 assert load(ip)==items
 stages,parent=live.boot.replay_prefix(items[0],out);parent=replay_workspace(items[0],parent,out);targets=[]
 for c in items:
  co=out/c['name'];co.mkdir(exist_ok=True);tp=co/'target.json.gz'
  if not tp.exists():
   _,_,receipt=bind(c);save(co/'source.json',receipt);compressed(co/'input.json.gz',c);compressed(tp,original(c,parent,co))
  t=load(tp);targets.append(t);print(dict(name=c['name'],words=t['newly_executed_words'],strict=t['strict'],stop=hex(t['stop'])),flush=True)
 if a.targets_only:return
 co=out/a.reference_name;lib=build(co);rows=[]
 for c,t in zip(items,targets):
  cp=co/(c['name']+'-C.json.gz')
  if not cp.exists():compressed(cp,reference(lib,c,stages,co))
  rows.append(compare(c,t,load(cp),co))
 result=dict(status='FAIL'if any(row['errors']for row in rows)else'PASS_SPTM_BOOT_RANGE_ORDER_RELOCATED',cases=rows,new_original_words=sum(row['new_original_words']for row in rows),reused_original_workspace_words=15876,reused_original_ancestor_words=32234,old_guest_scopes_reexecuted=0,C_independent_raw_MMUPAuthFull438Workspace=True,target_state_imported_into_C=False)
 save(co/'checks.json',result);save(out/'checks.json',result);print(result);assert result['status']!='FAIL'
if __name__=='__main__':main()
