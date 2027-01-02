"""Relocated post-CTRR BootArgs/descriptors/phase to the real88770 dispatch."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,struct,subprocess
from pathlib import Path
import sptm_boot_image_descriptors_relocated_check as image
import sptm_boot_post_ctrr_check as old
from vnode_reference_check import U,Bus,Invoke,load,save,compressed
live=image.mm;fixups=live.fixups;Q=live.Q;HERE=live.HERE;Result=old.Result
RANGES=[[0x74efc,0x74f90],[0x883d4,0x884c8],[0x72858,0x72924],
 [0x726a0,0x727c4],[0x6dc94,0x6dc9c],[0x6be10,0x6bef8],
 [0x75198,0x751a0],[0x74b00,0x74b1c]]

def bind(c):
 w,d,receipt=live.bind(c);B=fixups.base(c)
 for off in(0x88770,0x94a84,0x94a44):w.pop(B+off,None);d.pop(B+off,None)
 receipt['actual_pending_layout']=B+0x88770;receipt['scope']='fresh raw74EFC function ABI, same own actualMMU/full438 backing and genuine descriptor/DT PAuth'
 return w,d,receipt

def fixture(*,phase=5):
 c=image.fixture(count=0,phase=phase,name='post-ctrr-to-layout'if phase==5 else'post-ctrr-phase-bit3-diagnostic');B=fixups.base(c)
 phys=c['fields']['phys_base'];size=c['fields']['mem_size'];first=phys+0x100000
 c['helper_abi'].update(entry=B+0x74efc,ret=B+0x74f90)
 c['helper_abi']['x']['21']=B+0x58260;c['helper_abi']['x']['28']=B+0xa53f8
 c['helper_ranges']=RANGES
 c['helper_blocks'].extend([
  dict(address=fixups.pa(c,0x58260),data=struct.pack('<QQQQ',c['fields']['virt_base'],phys,size,first).hex(),role='explicit raw copied BootArgs virt/phys/memSize/top fields; original copy is not claimed'),
  dict(address=fixups.pa(c,0xa51a8),data=(b'\xa5'*8).hex(),role='raw firstAvail publication storage')])
 c.update(post_fields=dict(virt_base=c['fields']['virt_base'],phys_base=phys,mem_size=size,top_of_kernel_data=first),
  software_ABI='raw74EFC internal main-block function ABI after own actualMMU/full438; raw copied four BootArgs fields, source21 query node, phase/count/caller/stack/output storage',
  actual_CTRR_caller_continuity=False,native_boot_admission=False)
 return c

def original(c,parent,out):
 text=inspect.getsource(image.original);ns=dict(vars(image));ns['bind']=bind;exec(compile(text,__file__+':actual-post','exec'),ns)
 return ns['original'](c,parent,out)

def build(out):
 out.mkdir(parents=True,exist_ok=True);units=['sptm_boot_post_ctrr.c','sptm_boot_descriptor.c','sptm_debug_header.c']
 for name in units+[n[:-2]+'.h'for n in units]:
  p=out/name
  if not p.exists():p.write_bytes((HERE/name).read_bytes())
  assert p.read_bytes()==(HERE/name).read_bytes(),'changed C/header requires new reference name'
 so=out/'reference.so'
 if not so.exists():
  cmd=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*[str(HERE/n)for n in units],'-o',str(so)]
  r=subprocess.run(cmd,capture_output=True,text=True);save(out/'build.json',dict(command=cmd,returncode=r.returncode,stdout=r.stdout,stderr=r.stderr));assert not r.returncode,r.stderr
 lib=C.CDLL(str(so.resolve()));lib.vm_sptm_boot_post_ctrr_at_reference.argtypes=[C.POINTER(Bus),U,U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
 return lib

def reference(lib,c,stages,out):
 def call(h):
  f=h['helper_frame'];r=Result()
  lib.vm_sptm_boot_post_ctrr_at_reference(C.byref(h['helper_bus']),fixups.base(c),f['pc'],(U*31)(*f['x']),f['sp'],c['helper_abi']['ret'],8,h['helper_invoke'],None,C.byref(r));return r
 return live.reference(lib,c,stages,out,call=call,bind_fn=bind)

def compare(c,t,g,out):
 own=g['continuation']['continuation'];r=own['result'];errors=list(own['errors']);diff={};B=fixups.base(c)
 for key in ('accesses','translated_accesses','architecture_events','overlays','standard_pauth_keys'):
  if t[key]!=own[key]:
   errors.append(key)
   if key=='overlays':diff[key]='all mutable physical RAM differs'
   elif isinstance(t[key],list):
    j=next((j for j,(a,b)in enumerate(zip(t[key],own[key]))if a!=b),min(len(t[key]),len(own[key])));diff[key]=dict(index=j,original=t[key][max(0,j-2):j+5],C=own[key][max(0,j-2):j+5],counts=[len(t[key]),len(own[key])])
   else:diff[key]=[t[key],own[key]]
 if(t['status'],t['stop'],t['strict'])!=(r['status'],r['stop'],own['strict']):errors.append('strict/boundary')
 if len(t['pending'])!=len(own['calls']):errors.append('pending count')
 for a,b in zip(t['pending'],own['calls']):
  if any(a[k]!=b[k]for k in ('pc','target','return_pc'))or any(a['arguments'][j]!=b['arguments'][j]for j in range(8)if b['defined_argument_mask']>>j&1):errors.append('actual pending ABI')
 if(r['descriptor_calls'],r['descriptors_completed'],r['count'],r['queries'])!=(2,2,2,1):errors.append('two actual descriptors/query')
 f=c['post_fields'];expected=[f['virt_base'],f['phys_base'],f['top_of_kernel_data'],f['mem_size']]
 if c['input_phase']==5:
  if t['stop']!=B+0x88770 or r['layout_arguments']!=expected or r['pending']['defined_argument_mask']!=15:errors.append('actual layout call')
 else:
  if t['stop']!=B+0x94a84 or r['pending']['pc']!=B+0x74b18 or r['pending']['defined_argument_mask']!=1:errors.append('actual bit3 diagnostic')
 if r['old_phase']!=c['input_phase']:errors.append('old phase')
 # Independently read C output fields for inventory/committed atomic products.
 reader=live.LoaderBacking(c['plan'])
 try:
  for span in own['overlays']:reader.write(span['address'],bytes.fromhex(span['data']))
  phase=int.from_bytes(reader.read(fixups.pa(c,0xa53f8),8),'little');rows=[]
  for i in range(2):
   raw=reader.read(fixups.pa(c,0xa5418)+i*40,40);rows.append(dict(name=int.from_bytes(raw[:8],'little'),kind=raw[8],physical=int.from_bytes(raw[16:24],'little'),pages=int.from_bytes(raw[32:36],'little'),flags=raw[36]))
  if phase!=c['input_phase']|8:errors.append('retired phase OR8')
 finally:reader.close()
 if [row['kind']for row in rows]!=[0,11]or any(row['flags']for row in rows):errors.append('AVAILABLE/PHYS_SLIDE rows')
 row=dict(name=c['name'],status='FAIL'if errors else'PASS',errors=errors,new_original_words=t['newly_executed_words'],ordered_accesses=len(t['accesses']),actual_PAuth_events=len(t['architecture_events']),all_mutable_physical_bytes=sum(len(s['data'])//2 for s in t['overlays']),stop=hex(t['stop']),strict=t['strict'],phase=phase,inventory=rows,layout_arguments=r['layout_arguments'],pending=r['pending'],actual_CTRR_caller_continuity=False,native_boot_admission=False)
 save(out/(c['name']+'-difference.json'),dict(**row,difference=diff,C_result=r,original_frame=t['frame']));return row

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Q/'sptm-boot-post-ctrr-relocated');p.add_argument('--reference-name',default='C-relocated-v1');p.add_argument('--targets-only',action='store_true');a=p.parse_args();out=a.output;assert out.is_dir()
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='relocated74EFC raw caller consumes copied BootArgs fields, executes real883D4 twice with activePAuth, requiredTXM-ro and LDSETL OR8, then leaves actual88770 or bit3 diagnostic pending',expected='original target first; C independently produces ownMMU/full438 and matches every signedLR/private stack/RAM/orderedVA-PA/PAuth/strict/pending field',reject='successful layout service, foreign CTRR/RAM import, guessed native BootArgs, hidden private stack differences, descriptor/query algorithm substituted',actual_CTRR_caller_continuity=False,native_boot_admission=False))
 items=[fixture(),fixture(phase=13)];ip=out/'inputs.json.gz'
 if not ip.exists():compressed(ip,items)
 assert load(ip)==items
 stages,parent=live.boot.replay_prefix(items[0],out);targets=[]
 for c in items:
  co=out/c['name'];co.mkdir(exist_ok=True);tp=co/'target.json.gz'
  if not tp.exists():
   _,_,receipt=bind(c);save(co/'source.json',receipt);compressed(co/'input.json.gz',c);compressed(tp,original(c,parent,co))
  t=load(tp);targets.append(t);print(dict(name=c['name'],words=t['newly_executed_words'],stop=hex(t['stop']),strict=t['strict']),flush=True)
 if a.targets_only:return
 co=out/a.reference_name;lib=build(co);checks=[]
 for c,t in zip(items,targets):
  cp=co/(c['name']+'-C.json.gz')
  if not cp.exists():compressed(cp,reference(lib,c,stages,co))
  checks.append(compare(c,t,load(cp),co))
 result=dict(status='FAIL'if any(row['errors']for row in checks)else'PASS_SPTM_BOOT_POST_CTRR_RELOCATED',cases=checks,new_original_words=sum(row['new_original_words']for row in checks),old_guest_scopes_reexecuted=0,reused_original_ancestor_words=32234,C_independent_MMUPAuthFull438=True,target_state_imported_into_C=False)
 save(co/'checks.json',result);save(out/'checks.json',result);print(result,flush=True);assert result['status']!='FAIL'
if __name__=='__main__':main()
