"""Actual post-CTRR caller ->88770 phase check; independently reuse layout C."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess
from pathlib import Path
import sptm_boot_post_ctrr_check as post
import sptm_boot_layout_reuse_check as layout
from vnode_reference_check import U,Bus,Read,Write,Action,Invoke,load,save,compressed,memory

HERE=Path(__file__).resolve().parent;B=post.B;ENTRY=B+0x88770;DIAGNOSTIC=B+0x89ad0
NAME='software-main-caller-to-layout'

def bind(k=None):
 w,d,p=post.bind(k);lw,ld,l=layout.bind(k)
 for pc,raw in lw.items():
  if pc in w:assert w[pc]==raw and d[pc]==ld[pc]
  w[pc]=raw;d[pc]=ld[pc]
 # Preserve the real diagnostic dispatch, without executing a panic handler.
 for pc in(B+0x94a44,B+0x94a84):w.pop(pc,None);d.pop(pc,None)
 return w,d,dict(post=p,layout=l,words=[[pc,raw.hex(),*d[pc]]for pc,raw in sorted(w.items())],
  scope='same-recipient original caller continuation; existing C layout data semantics')

def prepare(parent):
 c=copy.deepcopy(load(parent/(NAME+'-input.json.gz')))
 c.update(layout_from_main=True,old_LAB_state_imported=False,
  layout_dispatch='actual previous74F8C BL, original own Frame; C own post-result arguments',
  C_scope='PC-aware CTRR/post, existing boot_layout_prefix data semantics to first diagnostic block',
  root_MMU_domain_joined=False)
 cells=memory(c['blocks'])
 assert all(B+off not in cells for off in(0x59250,0x59218,0x5bb30)), 'unexpected completed workspace/root'
 return c

def continuation(c,previous,entry,stop):
 f=previous['frame'];q=copy.deepcopy(c)
 q.update(entry=entry,stop_pc=stop,registers=list(f['x']),sp=f['sp'],initial_q=f['q'],initial_nzcv=f['nzcv']<<28,
  blocks=previous['blocks'],original_bank_checkpoint=previous['architecture_bank'],original_only_checkpoint=True)
 return q

def original(c,w,d,source,out,parent):
 old=load(parent/(NAME+'-input.json.gz'));t=load(parent/(NAME+'-target.json.gz'))
 pp=out/'prefix-proven-target.json.gz'
 if not pp.exists():compressed(pp,post.ctrr.arm.runtime.inventory.read_proof(c,t,old,w,load(parent/'source.json'),out/'prefix-read-proof.json'))
 prefix=load(pp);assert prefix['status']==4 and prefix['stop']==ENTRY and prefix['pending'][-1]['pc']==B+0x74f8c
 stages=[];previous=prefix
 for label,entry,boundary in [('entry-check',ENTRY,DIAGNOSTIC),('diagnostic',DIAGNOSTIC,layout.BOUNDARY)]:
  q=continuation(c,previous,entry,boundary);ip=out/(label+'-input.json.gz');tp=out/(label+'-target.json.gz')
  if not ip.exists():compressed(ip,q)
  assert load(ip)==q
  if not tp.exists():compressed(tp,post.original(q,w,d))
  target=load(tp);stages.append(dict(stage=label,target=target));previous=target
  if label=='entry-check':assert target['status']==0 and target['stop']==DIAGNOSTIC
 last=stages[-1]['target'];assert last['status']==4 and last['stop']==B+0x94a44
 combined=copy.deepcopy(last)
 for key in('accesses','trace','architecture_events'):
  combined[key]=prefix[key]+sum([s['target'][key]for s in stages],[])
 combined['pending']=prefix['pending'][:-1]+sum([s['target']['pending']for s in stages],[])
 combined.update(initial_frame=prefix['initial_frame'],instructions=prefix['instructions']+sum(s['target']['instructions']for s in stages),
  reused_prefix_instructions=prefix['instructions'],new_suffix_instructions=sum(s['target']['instructions']for s in stages),resolved_dispatch=prefix['pending'][-1])
 tp=out/'target.json.gz'
 if not tp.exists():compressed(tp,combined)
 assert load(tp)==combined
 return prefix,stages,combined

def build(out):
 out.mkdir(exist_ok=True);units=[HERE/n for n in('sptm_boot_post_ctrr.c','sptm_boot_ctrr.c','sptm_boot_descriptor.c','sptm_debug_header.c')]
 units +=[HERE.parent/'sptm_startup_memory'/n for n in('boot_layout.c','allocator.c')]
 for p in units+[p.with_suffix('.h')for p in units]:
  dest=out/p.name
  if not dest.exists():dest.write_bytes(p.read_bytes())
  assert dest.read_bytes()==p.read_bytes(),'source changed: choose new reference name'
 so=out/'reference.so'
 if not so.exists():
  r=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*map(str,units),'-o',str(so)],capture_output=True,text=True)
  (out/'build.log').write_text(r.stdout+r.stderr);assert not r.returncode,r.stderr
 lib=C.CDLL(str(so.resolve()))
 for name,result in[('vm_sptm_boot_post_ctrr_reference',post.Result),('vm_sptm_boot_ctrr_reference',post.ctrr.Result)]:
  getattr(lib,name).argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(result)]
 lib.sptm_boot_layout_prefix.argtypes=[C.POINTER(layout.Services),U,U,U,U,U,C.POINTER(layout.Result)]
 return lib

def reference(lib,c,w,d):
 cells=memory(c['blocks']);accesses=[];strict=[];calls=[];results=[];bulk=[]
 domain=post.ctrr.Domain(c,w,d)
 @Read
 def read(_,pc,a,n,out):
  if any(a+j not in cells for j in range(n)):strict.append([1,pc,a,n]);return 0
  data=bytes(cells[a+j]for j in range(n));out[0]=int.from_bytes(data,'little');accesses.append(['r',pc,a,n,data.hex()]);return 1
 @Write
 def write(_,pc,a,n,v):
  if any(a+j not in cells for j in range(n)):strict.append([2,pc,a,n]);return 0
  data=(v&((1<<(8*n))-1)).to_bytes(n,'little');cells.update(enumerate(data,a));accesses.append(['w',pc,a,n,data.hex()]);return 1
 @Action
 def action(_,kind,pc,operand,out):
  known,v,event=domain.call(kind,pc,operand);out[0]=v
  if not known:strict.append([3,pc,event['word'],0])
  return int(known)
 @Invoke
 def invoke(_,p,out):
  calls.append(post.ctrr.arm.io.vr.pl.serial(p.contents));out.contents.status=4;out.contents.stop=p.contents.target;out.contents.missing=p.contents.target;return 0
 bus=Bus(None,read,read,write,action)
 a=post.ctrr.abi(c);r=post.ctrr.Result()
 lib.vm_sptm_boot_ctrr_reference(C.byref(bus),a['entry'],(U*31)(*a['registers']),a['sp'],a['registers'][30],7,invoke,None,C.byref(r))
 results.append(dict(stage='CTRR',result=post.ctrr.arm.io.vr.pl.serial(r)));assert not r.status
 a=post.abi(c);p=post.Result()
 lib.vm_sptm_boot_post_ctrr_reference(C.byref(bus),a['entry'],(U*31)(*a['registers']),a['sp'],a['registers'][30],7,invoke,None,C.byref(p))
 results.append(dict(stage='post-CTRR',result=post.ctrr.arm.io.vr.pl.serial(p)))
 assert p.status==4 and p.pending.target==ENTRY and p.pending.defined_argument_mask==15 and not strict
 # Directly reuse the existing data API over these SAME independently mutated
 # cells. Its address-only callbacks deliberately make no invented PC claim.
 @layout.Read
 def bulk_read(_,a,out,n):
  if any(a+j not in cells for j in range(n)):strict.append(dict(kind='read',address=a,bytes=n));return -1
  raw=bytes(cells[a+j]for j in range(n));C.memmove(out,raw,n);bulk.append(['r',a,n,raw.hex()]);return 0
 @layout.Write
 def bulk_write(_,a,src,n):
  if any(a+j not in cells for j in range(n)):strict.append(dict(kind='write',address=a,bytes=n));return -1
  raw=C.string_at(src,n);cells.update(enumerate(raw,a));bulk.append(['w',a,n,raw.hex()]);return 0
 @layout.Service
 def service(_,pc,a0,a1,out):calls.append(dict(target=pc,arguments=[a0,a1]));return 1
 services=layout.Services(None,bulk_read,bulk_write,service);r=layout.Result()
 status=lib.sptm_boot_layout_prefix(C.byref(services),B,*list(p.layout_arguments),C.byref(r))
 bank=domain.state();domain.close()
 return dict(status=status,stop=r.stop_pc,physical=r.physical,strict=strict,layout_arguments=list(p.layout_arguments),
  results=results,accesses=accesses,bulk_accesses=bulk,calls=calls,architecture_events=domain.events,architecture_bank=bank,
  same_recipient_cells=True,target_outputs_used_as_C_inputs=False,successful_callee_services=0,
  blocks=[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in c['blocks']])

def compare(c,prefix,stages,t,g,out):
 private=lambda a:any(lo<=a<hi for lo,hi in c['private_ranges'])
 def public(rows):return[[m,pc,a+j,min(8,n-j),raw[j*2:(j+min(8,n-j))*2]]for m,pc,a,n,raw in rows if not private(a)for j in range(0,n,8)]
 errors=[];entry=stages[0]['target'];diag=stages[1]['target']
 if public(prefix['accesses'])!=public(g['accesses']):errors.append('PC-aware prefix ordered public access')
 data_access=[[m,a,n,raw]for m,pc,a,n,raw in entry['accesses']if not private(a)]
 if data_access!=g['bulk_accesses']:errors.append('layout ordered address/data access')
 if g['status']!=1 or g['stop']!=entry['stop'] or g['strict']:errors.append('layout semantic diagnostic boundary')
 tm,gm=memory(t['blocks']),memory(g['blocks']);differences=[hex(a)for a in tm if not private(a)and tm[a]!=gm[a]]
 if differences:errors.append('applicable RAM')
 if g['layout_arguments']!=t['resolved_dispatch']['arguments'][:4]:errors.append('own produced dispatch arguments')
 if g['architecture_events']!=t['architecture_events']or g['architecture_bank']!=t['architecture_bank']:errors.append('architecture bank/events')
 if len(g['calls'])!=1 or g['calls'][0]['target']!=ENTRY:errors.append('resolved dispatch/no successful service')
 integer=lambda a,n:int.from_bytes(bytes(gm[a+j]for j in range(n)),'little')
 phase=integer(post.FLAGS,8);count=integer(post.COUNT,4)
 if phase!=13 or count!=2 or data_access!=[['r',post.FLAGS,8,'0d00000000000000']]:errors.append('actual phase13/count2')
 assert diag['pending'][-1]['pc']==B+0x89ae8
 escaped=diag['frame']['sp'];diagnostic_stack=bytes(tm[escaped+j]for j in range(16)).hex()
 if diagnostic_stack!=(B+0xcbd7).to_bytes(8,'little').hex()+(3).to_bytes(8,'little').hex():errors.append('actual diagnostic pair')
 result=dict(status='FAIL'if errors else'PASS_SPTM_BOOT_LAYOUT_FROM_MAIN',errors=errors,
  new_original_words=t['new_suffix_instructions'],reused_original_words=t['reused_prefix_instructions'],
  entry_check_words=entry['instructions'],diagnostic_words=diag['instructions'],original_final_stop=hex(t['stop']),original_pending=t['pending'][-1],
  layout_C_stop=hex(g['stop']),layout_C_status=g['status'],phase=phase,descriptor_count=count,layout_arguments=g['layout_arguments'],
  new_public_accesses=len(public(entry['accesses']+diag['accesses'])),prefix_public_accesses=len(public(prefix['accesses'])),applicable_RAM_bytes=sum(not private(a)for a in tm),
  differences=differences[:32],layout_accesses=data_access,diagnostic_escaped_stack=dict(address=escaped,bytes=16,data=diagnostic_stack,original_only=True),
  same_recipient_cells=True,old_passed_scopes_reexecuted=0,old_LAB_state_imported=False,successful_callee_services=0,
  ordered_PC_and_full_CPU_equivalence_for_layout_data_C=False,diagnostic_words_retained_as_original_only=True,
  root_MMU_domain_joined=False,first_missing_producer='72924 DT root initialization publishes phase bit1 at729A4; current raw software phase5 omits bit1',
  later_workspace_writers={'start_plus_4000':hex(B+0x738cc),'end':hex(B+0x738d8)},workspace_or_root_inputs_added=False)
 save(out/'checks.json',result);assert not errors,errors;return result

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--parent',type=Path,default=Path('../../sptm-boot-post-ctrr'));p.add_argument('--firmware',type=Path,default=Path('../recovered-artifacts/firmware'));p.add_argument('--output',type=Path,default=Path('../../sptm-boot-layout-from-main'));p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C');a=p.parse_args()
 out=a.output;out.mkdir(exist_ok=True)
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='actual phase13/two-descriptor main caller dispatches88770 and fails its real low-phase-bits assertion before workspace reads',expected='reuse all saved parent CPU/words/ordered reads, execute only new88770 to89AD0 and actual diagnostic94A44 pending; C independently reproduces CTRR/post and invokes existing layout data algorithm on same raw backing',reject='changed old read/CPU/word, missing phase silently supplied, target RAM/Frame in C, old workspace/page inventory copied, applicable RAM/address-data/architecture mismatch',old_passed_scopes_reexecuted=0,new_results_physical_volume='G via parent-provided Q junction'))
 w,d,source=bind(a.firmware)
 if not(out/'source.json').exists():save(out/'source.json',source)
 c=prepare(a.parent);ip=out/'input.json.gz'
 if not ip.exists():compressed(ip,c)
 assert load(ip)==c
 prefix,stages,t=original(c,w,d,source,out,a.parent)
 if a.targets_only:print(dict(new_words=t['new_suffix_instructions'],reused_words=t['reused_prefix_instructions'],stop=hex(t['stop'])));return
 co=out/a.reference_name;lib=build(co);cp=co/'C-result.json.gz'
 if not cp.exists():compressed(cp,reference(lib,c,w,d))
 result=compare(c,prefix,stages,t,load(cp),co)
 if result['status']!='FAIL':save(out/'checks.json',result)
 print(result)
if __name__=='__main__':main()
