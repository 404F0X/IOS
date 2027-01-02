"""Actual89094 BL88618 consuming the source workspace layout recipient."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,subprocess
from pathlib import Path
import sptm_layout_commit_serial_check as serial_commit
import sptm_boot_regions_relocated_check as regions
from vnode_reference_check import U,Call,Bus,Action,Invoke,load,save,compressed
commit=serial_commit.commit;live=commit.live;Q=live.Q;HERE=Path(__file__).resolve().parent
SOURCE=Q/'sptm-layout-commit-serial-isolated';State=commit.State
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in'value stop missing width reads writes actions rows'.split()]+[(n,C.c_uint)for n in('status','returned')]

def context(out,source_dir=SOURCE):
 c=copy.deepcopy(load(source_dir/'input.json.gz'));tp=source_dir/'target-architecture.json.gz'
 if not tp.exists():tp=source_dir/'target.json.gz'
 t=load(tp);B=live.fixups.base(c);assert not t['status']and t['stop']==B+0x89094
 c['layout_abi']['ret']=B+0x89098;c['helper_ranges'] += [[0x88618,0x88750],[0x89094,0x89098]]
 c['region_PAuth_known']=True;c['region_scope']='actual89094 BL88618 from same live source workspace/layout recipient'
 ip=out/'input.json.gz'
 if not ip.exists():compressed(ip,c)
 assert load(ip)==c,'changed raw input requires a fresh result directory'
 _,_,receipt=commit.source_workspace.bind(c);save(out/'source.json',receipt)
 stages,parent=live.boot.replay_prefix(c,out)
 save(out/'parent-checkpoint.json',dict(source=str(tp),reused_original_words=t['instructions'],
  changed_inputs=['bound region words','later stop','explicit real PAuth domain'],raw_memory_changes=0,
  old_passed_guest_words_reexecuted=0,target_state_imported_into_C=False))
 return c,stages,parent,t

def original(c,parent,t,out):
 previous=commit.inspect
 # Supply event preparation only. The active layout runner owns instruction
 # execution, retirement and exception capture for every original word.
 check="""  if op in('pacia','autibsp'):
   word=int.from_bytes(w[pc],'little');kind=21 if op=='pacia'else 22
   assert (op,d[pc][1],word)==(('pacia','x16, x17',0xdac10230)if kind==21 else('autibsp','',0xd50323ff))
   if not c['region_PAuth_known']:strict.append([3,pc,word,0]);break
   register=16 if kind==21 else 30;operand=u.reg_read(rid(register));modifier=u.reg_read(rid(17))if kind==21 else u.reg_read(A.UC_ARM64_REG_SP)
   event=dict(kind=kind,pc=pc,word=word,operand=operand,modifier=modifier,execution='actual original Unicorn PAuth instruction')
  try:u.emu_start(pc,0,count=1)"""
 patch="    text=text.replace('  try:u.emu_start(pc,0,count=1)',"+repr(check)+")\n"
 patch+='    text=text.replace("rid(17 if op==\'pacia1716\'else 30)","rid(16 if op==\'pacia\'else 17 if op==\'pacia1716\'else 30)")\n'
 patch+="    text=text.replace(\"    exec(compile(text,__file__+':relocated-original-helper'\",\"    (out/'runner-regions.py').write_text(text);exec(compile(text,__file__+':relocated-original-helper'\")\n"
 class WithRegions:
  @staticmethod
  def getsource(fn):
   text=inspect.getsource(fn)
   if fn is live.original:
    marker='    ns=dict(vars(fixups));';assert marker in text;text=text.replace(marker,patch+marker)
   return text
 try:
  commit.inspect=WithRegions;target=commit.original(c,parent,t,out)
 finally:commit.inspect=previous
 B=live.fixups.base(c)
 if target['stop']==B+0x6d014:
  f=target['frame'];assert target['trace'][-1]==B+0x886a8
  target['pending']=[dict(pc=B+0x886a8,target=B+0x6d014,return_pc=f['x'][30],arguments=f['x'][:8])]
  save(out/'tail-call-annotation.json',dict(source='actual bound886A8 B6D014, after AUTIBSP; original LR/register Frame',
   pc=B+0x886a8,target=B+0x6d014,return_pc=f['x'][30],executed_callee_words=0))
 return target

def build(out):
 out.mkdir(parents=True,exist_ok=True);names=['sptm_boot_layout_regions.c','sptm_boot_layout_regions.h','sptm_boot_regions.c','sptm_boot_regions.h','sptm_io_sort.c','sptm_io_sort.h']
 for n in names:
  p=out/n
  if not p.exists():p.write_bytes((HERE/n).read_bytes())
  assert p.read_bytes()==(HERE/n).read_bytes(),'changed C requires fresh reference-name'
 so=out/'reference.so'
 if not so.exists():
  cmd=['gcc','-std=c11','-O2','-fno-strict-aliasing','-Wall','-Wextra','-Werror','-shared','-fPIC',*[str(HERE/n)for n in names if n.endswith('.c')],'-o',str(so)]
  p=subprocess.run(cmd,capture_output=True,text=True);save(out/'build.json',dict(command=cmd,returncode=p.returncode,stdout=p.stdout,stderr=p.stderr));assert not p.returncode,p.stderr
 lib=C.CDLL(str(so.resolve()));lib.vm_sptm_boot_layout_regions_state_at_reference.argtypes=[C.POINTER(Bus),U,U,C.POINTER(State),C.c_uint,Invoke,C.c_void_p,C.POINTER(Result),C.POINTER(State)];return lib

def continuation(c,lib,*,continuation=None):
 serial=live.fixups.main.image.vr.pl.serial
 def run(h):
  B=live.fixups.base(c);assert not h['commit_result'].status and h['commit_result'].stop==B+0x89094
  groups=[h[k]for k in('helper_accesses','helper_translated','helper_events','helper_errors','helper_strict','helper_calls')];start=[len(v)for v in groups]
  old=h['helper_bus'];old_action=old.action
  @Action
  def action(opaque,kind,pc,operand,out):
   if kind in(21,22):return int(regions.extra_action(kind,pc,operand,out,h))
   return old_action(opaque,kind,pc,operand,out)
  bus=Bus(old.opaque,old.read,old.physical,old.write,action);r=Result();s=State()
  lib.vm_sptm_boot_layout_regions_state_at_reference(C.byref(bus),B,B+0x89094,C.byref(h['commit_state']),8,h['helper_invoke'],None,C.byref(r),C.byref(s))
  if r.status and len(groups[4])==start[4]:groups[4].append([r.status,r.stop,r.missing,r.width])
  data=dict(scope='layout-regions',result=serial(r),final_state=serial(s),entry_state=serial(h['commit_state']),
   overlays=h['reader'].state()['overlays'],standard_pauth_keys={n:h['domain'].cpu.cpr_read(*enc)for n,enc in live.fixups.mmu.prior.KEY_ENCODINGS.items()})
  for key,group,j in zip(('accesses','translated_accesses','architecture_events','errors','strict','calls'),groups,start):data[key]=group[j:]
  data=copy.deepcopy(data)
  if continuation is not None:data['continuation']=continuation(dict(h,helper_bus=bus,regions_result=r,regions_state=s))
  return data
 return run

def reference(c,stages,out,*,next_step=None):
 lib=build(out/'regions');clib=commit.build(out/'commit');barriers=serial_commit.domain.SerialDomain(c)
 return commit.source_workspace.reference(c,stages,out,continuation=commit.continuation(c,clib,
  barriers=barriers,continuation=continuation(c,lib,continuation=next_step)))
def composed(g):
 prefix=commit.composed(g);last=prefix['continuation'];assert last['scope']=='layout-regions';own=copy.deepcopy(last)
 for key in('accesses','translated_accesses','architecture_events','errors','strict','calls'):own[key]=prefix[key]+last[key]
 return own

def compare(c,t,own,out,*,sorted_rows=False):
 errors=list(own['errors']);diff={};r=own['result'];s=own['final_state'];B=live.fixups.base(c)
 for key in('accesses','translated_accesses','architecture_events','overlays','standard_pauth_keys'):
  if t[key]!=own[key]:
   errors.append(key);a,b=t[key],own[key]
   if isinstance(a,list)and key!='overlays':
    j=next((i for i,(x,y)in enumerate(zip(a,b))if x!=y),min(len(a),len(b)));diff[key]=dict(index=j,original=a[max(0,j-2):j+4],C=b[max(0,j-2):j+4],counts=[len(a),len(b)])
   else:diff[key]='different'
 if(t['status'],t['stop'],[x[:4]for x in t['strict']])!=(r['status'],r['stop'],[x[:4]for x in own['strict']]):errors.append('strict/stop')
 p=r['pending'];expected=t['pending'];mask=p['defined_argument_mask']
 if sorted_rows:
  if expected or p['target']:errors.append('unexpected pending call')
 else:
  if len(expected)!=1 or p['pc']!=expected[0]['pc']or p['target']!=expected[0]['target']or p['return_pc']!=expected[0]['return_pc']:errors.append('pending call')
  elif any(p['arguments'][i]!=expected[0]['arguments'][i]for i in range(8)if mask>>i&1):errors.append('pending arguments')
 f=t['strict_before_frame']if t['status']in(1,2)else t['frame'];wrong=[n for n in range(31)if s['known_mask']>>n&1 and s['x'][n]!=f['x'][n]]
 if wrong:errors.append('known GPR '+str(wrong))
 if s['sp_known']and s['sp']!=f['sp']:errors.append('SP')
 if s['nzcv_known']and s['nzcv']!=f['nzcv']:errors.append('NZCV')
 expected_stop=B+(0x89098 if sorted_rows else 0x6d014)
 if r['stop']!=expected_stop or r['returned']or own['calls']:errors.append('real qsort boundary')
 row=dict(status='FAIL'if errors else('PASS_LAYOUT_REAL_QSORT_RETURN'if sorted_rows else'PASS_LAYOUT_REGIONS_QSORT_BOUNDARY'),errors=errors,
  new_original_words=t['newly_executed_words'],total_original_scope_words=t['instructions'],ordered_accesses=len(t['accesses']),
  mutable_physical_bytes=sum(len(v['data'])//2 for v in t['overlays']),PAuth_events=sum(e['kind']in(16,17,18,19,21,22,23)for e in t['architecture_events']),
  rows=r['rows'],known_mask=hex(s['known_mask']),stop=hex(r['stop']),
  old_passed_guest_words_reexecuted=0,target_state_imported_into_C=False,actual_main_caller_continuity=False,native_boot_admission=False)
 if sorted_rows:row.update({key:r[key]for key in('comparisons','swaps','sort_calls')})
 save(out/'difference.json',dict(errors=errors,difference=diff,wrong_GPRs=wrong,final_state=s,original_frame=f));save(out/'checks.json',row);return row

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Q/'sptm-layout-regions');p.add_argument('--source',type=Path,default=SOURCE);p.add_argument('--reference-name',default='C-v1');p.add_argument('--targets-only',action='store_true');a=p.parse_args();out=a.output;assert out.is_dir(),'G-backed output junction required'
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='actual89094 BL88618 consumes this live layout inventory and authenticates comparator/LR before qsort',expected='original checkpoint resumes only new words; independent raw-lineage C matches fullRAM/VA-PA/PAuth/knownCPU/pending at6D014',reject='semantic sort, state import, raw memory redeclaration, old guest replay or fake qsort return'))
 c,stages,parent,t=context(out,a.source);tp=out/'target.json.gz'
 if not tp.exists():compressed(tp,original(c,parent,t,out))
 t=load(tp);print(dict(words=t['instructions'],new_words=t['newly_executed_words'],stop=hex(t['stop']),strict=t['strict']),flush=True)
 if a.targets_only:return
 co=out/a.reference_name;co.mkdir(exist_ok=True);cp=co/'C.json.gz'
 if not cp.exists():compressed(cp,reference(c,stages,co))
 row=compare(c,t,composed(load(cp)),co);save(out/'checks.json',row);print(row,flush=True);assert not row['errors'],row
if __name__=='__main__':main()
