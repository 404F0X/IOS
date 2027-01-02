"""Continue the exact main-produced74D38 state through arm-io on its own Bus."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect
from pathlib import Path
import sptm_main_image_descriptors_check as descriptors
import sptm_boot_arm_io_relocated_check as arm
from sptm_loader_backing import LoaderBacking
from vnode_reference_check import U,load,save,compressed

tail=descriptors.tail;fixups=tail.fixups;Q=tail.Q
SOURCE=Q/'sptm-main-image-descriptors'

def fixture():
 c=descriptors.fixture()
 assert c==load(SOURCE/'input.json.gz'),'changed raw inputs need their own original producers'
 c['name']='same-main-arm-io-missing'
 c['helper_ranges']+=[[0x74d38,0x74db0],[0x75130,0x7513c],[0x6bf10,0x6c030],[0x6dca4,0x6dca8]]
 c['arm_io_caller_continuity']='unchanged main workspace/range/image/optional/runtime; no function ABI or query-global overrides'
 return c

def prove_saved(c,parent,t,out,label):
 """Replay original-only saved context, proving the old fetch and data stream.

 The C runner never receives this context. No old guest word executes here.
 """
 for key in ('x','sp','pc','q'):assert parent['frame'][key]==t['initial_frame'][key],(label,key)
 assert parent['frame']['nzcv']>>28==t['initial_frame']['nzcv']
 assert parent['frame']['standard_pauth_keys']==t['standard_pauth_keys']
 words,_,_=tail.bind(c);later,_,_=descriptors.live.bind(c)
 for pc,raw in later.items():
  if pc in words:assert words[pc]==raw
  words[pc]=raw
 reader=LoaderBacking(c['plan']);reads=0
 try:
  for s in parent['overlays']:reader.write(s['address'],bytes.fromhex(s['data']))
  regs=parent['architecture']['registers']
  for f in t['fetches']:
   pc=f['pc'];pa,path=fixups.mmu.tables.walk(reader,regs['ttbr1_el1'if pc>>63 else'ttbr0_el1'],pc)
   assert(pa,path)==(f['physical'],f['path'])
   assert reader.read(pa,4)==words[pc]==bytes.fromhex(f['word'])
  assert len(t['accesses'])==len(t['translated_accesses'])
  for (mode,pc,va,n,data),f in zip(t['accesses'],t['translated_accesses']):
   pa,path=fixups.mmu.tables.walk(reader,regs['ttbr1_el1'if va>>63 else'ttbr0_el1'],va)
   assert(pa,path)==(f['PA'],f['path']);raw=bytes.fromhex(data)
   if mode=='r':assert reader.read(pa,n)==raw,(label,hex(pc),hex(va));reads+=1
   else:reader.write(pa,raw)
  assert reader.state()['overlays']==t['overlays']
  own=copy.deepcopy(parent);own['overlays']=reader.state()['overlays']
 finally:reader.close()
 own=tail.entropy.frame_after(own,t)
 save(out/(label+'-read-proof.json'),dict(status='PASS',original_words=t['instructions'],fetches=len(t['fetches']),ordered_reads=reads,all_initial_CPU_equal=True,all_VA_PA_paths_equal=True,all_RAM_equal=True,guest_words_reexecuted=0))
 return own

def read_parent(c,out):
 full,stages,parent=tail.read_parent(SOURCE/'producer/prefix')
 source=load(SOURCE/'input.json.gz')
 assert load(SOURCE/'producer/prefix/raw-input.json.gz')==source
 expected=copy.deepcopy(c)
 for key in ('name','helper_ranges','arm_io_caller_continuity'):expected.pop(key,None)
 prior=copy.deepcopy(source)
 for key in ('name','helper_ranges'):prior.pop(key,None)
 assert expected==prior,'old parent raw input changed'
 full.update(name=c['name'],helper_ranges=copy.deepcopy(c['helper_ranges']))
 targets=[('tail',SOURCE/'producer/tail-target.json.gz'),('workspace',SOURCE/'workspace-target.json.gz'),('range',SOURCE/'range-target.json.gz'),('descriptors',SOURCE/'target.json.gz')]
 for label,p in targets:
  t=load(p);assert not t['status'];parent=prove_saved(full,parent,t,out,label)
 assert parent['frame']['pc']==fixups.base(c)+0x74d38
 return full,stages,parent

def original(c,parent,out):
 text=inspect.getsource(tail.dtmain.original).replace('boundary=base(c)+0x73698','boundary=base(c)+0x74db0')
 ns=dict(vars(tail.dtmain));ns['bind']=descriptors.live.bind
 exec(compile(text,__file__+':actual-arm-io','exec'),ns)
 checkpoint=out/'571-word-bind-checkpoint.json.gz';resume=None
 if checkpoint.exists():
  resume=load(checkpoint)
  assert resume['instructions']==571 and resume['stop']==fixups.base(c)+0x75130
  # This stop preceded an unbound ordinary word, not a faulting instruction.
  # Its current Frame is the exact next instruction's input.
  resume=copy.deepcopy(resume);resume['strict_before_frame']=resume['frame']
 return ns['original'](c,parent,out,resume=resume)

def reference(c,stages,out):
 lib=arm.build(out/'arm-io');serial=fixups.main.image.vr.pl.serial
 def run(ctx):
  b=fixups.base(c);p=ctx['descriptor_result'];state=ctx['descriptor_state']
  assert not p.status and p.stop==b+0x74d38 and state.sp_known
  consumed=(1<<20)|(1<<29);assert state.known_mask&consumed==consumed
  rows=ctx['workspace_accesses'];paths=ctx['workspace_translated'];events=ctx['workspace_events'];errors=ctx['workspace_errors'];strict=ctx['workspace_strict'];calls=ctx['workspace_calls']
  start=[len(v)for v in (rows,paths,events,errors,strict,calls)]
  r=arm.Result();s=arm.State();bus=ctx['workspace_bus'];invoke=ctx['workspace_callbacks'][-1]
  lib.vm_sptm_boot_arm_io_state_at_reference(C.byref(bus),b,p.stop,state.x,state.sp,b+0x74db0,8,invoke,None,C.byref(r),C.byref(s))
  if r.status and len(strict)==start[4]:strict.append([r.status,r.stop,r.missing,r.width])
  return copy.deepcopy(dict(scope='same-main-arm-io',result=serial(r),state=serial(s),entry_state=serial(state),accesses=rows[start[0]:],translated_accesses=paths[start[1]:],architecture_events=events[start[2]:],errors=errors[start[3]:],strict=strict[start[4]:],calls=calls[start[5]:],overlays=ctx['reader'].state()['overlays'],standard_pauth_keys={n:ctx['domain'].cpu.cpr_read(*enc)for n,enc in fixups.mmu.prior.KEY_ENCODINGS.items()},actual_main_caller_continuity=True,C_imports_target_RAM_or_Frame=False,native_boot_admission=False))
 return descriptors.reference(c,stages,out/'main-lineage',continuation=run)

def find(g):
 while isinstance(g,dict):
  if g.get('scope')=='same-main-arm-io':return g
  g=g.get('continuation')
 raise AssertionError('missing main arm-io continuation')

def compare(c,t,g,out):
 own=find(g);r=own['result'];errors=list(own['errors']);diff={}
 for k in ('accesses','translated_accesses','architecture_events','overlays','standard_pauth_keys'):
  if t[k]!=own[k]:
   errors.append(k)
   if isinstance(t[k],list)and k!='overlays':
    a,z=t[k],own[k];j=next((j for j,(x,y)in enumerate(zip(a,z))if x!=y),min(len(a),len(z)));diff[k]=dict(index=j,original=a[max(0,j-2):j+4],C=z[max(0,j-2):j+4],counts=[len(a),len(z)])
   else:diff[k]='different'
 if([v[:4]for v in t['strict']],t['status'],t['stop'])!=([v[:4]for v in own['strict']],r['status'],r['stop']):errors.append('strict/stop')
 p=t['pending'];q=own['calls']
 if len(p)!=len(q):errors.append('pending count')
 else:
  for a,z in zip(p,q):
   if any(a[k]!=z[k]for k in ('pc','target','return_pc'))or any(z['defined_argument_mask']>>j&1 and a['arguments'][j]!=z['arguments'][j]for j in range(8)):errors.append('pending arguments')
 s=own['entry_state'];f=t['initial_frame'];bad=[j for j in range(31)if s['known_mask']>>j&1 and s['x'][j]!=f['x'][j]]
 if bad or not s['sp_known']or s['sp']!=f['sp']:errors.append('entry defined state '+str(bad))
 if s['nzcv_known']and s['nzcv']!=f['nzcv']:errors.append('entry flags')
 if not t['status']:
  s=own['state'];f=t['frame'];bad=[j for j in range(31)if s['defined_mask']>>j&1 and s['x'][j]!=f['x'][j]]
  if bad or s['sp']!=f['sp']or s['nzcv_known']and s['nzcv']!=f['nzcv']:errors.append('final defined state '+str(bad))
 result=dict(status='FAIL'if errors else'PASS_SAME_MAIN_ARM_IO',errors=errors,new_original_words=t['instructions'],ordered_accesses=len(t['accesses']),PAuth_events=len(t['architecture_events']),all_mutable_physical_bytes=sum(len(s['data'])//2 for s in t['overlays']),stop=hex(t['stop']),pending=p,result=r,actual_main_caller_continuity=True,query_global_overrides=0,raw_register_overrides=0,old_guest_scopes_reexecuted=0,native_boot_admission=False)
 save(out/'difference.json',dict(errors=errors,difference=diff));save(out/'checks.json',result);return result

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Q/'sptm-main-arm-io');p.add_argument('--reference-name',default='C-v1');p.add_argument('--prepare-only',action='store_true');a=p.parse_args();out=a.output;assert out.is_dir()
 c=fixture();ip=out/'input.json.gz'
 if not ip.exists():compressed(ip,c)
 assert load(ip)==c
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='existing actual main20-row descriptor parent continues to its real missing-arm-io path on the same original/C recipient',expected='old original full CPU/fetch/read/VA-PA/RAM proof only; new74D38 scope executes once; C remakes every producer from raw input and matches all accesses/PAuth/RAM/pending',reject='reexecuted old guest, function-ABI registers/query-globals installed, old completed state or targetFrame into C',native_boot_admission=False))
 tp=out/'target.json.gz'
 if not tp.exists():
  full,stages,parent=read_parent(c,out);compressed(tp,original(full,parent,out))
 else:
  # The immutable raw-input equality above keeps this saved original valid.
  # A later C-only run does not repeat the original read-proof reconstruction.
  _,stages,_=tail.read_parent(SOURCE/'producer/prefix')
 t=load(tp);print(dict(new_words=t['instructions'],stop=hex(t['stop']),strict=t['strict']),flush=True)
 if a.prepare_only:return
 co=out/a.reference_name;co.mkdir(exist_ok=True);cp=co/'C.json.gz'
 if not cp.exists():compressed(cp,reference(c,stages,co))
 result=compare(c,t,load(cp),co);save(out/'checks.json',result);print(result,flush=True);assert not result['errors'],result

if __name__=='__main__':main()
