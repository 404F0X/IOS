"""Own source/layout root metadata -> actual same-CPU TLB dispatcher."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect
from pathlib import Path
import sptm_source_layout_check as source
import sptm_tlb_dispatch_relocated_check as tlb
import sptm_permissions_tlb_cpu_check as cpu
import sptm_tlbi_cpu_domain as domain
from vnode_reference_check import U,Bus,Action,load,save,compressed
live=source.live;Q=source.Q;HERE=source.HERE

def fixture():
 c=source.fixture();c['helper_ranges'] += [[0x86c4c,0x86f88],[0x8c08c,0x8c154]]
 c['tlbi_cpu_domain']=copy.deepcopy(domain.CONTEXT)
 c['root_dispatch_connection']='explicit86C4C ABI; root/descriptor VA derived from own source-layout products, no root metadata declarations'
 return c

def bind(c):return source.bind(c)

def arguments(c,reader):
 B=live.fixups.base(c)
 root=int.from_bytes(reader.read(live.fixups.pa(c,0x5bb30),8),'little')
 # Descriptor0 was actually produced by883D4 and assigned its VA by88770.
 va=int.from_bytes(reader.read(live.fixups.pa(c,0xa5418)+24,8),'little')
 return [root,va,1,1]

def original(c,parent,out):
 assert source.fixture()==load(Q/'sptm-source-layout/input.json.gz')
 t=copy.deepcopy(load(Q/'sptm-source-layout/target.json.gz'));reader=live.LoaderBacking(c['plan'])
 try:
  for b in t['overlays']:reader.write(b['address'],bytes.fromhex(b['data']))
  args=arguments(c,reader)
 finally:reader.close()
 B=live.fixups.base(c);t['frame']['x'][:4]=args;t['frame']['x'][30]=B+0x89094;t['frame']['pc']=B+0x86c4c;t['strict_before_frame']=copy.deepcopy(t['frame'])
 save(out/'dispatcher-abi-original.json',dict(arguments=args,return_pc=B+0x89094,connection=c['root_dispatch_connection'],memory_declarations=0,original_prefix_words=t['instructions'],old_guest_words_executed=0))
 own=copy.deepcopy(c);own['helper_abi']['ret']=B+0x89094
 text=inspect.getsource(cpu.original);ns=dict(vars(cpu),bind=bind)
 exec(compile(text,__file__+':same-root-original','exec'),ns)
 return ns['original'](own,parent,out,resume=t)

def reference(c,stages,out):
 lib=tlb.build(out/'dispatcher');prefix=out/'source-layout';prefix.mkdir(parents=True,exist_ok=True)
 def run(h):
  B=live.fixups.base(c);args=arguments(c,h['reader']);s=tlb.State.from_buffer_copy(h['inventory_state']);s.x[:4]=args;s.x[30]=B+0x89094;s.known_mask|=15|(1<<30)
  old=h['helper_bus'];old_action=old.action
  @Action
  def action(opaque,kind,pc,operand,value):
   if kind==20:
    word=int.from_bytes(h['helper_words'][pc],'little');ok,event=domain.step(h['domain'].cpu,c,B,kind,pc,word,operand);h['helper_events'].append(event)
    if not ok:h['helper_strict'].append([3,pc,word,0])
    return int(ok)
   return old_action(opaque,kind,pc,operand,value)
  bus=Bus(old.opaque,old.read,old.physical,old.write,action);r=tlb.Result();end=tlb.State()
  lib.vm_sptm_tlb_dispatch_state_at_reference(C.byref(bus),B,B+0x86c4c,C.byref(s),B+0x89094,8,h['helper_invoke'],None,C.byref(r),C.byref(end))
  d=source.prior.snapshot(h,r,end,'own-source-root-dispatch');d.update(dispatch_arguments=args,source_producer=h['source_producer']);return d
 return source.reference(c,stages,prefix,continuation=run)

def compare(c,t,g,out):
 own=g['continuation']['continuation']['continuation'];r=own['result'];s=own['final_state'];errors=list(own['errors']);diff={}
 for key in ('accesses','translated_accesses','architecture_events','overlays','standard_pauth_keys'):
  if t[key]!=own[key]:
   errors.append(key);a,b=t[key],own[key]
   if isinstance(a,list)and key!='overlays':
    j=next((j for j,(x,y)in enumerate(zip(a,b))if x!=y),min(len(a),len(b)));diff[key]=dict(index=j,target=a[max(0,j-2):j+4],C=b[max(0,j-2):j+4],counts=[len(a),len(b)])
   else:diff[key]='different'
 if(t['status'],t['stop'],[x[:4]for x in t['strict']])!=(r['status'],r['stop'],[x[:4]for x in own['strict']]):errors.append('strict/stop')
 if t['pending']or own['calls']:errors.append('pending/service')
 f=t['strict_before_frame']if t['status']in(1,2)else t['frame'];wrong=[i for i in range(31)if s['known_mask']>>i&1 and s['x'][i]!=f['x'][i]]
 if wrong:errors.append('known GPR '+str(wrong))
 if s['sp']!=f['sp']or(s['nzcv_known']and s['nzcv']!=f['nzcv']):errors.append('SP/NZCV')
 if f['q']!=t['initial_frame']['q']:errors.append('SIMD')
 if r['status']==0 and not(r['returned']and r['frame_kind']==8 and r['emitted']==1):errors.append('own kind8 root dispatch/return')
 before=65508;row=dict(status='FAIL'if errors else'PASS_SOURCE_ROOT_TLBI',errors=errors,new_original_words=t['instructions']-before,reused_original_words=before,ordered_accesses=len(t['accesses']),mutable_physical_bytes=sum(len(b['data'])//2 for b in t['overlays']),stop=hex(t['stop']),strict=t['strict'],root_PA=hex(own['dispatch_arguments'][0]),descriptor_VA=hex(own['dispatch_arguments'][1]),frame_kind=r['frame_kind'],metadata=hex(r['metadata']),opcode=hex(r['opcode']),operand=hex(r['operand']),TLBI_issued=r['emitted'],dispatcher_returned=r['returned'],known_mask=hex(s['known_mask']),old_guest_scopes_reexecuted=0,target_state_imported_into_C=False,actual_same_main=False,native_hardware_completion=False)
 save(out/'difference.json',dict(errors=errors,differences=diff,wrong_GPRs=wrong));save(out/'checks.json',row);return row

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Q/'sptm-source-root-tlbi');p.add_argument('--reference-name',default='C-v1');p.add_argument('--targets-only',action='store_true');a=p.parse_args();out=a.output;assert out.is_dir(),'G-backed Q directory required'
 c=fixture();ip=out/'input.json.gz'
 if not ip.exists():compressed(ip,c)
 assert load(ip)==c
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='actual source-layout root kind8 row removes prior86C78 missing-root-metadata dependency; same live CPU can select and retire actual VAALE1IS and authenticated dispatcher return',expected='new original suffix; own root/descriptor VA arguments only; all orderedVA-PA/RAM/PAuth/knownCPU match independent raw source/layout C',reject='declared root metadata, changed root or imported target Frame/RAM, hostTLB flush or nativecompletion/main/restrict-outerreturn claim',tlbi_domain=domain.CONTEXT,actual_same_main=False,native_boot_admission=False))
 stages,parent=live.boot.replay_prefix(c,out);_,_,receipt=bind(c);save(out/'source.json',receipt);tp=out/'target.json.gz'
 if not tp.exists():compressed(tp,original(c,parent,out))
 t=load(tp);print(dict(new_words=t['instructions']-65508,stop=hex(t['stop']),strict=t['strict']),flush=True)
 if a.targets_only:return
 co=out/a.reference_name;co.mkdir(exist_ok=True);cp=co/'C.json.gz'
 if not cp.exists():compressed(cp,reference(c,stages,co))
 row=compare(c,t,load(cp),co);save(out/'checks.json',row);print(row,flush=True);assert not row['errors'],row
 for name in (Path(__file__).name,):
  p=co/name
  if not p.exists():p.write_bytes((HERE/name).read_bytes())
  assert p.read_bytes()==(HERE/name).read_bytes(),'changed source needs a new reference-name'
if __name__=='__main__':main()
