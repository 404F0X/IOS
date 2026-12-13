"""Source-owned outer pmap Frame and first real predecessor,21G93."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,struct,subprocess
from pathlib import Path
import pmap_bootstrap_features_check as features
import pmap_bootstrap_asid_check as asid
import pmap_pte_page_check as pte
from pmap_boot_data_check import B,KC,U,Call,Bus,Read,Write,Action,load,save,compressed,memory,vr
ENTRY=B+0x8141acc;CALLEE=B+0x802b5d0;HERE=Path(__file__).resolve().parent
REGS=[26,25,24,23,22,21,20,19,29,30];KNOWN=sum(1<<j for j in REGS)|1
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in'value stop missing width reads writes actions frame_base saved_lr caller_sp'.split()]+[(n,C.c_uint)for n in'status returned'.split()]

def bind(k):
 w,d,r=vr.source(k,[ENTRY]);w={p:v for p,v in w.items()if ENTRY<=p<B+0x8141b10};d={p:v for p,v in d.items()if p in w}
 r.update(build='21G93',words=[[p,v.hex(),*d[p]]for p,v in sorted(w.items())],actual_caller=dict(pc=hex(B+0x8151294),target=hex(ENTRY),return_pc=hex(B+0x8151298)),next_callee=dict(pc=hex(B+0x8141b0c),target=hex(CALLEE),return_pc=hex(B+0x8141b10)),source='xnu-10063.141.1/osfmk/arm64/sptm/pmap/pmap.c:1586, pmap_lck_grp initialization; exact21G93 words')
 return w,d,r

def prefix(parent,out):
 """Each actor replays only its own producer effects, never target RAM into C."""
 raw=load(parent/'ancestor-asids-2048/raw-input.json.gz');c=copy.deepcopy(raw);p=parent/'ancestor-asids-2048';proof=[]
 for info in load(p/'stages.json'):
  if info['name']=='pmap-initialize':break
  t=load(p/(info['name']+'-target.json.gz'));proof.extend(asid.replay_read_proof(c,t['accesses']))
 t=load(p/'pmap-initialize-target.json.gz');target=copy.deepcopy(c);target.update(entry=ENTRY,registers=t['initial_frame']['x'],sp=t['initial_frame']['sp'],initial_q=t['initial_frame']['q'],initial_nzcv=t['initial_frame']['nzcv']<<28)
 own=copy.deepcopy(raw);ct=load(parent/'C-v1/ancestor-asids-2048-own-raw-C.json.gz');cut=next(j for j,a in enumerate(ct['accesses'])if a[1]==B+0x8141ad4);cp=asid.replay_read_proof(own,ct['accesses'][:cut])
 # Read the accepted own-C producer's stores as register-origin receipts.
 # They are not target Frame bytes, and are not installed as completed RAM.
 writes=[a for a in ct['accesses'][cut:]if a[0]=='w'and B+0x8141ad4<=a[1]<=B+0x8141ae4];assert len(writes)==10
 x=[0]*31
 for reg,a in zip(REGS,writes,strict=True):assert a[3]==8;x[reg]=int.from_bytes(bytes.fromhex(a[4]),'little')
 call=next(s['pending']for s in ct['stage_results']if'dynamic_memory_begin'in s);assert call['pc']==B+0x8151294 and call['target']==ENTRY and call['return_pc']==x[30]
 x[0]=call['arguments'][0];sp=writes[-2][2]+0x10
 own.update(entry=ENTRY,registers=x,sp=sp,initial_q=bytes(512).hex(),initial_nzcv=0,known_mask=KNOWN,nzcv_known=False,q_known=False)
 save(out/'entry-origin.json',dict(target_source=str(p/'pmap-initialize-target.json.gz'),own_source=str(parent/'C-v1/ancestor-asids-2048-own-raw-C.json.gz'),own_raw_source=str(parent/'ancestor-asids-2048/raw-input.json.gz'),original_prior_effects=len(proof),own_prior_effects=len(cp),own_outer_store_receipts=writes,own_caller_call=call,own_caller_sp=hex(sp),known_registers=[j for j in range(31)if KNOWN>>j&1],unknown_registers='unconsumed scratch carriers; no guessed values admitted',target_RAM_or_Frame_imported_into_C=False,old_guest_or_C_reexecuted=0))
 return target,own,t,ct

def compatibility(out,target,own,features_parent):
 # Source observation only: never splice one stack or PAC bank into another.
 fc=next(c for c in load(features_parent/'inputs.json.gz')if c['name']=='software-tested-field-zero');ft=load(features_parent/'software-tested-field-zero-target.json.gz');fm=memory(ft['blocks']);sp=fc['sp'];raw=bytes(fm[sp+0x60+j]for j in range(16));assert raw==b'\xa5'*16
 save(out/'midfunction-compatibility.json',dict(actual_entry_SP=hex(target['sp']),own_entry_SP=hex(own['sp']),actual_outer_frame_base=hex(target['sp']-0x70),existing_features_SP=hex(sp),features_outer_saved_FP_LR=raw.hex(),features_end=hex(ft['stop']),same_stack=False,entry_ancestor_PAuth='profile7, inactive/opaque PAC; saved outer LR is raw8151298',features_PAuth='separate explicit active software profile8; helper keys do not authenticate an absent outer frame',compatible=False,decision='continue the real earliest entry prologue under explicit new software PAuth input; retain missing-PAuth and first actual callee as strict boundaries',native_return_produced=False))

def original(c,w,d):
 s=inspect.getsource(features.data.raw_oracle.original).replace('for _ in range(500):','for _ in range(50):')
 s=s.replace('initial=frame()','initial=frame();before=initial\n    if "pauth"in c:configure(machine,c)').replace('op,args=decoded[pc];','before=frame();op,args=decoded[pc];')
 s=s.replace("elif op=='pacibsp':machine.reg_write(ar.UC_ARM64_REG_PC,pc+4)","""elif op=='pacibsp':
            if 'pauth'not in c:
                events.append(dict(kind=17,pc=pc,word=word,known=False));status=3;missing=word;break
            events.append(pac(machine,c,17,pc,machine.reg_read(GPR[30]),machine.reg_read(ar.UC_ARM64_REG_SP),words))""")
 s=s.replace('initial_frame=initial,frame=frame(),','initial_frame=initial,frame=frame(),strict_before_frame=before,')
 ns=dict(vars(features.data.raw_oracle));ns.update(configure=pte.configure,pac=pte.pac);exec(compile(s,__file__+':new-active-entry','exec'),ns);return ns['original'](c,w,d)

def state(c):
 f=asid.state_abi.State();f.x[:]=c['registers'];f.known_mask=c['known_mask'];f.sp=c['sp'];f.sp_known=1;f.nzcv=c['initial_nzcv']>>28;f.nzcv_known=int(c['nzcv_known']);f.q_known=int(c['q_known']);return f

def reference(lib,c,w):
 cells=memory(c['blocks']);accesses=[];events=[];strict=[];machine=pte.uc.Uc(pte.uc.UC_ARCH_ARM64,pte.uc.UC_MODE_ARM)
 if'pauth'in c:pte.configure(machine,c)
 @Read
 def read(_,pc,a,n,out):
  if any(a+j not in cells for j in range(n)):strict.append([1,pc,a,n]);return 0
  raw=bytes(cells[a+j]for j in range(n));out[0]=int.from_bytes(raw,'little');accesses.append(['r',pc,a,n,raw.hex()]);return 1
 @Write
 def write(_,pc,a,n,v):
  if any(a+j not in cells for j in range(n)):strict.append([2,pc,a,n]);return 0
  raw=(v&((1<<(8*n))-1)).to_bytes(n,'little');cells.update(enumerate(raw,a));accesses.append(['w',pc,a,n,raw.hex()]);return 1
 @Action
 def action(_,kind,pc,operand,out):
  assert kind==17 and pc==ENTRY
  if'pauth'not in c:events.append(dict(kind=17,pc=pc,word=0xd503237f,known=False));return 0
  e=pte.pac(machine,c,kind,pc,operand,out[0],w);events.append(e);out[0]=e['value'];return 1
 bus=Bus(None,read,read,write,action);r=Result();f=state(c);g=asid.state_abi.State();lib.vm_pmap_bootstrap_frame_reference(C.byref(bus),ENTRY,C.byref(f),C.byref(r),C.byref(g))
 if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
 return dict(status=r.status,result=vr.pl.serial(r),state=vr.pl.serial(g),strict=strict,architecture_events=events,accesses=accesses,blocks=[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in c['blocks']])

def compare(c,t,g,path):
 produced={a+j for m,pc,a,n,raw in t['accesses']if m=='w'for j in range(n)}
 def applicable(a):return a in produced or not any(lo<=a<hi for lo,hi in c['private_ranges'])
 def beats(rows):return[[m,pc,a+j,min(8,n-j),raw[2*j:2*(j+min(8,n-j))]]for m,pc,a,n,raw in rows for j in range(0,n,8)]
 errors={};ta,ga=beats(t['accesses']),beats(g['accesses']);tm,gm=memory(t['blocks']),memory(g['blocks'])
 if ta!=ga:errors['accesses']=[ta,ga]
 diff=[hex(a)for a in tm if applicable(a)and tm[a]!=gm[a]]
 if diff:errors['RAM']=diff[:24]
 if(t['status'],t['stop'],t['strict'])!=(g['status'],g['result']['stop'],g['strict']):errors['strict']=[t['strict'],g['strict']]
 if t['architecture_events']!=g['architecture_events']:errors['PAuth']=[t['architecture_events'],g['architecture_events']]
 tf=t['strict_before_frame']if t['status']==3 else t['frame'];f=g['state'];diff=[j for j in range(31)if f['known_mask']>>j&1 and f['x'][j]!=tf['x'][j]]
 if diff or f['sp']!=tf['sp']:errors['known_CPU']=[diff,f,tf]
 if g['status']==4:
  p=g['result']['pending'];z=t['pending'][0]
  if(p['pc'],p['target'],p['return_pc'],p['arguments'][:3])!=(z['pc'],z['target'],z['return_pc'],z['arguments'][:3]):errors['pending']=[p,z]
 save(path,errors);assert not errors,(c['name'],errors)
 return dict(name=c['name'],status='PASS',new_original_words=t['instructions'],ordered_accesses=len(ta),applicable_RAM_bytes=sum(applicable(a)for a in tm),known_mask=hex(f['known_mask']),SP_compared=True,NZCV_Q='unknown and unconsumed',stop=hex(t['stop']),strict=t['strict'],frame_base=hex(g['result']['frame_base'])if g['result']['actions']else None,saved_lr=hex(g['result']['saved_lr'])if g['result']['actions']else None,returned=False)

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Path('../../pmap-bootstrap-frame'));p.add_argument('--parent',type=Path,default=Path('../../pmap-bootstrap-virtual'));p.add_argument('--features-parent',type=Path,default=Path('../../pmap-bootstrap-features'));p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'));p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C-v2');a=p.parse_args();out=a.output;out.mkdir(exist_ok=True,parents=True);k=KC(a.kernel);w,d,r=bind(k);save(out/'source.json',r)
 save(out/'experiment.json',dict(hypothesis='saved actual pmap entry chain owns a different outer stack and inactive PAC convention; active features helpers cannot supply its missing frame',expected='retain unknown entry PAuth; explicit software active entry generates own signed outer frame and reaches actual lck_grp_init call without returning that callee',reject='copying target Frame/RAM/keys into C, relocating saved frame bytes, jumping from blocked data-bootstrap to epilogue, supplying successful child result',old_guest_or_C_reexecuted=0))
 ip=out/'inputs.json.gz';op=out/'own-inputs.json.gz'
 if not ip.exists():
  t,c,_,_=prefix(a.parent,out);compatibility(out,t,c,a.features_parent);ts=[];cs=[]
  for label,active in [('actual-entry-PAuth-unknown',False),('software-active-entry-frame-producer',True)]:
   x=copy.deepcopy(t);z=copy.deepcopy(c);x['name']=z['name']=label
   if active:x['pauth']=copy.deepcopy(pte.PAUTH);z['pauth']=copy.deepcopy(pte.PAUTH)
   ts.append(x);cs.append(z)
  compressed(ip,ts);compressed(op,cs)
 ts,cs=load(ip),load(op)
 for c in ts:
  tp=out/(c['name']+'-target.json.gz')
  if not tp.exists():compressed(tp,original(c,w,d))
 if a.targets_only:print([(c['name'],load(out/(c['name']+'-target.json.gz'))['instructions'])for c in ts]);return
 co=out/a.reference_name;co.mkdir(exist_ok=True);so=co/'reference.so';b=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(HERE/'pmap_bootstrap_frame.c'),'-o',str(so)],capture_output=True,text=True);(co/'build.log').write_text(b.stdout+b.stderr);assert not b.returncode,b.stderr
 lib=C.CDLL(str(so.resolve()));lib.vm_pmap_bootstrap_frame_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(asid.state_abi.State),C.POINTER(Result),C.POINTER(asid.state_abi.State)];rows=[]
 for c in cs:
  cp=co/(c['name']+'-C.json.gz')
  if not cp.exists():compressed(cp,reference(lib,c,w))
  rows.append(compare(c,load(out/(c['name']+'-target.json.gz')),load(cp),co/(c['name']+'-difference.json')))
 result=dict(status='PASS_PMAP_OUTER_FRAME_REAL_ENTRY_PREDECESSOR',rows=rows,new_original_words=sum(r['new_original_words']for r in rows),old_guest_or_C_reexecuted=0,target_RAM_Frame_or_keys_imported_into_C=False,midfunction_frame_spliced=False,real_outer_return=False,next_dependency='active-frame-aware lck_grp_init802B5D0 and actual pmap_data_bootstrap/native inventory; no epilogue admission until they return')
 save(co/'checks.json',result);print(result)
if __name__=='__main__':main()
