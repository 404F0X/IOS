"""Same-stack active lck_grp_init continuation from the accepted pmap entry."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,struct,subprocess
from pathlib import Path
import pmap_bootstrap_frame_check as frame
from pmap_bootstrap_frame_check import B,KC,U,Call,Bus,Read,Write,Action,load,save,compressed,memory,vr,pte,asid
HERE=Path(__file__).resolve().parent
ENTRY=B+0x802b5d0;END=B+0x8141b10;NAME='same-active-pmap-entry-lock-group'
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in'value stop missing width reads writes actions q_known_mask compact_id group helper_returns'.split()]+[(n,C.c_uint)for n in'status returned'.split()]

def bind(k):
 w,d,r=vr.source(k,[B+x for x in[0x802b5d0,0x8125fcc,0x7fc68c0,0x7fc0a50,0x7ffd9f0]])
 r.update(build='21G93',words=[[p,v.hex(),*d[p]]for p,v in sorted(w.items())],entry=hex(ENTRY),return_pc=hex(END),source=['xnu-10063.141.1/osfmk/kern/lock_group.c:182 lck_grp_init wrapper,191 lck_grp_init_flags; actual optimized call passes flags inX2','osfmk/kern/compact_id.c:140 compact_id_get_locked','actual21G93 strlcpy8125FCC, SIMD strlen7FC68C0 and memcpy7FC0A50'],same_active_pmap_entry=True)
 return w,d,r

def inputs(parent,out):
 name='software-active-entry-frame-producer';t=load(parent/(name+'-target.json.gz'));g=load(parent/'C-v2'/(name+'-C.json.gz'));assert t['stop']==g['result']['stop']==ENTRY
 tc=copy.deepcopy(next(c for c in load(parent/'inputs.json.gz')if c['name']==name));cc=copy.deepcopy(next(c for c in load(parent/'own-inputs.json.gz')if c['name']==name))
 tp=asid.replay_read_proof(tc,t['accesses']);cp=asid.replay_read_proof(cc,g['accesses']);f=t['frame'];z=g['state']
 tc.update(entry=ENTRY,stop_pc=END,registers=f['x'],sp=f['sp'],initial_q=f['q'],initial_nzcv=f['nzcv']<<28,name=NAME)
 cc.update(entry=ENTRY,stop_pc=END,registers=z['x'],sp=z['sp'],initial_q=struct.pack('<64Q',*z['q']).hex(),initial_nzcv=z['nzcv']<<28,known_mask=z['known_mask'],nzcv_known=z['nzcv_known'],q_known=z['q_known'],name=NAME)
 retained=sorted({a+j for m,pc,a,n,raw in g['accesses']if m=='w'for j in range(n)})
 for c in(tc,cc):c['retained_outer_frame_bytes']=retained;c['q_known_mask']=0
 assert tc['pauth']==cc['pauth'] and tc['sp']==cc['sp']
 save(out/'parent-replay.json',dict(original_parent=str(parent/(name+'-target.json.gz')),own_parent=str(parent/'C-v2'/(name+'-C.json.gz')),original_effects=len(tp),own_C_effects=len(cp),retained_outer_frame_bytes=len(retained),same_SP=hex(cc['sp']),PAuth='each actor retains its own unchanged software context declaration; no architectural key instruction in the parent modifies it',old_guest_or_C_reexecuted=0,target_RAM_Frame_or_keys_imported_into_C=False))
 return tc,cc

def original(c,w,d,*,system=None,limit=20000):
 s=inspect.getsource(frame.features.data.raw_oracle.original).replace('for _ in range(500):','for _ in range(limit):')
 # The shared oracle accepts an explicit sentinel even when LR is live.
 if 'stop_pc' in c:c=dict(c,return_sentinel=c['stop_pc'])
 s=s.replace('initial=frame()','configure(machine,c);initial=frame();before=initial').replace('op,args=decoded[pc];','before=frame();op,args=decoded[pc];')
 s=s.replace("elif op=='pacibsp':machine.reg_write(ar.UC_ARM64_REG_PC,pc+4)","elif op=='pacibsp':events.append(pac(machine,c,17,pc,machine.reg_read(GPR[30]),machine.reg_read(ar.UC_ARM64_REG_SP),words))")
 s=s.replace("elif op=='retab':machine.reg_write(ar.UC_ARM64_REG_PC,machine.reg_read(ar.UC_ARM64_REG_LR))","elif op=='retab':events.append(pac(machine,c,18,pc,machine.reg_read(GPR[30]),machine.reg_read(ar.UC_ARM64_REG_SP),words))")
 s=s.replace("known='tpidr_el1'in c['architecture'];event=dict(kind=8,pc=pc,operand=word,known=known)","known=False;event=dict(kind=8,pc=pc,operand=word,known=known)")
 s=s.replace('initial_frame=initial,frame=frame(),','initial_frame=initial,frame=frame(),strict_before_frame=before,')
 if system is not None:
  s=s[:s.index("if op=='mrs':")]+"""if op=='blraa' and c.get('startup_call'):
            if not system(machine,pc,op,word,events):
                status=3;missing=word;break
        elif op in ('mrs','msr','at','isb','pacda') or (op=='pacia' and c.get('callback_signing')):
            if not system(machine,pc,op,word,events):
                status=3;missing=word;break
            machine.reg_write(ar.UC_ARM64_REG_PC,pc+4)
        """+s[s.index("elif op=='paciza':"):]
  s=s.replace("elif op=='autibsp':machine.reg_write(ar.UC_ARM64_REG_PC,pc+4)","elif op=='autibsp':events.append(pac(machine,c,22,pc,machine.reg_read(GPR[30]),machine.reg_read(ar.UC_ARM64_REG_SP),words))")
 ns=dict(vars(frame.features.data.raw_oracle));ns.update(configure=pte.configure,pac=pte.pac,system=system,limit=limit);exec(compile(s,__file__+':same-active-original','exec'),ns);return ns['original'](c,w,d)

def reference(lib,c,w):
 cells=memory(c['blocks']);accesses=[];events=[];strict=[];machine=pte.uc.Uc(pte.uc.UC_ARCH_ARM64,pte.uc.UC_MODE_ARM);pte.configure(machine,c)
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
  assert kind in(17,18);e=pte.pac(machine,c,kind,pc,operand,out[0],w);events.append(e);out[0]=e['value'];return 1
 bus=Bus(None,read,read,write,action);r=Result();f=frame.state(c);f.q[:]=struct.unpack('<64Q',bytes.fromhex(c['initial_q']));g=asid.state_abi.State()
 lib.vm_pmap_bootstrap_lock_group_reference(C.byref(bus),ENTRY,C.byref(f),c['q_known_mask'],C.byref(r),C.byref(g))
 if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
 return dict(status=r.status,result=vr.pl.serial(r),state=vr.pl.serial(g),strict=strict,architecture_events=events,accesses=accesses,blocks=[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in c['blocks']])

def compare(c,t,g,path):
 produced={a+j for m,pc,a,n,raw in t['accesses']if m=='w'for j in range(n)};produced.update(c['retained_outer_frame_bytes'])
 def applicable(a):return a in produced or not any(lo<=a<hi for lo,hi in c['private_ranges'])
 def beats(rows):return[[m,pc,a+j,min(8,n-j),raw[2*j:2*(j+min(8,n-j))]]for m,pc,a,n,raw in rows for j in range(0,n,8)]
 errors={};ta,ga=beats(t['accesses']),beats(g['accesses']);tm,gm=memory(t['blocks']),memory(g['blocks'])
 if ta!=ga:
  j=next((j for j,(a,b)in enumerate(zip(ta,ga))if a!=b),min(len(ta),len(ga)));errors['accesses']=dict(index=j,target=ta[max(0,j-2):j+8],C=ga[max(0,j-2):j+8],counts=[len(ta),len(ga)])
 diff=[hex(a)for a in tm if applicable(a)and tm[a]!=gm[a]]
 if diff:errors['RAM']=diff[:32]
 if(t['status'],t['stop'],t['strict'])!=(g['status'],g['result']['stop'],g['strict']):errors['strict']=[t['strict'],g['strict'],g['result']]
 if t['architecture_events']!=g['architecture_events']:errors['PAuth']=[t['architecture_events'],g['architecture_events']]
 tf=t['strict_before_frame']if t['status']else t['frame'];f=g['state'];diff=[j for j in range(31)if f['known_mask']>>j&1 and f['x'][j]!=tf['x'][j]]
 if diff or f['sp']!=tf['sp']or(f['nzcv_known']and f['nzcv']!=tf['nzcv']):errors['known_CPU']=[diff,f,tf]
 tq=struct.unpack('<64Q',bytes.fromhex(tf['q']));qd=[j for j in range(32)if g['result']['q_known_mask']>>j&1 and f['q'][j*2:j*2+2]!=list(tq[j*2:j*2+2])]
 if qd:errors['known_Q']=qd
 save(path,errors);assert not errors,errors
 r=g['result'];assert not r['status']and r['returned']and r['helper_returns']==5 and r['compact_id']==0 and r['value']==B+0xab81948 and len([e for e in g['architecture_events']if e['kind']==18])==5
 m=gm;read=lambda a,n:int.from_bytes(bytes(m[a+j]for j in range(n)),'little');descriptor=B+0xab2c338;array=read(descriptor,8);bitmap=read(descriptor+0x60,8)
 assert read(descriptor+0xdc,4)==read(descriptor+0xe0,4)==1 and read(array,8)==r['value']and read(bitmap,8)==0xfffffffffffffffe
 return dict(name=NAME,status='PASS',new_original_words=t['instructions'],ordered_accesses=len(ta),applicable_RAM_bytes=sum(applicable(a)for a in tm),known_GPR_mask=hex(f['known_mask']),known_Q_mask=hex(r['q_known_mask']),NZCV=f['nzcv'],SP=hex(f['sp']),stop=hex(t['stop']),returned=True,helper_RETABs=5,PAuth_actions=len(g['architecture_events']),compact_ID=0,descriptor_count=1,descriptor_first_free=1,bitmap_first_word=hex(read(bitmap,8)),array0=hex(read(array,8)),retained_outer_frame_bytes=len(c['retained_outer_frame_bytes']))

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Path('../../pmap-bootstrap-lock-group'));p.add_argument('--parent',type=Path,default=Path('../../pmap-bootstrap-frame'));p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'));p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C-v2');a=p.parse_args();out=a.output;out.mkdir(exist_ok=True,parents=True);k=KC(a.kernel);w,d,r=bind(k);save(out/'source.json',r)
 save(out/'experiment.json',dict(hypothesis='same active pmap entry can execute real lck_grp_init including own helper frames, name copy and static compact ID before authenticated return8141B10',expected='ID0, own bitmap/array/count/name publication and five real RETABs; all consumed values sourced from same own producer',reject='opaque helper frame, successful allocator/compact-ID service, imported CPU/RAM/keys or unknown input materialization',old_guest_or_C_reexecuted=0))
 ip=out/'input.json.gz';op=out/'own-input.json.gz'
 if not ip.exists():t,c=inputs(a.parent,out);compressed(ip,t);compressed(op,c)
 t,c=load(ip),load(op);tp=out/(NAME+'-target.json.gz')
 if not tp.exists():compressed(tp,original(t,w,d))
 if a.targets_only:z=load(tp);print(dict(words=z['instructions'],stop=hex(z['stop']),strict=z['strict']));return
 co=out/a.reference_name;co.mkdir(exist_ok=True);so=co/'reference.so';b=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(HERE/'pmap_bootstrap_lock_group.c'),'-o',str(so)],capture_output=True,text=True);(co/'build.log').write_text(b.stdout+b.stderr);assert not b.returncode,b.stderr
 lib=C.CDLL(str(so.resolve()));lib.vm_pmap_bootstrap_lock_group_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(asid.state_abi.State),U,C.POINTER(Result),C.POINTER(asid.state_abi.State)];cp=co/(NAME+'-C.json.gz')
 if not cp.exists():compressed(cp,reference(lib,c,w))
 row=compare(c,load(tp),load(cp),co/'difference.json');result=dict(status='PASS_PMAP_ACTIVE_LOCK_GROUP_RETURN',row=row,old_guest_or_C_reexecuted=0,target_RAM_Frame_or_keys_imported_into_C=False,same_active_CPU_context=True,real_outer_pmap_return=False,next_original_PC='8141B10: kernel_pmap initialization then actual pmap_data_bootstrap call8141BE0')
 save(co/'checks.json',result);print(result)
if __name__=='__main__':main()
