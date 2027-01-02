"""21G93 ordinary pmap MMFR1-tested-field selection and empty BootArgs path."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,struct,subprocess,hashlib
from pathlib import Path
import pmap_bootstrap_asid_check as asid
import pmap_bootstrap_virtual_check as virtual
import pmap_boot_data_check as data
import pmap_pte_page_check as pte
from pmap_boot_data_check import B,KC,U,Call,Bus,Read,Write,Action,load,save,compressed,memory,vr
HERE=Path(__file__).resolve().parent
ENTRY=B+0x8141d70;END=B+0x8141e58;MASK=0x00000f0000000000;FLAG=B+0x79d87d8
PARENT_NAME='source-X24-ASIDs-2048'
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in'value stop missing width reads writes actions tested_field feature_flag parser_calls parser_returns avail_after'.split()]+[(n,C.c_uint)for n in'status returned field_known native_bootstrap_returned'.split()]

def bind(k):
 w,d,r=vr.source(k,[B+0x8141acc,B+0x870136c]);w={p:v for p,v in w.items()if ENTRY<=p<END or B+0x870136c<=p<B+0x8701790};d={p:v for p,v in d.items()if p in w}
 r.update(build='21G93',slice=[hex(ENTRY),hex(END)],words=[[p,v.hex(),*d[p]]for p,v in sorted(w.items())],public_source=['xnu-10063.141.1/osfmk/arm64/sptm/pmap/pmap.c:1700 onward','xnu-10063.141.1/pexpert/gen/bootargs.c:61 PE_parse_boot_argn_internal'],parser_ABI='(args,key,out,max_len,force_string)',tested_MMFR1_mask=hex(MASK),native_CPU_value_known=False)
 return w,d,r

def event(c,pc,word):
 assert(pc,word)==(ENTRY,0xd5380728)
 s=c['architecture'].get('mmfr1_tested_field');e=dict(kind=8,pc=pc,operand=word,known=s is not None)
 if s is not None:
  assert s['known_mask']==MASK and s['value']in(0,1<<40) and s['native']is False
  e.update(value=s['value'],known_mask=MASK,source='software-tested-field',native=False)
 return e

def original(c,w,d):
 s=inspect.getsource(data.raw_oracle.original).replace('for _ in range(500):','for _ in range(30000):')
 s=s.replace("if pc==c['registers'][30]:break","if pc==c['stop_pc']:break")
 s=s.replace('initial=frame()','configure(machine,c);initial=frame();before=initial').replace('op,args=decoded[pc];','before=frame();op,args=decoded[pc];')
 s=s.replace("known='tpidr_el1'in c['architecture'];event=dict(kind=8,pc=pc,operand=word,known=known)\n            if known:event['value']=c['architecture']['tpidr_el1']", "event=cpu_event(c,pc,word);known=event['known']")
 s=s.replace("elif op=='pacibsp':machine.reg_write(ar.UC_ARM64_REG_PC,pc+4)","elif op=='pacibsp':events.append(pac(machine,c,17,pc,machine.reg_read(GPR[30]),machine.reg_read(ar.UC_ARM64_REG_SP),words))")
 s=s.replace("elif op=='retab':machine.reg_write(ar.UC_ARM64_REG_PC,machine.reg_read(ar.UC_ARM64_REG_LR))","elif op=='retab':events.append(pac(machine,c,18,pc,machine.reg_read(GPR[30]),machine.reg_read(ar.UC_ARM64_REG_SP),words))")
 s=s.replace('initial_frame=initial,frame=frame(),','initial_frame=initial,frame=frame(),strict_before_frame=before,')
 ns=dict(vars(data.raw_oracle));ns.update(configure=pte.configure,pac=pte.pac,cpu_event=event);exec(compile(s,__file__+':actual-new-words','exec'),ns)
 t=ns['original'](c,w,d);t.update(opaque_return_PAC_ABI=False,field_projection_only=True,native_bootstrap_returned=False)
 return t

def declare(c,f):
 c=copy.deepcopy(c);c.update(entry=ENTRY,stop_pc=END,registers=list(f['x']),sp=f['sp'],initial_q=f['q'],initial_nzcv=f['nzcv']<<28)
 data.admit(c,FLAG,b'\xcc',raw=True)
 c['new_inputs']=[dict(address=hex(FLAG),bytes=1,role='raw feature flag output storage')]
 return c

def cases(parent,out):
 c=next(c for c in load(parent/'inputs.json.gz')if c['name']==PARENT_NAME);t=load(parent/(PARENT_NAME+'-target.json.gz'))
 assert t['status']==3 and t['stop']==ENTRY
 c=copy.deepcopy(c);p=asid.replay_read_proof(c,t['accesses']);c=declare(c,t['strict_before_frame'])
 save(out/'parent-read-proof.json',dict(accesses=len(p),upstream_guest_words_reexecuted=0,source=str(parent/(PARENT_NAME+'-target.json.gz'))))
 rows=[]
 for label,value in [('original-MMFR1-unknown',None),('software-tested-field-zero',0),('software-tested-field-one',1<<40)]:
  z=copy.deepcopy(c);z['name']=label
  if value is not None:z['architecture']['mmfr1_tested_field']=dict(value=value,known_mask=MASK,native=False,other_fields='unknown and discarded by original TST/CSET before any observation')
  rows.append(z)
 return rows,t

def own_input(parent,virtual_parent,out,k):
 c,acc=asid.own_inputs(virtual_parent,out,k,[2048])[2048];c=asid.sourced_x24(k,c,acc)
 p=load(parent/'C-v1'/(PARENT_NAME+'-C.json.gz'));proof=asid.replay_read_proof(c,p['accesses']);c=declare(c,asid.own_frame(p['state']))
 save(out/'own-ASID-read-proof.json',dict(accesses=len(proof),source=str(parent/'C-v1'/(PARENT_NAME+'-C.json.gz')),upstream_guest_or_C_words_reexecuted=0,target_RAM_or_Frame_imported=False))
 return c

def reference(lib,c,w):
 cells=memory(c['blocks']);accesses=[];events=[];strict=[]
 machine=pte.uc.Uc(pte.uc.UC_ARCH_ARM64,pte.uc.UC_MODE_ARM);machine.ctl_set_cpu_model(pte.ar.UC_CPU_ARM64_MAX);pte.configure(machine,c)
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
  if kind==8:
   e=event(c,pc,operand);events.append(e)
   if e['known']:out[0]=e['value']
   return int(e['known'])
  e=pte.pac(machine,c,kind,pc,operand,out[0],w);events.append(e);out[0]=e['value'];return 1
 bus=Bus(None,read,read,write,action);r=Result();f=asid.state_abi.State();q=struct.unpack('<64Q',bytes.fromhex(c['initial_q']))
 lib.vm_pmap_bootstrap_features_reference(C.byref(bus),ENTRY,(U*31)(*c['registers']),c['sp'],(U*64)(*q),c['initial_nzcv']>>28,8,C.byref(r),C.byref(f))
 if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
 return dict(status=r.status,result=vr.pl.serial(r),state=vr.pl.serial(f),strict=strict,accesses=accesses,architecture_events=events,blocks=[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in c['blocks']])

def compare(c,t,g,path):
 private=lambda a:any(lo<=a<hi for lo,hi in c['private_ranges'])
 def beats(rows):return[[m,pc,a+j,min(8,n-j),raw[2*j:2*(j+min(8,n-j))]]for m,pc,a,n,raw in rows for j in range(0,n,8)]
 ta,ga=beats(t['accesses']),beats(g['accesses']);errors={};tm,gm=memory(t['blocks']),memory(g['blocks'])
 if ta!=ga:
  j=next((j for j,(a,b)in enumerate(zip(ta,ga))if a!=b),min(len(ta),len(ga)));errors['accesses']=dict(index=j,target=ta[max(0,j-2):j+8],C=ga[max(0,j-2):j+8],counts=[len(ta),len(ga)])
 diff=[hex(a)for a in tm if not private(a)and tm[a]!=gm[a]]
 if diff:errors['RAM']=diff[:24]
 if(t['status'],t['stop'],t['strict'])!=(g['status'],g['result']['stop'],g['strict']):errors['strict']=[t['status'],t['stop'],t['strict'],g['result']]
 if t['architecture_events']!=g['architecture_events']:errors['CPU_events']=[t['architecture_events'],g['architecture_events']]
 tf=t['strict_before_frame']if t['status']else t['frame'];f=g['state'];diff=[j for j in range(31)if f['x'][j]!=tf['x'][j]]
 if diff or f['sp']!=tf['sp']or f['nzcv']!=tf['nzcv']:errors['CPU']=[diff,f,tf]
 if struct.pack('<64Q',*f['q']).hex()!=tf['q']:errors['Q']='SIMD differs'
 save(path,errors);assert not errors,(c['name'],errors)
 r=g['result'];known='mmfr1_tested_field'in c['architecture'];boot=int.from_bytes(bytes(gm[B+0x7ad5568+j]for j in range(8)),'little');line=gm[boot+0x6c];assert line==0
 if known:
  assert not r['status']and r['stop']==END and r['parser_calls']==r['parser_returns']==3 and r['returned']and not r['native_bootstrap_returned']
  assert gm[FLAG]==r['feature_flag']==int(bool(c['architecture']['mmfr1_tested_field']['value']))
  assert len([e for e in g['architecture_events']if e['kind']in(17,18)])==6
 else:assert r['status']==3 and r['stop']==ENTRY and not t['instructions']and not ta
 return dict(name=c['name'],status='PASS',new_original_words=t['instructions'],stop=hex(t['stop']),strict=t['strict'],ordered_accesses=len(ta),applicable_RAM_bytes=sum(not private(a)for a in tm),all31_GPR_SP_NZCV_Q_compared=True,software_tested_field_only=known,feature_flag=r['feature_flag']if known else None,parser_calls=r['parser_calls'],parser_returns=r['parser_returns'],inherited_command_line_empty=True,avail_after=hex(r['avail_after'])if known else None,native_bootstrap_returned=False)

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Path('../../pmap-bootstrap-features'));p.add_argument('--parent',type=Path,default=Path('../../pmap-bootstrap-asid'));p.add_argument('--virtual-parent',type=Path,default=Path('../../pmap-bootstrap-virtual'));p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'));p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C-v1');a=p.parse_args();out=a.output;out.mkdir(exist_ok=True,parents=True)
 k=KC(a.kernel);w,d,source=bind(k);save(out/'source.json',source)
 save(out/'experiment.json',dict(hypothesis='ordinary pmap feature selection consumes only MMFR1[43:40], then three real parser calls consume inherited empty BootArgs and round avail_start',expected='missing MMFR1 remains strict; two software tested-field projections publish0/1 and reach8141E58 after real helper RETAB',reject='target RAM/Frame import to C, successful parser service, guessed CPU fields or hardware values, fabricated outer return frame',upstream_guest_or_C_reexecuted=0,original_zero_ASIDs_scope='unchanged saved strict8141CC8 missing bitmap backing; does not reach CPU selection',native_CPU_values_admitted=0))
 save(out/'MMFR1-source-search.json',dict(target_origin_value_found=False,searches=['R/research and recovered-artifacts *.py/c/h/md/json: MMFR1 or d5380728','Q saved *.json/md/txt excluding source/disassembly: MMFR1 or d5380728'],hits='ASID strict instruction receipts and source bindings only',inspected_profiles=['Q/ane-mmu-runtime-regions/original-CPU-profile.json: CurrentEL/SPSEL/DAIF, no MMFR1','recovered-artifacts/runs/vm-bootstrap-pmap/source-receipt.json: retained-cumulative-foundation source receipt, no register observation','research/vm_bootstrap/bootstrap_semantics.md: old LAB/placeholder ancestry, excluded'],native_M4_feature_assumption=False,unknown_default_preserved=True,software_scope=dict(known_mask=hex(MASK),projections=[0,hex(1<<40)],other_fields='unknown')))
 ip=out/'inputs.json.gz'
 if not ip.exists():cs,old=cases(a.parent,out);compressed(ip,cs)
 else:cs=load(ip);old=load(a.parent/(PARENT_NAME+'-target.json.gz'))
 for c in cs:
  tp=out/(c['name']+'-target.json.gz')
  if not tp.exists():
   if c['name']=='original-MMFR1-unknown':
    f=copy.deepcopy(old['strict_before_frame']);t=dict(status=3,stop=ENTRY,strict=old['strict'],pending=[],initial_frame=f,frame=f,strict_before_frame=f,instructions=0,trace=[ENTRY],architecture_events=old['architecture_events'][-1:],accesses=[],Device=[],blocks=c['blocks'],target_saved_before_C=True,reused_saved_unknown_CPU_endpoint=True,upstream_guest_words_reexecuted=0)
   else:t=original(c,w,d)
   compressed(tp,t)
 if a.targets_only:print([(c['name'],load(out/(c['name']+'-target.json.gz'))['instructions'])for c in cs]);return
 co=out/a.reference_name;co.mkdir(exist_ok=True);so=co/'reference.so'
 b=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(HERE/'pmap_bootstrap_features.c'),'-o',str(so)],capture_output=True,text=True);(co/'build.log').write_text(b.stdout+b.stderr);assert not b.returncode,b.stderr
 lib=C.CDLL(str(so.resolve()));lib.vm_pmap_bootstrap_features_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,C.POINTER(U),U,C.c_uint,C.POINTER(Result),C.POINTER(asid.state_abi.State)]
 base=own_input(a.parent,a.virtual_parent,co,k);rows=[]
 for c in cs:
  z=copy.deepcopy(base);z['name']=c['name']
  if 'mmfr1_tested_field'in c['architecture']:z['architecture']['mmfr1_tested_field']=copy.deepcopy(c['architecture']['mmfr1_tested_field'])
  compressed(co/(c['name']+'-own-input.json.gz'),z);cp=co/(c['name']+'-C.json.gz')
  if not cp.exists():compressed(cp,reference(lib,z,w))
  rows.append(compare(c,load(out/(c['name']+'-target.json.gz')),load(cp),co/(c['name']+'-difference.json')))
 result=dict(status='PASS_PMAP_BOOTSTRAP_FEATURE_FIELD_AND_EMPTY_BOOTARGS',rows=rows,new_original_words=sum(r['new_original_words']for r in rows),upstream_guest_or_C_reexecuted=0,C_imported_target_RAM_or_Frame=False,native_CPU_values_admitted=0,native_bootstrap_returned=False,endpoint='8141E58 before unproduced retained outer Frame restore',next_dependency='actual original pmap_bootstrap entry/callee chain and retained saved Frame with matching native PAC domain')
 save(co/'checks.json',result);print(result)
if __name__=='__main__':main()
