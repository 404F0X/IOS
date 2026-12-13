"""21G93 ASID continuation from saved own/raw virtual-space producers."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,struct,subprocess
from pathlib import Path
import pmap_bootstrap_virtual_check as virtual
import pmap_boot_data_check as data
import pmap_steal_mapping_check as state_abi
from early_map_inventory_check import replay_read_proof
from pmap_boot_data_check import B,KC,U,Call,Bus,Read,Write,Action,load,save,compressed,memory,vr
HERE=Path(__file__).resolve().parent
ENTRY=B+0x8141c88;CPU=B+0x8141d70;SOURCE=B+0x8141bcc
NAMES={0:'parent-zero-ASIDs-real-zero-length-bzero',2048:'changed-raw-ASIDs2048-bitmap-zero-publish-and-steal'}
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in'value stop missing width reads writes actions bitmap asid_count initialized_words reserved_bits_cleared cpu_word'.split()]+[(n,C.c_uint)for n in'status returned count_known'.split()]

def bind(k):
 w,d,r=vr.source(k,[B+0x8141acc]);w={p:r for p,r in w.items()if ENTRY<=p<=CPU+4};d={p:v for p,v in d.items()if p in w}
 r.update(build='21G93',slice=[hex(ENTRY),hex(CPU)],words=[[p,r.hex(),*d[p]]for p,r in sorted(w.items())],
  source='xnu-10063.141.1/osfmk/arm64/sptm/pmap/pmap.c:1667 onward; actual21G93 words determine SIMD/loop/lock and CPU boundary')
 return w,d,r

def original(c,w,d):
 s=inspect.getsource(data.raw_oracle.original).replace('for _ in range(500):','for _ in range(20000):')
 s=s.replace('initial=frame()','initial=frame();before=initial').replace('op,args=decoded[pc];','before=frame();op,args=decoded[pc];')
 s=s.replace("known='tpidr_el1'in c['architecture']","known='id_aa64mmfr1_el1'in c['architecture']").replace("c['architecture']['tpidr_el1']","c['architecture']['id_aa64mmfr1_el1']")
 s=s.replace('initial_frame=initial,frame=frame(),','initial_frame=initial,frame=frame(),strict_before_frame=before,')
 ns=dict(vars(data.raw_oracle));exec(compile(s,__file__+':strict-CPU-original','exec'),ns);return ns['original'](c,w,d)

def frame(c,f):
 c=copy.deepcopy(c);c.update(entry=ENTRY,registers=list(f['x']),sp=f['sp'],initial_q=f['q'],initial_nzcv=f['nzcv']<<28)
 c['new_inputs']=[]
 for a,n,role in[(B+0xab819b8,16,'raw ASID rwlock outputs'),(B+0xabea810,32,'raw ASID generation bitmap output')]:
  data.admit(c,a,b'\xcc'*n,raw=True);c['new_inputs'].append(dict(address=hex(a),bytes=n,role=role))
 assert'id_aa64mmfr1_el1'not in c['architecture'];return c

def own_frame(f):return dict(x=f['x'],sp=f['sp'],q=struct.pack('<64Q',*f['q']).hex(),nzcv=f['nzcv'])

def adrp_x24(k):
 raw=k.word(SOURCE)[0];word=int.from_bytes(raw,'little');assert word&31==24 and word&0x9f000000==0x90000000
 imm=((word>>5)&0x7ffff)<<2|((word>>29)&3)
 if imm&(1<<20):imm-=1<<21
 page=((SOURCE&~0xfff)+(imm<<12))&((1<<64)-1)
 return page,dict(pc=hex(SOURCE),word=raw.hex(),instruction='ADRP X24,K+79D8000',page=hex(page))

def sourced_x24(k,c,accesses):
 page,source=adrp_x24(k);writes=[a for a in accesses if a[0]=='w'and a[1]==B+0x8141bd0]
 assert len(writes)==1;_,pc,a,n,raw=writes[0];assert n==4 and a-0x7b4==page
 c=copy.deepcopy(c);prior=c['registers'][24];c['registers'][24]=a-0x7b4
 c['x24_source']=dict(source,upstream_write_pc=hex(pc),upstream_write_address=hex(a),num_asids=int.from_bytes(bytes.fromhex(raw),'little'),prior_raw_slice_value=hex(prior),meaning='additive caller ABI retained-register fact from own prior producer, not CPU hardware input or native callee return')
 return c

def originals(parent,out,k):
 cases=[]
 for asids in(0,2048):
  name=NAMES[asids];c=load(parent/(name+'-input.json.gz'));t=load(parent/(name+'-target.json.gz'));assert t['stop']==ENTRY and not t['status']
  c=copy.deepcopy(c);proof=replay_read_proof(c,t['accesses']);save(out/('virtual-asids-'+str(asids)+'-original-read-proof.json'),dict(reads_and_writes=len(proof),old_guest_words_reexecuted=0))
  c=frame(c,t['frame']);c['asid_variant']=asids
  if not asids:
   raw=copy.deepcopy(c);raw.update(name='unchanged-raw-X24-first-real-read-boundary',source_x24=False);cases.append(raw)
  at=load(parent/('ancestor-asids-'+str(asids))/'pmap-initialize-target.json.gz')
  c=sourced_x24(k,c,at['accesses']);c.update(name='source-X24-ASIDs-'+str(asids),source_x24=True);cases.append(c)
 return cases

def own_inputs(parent,out,k,variants):
 """Rebuild own memory by raw+own-C ordered effects; no upstream execution."""
 rows={}
 for asids in variants:
  c=load(parent/('ancestor-asids-'+str(asids))/'raw-input.json.gz');anc=load(parent/'C-v1'/('ancestor-asids-'+str(asids)+'-own-raw-C.json.gz'));c=copy.deepcopy(c)
  p=replay_read_proof(c,anc['accesses']);c['vstart_source']=next(r['dynamic_memory_begin']for r in anc['stage_results']if'dynamic_memory_begin'in r)
  c=virtual.declare(k,c,backing=bool(asids));prefix=load(parent/'C-v1'/(NAMES[asids]+'-C.json.gz'));p2=replay_read_proof(c,prefix['accesses'])
  c=frame(c,own_frame(prefix['state']));c['asid_variant']=asids
  save(out/('own-C-asids-'+str(asids)+'-raw-rebuild-proof.json'),dict(own_raw_input=str(parent/('ancestor-asids-'+str(asids))/'raw-input.json.gz'),own_ancestor_C_effects=len(p),own_virtual_C_effects=len(p2),upstream_guest_or_C_words_reexecuted=0,target_RAM_or_CPU_imported=False))
  rows[asids]=(c,anc['accesses'])
 return rows

def reference(lib,c):
 cells=memory(c['blocks']);accesses=[];events=[];strict=[]
 @Read
 def read(_,pc,a,n,out):
  if any(a+j not in cells for j in range(n)):strict.append([1,pc,a,n]);return 0
  raw=bytes(cells[a+j]for j in range(n));out[0]=int.from_bytes(raw,'little');accesses.append(['r',pc,a,n,raw.hex()]);return 1
 @Write
 def write(_,pc,a,n,v):
  if any(a+j not in cells for j in range(n)):strict.append([2,pc,a,n]);return 0
  raw=(v&((1<<(8*n))-1)).to_bytes(n,'little');cells.update(enumerate(raw,a));accesses.append(['w',pc,a,n,raw.hex()]);return 1
 @Action
 def action(_,kind,pc,word,out):
  assert(kind,pc,word)==(8,CPU,0xd5380728);events.append(dict(kind=kind,pc=pc,operand=word,known=False));return 0
 bus=Bus(None,read,read,write,action);r=Result();f=state_abi.State();q=struct.unpack('<64Q',bytes.fromhex(c['initial_q']))
 lib.vm_pmap_bootstrap_asid_reference(C.byref(bus),ENTRY,(U*31)(*c['registers']),c['sp'],(U*64)(*q),c['initial_nzcv']>>28,8,C.byref(r),C.byref(f))
 if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
 return dict(status=r.status,result=vr.pl.serial(r),state=vr.pl.serial(f),strict=strict,accesses=accesses,architecture_events=events,
  blocks=[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in c['blocks']])

def compare(c,t,g,path):
 private=lambda a:any(lo<=a<hi for lo,hi in c['private_ranges'])
 def beats(rows):return[[m,pc,a+j,min(8,n-j),raw[2*j:2*(j+min(8,n-j))]]for m,pc,a,n,raw in rows for j in range(0,n,8)]
 ta,ga=beats(t['accesses']),beats(g['accesses']);errors={};tm,gm=memory(t['blocks']),memory(g['blocks'])
 if ta!=ga:
  j=next((j for j,(a,b)in enumerate(zip(ta,ga))if a!=b),min(len(ta),len(ga)));errors['accesses']=dict(index=j,target=ta[max(0,j-2):j+8],C=ga[max(0,j-2):j+8],counts=[len(ta),len(ga)])
 diff=[hex(a)for a in tm if not private(a)and tm[a]!=gm[a]]
 if diff:errors['RAM']=diff[:24]
 if(t['status'],t['stop'],t['strict'])!=(g['status'],g['result']['stop'],g['strict']):errors['strict']=[t['strict'],g['strict']]
 if t['architecture_events']!=g['architecture_events']:errors['CPU_events']=[t['architecture_events'],g['architecture_events']]
 tf=t['strict_before_frame'];f=g['state'];diff=[j for j in range(31)if f['x'][j]!=tf['x'][j]]
 if diff or f['sp']!=tf['sp']or f['nzcv']!=tf['nzcv']:errors['CPU']=[diff,f,tf]
 if struct.pack('<64Q',*f['q']).hex()!=tf['q']:errors['Q']='SIMD differs'
 save(path,errors);assert not errors,(c['name'],errors)
 r=g['result'];bitmap=None
 if r['count_known']and r['asid_count']:
  n=(r['asid_count']+7)//8;a=r['bitmap']
  if all(a+j in gm for j in range(n)):
   raw=bytes(gm[a+j]for j in range(n));bitmap=dict(bytes=n,set_bits=sum(b.bit_count()for b in raw),first_word=hex(int.from_bytes(raw[:8],'little')),zero_bit_indexes=[j for j in range(r['asid_count'])if not(raw[j//8]>>(j%8)&1)])
 if c['source_x24']and c['asid_variant']==2048:
  assert r['stop']==CPU and r['status']==3 and r['initialized_words']==32 and r['reserved_bits_cleared']==1
  assert bitmap==dict(bytes=256,set_bits=2047,first_word='0xfffffffffffffffe',zero_bit_indexes=[0])
 return dict(name=c['name'],status='PASS',new_original_words=t['instructions'],ordered_accesses=len(ta),applicable_RAM_bytes=sum(not private(a)for a in tm),all31_GPR_SP_NZCV_Q_compared=True,strict=t['strict'],stop=hex(t['stop']),asid_count=r['asid_count']if r['count_known']else None,initialized_words=r['initialized_words'],reserved_bits_cleared=r['reserved_bits_cleared'],bitmap=bitmap,hardware_CPU_input_admitted=False)

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Path('../../pmap-bootstrap-asid'));p.add_argument('--parent',type=Path,default=Path('../../pmap-bootstrap-virtual'));p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'));p.add_argument('--targets-only',action='store_true');p.add_argument('--raw-frame-only',action='store_true');p.add_argument('--reference-name',default='C-v1');a=p.parse_args();out=a.output;out.mkdir(exist_ok=True,parents=True)
 k=KC(a.kernel);w,d,source=bind(k);save(out/'source.json',source)
 save(out/'experiment.json',dict(hypothesis='real ASID bitmap fill clears hardware-ASID aliases before the first unknown hardware feature MRS; raw X24 omission remains an explicit control',expected='source num_asids2048 ->32 initialized words and reserved bit0 cleared, then strict ID_AA64MMFR1_EL1; source0 retains real missing-backing underflow arm',reject='normalizing unchanged raw Frame, guessing CPU feature, importing target state into C, or access/RAM/CPU difference',upstream_guest_or_C_reexecuted=0,native_boot_admission=False))
 ip=out/('inputs-raw.json.gz'if a.raw_frame_only else'inputs.json.gz')
 if not ip.exists():compressed(ip,[c for c in originals(a.parent,out,k)if not a.raw_frame_only or not c['source_x24']])
 inputs=load(ip)
 for c in inputs:
  tp=out/(c['name']+'-target.json.gz')
  if not tp.exists():compressed(tp,original(c,w,d))
 if a.targets_only:print([dict(name=c['name'],words=load(out/(c['name']+'-target.json.gz'))['instructions'],strict=load(out/(c['name']+'-target.json.gz'))['strict'])for c in inputs]);return
 co=out/a.reference_name;co.mkdir(exist_ok=True);so=co/'reference.so'
 b=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(HERE/'pmap_bootstrap_asid.c'),'-o',str(so)],capture_output=True,text=True);(co/'build.log').write_text(b.stdout+b.stderr);assert not b.returncode,b.stderr
 lib=C.CDLL(str(so.resolve()));lib.vm_pmap_bootstrap_asid_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,C.POINTER(U),U,C.c_uint,C.POINTER(Result),C.POINTER(state_abi.State)]
 own=own_inputs(a.parent,co,k,sorted({c['asid_variant']for c in inputs}));rows=[]
 for c in inputs:
  z,accesses=own[c['asid_variant']];z=sourced_x24(k,z,accesses)if c['source_x24']else copy.deepcopy(z);z.update(name=c['name'],source_x24=c['source_x24'])
  cp=co/(c['name']+'-C.json.gz')
  if not cp.exists():compressed(cp,reference(lib,z))
  rows.append(compare(c,load(out/(c['name']+'-target.json.gz')),load(cp),co/(c['name']+'-difference.json')))
 result=dict(status='PASS_PMAP_BOOTSTRAP_ASID_RAW_FRAME_BOUNDARY'if a.raw_frame_only else'PASS_PMAP_BOOTSTRAP_ASID_TO_CPU_INPUT',rows=rows,new_original_words=sum(r['new_original_words']for r in rows),upstream_guest_or_C_reexecuted=0,C_imported_target_RAM_or_Frame=False,hardware_feature_values_admitted=0,native_boot_admission=False)
 save(co/'checks.json',result);print(result)
if __name__=='__main__':main()
