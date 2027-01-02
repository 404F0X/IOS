"""21G93 real steal -> mapping -> expand -> existing page allocator prefix."""
from __future__ import annotations
import argparse,copy,ctypes as C,struct,subprocess
from pathlib import Path
import pmap_alloc_page_check as alloc
import pmap_pte_page_check as pte
import pmap_boot_data_check as data
from early_map_zone_check import section
from pmap_boot_data_check import B,KC,U,Call,Bus,Invoke,Read,Write,Action,load,save,compressed,memory,put,vr
HERE=Path(__file__).resolve().parent
ENTRY=B+0x8106340;MAPPING=B+0x813cc90;PMAP=B+0xab81820
SP=0xa807f00;RETURN=0x110000;VA=B+0x123400000;PA=0x3000000000
ATTR=0xa820000;TABLE=0xa830000;THREAD=0xa840000
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in'value stop missing width reads writes actions'.split()]+[(n,C.c_uint)for n in'status returned'.split()]
class State(C.Structure):
 _fields_=[('x',U*31),('known_mask',U),('sp',U),('nzcv',U),('q',U*64)]+[(n,C.c_uint)for n in'sp_known nzcv_known q_known'.split()]

def bind(k):
 w,d,old=alloc.bind(k)
 nw,nd,r=vr.source(k,[ENTRY,MAPPING,B+0x872723c,B+0x813dc60]);w.update(nw);d.update(nd)
 r.update(build='21G93',words=[[pc,raw.hex(),*d[pc]]for pc,raw in sorted(w.items())],
  reused_source=old,public_source=['osfmk/vm/vm_resident.c:1232,1367','osfmk/arm64/sptm/pmap/pmap.c:5142,5534,6272','osfmk/arm64/sptm/pmap/pmap_data.c:455'],
  ABI='813CC90 is pmap_enter_options_internal: X2 physical PA, mapping_type byte at callerSP, no ppnum or unused tenth-argument wrapper ABI')
 return w,d,r

def cases(k):
 x=[0x1122000000000000+j for j in range(31)];x[0:2]=[0x4000,0];x[30]=RETURN
 c=dict(name='real-steal-missing-virtual-space-producer',entry=ENTRY,registers=x,sp=SP,stop_pc=RETURN,
  sequence=[dict(entry=ENTRY,args=x[:2])],initial_q=bytes((j*13+7)&255 for j in range(512)).hex(),
  initial_nzcv=0x20000000,blocks=[],architecture={},pauth=pte.PAUTH,pte_profile=8,profile=1,
  native_boot_admission=False,old_LAB_state_imported=False,successful_callee_services=0,
  input_domain='new finite raw software ABI; no native startup or LAB memory imported',input_sources=[])
 data.admit(c,SP-0x5000,b'\xa5'*0x5100)
 rows=[copy.deepcopy(c)]
 def raw(a,v,n,role):
  data.admit(c,a,v.to_bytes(n,'little'));c['input_sources'].append(dict(address=hex(a),bytes=n,role=role))
 def sec(a,n,role):
  raw,proof=section(k,a,n);data.admit(c,a,raw);c['input_sources'].append(dict(address=hex(a),bytes=n,role=role,source=proof));return raw
 for a,v,n,role in[(B+0xab81b48,VA,8,'caller-owned software virtual-space start'),(B+0xab819b0,VA+0x1000000,8,'caller-owned software virtual-space end'),
  (B+0x79d9270,PA,8,'caller-owned software physical cursor'),(B+0x79d9108,PA+0x100000,8,'caller-owned software physical end'),
  (B+0xab4d000,0x232425262728292a,8,'explicit software stack guard'),(PMAP,TABLE,8,'caller-owned software root VA'),
  (PMAP+8,PA+0x80000,8,'caller-owned software root PA'),(PMAP+0x10,B,8,'software pmap VA lower bound'),
  (PMAP+0x18,0xffffffffffffffff,8,'software pmap VA upper bound'),(PMAP+0x20,ATTR,8,'caller-owned software attribute pointer')]:raw(a,v,n,role)
 for a,n,role in[(B+0xabea830,8,'actual cold next-page initialized/count declarations'),(B+0x7ad6480,16,'actual cold libsptm FTE PA bounds'),
  (B+0x7ad64c0,4,'actual cold discontiguous FTE count'),(B+0x79d8959,1,'actual cold pmap_initialized'),
  (B+0xab5dbfc,4,'actual cold stolen_count output'),(B+0xaba0fb4,4,'actual cold wire_count output')]:sec(a,n,role)
 # Values/geometry come from the KC. The fixture explicitly owns its attribute
 # pointer: it is not admitted as a native chained-fixup/initializer product.
 raw_attr,proof=section(k,B+0x79d85b0,0x70);encoded=struct.unpack_from('<Q',raw_attr)[0]
 geometry=B+0x7004000+(encoded&0x3fffffff);actual=bytearray(raw_attr);struct.pack_into('<Q',actual,0,geometry)
 data.admit(c,ATTR,actual);c['input_sources'].append(dict(address=hex(ATTR),bytes=len(actual),source=proof,role='software ABI attribute record; explicit decoded geometry pointer, remaining fields actual KC'))
 geom=sec(geometry,0xe0,'actual immutable16K geometry records')
 level=struct.unpack_from('<I',actual,0x40)[0];shift,mask=struct.unpack_from('<QQ',geom,level*0x38+0x10);slot=TABLE+((VA&mask)>>shift)*8
 c.update(name='software-steal-missing-root-table-bytes',root_slot=slot,geometry=geometry)
 rows.append(copy.deepcopy(c))
 data.admit(c,slot,bytes(8));data.admit(c,THREAD,bytes(0x500));c['architecture'].update(tpidr_el1=THREAD,daif=0)
 c.update(name='software-steal-empty-table-to-native-free-inventory',resource_ABI='one raw empty root TTE; explicit thread/depth0/DAIF0; no free-page queue, frame metadata or mapping response')
 rows.append(c)
 return rows

def reference(lib,c,w):
 cells=memory(c['blocks']);accesses=[];events=[];strict=[];calls=[]
 machine=pte.uc.Uc(pte.uc.UC_ARCH_ARM64,pte.uc.UC_MODE_ARM);machine.ctl_set_cpu_model(pte.ar.UC_CPU_ARM64_MAX);pte.configure(machine,c)
 @Read
 def read(_,pc,a,n,out):
  if any(a+j not in cells for j in range(n)):strict.append([1,pc,a,n]);return 0
  raw=bytes(cells[a+j]for j in range(n));out[0]=int.from_bytes(raw,'little');accesses.append(['r',pc,a,n,raw.hex()]);return 1
 @Write
 def write(_,pc,a,n,v):
  if any(a+j not in cells for j in range(n)):strict.append([2,pc,a,n]);return 0
  raw=(v&((1<<(n*8))-1)).to_bytes(n,'little');cells.update(enumerate(raw,a));accesses.append(['w',pc,a,n,raw.hex()]);return 1
 @Action
 def action(_,kind,pc,operand,out):
  if kind in(17,18):e=pte.pac(machine,c,kind,pc,operand,out[0],w);out[0]=e['value'];events.append(e);return 1
  assert kind in(8,9),(kind,hex(pc));key='tpidr_el1'if kind==8 else'daif';known=key in c['architecture'];e=dict(kind=kind,pc=pc,operand=operand,known=known)
  if known:out[0]=e['value']=c['architecture'][key]
  events.append(e);return int(known)
 @Invoke
 def invoke(_,p,out):calls.append(vr.pl.serial(p.contents));out.contents.status=4;out.contents.stop=p.contents.target;out.contents.missing=p.contents.target;return 0
 bus=Bus(None,read,read,write,action);r=Result();f=State();q=struct.unpack('<64Q',bytes.fromhex(c['initial_q']))
 lib.vm_pmap_steal_mapping_reference(C.byref(bus),c['entry'],(U*31)(*c['registers']),c['sp'],RETURN,(U*64)(*q),c['initial_nzcv']>>28,8,invoke,None,C.byref(r),C.byref(f))
 if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
 return dict(status=r.status,result=vr.pl.serial(r),state=vr.pl.serial(f),strict=strict,calls=calls,architecture_events=events,accesses=accesses,
  blocks=[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in c['blocks']])

def compare(c,t,g,path,d):
 def beats(rows):return[[m,pc,a+j,min(8,n-j),raw[2*j:2*(j+min(8,n-j))]]for m,pc,a,n,raw in rows for j in range(0,n,8)]
 ta,ga=beats(t['accesses']),beats(g['accesses']);errors={};tm,gm=memory(t['blocks']),memory(g['blocks'])
 if ta!=ga:
  j=next((j for j,(a,b)in enumerate(zip(ta,ga))if a!=b),min(len(ta),len(ga)));errors['ordered_accesses']=dict(index=j,target=ta[max(0,j-2):j+9],C=ga[max(0,j-2):j+9],counts=[len(ta),len(ga)])
 diff=[hex(a)for a in tm if tm[a]!=gm[a]]
 if diff:errors['complete_RAM']=diff[:20]
 if(t['status'],t['stop'],t['strict'])!=(g['status'],g['result']['stop'],g['strict']):errors['strict']=[t['strict'],g['strict']]
 if t['architecture_events']!=g['architecture_events']:errors['architecture']=[t['architecture_events'],g['architecture_events']]
 f=g['state'];tf=t['frame'];mask=f['known_mask'];fault_outputs=[]
 # Unicorn updates the destination of a faulting LDR before its read hook
 # escapes. That unretired output is not an architectural CPU observation.
 if t['status']==1:
  op,args=d[t['stop']]
  if op in('ldr','ldrb','ldrh','ldrsw'):
   dst=args.split(',')[0]
   if dst[0]in'xw'and dst[1:].isdigit():fault_outputs=[int(dst[1:])];mask&=~(1<<fault_outputs[0])
 diff=[j for j in range(31)if mask>>j&1 and f['x'][j]!=tf['x'][j]]
 if diff or f['sp']!=tf['sp']or(f['nzcv_known']and f['nzcv']!=tf['nzcv']):errors['known_CPU']=[diff,f,tf]
 if f['q_known']and struct.pack('<64Q',*f['q']).hex()!=tf['q']:errors['SIMD']='raw Q register state differs'
 for counter in(B+0xab5dbfc,B+0xaba0fb4):
  if counter in tm:assert bytes(tm[counter+j]for j in range(4))==bytes(4)
 assert not any(row[0]=='w'and row[1]==B+0x8106484 for row in t['accesses'])
 save(path,errors);assert not errors,(c['name'],errors)
 return dict(name=c['name'],status='PASS',new_original_words=t['instructions'],stop=hex(t['stop']),strict=t['strict'],ordered_accesses=len(ta),complete_RAM_bytes=len(tm),compared_known_GPRs=mask.bit_count(),unretired_fault_outputs=fault_outputs,known_NZCV=bool(f['nzcv_known']),all_Q_compared=True,PAC_actions=sum(e['kind']in(17,18)for e in t['architecture_events']),stolen_count_published=False)

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Path('../../pmap-steal-mapping'));p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'));p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C-v4');a=p.parse_args();out=a.output;out.mkdir(parents=True,exist_ok=True)
 k=KC(a.kernel);w,d,source=bind(k);save(out/'source.json',source)
 save(out/'experiment.json',dict(hypothesis='813CC90 is the physical-address mapping internal; a missing root TTE enters real pmap_expand and existing pmap_page_alloc before native free inventory',expected='original raw steal ABI updates cursors but cannot publish stolen_count before a real mapping; ordered complete RAM/PAC/known CPU match',reject='fake mapping/allocator success, target RAM imported, changed associations or access/CPU difference',old_guest_words_reexecuted=0,native_boot_admission=False,old_LAB_imported=False))
 ip=out/'inputs.json.gz'
 if not ip.exists():compressed(ip,cases(k))
 inputs=load(ip)
 for c in inputs:
  tp=out/(c['name']+'-target.json.gz')
  if not tp.exists():compressed(tp,alloc.original(c,w,d))
 if a.targets_only:print([dict(name=c['name'],words=load(out/(c['name']+'-target.json.gz'))['instructions'],strict=load(out/(c['name']+'-target.json.gz'))['strict'])for c in inputs]);return
 co=out/a.reference_name;co.mkdir(exist_ok=True);so=co/'reference.so'
 units=[HERE/(n+'.c')for n in('pmap_steal_mapping','pmap_alloc_page')]+[HERE.parent/'vm_upl_lifetime'/(n+'.c')for n in('page_grab','page_release','delayed_queue','delayed_work')]
 build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*map(str,units),'-o',str(so)],capture_output=True,text=True);(co/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
 lib=C.CDLL(str(so.resolve()));lib.vm_pmap_steal_mapping_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,U,C.POINTER(U),U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result),C.POINTER(State)]
 rows=[]
 for c in inputs:
  cp=co/(c['name']+'-C.json.gz')
  if not cp.exists():compressed(cp,reference(lib,c,w))
  rows.append(compare(c,load(out/(c['name']+'-target.json.gz')),load(cp),co/(c['name']+'-difference.json'),d))
 result=dict(status='PASS_PMAP_STEAL_MAPPING_FINITE_PREFIX',rows=rows,new_original_words=sum(r['new_original_words']for r in rows),old_guest_words_reexecuted=0,C_imported_target_RAM=False,successful_mapping_services=0,native_boot_admission=False,stolen_count_published=False)
 save(co/'checks.json',result);print(result)
if __name__=='__main__':main()
