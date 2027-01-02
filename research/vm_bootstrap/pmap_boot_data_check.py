"""21G93 SPTM pmap_data_bootstrap: actual DT, carveouts, PTDs and CPU boundary."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,struct,subprocess,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
for part in ('vm_upl_lifetime','ane_ap_notify'):sys.path.insert(0,str(HERE.parent/part))
import vnode_reference_check as vr
import object_lock_check as raw_oracle
import secure_dt_check as dt
from vnode_reference_check import B,KC,U,Call,Bus,Invoke,Read,Write,Action,load,save,compressed,memory,put
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
ENTRY=B+0x814ca24;RETURN=0x110000;SP=0xa307f00;TREE=0xa000000
PA=0x3000000000;ARENA=B+0x18000000;ROWS=0xa010000;COUNT=ROWS+0x100
THREAD=0xa100000;CPU=0xa110000;TOPO=0xa120000;PERCPU=B+0xab4b000
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in'value stop missing width reads writes actions'.split()]+[(n,C.c_uint)for n in'status returned'.split()]

def admit(c,a,data,*,raw=False):
 """Merge immutable/cold bytes consistently; raw storage preserves live bytes."""
 cells=memory(c['blocks']);start=None;pending=[]
 for off,v in enumerate(data):
  p=a+off
  if p in cells:
   if not raw and cells[p]!=v:raise ValueError(('overlapping pmap input differs',hex(p),cells[p],v))
   if start is not None:c['blocks'].append(dict(address=start,data=bytes(pending).hex()));start=None;pending=[]
  else:
   if start is None:start=p
   pending.append(v)
 if start is not None:c['blocks'].append(dict(address=start,data=bytes(pending).hex()))

def declare_inputs(k,c):
 """Only raw outputs, actual cold PTD state and immutable query strings.

 mem_size, avail_start, SecureDT, SPTM ranges/mappings and CPU inputs are
 deliberately owned by upstream producers or the explicit software fixture.
 """
 from early_map_zone_check import section
 c.setdefault('blocks',[]);c.setdefault('pmap_data_input_sources',[])
 for a,n in[(B+0x79d88a8,0x10),(B+0x79d88c0,8),(B+0x79d88d0,0x10),
  (B+0x7a64c80,12),(B+0xab2f990,12),(B+0xabea880,16)]:
  admit(c,a,b'\xcc'*n,raw=True);c['pmap_data_input_sources'].append(dict(address=hex(a),bytes=n,role='unconstrained raw output storage; existing same-Bus bytes preserved'))
 data,proof=section(k,B+0xabea870,12);assert not any(data)
 admit(c,B+0xabea870,data);c['pmap_data_input_sources'].append(dict(address=hex(B+0xabea870),bytes=12,source=proof,role='ptd free-list/count C static cold zero declarations'))
 for a,n in[(B+0x70af8dc,10),(B+0x705b03d,0x108)]:
  data,proof=section(k,a,n);admit(c,a,data);c['pmap_data_input_sources'].append(dict(address=hex(a),bytes=n,source=proof,role='actual immutable /defaults and pmap-pv property names'))
 return c

def abi(c,*,sp=None,return_pc=RETURN):
 x=[0]*31;x[30]=return_pc
 return dict(entry=ENTRY,registers=x,sp=c.get('sp',SP)if sp is None else sp,
  initial_q=c.get('initial_q',bytes(512).hex()),initial_nzcv=c.get('initial_nzcv',0x20000000))

def bind(k):
 w,d,source=dt.bind(k);cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
 spans=[(0x814ca24,0x814cde8),(0x814ecb0,0x814edc4),(0x8727314,0x8727348),
  (0x8726c8c,0x8726d18),(0x8726990,0x8726c8c),(0x7fc0c00,0x7fc0d28),(0x87274c4,0x87274d8)]
 for lo,hi in spans:
  for pc in range(B+lo,B+hi,4):
   raw=k.word(pc)[0];i=next(cs.disasm(raw,pc));w[pc]=raw;d[pc]=(i.mnemonic,i.op_str)
 return w,d,dict(build='21G93',entry=hex(ENTRY),spans=spans,words=[[pc,raw.hex(),*d[pc]]for pc,raw in sorted(w.items())],
  public_source=['osfmk/arm64/sptm/pmap/pmap_data.c:274..385,1104..1138,2083..2125','pexpert/gen/device_tree.c'],
  machine_boundary='sptm_cpu_id wrapper87274C4 tail-B87274D4 toA8C8CC4, selector X16=0x13; no successful SPTM call service')

def original(c,w,d):
 text=inspect.getsource(raw_oracle.original).replace('for _ in range(500):','for _ in range(30000):')
 text=text.replace("if pc==c['registers'][30]:break","if pc==c.get('stop_pc',c['registers'][30]):break")
 text=text.replace('initial=frame()','initial=frame();before=initial;zva_seen=set()')
 text=text.replace('op,args=decoded[pc];','before=frame();op,args=decoded[pc];')
 text=text.replace('initial_frame=initial,frame=frame(),','initial_frame=initial,frame=frame(),strict_before_frame=before,')
 marker="            data=(value&((1<<(8*n))-1)).to_bytes(n,'little');cells.update(enumerate(data,address));accesses.append(['w',pc,address,n,data.hex()])"
 assert marker in text
 text=text.replace(marker,"""            data=(value&((1<<(8*n))-1)).to_bytes(n,'little')
            if pc==B+0x7fc0c48:
                assert not any(data)
                for j,b in enumerate(data):
                    if address+j not in zva_seen:
                        cells[address+j]=b;accesses.append(['w',pc,address+j,1,'00']);zva_seen.add(address+j)
            else:cells.update(enumerate(data,address));accesses.append(['w',pc,address,n,data.hex()])""")
 text=text.replace("        elif op=='paciza':", """        elif op=='dc':
            assert word==0xd50b7423
            if 'cpu_profile'not in c:status=3;missing=word;break
            assert c['cpu_profile']==dict(dczid_el0=4,zva_el1_allowed=True,native_observation=False)
            assert machine.cpr_read(3,3,0,0,7)==4 and machine.reg_read(ar.UC_ARM64_REG_PSTATE)>>2&3==1
            operand=machine.reg_read(GPR[3]);aligned=operand&~63;zva_seen.clear()
            if any(aligned+j not in cells for j in range(64)):status=2;missing=aligned;width=64;break
            events.append(dict(kind='dc_zva',pc=pc,word=word,operand=operand,aligned=aligned,bytes=64))
            try:machine.emu_start(pc,0,count=1)
            except Fault:break
"""+"        elif op=='paciza':")
 ns=dict(vars(raw_oracle));exec(compile(text,__file__+':new-target-CPU','exec'),ns)
 return ns['original'](c,w,d)

def cases(k):
 tree=dt.encode_node({'name':b'device-tree\0'},[dt.encode_node({'name':b'defaults\0',
  'pmap-pv-count':struct.pack('<I',128),'pmap-kern-pv-count':struct.pack('<I',64),'pmap-kern-pv-min':struct.pack('<I',32)})])
 c=dt.fixture(k,tree,tree_address=TREE,sp=SP);c.update(abi(c));c.update(name='software-DT-real-IO-range-dependency',software_profile=7,
  native_boot_admission=False,old_LAB_state_imported=False,successful_callee_services=0,
  software_ABI='void pmap_data_bootstrap(void); explicit32MiB mem_size and unaligned avail_start; raw outputs and cold declarations')
 declare_inputs(k,c)
 for a,data in[(B+0xab9bfb0,struct.pack('<Q',0x2000000)),(B+0x79d90e8,struct.pack('<Q',PA+0x1001))]:admit(c,a,data)
 rows=[copy.deepcopy(c)]
 for a,data in[(B+0x7ad64d0,struct.pack('<QI',0,0)),(B+0x7ad6468,b'\x01'),(B+0x7ad6470,struct.pack('<QQ',COUNT,ROWS)),
  (COUNT,struct.pack('<I',2)),(ROWS,struct.pack('<QQII',PA,ARENA,0x1000,0)+struct.pack('<QQII',PA+0x1000000,PERCPU,1,0))]:admit(c,a,data)
 c['software_SPTM_mapping_ABI']='explicit ready, IO pointer/count0 and two24B PA/VA region rows; no native SPTM inventory'
 c['name']='software-carveouts-missing-raw-arena';rows.append(copy.deepcopy(c))
 admit(c,ARENA,b'\xcc'*0x10000);c['name']='software-carveouts-unknown-DCZVA';rows.append(copy.deepcopy(c))
 c['cpu_profile']=dict(dczid_el0=4,zva_el1_allowed=True,native_observation=False)
 c['name']='software-DCZVA-PTD-list-missing-native-thread';rows.append(copy.deepcopy(c))
 for a,data in[(THREAD,bytes(0x200)),(CPU,bytes(0x600)),(TOPO,bytes(0x78)),(PERCPU,b'\xcc'*0xd00),
  (B+0x7a65250,struct.pack('<Q',TOPO)),(B+0x7ad6490,struct.pack('<QQ',PERCPU,PERCPU+0x4000))]:admit(c,a,data)
 put(c,THREAD+0x1a0,CPU,8);put(c,THREAD+0x198,0,8);c['architecture']['tpidr_el1']=THREAD
 c['software_CPU_ABI']='explicit caller thread/CpuData and raw perCPU storage, cpu index0/physical id0; no SPTM CPU-id response'
 c['name']='software-PTD-perCPU-real-SPTM-entry-boundary';rows.append(copy.deepcopy(c))
 return rows

def reference(lib,c):
 cells=memory(c['blocks']);accesses=[];strict=[];events=[];calls=[]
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
  if kind==8:
   assert operand==0xd538d088
   known='tpidr_el1'in c['architecture'];event=dict(kind=kind,pc=pc,operand=operand,known=known)
   if known:event['value']=c['architecture']['tpidr_el1'];out[0]=event['value']
   else:strict.append([3,pc,operand,0])
   events.append(event);return int(known)
  assert kind==10 and pc==B+0x7fc0c48
  if 'cpu_profile'not in c:strict.append([3,pc,0xd50b7423,0]);return 0
  assert c['cpu_profile']==dict(dczid_el0=4,zva_el1_allowed=True,native_observation=False)
  aligned=operand&~63
  if any(aligned+j not in cells for j in range(64)):out[0]=2;strict.append([2,pc,aligned,64]);return 0
  events.append(dict(kind='dc_zva',pc=pc,word=0xd50b7423,operand=operand,aligned=aligned,bytes=64))
  for j in range(64):assert write(None,pc,aligned+j,1,0)
  return 1
 @Invoke
 def invoke(_,p,out):
  q=p.contents;calls.append(vr.pl.serial(q));out.contents.status=4;out.contents.stop=q.target;out.contents.missing=q.target
  strict.append([4,q.target,q.target,0]);return 0
 bus=Bus(None,read,read,write,action)
 # The original/C tree initializer writes the globals on this same Bus.
 x=[0]*31;x[8:10]=[c['tree_address'],c['tree_size']];x[30]=dt.PUBLISHED;dr=dt.Result()
 lib.vm_secure_dt_reference(C.byref(bus),dt.INIT,(U*31)(*x),c['sp'],dt.PUBLISHED,7,invoke,None,C.byref(dr));assert not dr.status
 r=Result();lib.vm_pmap_boot_data_reference(C.byref(bus),c['entry'],(U*31)(*c['registers']),c['sp'],c['registers'][30],7,invoke,None,C.byref(r))
 if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
 return dict(status=r.status,stop=r.stop,result=vr.pl.serial(r),strict=strict,architecture_events=events,accesses=accesses,calls=calls,Device=[],
  blocks=[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in c['blocks']])

def compare(c,t,g,out):
 private=lambda a:any(lo<=a<hi for lo,hi in c['private_ranges'])
 def beats(rows):return[[m,pc,a+j,min(8,n-j),data[2*j:2*(j+min(8,n-j))]]for m,pc,a,n,data in rows if not private(a)for j in range(0,n,8)]
 ta,ga=beats(t['accesses']),beats(g['accesses']);tm,gm=memory(t['blocks']),memory(g['blocks']);difference={}
 if ta!=ga:
  j=next((j for j,(x,y)in enumerate(zip(ta,ga))if x!=y),min(len(ta),len(ga)));difference=dict(index=j,original=ta[max(0,j-2):j+8],C=ga[max(0,j-2):j+8],counts=[len(ta),len(ga)])
 ram=[hex(a)for a in tm if not private(a)and tm[a]!=gm[a]]
 save(out/(c['name']+'-difference.json'),dict(accesses=difference,RAM=ram[:24],original_strict=t['strict'],C_strict=g['strict'],original_events=t['architecture_events'],C_events=g['architecture_events']))
 assert not difference and not ram,(c['name'],difference,ram[:10])
 assert(t['status'],t['stop'],t['strict'])==(g['status'],g['stop'],g['strict']),(t['strict'],g['strict'])
 assert t['architecture_events']==g['architecture_events']and not t['Device']and not g['Device']
 p=g['result']['pending']
 if p['target']:
  q=t['pending'][-1];assert(p['pc'],p['target'],p['return_pc'])==(q['pc'],q['target'],q['return_pc'])
  for j in range(8):
   if p['defined_argument_mask']&(1<<j):assert p['arguments'][j]==t['frame']['x'][j]
 assert not g['result']['returned']
 return dict(name=c['name'],status='PASS_STRICT',new_original_words=t['instructions'],stop=hex(t['stop']),strict=t['strict'],
  ordered_public_accesses=len(ta),applicable_RAM_bytes=sum(not private(a)for a in tm),DC_ZVA=sum(e.get('kind')=='dc_zva'for e in g['architecture_events']))

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
 p.add_argument('--output',type=Path,default=Path('../../pmap-boot-data'));p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C');a=p.parse_args();out=a.output;out.mkdir(parents=True,exist_ok=True)
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='real pmap_data_bootstrap consumes same-Bus DT plus explicit memory/mapping ABI, produces allocation plan and initialized PTD list, reaches actual perCPU/SPTM dependency',
  expected='IO globals missing, arena write missing, explicit unknown DC ZVA, missing current thread, actual SPTM selector0x13 boundary in separate inputs',
  reject='any ordered public access, complete applicable RAM, architecture, strict or return/pending mismatch; any prefilled arrays or successful allocator/SPTM service',old_LAB_imported=False,old_guest_scopes_reexecuted=0))
 k=KC(a.kernel);w,d,src=bind(k)
 if not(out/'source.json').exists():save(out/'source.json',src)
 ip=out/'inputs.json.gz'
 if not ip.exists():compressed(ip,cases(k))
 inputs=load(ip);targets=[]
 # One changed-input ADT initializer. Reuse its ordered read proof across the
 # five distinct new pmap inputs; never rerun this unchanged prefix.
 initpath=out/'DT-initializer-target.json.gz'
 if not initpath.exists():
  first=inputs[0];z=copy.deepcopy(first);z.update(entry=dt.INIT,stop_pc=dt.PUBLISHED);z['registers']=[0]*31;z['registers'][8:10]=[z['tree_address'],z['tree_size']];z['registers'][30]=dt.PUBLISHED
  compressed(out/'DT-initializer-input.json.gz',z);compressed(initpath,original(z,w,d))
 prefix=load(initpath)
 from early_map_inventory_check import replay_read_proof
 for c in inputs:
  tp=out/(c['name']+'-target.json.gz')
  if not tp.exists():
   z=copy.deepcopy(c);proof=replay_read_proof(z,prefix['accesses']);save(out/(c['name']+'-DT-read-proof.json'),dict(passed=True,accesses=proof,old_prefix_executed=0))
   t=original(z,w,d);t['accesses']=prefix['accesses']+t['accesses'];t['initializer_words_reused']=prefix['instructions'];compressed(tp,t)
  targets.append(load(tp))
 if a.targets_only:print([dict(name=c['name'],words=t['instructions'],strict=t['strict'])for c,t in zip(inputs,targets)]);return
 co=out/a.reference_name;co.mkdir(exist_ok=True);so=co/'reference.so'
 build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(HERE/'pmap_boot_data.c'),str(HERE/'secure_dt.c'),str(HERE/'arm_vm_handoff.c'),'-o',str(so)],capture_output=True,text=True)
 (co/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
 lib=C.CDLL(str(so.resolve()));sig=[C.POINTER(Bus),U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p]
 lib.vm_pmap_boot_data_reference.argtypes=sig+[C.POINTER(Result)];lib.vm_secure_dt_reference.argtypes=sig+[C.POINTER(dt.Result)]
 checks=[]
 for c,t in zip(inputs,targets):
  cp=co/(c['name']+'-C.json.gz')
  if not cp.exists():compressed(cp,reference(lib,c))
  checks.append(compare(c,t,load(cp),co))
 result=dict(status='PASS_PMAP_DATA_BOOTSTRAP',rows=checks,new_original_words=sum(t['instructions']for t in targets)+prefix['instructions'],initializer_words_executed_once=prefix['instructions'],old_LAB_imported=False,successful_callee_services=0)
 save(out/'checks.json',result);save(co/'checks.json',result);print(result)
if __name__=='__main__':main()
