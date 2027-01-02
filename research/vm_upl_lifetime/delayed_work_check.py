"""Resume only the saved delayed-work callee; new explicit record-body ABIs."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'ane_ap_notify'))
from driver_shared_resource import B,KC,STACK,SP,original,encode
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from mmu_runtime_callbacks_check import load,save
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,compressed
from mmu_runtime_device_chain_check import plain
from mmu_runtime_environment_check import Call,Invoke
ENTRY=B+0x811097c;STEP=B+0x8110a1c;NEXT=B+0x8110a10
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in 'value stop missing width reads writes actions object thread work page mask local_free'.split()]+[
  ('status',C.c_uint),('returned',C.c_uint),('reached_record_boundary',C.c_uint)]
def memory(blocks):return {r['address']+i:v for r in blocks for i,v in enumerate(bytes.fromhex(r['data']))}
def put(c,address,n,value):
 r=next(r for r in c['blocks']if r['address']<=address and address+n<=r['address']+len(bytes.fromhex(r['data'])))
 data=bytearray.fromhex(r['data']);off=address-r['address'];data[off:off+n]=(value&((1<<(8*n))-1)).to_bytes(n,'little');r['data']=data.hex()
def cases(parent):
 t=load(parent/'absent-reaches-delayed-work-target.json.gz');f=t['frame'];assert f['pc']==ENTRY
 c=dict(name='actual-abort-delayed-callee',entry=ENTRY,registers=list(f['x']),sp=f['sp'],initial_nzcv=f['nzcv']<<28,
  initial_q=f['q'],blocks=copy.deepcopy(t['blocks']),boundaries=[],profile=0,
  source='exact retained abort-produced current Bus Frame/RAM, original CPU remains unknown')
 rows=[c];cells=memory(c['blocks']);work=f['x'][2];page=int.from_bytes(bytes(cells[work+j]for j in range(8)),'little')
 mask=int.from_bytes(bytes(cells[work+8+j]for j in range(4)),'little');assert mask==0x308
 # Registers/data below are a separate declared internal-call ABI, not a
 # claim that the native queue lock or missing thread has been produced.
 def body(name,mask=None,state=None,flags=None):
  r=copy.deepcopy(c);r.update(name=name,entry=STEP,sp=f['sp']-0x70,boundaries=[NEXT],
   source='new explicit single-record body ABI; omitted queue lock/current-thread producer, no ownership claim')
  x=r['registers'];x[20]=f['x'][3];x[22]=0;x[24]=work+8;x[25]=0x14;x[26]=0xaaaaaaab;x[27]=B+0x79d8000;x[28]=B+0xab81000;x[21]=B+0xab81e08
  put(r,r['sp']+0xc,4,f['x'][1])
  if mask is not None:put(r,work+8,4,mask)
  if state is not None:put(r,page+0x24,4,state)
  if flags is not None:put(r,page+0x2c,4,flags)
  return r
 rows.append(body('actual-record-explicit-postlock-body'))
 for name,mask,state,flags in[
  ('free-priority-over-page-bits',0xf04,None,None),
  ('unwire-free-queueit-false',5,None,None),
  ('wire-priority-over-unwire',3,None,None),
  ('throttle-priority',0x82,None,None),
  ('phantom-priority',0x8002,None,None),
  ('deactivate-priority-over-activate',0x18,None,None),
  ('speculate-pending',0x20,None,None),
  ('lru-pending',0x40,None,None),
  ('queues-remove-already-pageout',0x2000,0x70000,None),
  ('activate-already-active',8,0xa0000,None),
  ('move-already-pageout',0x1000,0x70000,None),
  ('set-reference-clear-busy',0xa00,None,None),
  ('set-reference-wins-clear',0xc00,None,None),
  ('clear-reference',0x400,0x0402cccc,None),
  ('clear-busy-no-waiter',0x300,None,1),
  ('clear-busy-waiter-real-wakeup',0x300,None,3),
  ('cleaned-missing-page-array',0x4000,None,None)]:rows.append(body(name,mask,state,flags))
 return rows
def reference(lib,c):
 cells=memory(c['blocks']);accesses=[];strict=[];calls=[];errors=[]
 @Read
 def read(_,pc,a,n,value):
  if any(a+j not in cells for j in range(n)):strict.append([1,pc,a,n]);return 0
  data=bytes(cells[a+j]for j in range(n));value[0]=int.from_bytes(data,'little');accesses.append(['r',pc,a,n,data.hex()]);return 1
 @Write
 def write(_,pc,a,n,value):
  if any(a+j not in cells for j in range(n)):strict.append([2,pc,a,n]);return 0
  data=value.to_bytes(n,'little');cells.update(enumerate(data,a));accesses.append(['w',pc,a,n,data.hex()]);return 1
 @Action
 def action(_,kind,pc,operand,value):
  if(kind,pc,operand)!=(8,B+0x81109b0,0xd538d093):errors.append([kind,pc,operand])
  strict.append([3,pc,operand,0]);return 0
 @Invoke
 def invoke(_,ptr,result):
  c=ptr.contents;calls.append(plain(c));r=result.contents;r.status=4;r.stop=c.target;r.missing=c.target;r.returned=0
  strict.append([4,c.target,c.target,0]);return 0
 bus=Bus(None,read,read,write,action);r=Result();regs=(U*31)(*c['registers'])
 status=lib.upl_delayed_work_reference(C.byref(bus),c['entry'],regs,c['sp'],c['profile'],invoke,None,C.byref(r))
 return dict(status=status,result=plain(r),accesses=accesses,strict=strict,calls=calls,errors=errors,
  blocks=[dict(address=p['address'],data=bytes(cells[p['address']+j]for j in range(len(bytes.fromhex(p['data'])))).hex())for p in c['blocks']])
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--parent',type=Path,default=Path('../../upl-abort-range'))
 p.add_argument('--output',type=Path,default=Path('../../upl-delayed-work'))
 p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
 p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C');a=p.parse_args()
 a.output.mkdir(exist_ok=True,parents=True);k=KC(a.kernel);cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);words={};decoded={}
 for pc in range(ENTRY,B+0x8110e08,4):
  word=k.word(pc)[0];i=next(cs.disasm(word,pc));words[pc]=word;decoded[pc]=(i.mnemonic,i.op_str)
 if not(a.output/'source.json').exists():
  save(a.output/'experiment.json',dict(hypothesis='actual saved abort work record enters delayed-work and requires its true thread before queue lock; explicit interior ABI exercises real mask precedence/state writes',
   expected='original/C exact ordered accesses/nonprivate RAM/pending helper/fault, no successful pmap/free/wakeup',
   old_abort_inputs_replayed=0,new_native_CPU_values=0,new_queue_inventory=0))
  save(a.output/'source.json',dict(kernel=str(a.kernel),function=k.function(ENTRY,'com.apple.kernel'),parent=str(a.parent/'absent-reaches-delayed-work-target.json.gz'),
   words=[[pc,raw.hex(),*decoded[pc]]for pc,raw in words.items()],native_thread='unknown',public_source='XNU10063.141.1 vm_resident.c:6736..6892 / vm_page.h:1858..1882',
   interior=hex(STEP),record_boundary=hex(NEXT),private_stack='STACK..saved incoming abort SP',old_inputs_replayed=0))
 if not(a.output/'inputs.json.gz').exists():compressed(a.output/'inputs.json.gz',cases(a.parent))
 inputs=load(a.output/'inputs.json.gz')
 for c in inputs:
  path=a.output/(c['name']+'-target.json.gz')
  if not path.exists():
   raw=dict(c,blocks=[dict(address=p['address'],data=bytes.fromhex(p['data']))for p in c['blocks']]);compressed(path,original(raw,words,decoded))
 if a.targets_only:
  print({c['name']:(load(a.output/(c['name']+'-target.json.gz'))['instructions'],hex(load(a.output/(c['name']+'-target.json.gz'))['stop']))for c in inputs});return
 cdir=a.output/a.reference_name;cdir.mkdir(exist_ok=True);libpath=cdir/'reference.so';unit=Path(__file__).with_name('delayed_work.c')
 build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(unit),'-o',str(libpath)],capture_output=True,text=True)
 (cdir/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
 lib=C.CDLL(str(libpath.resolve()));lib.upl_delayed_work_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
 reports=[]
 for c in inputs:
  name=c['name'];path=cdir/(name+'-C.json.gz')
  if not path.exists():compressed(path,reference(lib,c))
  got=load(path);t=load(a.output/(name+'-target.json.gz'));r=got['result'];boundary=t['stop']==NEXT
  def private(a):return STACK<=a<SP
  actual=[z for z in got['accesses']if not private(z[2])];expected=[z for z in t['accesses']if not private(z[2])]
  diff={}
  if actual!=expected:
   i=next((i for i,(x,y)in enumerate(zip(actual,expected))if x!=y),min(len(actual),len(expected)))
   diff=dict(index=i,C=actual[max(0,i-3):i+4],original=expected[max(0,i-3):i+4],C_count=len(actual),original_count=len(expected))
  save(cdir/(name+'-comparison.json'),dict(difference=diff,C_stop=hex(r['stop']),original_stop=hex(t['stop'])))
  assert not got['errors'],got['errors'];assert not diff,(name,diff)
  assert(got['status'],r['stop'])==(0 if boundary else t['status'],t['stop']),(name,'stop',r,t['stop'])
  assert bool(r['reached_record_boundary'])==boundary
  if not boundary:assert got['strict']==t['strict'],(name,'strict',got['strict'],t['strict'])
  gm,tm=memory(got['blocks']),memory(t['blocks']);assert all(v==tm[address]for address,v in gm.items()if not private(address)),(name,'complete nonprivate RAM')
  if r['pending']['target']:
   call=r['pending'];raw=t['pending'][-1];assert(call['pc'],call['target'],call['return_pc'])==(raw['pc'],raw['target'],raw['return_pc']),(name,'pending')
   for j in range(8):
    if call['defined_argument_mask']&(1<<j):assert call['arguments'][j]==t['frame']['x'][j],(name,'actual arg',j)
  assert not t['Device']and not t['events']and not t['architecture_events']and r['actions']==0
  reports.append(dict(name=name,status='PASS',original_words=t['instructions'],retired_words=t['instructions']-(t['status']in(1,2,3)),stop=hex(t['stop']),
   nonprivate_reads=sum(z[0]=='r'for z in actual),nonprivate_writes=sum(z[0]=='w'for z in actual),
   RAM_bytes=sum(not private(address)for address in gm),record_boundary=boundary,mask=hex(r['mask']),pending=hex(r['pending']['target'])))
 checks=dict(status='PASS_UPL_DELAYED_WORK_RECORD_DISPATCH',cases=len(reports),rows=reports,
  new_original_words=sum(r['original_words']for r in reports),new_retired_words=sum(r['retired_words']for r in reports),old_abort_cases_replayed=0,
  successful_callee_services=0,native_CPU_supplied=False,page_queue_inventory_supplied=False)
 save(a.output/'checks.json',checks);print(checks)
if __name__=='__main__':main()
