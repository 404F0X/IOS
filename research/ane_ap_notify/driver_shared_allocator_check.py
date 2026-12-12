"""Only new AP DeviceMemoryManager release and outer typed-producer scopes."""
from __future__ import annotations
import argparse,ctypes as C,subprocess
from pathlib import Path
import driver_handshake as original
import driver_shared_allocator as model
from mmu_runtime_callbacks_check import load,save
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,compressed
from mmu_runtime_device_chain_check import plain
from mmu_runtime_environment_check import Call,Invoke
from mmu_runtime_thread_svc_check import beats
B=original.B
class Result(C.Structure):
 _fields_=[(n,U)for n in 'value stop missing width reads writes actions calls coalesces'.split()]+[('pending',Call),('status',C.c_uint),('returned',C.c_uint)]
def main():
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument('--output',type=Path,default=Path('../../ane-driver-shared-allocator'))
 p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
 p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C')
 a=p.parse_args();out=a.output;out.mkdir(parents=True,exist_ok=True);d=Path(__file__).parent
 receipts=[out.parent/x/'source.json'for x in('ane-driver-handshake','typed-iomalloc-type','typed-iomalloc-allocator')]
 words={}
 for path in receipts:
  for pc,raw in load(path)['words']:
   pc=int(pc,16);raw=bytes.fromhex(raw)
   if pc in words:assert words[pc]==raw
   words[pc]=raw
 if not(out/'source.json').exists():
  k=original.KC(a.kernel)
  for lo,hi in model.WINDOWS:
   for pc in range(B+lo,B+hi,4):words[pc]=k.word(pc)[0]
  save(out/'source.json',dict(kernel=str(a.kernel),receipts=list(map(str,receipts)),windows=model.WINDOWS,
   words=[[hex(pc),raw.hex()]for pc,raw in words.items()],class_name='DeviceMemoryManager',
   hypothesis='typed outer producer and real release/coalescing mutate own Bus then stop on true missing typed/heap/slab input',
   old_cases_replayed=0,native_Bus_modified=False,allocation_free_success_services=0))
 else:words={int(pc,16):bytes.fromhex(raw)for pc,raw in load(out/'source.json')['words']}
 # Bind strict entry's original word so Unicorn reaches its code hook rather
 # than raising an earlier unmapped instruction-fetch diagnostic.
 absent=model.STRICT-words.keys()
 if absent:
  k=original.KC(a.kernel);source=load(out/'source.json')
  if not(out/'source-before-strict-entry-binding.json').exists():save(out/'source-before-strict-entry-binding.json',source)
  for pc in absent:words[pc]=k.word(pc)[0]
  source['words']=[[hex(pc),raw.hex()]for pc,raw in words.items()]
  source['strict_entry_word_binding']=list(map(hex,sorted(model.STRICT)));save(out/'source.json',source)
 cases=model.cases();compressed(out/'inputs.json.gz',[original.encode_case(c)for c in cases]);targets={}
 for c in cases:
  path=out/(c['name']+'-target.json.gz')
  if not path.exists():compressed(path,original.run_case(c,words,strict_callees=model.STRICT))
  targets[c['name']]=load(path)
 if a.targets_only:
  print({c['name']:(targets[c['name']]['instructions'],hex(targets[c['name']]['stop']))for c in cases});return
 cdir=out/a.reference_name;cdir.mkdir(exist_ok=True);libpath=cdir/'reference.so'
 sources=[d/'driver_shared_allocator.c',d/'driver_handshake_allocator.c',d/'driver_handshake_alloc.c',d/'driver_handshake.c',d.parent/'typed_heap/iomalloc_type.c',d.parent/'typed_heap/iomalloc_allocator.c']
 build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*map(str,sources),'-o',str(libpath)],capture_output=True,text=True)
 (cdir/'build.log').write_text(build.stdout+build.stderr);assert build.returncode==0,build.stderr
 fn=C.CDLL(str(libpath.resolve())).driver_shared_allocator_reference
 fn.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,Invoke,C.c_void_p,C.POINTER(Result)];reports=[]
 def stack(a):return original.STACK<=a<original.STACK+0x2000
 for c in cases:
  name=c['name'];t=targets[name];cache=cdir/(name+'-C-target.json.gz')
  blocks=[(r['address'],bytearray(r['data']))for r in c['blocks']];accesses=[];errors=[];forwarded=[]
  def locate(address,width):
   for base,data in blocks:
    if base<=address and address+width<=base+len(data):return data,address-base
   raise KeyError((address,width))
  @Read
  def read(_,pc,address,width,value):
   try:
    data,off=locate(address,width);raw=bytes(data[off:off+width]);value[0]=int.from_bytes(raw,'little');accesses.append(['r',pc,address,width,raw.hex()]);return 1
   except KeyError:return 0
   except Exception as e:errors.append(repr(e));return 0
  @Write
  def write(_,pc,address,width,value):
   try:
    data,off=locate(address,width);raw=value.to_bytes(width,'little');data[off:off+width]=raw;accesses.append(['w',pc,address,width,raw.hex()]);return 1
   except KeyError:return 0
   except Exception as e:errors.append(repr(e));return 0
  @Action
  def action(*args):errors.append('unexpected architectural action');return 0
  @Invoke
  def invoke(_,call,result):
   forwarded.append(plain(call.contents));result.contents.stop=call.contents.target;result.contents.status=4;return 0
  if cache.exists():o=load(cache)
  else:
   result=Result();bus=Bus(None,read,read,write,action)
   status=fn(C.byref(bus),c['entry'],(U*31)(*c['registers']),c['sp'],invoke,None,C.byref(result))
   o=dict(status=status,result=plain(result),accesses=accesses,errors=errors,forwarded=forwarded,
    final_blocks=[dict(address=base,data=bytes(data).hex())for base,data in blocks]);compressed(cache,o)
  r=o['result'];expected=[z for z in t['accesses']if not stack(z[2])]
  difference={}
  if beats(o['accesses'])!=beats(expected):
   x,y=beats(o['accesses']),beats(expected);i=next((i for i,(u,v)in enumerate(zip(x,y))if u!=v),min(len(x),len(y)))
   difference=dict(index=i,C=x[max(0,i-3):i+4],original=y[max(0,i-3):i+4],C_count=len(x),original_count=len(y))
  save(cdir/(name+'-comparison.json'),dict(stop=r['stop'],original_stop=t['stop'],difference=difference))
  assert not o['errors'],o['errors'];assert o['status']==r['status']==t['status'],(name,r,t['status'])
  assert r['stop']==t['stop'],(name,'stop',r,t['stop'])
  if t['status']:assert(r['missing'],r['width'])==tuple(t['strict'][-1][2:]),(name,r,t['strict'])
  else:assert r['returned']and r['value']==t['registers'][0],(name,'return value',r,t['registers'][0])
  assert not difference,(name,difference)
  assert [b for b in o['final_blocks']if not stack(b['address'])]==[b for b in t['final_blocks']if not stack(b['address'])],(name,'all nonstack RAM')
  assert r['reads']==sum(z[0]=='r'for z in o['accesses'])and r['writes']==sum(z[0]=='w'for z in o['accesses'])
  assert not t['events']and not t['Device']and r['actions']==0
  if t['stop']in model.STRICT:
   pending=r['pending'];assert pending['target']==t['stop']
   for i in range(8):
    if pending['defined_argument_mask']&(1<<i):assert pending['arguments'][i]==t['registers'][i],(name,'actual callee ABI',i)
   assert pending['return_pc']==t['registers'][30],(name,'actual callee LR')
  reports.append(dict(name=name,instructions=t['instructions'],stop=hex(r['stop']),missing=hex(r['missing']),width=r['width'],
   returned=bool(r['returned']),value=hex(r['value']),reads=r['reads'],writes=r['writes'],coalesces=r['coalesces'],
   complete_nonstack_RAM_bytes=sum(len(b['data'])//2 for b in o['final_blocks']if not stack(b['address'])),status='PASS'))
 checks=dict(status='PASS_AP_DEVICE_MEMORY_MANAGER_TYPED_PRODUCER_RELEASE',cases=reports,cases_count=len(reports),
  new_original_instructions=sum(r['instructions']for r in reports),old_cases_replayed=0,native_Bus_modified=False,
  allocation_free_success_services=0,
  excluded_fetch_binding_diagnostic='merge-next-zero-zone-to-real-slab-lookup-target.json.gz; 64 words, entry code not yet mapped',
  accepted_targets_saved_before_C=True,comparison_scope='complete nonstack RAM/ordered accesses and exact function ABI return/strict stop')
 save(out/'checks.json',checks);print(checks)
if __name__=='__main__':main()
