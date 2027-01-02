"""New kheap hash producer ABIs and same-Bus allocator read; old cases cached."""
from __future__ import annotations
import argparse,copy,ctypes as C,struct,subprocess,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'ane_ap_notify'))
import driver_handshake as helper
from mmu_runtime_callbacks_check import load,save
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,compressed
from mmu_runtime_environment_check import Call,Invoke
from mmu_runtime_device_chain_check import plain
from mmu_runtime_thread_svc_check import beats
from iomalloc_allocator_check import Result as AllocatorResult
import unicorn as uc
from unicorn import arm64_const as ar
B=helper.B;HEAP=B+0x7a93b10;RET=helper.RET;STACK=helper.STACK
WINDOWS=((0x872f9c4,0x872fb98),(0x8085140,0x8085174))
class Result(C.Structure):
 _fields_=[(n,U)for n in 'value stop missing width reads writes actions calls heap selected_parent hash'.split()]+[('pending',Call),('status',C.c_uint),('returned',C.c_uint)]
def cases():
 def base(name,entry):
  c=dict(name=name,entry=B+entry,registers=[0]*30+[RET],sp=STACK+0x400,
   blocks=[dict(address=STACK,data=bytes([0xcc])*0x2000)],
   software_ABI=True,source='fresh function-component material; not native AP heap/startup/entropy')
  # Interior epilogue's actual saved outer LR, not a synthesized CPU bank.
  row=c['blocks'][0];d=bytearray(row['data']);d[0x428:0x430]=RET.to_bytes(8,'little');row['data']=bytes(d)
  c['registers'][0]=HEAP;c['registers'][19]=HEAP;return c
 def add(c,a,n,v):c['blocks'].append(dict(address=a,data=v.to_bytes(n,'little')))
 rows=[]
 c=base('startup-default-parent-zstart-missing',0x872facc);add(c,HEAP+0x10,1,3);rows.append(c)
 c=base('startup-explicit-parent-to-permanent-CPU',0x872facc)
 for a,n,v in((HEAP+0x10,1,3),(HEAP+0x16,2,0xcccc),(HEAP+0x12,2,0xcccc),
  (B+0x79d699e,2,0x123),(B+0x79d6998,1,3),(B+0x79d699a,2,0x42)):add(c,a,n,v)
 rows.append(c)
 for name,cache in(('post-stats-missing-entropy',0),('post-stats-own-cache-to-parent-missing',0x123456789abcdef0)):
  c=base(name,0x872fa24)
  for a,n,v in((B+0x79d1a20,2,12),(B+0x79d1a24,2,2),(B+0xabe98e0,8,cache)):add(c,a,n,v)
  rows.append(c)
 c=base('hash-tail-missing-range-count',0x872fa88);c['registers'][0]=0xfedcba987654abcd;rows.append(c)
 for name,random,ranges in(('hash-tail-direction-set-to-allocator-zstart',0xfedcba987654abcd,3),
  ('hash-tail-direction-clear-to-allocator-zstart',0x1234000000000000,7)):
  c=base(name,0x872fa88);c['registers'][0]=random;c['registers'][20]=B+0x79d7528
  for a,n,v in((B+0x79d6670,4,ranges),(HEAP+0x14,2,0xcccc),(HEAP+0x18,8,0xcccccccccccccccc),
   (B+0x79d7530,8,B+0x12345678)):add(c,a,n,v)
  c['consumer']=dict(entry=B+0x8026c54,arguments=[HEAP,0x10,0xd1004,0],return_pc=RET)
  c['entropy_source']='explicit post-early_random X0 function ABI sample; native entropy has no input/default'
  rows.append(c)
 return rows
def original(c,words):
 m=uc.Uc(uc.UC_ARCH_ARM64,uc.UC_MODE_ARM);pages=set()
 def mapped(a,data):
  for p in range(a&~4095,(a+len(data)+4095)&~4095,4096):
   if p not in pages:m.mem_map(p,4096);pages.add(p)
  m.mem_write(a,data)
 for a,data in words.items():mapped(a,data)
 for row in c['blocks']:mapped(row['address'],row['data'])
 mapped(RET,b'\xc0\x03\x5f\xd6')
 for reg,v in zip(helper.GPR,c['registers']):m.reg_write(reg,v)
 m.reg_write(ar.UC_ARM64_REG_SP,c['sp']);accesses=[];events=[];trace=[];out={}
 def halt(pc,status,missing=0,width=0):out.update(stop=pc,status=status,missing=missing,width=width);m.emu_stop()
 def backed(a,n):return any(r['address']<=a and a+n<=r['address']+len(r['data'])for r in c['blocks'])
 def code(_,pc,n,user):
  if pc==RET:halt(pc,0);return
  if pc==B+0x81383c4:halt(pc,4);return
  raw=words.get(pc)
  if raw is None:halt(pc,4,pc);return
  word=int.from_bytes(raw,'little');trace.append(pc)
  if word in(0xd503237f,0xd50323ff):m.reg_write(ar.UC_ARM64_REG_PC,pc+4)
  elif word==0xd65f0fff:m.reg_write(ar.UC_ARM64_REG_PC,m.reg_read(helper.GPR[30]))
  elif word==0xd538d099:halt(pc,3,word,8)
 def read(_,access,a,n,v,user):
  pc=m.reg_read(ar.UC_ARM64_REG_PC)
  if not backed(a,n):halt(pc,1,a,n);return
  accesses.append(['r',pc,a,n,bytes(m.mem_read(a,n)).hex()])
 def write(_,access,a,n,v,user):
  pc=m.reg_read(ar.UC_ARM64_REG_PC)
  if not backed(a,n):halt(pc,2,a,n);return
  accesses.append(['w',pc,a,n,(v&((1<<(8*n))-1)).to_bytes(n,'little').hex()])
 def invalid(_,access,a,n,v,user):halt(m.reg_read(ar.UC_ARM64_REG_PC),1,a,n);return False
 m.hook_add(uc.UC_HOOK_CODE,code);m.hook_add(uc.UC_HOOK_MEM_READ,read);m.hook_add(uc.UC_HOOK_MEM_WRITE,write);m.hook_add(uc.UC_HOOK_MEM_INVALID,invalid)
 try:m.emu_start(c['entry'],0,count=4000)
 except uc.UcError:
  if not out:raise
 assert out,('budget',c['name'])
 return dict(**out,instructions=len(trace),trace=trace,accesses=accesses,events=events,
  registers=[m.reg_read(r)for r in helper.GPR],sp=m.reg_read(ar.UC_ARM64_REG_SP),
  final_blocks=[dict(address=r['address'],data=bytes(m.mem_read(r['address'],len(r['data']))).hex())for r in c['blocks']],
  PAC='explicit opaque software caller-return ABI, not native PAC authentication')
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Path('../../typed-allocator-hash-producer'))
 p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
 p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C')
 a=p.parse_args();out=a.output;out.mkdir(exist_ok=True,parents=True);d=Path(__file__).parent
 if not(out/'source.json').exists():
  k=helper.KC(a.kernel);words={}
  from rebind_21g93 import commands
  compiled_id=None
  for cmd,pos,length in commands(k.raw,k.members['com.apple.kernel']['header']):
   if cmd!=0x19:continue
   segment,address,size,file,filesize=struct.unpack_from('<16sQQQQ',k.raw,pos+8)
   if address<=HEAP+0x10<address+filesize:
    off=file+HEAP+0x10-address
    compiled_id=dict(address=hex(HEAP+0x10),file_offset=hex(off),segment=segment.rstrip(b'\0').decode(),value=k.raw[off],
     source='actual KC declaration; live hash zero bytes not admitted')
  assert compiled_id and compiled_id['value']==3
  for pc,raw in load(out.parent/'typed-iomalloc-allocator/source.json')['words']:words[int(pc,16)]=bytes.fromhex(raw)
  for lo,hi in WINDOWS:
   for pc in range(B+lo,B+hi,4):words[pc]=k.word(pc)[0]
  words[B+0x81383c4]=k.word(B+0x81383c4)[0]
  table=load(out.parent/'typed-startup-cursor/table-format8.json.gz');fields={int(r['field'],16):r for r in table}
  decl=(out.parent/'typed-startup-cursor/input-table.bin').read_bytes()
  records=[]
  for address in(B+0xac6fdc8,B+0xac6fe58):
   sub,rank=struct.unpack_from('<II',decl,address-(B+0xac6f258));records.append(dict(address=hex(address),subsystem=sub,rank=rank,
    callback=fields[address+8]['format8'],argument=fields[address+16]['format8']if address+16 in fields else None))
  assert records[0]['callback']['target']==B+0x872facc and records[0]['argument']['target']==HEAP
  assert(records[0]['subsystem'],records[0]['rank'])==(7,0x7fffffff)
  save(out/'source.json',dict(kernel=str(a.kernel),windows=WINDOWS,writer=hex(B+0x872faac),startup_records=records,
   compiled_heap_id=compiled_id,
   functions=[k.function(B+pc,'com.apple.kernel')for pc in(0x872f9c4,0x872facc)],
   words=[[hex(pc),raw.hex()]for pc,raw in words.items()],public_sources=['kalloc.c:3208..3258','kalloc.h:181..187','vm_kern.c:664..669'],
   metadata_from_existing_receipts_only=True,foreign_RAM_imported=False,native_entropy_supplied=False))
 else:words={int(pc,16):bytes.fromhex(raw)for pc,raw in load(out/'source.json')['words']}
 rows=cases();compressed(out/'inputs.json.gz',[helper.encode_case(c)for c in rows]);targets={}
 for c in rows:
  path=out/(c['name']+'-target.json.gz')
  if not path.exists():compressed(path,original(c,words))
  first=load(path);last=first
  if 'consumer'in c:
   consumer=c['consumer'];new=dict(c,name=c['name']+'-actual-kalloc-read',entry=consumer['entry'],
    registers=consumer['arguments']+[0]*26+[RET],blocks=[dict(address=r['address'],data=bytes.fromhex(r['data']))for r in first['final_blocks']])
   compressed(out/(new['name']+'-input.json.gz'),helper.encode_case(new));path=out/(new['name']+'-target.json.gz')
   if not path.exists():compressed(path,original(new,words))
   last=load(path)
  targets[c['name']]=(first,last)
 if a.targets_only:
  print({c['name']:dict(words=sum(t['instructions']for t in targets[c['name']])if 'consumer'in c else targets[c['name']][0]['instructions'],stop=hex(targets[c['name']][-1]['stop']))for c in rows});return
 cdir=out/a.reference_name;cdir.mkdir(exist_ok=True);lib=cdir/'reference.so'
 build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(d/'allocator_hash_producer.c'),str(d/'iomalloc_allocator.c'),'-o',str(lib)],capture_output=True,text=True)
 (cdir/'build.log').write_text(build.stdout+build.stderr);assert build.returncode==0,build.stderr
 dll=C.CDLL(str(lib.resolve()));fn=dll.allocator_hash_producer_reference;fn.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,Invoke,C.c_void_p,C.POINTER(Result)]
 allocate=dll.iomalloc_allocator_reference;allocate.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,Invoke,C.c_void_p,C.POINTER(AllocatorResult)]
 def stack(a):return STACK<=a<STACK+0x2000
 reports=[]
 for c in rows:
  name=c['name'];first,last=targets[name];path=cdir/(name+'-C-target.json.gz')
  blocks=[(r['address'],bytearray(r['data']))for r in c['blocks']];accesses=[];events=[];errors=[]
  def locate(a,n):
   for base,data in blocks:
    if base<=a and a+n<=base+len(data):return data,a-base
   raise KeyError((a,n))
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
  def action(_,kind,pc,operand,value):
   if(kind,pc,operand)==(8,B+0x8085170,0xd538d099):return 0
   errors.append(('unexpected architecture',kind,pc,operand));return 0
  if path.exists():observed=load(path)
  else:
   bus=Bus(None,read,read,write,action);r=Result();fn(C.byref(bus),c['entry'],(U*31)(*c['registers']),RET,Invoke(),None,C.byref(r));end=r;ar_result=None
   if 'consumer'in c and r.returned:
    consumer=c['consumer'];ar_result=AllocatorResult();allocate(C.byref(bus),consumer['entry'],(U*4)(*consumer['arguments']),RET,Invoke(),None,C.byref(ar_result));end=ar_result
   observed=dict(producer=plain(r),allocator=plain(ar_result)if ar_result is not None else None,status=end.status,stop=end.stop,missing=end.missing,width=end.width,
    accesses=accesses,events=events,errors=errors,final_blocks=[dict(address=base,data=bytes(data).hex())for base,data in blocks]);compressed(path,observed)
  sequence=first['accesses']+(last['accesses']if 'consumer'in c else[]);expected=[z for z in sequence if not stack(z[2])]
  diff={}
  if beats(observed['accesses'])!=beats(expected):
   x,y=beats(observed['accesses']),beats(expected);i=next((i for i,(u,v)in enumerate(zip(x,y))if u!=v),min(len(x),len(y)))
   diff=dict(index=i,C=x[max(0,i-3):i+4],original=y[max(0,i-3):i+4],C_count=len(x),original_count=len(y))
  save(cdir/(name+'-comparison.json'),dict(difference=diff,C_stop=hex(observed['stop']),original_stop=hex(last['stop'])))
  assert not observed['errors'],observed['errors'];assert not diff,(name,diff)
  assert tuple(observed[n]for n in('status','stop','missing','width'))==tuple(last[n]for n in('status','stop','missing','width')),(name,observed,last)
  assert [z for z in observed['final_blocks']if not stack(z['address'])]==[z for z in last['final_blocks']if not stack(z['address'])],(name,'complete nonstack RAM')
  assert not observed['events']and not first['events']and not last['events']
  r=observed['producer'];allocator=observed['allocator'];reads=r['reads']+(allocator['reads']if allocator else 0);writes=r['writes']+(allocator['writes']if allocator else 0)
  assert reads==sum(z[0]=='r'for z in observed['accesses'])and writes==sum(z[0]=='w'for z in observed['accesses'])
  if not first['status']:assert r['returned']and r['value']==first['registers'][0]
  if allocator:assert first['status']==0 and last['stop']==B+0x8026c7c and allocator['heap']==HEAP
  reports.append(dict(name=name,status='PASS',instructions=first['instructions']+(last['instructions']if allocator else 0),reads=reads,writes=writes,
   producer_stop=hex(r['stop']),stop=hex(last['stop']),missing=hex(last['missing']),width=last['width'],hash=hex(r['hash']),
   nonstack_RAM_bytes=sum(len(z['data'])//2 for z in observed['final_blocks']if not stack(z['address'])),actual_allocator_connected=bool(allocator)))
 checks=dict(status='PASS_KHEAP_HASH_PRODUCER_AND_REAL_ALLOCATOR_READ',cases=reports,new_original_instructions=sum(r['instructions']for r in reports),
  old_cases_replayed=0,native_entropy_values_supplied=0,allocation_success_services=0,foreign_RAM_imported=False)
 save(out/'checks.json',checks);print(checks)
if __name__=='__main__':main()
