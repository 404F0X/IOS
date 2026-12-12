"""Actual KC header publication/relocation, fresh immutable firmware image inputs."""
from __future__ import annotations
import argparse,bisect,copy,ctypes as C,inspect,struct,subprocess,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'vm_upl_lifetime'))
import vnode_reference_check as vr
import vnode_pageout_bus_check as oracle
from vnode_reference_check import B,KC,U,Call,Bus,Invoke,Read,Write,Action,load,save,compressed,memory,put
from rebind_21g93 import commands
SET=B+0xa8c8c04;ADJUST=B+0xa8c8880;CHILD=B+0xa8c8620
HEADER=B+0x7004000;RETURN=0x110000;STACK=0x9d00000;SP=STACK+0x7f00
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in'value stop missing width reads writes actions header slide base lowest highest lowest_ro highest_ro members'.split()]+[('status',C.c_uint),('returned',C.c_uint)]

def bind(k):return vr.source(k,[SET,ADJUST,CHILD])

def declare_inputs(k,c,*,members=True,stack=STACK):
 """Only firmware file bytes and raw ABI storage; preserve recipient contents."""
 c.setdefault('blocks',[]);c.setdefault('source_blocks',[])
 ranges=sorted((b['address'],b['address']+len(bytes.fromhex(b['data'])))for b in c['blocks'])
 def add(a,data,proof):
  # Existing recipient bytes retain their ownership; each overlapping source
  # byte is checked against immutable input, never replaced by producer output.
  end=a+len(data);segments=[(a,end)]
  if proof.get('immutable_source'):
   for block in c['blocks']:
    lo=max(a,block['address']);hi=min(end,block['address']+len(block['data'])//2)
    if lo<hi:
     old=bytes.fromhex(block['data'][(lo-block['address'])*2:(hi-block['address'])*2])
     assert old==data[lo-a:hi-a],('immutable source overlap',hex(lo),hex(hi),proof['role'])
  for lo,hi in ranges:
   segments=[piece for x,y in segments for piece in ([(x,min(y,lo))]if x<lo else [])+([(max(x,hi),y)]if y>hi else []) if piece[0]<piece[1]]
  for lo,hi in segments:c['blocks'].append(dict(address=lo,data=data[lo-a:hi-a].hex()))
  ranges.extend(segments);ranges.sort();c['source_blocks'].append(dict(address=a,bytes=len(data),**proof))
 def file(a,off,n,role):
  assert 0<=off<=off+n<=len(k.raw),(role,hex(off),n)
  add(a,k.raw[off:off+n],dict(role=role,file=k.path,file_offset=off,zero_fill=False,immutable_source=True))
 def raw(a,n,role):add(a,bytes([0xcc])*n,dict(role=role,raw_storage=True))
 top=list(commands(k.raw,0));maps=[]
 for cmd,p,length in top:
  if cmd==0x19:
   va,vs,off,fs=struct.unpack_from('<QQQQ',k.raw,p+24)
   if fs:maps.append((va,va+fs,off))
 def mapped(a,n,role):
  for lo,hi,off in maps:
   if lo<=a and a+n<=hi:return file(a,off+a-lo,n,role)
  raise KeyError(('not file-backed',hex(a),n,role))
 def header(a,off,role):file(a,off,32+struct.unpack_from('<I',k.raw,off+20)[0],role)
 header(HEADER,0,'outer MH_FILESET header and load commands')
 mapped(B+0x70305d8,24,'kc_kind2index constant table')
 mapped(B+0x709d1d4,12,'actual __LINKEDIT comparison constant bytes')
 if members:
  for m in k.members.values():
   header(m['va'],m['header'],m['name']+' raw member Mach-O')
   sym=le=None
   for cmd,p,length in commands(k.raw,m['header']):
    if cmd==2:sym=struct.unpack_from('<II',k.raw,p+8)
    elif cmd==0x19 and k.raw[p+8:p+24].split(b'\0')[0]==b'__LINKEDIT':le=p
   if sym and le is not None and sym[1]:
    off,count=sym;va=struct.unpack_from('<Q',k.raw,le+24)[0];fo,fs=struct.unpack_from('<QQ',k.raw,le+40)
    assert fo<=off and off+count*16<=fo+fs,(m['name'],sym)
    file(va+off-fo,off,count*16,m['name']+' actual LC_SYMTAB nlist_64 input')
 for a,n in[(B+0x7ad5400,8),(B+0x7ad5420,8),(B+0x7ad5440,8),(B+0x79d8960,32)]:raw(a,n,'raw unpublished public output storage')
 raw(stack,0x8000,'private software ABI stack')
 # The final sixteen bytes are actual public ABI arguments, not private state.
 sp=stack+0x7f00;put(c,sp,0,8);put(c,sp+8,0,8)
 g=dict(header=HEADER,slide=0,stack=stack,sp=sp,private_ranges=[[stack,sp],[sp+16,stack+0x8000]],members=members)
 c['geometry']=g;c['private_ranges']=g['private_ranges'];return g

def abi(c,entry):
 g=c['geometry'];x=[0]*31;x[30]=RETURN
 if entry==SET:x[:3]=[1,g['header'],g['slide']]
 elif entry==ADJUST:x[:8]=[g['header'],g['slide'],0,B+0x79d8960,B+0x79d8968,B+0x79d8970,B+0x79d8978,0]
 else:raise ValueError(entry)
 return dict(entry=entry,registers=x,sp=g['sp'],initial_q=bytes(512).hex(),initial_nzcv=0x20000000)

def inputs(k):
 base=dict(blocks=[],architecture={},profile=1,software_profile=7,unicorn_cpu_model=3,successful_callee_services=0,
  native_boot_admission=False,native_chained_fixups=False,software_CPU='Unicorn MAX CPU3; PAuth inactive and opaque returns',
  provenance=['new explicit PE_set_kc_header/adjust function ABI; slide0',
   'same immutable21G93 KC file is sole image source; no BSS blanket mapping or completed global state'])
 declare_inputs(k,base)
 out=[]
 for name,entry in[('setter',SET),('adjust',ADJUST)]:
  c=copy.deepcopy(base);c.update(name=name);c.update(abi(c,entry));out.append(c)
 return out

def prepare(k):return inputs(k)[0]

def strict_inputs(base):
 def missing(c,a,n,name):
  c=copy.deepcopy(c);c['name']=name;blocks=[]
  for b in c['blocks']:
   lo=b['address'];data=bytes.fromhex(b['data']);hi=lo+len(data)
   if hi<=a or lo>=a+n:blocks.append(b);continue
   if lo<a:blocks.append(dict(address=lo,data=data[:a-lo].hex()))
   if a+n<hi:blocks.append(dict(address=a+n,data=data[a+n-lo:].hex()))
  c['blocks']=blocks;c['intentional_missing']=[a,n];return c
 a=missing(base[0],HEADER+0x38,8,'setter-missing-first-segment-vmaddr')
 first=next(row for row in base[1]['source_blocks']if row['role'].endswith('raw member Mach-O'))
 b=missing(base[1],first['address']+0x10,4,'adjust-missing-member-ncmds')
 p=copy.deepcopy(base[0]);p.update(name='setter-invalid-kind-panic-dependency');p['registers'][0]=0
 return[a,b,p]

def raw(c,w,d):
 source=inspect.getsource(oracle.raw).replace('range(20000)','range(5000000)')
 # oracle.raw itself builds the unchanged CPU engine; only its finite bound grows.
 source=source.replace("'for _ in range(20000):'","'for _ in range(5000000):'")
 ns=dict(vars(oracle));exec(compile(source,__file__+':actual-CPU','exec'),ns);return ns['raw'](c,w,d)

def reference(lib,c):
 cells=memory(c['blocks']);accesses=[];strict=[];events=[];calls=[]
 @Read
 def read(_,pc,a,n,out):
  if any(a+j not in cells for j in range(n)):strict.append([1,pc,a,n]);return 0
  data=bytes(cells[a+j]for j in range(n));out[0]=int.from_bytes(data,'little');accesses.append(['r',pc,a,n,data.hex()]);return 1
 @Write
 def write(_,pc,a,n,v):
  if any(a+j not in cells for j in range(n)):strict.append([2,pc,a,n]);return 0
  data=(v&((1<<(n*8))-1)).to_bytes(n,'little');cells.update(enumerate(data,a));accesses.append(['w',pc,a,n,data.hex()]);return 1
 @Action
 def action(_,kind,pc,word,out):strict.append([3,pc,word,0]);return 0
 @Invoke
 def invoke(_,p,out):
  calls.append(vr.pl.serial(p.contents));out.contents.status=4;out.contents.stop=p.contents.target;out.contents.missing=p.contents.target;strict.append([4,out.contents.stop,out.contents.missing,0]);return 0
 bus=Bus(None,read,read,write,action);r=Result();lib.vm_kernel_collection_reference(C.byref(bus),c['entry'],(U*31)(*c['registers']),c['sp'],c['registers'][30],7,invoke,None,C.byref(r))
 if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
 return dict(status=r.status,stop=r.stop,result=vr.pl.serial(r),accesses=accesses,strict=strict,architecture_events=events,calls=calls,
  blocks=[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in c['blocks']])

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
 p.add_argument('--output',type=Path,default=Path('../../kernel-collection-producer'));p.add_argument('--setter-only',action='store_true');p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C');a=p.parse_args();out=a.output;out.mkdir(exist_ok=True,parents=True)
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='actual standalone PE_set_kc_header and adjust can publish primary KC/bounds from original firmware Mach-O and symbol bytes',
  expected='setter returns1 and publishes7004000/slide0/base; adjust visits all actual members, produces real bounds and fully returns',reject='any ordered public access/applicableRAM/strict/return/architecture disagreement',
  native_boot_admission=False,native_chained_fixups=False,successful_callee_services=0,CPU='Unicorn CPU3 PAuth inactive opaque returns; profile7',old_passed_scopes_reexecuted=0))
 k=KC(a.kernel);w,d,src=bind(k)
 if not(out/'source.json').exists():save(out/'source.json',src)
 ip=out/'inputs.json.gz'
 if not ip.exists():compressed(ip,inputs(k))
 strictpath=out/'strict-inputs.json.gz'
 if not strictpath.exists():compressed(strictpath,strict_inputs(load(ip)))
 if not(out/'strict-experiment.json').exists():save(out/'strict-experiment.json',dict(hypothesis='missing file input stops at its first real read and invalid public KC kind reaches actual panic dependency',expected='A8C8C78 missing outer vmaddr; A8C8628 missing child ncmds; invalid kind reaches872D078 without successful service',reject='any C versus original strict/access/RAM/pending disagreement',passed_original_scopes_reexecuted=0))
 cases=[c for c in load(ip)+load(strictpath)if not a.setter_only or c['name']=='setter'];targets=[]
 for c in cases:
  tp=out/(c['name']+'-target.json.gz')
  if not tp.exists():compressed(tp,raw(c,w,d))
  t=load(tp);targets.append(t)
 if a.targets_only:print([dict(name=c['name'],instructions=t['instructions'],stop=hex(t['stop']),strict=t['strict'])for c,t in zip(cases,targets)]);return
 co=out/a.reference_name;co.mkdir(exist_ok=True);so=co/'reference.so'
 build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(HERE/'kernel_collection.c'),'-o',str(so)],capture_output=True,text=True);(co/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
 lib=C.CDLL(str(so.resolve()));lib.vm_kernel_collection_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
 rows=[]
 for c,t in zip(cases,targets):
  cp=co/(c['name']+'-C.json.gz')
  if not cp.exists():compressed(cp,reference(lib,c))
  g=load(cp);private=lambda addr:any(lo<=addr<hi for lo,hi in c['private_ranges'])
  def beats(rows):return[[mode,pc,a+j,min(8,n-j),data[j*2:(j+min(8,n-j))*2]]for mode,pc,a,n,data in rows if not private(a)for j in range(0,n,8)]
  ga,ta=beats(g['accesses']),beats(t['accesses']);difference={}
  if ga!=ta:
   j=next((j for j,(x,y)in enumerate(zip(ga,ta))if x!=y),min(len(ga),len(ta)));difference=dict(index=j,C=ga[max(0,j-2):j+8],original=ta[max(0,j-2):j+8],counts=[len(ga),len(ta)])
  gm,tm=memory(g['blocks']),memory(t['blocks']);ram=[hex(addr)for addr in gm if not private(addr)and gm[addr]!=tm[addr]]
  save(co/(c['name']+'-difference.json'),dict(accesses=difference,RAM=ram[:24],C_result=g['result'],original_strict=t['strict']))
  assert not difference and not ram,(c['name'],difference,ram[:24])
  assert(g['status'],g['stop'],g['strict'])==(t['status'],t['stop'],t['strict']),(c['name'],g['strict'],t['strict'])
  assert g['architecture_events']==t['architecture_events']
  assert len(g['calls'])==len(t['pending'])
  for call,pending in zip(g['calls'],t['pending']):
   assert all(call[key]==pending[key]for key in('pc','target','return_pc'))
   assert call['arguments'][0]==pending['arguments'][0]
  if not t['status']:
   assert(g['result']['returned'],g['result']['value'])==(1,t['frame']['x'][0]);assert t['frame']['sp']==c['sp']and t['frame']['q']==c['initial_q'];assert t['frame']['x'][19:30]==c['registers'][19:30]
  rows.append(dict(name=c['name'],status='PASS_RETURN'if not t['status']else'PASS_EXACT_DEPENDENCY',instructions=t['instructions'],ordered_accesses=len(ga),RAM_bytes=sum(not private(addr)for addr in gm),stop=hex(t['stop']),strict=t['strict'],result=g['result']))
 checks=dict(status='PASS_SOFTWARE_KC_PRODUCER',cases=rows,native_boot_admission=False,native_chained_fixups=False,successful_callee_services=0,old_passed_scopes_reexecuted=0);save(co/'checks.json',checks);save(out/('setter-checks.json'if a.setter_only else'checks.json'),checks);print(checks)
if __name__=='__main__':main()


