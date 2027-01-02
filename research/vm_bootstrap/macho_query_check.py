"""Original 21G93 strncmp and Mach-O section lookup on an explicit Bus."""
from __future__ import annotations
import argparse,copy,ctypes as C,struct,subprocess,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'vm_upl_lifetime'))
import vnode_reference_check as vr
from vnode_reference_check import B,KC,U,Call,Bus,Invoke,Read,Write,Action,load,save,compressed,memory,put
from vnode_pageout_bus_check import raw

STRNCMP=B+0x7fc6950;GETSECT=B+0x85cf034;LITERAL=B+0x7fc6940
RETURN=0x110000;SP=0x9a03f00;STACK=SP-0x100
A=B+0x17a00000;D=B+0x17b00000
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in 'value stop missing width reads writes actions'.split()]+[('status',C.c_uint),('returned',C.c_uint)]

def bind(k):
 words,decoded,receipt=vr.source(k,[STRNCMP,GETSECT])
 literal=b''.join(k.word(LITERAL+j)[0]for j in range(0,16,4))
 receipt['read_only']=[dict(address=hex(LITERAL),data=literal.hex(),source=k.word(LITERAL)[1],role='vector mismatch lane-index literal, read at 7FC6A8C')]
 return words,decoded,receipt

def image(k):
 m=k.members['com.apple.kernel'];off=m['header'];size=32+struct.unpack_from('<I',k.raw,off+20)[0]
 return m['va'],k.raw[off:off+size],dict(member='com.apple.kernel',address=hex(m['va']),file_offset=hex(off),bytes=size,source='current 21G93 payload member Mach-O header and all load commands')

def cases(k):
 literal=b''.join(k.word(LITERAL+j)[0]for j in range(0,16,4));rows=[]
 def base(name,entry=STRNCMP):
  x=[0x1122000000000000+i for i in range(31)];x[30]=RETURN
  return dict(name=name,entry=entry,sp=SP,registers=x,blocks=[dict(address=STACK,data=bytes(0x100).hex()),dict(address=LITERAL,data=literal.hex())],
   initial_q=bytes(512).hex(),initial_nzcv=0x20000000,architecture={},profile=1,macho_profile=7,unicorn_cpu_model=3,
   private_stack=[STACK,SP],provenance='independent software function ABI; inactive PAuth and opaque return; original functions execute every nested comparison; no successful callee services')
 def string(name,aa,bb,n,a=A,b=D):
  c=base(name);c['registers'][:3]=[a,b,n]
  if aa is not None:c['blocks'].append(dict(address=a,data=aa.hex()))
  if bb is not None:c['blocks'].append(dict(address=b,data=bb.hex()))
  rows.append(c);return c
 string('zero-count-no-string-memory',None,None,0)
 string('initial-scalar-difference',b'az',b'bz',2,A+1,D+3)
 string('initial-scalar-NUL',b'aa\0',b'aa\0',3,A+1,D+3)
 string('initial-scalar-count',b'abc',b'abc',3,A+1,D+3)
 string('aligned-short-count',b'abc',b'abc',3)
 string('aligned-short-difference',b'abz',b'aby',3)
 string('aligned-vector-equal-16',b'a'*16,b'a'*16,16)
 string('aligned-vector-overlap-31',b'a'*31,b'a'*31,31)
 string('aligned-vector-loop-48',b'a'*48,b'a'*48,48)
 string('aligned-vector-NUL-lane15',b'a'*15+b'\0',b'a'*15+b'\0',16)
 string('aligned-vector-difference-lane0',b'b'+b'a'*15,b'a'*16,16)
 string('aligned-vector-difference-tail',b'a'*30+b'z',b'a'*30+b'y',31)
 string('unaligned-second-common-vector',b'a'*32,b'a'*32,32,A,D+1)
 string('unaligned-second-page-transition',b'a'*64,b'a'*64,64,A,D+0xfe1)
 string('unaligned-second-immediate-page-edge',b'a'*64,b'a'*64,64,A,D+0xff1)
 string('missing-first-scalar',None,b'x',1,A+1,D+1)
 string('missing-second-scalar',b'x',None,1,A+1,D+1)
 string('missing-first-vector-second-beat',b'a'*8,b'a'*16,16)
 string('missing-second-vector-second-beat',b'a'*16,b'a'*8,16)
 c=string('missing-vector-index-literal',b'b'+b'a'*15,b'a'*16,16);c['blocks']=[b for b in c['blocks']if b['address']!=LITERAL]
 c=string('missing-private-stack-second-spill',None,None,0);c['blocks'][0]=dict(address=SP-16,data=bytes(8).hex())
 va,data,proof=image(k);segments=[]
 pos=32
 for _ in range(struct.unpack_from('<I',data,16)[0]):
  cmd,size=struct.unpack_from('<II',data,pos)
  if cmd==0x19:
   ns=struct.unpack_from('<I',data,pos+64)[0]
   if ns:segments.append((pos+8,pos+72,ns))
  pos+=size
 for index,(seg,sec,ns) in enumerate(segments):
  c=base('real-kernel-section-'+data[seg:seg+16].split(b'\0')[0].decode(),GETSECT)
  c['blocks'].append(dict(address=va,data=data.hex()));c['registers'][:3]=[va,va+seg,va+sec]
  c['image_source']=proof;rows.append(c)
 # The exact immutable header supplies both successful and unsuccessful searches.
 seg,sec,ns=segments[0]
 c=base('real-kernel-section-not-found',GETSECT);c['blocks'].append(dict(address=va,data=data.hex()));c['registers'][:3]=[va,va+seg,va+seg];c['image_source']=proof;rows.append(c)
 c=base('real-kernel-header-missing-ncmds',GETSECT);c['registers'][:3]=[va,va+seg,va+sec];rows.append(c)
 c=base('real-kernel-header-missing-first-command',GETSECT);c['blocks'].append(dict(address=va,data=data[:32].hex()));c['registers'][:3]=[va,va+seg,va+sec];rows.append(c)
 c=base('real-kernel-section-missing-query',GETSECT);c['blocks'].append(dict(address=va,data=data.hex()));c['registers'][:3]=[va,D,va+sec];c['image_source']=proof;rows.append(c)
 return rows

def reference(lib,c):
 cells=memory(c['blocks']);accesses=[];strict=[];calls=[]
 @Read
 def read(_,pc,a,n,out):
  if any(a+j not in cells for j in range(n)):strict.append([1,pc,a,n]);return 0
  d=bytes(cells[a+j]for j in range(n));out[0]=int.from_bytes(d,'little');accesses.append(['r',pc,a,n,d.hex()]);return 1
 @Write
 def write(_,pc,a,n,v):
  if any(a+j not in cells for j in range(n)):strict.append([2,pc,a,n]);return 0
  d=(v&((1<<(8*n))-1)).to_bytes(n,'little');cells.update(enumerate(d,a));accesses.append(['w',pc,a,n,d.hex()]);return 1
 @Action
 def action(_,kind,pc,word,out):
  strict.append([3,pc,word,0]);return 0
 @Invoke
 def invoke(_,p,out):
  calls.append(vr.pl.serial(p.contents));out.contents.status=4;out.contents.stop=p.contents.target;out.contents.missing=p.contents.target;return 0
 bus=Bus(None,read,read,write,action);r=Result()
 lib.vm_macho_query_reference(C.byref(bus),c['entry'],(U*31)(*c['registers']),c['sp'],c['registers'][30],c['macho_profile'],invoke,None,C.byref(r))
 if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
 return dict(status=r.status,result=vr.pl.serial(r),accesses=accesses,strict=strict,calls=calls,architecture_events=[],
  blocks=[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in c['blocks']])

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
 p.add_argument('--output',type=Path,default=Path('../../vm-macho-query'));p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C');a=p.parse_args();out=a.output;out.mkdir(parents=True,exist_ok=True)
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(
  hypothesis='Independent structured C can reproduce target strncmp scalar/aligned-vector/page-edge paths and getsectbynamefromheader_64 nested calls using only caller Bus bytes',
  expected='same return or first strict PC/address/width, ordered public accesses split in eight-byte vector beats, all applicable RAM and architecture events; real immutable current-kernel section lookups return actual section records',
  rejected_by='any ordered access, strict boundary, returned value, architecture or applicable RAM mismatch',
  private_stack='callee spills only, [entry SP-96, entry SP); no public stack arguments',successful_callee_services=0,old_passed_scopes_reexecuted=0))
 k=KC(a.kernel);words,decoded,receipt=bind(k)
 if not(out/'source.json').exists():save(out/'source.json',receipt)
 ip=out/'inputs.json.gz'
 if not ip.exists():compressed(ip,cases(k))
 inputs=load(ip);targets=[]
 for c in inputs:
  tp=out/(c['name']+'-target.json.gz')
  if not tp.exists():compressed(tp,raw(c,words,decoded))
  targets.append(load(tp))
 if a.targets_only:print([dict(name=c['name'],words=t['instructions'],stop=hex(t['stop']),strict=t['strict'])for c,t in zip(inputs,targets)]);return
 co=out/a.reference_name;co.mkdir(exist_ok=True);so=co/'reference.so'
 if not(co/'macho_query.c').exists():(co/'macho_query.c').write_bytes((HERE/'macho_query.c').read_bytes())
 build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(HERE/'macho_query.c'),'-o',str(so)],capture_output=True,text=True)
 (co/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
 lib=C.CDLL(str(so.resolve()));lib.vm_macho_query_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
 rows=[];failures=[]
 for c,t in zip(inputs,targets):
  cp=co/(c['name']+'-C.json.gz')
  if not cp.exists():compressed(cp,reference(lib,c))
  g=load(cp);r=g['result'];lo,hi=c['private_stack'];private=lambda addr:lo<=addr<hi
  def beats(accesses):return[[m,pc,addr+j,min(8,n-j),d[j*2:(j+min(8,n-j))*2]]for m,pc,addr,n,d in accesses if not private(addr)for j in range(0,n,8)]
  ga,ta=beats(g['accesses']),beats(t['accesses']);difference={}
  if ga!=ta:
   j=next((j for j,(x,y)in enumerate(zip(ga,ta))if x!=y),min(len(ga),len(ta)));difference=dict(index=j,C=ga[max(0,j-2):j+8],original=ta[max(0,j-2):j+8],counts=[len(ga),len(ta)])
  gm,tm=memory(g['blocks']),memory(t['blocks']);ram=[hex(addr)for addr in gm if not private(addr)and gm[addr]!=tm[addr]]
  errors=[]
  if difference:errors.append('ordered accesses')
  if ram:errors.append('RAM')
  if(g['status'],r['stop'],g['strict'])!=(t['status'],t['stop'],t['strict']):errors.append('strict')
  if g['architecture_events']!=t['architecture_events']:errors.append('architecture')
  if g['calls']or t['pending']:errors.append('unexpected callee boundary')
  if not t['status']and(not r['returned']or r['value']!=t['frame']['x'][0]):errors.append('return')
  save(co/(c['name']+'-difference.json'),dict(errors=errors,accesses=difference,RAM=ram[:24],C_result=r,original_strict=t['strict'],original_value=t['frame']['x'][0]))
  if errors:failures.append([c['name'],errors])
  rows.append(dict(name=c['name'],status='FAIL'if errors else'PASS',original_words=t['instructions'],stop=hex(t['stop']),strict=t['strict'],returned=bool(r['returned']),value=hex(r['value']),public_accesses=len(ta),applicable_RAM_bytes=sum(not private(addr)for addr in gm)))
 checks=dict(status='FAIL'if failures else'PASS_MACHO_QUERY',cases=len(rows),original_words=sum(t['instructions']for t in targets),rows=rows,failures=failures,successful_callee_services=0,old_passed_scopes_reexecuted=0)
 save(co/'checks.json',checks);print(checks);assert not failures,failures
 if not(out/'checks.json').exists():save(out/'checks.json',checks)

if __name__=='__main__':main()
