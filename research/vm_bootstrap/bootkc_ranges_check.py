"""Real BootKC DT range block and one actual firmware fixup page, one Bus."""
from __future__ import annotations
import argparse,copy,ctypes as C,struct,subprocess,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'vm_upl_lifetime'))
import vnode_reference_check as vr
import secure_dt_check as dt
from vnode_reference_check import B,KC,U,Call,Bus,Invoke,Read,Write,Action,load,save,compressed,memory,put
from rebind_21g93 import commands
from early_map_zone_check import section
from early_map_inventory_check import replay_read_proof
from arm_vm_layout_check import original
ENTRY=B+0x8150e04;BOUNDARY=B+0x8150f60;FIXUP=B+0xa8c8394;FIXUP_END=B+0xa8c84f4
TABLE=B+0x7a64000;CACHE=B+0xabeb8a8;COUNT=CACHE+80;TOTAL=COUNT+4
OUTCOUNT=B+0x7a65470;OUTRANGES=B+0x7a65478;OUTPAGES=B+0xab81d98
BASES=0x1940000;STACK=0x9e00000;SP=STACK+0x3e00;HEADER=B+0x7004000
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in'value stop missing width reads writes actions range_count total_pages'.split()]+[('status',C.c_uint),('returned',C.c_uint)]

def bind(k):
 w,d,r=dt.bind(k);cs=vr.Cs(vr.CS_ARCH_ARM64,vr.CS_MODE_ARM)
 ranges=[(ENTRY,B+0x8150ee0),(B+0x8150f24,BOUNDARY),(FIXUP,FIXUP_END)]
 for lo,hi in ranges:
  for pc in range(lo,hi,4):
   word=k.word(pc)[0];i=next(cs.disasm(word,pc));w[pc]=word;d[pc]=(i.mnemonic,i.op_str)
 r.update(bootkc_inline_ranges=ranges,bootkc_parent=k.function(ENTRY,'com.apple.kernel'),fixup_parent=k.function(FIXUP,'com.apple.kernel'),words=[[pc,word.hex(),*d[pc]]for pc,word in sorted(w.items())])
 return w,d,r

def declare_inputs(k,c,*,stack=STACK):
 """Original file constants/chain page and exact cold BSS; no resolved pointers."""
 c.setdefault('blocks',[]);c.setdefault('source_blocks',[])
 maps=[]
 for cmd,p,n in commands(k.raw,0):
  if cmd==0x19:
   va,vs,off,fs=struct.unpack_from('<QQQQ',k.raw,p+24)
   if fs:maps.append((va,va+fs,off))
 def add(a,data,role,proof=None):
  if proof:
   for b in c['blocks']:
    lo=max(a,b['address']);hi=min(a+len(data),b['address']+len(b['data'])//2)
    if lo<hi:assert bytes.fromhex(b['data'][(lo-b['address'])*2:(hi-b['address'])*2])==data[lo-a:hi-a],('source overlap',hex(lo),role)
  pending=[(a,a+len(data))]
  for b in c['blocks']:
   lo=b['address'];hi=lo+len(b['data'])//2
   pending=[p for x,y in pending for p in ([(x,min(y,lo))]if x<lo else [])+([(max(x,hi),y)]if y>hi else [])if p[0]<p[1]]
  for lo,hi in pending:c['blocks'].append(dict(address=lo,data=data[lo-a:hi-a].hex()))
  c['source_blocks'].append(dict(address=a,bytes=len(data),role=role,source=proof))
 def file(a,n,role):
  for lo,hi,off in maps:
   if lo<=a and a+n<=hi:
    pos=off+a-lo;add(a,k.raw[pos:pos+n],role,dict(file=k.path,file_offset=pos,immutable_source=True));return
  raise KeyError(('not file-backed',hex(a),n,role))
 def file_va(off,n):
  for lo,hi,p in maps:
   if p<=off and off+n<=p+hi-lo:return lo+off-p
  raise KeyError(('not virtual-file-mapped',hex(off),n))
 descriptor=page=None
 for cmd,p,n in commands(k.raw,0):
  if cmd!=0x80000034:continue
  fix,size=struct.unpack_from('<II',k.raw,p+8);starts=fix+struct.unpack_from('<I',k.raw,fix+4)[0]
  for i in range(struct.unpack_from('<I',k.raw,starts)[0]):
   delta=struct.unpack_from('<I',k.raw,starts+4+i*4)[0]
   if not delta:continue
   pos=starts+delta;length,ps,pf,so,mv,pages=struct.unpack_from('<IHHQIH',k.raw,pos)
   if HEADER+so<=TABLE<HEADER+so+ps*pages:
    page=(TABLE-HEADER-so)//ps;descriptor=file_va(pos,length);assert pf==8 and ps==0x4000
    assert HEADER+so+ps*page==TABLE and struct.unpack_from('<H',k.raw,pos+22+page*2)[0]==0
    file(descriptor,length,'actual chained_starts_in_segment including page40 start');break
 assert descriptor is not None
 # Admit the real chain fields only. Nonchain holes share this page with
 # caller-owned early-VM output slots and are not image dependencies here.
 node=TABLE;spans=[];nodes=0;authenticated=0
 while True:
  assert TABLE<=node and node+8<=TABLE+0x4000
  for lo,hi,off in maps:
   if lo<=node and node+8<=hi:raw=struct.unpack_from('<Q',k.raw,off+node-lo)[0];break
  else:raise KeyError(('chain node not file-backed',hex(node)))
  nodes+=1;authenticated+=raw>>63
  if spans and spans[-1][1]==node:spans[-1]=(spans[-1][0],node+8)
  else:spans.append((node,node+8))
  step=((raw>>51)&0xfff)*4
  if not step:break
  node+=step
 assert nodes==804 and authenticated==411
 for lo,hi in spans:file(lo,hi-lo,'actual unresolved pointer-chain fields; nonchain output holes omitted')
 file(B+0xa8c8610,16,'actual PAC-key branch displacement table')
 file(B+0x708dc6f,18,'chosen/memory-map actual path literal')
 for j in range(5):
  raw=int.from_bytes(section(k,TABLE+8*j,8)[0],'little');a=HEADER+(raw&0x3fffffff)
  file(a,10,'original BootKC property-name string; address source admission only')
 cold,proof=section(k,CACHE,88);assert proof['zero_fill']and not any(cold)
 add(CACHE,cold,'exact static bootkc ranges/count/pages C zero declaration',proof)
 for a,n in[(OUTCOUNT,4),(OUTRANGES,8),(OUTPAGES,4),(stack,0x4000)]:add(a,bytes([0xcc])*n,'raw output/private stack storage')
 add(BASES,struct.pack('<QQQQ',HEADER,0,0,0),'explicit original kernel_collection_slide basePointers function argument array')
 g=dict(sp=stack+0x3e00,private_ranges=[[stack,stack+0x4000]],descriptor=descriptor,page=page,table=TABLE,base_pointers=BASES,chain_nodes=nodes,authenticated_nodes=authenticated)
 c['bootkc_geometry']=g;c.setdefault('private_ranges',[]).extend(g['private_ranges']);return g

def abi(c,entry=ENTRY):
 g=c['bootkc_geometry'];x=[0]*31;x[30]=BOUNDARY if entry==ENTRY else FIXUP_END
 if entry==FIXUP:x[0]=HEADER;x[1]=8;x[2]=g['descriptor'];x[3]=g['page'];x[12]=0xffff;x[13]=BASES;x[14]=1;x[15]=11
 elif entry!=ENTRY:raise ValueError(entry)
 return dict(entry=entry,registers=x,sp=g['sp'],initial_q=bytes(512).hex(),initial_nzcv=0x20000000,stop_pc=x[30])

def fixture(k,properties=None,*,chosen=True):
 if properties is None:properties={name:struct.pack('<QQ',0x80000000+i*0x100000,n)for i,(name,n)in enumerate(zip(['BootKC-ro','BootKC-rx','BootKC-bx','BootKC-rw','BootKC-le'],[0x4000,0x8000,0x4000,0x10000,0xc000]))}
 node=dt.encode_node({'name':b'memory-map\0',**properties});children=[dt.encode_node({'name':b'chosen\0'},[node])]if chosen else[]
 tree=dt.encode_node({'name':b'device-tree\0'},children);c=dt.fixture(k,tree);declare_inputs(k,c)
 c.update(native_boot_admission=False,native_fixups_complete=False,software_profile=7,successful_callee_services=0,
  pointer_profile='actual804-node source page; Unicorn MAX CPU3 PAuth inactive; no native PAC signing or complete loader')
 return c

def inputs(k):
 c=fixture(k);c.update(name='five-ranges-real-fixup-and-cache',stages=['init','fixup','ranges','cached']);out=[c]
 c=fixture(k,{'BootKC-rx':struct.pack('<QQ',0x82000000,0x8000),'BootKC-rw':struct.pack('<Q',0x83000000),'BootKC-le':struct.pack('<QQ',0x84000000,0xc000)});c.update(name='sparse-fixed-slots-invalid-size-and-cache',stages=['init','fixup','ranges','cached']);out.append(c)
 c=fixture(k,chosen=False);c.update(name='missing-chosen-node',stages=['init','ranges']);out.append(c)
 c=fixture(k);c.update(name='unresolved-original-pointer-table',stages=['init','ranges']);out.append(c)
 return out

def stage_abi(c,label):
 if label=='init':
  a=dt.init_abi(c);return{k:a[k]for k in('entry','registers','sp','initial_q','initial_nzcv','stop_pc')}
 return abi(c,FIXUP if label=='fixup'else ENTRY)

def reference(lib,c):
 cells=memory(c['blocks']);accesses=[];strict=[];calls=[];results=[]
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
  calls.append(vr.pl.serial(p.contents));out.contents.status=4;out.contents.stop=p.contents.target;out.contents.missing=p.contents.target;return 0
 bus=Bus(None,read,read,write,action)
 for label in c['stages']:
  a=stage_abi(c,label);r=dt.Result()if label=='init'else Result();fn=lib.vm_secure_dt_reference if label=='init'else lib.vm_bootkc_ranges_reference
  fn(C.byref(bus),a['entry'],(U*31)(*a['registers']),a['sp'],a['registers'][30],7,invoke,None,C.byref(r));results.append(vr.pl.serial(r))
  if r.status:
   if not strict:strict.append([r.status,r.stop,r.missing,r.width])
   break
 return dict(status=r.status,stop=r.stop,results=results,result=vr.pl.serial(r),accesses=accesses,strict=strict,architecture_events=[],calls=calls,
  blocks=[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in c['blocks']])

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
 p.add_argument('--output',type=Path,default=Path('../../bootkc-dt-ranges'));p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C');a=p.parse_args();out=a.output;out.mkdir(exist_ok=True,parents=True)
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='real one-page chain writer resolves original BootKC name table, then actual SecureDT init/query and inlined range block produce cached physical ranges on the same Bus',expected='five ranges11pages; sparse slots1/4 yield2ranges5pages and invalid-size property skipped; cached calls skip tree; missing chosen publishesNULL/0; unresolved raw table preserves real strict pointer read',reject='any ordered public access, applicable RAM, strict stop, pending call or boundary disagreement',CPU='Unicorn MAX CPU3 PAuth inactive, opaque returns, profile7; no complete native fixup/PAC claim',successful_callee_services=0,old_passed_scopes_reexecuted=0))
 k=KC(a.kernel);w,d,src=bind(k)
 if not(out/'source.json').exists():save(out/'source.json',src)
 ip=out/'inputs.json.gz'
 if not ip.exists():compressed(ip,inputs(k))
 cases=load(ip);targets=[];templates={}
 for c in cases:
  stages=[];previous=None
  for label in c['stages']:
   inp=copy.deepcopy(c);inp.update(stage_abi(c,label))
   if previous:inp['blocks']=copy.deepcopy(previous['blocks'])
   pp=out/(c['name']+'-'+label+'-input.json.gz');tp=out/(c['name']+'-'+label+'-target.json.gz')
   if not pp.exists():compressed(pp,inp)
   inp=load(pp)
   if not tp.exists():
    key=(label,inp['entry'],tuple(inp['registers']),inp['sp'],inp['initial_q'],inp['initial_nzcv'])
    if label in('init','fixup')and key in templates:
     t=copy.deepcopy(templates[key]);q=copy.deepcopy(inp);proof=replay_read_proof(q,t['accesses']);t['blocks']=q['blocks'];t['cached_original_prefix']=True
     save(out/(c['name']+'-'+label+'-read-proof.json'),dict(all_ordered_reads_equal=True,accesses=len(proof),original_words_reexecuted=0,ABI_equal=True))
    else:t=original(inp,w,d)
    compressed(tp,t)
   t=load(tp);key=(label,inp['entry'],tuple(inp['registers']),inp['sp'],inp['initial_q'],inp['initial_nzcv']);templates.setdefault(key,t)
   stages.append(t);previous=t
   if t['status']:break
  targets.append(stages)
 if a.targets_only:print([dict(name=c['name'],new_words=sum(t['instructions']for t in ts if not t.get('cached_original_prefix')),stages=[dict(words=t['instructions'],stop=hex(t['stop']),strict=t['strict'])for t in ts])for c,ts in zip(cases,targets)]);return
 co=out/a.reference_name;co.mkdir(exist_ok=True);so=co/'reference.so'
 build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(HERE/'bootkc_ranges.c'),str(HERE/'secure_dt.c'),'-o',str(so)],capture_output=True,text=True);(co/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
 lib=C.CDLL(str(so.resolve()))
 for name,typ in [('vm_secure_dt_reference',dt.Result),('vm_bootkc_ranges_reference',Result)]:getattr(lib,name).argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(typ)]
 rows=[]
 for c,ts in zip(cases,targets):
  cp=co/(c['name']+'-C.json.gz')
  if not cp.exists():compressed(cp,reference(lib,c))
  g=load(cp);t=ts[-1];private=lambda a:any(lo<=a<hi for lo,hi in c['private_ranges'])
  def beats(rows):return[[m,pc,a+j,min(8,n-j),data[j*2:(j+min(8,n-j))*2]]for m,pc,a,n,data in rows if not private(a)for j in range(0,n,8)]
  ga=beats(g['accesses']);ta=beats([row for t in ts for row in t['accesses']]);difference={}
  if ga!=ta:
   j=next((j for j,(x,y)in enumerate(zip(ga,ta))if x!=y),min(len(ga),len(ta)));difference=dict(index=j,C=ga[max(0,j-2):j+8],original=ta[max(0,j-2):j+8],counts=[len(ga),len(ta)])
  gm,tm=memory(g['blocks']),memory(t['blocks']);ram=[hex(a)for a in gm if not private(a)and gm[a]!=tm[a]]
  save(co/(c['name']+'-difference.json'),dict(accesses=difference,RAM=ram[:24],C_result=g['result'],original_strict=t['strict']))
  assert not difference and not ram,(c['name'],difference,ram[:24])
  assert(g['status'],g['stop'],g['strict'])==(t['status'],t['stop'],t['strict']),(c['name'],g['strict'],t['strict'])
  assert not g['calls']and g['architecture_events']==[e for t in ts for e in t['architecture_events']]
  assert all(not r['returned']for label,r in zip(c['stages'],g['results'])if label!='init')
  for result,target in zip(g['results'],ts):
   if not target['status']:assert result['value']==target['frame']['x'][0],(c['name'],result,target['frame']['x'][0])
  rows.append(dict(name=c['name'],status='PASS_BOUNDARY'if not t['status']else'PASS_EXACT_DEPENDENCY',new_original_words=sum(t['instructions']for t in ts if not t.get('cached_original_prefix')),composed_words=sum(t['instructions']for t in ts),ordered_accesses=len(ga),RAM_bytes=sum(not private(a)for a in gm),stop=hex(t['stop']),strict=t['strict'],result=g['result']))
 checks=dict(status='PASS_BOOTKC_DT_RANGES_AND_REAL_FIXUP_PAGE',cases=rows,native_boot_admission=False,native_complete_fixups=False,successful_callee_services=0,old_passed_scopes_reexecuted=0);save(out/'checks.json',checks);save(co/'checks.json',checks);print(checks)
if __name__=='__main__':main()
