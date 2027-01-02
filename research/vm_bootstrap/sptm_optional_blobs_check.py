"""Real optional blob descriptors from a source-prefix analysis ADT ABI."""
from __future__ import annotations
import argparse,copy,ctypes as C,struct,subprocess
from pathlib import Path
import sptm_debug_header_check as debug
import sptm_loader_queries_check as queries
from secure_dt_check import encode_node
from research.sptm_startup_memory.boot_caller_words import WORDS
from vnode_reference_check import U,Call,Bus,Invoke,Read,Write,Action,load,save,compressed,memory

HERE=Path(__file__).resolve().parent;B=debug.B
ENTRY=B+0x74664;BOUNDARY=B+0x74a6c;RETURN=0x150000
FLAGS=B+0xa53f8;COUNT=B+0xa5410;ROWS=B+0xa5418
NODE=0x1d20000;WRAPPER=0x1d40000;STACK=0xd600000;SP=STACK+0x3e00
NAMES=('RTBuddySeg','SEPFW','SEPPatches','uStuff','preoslog','SPTMDebug')
LITERALS=(B+0x69e4,B+0x69ef,B+0x69f5,B+0x6a00,B+0x6a07,B+0x6705)
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in'value stop missing width reads writes actions queries appended skipped count descriptor'.split()]+[('status',C.c_uint),('returned',C.c_uint)]


def bind(k=None):
 allw,alld,old=debug.bind(k)
 intervals=[(debug.PROPERTY,B+0x727c4),(B+0x6dc94,B+0x6dc9c),(debug.STRCMP,B+0x6bef8)]
 w={pc:raw for pc,raw in allw.items()if any(lo<=pc<hi for lo,hi in intervals)}
 d={pc:alld[pc]for pc in w};im=debug.files(k)['sptm'];receipts=[]
 for lo,hi in[(ENTRY,BOUNDARY),(B+0x7513c,B+0x75198)]:
  data,proof=im.read(lo,hi-lo);receipts.append(dict(entry=lo,end=hi,source=proof))
  for i in debug.vr.Cs(debug.vr.CS_ARCH_ARM64,debug.vr.CS_MODE_ARM).disasm(data,lo):
   raw=data[i.address-lo:i.address-lo+4]
   assert int.from_bytes(raw,'little')==WORDS[i.address-B][0],hex(i.address)
   w[i.address]=raw;d[i.address]=(i.mnemonic,i.op_str)
  assert all(pc in w for pc in range(lo,hi,4))
 return w,d,dict(build=old['build'],entry=ENTRY,boundary=BOUNDARY,ranges=receipts,
  reused_query_source_ranges=[r for r in old['ranges']if any(r['entry']==lo for lo,_ in intervals)],
  words=[[pc,raw.hex(),*d[pc]]for pc,raw in sorted(w.items())],
  source_prefix='all committed source-loader memory_map fields serialized as raw analysis ADT; final DT/BootArgs remain upstream',
  old_query_scopes_reexecuted=0,successful_callee_services=0)


def add(c,a,data,role,proof=None):
 """Preserve existing storage, and check each overlapping immutable byte."""
 data=bytes(data);c.setdefault('blocks',[]);c.setdefault('source_blocks',[])
 if proof:
  for b in c['blocks']:
   lo=max(a,b['address']);hi=min(a+len(data),b['address']+len(b['data'])//2)
   if lo<hi:assert bytes.fromhex(b['data'][(lo-b['address'])*2:(hi-b['address'])*2])==data[lo-a:hi-a],('immutable overlap',hex(lo),role)
 missing=[(a,a+len(data))]
 for b in c['blocks']:
  lo=b['address'];hi=lo+len(b['data'])//2
  missing=[q for x,y in missing for q in ([(x,min(y,lo))]if x<lo else[])+([(max(x,hi),y)]if y>hi else[])if q[0]<q[1]]
 for lo,hi in missing:c['blocks'].append(dict(address=lo,data=data[lo-a:hi-a].hex()))
 c['source_blocks'].append(dict(address=a,bytes=len(data),role=role,source=proof,existing_storage_preserved=True))


def declare_inputs(k,c,*,stack=STACK,sp=None):
 """Only immutable literals and raw descriptor/stack backing. No globals."""
 sp=stack+0x3e00 if sp is None else sp;im=debug.files(k)['sptm']
 add(c,ROWS,b'\xa5'*(40*40),'raw descriptor storage; existing inventory fields are retained')
 add(c,stack,b'\xcc'*0x4000,'raw main-caller and private property-callee stack backing')
 for a,n,role in[(B+0x66f0,0x40,'original SPTMDebug query literal/vector window'),
  (B+0x69d0,0x60,'original five other optional query names/vector windows'),
  (B+0x6b10,0x70,'original missing-node/function diagnostic literals'),
  (B+0xcbf0,0x50,'original phase diagnostic literals'),(B+0xcfd0,0x80,'original descriptor-count diagnostic literals'),
  (B+0x8140,0x60,'original property-size diagnostic format'),
  (B+0x6be00,16,'original strcmp lane mask'),(B+0x9c000,4,'original strcmp configuration')]:
  raw,proof=im.read(a,n);add(c,a,raw,role,proof)
 c.setdefault('private_ranges',[])
 if [stack,sp]not in c['private_ranges']:c['private_ranges'].append([stack,sp])
 g=dict(node=NODE,wrapper=WRAPPER,stack=stack,sp=sp,fp=sp+0xc0,rows=ROWS,count=COUNT,phase=FLAGS,
  caller_scratch_public=[[sp+0x60,sp+0x64],[sp+0x68,sp+0x70]],private_callee_range=[stack,sp])
 c['optional_geometry']=g;return g


def abi(c,*,frame=None):
 if frame is not None:
  return dict(entry=ENTRY,registers=list(frame['x']),sp=frame['sp'],stop_pc=BOUNDARY,
   initial_q=frame.get('q',bytes(512).hex()),initial_nzcv=frame['nzcv']<<28)
 g=c['optional_geometry'];x=[0x77220000+j for j in range(31)]
 x[20]=x[22]=B+0x58000;x[28]=FLAGS;x[29]=g['fp'];x[30]=RETURN
 return dict(entry=ENTRY,registers=x,sp=g['sp'],stop_pc=BOUNDARY,initial_q=bytes(512).hex(),initial_nzcv=0x20000000)


def fixture(plan,k=None,*,properties=None,count=0,phase=5):
 props=queries.plan_properties(plan)
 for name,data in(properties or{}).items():
  assert name in NAMES and name not in props;props[name]=bytes(data)
 node=encode_node(props)
 c=dict(blocks=[],source_blocks=[],private_ranges=[],architecture={},profile=1,software_profile=7,unicorn_cpu_model=3,
  native_boot_admission=False,native_loader_handoff=False,analysis_ADT_only=True,final_boot_DT_published=False,
  successful_callee_services=0,old_LAB_state_imported=False,
  software_ABI='internal73638 main-caller SP/FP and live globals; raw ADT from every committed source-prefix pair, optional explicit raw software property bytes, software phase/count and raw descriptor backing',
  source_prefix_boundary='RTBuddySeg missing in source loader; final DT/BootArgs/late fields remain unpublished',
  source_committed_fields=copy.deepcopy(plan['memory_map']),optional_raw_properties={n:bytes(v).hex()for n,v in(properties or{}).items()},
  input_count=count,input_phase=phase,blob_contents_declared=False)
 declare_inputs(k,c)
 for a,data,role in[(NODE,node,'raw analysis ADT node serialization, no final DT publication'),
  (WRAPPER,struct.pack('<QQ',NODE,len(node)),'explicit raw function-ABI region bounds'),
  (B+0x586f8,struct.pack('<Q',NODE),'explicit node-pointer internal ABI input'),
  (B+0x589a0,struct.pack('<Q',WRAPPER),'explicit wrapper-pointer internal ABI input')]:add(c,a,data,role)
 if phase is not None:add(c,FLAGS,struct.pack('<Q',phase),'raw software phase input; not an output from another run')
 if count is not None:add(c,COUNT,struct.pack('<I',count),'raw software descriptor count input; predecessor inventory not executed')
 c['serialized_node']=node.hex();c['optional_geometry']['node_size']=len(node);c.update(abi(c))
 cells=memory(c['blocks'])
 for name,a in zip(NAMES,LITERALS):assert bytes(cells[a+j]for j in range(len(name)+1))==name.encode()+b'\0'
 return c


def remove(c,a,n):
 rows=[]
 for b in c['blocks']:
  lo=b['address'];raw=bytes.fromhex(b['data']);hi=lo+len(raw)
  if hi<=a or a+n<=lo:rows.append(b);continue
  if lo<a:rows.append(dict(address=lo,data=raw[:a-lo].hex()))
  if a+n<hi:rows.append(dict(address=a+n,data=raw[a+n-lo:].hex()))
 c['blocks']=rows


def cases(plan,k=None):
 rows=[]
 def case(name,**kw):
  c=fixture(plan,k,**kw);c['name']=name;rows.append(c);return c
 case('source-prefix-six-missing',phase=None,count=None)
 p=0x300f000000;pair=lambda a,n:struct.pack('<QQ',a,n)
 values=dict(zip(NAMES,[pair(p,0x4000),pair(p+0x100000,0x4001),pair(p+0x200000,0),
  pair(p+0x300000,0x8000),pair(p+0x400000,0x12345),pair(p+0x500000,0x3fff)]))
 case('software-six-present-zero-page-skip',properties=values,count=2)
 case('software-first-length-error',properties={'RTBuddySeg':struct.pack('<Q',p)})
 case('software-first-phase-forbidden',properties={'RTBuddySeg':pair(p,0x4000)},phase=0x85)
 case('software-first-count-full',properties={'RTBuddySeg':pair(p,0x4000)},count=40)
 c=case('software-first-missing-PA-slot',properties={'RTBuddySeg':pair(p,0x4000)})
 remove(c,ROWS+16,8)
 return rows


def original(c,w,d):
 return debug.original(c,w,d)


def reference(lib,c):
 cells=memory(c['blocks']);accesses=[];strict=[];events=[];calls=[]
 @Read
 def read(_,pc,a,n,out):
  if any(a+j not in cells for j in range(n)):strict.append([1,pc,a,n]);return 0
  raw=bytes(cells[a+j]for j in range(n));out[0]=int.from_bytes(raw,'little');accesses.append(['r',pc,a,n,raw.hex()]);return 1
 @Write
 def write(_,pc,a,n,v):
  if any(a+j not in cells for j in range(n)):strict.append([2,pc,a,n]);return 0
  raw=(v&((1<<(8*n))-1)).to_bytes(n,'little');cells.update(enumerate(raw,a));accesses.append(['w',pc,a,n,raw.hex()]);return 1
 @Action
 def action(_,kind,pc,word,out):events.append(dict(kind=kind,pc=pc,operand=word,known=False));strict.append([3,pc,word,0]);return 0
 @Invoke
 def invoke(_,p,out):
  calls.append(debug.vr.pl.serial(p.contents));out.contents.status=4;out.contents.stop=p.contents.target;out.contents.missing=p.contents.target;return 0
 bus=Bus(None,read,read,write,action);r=Result()
 lib.vm_sptm_optional_blobs_reference(C.byref(bus),c['entry'],(U*31)(*c['registers']),c['sp'],RETURN,7,invoke,None,C.byref(r))
 if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
 return dict(status=r.status,result=debug.vr.pl.serial(r),strict=strict,calls=calls,accesses=accesses,architecture_events=events,
  blocks=[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in c['blocks']])


def build(out):
 out=Path(out);out.mkdir(parents=True,exist_ok=True);units=['sptm_optional_blobs.c','sptm_debug_header.c']
 for name in units+['sptm_optional_blobs.h','sptm_debug_header.h']:
  source=HERE/name;snapshot=out/name
  if not snapshot.exists():snapshot.write_bytes(source.read_bytes())
  assert snapshot.read_bytes()==source.read_bytes(),'changed C/header requires a new --reference-name'
 so=out/'reference.so'
 if not so.exists():
  proc=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*[str(HERE/n)for n in units],'-o',str(so)],capture_output=True,text=True)
  (out/'build.log').write_text(proc.stdout+proc.stderr);assert not proc.returncode,proc.stderr
 lib=C.CDLL(str(so.resolve()));lib.vm_sptm_optional_blobs_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
 return lib


def compare(c,t,g,out):
 r=g['result'];errors=[];difference={}
 escaped=[]
 if t['pending']:
  n={B+0x75154:16,B+0x7516c:8,B+0x75178:0,B+0x75194:24}.get(t['pending'][-1]['pc'],0)
  if n:escaped=[[c['sp'],c['sp']+n]]
 private=lambda a:any(lo<=a<hi for lo,hi in c['private_ranges'])and not any(lo<=a<hi for lo,hi in escaped)
 def beats(rows):return[[m,pc,a+j,min(8,n-j),raw[j*2:(j+min(8,n-j))*2]]for m,pc,a,n,raw in rows if not private(a)for j in range(0,n,8)]
 ta,ga=beats(t['accesses']),beats(g['accesses'])
 if ta!=ga:
  j=next((j for j,(a,b)in enumerate(zip(ta,ga))if a!=b),min(len(ta),len(ga)));errors.append('ordered public access')
  difference=dict(index=j,original=ta[max(0,j-3):j+8],C=ga[max(0,j-3):j+8],counts=[len(ta),len(ga)])
 tm,gm=memory(t['blocks']),memory(g['blocks']);ram=[hex(a)for a in tm if not private(a)and tm[a]!=gm[a]]
 if ram:errors.append('applicable RAM')
 if(t['status'],t['stop'],t['strict'])!=(g['status'],r['stop'],g['strict']):errors.append('strict boundary')
 if t['architecture_events']!=g['architecture_events']:errors.append('architecture')
 if r['returned']:errors.append('internal slice claimed function return')
 if len(t['pending'])!=len(g['calls']):errors.append('pending count')
 for p,q in zip(t['pending'],g['calls']):
  if any(p[n]!=q[n]for n in('pc','target','return_pc'))or any(p['arguments'][j]!=q['arguments'][j]for j in range(8)if q['defined_argument_mask']&(1<<j)):errors.append('pending parameters')
  if any(r['pending'][n]!=q[n]for n in('pc','target','return_pc','defined_argument_mask','arguments')):errors.append('pending result')
 if not t['status']and(r['stop']!=BOUNDARY or r['value']!=t['frame']['x'][0]):errors.append('internal boundary value')
 if c['name']=='source-prefix-six-missing':
  if(r['queries'],r['appended'],r['skipped'])!=(6,0,6):errors.append('missing optional result')
  if any(pc in[B+0x746b4+i*0xac for i in range(6)]for _,pc,*_ in t['accesses']):errors.append('absent property read phase')
 if c['name']=='software-six-present-zero-page-skip'and(r['queries'],r['appended'],r['skipped'],r['count'])!=(6,5,1,7):errors.append('present/zero-page result')
 descriptors=[]
 if c['input_count']is not None:
  count=int.from_bytes(bytes(gm[COUNT+j]for j in range(4)),'little')
  for index in range(c['input_count'],min(count,40)):
   row=ROWS+40*index
   if all(row+j in gm for j in range(40)):
    data=bytes(gm[row+j]for j in range(40));descriptors.append(dict(index=index,name_pointer=struct.unpack_from('<Q',data)[0],kind=data[8],PA=struct.unpack_from('<Q',data,16)[0],pages=struct.unpack_from('<I',data,32)[0],flags=data[36],bytes=data.hex()))
 save(out/(c['name']+'-difference.json'),dict(errors=errors,accesses=difference,RAM=ram[:32],strict=[t['strict'],g['strict']],C_result=r,escaped_diagnostic_stack=escaped,caller_scratch_compared=True))
 return dict(name=c['name'],status='FAIL'if errors else'PASS',errors=errors,new_original_words=t['instructions'],public_accesses=len(ta),applicable_RAM_bytes=sum(not private(a)for a in tm),stop=hex(t['stop']),strict=t['strict'],queries=r['queries'],appended=r['appended'],skipped=r['skipped'],last_observed_count=r['count'],descriptors=descriptors,escaped_diagnostic_stack=escaped,pending=r['pending'])


def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--plan',type=Path,default=Path('../../sptm-loader-plan/large-prefix.json'));p.add_argument('--firmware',type=Path,default=Path('../recovered-artifacts/firmware'));p.add_argument('--output',type=Path,default=Path('../../sptm-optional-blobs'));p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C');a=p.parse_args();out=a.output;out.mkdir(parents=True,exist_ok=True)
 plan=load(a.plan);queries.plan_properties(plan)
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='actual74664..74A6C consumes six optional properties and appends descriptors without touching runtime blob contents, using complete committed source-loader fields as raw analysis ADT inputs',expected='six missing properties skip even with no phase/count input; explicit six-present input publishes five rows and skips zero pages; bad length/phase/count reach real diagnostics; absent PA slot preserves count/name/kind writes at74700',reject='any ordered8B public access/caller-scratch/RAM/strict/pending/architecture mismatch, completed outputs as inputs, successful callee service or native-final-DT claim',analysis_ADT_only=True,final_boot_DT_published=False,source_plan=str(a.plan),old_passed_scopes_reexecuted=0))
 pp=out/'plan.json.gz'
 if not pp.exists():compressed(pp,plan)
 assert load(pp)==plan,'changed plan requires new --output'
 w,d,source=bind(a.firmware)
 if not(out/'source.json').exists():save(out/'source.json',source)
 ip=out/'inputs.json.gz'
 if not ip.exists():compressed(ip,cases(plan,a.firmware))
 inputs=load(ip);targets=[]
 for c in inputs:
  pp=out/(c['name']+'-input.json.gz');tp=out/(c['name']+'-target.json.gz')
  if not pp.exists():compressed(pp,c)
  if not tp.exists():compressed(tp,original(load(pp),w,d))
  targets.append(load(tp))
 if a.targets_only:print([dict(name=c['name'],words=t['instructions'],stop=hex(t['stop']),strict=t['strict'])for c,t in zip(inputs,targets)]);return
 co=out/a.reference_name;lib=build(co)
 # Rebuild each raw ABI from the source prefix and explicit software bytes;
 # C never starts from a target Frame, descriptor or returned property pointer.
 own=cases(plan,a.firmware);assert own==inputs
 rows=[]
 for c,t in zip(own,targets):
  cp=co/(c['name']+'-C.json.gz')
  if not cp.exists():compressed(cp,reference(lib,c))
  rows.append(compare(c,t,load(cp),co))
 failures=[r['name']for r in rows if r['errors']]
 result=dict(status='FAIL'if failures else'PASS_SPTM_OPTIONAL_BLOB_DESCRIPTORS',cases=rows,failures=failures,new_original_words=sum(t['instructions']for t in targets),source_committed_fields=len(plan['memory_map']),successful_callee_services=0,old_passed_scopes_reexecuted=0,analysis_ADT_only=True,final_boot_DT_published=False,blob_contents_declared=False,caller_scratch_compared=True,C_input_independently_reserialized=True)
 save(co/'checks.json',result)
 if not failures:save(out/'checks.json',result)
 print(dict(status=result['status'],cases=len(rows),new_original_words=result['new_original_words'],failures=failures));assert not failures,failures
if __name__=='__main__':main()
