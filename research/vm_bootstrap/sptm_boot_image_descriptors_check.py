"""Complete SPTM73B4C image-descriptor phase on source-prefix raw ADT inputs."""
from __future__ import annotations
import argparse,copy,ctypes as C,struct,subprocess
from pathlib import Path
import sptm_debug_header_check as debug
import sptm_boot_descriptor_check as descriptor
import sptm_optional_blobs_check as optional
import sptm_loader_queries_check as queries
from secure_dt_check import encode_node
from research.sptm_startup_memory.boot_caller_words import WORDS
from vnode_reference_check import U,Call,Bus,Invoke,Read,Write,Action,load,save,compressed,memory

HERE=Path(__file__).resolve().parent;B=debug.B
ENTRY=B+0x73b4c;BOUNDARY=B+0x74664;RETURN=0x160000
FLAGS=optional.FLAGS;COUNT=optional.COUNT;ROWS=optional.ROWS
NODE=0x1e20000;WRAPPER=0x1e40000;STACK=0xd700000;SP=STACK+0x3e00;KIND=B+0x58221
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in'value stop missing width reads writes actions required_queries optional_queries appended skipped count descriptor'.split()]+[('status',C.c_uint),('returned',C.c_uint)]


def bind(k=None):
 allw,alld,query_source=debug.bind(k)
 ranges=[(debug.PROPERTY,B+0x727c4),(debug.REQUIRED,B+0x72924),(B+0x6dc94,B+0x6dc9c),(debug.STRCMP,B+0x6bef8)]
 w={pc:raw for pc,raw in allw.items()if any(lo<=pc<hi for lo,hi in ranges)};d={pc:alld[pc]for pc in w}
 dw,dd,ds=descriptor.bind(k);w.update(dw);d.update(dd)
 im=debug.files(k)['sptm'];receipts=[]
 for lo,hi in[(ENTRY,BOUNDARY),(B+0x74aa0,B+0x74aac),(B+0x7513c,B+0x75198)]:
  raw,proof=im.read(lo,hi-lo);receipts.append(dict(entry=lo,end=hi,source=proof))
  for i in debug.vr.Cs(debug.vr.CS_ARCH_ARM64,debug.vr.CS_MODE_ARM).disasm(raw,lo):
   word=raw[i.address-lo:i.address-lo+4];assert int.from_bytes(word,'little')==WORDS[i.address-B][0],hex(i.address)
   w[i.address]=word;d[i.address]=(i.mnemonic,i.op_str)
  assert all(pc in w for pc in range(lo,hi,4))
 return w,d,dict(build=query_source['build'],entry=ENTRY,boundary=BOUNDARY,phase='complete image descriptor production; preceding73914 workspace/order validation is outside this explicit internal ABI',
  ranges=receipts,descriptor_function=ds,
  query_ranges=[r for r in query_source['ranges']if any(r['entry']==lo for lo,_ in ranges)],
  words=[[pc,raw.hex(),*d[pc]]for pc,raw in sorted(w.items())],old_passed_scopes_reexecuted=0)


def declare_inputs(k,c,*,stack=STACK,sp=None):
 g=optional.declare_inputs(k,c,stack=stack,sp=sp);im=debug.files(k)['sptm']
 for a,n,role in[(B+0x66e0,0x100,'original SPTM/TXM/BootKC property literals/vector windows'),
  (B+0x6940,0xa0,'original DeviceTree and file-image property literals/vector windows'),
  (B+0xcf90,0x40,'actual zero-page and descriptor diagnostic format bytes')]:
  raw,proof=im.read(a,n);optional.add(c,a,raw,role,proof)
 g.update(node=NODE,wrapper=WRAPPER,kind=KIND)
 c['image_descriptor_geometry']=g;return g


def abi(c,*,frame=None):
 if frame is not None:
  return dict(entry=ENTRY,registers=list(frame['x']),sp=frame['sp'],stop_pc=BOUNDARY,
   initial_q=frame.get('q',bytes(512).hex()),initial_nzcv=frame['nzcv']<<28)
 g=c['image_descriptor_geometry'];x=[0x88330000+j for j in range(31)]
 x[20]=B+0x58000;x[28]=FLAGS;x[29]=g['fp'];x[30]=RETURN
 return dict(entry=ENTRY,registers=x,sp=g['sp'],stop_pc=BOUNDARY,initial_q=bytes(512).hex(),initial_nzcv=0x20000000)


def fixture(plan,k=None,*,property_changes=None,count=0,phase=5,bootkc_bx_kind=7):
 props=queries.plan_properties(plan)
 for name,raw in(property_changes or{}).items():
  assert name in plan['memory_map'],'controls may modify existing fields, not add unpublished late properties'
  if raw is None:del props[name]
  else:props[name]=bytes(raw)
 node=encode_node(props)
 c=dict(blocks=[],source_blocks=[],private_ranges=[],architecture={},profile=1,software_profile=7,unicorn_cpu_model=3,
  native_boot_admission=False,native_loader_handoff=False,analysis_ADT_only=True,final_boot_DT_published=False,
  successful_callee_services=0,old_LAB_state_imported=False,source_committed_fields=copy.deepcopy(plan['memory_map']),
  input_count=count,input_phase=phase,bootkc_bx_kind=bootkc_bx_kind,
  property_changes={n:None if raw is None else bytes(raw).hex()for n,raw in(property_changes or{}).items()},
  software_ABI='internal73B4C main-caller phase; every committed source-loader memory_map field serialized as analysis ADT, raw count/phase/BootKC-bx kind and original caller SP/FP; no preceding range/order-check completion supplied',
  source_prefix_boundary='RTBuddySeg missing in source loader; DT reserved, final DT/BootArgs/late fields unpublished',
  image_contents_declared=False)
 declare_inputs(k,c)
 for a,data,role in[(NODE,node,'raw analysis ADT node serialized independently from source-prefix object'),
  (WRAPPER,struct.pack('<QQ',NODE,len(node)),'raw internal query-ABI region bounds'),
  (B+0x586f8,struct.pack('<Q',NODE),'explicit memory-map node-pointer environment'),
  (B+0x589a0,struct.pack('<Q',WRAPPER),'explicit wrapper-pointer environment'),
  (FLAGS,struct.pack('<Q',phase),'raw software phase input'),(COUNT,struct.pack('<I',count),'raw software inventory count input'),
  (KIND,bytes([bootkc_bx_kind]),'raw software BootKC-bx kind byte; earlier58221 writer remains upstream')]:optional.add(c,a,data,role)
 c['serialized_node']=node.hex();c['image_descriptor_geometry']['node_size']=len(node);c.update(abi(c));return c


def cases(plan,k=None):
 rows=[]
 def case(name,**kw):c=fixture(plan,k,**kw);c['name']=name;rows.append(c);return c
 case('source-prefix-image-descriptors')
 case('missing-required-DeviceTree',property_changes={'DeviceTree':None})
 pa=plan['memory_map']['DeviceTree'][0]
 case('zero-page-required-DeviceTree',property_changes={'DeviceTree':struct.pack('<QQ',pa,0)})
 case('first-image-phase-bit7',phase=0x85)
 case('count39-first-image-published-second-full',count=39)
 return rows


def original(c,w,d):return debug.original(c,w,d)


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
 lib.vm_sptm_boot_image_descriptors_reference(C.byref(bus),c['entry'],(U*31)(*c['registers']),c['sp'],RETURN,7,invoke,None,C.byref(r))
 if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
 return dict(status=r.status,result=debug.vr.pl.serial(r),strict=strict,calls=calls,accesses=accesses,architecture_events=events,
  blocks=[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in c['blocks']])


def build(out):
 out=Path(out);out.mkdir(parents=True,exist_ok=True)
 units=['sptm_boot_image_descriptors.c','sptm_debug_header.c','sptm_boot_descriptor.c']
 for name in units+['sptm_boot_image_descriptors.h','sptm_debug_header.h','sptm_boot_descriptor.h']:
  source=HERE/name;snapshot=out/name
  if not snapshot.exists():snapshot.write_bytes(source.read_bytes())
  assert snapshot.read_bytes()==source.read_bytes(),'changed C/header requires a new --reference-name'
 so=out/'reference.so'
 if not so.exists():
  proc=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*[str(HERE/n)for n in units],'-o',str(so)],capture_output=True,text=True)
  (out/'build.log').write_text(proc.stdout+proc.stderr);assert not proc.returncode,proc.stderr
 lib=C.CDLL(str(so.resolve()));lib.vm_sptm_boot_image_descriptors_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)];return lib


def compare(c,t,g,out):
 r=g['result'];errors=[];difference={};escaped=[]
 if t['pending']:
  pc=t['pending'][-1]['pc']
  n={B+0x72904:24,B+0x72920:24,B+0x75154:16,B+0x7516c:8,B+0x75194:24,
   B+0x8846c:16,B+0x88484:8,B+0x884a0:16,B+0x884b8:8}.get(pc,0)
  if n:escaped=[[t['frame']['sp'],t['frame']['sp']+n]]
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
 if r['returned']:errors.append('internal phase claimed function return')
 if len(t['pending'])!=len(g['calls']):errors.append('pending count')
 for p,q in zip(t['pending'],g['calls']):
  if any(p[n]!=q[n]for n in('pc','target','return_pc'))or any(p['arguments'][j]!=q['arguments'][j]for j in range(8)if q['defined_argument_mask']&(1<<j)):errors.append('pending parameters')
  if any(r['pending'][n]!=q[n]for n in('pc','target','return_pc','defined_argument_mask','arguments')):errors.append('pending result')
 if not t['status']and(r['stop']!=BOUNDARY or r['value']!=t['frame']['x'][0]):errors.append('internal boundary value')
 if c['name']=='source-prefix-image-descriptors':
  if(r['required_queries'],r['optional_queries'],r['appended'],r['skipped'],r['count'])!=(17,5,19,3,19):errors.append('complete source-prefix production counts')
  if B+0x7419c not in t['trace']or B+0x883d4 not in t['trace']:errors.append('actual BootKC-bx descriptor call missing')
 if c['name']=='count39-first-image-published-second-full'and(r['required_queries'],r['appended'],r['count'])!=(2,1,40):errors.append('partial first-image publication')
 count=int.from_bytes(bytes(gm[COUNT+j]for j in range(4)),'little');descriptors=[]
 for index in range(c['input_count'],min(count,40)):
  row=ROWS+40*index;raw=bytes(gm[row+j]for j in range(40));ptr=struct.unpack_from('<Q',raw)[0]
  literal=bytes(gm.get(ptr+j,0)for j in range(32)).split(b'\0')[0].decode('ascii',errors='replace')
  descriptors.append(dict(index=index,name=literal,name_pointer=ptr,kind=raw[8],PA=struct.unpack_from('<Q',raw,16)[0],pages=struct.unpack_from('<I',raw,32)[0],flags=raw[36],bytes=raw.hex()))
 save(out/(c['name']+'-difference.json'),dict(errors=errors,accesses=difference,RAM=ram[:32],strict=[t['strict'],g['strict']],C_result=r,escaped_diagnostic_stack=escaped,caller_scratch_compared=True))
 return dict(name=c['name'],status='FAIL'if errors else'PASS',errors=errors,new_original_words=t['instructions'],public_accesses=len(ta),applicable_RAM_bytes=sum(not private(a)for a in tm),stop=hex(t['stop']),strict=t['strict'],required_queries=r['required_queries'],optional_queries=r['optional_queries'],appended=r['appended'],skipped=r['skipped'],last_observed_count=r['count'],descriptors=descriptors,escaped_diagnostic_stack=escaped,pending=r['pending'])


def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--plan',type=Path,default=Path('../../sptm-loader-plan/large-prefix.json'));p.add_argument('--firmware',type=Path,default=Path('../recovered-artifacts/firmware'));p.add_argument('--output',type=Path,default=Path('../../sptm-boot-image-descriptors'));p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C');a=p.parse_args();out=a.output;out.mkdir(parents=True,exist_ok=True)
 plan=load(a.plan);queries.plan_properties(plan)
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='the complete73B4C..74664 image-descriptor producer consumes the21 committed source-loader fields through real required/optional queries and produces actual rows, including7419C->883D4, without final DT/late fields or completed descriptors as inputs',expected='17 required and5 optional queries publish19 rows, skipping two zero-size CL4 fields and missing RAMDisk; missing DeviceTree/zero pages/phase/count take exact real diagnostics with partial stores retained',reject='any ordered8B public access, caller scratch, applicableRAM, strict, pending parameter, diagnostic escaped stack or architecture difference; targetRAM/Frame as C input; successful callee service',entry=ENTRY,boundary=BOUNDARY,preceding_range_order_validation_joined=False,analysis_ADT_only=True,final_boot_DT_published=False,source_plan=str(a.plan),old_passed_scopes_reexecuted=0))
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
 co=out/a.reference_name;lib=build(co);own=cases(plan,a.firmware);assert own==inputs
 rows=[]
 for c,t in zip(own,targets):
  cp=co/(c['name']+'-C.json.gz')
  if not cp.exists():compressed(cp,reference(lib,c))
  rows.append(compare(c,t,load(cp),co))
 failures=[r['name']for r in rows if r['errors']]
 result=dict(status='FAIL'if failures else'PASS_SPTM_BOOT_IMAGE_DESCRIPTORS',cases=rows,failures=failures,new_original_words=sum(t['instructions']for t in targets),source_committed_fields=len(plan['memory_map']),successful_callee_services=0,old_passed_scopes_reexecuted=0,analysis_ADT_only=True,final_boot_DT_published=False,preceding_range_order_validation_joined=False,C_input_independently_reserialized=True)
 save(co/'checks.json',result)
 if not failures:save(out/'checks.json',result)
 print(dict(status=result['status'],cases=len(rows),new_original_words=result['new_original_words'],failures=failures));assert not failures,failures
if __name__=='__main__':main()
