"""Real74A6C required BootArgs and two optional ExclaveOS range consumers."""
from __future__ import annotations
import argparse,copy,ctypes as C,struct,subprocess
from pathlib import Path
import sptm_boot_descriptors_composed_check as composed
import sptm_boot_image_descriptors_check as image
import sptm_optional_blobs_check as optional
import sptm_boot_inventory_composed_check as inventory
from secure_dt_check import encode_node
from research.sptm_startup_memory.boot_caller_words import WORDS
from vnode_reference_check import U,Call,Bus,Invoke,Read,Write,Action,load,save,compressed,memory

HERE=Path(__file__).resolve().parent;B=image.B;ENTRY=B+0x74a6c;BOUNDARY=B+0x74d38
RETURN=0x170000;COUNT=image.COUNT;ROWS=image.ROWS;FLAGS=image.FLAGS
NAMES=('BootArgs','ExclaveOSIntegrityCatalog','ExclaveOSTrustCache')
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in'value stop missing width reads writes actions required_queries optional_queries appended skipped count descriptor'.split()]+[('status',C.c_uint),('returned',C.c_uint)]


def bind(k=None):
 w,d,source=composed.bind(k);im=image.debug.files(k)['sptm'];ranges=[]
 for lo,hi in[(ENTRY,BOUNDARY),(B+0x7513c,B+0x75198)]:
  raw,proof=im.read(lo,hi-lo);ranges.append(dict(entry=lo,end=hi,source=proof))
  for i in image.debug.vr.Cs(image.debug.vr.CS_ARCH_ARM64,image.debug.vr.CS_MODE_ARM).disasm(raw,lo):
   word=raw[i.address-lo:i.address-lo+4];assert int.from_bytes(word,'little')==WORDS[i.address-B][0],hex(i.address)
   if i.address in w:assert w[i.address]==word and d[i.address]==(i.mnemonic,i.op_str)
   w[i.address]=word;d[i.address]=(i.mnemonic,i.op_str)
  assert all(pc in w for pc in range(lo,hi,4))
 return w,d,dict(parent=source,ranges=ranges,entry=ENTRY,boundary=BOUNDARY,
  words=[[pc,raw.hex(),*d[pc]]for pc,raw in sorted(w.items())],
  old_passed_scopes_reexecuted=0,scope='BootArgs range metadata and two optional ExclaveOS range descriptors; no blob contents or final DT')


def declare_inputs(k,c):
 """New original immutable literals only; upstream globals/storage are retained."""
 im=image.debug.files(k)['sptm']
 for a,n,role in[(B+0x6a00,0x70,'original BootArgs and two ExclaveOS query/vector literals')]:
  raw,proof=im.read(a,n);optional.add(c,a,raw,role,proof)
 c['runtime_geometry']=copy.deepcopy(c['image_descriptor_geometry'])
 return c['runtime_geometry']


def abi(c,*,frame=None):
 if frame is not None:
  return dict(entry=ENTRY,registers=list(frame['x']),sp=frame['sp'],stop_pc=BOUNDARY,
   initial_q=frame['q'],initial_nzcv=frame['nzcv']<<28)
 a=composed.optional_abi(c);a.update(entry=ENTRY,stop_pc=BOUNDARY);return a


def fixture(plan,k=None,*,properties=None,count=0,phase=5):
 """Standalone software main-caller ABI: raw ranges, count and A5 row storage."""
 c=image.fixture(plan,k,count=count,phase=phase);props=optional.queries.plan_properties(plan)
 for name,data in(properties or{}).items():
  assert name in NAMES and name not in props;props[name]=bytes(data)
 node=encode_node(props);g=c['image_descriptor_geometry']
 optional.remove(c,image.NODE,len(bytes.fromhex(c['serialized_node'])))
 optional.remove(c,image.WRAPPER,16)
 optional.add(c,image.NODE,node,'explicit raw function-ABI ADT, source21 fields plus named software PA/length properties')
 optional.add(c,image.WRAPPER,struct.pack('<QQ',image.NODE,len(node)),'explicit raw function-ABI bounds for software ADT')
 c['serialized_node']=node.hex();g['node_size']=len(node);declare_inputs(k,c)
 c.update(software_runtime_properties={n:bytes(v).hex()for n,v in(properties or{}).items()},
  software_ABI='standalone74A6C function ABI: raw count/phase, full source-prefix analysis ADT and explicit supplementary range property bytes; A5 output rows; blob contents absent',
  run_prefix_C=False,blob_contents_declared=False,complete_BootArgs_declared=False)
 c.update(abi(c));return c


def cases(plan,k=None):
 rows=[];pair=lambda p,n:struct.pack('<QQ',p,n);pa=0x300f000000
 def case(name,properties,**kw):
  c=fixture(plan,k,properties=properties,**kw);c['name']=name;rows.append(c);return c
 boot={'BootArgs':pair(pa,0x4000)}
 case('software-three-present',dict(boot,ExclaveOSIntegrityCatalog=pair(pa+0x100000,0x4001),ExclaveOSTrustCache=pair(pa+0x200000,0x8000)))
 case('software-BootArgs-only',boot)
 case('software-zero-BootArgs',{'BootArgs':pair(pa,0)})
 case('software-bad-BootArgs-property-size',{'BootArgs':struct.pack('<Q',pa)})
 case('software-BootArgs-phase-forbidden',boot,phase=0x85)
 case('software-BootArgs-count-full',boot,count=40)
 c=case('software-BootArgs-missing-PA-slot',boot);optional.remove(c,ROWS+16,8)
 case('software-first-optional-bad-size',dict(boot,ExclaveOSIntegrityCatalog=struct.pack('<Q',pa+0x100000)))
 case('software-optional-zero-and-wrapped-page-count',dict(boot,ExclaveOSIntegrityCatalog=pair(pa+0x100000,0),ExclaveOSTrustCache=pair(pa+0x200000,(1<<64)-1)))
 return rows


def default_input(plan,k=None):
 c=image.fixture(plan,k);c['name']=composed.PARENT_CASE;declare_inputs(k,c)
 c.update(run_prefix_C=True,blob_contents_declared=False,complete_BootArgs_declared=False)
 return c


def original(c,w,d):return image.original(c,w,d)


def default_original(c,w,d,out,parent):
 """Only the original resumes its own proved original Frame and byte state."""
 old=load(parent/'input.json.gz');target=load(parent/'target.json.gz')
 assert load(parent/'checks.json')['status']=='PASS_SAME_BUS_BOOT_DESCRIPTORS'
 assert not target['status']and target['stop']==ENTRY and not target['pending']
 pp=out/'source-prefix-proven-target.json.gz'
 if not pp.exists():
  proved=inventory.read_proof(c,target,old,w,load(parent/'source.json'),out/'prefix-read-proof.json')
  compressed(pp,proved)
 prefix=load(pp);q=copy.deepcopy(c);q.update(abi(c,frame=prefix['frame']));q['blocks']=prefix['blocks']
 q.update(name='source-prefix-required-BootArgs-missing',original_only_checkpoint=True,
  original_parent_target=str(parent/'target.json.gz'),C_uses_original_Frame_or_RAM=False)
 ip=out/'source-prefix-runtime-input.json.gz';tp=out/'source-prefix-runtime-target.json.gz'
 if not ip.exists():compressed(ip,q)
 assert load(ip)==q
 if not tp.exists():compressed(tp,original(load(ip),w,d))
 tail=load(tp);combined=copy.deepcopy(tail)
 for field in('accesses','trace','architecture_events','pending'):combined[field]=prefix[field]+tail[field]
 combined.update(initial_frame=prefix['initial_frame'],instructions=prefix['instructions']+tail['instructions'],
  reused_prefix_instructions=prefix['instructions'],new_suffix_instructions=tail['instructions'],
  source_prefix_target=str(parent/'target.json.gz'),source_suffix_target=str(tp))
 cp=out/'source-prefix-composed-target.json.gz'
 if not cp.exists():compressed(cp,combined)
 assert load(cp)==combined
 return combined


def reference(lib,c):
 cells=memory(c['blocks']);accesses=[];strict=[];calls=[];events=[];results=[]
 @Read
 def read(_,pc,a,n,out):
  if any(a+j not in cells for j in range(n)):strict.append([1,pc,a,n]);return 0
  data=bytes(cells[a+j]for j in range(n));out[0]=int.from_bytes(data,'little');accesses.append(['r',pc,a,n,data.hex()]);return 1
 @Write
 def write(_,pc,a,n,v):
  if any(a+j not in cells for j in range(n)):strict.append([2,pc,a,n]);return 0
  data=(v&((1<<(8*n))-1)).to_bytes(n,'little');cells.update(enumerate(data,a));accesses.append(['w',pc,a,n,data.hex()]);return 1
 @Action
 def action(_,kind,pc,operand,out):events.append(dict(kind=kind,pc=pc,operand=operand,known=False));strict.append([3,pc,operand,0]);return 0
 @Invoke
 def invoke(_,p,out):
  calls.append(image.debug.vr.pl.serial(p.contents));out.contents.status=4;out.contents.stop=p.contents.target;out.contents.missing=p.contents.target;return 0
 bus=Bus(None,read,read,write,action)
 if c.get('run_prefix_C'):
  first=image.Result();lib.vm_sptm_boot_image_descriptors_reference(C.byref(bus),image.ENTRY,(U*31)(*c['registers']),c['sp'],c['registers'][30],7,invoke,None,C.byref(first))
  results.append(image.debug.vr.pl.serial(first));assert not first.status and first.stop==optional.ENTRY
  a=composed.optional_abi(c);second=optional.Result()
  lib.vm_sptm_optional_blobs_reference(C.byref(bus),a['entry'],(U*31)(*a['registers']),a['sp'],a['registers'][30],7,invoke,None,C.byref(second))
  results.append(image.debug.vr.pl.serial(second));assert not second.status and second.stop==ENTRY
 a=abi(c);r=Result()
 lib.vm_sptm_boot_runtime_blobs_reference(C.byref(bus),a['entry'],(U*31)(*a['registers']),a['sp'],a['registers'][30],7,invoke,None,C.byref(r))
 if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
 results.append(image.debug.vr.pl.serial(r))
 return dict(status=r.status,result=image.debug.vr.pl.serial(r),results=results,strict=strict,calls=calls,accesses=accesses,architecture_events=events,
  same_Bus_object=True,C_uses_original_Frame_or_RAM=False,
  blocks=[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in c['blocks']])


def build(out):
 out=Path(out);out.mkdir(parents=True,exist_ok=True)
 units=['sptm_boot_runtime_blobs.c','sptm_boot_image_descriptors.c','sptm_optional_blobs.c','sptm_debug_header.c','sptm_boot_descriptor.c']
 for name in units+[name[:-2]+'.h'for name in units]:
  source=HERE/name;snapshot=out/name
  if not snapshot.exists():snapshot.write_bytes(source.read_bytes())
  assert snapshot.read_bytes()==source.read_bytes(),'changed C/header requires a new --reference-name'
 so=out/'reference.so'
 if not so.exists():
  p=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*[str(HERE/n)for n in units],'-o',str(so)],capture_output=True,text=True)
  (out/'build.log').write_text(p.stdout+p.stderr);assert not p.returncode,p.stderr
 lib=C.CDLL(str(so.resolve()))
 for name,result in[('vm_sptm_boot_image_descriptors_reference',image.Result),('vm_sptm_optional_blobs_reference',optional.Result),('vm_sptm_boot_runtime_blobs_reference',Result)]:
  getattr(lib,name).argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(result)]
 return lib


def compare(c,t,g,out):
 r=g['result'];errors=[];difference={};escaped=[]
 if t['pending']:
  n={B+0x72904:24,B+0x72920:24,B+0x75154:16,B+0x7516c:8,B+0x75194:24}.get(t['pending'][-1]['pc'],0)
  if n:escaped=[[t['frame']['sp'],t['frame']['sp']+n]]
 private=lambda a:any(lo<=a<hi for lo,hi in c['private_ranges'])and not any(lo<=a<hi for lo,hi in escaped)
 def beats(rows):return[[m,pc,a+j,min(8,n-j),data[j*2:(j+min(8,n-j))*2]]for m,pc,a,n,data in rows if not private(a)for j in range(0,n,8)]
 ta,ga=beats(t['accesses']),beats(g['accesses'])
 if ta!=ga:
  j=next((j for j,(a,b)in enumerate(zip(ta,ga))if a!=b),min(len(ta),len(ga)));errors.append('ordered public access')
  difference=dict(index=j,original=ta[max(0,j-3):j+8],C=ga[max(0,j-3):j+8],counts=[len(ta),len(ga)])
 tm,gm=memory(t['blocks']),memory(g['blocks']);ram=[hex(a)for a in tm if not private(a)and tm[a]!=gm[a]]
 if ram:errors.append('applicable RAM')
 if(t['status'],t['stop'],t['strict'])!=(g['status'],r['stop'],g['strict']):errors.append('strict boundary')
 if t['architecture_events']!=g['architecture_events']:errors.append('architecture')
 if r['returned']:errors.append('internal slice claimed return')
 if len(t['pending'])!=len(g['calls']):errors.append('pending count')
 for p,q in zip(t['pending'],g['calls']):
  if any(p[n]!=q[n]for n in('pc','target','return_pc'))or any(p['arguments'][j]!=q['arguments'][j]for j in range(8)if q['defined_argument_mask']&(1<<j)):errors.append('pending parameters')
  if any(r['pending'][n]!=q[n]for n in('pc','target','return_pc','defined_argument_mask','arguments')):errors.append('pending result')
 if not t['status']and(r['stop']!=BOUNDARY or r['value']!=t['frame']['x'][0]):errors.append('internal boundary value')
 count=int.from_bytes(bytes(gm[COUNT+j]for j in range(4)),'little')
 expected={'software-three-present':(3,3),'software-BootArgs-only':(1,1),'software-optional-zero-and-wrapped-page-count':(1,1),
  'software-BootArgs-missing-PA-slot':(1,0),'software-first-optional-bad-size':(1,1),composed.PARENT_CASE:(19,0)}
 if c['name']in expected and(count,r['appended'])!=expected[c['name']]:errors.append('produced inventory/count')
 if c.get('run_prefix_C')and(len(g['results'])!=3 or not g['same_Bus_object']):errors.append('independent same Bus C sequence')
 rows=[]
 for i in range(min(count,40)):
  a=ROWS+i*40
  if all(a+j in gm for j in range(40)):
   raw=bytes(gm[a+j]for j in range(40));rows.append(dict(index=i,name_pointer=int.from_bytes(raw[:8],'little'),kind=raw[8],PA=int.from_bytes(raw[16:24],'little'),pages=int.from_bytes(raw[32:36],'little'),flags=raw[36],bytes=raw.hex()))
 save(out/(c['name']+'-difference.json'),dict(errors=errors,accesses=difference,RAM=ram[:32],strict=[t['strict'],g['strict']],C_results=g['results'],escaped_diagnostic_stack=escaped,caller_scratch_compared=True))
 return dict(name=c['name'],status='FAIL'if errors else'PASS',errors=errors,new_original_words=t.get('new_suffix_instructions',t['instructions']),reused_original_words=t.get('reused_prefix_instructions',0),logical_words=t['instructions'],
  public_accesses=len(ta),applicable_RAM_bytes=sum(not private(a)for a in tm),stop=hex(t['stop']),strict=t['strict'],required_queries=r['required_queries'],optional_queries=r['optional_queries'],appended=r['appended'],skipped=r['skipped'],
  final_inventory_count=count,inventory=rows,pending=r['pending'],escaped_diagnostic_stack=escaped)


def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--parent',type=Path,default=Path('../../sptm-boot-descriptors-composed'));p.add_argument('--firmware',type=Path,default=Path('../recovered-artifacts/firmware'));p.add_argument('--output',type=Path,default=Path('../../sptm-boot-runtime-blobs'));p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C');a=p.parse_args();out=a.output;out.mkdir(parents=True,exist_ok=True)
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='saved source-prefix image/optional inventory continues to the actual required BootArgs dependency; explicit raw software range ABI exercises the downstream descriptor paths without providing blob/BootArgs contents',
  expected='unchanged prefix CPU/words/all ordered reads reusable; default C independently reruns image+optional then runtime on one Bus; software entry cases cover normal, absent optional, zero/size/phase/count diagnostics and partial store',
  reject='any ordered public/caller scratch/escaped diagnostics/RAM/strict/pending/architecture mismatch, target Frame/RAM input to C, successful service or final DT/complete BootArgs claim',source_prefix_parent=str(a.parent),software_cases_standalone_function_ABI=True,old_passed_scopes_reexecuted=0))
 plan=load(a.parent/'plan.json.gz');pp=out/'plan.json.gz'
 if not pp.exists():compressed(pp,plan)
 assert load(pp)==plan
 w,d,source=bind(a.firmware)
 if not(out/'source.json').exists():save(out/'source.json',source)
 own=[default_input(plan,a.firmware)]+cases(plan,a.firmware);ip=out/'inputs.json.gz'
 if not ip.exists():compressed(ip,own)
 assert load(ip)==own,'changed inputs require a new output directory'
 ts=[]
 for c in own:
  cp=out/(c['name']+'-input.json.gz')
  if not cp.exists():compressed(cp,c)
  assert load(cp)==c
  if c.get('run_prefix_C'):t=default_original(c,w,d,out,a.parent)
  else:
   tp=out/(c['name']+'-target.json.gz')
   if not tp.exists():compressed(tp,original(c,w,d))
   t=load(tp)
  ts.append(t)
 if a.targets_only:print([dict(name=c['name'],words=t.get('new_suffix_instructions',t['instructions']),reused=t.get('reused_prefix_instructions',0),stop=hex(t['stop']),strict=t['strict'])for c,t in zip(own,ts)]);return
 co=out/a.reference_name;lib=build(co);rows=[]
 # Freshly reconstructed raw fixtures above are the only C inputs.
 for c,t in zip(own,ts):
  cp=co/(c['name']+'-C.json.gz')
  if not cp.exists():compressed(cp,reference(lib,c))
  rows.append(compare(c,t,load(cp),co))
 failures=[r['name']for r in rows if r['errors']]
 result=dict(status='FAIL'if failures else'PASS_SPTM_BOOT_RUNTIME_BLOBS',cases=rows,failures=failures,new_original_words=sum(r['new_original_words']for r in rows),reused_original_words=sum(r['reused_original_words']for r in rows),public_accesses=sum(r['public_accesses']for r in rows),
  old_passed_scopes_reexecuted=0,C_uses_original_Frame_or_RAM=False,successful_callee_services=0,analysis_ADT_only=True,final_boot_DT_published=False,blob_contents_declared=False,complete_BootArgs_declared=False)
 save(co/'checks.json',result)
 if not failures:save(out/'checks.json',result)
 print(dict(status=result['status'],new_original_words=result['new_original_words'],reused_original_words=result['reused_original_words'],public_accesses=result['public_accesses'],failures=failures));assert not failures,failures

if __name__=='__main__':main()
