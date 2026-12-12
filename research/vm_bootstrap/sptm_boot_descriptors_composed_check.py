"""Same-Bus73B4C image inventory ->74664 optional runtime-blob consumers."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess
from pathlib import Path
import sptm_boot_image_descriptors_check as image
import sptm_optional_blobs_check as optional
from vnode_reference_check import U,Bus,Invoke,Read,Write,Action,load,save,compressed,memory

HERE=Path(__file__).resolve().parent;B=image.B;ENTRY=image.ENTRY;BOUNDARY=optional.BOUNDARY
PARENT_CASE='source-prefix-image-descriptors'


def bind(k=None):
 w,d,source=image.bind(k);ow,od,os=optional.bind(k)
 for pc,raw in ow.items():
  if pc in w:assert w[pc]==raw and d[pc]==od[pc]
  w[pc]=raw;d[pc]=od[pc]
 assert d[B+0x74304]==('adrp','x22, #0xfffffff027058000')
 return w,d,dict(image=source,optional=os,entry=ENTRY,boundary=BOUNDARY,
  ABI_bridge='original X20/X28/FP/SP preserved;74304 makes X22 the same58000 page as declared X20; no targetFrame/RAM supplied to C',
  words=[[pc,raw.hex(),*d[pc]]for pc,raw in sorted(w.items())])


def optional_abi(raw):
 """Only declared live caller values and the bound74304 ADRP production."""
 x=list(raw['registers']);assert x[20]==B+0x58000
 # Actual74304 produces58000. Its value equals the unchanged declared X20;
 # no target register is consulted to prepare the C optional invocation.
 x[22]=x[20]
 return dict(entry=optional.ENTRY,registers=x,sp=raw['sp'],stop_pc=BOUNDARY,
  initial_q=raw['initial_q'],initial_nzcv=raw['initial_nzcv'])


def prepare(k,parent,out,words=None,decoded=None):
 parent=Path(parent);out=Path(out);out.mkdir(parents=True,exist_ok=True)
 checks=load(parent/'checks.json');assert checks['status']=='PASS_SPTM_BOOT_IMAGE_DESCRIPTORS'
 raw=load(parent/(PARENT_CASE+'-input.json.gz'));prefix=load(parent/(PARENT_CASE+'-target.json.gz'))
 assert not prefix['status']and prefix['stop']==optional.ENTRY and not prefix['pending']
 assert prefix['initial_frame']['x']==raw['registers']and prefix['initial_frame']['sp']==raw['sp']
 f=prefix['frame'];assert f['pc']==optional.ENTRY and f['sp']==raw['sp']
 assert f['x'][20]==raw['registers'][20]and f['x'][28:30]==raw['registers'][28:30]
 assert f['x'][22]==raw['registers'][20]
 ip=out/'input.json.gz'
 if not ip.exists():compressed(ip,raw)
 assert load(ip)==raw,'changed earliest input requires a new output directory'
 plan=load(parent/'plan.json.gz');pp=out/'plan.json.gz'
 if not pp.exists():compressed(pp,plan)
 assert load(pp)==plan
 suffix=copy.deepcopy(raw)
 suffix.update(name='same-bus-count19-six-optional-missing',entry=optional.ENTRY,
  registers=f['x'],sp=f['sp'],initial_q=f['q'],initial_nzcv=f['nzcv']<<28,
  stop_pc=BOUNDARY,blocks=prefix['blocks'],
  original_only_checkpoint=True,original_parent_target=str(parent/(PARENT_CASE+'-target.json.gz')),
  inherited_words=prefix['instructions'],new_raw_inputs=0,
  provenance='original alone resumes its own successfully produced inventory and actual74664 Frame; C independently starts before image production')
 sp=out/'optional-input.json.gz';tp=out/'optional-target.json.gz'
 if not sp.exists():compressed(sp,suffix)
 assert load(sp)==suffix,'changed original continuation requires a new output directory'
 if not tp.exists():
  if words is None:words,decoded,_=bind(k)
  compressed(tp,optional.original(load(sp),words,decoded))
 tail=load(tp)
 combined=copy.deepcopy(tail)
 for field in('accesses','trace','architecture_events','pending'):combined[field]=prefix[field]+tail[field]
 combined.update(initial_frame=prefix['initial_frame'],instructions=prefix['instructions']+tail['instructions'],
  reused_prefix_instructions=prefix['instructions'],new_suffix_instructions=tail['instructions'],
  source_prefix_target=str(parent/(PARENT_CASE+'-target.json.gz')),
  source_suffix_target=str(tp),input_blocks_unchanged=True)
 cp=out/'target.json.gz'
 if not cp.exists():compressed(cp,combined)
 assert load(cp)==combined
 save(out/'prefix-reuse.json',dict(parent_input=str(parent/(PARENT_CASE+'-input.json.gz')),
  parent_target=str(parent/(PARENT_CASE+'-target.json.gz')),parent_status=checks['status'],
  reused_original_words=prefix['instructions'],same_raw_input=True,new_raw_inputs=0,
  reuse_reason='identical original input and untouched original target; no prior word or CPU instruction is replayed',
  original_continuation_uses_own_frame=True,C_uses_original_frame=False))
 return raw,load(cp)


def reference(lib,raw):
 cells=memory(raw['blocks']);accesses=[];strict=[];calls=[];events=[];results=[]
 @Read
 def read(_,pc,a,n,out):
  if any(a+j not in cells for j in range(n)):strict.append([1,pc,a,n]);return 0
  data=bytes(cells[a+j]for j in range(n));out[0]=int.from_bytes(data,'little');accesses.append(['r',pc,a,n,data.hex()]);return 1
 @Write
 def write(_,pc,a,n,v):
  if any(a+j not in cells for j in range(n)):strict.append([2,pc,a,n]);return 0
  data=(v&((1<<(8*n))-1)).to_bytes(n,'little');cells.update(enumerate(data,a));accesses.append(['w',pc,a,n,data.hex()]);return 1
 @Action
 def action(_,kind,pc,word,out):events.append(dict(kind=kind,pc=pc,operand=word,known=False));strict.append([3,pc,word,0]);return 0
 @Invoke
 def invoke(_,p,out):
  calls.append(image.debug.vr.pl.serial(p.contents));out.contents.status=4;out.contents.stop=p.contents.target;out.contents.missing=p.contents.target;return 0
 bus=Bus(None,read,read,write,action);first=image.Result()
 lib.vm_sptm_boot_image_descriptors_reference(C.byref(bus),ENTRY,(U*31)(*raw['registers']),raw['sp'],raw['registers'][30],7,invoke,None,C.byref(first))
 results.append(image.debug.vr.pl.serial(first))
 split_accesses=len(accesses)
 r=first
 if not first.status:
  assert first.stop==optional.ENTRY and not first.returned
  a=optional_abi(raw);last=optional.Result()
  lib.vm_sptm_optional_blobs_reference(C.byref(bus),a['entry'],(U*31)(*a['registers']),a['sp'],a['registers'][30],7,invoke,None,C.byref(last))
  results.append(image.debug.vr.pl.serial(last));r=last
 if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
 return dict(status=r.status,result=image.debug.vr.pl.serial(r),results=results,strict=strict,calls=calls,
  accesses=accesses,architecture_events=events,image_access_count=split_accesses,same_Bus_object=True,
  blocks=[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in raw['blocks']])


def build(out):
 out=Path(out);out.mkdir(parents=True,exist_ok=True)
 units=['sptm_boot_image_descriptors.c','sptm_optional_blobs.c','sptm_debug_header.c','sptm_boot_descriptor.c']
 for name in units+[name[:-2]+'.h'for name in units]:
  source=HERE/name;snapshot=out/name
  if not snapshot.exists():snapshot.write_bytes(source.read_bytes())
  assert snapshot.read_bytes()==source.read_bytes(),'changed C/header requires a new --reference-name'
 so=out/'reference.so'
 if not so.exists():
  p=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*[str(HERE/n)for n in units],'-o',str(so)],capture_output=True,text=True)
  (out/'build.log').write_text(p.stdout+p.stderr);assert not p.returncode,p.stderr
 lib=C.CDLL(str(so.resolve()))
 for name,result in[('vm_sptm_boot_image_descriptors_reference',image.Result),('vm_sptm_optional_blobs_reference',optional.Result)]:
  getattr(lib,name).argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(result)]
 return lib


def compare(raw,t,g,out):
 errors=[];difference={};r=g['result']
 private=lambda a:any(lo<=a<hi for lo,hi in raw['private_ranges'])
 def beats(rows):return[[m,pc,a+j,min(8,n-j),data[j*2:(j+min(8,n-j))*2]]for m,pc,a,n,data in rows if not private(a)for j in range(0,n,8)]
 ta,ga=beats(t['accesses']),beats(g['accesses'])
 if ta!=ga:
  j=next((j for j,(a,b)in enumerate(zip(ta,ga))if a!=b),min(len(ta),len(ga)));errors.append('ordered public access')
  difference=dict(index=j,original=ta[max(0,j-3):j+8],C=ga[max(0,j-3):j+8],counts=[len(ta),len(ga)])
 tm,gm=memory(t['blocks']),memory(g['blocks']);ram=[hex(a)for a in tm if not private(a)and tm[a]!=gm[a]]
 if ram:errors.append('applicable RAM')
 if(t['status'],t['stop'],t['strict'])!=(g['status'],r['stop'],g['strict']):errors.append('strict boundary')
 if t['architecture_events']!=g['architecture_events']:errors.append('architecture')
 if t['pending']or g['calls']or r['pending']['target']:errors.append('unexpected pending')
 if r['returned']or r['stop']!=BOUNDARY or r['value']!=t['frame']['x'][0]:errors.append('internal boundary')
 if len(g['results'])!=2 or not g['same_Bus_object']:errors.append('same Bus sequence')
 if len(g['results'])==2:
  a,b=g['results']
  if(a['required_queries'],a['optional_queries'],a['appended'],a['count'],b['queries'],b['appended'],b['skipped'])!=(17,5,19,19,6,0,6):errors.append('producer/consumer counts')
 count=int.from_bytes(bytes(gm[image.COUNT+j]for j in range(4)),'little');rows=[]
 if count!=19:errors.append('final inventory count')
 for i in range(min(count,40)):
  address=image.ROWS+i*40;data=bytes(gm[address+j]for j in range(40));ptr=int.from_bytes(data[:8],'little')
  name=bytes(gm.get(ptr+j,0)for j in range(32)).split(b'\0')[0].decode('ascii',errors='replace')
  rows.append(dict(index=i,name=name,name_pointer=ptr,kind=data[8],PA=int.from_bytes(data[16:24],'little'),pages=int.from_bytes(data[32:36],'little'),flags=data[36],bytes=data.hex()))
 save(out/'difference.json',dict(errors=errors,accesses=difference,RAM=ram[:32],strict=[t['strict'],g['strict']],C_results=g['results'],caller_scratch_compared=True))
 save(out/'inventory.json',dict(count=count,rows=rows,source='C-produced image rows, retained on the same Bus through six real missing-optional queries'))
 return dict(status='FAIL'if errors else'PASS_SAME_BUS_BOOT_DESCRIPTORS',errors=errors,
  reused_image_original_words=t['reused_prefix_instructions'],new_optional_original_words=t['new_suffix_instructions'],composed_original_words=t['instructions'],
  ordered_public_accesses=len(ta),applicable_RAM_bytes=sum(not private(a)for a in tm),strict=t['strict'],stop=hex(t['stop']),
  final_inventory_count=count,inventory=rows,C_results=g['results'],same_Bus_object=True,
  source_committed_fields=len(raw['source_committed_fields']),new_raw_inputs=0,C_uses_original_Frame_or_RAM=False,
  preceding73914_validation_joined=False,analysis_ADT_only=True,final_boot_DT_published=False,
  old_passed_scopes_reexecuted=0,successful_callee_services=0)


def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--parent',type=Path,default=Path('../../sptm-boot-image-descriptors'));p.add_argument('--firmware',type=Path,default=Path('../recovered-artifacts/firmware'));p.add_argument('--output',type=Path,default=Path('../../sptm-boot-descriptors-composed'));p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C');a=p.parse_args();out=a.output;out.mkdir(parents=True,exist_ok=True)
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='the unchanged source-prefix image ABI produces19 descriptors, then the same Bus can execute all six missing optional-runtime consumers without changing that inventory',expected='reuse saved19076-word original image target; new count19 optional continuation stops74A6C; C reruns image from raw21-field analysis ADT then optional on one Bus; all public reads/writes/RAM/strict/value match',reject='any targetFrame/RAM supplied to C, extra raw bytes, repeated image guest execution, descriptor or counter injected across stages, or comparison mismatch',parent=str(a.parent),preceding73914_validation_joined=False))
 w,d,source=bind(a.firmware)
 if not(out/'source.json').exists():save(out/'source.json',source)
 raw,t=prepare(a.firmware,a.parent,out,w,d)
 if a.targets_only:print(dict(reused_words=t['reused_prefix_instructions'],new_words=t['new_suffix_instructions'],stop=hex(t['stop']),strict=t['strict']));return
 co=out/a.reference_name;lib=build(co)
 # Independently reconstruct the earliest raw ADT/count/kind/stack fixture.
 own=image.fixture(load(out/'plan.json.gz'),a.firmware);own['name']=PARENT_CASE;assert own==raw
 cp=co/'C.json.gz'
 if not cp.exists():compressed(cp,reference(lib,own))
 result=compare(own,t,load(cp),co);save(co/'checks.json',result)
 if not result['errors']:
  save(out/'checks.json',result);save(out/'inventory.json',load(co/'inventory.json'))
 print({k:result[k]for k in('status','reused_image_original_words','new_optional_original_words','composed_original_words','final_inventory_count','errors')});assert not result['errors'],result['errors']
if __name__=='__main__':main()
