"""Real74D38 /arm-io compatible block, bounded before CTRR gathering."""
from __future__ import annotations
import argparse,copy,ctypes as C,struct,subprocess
from pathlib import Path
import sptm_boot_runtime_blobs_check as runtime
import sptm_io_ranges_check as io
from secure_dt_check import encode_node
from research.sptm_startup_memory.boot_caller_words import WORDS
from vnode_reference_check import U,Call,Bus,Invoke,Read,Write,Action,load,save,compressed,memory

HERE=Path(__file__).resolve().parent;B=runtime.B;ENTRY=B+0x74d38;BOUNDARY=B+0x74db0
NODE=0x1f20000;WRAPPER=0x1f80000;STACK=0xd800000;SP=STACK+0x3e00;RETURN=0x180000;FLAG=B+0x58810
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in'value stop missing width reads writes actions lookup_calls property_calls node compatible compatible_bytes flag'.split()]+[('status',C.c_uint),('returned',C.c_uint)]

def bind(k=None):
 w,d,source=runtime.bind(k);iw,id_,isource=io.bind(k)
 for pc,word in iw.items():
  if pc in w:assert w[pc]==word and d[pc]==id_[pc]
  w[pc]=word;d[pc]=id_[pc]
 im=io.debug.files(k)['sptm'];ranges=[]
 for lo,hi in[(ENTRY,BOUNDARY),(B+0x75130,B+0x7513c),(B+0x6dca4,B+0x6dcac),(B+0x6bf10,B+0x6c030)]:
  raw,proof=im.read(lo,hi-lo);ranges.append(dict(entry=lo,end=hi,source=proof))
  for i in io.vr.Cs(io.vr.CS_ARCH_ARM64,io.vr.CS_MODE_ARM).disasm(raw,lo):
   word=raw[i.address-lo:i.address-lo+4]
   if i.address-B in WORDS:assert int.from_bytes(word,'little')==WORDS[i.address-B][0]
   if i.address in w:assert w[i.address]==word
   w[i.address]=word;d[i.address]=(i.mnemonic,i.op_str)
  assert all(pc in w for pc in range(lo,hi,4))
 return w,d,dict(parent=source,lookup=isource,ranges=ranges,entry=ENTRY,boundary=BOUNDARY,
  words=[[pc,raw.hex(),*d[pc]]for pc,raw in sorted(w.items())],old_passed_scopes_reexecuted=0)

def declare_inputs(k,c):
 im=io.debug.files(k)['sptm']
 for a,n,role in[(B+0x7780,0x30,'actual /arm-io path/vector window'),(B+0x9460,0x30,'actual compatible literal/vector window'),
  (B+0xfb70,0x40,'actual arm-io,t8140 literal/vector window'),(B+0x6a40,0x30,'actual diagnostic literal'),
  (B+0xfb40,8,'actual stack guard'),(B+0x9a40,0x30,'actual name literal/vector window'),
  (B+0x6be00,16,'actual strcmp lane vector'),(B+0x6bf00,16,'actual strncmp lane vector'),(B+0x9c000,4,'actual string routine configuration')]:
  raw,proof=im.read(a,n);runtime.optional.add(c,a,raw,role,proof)
 runtime.optional.add(c,FLAG,b'\xa5','raw arm-io compatibility output storage')
 if 'arm_io_geometry'not in c:
  g=c['optional_geometry'];c['arm_io_geometry']=dict(sp=g['sp'],fp=g['fp'],wrapper=g['wrapper'],node=g['node'])
 return c['arm_io_geometry']

def abi(c,*,frame=None):
 if frame is not None:return dict(entry=ENTRY,registers=list(frame['x']),sp=frame['sp'],stop_pc=BOUNDARY,initial_q=frame['q'],initial_nzcv=frame['nzcv']<<28)
 g=c['arm_io_geometry'];x=[0x77220000+j for j in range(31)];x[20]=B+0x58000;x[29]=g['fp'];x[30]=RETURN
 return dict(entry=ENTRY,registers=x,sp=g['sp'],stop_pc=BOUNDARY,initial_q=bytes(512).hex(),initial_nzcv=0x20000000)

def fixture(k=None,*,tree=None,proof=None):
 if tree is None:tree,proof=io.template_tree()
 c=dict(blocks=[],source_blocks=[],architecture={},profile=1,software_profile=7,unicorn_cpu_model=3,private_ranges=[[STACK,SP]],
  native_boot_admission=False,native_loader_handoff=False,source_domain='explicit SPTM function ABI with raw T8132 template analysis ADT; no final DT publication',
  software_CPU='Unicorn MAX CPU3, PAuth inactive, opaque return',arm_io_geometry=dict(sp=SP,fp=SP+0xc0,wrapper=WRAPPER,node=NODE),run_runtime_C=False)
 for a,data,role,p in[(NODE,tree,'raw whole ADT analysis input',proof),(WRAPPER,struct.pack('<QQ',NODE,len(tree)),'explicit raw function ABI region wrapper',None),
  (B+0x589a0,struct.pack('<Q',WRAPPER),'explicit software DT wrapper pointer input',None),(STACK,b'\xcc'*0x4000,'raw caller scratch and private callee stack',None)]:runtime.optional.add(c,a,data,role,p)
 declare_inputs(k,c);c.update(abi(c));return c

def inputs(parent,k=None):
 old=load(parent/'software-three-present-input.json.gz');c=copy.deepcopy(old);c['name']='runtime-same-Bus-missing-arm-io';declare_inputs(k,c);c['run_runtime_C']=True
 rows=[c];c=fixture(k);c['name']='T8132-full-template';rows.append(c)
 from research.sptm_startup_memory.device_tree import project_template
 path=Path('../recovered-artifacts/firmware/DeviceTree.j717ap.im4p.payload');_,_,nodes=project_template(path.read_bytes());props=nodes['/device-tree/arm-io']
 for name,mode in[('software-matching-compatible','match'),('software-missing-compatible','missing')]:
  p=copy.deepcopy(props)
  if mode=='match':p['compatible']=b'arm-io,t8140\0'
  else:del p['compatible']
  tree=encode_node({'name':b'device-tree\0'},[encode_node(p)])
  c=fixture(k,tree=tree);c['name']=name;c['analysis_projection']=dict(source=str(path),node='/device-tree/arm-io',changes=[mode+' compatible'],children_pruned=True);rows.append(c)
 c=copy.deepcopy(rows[2]);c['name']='software-missing-flag-storage';runtime.optional.remove(c,FLAG,1);rows.append(c)
 return rows

def original(c,w,d):return runtime.original(c,w,d)

def continuation(c,w,d,out,parent):
 pp=out/'runtime-read-proven-target.json.gz'
 if not pp.exists():
  t=load(parent/'software-three-present-target.json.gz');assert not t['status']and t['stop']==ENTRY
  proved=runtime.inventory.read_proof(c,t,load(parent/'software-three-present-input.json.gz'),w,load(parent/'source.json'),out/'runtime-read-proof.json');compressed(pp,proved)
 prefix=load(pp);q=copy.deepcopy(c);q.update(abi(c,frame=prefix['frame']));q['blocks']=prefix['blocks'];q['original_only_checkpoint']=True
 ip=out/'runtime-arm-io-suffix-input.json.gz';tp=out/'runtime-arm-io-suffix-target.json.gz'
 if not ip.exists():compressed(ip,q)
 assert load(ip)==q
 if not tp.exists():compressed(tp,original(q,w,d))
 tail=load(tp);t=copy.deepcopy(tail)
 for key in('accesses','trace','architecture_events','pending'):t[key]=prefix[key]+tail[key]
 t.update(initial_frame=prefix['initial_frame'],instructions=prefix['instructions']+tail['instructions'],reused_prefix_instructions=prefix['instructions'],new_suffix_instructions=tail['instructions'])
 tp=out/(c['name']+'-target.json.gz')
 if not tp.exists():compressed(tp,t)
 assert load(tp)==t
 return t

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
 def invoke(_,p,out):calls.append(io.vr.pl.serial(p.contents));out.contents.status=4;out.contents.stop=p.contents.target;out.contents.missing=p.contents.target;return 0
 bus=Bus(None,read,read,write,action)
 if c.get('run_runtime_C'):
  a=runtime.abi(c);r=runtime.Result();lib.vm_sptm_boot_runtime_blobs_reference(C.byref(bus),a['entry'],(U*31)(*a['registers']),a['sp'],a['registers'][30],7,invoke,None,C.byref(r));results.append(io.vr.pl.serial(r));assert not r.status and r.stop==ENTRY
 a=abi(c);r=Result();lib.vm_sptm_boot_arm_io_reference(C.byref(bus),a['entry'],(U*31)(*a['registers']),a['sp'],a['registers'][30],7,invoke,None,C.byref(r))
 if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
 results.append(io.vr.pl.serial(r))
 return dict(status=r.status,result=io.vr.pl.serial(r),results=results,strict=strict,calls=calls,accesses=accesses,architecture_events=events,same_Bus_object=True,C_uses_original_Frame_or_RAM=False,
  blocks=[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in c['blocks']])

def build(out):
 out.mkdir(parents=True,exist_ok=True);units=['sptm_boot_arm_io.c','sptm_io_ranges.c','sptm_debug_header.c','sptm_boot_runtime_blobs.c']
 for name in units+[n[:-2]+'.h'for n in units]:
  p=out/name
  if not p.exists():p.write_bytes((HERE/name).read_bytes())
  assert p.read_bytes()==(HERE/name).read_bytes(),'C changed: use a new --reference-name'
 so=out/'reference.so'
 if not so.exists():
  p=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*[str(HERE/n)for n in units],'-o',str(so)],capture_output=True,text=True);(out/'build.log').write_text(p.stdout+p.stderr);assert not p.returncode,p.stderr
 lib=C.CDLL(str(so.resolve()))
 for name,result in[('vm_sptm_boot_arm_io_reference',Result),('vm_sptm_boot_runtime_blobs_reference',runtime.Result)]:getattr(lib,name).argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(result)]
 return lib

def compare(c,t,g,out):
 r=g['result'];errors=[];diff={};private=lambda a:any(lo<=a<hi for lo,hi in c['private_ranges'])
 def beats(rows):return[[m,pc,a+j,min(8,n-j),data[j*2:(j+min(8,n-j))*2]]for m,pc,a,n,data in rows if not private(a)for j in range(0,n,8)]
 ta,ga=beats(t['accesses']),beats(g['accesses'])
 if ta!=ga:
  j=next((j for j,(x,y)in enumerate(zip(ta,ga))if x!=y),min(len(ta),len(ga)));errors.append('ordered public access');diff=dict(index=j,original=ta[max(0,j-3):j+8],C=ga[max(0,j-3):j+8],counts=[len(ta),len(ga)])
 tm,gm=memory(t['blocks']),memory(g['blocks']);ram=[hex(a)for a in tm if not private(a)and tm[a]!=gm[a]]
 if ram:errors.append('applicable RAM')
 if(t['status'],t['stop'],t['strict'])!=(g['status'],r['stop'],g['strict']):errors.append('strict boundary')
 if t['architecture_events']!=g['architecture_events']:errors.append('architecture')
 if r['returned']:errors.append('claimed return')
 if len(t['pending'])!=len(g['calls']):errors.append('pending count')
 for p,q in zip(t['pending'],g['calls']):
  if any(p[n]!=q[n]for n in('pc','target','return_pc'))or any(p['arguments'][j]!=q['arguments'][j]for j in range(8)if q['defined_argument_mask']>>j&1):errors.append('pending arguments')
 if not t['status']and(r['stop']!=BOUNDARY or r['value']!=t['frame']['x'][0]):errors.append('boundary value')
 flag=gm.get(FLAG);expect={'T8132-full-template':0,'software-matching-compatible':1}
 if c['name']in expect and flag!=expect[c['name']]:errors.append('compatibility flag')
 if c.get('run_runtime_C')and(len(g['results'])!=2 or g['results'][0]['appended']!=3):errors.append('same Bus runtime production')
 save(out/(c['name']+'-difference.json'),dict(errors=errors,accesses=diff,RAM=ram[:32],strict=[t['strict'],g['strict']],C_results=g['results']))
 return dict(name=c['name'],status='FAIL'if errors else'PASS',errors=errors,new_original_words=t.get('new_suffix_instructions',t['instructions']),reused_original_words=t.get('reused_prefix_instructions',0),public_accesses=len(ta),applicable_RAM_bytes=sum(not private(a)for a in tm),stop=hex(t['stop']),strict=t['strict'],flag=flag,lookup_calls=r['lookup_calls'],property_calls=r['property_calls'],pending=r['pending'])

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--parent',type=Path,default=Path('../../sptm-boot-runtime-blobs'));p.add_argument('--firmware',type=Path,default=Path('../recovered-artifacts/firmware'));p.add_argument('--output',type=Path,default=Path('../../sptm-boot-arm-io'));p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C');a=p.parse_args();out=a.output;out.mkdir(parents=True,exist_ok=True)
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='real runtime checkpoint continues to required /arm-io dependency; original T8132 template analysis ADT covers actual compatible comparison/store before CTRR',expected='same CPU/words/all-read proof reuses4484 original runtime words; same Bus independent C runtime then arm-io; T8132 flag0 and explicit t8140 flag1; missing node/property/output exact strict/pending',reject='ordered public/RAM/architecture/strict/pending mismatch or target Frame/RAM supplied to C',old_passed_scopes_reexecuted=0,native_boot_admission=False,complete_BootArgs_declared=False,final_boot_DT_published=False))
 w,d,source=bind(a.firmware)
 if not(out/'source.json').exists():save(out/'source.json',source)
 own=inputs(a.parent,a.firmware);ip=out/'inputs.json.gz'
 if not ip.exists():compressed(ip,own)
 assert load(ip)==own,'changed input: use new output directory'
 targets=[]
 for c in own:
  ip=out/(c['name']+'-input.json.gz');tp=out/(c['name']+'-target.json.gz')
  if not ip.exists():compressed(ip,c)
  assert load(ip)==c
  if c.get('run_runtime_C'):t=continuation(c,w,d,out,a.parent)
  else:
   if not tp.exists():compressed(tp,original(c,w,d))
   t=load(tp)
  targets.append(t)
 if a.targets_only:print([dict(name=c['name'],new=t.get('new_suffix_instructions',t['instructions']),stop=hex(t['stop']),strict=t['strict'])for c,t in zip(own,targets)]);return
 co=out/a.reference_name;lib=build(co);rows=[]
 for c,t in zip(own,targets):
  cp=co/(c['name']+'-C.json.gz')
  if not cp.exists():compressed(cp,reference(lib,c))
  rows.append(compare(c,t,load(cp),co))
 result=dict(status='FAIL'if any(r['errors']for r in rows)else'PASS_SPTM_BOOT_ARM_IO',cases=rows,new_original_words=sum(r['new_original_words']for r in rows),reused_original_words=sum(r['reused_original_words']for r in rows),public_accesses=sum(r['public_accesses']for r in rows),old_passed_scopes_reexecuted=0,successful_callee_services=0,C_uses_original_Frame_or_RAM=False,native_boot_admission=False,final_boot_DT_published=False,complete_BootArgs_declared=False)
 save(co/'checks.json',result)
 if result['status']!='FAIL':save(out/'checks.json',result)
 print(result);assert result['status']!='FAIL',co/'checks.json'
if __name__=='__main__':main()
