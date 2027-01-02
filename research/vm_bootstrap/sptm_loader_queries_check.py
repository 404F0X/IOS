"""Source-loader committed fields -> raw analysis ADT -> real required queries."""
from __future__ import annotations
import argparse,copy,ctypes as C,struct,subprocess
from pathlib import Path
import sptm_debug_header_check as debug
from secure_dt_check import encode_node
from sptm_loader_backing import LoaderBacking
from vnode_reference_check import U,Bus,Invoke,Read,Write,Action,load,save,compressed,memory

HERE=Path(__file__).resolve().parent;B=debug.B;ENTRY=debug.REQUIRED;RETURN=0x130000
NODE=0x1c20000;WRAPPER=0x1c40000;STACK=0xd500000;SP=STACK+0x3e00
KEYS={'SPTM-ro':B+0x66ec,'BootKC-ro':B+0x66f4,'TXM-ro':B+0x66fe,'RTBuddySeg':B+0x69e4}
Result=debug.Result

def bind(k=None):
 w,d,receipt=debug.bind(k)
 receipt.update(consumer_entry=ENTRY,consumer_scope='72858 required query,726A0 bounded property traversal and original strcmp; no890A8 translation/header publisher',producer='complete source-loader committed memory_map prefix; serialized as explicit analysis-function ABI')
 return w,d,receipt

def plan_properties(plan):
 """Use every committed source prefix field, retaining source insertion order."""
 fields=plan['memory_map'];assert isinstance(fields,dict)and fields
 for name in ('SPTM-ro','BootKC-ro','TXM-ro'):assert name in fields,name
 assert 'RTBuddySeg'not in fields,'expected loader prefix to stop before this field commits'
 props={'name':b'memory-map\0'}
 for name,pair in fields.items():
  assert isinstance(name,str)and name!='name'and len(name.encode('ascii'))<32
  assert isinstance(pair,(list,tuple))and len(pair)==2,(name,pair)
  assert all(type(v)is int and 0<=v<1<<64 for v in pair),(name,pair)
  props[name]=struct.pack('<QQ',*pair)
 return props

def fixture(plan,k=None):
 """Fresh function environment; no old debug fixture, rows or header outputs."""
 props=plan_properties(plan);node=encode_node(props);im=debug.files(k)['sptm']
 c=dict(name='source-loader-committed-map-raw-ADT',blocks=[],architecture={},profile=1,software_profile=7,unicorn_cpu_model=3,
  private_ranges=[[STACK,STACK+0x4000]],successful_callee_services=0,native_boot_admission=False,native_loader_handoff=False,
  analysis_ADT_only=True,final_boot_DT_published=False,source_prefix_boundary='RTBuddySeg missing; None-DT path has only reserved final DT storage',
  geometry=dict(node=NODE,node_size=len(node),wrapper=WRAPPER,sp=SP),committed_memory_map=copy.deepcopy(plan['memory_map']),
  software_ABI='raw ADT serialization of committed loader-prefix object, explicit node/wrapper globals and private stack; no native BootArgs or final boot DT publication',
  source_blocks=[])
 def add(a,data,role,proof=None):
  assert not any(max(a,b['address'])<min(a+len(data),b['address']+len(b['data'])//2)for b in c['blocks']),(hex(a),role)
  c['blocks'].append(dict(address=a,data=data.hex()));c['source_blocks'].append(dict(address=a,bytes=len(data),role=role,source=proof))
 for a,data,role in [(NODE,node,'raw analysis ADT node encoded from every committed memory_map pair'),
  (WRAPPER,struct.pack('<QQ',NODE,len(node)),'software query region bounds wrapper'),
  (B+0x586f8,struct.pack('<Q',NODE),'explicit function ABI memory-map node pointer'),
  (B+0x589a0,struct.pack('<Q',WRAPPER),'explicit function ABI wrapper pointer'),
  (STACK,b'\xcc'*0x4000,'private query stack/scratch raw backing')]:add(a,data,role)
 # Bind original query strings including actual vector-read windows. These
 # disjoint immutable ranges also retain escaped diagnostic-format pointers.
 for a,n,role in [(B+0x66e0,0x50,'original three required query names'),(B+0x69d0,0x40,'original RTBuddySeg name'),
                  (B+0x6b10,0x70,'original required-query diagnostic literals'),(B+0x6be00,16,'original strcmp lane mask'),
                  (B+0x9c000,4,'original strcmp scalar configuration')]:
  data,proof=im.read(a,n);add(a,data,role,proof)
 cells=memory(c['blocks'])
 for name,a in KEYS.items():assert bytes(cells[a+j]for j in range(len(name)+1))==name.encode()+b'\0'
 c['serialized_node']=node.hex();return c

def abi(c,name):
 assert name in KEYS
 x=[0x66110000+j for j in range(31)];x[0]=KEYS[name];x[1]=1;x[30]=RETURN
 return dict(entry=ENTRY,registers=x,sp=c['geometry']['sp'],stop_pc=RETURN,initial_q=bytes(512).hex(),initial_nzcv=0x20000000)

def cases(plan,k=None):
 base=fixture(plan,k);rows=[]
 for key in KEYS:
  c=copy.deepcopy(base);c.update(name='required-'+key,query=key,**abi(c,key));rows.append(c)
 return rows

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
 bus=Bus(None,read,read,write,action);r=Result();lib.vm_sptm_debug_header_reference(C.byref(bus),c['entry'],(U*31)(*c['registers']),c['sp'],RETURN,7,invoke,None,C.byref(r))
 if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
 return dict(status=r.status,result=debug.vr.pl.serial(r),strict=strict,calls=calls,architecture_events=events,accesses=accesses,
  blocks=[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in c['blocks']])

def build(out):
 out=Path(out);out.mkdir(parents=True,exist_ok=True);source=HERE/'sptm_debug_header.c';snapshot=out/'sptm_debug_header.c'
 if not snapshot.exists():snapshot.write_bytes(source.read_bytes())
 assert snapshot.read_bytes()==source.read_bytes(),'changed C requires a new --reference-name'
 so=out/'reference.so'
 if not so.exists():
  proc=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(source),'-o',str(so)],capture_output=True,text=True);(out/'build.log').write_text(proc.stdout+proc.stderr);assert not proc.returncode,proc.stderr
 lib=C.CDLL(str(so.resolve()));lib.vm_sptm_debug_header_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)];return lib

def compare(c,t,g,out):
 result=g['result'];escaped=[[t['frame']['sp'],t['frame']['sp']+24]]if t['pending']else[]
 private=lambda a:any(lo<=a<hi for lo,hi in c['private_ranges'])and not any(lo<=a<hi for lo,hi in escaped)
 def beats(rows):return[[m,pc,a+j,min(8,n-j),raw[j*2:(j+min(8,n-j))*2]]for m,pc,a,n,raw in rows if not private(a)for j in range(0,n,8)]
 ta,ga=beats(t['accesses']),beats(g['accesses']);errors=[];difference={}
 if ta!=ga:
  j=next((j for j,(a,b)in enumerate(zip(ta,ga))if a!=b),min(len(ta),len(ga)));errors.append('ordered public accesses');difference=dict(index=j,original=ta[max(0,j-2):j+8],C=ga[max(0,j-2):j+8],counts=[len(ta),len(ga)])
 tm,gm=memory(t['blocks']),memory(g['blocks']);ram=[hex(a)for a in tm if not private(a)and tm[a]!=gm[a]]
 if ram:errors.append('applicable RAM')
 if(t['status'],t['stop'],t['strict'])!=(g['status'],result['stop'],g['strict']):errors.append('strict boundary')
 if t['architecture_events']!=g['architecture_events']:errors.append('architecture')
 if len(t['pending'])!=len(g['calls']):errors.append('pending count')
 for p,q in zip(t['pending'],g['calls']):
  if any(p[n]!=q[n]for n in('pc','target','return_pc'))or any(p['arguments'][j]!=q['arguments'][j]for j in range(8)if q['defined_argument_mask']&(1<<j)):errors.append('pending arguments')
  if any(result['pending'][n]!=q[n]for n in('pc','target','return_pc','defined_argument_mask','arguments')):errors.append('pending result')
 payload=None
 if c['query']!='RTBuddySeg':
  if t['status']or not result['returned']or result['value']!=t['frame']['x'][0]or result['stop']!=RETURN:errors.append('return')
  if not t['status']and not g['status']:
   a=result['value'];payload=struct.unpack('<QQ',bytes(gm[a+j]for j in range(16)))
   if list(payload)!=c['committed_memory_map'][c['query']]:errors.append('full source-plan PA/length')
 else:
  expected=[4,B+0x94a44,B+0x94a44,0]
  if t['strict']!=[expected]or not t['pending']or t['pending'][-1]['pc']!=B+0x72904 or result['returned']:errors.append('real missing-required diagnostic')
 save(out/(c['name']+'-difference.json'),dict(errors=errors,accesses=difference,RAM=ram[:32],strict=[t['strict'],g['strict']],C_result=result,escaped_diagnostic_stack=escaped))
 return dict(name=c['name'],status='FAIL'if errors else'PASS',errors=errors,new_original_words=t['instructions'],public_accesses=len(ta),applicable_RAM_bytes=sum(not private(a)for a in tm),stop=hex(t['stop']),strict=t['strict'],returned=result['returned'],property_pointer=result['value'],PA_and_full_length=payload,escaped_diagnostic_stack=escaped,pending=result['pending'])

def source_samples(plan):
 reader=LoaderBacking(plan);rows=[]
 try:
  for name in ('SPTM-ro','BootKC-ro','TXM-ro'):
   pa,length=plan['memory_map'][name];assert length>0;data=reader.read(pa,min(length,32));rows.append(dict(name=name,PA=pa,full_length=length,sample=data.hex(),sample_bytes=len(data),source='LoaderBacking over complete source-loader descriptors; no image-length truncation'))
 finally:reader.close()
 return rows

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--plan',type=Path,default=Path('../../sptm-loader-plan/large-prefix.json'));p.add_argument('--firmware',type=Path,default=Path('../recovered-artifacts/firmware'));p.add_argument('--output',type=Path,default=Path('../../sptm-loader-queries'));p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C');a=p.parse_args();out=a.output;out.mkdir(parents=True,exist_ok=True)
 plan=load(a.plan);plan_properties(plan)
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='complete source-derived loader committed memory_map prefix can be serialized as an explicit analysis ADT function ABI, then consumed by real72858/726A0/strcmp without hand-filled ro values',expected='three required ro lookups return the exact committed PA/full length; RTBuddySeg reaches real72904->94A44 with escaped diagnostic arguments',reject='any ordered8B public-access/RAM/return/strict/pending/architecture difference, source-image range truncation, successful service, oldRAM or final-boot-DT publication claim',source_plan=str(a.plan),analysis_ADT_only=True,final_boot_DT_published=False,translator_and_TTBR_executed=False,old_passed_scopes_reexecuted=0))
 pp=out/'plan.json.gz'
 if not pp.exists():compressed(pp,plan)
 assert load(pp)==plan,'changed source plan requires a new --output'
 w,d,source=bind(a.firmware)
 if not(out/'source.json').exists():save(out/'source.json',source)
 ip=out/'inputs.json.gz'
 if not ip.exists():compressed(ip,cases(plan,a.firmware))
 inputs=load(ip);targets=[]
 for c in inputs:
  tp=out/(c['name']+'-target.json.gz')
  if not tp.exists():compressed(tp,debug.original(c,w,d))
  targets.append(load(tp))
 if a.targets_only:print([dict(name=c['name'],words=t['instructions'],stop=hex(t['stop']),strict=t['strict'])for c,t in zip(inputs,targets)]);return
 co=out/a.reference_name;co.mkdir(exist_ok=True);lib=build(co)
 # Serialize again from the source prefix object, independently of target
 # Frames, target RAM or returned property pointers.
 own_inputs=cases(plan,a.firmware);assert own_inputs==inputs
 rows=[]
 for c,t,own in zip(inputs,targets,own_inputs):
  cp=co/(c['name']+'-C.json.gz')
  if not cp.exists():compressed(cp,reference(lib,own))
  rows.append(compare(c,t,load(cp),co))
 failures=[row['name']for row in rows if row['errors']];samples=source_samples(plan);save(out/'source-ro-samples.json',samples)
 result=dict(status='FAIL'if failures else'PASS_SOURCE_LOADER_REQUIRED_QUERIES',cases=rows,new_original_words=sum(t['instructions']for t in targets),failures=failures,source_ro_samples=samples,complete_plan_preserved=True,committed_fields=len(plan['memory_map']),analysis_ADT_only=True,final_boot_DT_published=False,translator_and_TTBR_executed=False,successful_callee_services=0,old_passed_scopes_reexecuted=0,C_input_from_independent_source_plan_serialization=True)
 save(co/'checks.json',result)
 if not failures:save(out/'checks.json',result)
 print(dict(status=result['status'],cases=len(rows),new_original_words=result['new_original_words'],committed_fields=result['committed_fields'],failures=failures));assert not failures,failures
if __name__=='__main__':main()
