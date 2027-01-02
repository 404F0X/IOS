"""Real74DB0 gather ->76524 checks/publication, strict protection bank."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,struct,subprocess
from pathlib import Path
import sptm_boot_arm_io_check as arm
import sptm_entry_sprr_source as sprr
import arm_vm_layout_check as layout
from research.sptm_startup_memory.ctrr_range_words import WORDS
from vnode_reference_check import U,Call,Bus,Invoke,Read,Write,Action,load,save,compressed,memory

HERE=Path(__file__).resolve().parent;B=arm.B;ENTRY=B+0x74db0;PRODUCER=B+0x76524;BOUNDARY=B+0x74efc;RETURN=0x190000
FIELDS=B+0x58818;SOURCE_SO=Path('../../sptm-entry-sprr-source/source_adapter.so')
MSRS=[B+0x766c0+i*8 for i in range(12)]
COMMUNITY='pinned-m1n1-1c6e5d8914628250709350418546f6bdc426f8cd-shadow-mask-low12'
MAINTENANCE=dict(processing_elements=1,memory='Normal RAM',commit='synchronous program order',device_DMA_observers=[],other_async_operations=[],TLB_entries=[],hardware_protection=False)
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in'value stop missing width reads writes actions queries producer_entered fields_written'.split()]+[('arguments',U*12),('argument_mask',U),('status',C.c_uint),('returned',C.c_uint)]

def bind(k=None):
 w,d,parent=arm.bind(k);im=arm.io.debug.files(k)['sptm'];ranges=[]
 for lo,hi in[(ENTRY,BOUNDARY),(PRODUCER,B+0x768b4)]:
  raw,proof=im.read(lo,hi-lo);ranges.append(dict(entry=lo,end=hi,source=proof))
  for i in arm.io.vr.Cs(arm.io.vr.CS_ARCH_ARM64,arm.io.vr.CS_MODE_ARM).disasm(raw,lo):
   word=raw[i.address-lo:i.address-lo+4];assert int.from_bytes(word,'little')==WORDS[i.address-B][0],hex(i.address)
   if i.address in w:assert w[i.address]==word
   w[i.address]=word;d[i.address]=(i.mnemonic,i.op_str)
 return w,d,dict(parent=parent,ranges=ranges,entry=ENTRY,producer=PRODUCER,boundary=BOUNDARY,
  words=[[pc,raw.hex(),*d[pc]]for pc,raw in sorted(w.items())],algorithm_reuse='research/sptm_startup_memory/ctrr_range.c; new actual-PC access and diagnostic order',old_passed_scopes_reexecuted=0)

def declare_inputs(k,c):
 c.setdefault('ctrr_mode','explicit-gather-ABI')
 im=arm.io.debug.files(k)['sptm']
 for a,n,role in[(B+0x66e0,0xc0,'actual TXM/BootKC-rs names/vector windows'),(B+0x6940,0xa0,'actual CL4/SPTM/TXM/BootKC names/vector windows'),
  (B+0x6b10,0x70,'actual required query diagnostic literals'),(B+0x8140,0x60,'actual query size diagnostic literal'),
  (B+0x6f00,0x1b0,'actual range diagnostic formats and names'),(B+0x7e40,0x30,'actual CTRR-C/D names')]:
  data,proof=im.read(a,n);arm.runtime.optional.add(c,a,data,role,proof)
 arm.runtime.optional.add(c,FIELDS,b'\xa5'*96,'raw twelve range output fields; retain existing recipient storage')
 if 'ctrr_geometry'not in c:
  g=c.get('arm_io_geometry',c.get('optional_geometry'));c['ctrr_geometry']=dict(sp=g['sp'],fp=g['fp'])
 return c['ctrr_geometry']

def abi(c,entry=ENTRY,*,frame=None):
 if frame is not None:return dict(entry=entry,registers=list(frame['x']),sp=frame['sp'],stop_pc=frame['x'][30]if entry==PRODUCER else BOUNDARY,initial_q=frame['q'],initial_nzcv=frame['nzcv']<<28)
 g=c['ctrr_geometry'];x=[0x77220000+j for j in range(31)];x[20]=B+0x58000;x[29]=g['fp'];x[30]=RETURN
 if entry==PRODUCER:x[:8]=c['software_range_arguments'][:8]
 return dict(entry=entry,registers=x,sp=g['sp'],stop_pc=RETURN if entry==PRODUCER else BOUNDARY,initial_q=bytes(512).hex(),initial_nzcv=0x20000000)

def replace(c,a,data,role):
 arm.runtime.optional.remove(c,a,len(data));arm.runtime.optional.add(c,a,data,role)

def range_arguments(plan):
 p=plan['memory_map'];pairs=[('CL4-rx','SPTM-rx'),('TXM-ro','BootKC-rs'),('SPTM-rx','SPTM-rx'),('CL4-rx','CL4-rx'),('TXM-rx','TXM-bx'),('BootKC-rx','BootKC-bx')]
 return [v for begin,end in pairs for v in(p[begin][0],(sum(p[end])-1)&((1<<64)-1))]

def fixture(plan,k=None,*,entry=ENTRY,arguments=None,community=False,maintenance=False):
 c=arm.runtime.fixture(plan,k);c['run_runtime_C']=False;c['ctrr_mode']='explicit-gather-ABI'if entry==ENTRY else'explicit-producer-ABI';declare_inputs(k,c)
 a=range_arguments(plan)if arguments is None else list(arguments);c['software_range_arguments']=a
 for address,data,role in[(arm.FLAG,b'\0','explicit76524 function input compatibility flag'),
  (B+0x59238,struct.pack('<Q',a[0]),'explicit software CTRR-C containment low'),(B+0x59248,struct.pack('<Q',(a[1]+1)&((1<<64)-1)),'explicit software CTRR-C containment high'),
  (B+0x59230,struct.pack('<Q',a[2]),'explicit software CTRR-D containment low'),(B+0x59240,struct.pack('<Q',(a[3]+1)&((1<<64)-1)),'explicit software CTRR-D containment high'),
  (B+0xa51b0,b'\0','explicit software second containment check flag')]:replace(c,address,data,role)
 if entry==PRODUCER:
  for i in range(4):replace(c,c['ctrr_geometry']['sp']+i*8,struct.pack('<Q',a[8+i]),'explicit76524 raw stack argument')
 c['community_model']=COMMUNITY if community else None;c['maintenance_domain']=copy.deepcopy(MAINTENANCE)if maintenance else None
 c['source_CPU_bank']='fresh original sprr_init_cpu software shadow'if community else'unknown native protection registers';c['native_protection_bank']='unknown'
 c.update(abi(c,entry));return c

def node_offset(blob,path):
 def visit(p,parent):
  start=p;count,children=struct.unpack_from('<II',blob,p);p+=8;name=None
  for _ in range(count):
   key=blob[p:p+32].split(b'\0')[0];n=struct.unpack_from('<I',blob,p+32)[0]
   if key==b'name':name=blob[p+36:p+36+n].split(b'\0')[0].decode()
   p=(p+36+n+3)&~3
  current=parent+'/'+name;found=start if current==path else None
  for _ in range(children):
   p,q=visit(p,current)
   if q is not None:found=q
  return p,found
 end,found=visit(0,'');assert end==len(blob)and found is not None;return found

def inputs(parent,plan,k=None):
 base=load(parent/'T8132-full-template-input.json.gz');base['ctrr_mode']='same-Bus-arm-io';declare_inputs(k,base);base['name']='T8132-missing-memory-map-global';rows=[base]
 c=copy.deepcopy(base);c['name']='T8132-memory-map-node-ABI-missing-CL4-rx';g=c['arm_io_geometry'];blob=next(bytes.fromhex(b['data'])for b in c['blocks']if b['address']==g['node']);offset=node_offset(blob,'/device-tree/chosen/memory-map')
 arm.runtime.optional.add(c,B+0x586f8,struct.pack('<Q',g['node']+offset),'explicit function ABI pointer to original raw template memory-map node; no guest lookup/publication claim');c['memory_map_node_ABI']=dict(serialized_node_offset=offset,node=g['node']+offset);rows.append(c)
 for name,kw in[('source21-gather-native-register-unknown',{}),('source21-gather-community-complete',dict(community=True,maintenance=True))]:
  c=fixture(plan,k,**kw);c['name']=name;rows.append(c)
 a=range_arguments(plan)
 for name,edit in[('producer-C-containment-failure','containC'),('producer-D-containment-failure','containD'),('producer-CTXR-C-zero-begin','begin'),('producer-CTXR-D-invalid-end','end'),('producer-CTXR-D-reversed','order'),('producer-late-output-fault','fault'),('producer-compatible-skip','skip'),('producer-community-missing-maintenance','maintenance')]:
  b=list(a)
  if edit=='begin':b[8]=0
  if edit=='end':b[11]=(1<<64)-1
  if edit=='order':b[10]=b[11]+1
  c=fixture(plan,k,entry=PRODUCER,arguments=b,community=edit=='maintenance');c['name']=name
  if edit=='containC':replace(c,B+0x59238,struct.pack('<Q',a[0]-1),'explicit failing CTRR-C lower containment input')
  if edit=='containD':replace(c,B+0x59230,struct.pack('<Q',a[2]-1),'explicit failing CTRR-D lower containment input')
  if edit=='fault':arm.runtime.optional.remove(c,B+0x58850,8)
  if edit=='skip':replace(c,arm.FLAG,b'\1','explicit76524 function input compatible-skip flag')
  rows.append(c)
 return rows

class Domain:
 """Explicit pinned community shadow; no native register/lock observations."""
 def __init__(self,c,w,d):
  self.c=c;self.w=w;self.d=d;self.ranges={};self.events=[];self.order=0;self.fetch=0;self.tlbi=[];self.source=None
  if c.get('community_model')==COMMUNITY:
   self.source=sprr.SourceSPRR(SOURCE_SO.resolve(),software_cold=True);self.initial=self.source.state()
  else:self.initial=dict(native_context='unknown')
 def call(self,kind,pc,operand):
  word=int.from_bytes(self.w[pc],'little');op,args=self.d[pc];known=False;reason=None;value=None;before=None
  if kind==13:
   assert pc in MSRS and op=='msr';name=args.split(',')[0]
   if self.source is None:reason='unknown native protection-register bank; explicit community model absent'
   else:known=True;before=self.ranges.get(name);value=operand&~0xfff;self.ranges[name]=value
  elif kind in(11,14):
   assert operand==word and op in('isb','dsb','tlbi')
   if self.c.get('maintenance_domain')!=MAINTENANCE:reason='explicit synchronous Normal-RAM/local-empty-TLB maintenance domain missing'
   elif self.source is None:reason='community protection bank missing'
   else:
    known=True
    if op=='isb':self.fetch+=1
    elif op=='dsb':self.order+=1
    else:self.tlbi.append(dict(pc=pc,entries_before=[],entries_after=[]))
  else:raise AssertionError((kind,hex(pc)))
  event=dict(kind=kind,pc=pc,word=word,operand=operand,known=known,source_model=self.c.get('community_model'),native_protection_bank='unknown',before=before,value=value,order_epoch=self.order,fetch_epoch=self.fetch)
  if reason:event['reason']=reason
  self.events.append(event);return known,0,event
 def state(self):return dict(initial_source_cpu=self.initial,range_shadows=self.ranges,order_epoch=self.order,fetch_epoch=self.fetch,TLBI_requests=self.tlbi,native_protection_bank='unknown')
 def close(self):
  if self.source:self.source.close()

def original(c,w,d):
 """Same original-word CPU oracle; every new system operation is explicit."""
 domain=Domain(c,w,d);text=inspect.getsource(layout.oracle.original)
 text=text.replace('for _ in range(500):','for _ in range(200000):').replace("if pc==c['registers'][30]:break","if pc==c.get('stop_pc',c['registers'][30]):break")
 text=text.replace('initial=frame()','initial=frame();before=initial').replace('op,args=decoded[pc];','before=frame();op,args=decoded[pc];')
 branch="""elif op in ('msr','isb','dsb','tlbi'):
            kind=13 if op=='msr'else 14 if op=='tlbi'else 11
            source=args.split(',')[-1].strip() if op=='msr'else ''
            operand=(0 if source=='xzr'else machine.reg_read(GPR[int(source[1:])]))if op=='msr'else word
            known,_,event=domain.call(kind,pc,operand);events.append(event)
            if not known:status=3;missing=word;break
            machine.reg_write(ar.UC_ARM64_REG_PC,pc+4)
        elif op=='paciza':"""
 text=text.replace("elif op=='paciza':",branch).replace('initial_frame=initial,frame=frame(),','initial_frame=initial,frame=frame(),strict_before_frame=before,')
 ns=dict(vars(layout.oracle),domain=domain);exec(compile(text,__file__+':real-CPU','exec'),ns)
 try:r=ns['original'](c,w,d);r['architecture_bank']=domain.state();return r
 finally:domain.close()

def targets(c,w,d,out,parent):
 if c['ctrr_mode']!='same-Bus-arm-io':
  tp=out/(c['name']+'-target.json.gz')
  if not tp.exists():compressed(tp,original(c,w,d))
  return load(tp)
 pp=out/(c['name']+'-arm-io-proven-target.json.gz')
 if not pp.exists():
  old=load(parent/'T8132-full-template-input.json.gz');t=load(parent/'T8132-full-template-target.json.gz');assert not t['status']and t['stop']==ENTRY
  proved=arm.runtime.inventory.read_proof(c,t,old,w,load(parent/'source.json'),out/(c['name']+'-read-proof.json'));compressed(pp,proved)
 prefix=load(pp);q=copy.deepcopy(c);q.update(abi(c,frame=prefix['frame']));q['blocks']=prefix['blocks'];q['original_only_checkpoint']=True
 ip=out/(c['name']+'-suffix-input.json.gz');tp=out/(c['name']+'-suffix-target.json.gz')
 if not ip.exists():compressed(ip,q)
 assert load(ip)==q
 if not tp.exists():compressed(tp,original(q,w,d))
 suffix=load(tp);combined=copy.deepcopy(suffix)
 for key in('accesses','trace','architecture_events','pending'):combined[key]=prefix[key]+suffix[key]
 combined.update(initial_frame=prefix['initial_frame'],instructions=prefix['instructions']+suffix['instructions'],reused_prefix_instructions=prefix['instructions'],new_suffix_instructions=suffix['instructions'])
 tp=out/(c['name']+'-target.json.gz')
 if not tp.exists():compressed(tp,combined)
 assert load(tp)==combined
 return combined

def reference(lib,c,w,d):
 cells=memory(c['blocks']);accesses=[];strict=[];calls=[];results=[];domain=Domain(c,w,d)
 @Read
 def read(_,pc,a,n,out):
  if any(a+j not in cells for j in range(n)):strict.append([1,pc,a,n]);return 0
  data=bytes(cells[a+j]for j in range(n));out[0]=int.from_bytes(data,'little');accesses.append(['r',pc,a,n,data.hex()]);return 1
 @Write
 def write(_,pc,a,n,v):
  if any(a+j not in cells for j in range(n)):strict.append([2,pc,a,n]);return 0
  data=(v&((1<<(n*8))-1)).to_bytes(n,'little');cells.update(enumerate(data,a));accesses.append(['w',pc,a,n,data.hex()]);return 1
 @Action
 def action(_,kind,pc,operand,out):
  known,v,event=domain.call(kind,pc,operand);out[0]=v
  if not known:strict.append([3,pc,event['word'],0])
  return int(known)
 @Invoke
 def invoke(_,p,out):calls.append(arm.io.vr.pl.serial(p.contents));out.contents.status=4;out.contents.stop=p.contents.target;out.contents.missing=p.contents.target;return 0
 bus=Bus(None,read,read,write,action)
 if c['ctrr_mode']=='same-Bus-arm-io':
  a=arm.abi(c);r=arm.Result();lib.vm_sptm_boot_arm_io_reference(C.byref(bus),a['entry'],(U*31)(*a['registers']),a['sp'],a['registers'][30],7,invoke,None,C.byref(r));assert not r.status and r.stop==ENTRY;results.append(arm.io.vr.pl.serial(r))
 a=abi(c,PRODUCER if c['ctrr_mode']=='explicit-producer-ABI'else ENTRY);r=Result();lib.vm_sptm_boot_ctrr_reference(C.byref(bus),a['entry'],(U*31)(*a['registers']),a['sp'],a['registers'][30],7,invoke,None,C.byref(r))
 if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
 results.append(arm.io.vr.pl.serial(r));bank=domain.state();domain.close()
 return dict(status=r.status,result=arm.io.vr.pl.serial(r),results=results,strict=strict,calls=calls,accesses=accesses,architecture_events=domain.events,architecture_bank=bank,same_Bus_object=True,C_uses_original_Frame_or_RAM=False,
  blocks=[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in c['blocks']])

def build(out):
 out.mkdir(parents=True,exist_ok=True);units=['sptm_boot_ctrr.c','sptm_boot_arm_io.c','sptm_io_ranges.c','sptm_debug_header.c']
 for name in units+[n[:-2]+'.h'for n in units]:
  p=out/name
  if not p.exists():p.write_bytes((HERE/name).read_bytes())
  assert p.read_bytes()==(HERE/name).read_bytes(),'C changed: use new --reference-name'
 so=out/'reference.so'
 if not so.exists():
  p=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*[str(HERE/n)for n in units],'-o',str(so)],capture_output=True,text=True);(out/'build.log').write_text(p.stdout+p.stderr);assert not p.returncode,p.stderr
 lib=C.CDLL(str(so.resolve()))
 for name,result in[('vm_sptm_boot_ctrr_reference',Result),('vm_sptm_boot_arm_io_reference',arm.Result)]:getattr(lib,name).argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(result)]
 return lib

def compare(c,t,g,out):
 r=g['result'];errors=[];diff={};escaped=[]
 if t['pending']:
  pc=t['pending'][-1]['pc'];size=32 if pc in(B+0x76754,B+0x768b0)else 24 if pc in(B+0x72904,B+0x72920,B+0x7685c)else 16 if pc in(B+0x76840,B+0x76878)else 0
  if size:escaped=[[t['frame']['sp'],t['frame']['sp']+size]]
 private=lambda a:any(lo<=a<hi for lo,hi in c['private_ranges'])and not any(lo<=a<hi for lo,hi in escaped)
 def beats(rows):return[[m,pc,a+j,min(8,n-j),data[j*2:(j+min(8,n-j))*2]]for m,pc,a,n,data in rows if not private(a)for j in range(0,n,8)]
 ta,ga=beats(t['accesses']),beats(g['accesses'])
 if ta!=ga:
  j=next((j for j,(a,b)in enumerate(zip(ta,ga))if a!=b),min(len(ta),len(ga)));errors.append('ordered public access');diff=dict(index=j,original=ta[max(0,j-3):j+8],C=ga[max(0,j-3):j+8],counts=[len(ta),len(ga)])
 tm,gm=memory(t['blocks']),memory(g['blocks']);ram=[hex(a)for a in tm if not private(a)and tm[a]!=gm[a]]
 if ram:errors.append('applicable RAM')
 if(t['status'],t['stop'],t['strict'])!=(g['status'],r['stop'],g['strict']):errors.append('strict boundary')
 if t['architecture_events']!=g['architecture_events']or t['architecture_bank']!=g['architecture_bank']:errors.append('architecture/bank')
 if len(t['pending'])!=len(g['calls']):errors.append('pending count')
 for p,q in zip(t['pending'],g['calls']):
  if any(p[n]!=q[n]for n in('pc','target','return_pc'))or any(p['arguments'][j]!=q['arguments'][j]for j in range(8)if q['defined_argument_mask']>>j&1):errors.append('pending args')
 if not t['status']and(r['value']!=t['frame']['x'][0]or r['returned']!=(c['ctrr_mode']=='explicit-producer-ABI')):errors.append('return/boundary value')
 fields=[int.from_bytes(bytes(gm[FIELDS+i*8+j]for j in range(8)),'little')if all(FIELDS+i*8+j in gm for j in range(8))else None for i in range(12)]
 if r['fields_written']==12 and fields!=r['arguments']:errors.append('published arguments')
 save(out/(c['name']+'-difference.json'),dict(errors=errors,accesses=diff,RAM=ram[:32],strict=[t['strict'],g['strict']],escaped_diagnostic_stack=escaped,C_results=g['results']))
 return dict(name=c['name'],status='FAIL'if errors else'PASS',errors=errors,new_original_words=t.get('new_suffix_instructions',t['instructions']),reused_original_words=t.get('reused_prefix_instructions',0),public_accesses=len(ta),applicable_RAM_bytes=sum(not private(a)for a in tm),stop=hex(t['stop']),strict=t['strict'],queries=r['queries'],producer_entered=r['producer_entered'],fields_written=r['fields_written'],published_fields=fields,actions=len(g['architecture_events']),returned=r['returned'],escaped_diagnostic_stack=escaped,pending=r['pending'])

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--parent',type=Path,default=Path('../../sptm-boot-arm-io'));p.add_argument('--plan',type=Path,default=Path('../../sptm-boot-runtime-blobs/plan.json.gz'));p.add_argument('--firmware',type=Path,default=Path('../recovered-artifacts/firmware'));p.add_argument('--output',type=Path,default=Path('../../sptm-boot-ctrr'));p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C2');a=p.parse_args();out=a.output;out.mkdir(parents=True,exist_ok=True)
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='saved T8132 arm-io Frame reaches actual required memory-map dependency; explicit source21 gather and raw76524 function ABIs produce checked CTRR/CTXR globals and strict system actions',expected='reuse unchanged arm-io by full CPU/word/ordered-read proof; same Bus C recomputes arm-io before default suffix; source21 all twelve required calls; native MSR unknown; separately fresh pinned community shadow plus explicit maintenance can return',reject='any public/caller/escaped diagnostic access/RAM/strict/pending/architecture mismatch, old bank/target RAM installed into C, native lock claim or successful callee service',old_passed_scopes_reexecuted=0,source_CPU_model=COMMUNITY,native_protection_bank='unknown',final_boot_DT_published=False))
 plan=load(a.plan);pp=out/'plan.json.gz'
 if not pp.exists():compressed(pp,plan)
 assert load(pp)==plan
 w,d,source=bind(a.firmware)
 if not(out/'source.json').exists():save(out/'source.json',source)
 own=inputs(a.parent,plan,a.firmware);ip=out/'inputs.json.gz'
 if not ip.exists():compressed(ip,own)
 assert load(ip)==own,'changed input requires new output directory'
 ts=[]
 for c in own:
  ip=out/(c['name']+'-input.json.gz')
  if not ip.exists():compressed(ip,c)
  assert load(ip)==c;ts.append(targets(c,w,d,out,a.parent))
 if a.targets_only:print([dict(name=c['name'],new=t.get('new_suffix_instructions',t['instructions']),reused=t.get('reused_prefix_instructions',0),stop=hex(t['stop']),strict=t['strict'])for c,t in zip(own,ts)]);return
 co=out/a.reference_name;lib=build(co);rows=[]
 for c,t in zip(own,ts):
  cp=co/(c['name']+'-C.json.gz')
  if not cp.exists():compressed(cp,reference(lib,c,w,d))
  rows.append(compare(c,t,load(cp),co))
 result=dict(status='FAIL'if any(r['errors']for r in rows)else'PASS_SPTM_BOOT_CTRR',cases=rows,new_original_words=sum(r['new_original_words']for r in rows),reused_original_words=sum(r['reused_original_words']for r in rows),unique_reused_scope_words=14030,public_accesses=sum(r['public_accesses']for r in rows),old_passed_scopes_reexecuted=0,successful_callee_services=0,C_uses_original_Frame_or_RAM=False,native_protection_bank='unknown',community_CPU_model_separate=True,final_boot_DT_published=False)
 save(co/'checks.json',result)
 if result['status']!='FAIL':save(out/'checks.json',result)
 print(result);assert result['status']!='FAIL',co/'checks.json'
if __name__=='__main__':main()
