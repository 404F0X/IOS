"""Same-Bus CTRR producer ->real74EFC descriptor/phase/layout caller."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,struct,subprocess
from pathlib import Path
import sptm_boot_ctrr_check as ctrr
import sptm_boot_descriptor_check as descriptor
from research.sptm_startup_memory.boot_caller_words import WORDS
from vnode_reference_check import U,Call,Bus,Invoke,Read,Write,Action,load,save,compressed,memory

HERE=Path(__file__).resolve().parent;B=ctrr.B;ENTRY=ctrr.BOUNDARY;LAYOUT=B+0x88770;END=B+0x74f90;RETURN=0x1a0000
COUNT=descriptor.COUNT;ROWS=descriptor.ROWS;FLAGS=descriptor.FLAGS;FIRST=B+0xa51a8
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in'value stop missing width reads writes actions first_avail available_pages physical_slide_pages descriptor_calls descriptors_completed count descriptor queries old_phase'.split()]+[('layout_arguments',U*4),('status',C.c_uint),('returned',C.c_uint)]

def bind(k=None):
 w,d,parent=ctrr.bind(k);dw,dd,ds=descriptor.bind(k)
 for pc,raw in dw.items():
  if pc in w:assert w[pc]==raw and d[pc]==dd[pc]
  w[pc]=raw;d[pc]=dd[pc]
 im=ctrr.arm.io.debug.files(k)['sptm'];ranges=[]
 for lo,hi in[(ENTRY,END),(B+0x75198,B+0x751a0),(B+0x74b00,B+0x74b1c)]:
  raw,proof=im.read(lo,hi-lo);ranges.append(dict(entry=lo,end=hi,source=proof))
  for i in ctrr.arm.io.vr.Cs(ctrr.arm.io.vr.CS_ARCH_ARM64,ctrr.arm.io.vr.CS_MODE_ARM).disasm(raw,lo):
   word=raw[i.address-lo:i.address-lo+4];assert int.from_bytes(word,'little')==WORDS[i.address-B][0],hex(i.address)
   if i.address in w:assert w[i.address]==word
   w[i.address]=word;d[i.address]=(i.mnemonic,i.op_str)
 # The original must expose this call, never accidentally execute a wider
 # algorithm from another component's transitive binding.
 w.pop(LAYOUT,None);d.pop(LAYOUT,None)
 return w,d,dict(parent=parent,descriptor=ds,ranges=ranges,entry=ENTRY,actual_pending_callee=LAYOUT,
  words=[[pc,raw.hex(),*d[pc]]for pc,raw in sorted(w.items())],old_passed_scopes_reexecuted=0)

def declare_inputs(k,c):
 im=ctrr.arm.io.debug.files(k)['sptm']
 for a,n,role in[(B+0x6a60,0x30,'original AVAILABLE/PHYS_SLIDE descriptor names'),(B+0xcb40,0xf0,'original phase diagnostic format/assertion'),(B+0xcf90,0xb0,'original descriptor diagnostic formats')]:
  raw,proof=im.read(a,n);ctrr.arm.runtime.optional.add(c,a,raw,role,proof)
 ctrr.arm.runtime.optional.add(c,FIRST,b'\xa5'*8,'raw firstAvail output storage; exact writer74F0C')
 g=c['ctrr_geometry'];c['post_ctrr_geometry']=dict(sp=g['sp'],fp=g['fp'],bootargs_copy=B+0x58258,virt=B+0x58260,physical=B+0x58268,mem_size=B+0x58270,top_of_kernel_data=B+0x58278,first_avail=FIRST,flags=FLAGS,count=COUNT,rows=ROWS)
 return c['post_ctrr_geometry']

def abi(c,*,frame=None):
 if frame is not None:
  x=list(frame['x']);sp=frame['sp'];q=frame['q'];nzcv=frame['nzcv']<<28
 else:
  # These live caller registers are preserved by the independently executed
  # CTRR prefix. Overwritten temporaries are produced by post C itself.
  x=list(c['registers']);sp=c['post_ctrr_geometry']['sp'];q=bytes(512).hex();nzcv=c['initial_nzcv']
 if c.get('post_software_caller_ABI'):
  x[21]=B+0x58260;x[28]=FLAGS
 return dict(entry=ENTRY,registers=x,sp=sp,initial_q=q,initial_nzcv=nzcv,stop_pc=END)

def fixture(parent,k=None,*,native=False,boot_fields=False,caller_ABI=False):
 name='source21-gather-native-register-unknown'if native else'source21-gather-community-complete'
 c=copy.deepcopy(load(parent/(name+'-input.json.gz')));c.update(parent_case=name,post_software_caller_ABI=caller_ABI,native_protection_bank='unknown');declare_inputs(k,c)
 if boot_fields:
  plan=load(parent/'plan.json.gz');physical=plan['allocation_abi']['physical_base'];size=0x10000000;first=physical+0x100000
  for a,data,role in[(B+0x58260,struct.pack('<QQQQ',B,physical,size,first),'explicit software four BootArgs-copy fields virt/phys/memSize/topOfKernelData; no complete BootArgs object')]:ctrr.arm.runtime.optional.add(c,a,data,role)
  c['software_partial_BootArgs']=dict(virt_base=B,phys_base=physical,mem_size=size,top_of_kernel_data=first,complete_object=False,native_origin=False)
 if caller_ABI:c['software_function_dispatch']=dict(entry=ENTRY,declared_live_inputs={'X21':B+0x58260,'X28':FLAGS},other_original_registers_retained=True,origin='new explicit internal main-caller ABI after proved CTRR stage; no claim earlier main produced these registers')
 return c

def inputs(parent,k=None):
 rows=[]
 def case(name,**kw):c=fixture(parent,k,**kw);c['name']=name;rows.append(c);return c
 case('native-protection-unknown',native=True)
 case('community-copied-BootArgs-missing')
 case('community-partial-BootArgs-caller-unprovided',boot_fields=True)
 case('software-main-caller-to-layout',boot_fields=True,caller_ABI=True)
 c=case('software-phase-bit3-already-set',boot_fields=True,caller_ABI=True);ctrr.replace(c,FLAGS,struct.pack('<Q',13),'explicit software old phase bit3 input')
 c=case('software-zero-remaining-physical-slide',boot_fields=True,caller_ABI=True);ctrr.replace(c,B+0x58270,struct.pack('<Q',0x100000),'explicit software memSize exhausting physical-slide pages')
 c=case('software-descriptor-count-full',boot_fields=True,caller_ABI=True);ctrr.replace(c,COUNT,struct.pack('<I',40),'explicit software full descriptor count input')
 c=case('software-descriptor-phase-forbidden',boot_fields=True,caller_ABI=True);ctrr.replace(c,FLAGS,struct.pack('<Q',0x85),'explicit software descriptor-forbidden phase input')
 c=case('software-second-descriptor-PA-storage-missing',boot_fields=True,caller_ABI=True);ctrr.arm.runtime.optional.remove(c,ROWS+40+16,8)
 c=case('software-firstAvail-output-storage-missing',boot_fields=True,caller_ABI=True);ctrr.arm.runtime.optional.remove(c,FIRST,8)
 return rows

class ContinuationDomain(ctrr.Domain):
 def __init__(self,c,w,d):
  super().__init__(c,w,d)
  if 'original_bank_checkpoint'in c:
   state=c['original_bank_checkpoint'];assert self.initial==state['initial_source_cpu']
   self.ranges=copy.deepcopy(state['range_shadows']);self.order=state['order_epoch'];self.fetch=state['fetch_epoch'];self.tlbi=copy.deepcopy(state['TLBI_requests'])

def original(c,w,d):
 # Post scope has ordinary CPU words and LDSETL, with no new system action.
 # Preserve the observed unaligned atomic CPU exception as a strict boundary.
 domain=ContinuationDomain(c,w,d);text=inspect.getsource(ctrr.layout.oracle.original)
 text=text.replace('for _ in range(500):','for _ in range(200000):').replace("if pc==c['registers'][30]:break","if pc==c.get('stop_pc',c['registers'][30]):break")
 text=text.replace('initial=frame()','initial=frame();before=initial').replace('op,args=decoded[pc];','before=frame();op,args=decoded[pc];')
 text=text.replace('except uc.UcError:',"except uc.UcError as fault:\n                if fault.errno==uc.UC_ERR_EXCEPTION and pc==0xfffffff027074f78 and machine.reg_read(GPR[28])&7:status=3;missing=word;break")
 text=text.replace('initial_frame=initial,frame=frame(),','initial_frame=initial,frame=frame(),strict_before_frame=before,')
 ns=dict(vars(ctrr.layout.oracle));exec(compile(text,__file__+':real-CPU','exec'),ns)
 try:r=ns['original'](c,w,d);r['architecture_bank']=domain.state();return r
 finally:domain.close()

def targets(c,w,d,out,parent):
 old=load(parent/(c['parent_case']+'-input.json.gz'));target=load(parent/(c['parent_case']+'-target.json.gz'))
 assert all(c.get(n)==old.get(n)for n in('community_model','maintenance_domain','source_CPU_bank','native_protection_bank'))
 pp=out/(c['name']+'-prefix-proven-target.json.gz')
 if not pp.exists():compressed(pp,ctrr.arm.runtime.inventory.read_proof(c,target,old,w,load(parent/'source.json'),out/(c['name']+'-prefix-read-proof.json')))
 prefix=load(pp)
 if prefix['status']:
  t=copy.deepcopy(prefix);t.update(reused_prefix_instructions=prefix['instructions'],new_suffix_instructions=0)
 else:
  assert prefix['stop']==ENTRY
  q=copy.deepcopy(c);q.update(abi(c,frame=prefix['frame']));q['blocks']=prefix['blocks'];q['original_bank_checkpoint']=prefix['architecture_bank'];q['original_only_checkpoint']=True
  ip=out/(c['name']+'-suffix-input.json.gz');tp=out/(c['name']+'-suffix-target.json.gz')
  if not ip.exists():compressed(ip,q)
  assert_same_input(load(ip),q)
  if not tp.exists():compressed(tp,original(q,w,d))
  suffix=load(tp);t=copy.deepcopy(suffix)
  for key in('accesses','trace','architecture_events','pending'):t[key]=prefix[key]+suffix[key]
  t.update(initial_frame=prefix['initial_frame'],instructions=prefix['instructions']+suffix['instructions'],reused_prefix_instructions=prefix['instructions'],new_suffix_instructions=suffix['instructions'])
 tp=out/(c['name']+'-target.json.gz')
 if not tp.exists():compressed(tp,t)
 assert load(tp)==t
 return t

def reference(lib,c,w,d):
 cells=memory(c['blocks']);accesses=[];strict=[];calls=[];results=[];domain=ctrr.Domain(c,w,d);post=None
 @Read
 def read(_,pc,a,n,out):
  if any(a+j not in cells for j in range(n)):strict.append([1,pc,a,n]);return 0
  data=bytes(cells[a+j]for j in range(n));out[0]=int.from_bytes(data,'little');accesses.append(['r',pc,a,n,data.hex()]);return 1
 @Write
 def write(_,pc,a,n,v):
  if any(a+j not in cells for j in range(n)):strict.append([2,pc,a,n]);return 0
  data=(v&((1<<(8*n))-1)).to_bytes(n,'little');cells.update(enumerate(data,a));accesses.append(['w',pc,a,n,data.hex()]);return 1
 @Action
 def action(_,kind,pc,operand,out):
  known,v,event=domain.call(kind,pc,operand);out[0]=v
  if not known:strict.append([3,pc,event['word'],0])
  return int(known)
 @Invoke
 def invoke(_,p,out):calls.append(ctrr.arm.io.vr.pl.serial(p.contents));out.contents.status=4;out.contents.stop=p.contents.target;out.contents.missing=p.contents.target;return 0
 bus=Bus(None,read,read,write,action);a=ctrr.abi(c);r=ctrr.Result()
 lib.vm_sptm_boot_ctrr_reference(C.byref(bus),a['entry'],(U*31)(*a['registers']),a['sp'],a['registers'][30],7,invoke,None,C.byref(r));results.append(dict(stage='independent-CTRR',result=ctrr.arm.io.vr.pl.serial(r)))
 if not r.status:
  assert r.stop==ENTRY;a=abi(c);r=Result()
  lib.vm_sptm_boot_post_ctrr_reference(C.byref(bus),a['entry'],(U*31)(*a['registers']),a['sp'],a['registers'][30],7,invoke,None,C.byref(r));post=ctrr.arm.io.vr.pl.serial(r);results.append(dict(stage='post-CTRR',result=post))
 if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
 bank=domain.state();domain.close()
 return dict(status=r.status,result=ctrr.arm.io.vr.pl.serial(r),post_result=post,results=results,strict=strict,calls=calls,accesses=accesses,architecture_events=domain.events,architecture_bank=bank,same_Bus_object=True,C_uses_original_Frame_or_RAM=False,
  blocks=[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in c['blocks']])

def build(out):
 out.mkdir(parents=True,exist_ok=True);units=['sptm_boot_post_ctrr.c','sptm_boot_ctrr.c','sptm_boot_descriptor.c','sptm_debug_header.c']
 for name in units+[n[:-2]+'.h'for n in units]:
  p=out/name
  if not p.exists():p.write_bytes((HERE/name).read_bytes())
  assert p.read_bytes()==(HERE/name).read_bytes(),'C changed: use new --reference-name'
 so=out/'reference.so'
 if not so.exists():
  p=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*[str(HERE/n)for n in units],'-o',str(so)],capture_output=True,text=True);(out/'build.log').write_text(p.stdout+p.stderr);assert not p.returncode,p.stderr
 lib=C.CDLL(str(so.resolve()))
 for name,result in[('vm_sptm_boot_post_ctrr_reference',Result),('vm_sptm_boot_ctrr_reference',ctrr.Result)]:getattr(lib,name).argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(result)]
 return lib

def compare(c,t,g,out):
 r=g['result'];p=g['post_result'];errors=[];diff={};escaped=[]
 if t['pending']:
  pc=t['pending'][-1]['pc'];n=24 if pc in(B+0x74b18,B+0x72904,B+0x72920)else 16 if pc in(B+0x8846c,B+0x884a0)else 8 if pc in(B+0x88484,B+0x884b8)else 0
  if n:escaped=[[t['frame']['sp'],t['frame']['sp']+n]]
 private=lambda a:any(lo<=a<hi for lo,hi in c['private_ranges'])and not any(lo<=a<hi for lo,hi in escaped)
 def beats(rows):return[[m,pc,a+j,min(8,n-j),data[j*2:(j+min(8,n-j))*2]]for m,pc,a,n,data in rows if not private(a)for j in range(0,n,8)]
 ta,ga=beats(t['accesses']),beats(g['accesses'])
 if ta!=ga:
  j=next((j for j,(x,y)in enumerate(zip(ta,ga))if x!=y),min(len(ta),len(ga)));errors.append('ordered public access');diff=dict(index=j,original=ta[max(0,j-3):j+8],C=ga[max(0,j-3):j+8],counts=[len(ta),len(ga)])
 tm,gm=memory(t['blocks']),memory(g['blocks']);ram=[hex(a)for a in tm if not private(a)and tm[a]!=gm[a]]
 if ram:errors.append('applicable RAM')
 if(t['status'],t['stop'],t['strict'])!=(g['status'],r['stop'],g['strict']):errors.append('strict boundary')
 if t['architecture_events']!=g['architecture_events']or t['architecture_bank']!=g['architecture_bank']:errors.append('architecture/bank')
 if len(t['pending'])!=len(g['calls']):errors.append('pending count')
 for a,b in zip(t['pending'],g['calls']):
  if any(a[n]!=b[n]for n in('pc','target','return_pc'))or any(a['arguments'][j]!=b['arguments'][j]for j in range(8)if b['defined_argument_mask']>>j&1):errors.append('pending parameters')
 if not g['same_Bus_object']or(p is not None and len(g['results'])!=2):errors.append('same Bus independent composition')
 count=int.from_bytes(bytes(gm[COUNT+j]for j in range(4)),'little');rows=[]
 touched=sorted({(a-ROWS)//40 for mode,pc,a,n,data in g['accesses']if mode=='w'and ROWS<=a<ROWS+1600})
 for i in touched:
  a=ROWS+i*40
  if all(a+j in gm for j in range(40)):
   raw=bytes(gm[a+j]for j in range(40));rows.append(dict(index=i,name_pointer=int.from_bytes(raw[:8],'little'),kind=raw[8],PA=int.from_bytes(raw[16:24],'little'),pages=int.from_bytes(raw[32:36],'little'),flags=raw[36],origin='actual field stores in this run'))
 if c['name']=='software-main-caller-to-layout':
  if count!=2 or t['stop']!=LAYOUT or[rr['kind']for rr in rows]!=[0,11]:errors.append('two real descriptors/layout dispatch')
  if p['layout_arguments']!=t['pending'][-1]['arguments'][:4]:errors.append('independent layout args')
 save(out/(c['name']+'-difference.json'),dict(errors=errors,accesses=diff,RAM=ram[:32],strict=[t['strict'],g['strict']],C_results=g['results'],escaped_diagnostic_stack=escaped))
 return dict(name=c['name'],status='FAIL'if errors else'PASS',errors=errors,new_original_words=t['new_suffix_instructions'],reused_original_words=t['reused_prefix_instructions'],public_accesses=len(ta),applicable_RAM_bytes=sum(not private(a)for a in tm),stop=hex(t['stop']),strict=t['strict'],post_entered=p is not None,post_result=p,count=count,inventory=rows,escaped_diagnostic_stack=escaped)

def assert_same_input(saved,current):
 # Correct only the historical human annotation. Every byte, ABI/Frame and
 # source proof remains exact; original saved inputs/targets are retained.
 def canonical(value):
  if isinstance(value,list):return[canonical(v)for v in value]
  q=copy.deepcopy(value)
  for row in q.get('source_blocks',[]):
   if row.get('role')=='original PHYS_SLIDE/BootArgs descriptor names':row['role']='original AVAILABLE/PHYS_SLIDE descriptor names'
  return q
 assert canonical(saved)==canonical(current),'changed raw input/ABI requires new output directory'

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--parent',type=Path,default=Path('../../sptm-boot-ctrr'));p.add_argument('--firmware',type=Path,default=Path('../recovered-artifacts/firmware'));p.add_argument('--output',type=Path,default=Path('../../sptm-boot-post-ctrr'));p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C2');a=p.parse_args();out=a.output;out.mkdir(parents=True,exist_ok=True)
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='saved source21 explicit-community CTRR producer reaches actual copied-BootArgs dependency; explicit partial software fields drive real descriptor publications/phase transition and pending88770',expected='same CPU/words/allreads and same bank contract reuse old CTRR targets; C independently computes CTRR then post on one raw Bus; no completed inventory/BootArgs object installed; unprovided inherited caller pointers strictly fail; optional new explicit X21/X28 function ABI can dispatch actual88770',reject='public/caller/escaped diagnostic/RAM/strict/pending/bank mismatch, original Frame/RAM supplied to C, silent incidental register completion or successful callee service',old_passed_scopes_reexecuted=0,native_protection_bank='unknown',complete_BootArgs_object=False,software_function_dispatch_is_explicit=True))
 if not(out/'CPU-alignment-boundary.json').exists():save(out/'CPU-alignment-boundary.json',dict(hypothesis='inherited X28 canary7722001C causes actual LDSETL alignment exception before a data read',expected='original CPU UC_ERR_EXCEPTION exactly74F78 with X28&7!=0; preserve Frame/prior stores and stop status3 at rawF8683388; aligned explicit caller ABI still executes the original atomic',reject='different CPU exception/PC or any zero-filled atomic read',first_harness_error='UC_ERR_EXCEPTION was raised before target serialization; no C executed',passed_scopes_reexecuted=0))
 if not(out/'descriptor-name-correction.json').exists():save(out/'descriptor-name-correction.json',dict(original_literal_bytes='AVAILABLE\\0PHYS_SLIDE\\0',literal_addresses=[B+0x6a60,B+0x6a6a],kinds=[0,11],correct_result_fields=['available_pages','physical_slide_pages'],previous_fixture_annotation='PHYS_SLIDE/BootArgs',raw_input_CPU_words_accesses_and_targets_unchanged=True,original_words_reexecuted=0))
 w,d,source=bind(a.firmware)
 if not(out/'source.json').exists():save(out/'source.json',source)
 own=inputs(a.parent,a.firmware);ip=out/'inputs.json.gz'
 if not ip.exists():compressed(ip,own)
 assert_same_input(load(ip),own)
 ts=[]
 for c in own:
  ip=out/(c['name']+'-input.json.gz')
  if not ip.exists():compressed(ip,c)
  assert_same_input(load(ip),c);ts.append(targets(c,w,d,out,a.parent))
 if a.targets_only:print([dict(name=c['name'],new=t['new_suffix_instructions'],reused=t['reused_prefix_instructions'],stop=hex(t['stop']),strict=t['strict'])for c,t in zip(own,ts)]);return
 co=out/a.reference_name;lib=build(co);rows=[]
 for c,t in zip(own,ts):
  cp=co/(c['name']+'-C.json.gz')
  if not cp.exists():compressed(cp,reference(lib,c,w,d))
  rows.append(compare(c,t,load(cp),co))
 result=dict(status='FAIL'if any(r['errors']for r in rows)else'PASS_SPTM_BOOT_POST_CTRR',cases=rows,new_original_words=sum(r['new_original_words']for r in rows),reused_original_words=sum(r['reused_original_words']for r in rows),unique_reused_original_words=7377+7410,public_accesses=sum(r['public_accesses']for r in rows),old_passed_scopes_reexecuted=0,successful_callee_services=0,C_uses_original_Frame_or_RAM=False,native_protection_bank='unknown',complete_BootArgs_object=False)
 save(co/'checks.json',result)
 if result['status']!='FAIL':save(out/'checks.json',result)
 print(result);assert result['status']!='FAIL',co/'checks.json'
if __name__=='__main__':main()
