"""Actual relocated arm-io lookup/strncmp under own MMU/full438/PAuth ancestor."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,struct,subprocess
from pathlib import Path
import sptm_boot_arm_io_check as arm
import sptm_boot_image_descriptors_relocated_check as relocated
from secure_dt_check import encode_node
from sptm_loader_backing import LoaderBacking
from vnode_reference_check import U,Bus,Invoke,load,save,compressed

mm=relocated.mm;fixups=mm.fixups;HERE=mm.HERE;Q=mm.Q;M=mm.M;Result=arm.Result
class State(C.Structure):
 _fields_=[('x',U*31)]+[(n,U)for n in'defined_mask sp nzcv signed_lr'.split()]+[('nzcv_known',C.c_uint)]

def bind(c):
 w,d,prior=mm.bind(c);iw,_,src=arm.bind();delta=(fixups.base(c)-arm.B)&M
 reader=LoaderBacking(c['plan']);cs=fixups.main.image.vr.Cs(fixups.main.image.vr.CS_ARCH_ARM64,fixups.main.image.vr.CS_MODE_ARM);bindings=[]
 try:
  for old,raw in iw.items():
   pc=(old+delta)&M;physical=fixups.pa(c,old-arm.B);assert reader.read(physical,4)==raw
   i=next(cs.disasm(raw,pc));w[pc]=raw;d[pc]=(i.mnemonic,i.op_str);bindings.append([pc,physical,raw.hex()])
 finally:reader.close()
 return w,d,dict(ancestor=prior,arm_io_source=src,actual_PA_bindings=bindings,entry=fixups.base(c)+0x74d38,boundary=fixups.base(c)+0x74db0)

def fixture(name):
 c=mm.boot.fixture();B=fixups.base(c);sp=B+0xba000
 from research.sptm_startup_memory.device_tree import project_template
 source=Path('../recovered-artifacts/firmware/DeviceTree.j717ap.im4p.payload')
 _,_,nodes=project_template(source.read_bytes());compatible=nodes['/device-tree/arm-io']['compatible'];assert compatible==b'arm-io,t8132\0'
 props=arm.runtime.optional.queries.plan_properties(c['plan'])
 chosen=encode_node({'name':b'chosen\0'},[encode_node(props)])
 children=[chosen]
 if name!='missing-arm-io':
  if name in('t8140-scalar-match','t8140-aligned-scalar-match'):compatible=b'arm-io,t8140\0'
  if name=='bounded-eight-byte-match':compatible=b'arm-io,t'
  children.append(encode_node({'name':b'arm-io\0','compatible':compatible}))
 tree=encode_node({'name':b'device-tree\0'},children)
 offset=tree.find(b'compatible\0')+36 if name!='missing-arm-io'else 0
 # These are explicit raw ABI placements. Alignment selects distinct genuine
 # scalar/vector RETAB paths; it does not replace any query result.
 alignment=3 if name=='t8140-scalar-match'else 4 if name in('t8140-aligned-scalar-match','t8132-scalar-mismatch')else 0
 nodepa=c['plan']['memory_map']['DeviceTree'][0]+0x1000+((alignment-offset)&15)
 va=lambda pa:(pa-c['fields']['phys_base']+c['fields']['virt_base'])&M
 node=va(nodepa);wrapperpa=c['plan']['memory_map']['DeviceTree'][0]+0x3000;wrapper=va(wrapperpa)
 x={str(j):(0x7722000000000000+j*0x01010101)&M for j in range(31)}
 x.update({'20':B+0x58000,'29':sp+0xc0,'30':B+0x73670})
 blocks=[]
 def add(a,data,role):blocks.append(dict(address=a,data=bytes(data).hex(),role=role))
 add(nodepa,tree+bytes(16),'raw analysis ADT and explicit trailing vector-read backing')
 add(wrapperpa,struct.pack('<QQ',node,len(tree)),'raw bounded DT wrapper')
 add(fixups.pa(c,0x589a0),struct.pack('<Q',wrapper),'raw function ABI wrapper pointer')
 add(fixups.pa(c,0x58810),b'\xa5','raw compatibility flag output storage')
 add(fixups.pa(c,0xb8000),b'\xcc'*0x4000,'raw caller and all private helper stack storage')
 c.update(name=name,helper_ranges=[],helper_blocks=blocks,helper_action_kinds={'retab':18},
  helper_abi=dict(entry=B+0x74d38,ret=B+0x74db0,x=x,sp=sp,nzcv=2,q=bytes(512).hex()),
  expected_flag=None if name=='missing-arm-io'else int(not name.startswith('t8132-')),
  compatible_raw=None if name=='missing-arm-io'else compatible.hex(),compatible_alignment=alignment,
  compatible_source=dict(file=str(source),node='/device-tree/arm-io',property='compatible',raw_T8132=nodes['/device-tree/arm-io']['compatible'].hex()),
  analysis_ADT_only=True,final_boot_DT_published=False,software_ABI='internal74D38 after independent real MMU/PAuth/full438; raw GPR/SP and fresh analysis ADT with source21 chosen memory-map plus explicit arm-io property controls')
 return c

def original(c,parent,out):
 text=inspect.getsource(relocated.original);ns=dict(vars(relocated));ns['bind']=bind
 exec(compile(text,__file__+':original','exec'),ns);return ns['original'](c,parent,out)

def build(out):
 out=Path(out);out.mkdir(parents=True,exist_ok=True);units=['sptm_boot_arm_io.c','sptm_io_ranges.c','sptm_debug_header.c']
 for n in units+[n[:-2]+'.h'for n in units]:
  p=out/n
  if not p.exists():p.write_bytes((HERE/n).read_bytes())
  assert p.read_bytes()==(HERE/n).read_bytes(),'changed C/header requires a new --reference-name'
 so=out/'reference.so'
 if not so.exists():
  p=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*[str(HERE/n)for n in units],'-o',str(so)],capture_output=True,text=True)
  (out/'build.log').write_text(p.stdout+p.stderr);assert not p.returncode,p.stderr
 lib=C.CDLL(str(so.resolve()));lib.vm_sptm_boot_arm_io_state_at_reference.argtypes=[C.POINTER(Bus),U,U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result),C.POINTER(State)]
 return lib

def reference(lib,c,stages,out,*,continuation=None):
 text=inspect.getsource(mm.live_context).replace('reader.write(physical,data);sync_cpu_write(domain,reader,physical,data)','domain.write_physical(physical,data)')
 ns=dict(vars(mm));exec(compile(text,__file__+':live-context','exec'),ns)
 def run(ctx):
  h=ns['live_context'](ctx,c,bind_fn=bind);f=h['helper_frame'];r=Result();s=State()
  lib.vm_sptm_boot_arm_io_state_at_reference(C.byref(h['helper_bus']),fixups.base(c),f['pc'],(U*31)(*f['x']),f['sp'],c['helper_abi']['ret'],8,h['helper_invoke'],None,C.byref(r),C.byref(s))
  data=copy.deepcopy(dict(mm.finish(h,r),state=fixups.main.image.vr.pl.serial(s)))
  if continuation is not None:data['continuation']=continuation(dict(h,arm_io_result=r,arm_io_state=s))
  return data
 return fixups.reference(fixups.build(out/'main'),c,stages[0],stages[2],fixups.mmu.build(out/'ancestor'),continuation=run)

def compare(c,t,g,out):
 own=g['continuation']['continuation'];r=own['result'];errors=list(own['errors']);diff={}
 def beats(rows):return[[m,pc,a+j,min(8,n-j),raw[j*2:(j+min(8,n-j))*2]]for m,pc,a,n,raw in rows for j in range(0,n,8)]
 ta,ga=beats(t['accesses']),beats(own['accesses'])
 if ta!=ga:
  j=next((j for j,(a,b)in enumerate(zip(ta,ga))if a!=b),min(len(ta),len(ga)));errors.append('all ordered accesses')
  diff=dict(index=j,original=ta[max(0,j-2):j+6],C=ga[max(0,j-2):j+6],counts=[len(ta),len(ga)])
 def translations(rows):return[dict(v,VA=v['VA']+j,PA=v['PA']+j,bytes=min(8,v['bytes']-j))for v in rows for j in range(0,v['bytes'],8)]
 if translations(t['translated_accesses'])!=translations(own['translated_accesses']):errors.append('all VA/PA walks')
 for k in('architecture_events','overlays','standard_pauth_keys'):
  if t[k]!=own[k]:errors.append(k)
 if(t['status'],t['stop'],t['strict'])!=(r['status'],r['stop'],own['strict']):errors.append('strict/boundary')
 if len(t['pending'])!=len(own['calls']):errors.append('pending count')
 for a,b in zip(t['pending'],own['calls']):
  if any(a[n]!=b[n]for n in('pc','target','return_pc'))or any(a['arguments'][j]!=b['arguments'][j]for j in range(8)if b['defined_argument_mask']>>j&1):errors.append('pending parameters')
 if not r['status']:
  s=own['state'];f=t['frame'];wrong=[j for j in range(31)if s['defined_mask']>>j&1 and s['x'][j]!=f['x'][j]]
  if wrong:errors.append('defined GPRs '+str(wrong))
  if s['sp']!=f['sp']or(s['nzcv_known']and s['nzcv']!=f['nzcv']):errors.append('SP/NZCV')
  if r['flag']!=c['expected_flag']:errors.append('compatibility flag')
 save(out/(c['name']+'-difference.json'),dict(errors=errors,accesses=diff,original_frame=t['frame'],C_result=r,C_state=own.get('state'),all_private_stacks_compared=True))
 retab=[hex(e['pc']-fixups.base(c))for e in t['architecture_events']if e['kind']==18 and e['pc']-fixups.base(c)in(0x6bf50,0x6bff8,0x6c02c)]
 return dict(name=c['name'],status='FAIL'if errors else'PASS',errors=errors,new_original_words=t['newly_executed_words'],ordered_accesses=len(ta),PAuth_events=len(t['architecture_events']),applicable_physical_bytes=sum(len(s['data'])//2 for s in t['overlays']),stop=hex(t['stop']),flag=None if r['status']else r['flag'],strncmp_RETAB=retab,pending=r['pending'])

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Q/'sptm-boot-arm-io-relocated');p.add_argument('--reference-name',default='C-v1');p.add_argument('--targets-only',action='store_true');a=p.parse_args();out=a.output.resolve();assert out.is_dir()
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='relocated arm-io lookup/property/strncmp uses independent MMU/full438/PAuth state and matches all signed helper stack stores plus exact scalar/vector return paths',expected='missingarmio94A44; actualT8132 mismatchflag0; explicit t8140 matchflag1; bounded8byteprefix matchflag1; strncmp actual6BF50/6BFF8/6C02C RETAB',reject='any omitted private stack or ordered/RAM/VA-PA/PAuth/pending/definedstate mismatch; oldguest rerun; targetstate supplied to C'))
 items=[fixture(n)for n in('missing-arm-io','t8132-vector-mismatch','t8140-scalar-match','bounded-eight-byte-match')];ip=out/'inputs.json.gz'
 if not ip.exists():compressed(ip,items)
 assert load(ip)==items
 # The initial scalar placement deliberately remains saved: its unaligned
 # node base reaches the real ADT range diagnostic before strncmp. A separate
 # four-byte-aligned raw input exercises the intended scalar compare path.
 extra=[fixture('t8140-aligned-scalar-match')];ep=out/'scalar-alignment-experiment.json'
 if not ep.exists():save(ep,dict(hypothesis='ADT record rounding requires a4byte aligned raw node; compatible alignment4 retains valid records and selects scalar terminator return',expected='existing alignment3 strict79418 retained; new alignment4 lookup/property succeed and strncmp returns6BF50, flag1',reject='mutating old input/target or skipping the original ADT bound check'))
 eip=out/'additional-inputs.json.gz'
 if not eip.exists():compressed(eip,extra)
 assert load(eip)==extra;items+=extra
 # The complete t8140 string has13 bytes, so alignment4 reaches its NUL in
 # the following vector. T8132 differs at byte10, inside that scalar prefix.
 scalar=[fixture('t8132-scalar-mismatch')];ep=out/'scalar-return-experiment.json'
 if not ep.exists():save(ep,dict(hypothesis='T8132 byte10 mismatch occurs before alignment4 scalar prefix exhausts12 bytes',expected='exact originalT8132 string, flag0, actual6BF50 RETAB; existing vector-match evidence retained',reject='changing prior inputs or replacing original auth operation'))
 sip=out/'scalar-return-inputs.json.gz'
 if not sip.exists():compressed(sip,scalar)
 assert load(sip)==scalar;items+=scalar
 stages,parent=mm.boot.replay_prefix(items[0],out);targets=[]
 for c in items:
  co=out/c['name'];co.mkdir(exist_ok=True);tp=co/'target.json.gz'
  if not tp.exists():
   _,_,src=bind(c);save(co/'source.json',src);compressed(tp,original(c,parent,co))
  t=load(tp);targets.append(t);print(dict(name=c['name'],words=t['newly_executed_words'],stop=hex(t['stop']),strict=t['strict']),flush=True)
 if a.targets_only:return
 co=out/a.reference_name;lib=build(co);checks=[]
 for c,t in zip(items,targets):
  path=co/(c['name']+'-C.json.gz')
  if not path.exists():compressed(path,reference(lib,c,stages,co))
  checks.append(compare(c,t,load(path),co))
 result=dict(status='PASS_SPTM_BOOT_ARM_IO_RELOCATED'if all(not r['errors']for r in checks)else'FAIL',cases=checks,new_original_words=sum(t['newly_executed_words']for t in targets),reused_ancestor_words=24945+7289,old_passed_guest_scopes_reexecuted=0)
 save(co/'checks.json',result);save(out/'checks.json',result);print(result);assert result['status']!='FAIL'
if __name__=='__main__':main()
