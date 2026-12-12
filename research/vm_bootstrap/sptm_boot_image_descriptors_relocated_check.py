"""Relocated image descriptors on independently produced MMU/PAuth/full438 roots."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,struct,subprocess
from pathlib import Path
import sptm_memmove_relocated_check as mm
import sptm_boot_image_descriptors_check as image
from secure_dt_check import encode_node
from sptm_loader_backing import LoaderBacking
from vnode_reference_check import U,Bus,Invoke,load,save,compressed

fixups=mm.fixups;Q=mm.Q;HERE=mm.HERE;M=mm.M;Result=image.Result
class State(C.Structure):
 _fields_=[('x',U*31)]+[(n,U)for n in'defined_mask sp nzcv signed_lr'.split()]+[('nzcv_known',C.c_uint)]

def bind(c):
 w,d,prior=mm.bind(c);iw,_,src=image.bind();delta=(fixups.base(c)-image.B)&M
 reader=LoaderBacking(c['plan']);cs=fixups.main.image.vr.Cs(fixups.main.image.vr.CS_ARCH_ARM64,fixups.main.image.vr.CS_MODE_ARM)
 bindings=[]
 try:
  for old,raw in iw.items():
   pc=(old+delta)&M;physical=fixups.pa(c,old-image.B);assert reader.read(physical,4)==raw
   i=next(cs.disasm(raw,pc));w[pc]=raw;d[pc]=(i.mnemonic,i.op_str);bindings.append([pc,physical,raw.hex()])
 finally:reader.close()
 return w,d,dict(ancestor=prior,image_source=src,actual_PA_bindings=bindings,entry=fixups.base(c)+0x73b4c,boundary=fixups.base(c)+0x74664)

def fixture(*,count=0,phase=5,name='source21-count0'):
 c=mm.boot.fixture();B=fixups.base(c);nodepa=c['plan']['memory_map']['DeviceTree'][0]+0x1000
 va=lambda pa:(pa-c['fields']['phys_base']+c['fields']['virt_base'])&M
 node=va(nodepa);wrapper=va(nodepa+0x2000);sp=B+0xba000
 tree=encode_node(image.queries.plan_properties(c['plan']))
 x={str(j):(0x8833000000000000+j*0x01010101)&M for j in range(31)}
 x.update({'20':B+0x58000,'28':B+0xa53f8,'29':sp+0xc0,'30':B+0x73670})
 blocks=[]
 def add(pa,data,role):blocks.append(dict(address=pa,data=bytes(data).hex(),role=role))
 add(nodepa,tree,'fresh raw analysis ADT, all21 committed source fields in source order')
 add(nodepa+0x2000,struct.pack('<QQ',node,len(tree)),'raw query bounds wrapper')
 for off,data,role in[(0x586f8,struct.pack('<Q',node),'raw node pointer'),(0x589a0,struct.pack('<Q',wrapper),'raw wrapper pointer'),
   (0xa53f8,struct.pack('<Q',phase),'raw software phase'),(0xa5410,struct.pack('<I',count),'raw software count'),
   (0x58221,b'\x07','raw BootKC-bx kind'),(0xa5418,b'\xa5'*1600,'raw descriptor output storage'),
   (0xb8000,b'\xcc'*0x4000,'raw caller/helper stack storage')]:add(fixups.pa(c,off),data,role)
 c.update(name=name,helper_abi=dict(entry=B+0x73b4c,ret=B+0x74664,x=x,sp=sp,nzcv=2,q=bytes(512).hex()),
  helper_blocks=blocks,helper_ranges=[],helper_action_kinds={'retab':18},input_count=count,input_phase=phase,
  analysis_ADT_only=True,final_boot_DT_published=False,preceding_range_order_validation_joined=False,
  software_ABI='internal73B4C entry after own real MMU/full438; all GPRs and SP raw function ABI, all21 plan pairs serialized as fresh bounded analysis ADT; no prior73914 completion supplied')
 return c

def original(c,parent,out):
 # Extend only this adapter's effective-address annotation for strcmp's
 # register-indexed byte loads. The actual CPU still performs every access.
 text=inspect.getsource(mm.original)
 text=text.replace('assert len(operands)==1;mem=operands[0];assert not mem.index','assert len(operands)==1;mem=operands[0]')
 text=text.replace("    virtual=(start+mem.disp+", """    index=0
    if mem.index:
     name=inst.reg_name(mem.index);index=before['x'][int(name[1:])];operand=next(o for o in inst.operands if o.type==3)
     if operand.ext in(3,7):index&=0xffffffff
     if operand.ext==7 and index>>31:index-=1<<32
     if operand.ext==8 and index>>63:index-=1<<64
     index<<=operand.shift.value
    virtual=(start+index+mem.disp+""")
 # Preserve any adapter exception with its full retired prefix for recovery.
 text=text.replace("    ns=dict(vars(fixups));", """    text=text.replace('except uc.UcError as error:', 'except Exception as error:')
    text=text.replace('error=str(error),pc=pc,frame=frame(),strict=strict', 'error=str(error),pc=pc,frame=frame(),strict_before_frame=before,overlays=reader.state()[\"overlays\"],architecture_events=events,translated_accesses=translated,strict=strict')
    ns=dict(vars(fixups));""")
 ns=dict(vars(mm));exec(compile(text,__file__+':original','exec'),ns)
 t=ns['original'](c,parent,out,bind_fn=bind)
 if t['status']==4:
  _,d,_=bind(c);f=t['frame'];pc=fixups.main.oracle.original_callsite(t['trace'],d,f['x'][30])
  t['pending']=[dict(pc=pc,target=t['stop'],return_pc=f['x'][30],arguments=f['x'][:8])]
 return t

def build(out):
 out=Path(out);out.mkdir(parents=True,exist_ok=True)
 units=['sptm_boot_image_descriptors.c','sptm_boot_descriptor.c','sptm_debug_header.c']
 for n in units+[n[:-2]+'.h'for n in units]:
  p=out/n
  if not p.exists():p.write_bytes((HERE/n).read_bytes())
  assert p.read_bytes()==(HERE/n).read_bytes(),'changed C/header requires new --reference-name'
 so=out/'reference.so'
 if not so.exists():
  p=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*[str(HERE/n)for n in units],'-o',str(so)],capture_output=True,text=True)
  (out/'build.log').write_text(p.stdout+p.stderr);assert not p.returncode,p.stderr
 lib=C.CDLL(str(so.resolve()))
 lib.vm_sptm_boot_image_descriptors_state_at_reference.argtypes=[C.POINTER(Bus),U,U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result),C.POINTER(State)]
 return lib

def reference(lib,c,stages,out,*,continuation=None):
 text=inspect.getsource(mm.live_context).replace('reader.write(physical,data);sync_cpu_write(domain,reader,physical,data)','domain.write_physical(physical,data)')
 ns=dict(vars(mm));exec(compile(text,__file__+':live-context','exec'),ns)
 def run(ctx):
  h=ns['live_context'](ctx,c,bind_fn=bind)
  f=h['helper_frame'];r=Result();s=State()
  lib.vm_sptm_boot_image_descriptors_state_at_reference(C.byref(h['helper_bus']),fixups.base(c),f['pc'],(U*31)(*f['x']),f['sp'],c['helper_abi']['ret'],8,h['helper_invoke'],None,C.byref(r),C.byref(s))
  data=copy.deepcopy(dict(mm.finish(h,r),state=fixups.main.image.vr.pl.serial(s)))
  if continuation is not None:data['continuation']=continuation(dict(h,image_result=r,image_state=s))
  return data
 mainlib=fixups.build(out/'main');parentlib=fixups.mmu.build(out/'ancestor')
 return fixups.reference(mainlib,c,stages[0],stages[2],parentlib,continuation=run)

def compare(c,t,g,out):
 own=g['continuation']['continuation'];r=own['result'];errors=list(own['errors']);diff={}
 def beats(rows):return[[m,pc,a+j,min(8,n-j),raw[j*2:(j+min(8,n-j))*2]]for m,pc,a,n,raw in rows for j in range(0,n,8)]
 ta,ga=beats(t['accesses']),beats(own['accesses'])
 if ta!=ga:
  j=next((j for j,(a,b)in enumerate(zip(ta,ga))if a!=b),min(len(ta),len(ga)))
  errors.append('all ordered accesses');diff=dict(index=j,original=ta[max(0,j-2):j+6],C=ga[max(0,j-2):j+6],counts=[len(ta),len(ga)])
 def translations(rows):
  return[dict(v,VA=v['VA']+j,PA=v['PA']+j,bytes=min(8,v['bytes']-j))for v in rows for j in range(0,v['bytes'],8)]
 if translations(t['translated_accesses'])!=translations(own['translated_accesses']):errors.append('all VA/PA walks')
 for k in('architecture_events','overlays','standard_pauth_keys'):
  if t[k]!=own[k]:errors.append(k)
 if(t['status'],t['stop'],t['strict'])!=(r['status'],r['stop'],own['strict']):errors.append('strict/boundary')
 if len(t['pending'])!=len(own['calls']):errors.append('pending count')
 for a,b in zip(t['pending'],own['calls']):
  if any(a[n]!=b[n]for n in('pc','target','return_pc'))or any(a['arguments'][j]!=b['arguments'][j]for j in range(8)if b['defined_argument_mask']>>j&1):errors.append('pending parameters')
 if not r['status']:
  if(r['required_queries'],r['optional_queries'],r['appended'],r['skipped'],r['count'])!=(17,5,19,3,19):errors.append('source21 production counts')
  s=own['state'];f=t['frame']
  wrong=[j for j in range(31)if s['defined_mask']>>j&1 and s['x'][j]!=f['x'][j]]
  if wrong:errors.append('defined GPRs '+str(wrong))
  if s['sp']!=f['sp']or(s['nzcv_known']and s['nzcv']!=f['nzcv']):errors.append('SP/NZCV')
 if c['input_count']==39 and(r['required_queries'],r['appended'],r['count'])!=(2,1,40):errors.append('partial count publication')
 save(out/(c['name']+'-difference.json'),dict(errors=errors,accesses=diff,original_frame=t['frame'],C_result=r,C_state=own.get('state'),all_private_stacks_compared=True))
 return dict(name=c['name'],status='FAIL'if errors else'PASS',errors=errors,new_original_words=t['newly_executed_words'],ordered_accesses=len(ta),PAuth_events=len(t['architecture_events']),applicable_physical_bytes=sum(len(s['data'])//2 for s in t['overlays']),stop=hex(t['stop']),required_queries=r['required_queries'],optional_queries=r['optional_queries'],appended=r['appended'],skipped=r['skipped'],count=r['count'],pending=r['pending'])

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Q/'sptm-boot-image-descriptors-relocated');p.add_argument('--reference-name',default='C-v1');p.add_argument('--targets-only',action='store_true');a=p.parse_args();out=a.output.resolve();assert out.is_dir()
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='relocated73B4C image phase and883D4 child operate under own real MMU/full438/PAuth ancestor, retaining every signed-LR stack byte',expected='source21 appends19 and reaches74664; raw count39 retains firstrow then real7516C->94A84 diagnostic',reject='any ordered access, private stack, physical RAM, PAuth event, strict, pending or defined-callee state mismatch; targetstate supplied to C',old_passed_guest_scopes_reexecuted=0))
 items=[fixture(),fixture(count=39,name='count39-partial')];ip=out/'inputs.json.gz'
 if not ip.exists():compressed(ip,items)
 assert load(ip)==items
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
 result=dict(status='PASS_SPTM_BOOT_IMAGE_DESCRIPTORS_RELOCATED'if all(not r['errors']for r in checks)else'FAIL',cases=checks,new_original_words=sum(t['newly_executed_words']for t in targets),reused_ancestor_words=24945+7289,old_passed_guest_scopes_reexecuted=0)
 save(co/'checks.json',result);save(out/'checks.json',result);print(result);assert result['status']!='FAIL'
if __name__=='__main__':main()
