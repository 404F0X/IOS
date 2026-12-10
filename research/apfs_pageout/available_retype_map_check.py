"""Actual vm_map entry allocation after the accepted component kmem prefix."""
import ast,pathlib,copy
setup=pathlib.Path(__file__).with_name('available_retype_kmem_check.py');nodes=[]
for node in ast.parse(setup.read_text()).body:
 if isinstance(node,ast.If) and isinstance(node.test,ast.Compare):break
 nodes.append(node)
exec(compile(ast.Module(body=nodes,type_ignores=[]),str(setup)+':engine-only','exec'))
saved=json.loads((OUT/'component-kmem-state.json').read_text())


def resume_map_entry():
 b,a,f=prepare()
 b.regions={int(k,16):bytearray.fromhex(v)for k,v in saved['memory'].items()}
 b.image.overlay={int(k,16):v for k,v in saved['image_overlay'].items()};b.uninitialized=set(saved['uninitialized'])
 a.pac.tokens={(k,m,t):p for k,m,t,p in saved['software_pac_tokens']};a.registers=dict(saved['architecture_registers'])
 restore_frame(f,saved['frame']);assert f.pc==B+0x80d6b34
 a=next_ordering.architecture(a,b,ns['Arch']);a.read_completion.update(copy.deepcopy(saved['normal_memory_ordering']['state']))
 return b,a,f


if __name__=='__main__':
 n=resume_map_entry();o=resume_map_entry();pb,pa,pf=resume_map_entry()
 entry_sp=n[2].sp;size=n[2].x[2]
 result=compare('component-real-vm-map-entry-allocator',n,o,RETURN)
 assert n[1].registers==o[1].registers and n[0].uninitialized==o[0].uninitialized
 # Original stops before the faulting instruction; Native attempted its
 # read. The completion watermark/barriers agree, and Native retains that
 # one unresolved read rather than silently completing it.
 nr,orr=n[1].read_completion,o[1].read_completion
 assert {k:v for k,v in nr.items()if k!='faults'}=={k:v for k,v in orr.items()if k!='faults'}
 assert nr['faults']==[(B+0x8088ee4,0x40,8)] and orr['faults']==[]
 import subprocess
 subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(OUT/'available_retype.so'),str(pathlib.Path(__file__).with_name('available_retype_readable.c'))],check=True)
 faults=[];errors=[]
 R=C.CFUNCTYPE(C.c_int,C.c_void_p,U,C.c_void_p,U);W=C.CFUNCTYPE(C.c_int,C.c_void_p,U,C.c_void_p,U);M=C.CFUNCTYPE(C.c_int,C.c_void_p,U,U)
 class API(C.Structure):_fields_=[('context',C.c_void_p),('read',R),('write',W),('maintain',M)]
 class Prefix(C.Structure):_fields_=[(k,U)for k in('stop_pc','address','zone','stats','preemption_before','preemption_after')]
 @R
 def rd(ctx,address,out,width):
  try:C.memmove(out,pb.read_backing(address,width),width);return 0
  except Exception as e:
   if(address,width)==(0x40,8):faults.append((address,width));return 1
   errors.append(repr(e));return 1
 @W
 def wr(ctx,address,source,width):
  try:pb.write_backing(address,C.string_at(source,width));pb.uninitialized.difference_update(range(address,address+width));return 0
  except Exception as e:errors.append(repr(e));return 1
 @M
 def maintain(ctx,root,va):errors.append('unexpected maintenance');return 1
 api=API(None,rd,wr,maintain);lib=C.CDLL(str(OUT/'available_retype.so'))
 lib.available_retype_map_prefix.argtypes=[C.POINTER(API),U,U,U,C.POINTER(Prefix)]
 c=Prefix();rc=lib.available_retype_map_prefix(C.byref(api),B,pa.registers['tpidr_el1'],size,C.byref(c))
 assert rc==1 and faults==[(0x40,8)] and not errors
 assert c.stop_pc==n[2].pc and c.address==n[2].detail and c.zone==c.stats==0
 for address,data in pb.regions.items():
  target_bytes=n[0].regions[address]
  assert len(data)==len(target_bytes)
  assert all(v==w or entry_sp-0x1000<=address+i<entry_sp for i,(v,w)in enumerate(zip(data,target_bytes)))
 assert pb.image.overlay==n[0].image.overlay and pb.uninitialized==n[0].uninitialized
 dump('component-map-entry-state',*n)
 path=OUT/'component-map-entry-state.json';continuation=json.loads(path.read_text())
 continuation.update(component_provenance(),uninitialized=sorted(n[0].uninitialized),producer_checkpoint=saved['producer_checkpoint'],
  original_boot_panic_checkpoint=saved['original_boot_panic_checkpoint'],paused_wakeup_frame=saved['paused_wakeup_frame'],
  retained_page_wait_frame=saved['retained_page_wait_frame'],normal_memory_ordering=dict(profile=n[1].profile,state=n[1].read_completion))
 path.write_text(json.dumps(continuation,indent=2)+'\n')
 report=dict(result='PASS',**component_provenance(),check=result,endpoint=hex(n[2].pc),error=n[2].error,detail=hex(n[2].detail),
  independent_readable_c=dict(result='PASS',persistent_ram_equal=True,stop_pc=hex(c.stop_pc),address=hex(c.address),
   zone=hex(c.zone),stats=hex(c.stats),preemption_before=c.preemption_before,preemption_after=c.preemption_after),
  free_count=val(n[0],B+0xaba0fa4,4),page_state=hex(val(n[0],PAGE+36,4)),checkpoint=str(path),old_checks_reexecuted=False)
 (OUT/'map-entry-checks.json').write_text(json.dumps(report,indent=2)+'\n')
 print(json.dumps({k:report[k]for k in('result','endpoint','error','detail','checkpoint')},indent=2))
