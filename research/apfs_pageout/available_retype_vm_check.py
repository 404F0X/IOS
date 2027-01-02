"""Integrate the explicit retype component with the retained real free page."""
import ast,pathlib,copy
setup=pathlib.Path(__file__).with_name('same_domain_page_check.py');nodes=[]
for node in ast.parse(setup.read_text()).body:
 if isinstance(node,ast.If) and isinstance(node.test,ast.Compare):break
 nodes.append(node)
exec(compile(ast.Module(body=nodes,type_ignores=[]),str(setup)+':engine-only','exec'))
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[2]))
from research.apfs_pageout.available_retype import component_provenance
import same_domain_page_ordering as ordering
ns['Original']=ordering.original_type(ns['Original'])
component_root=pathlib.Path('runs/apfs-available-retype')
component=json.loads((component_root/'continued.json').read_text())
assert component['scope']=='component-ABI-experiment' and component['caller']=='explicit884c8ABI'
component_ram=(component_root/'continued.ram.bin').read_bytes()
free_state=json.loads(pathlib.Path('runs/apfs-same-domain-page/same-domain-page-free-state.json').read_text())
old_panic=json.loads(pathlib.Path('runs/apfs-same-domain-page/same-domain-page-ownership-state.json').read_text())


def consumer():
 b,a,f=prepare()
 b.regions={int(k,16):bytearray.fromhex(v)for k,v in free_state['memory'].items()}
 b.image.overlay={int(k,16):v for k,v in free_state['image_overlay'].items()}
 a.pac.tokens={(k,m,t):p for k,m,t,p in free_state['software_pac_tokens']};a.registers=dict(free_state['architecture_registers'])
 for row in free_state['accesses']:
  if row[0]=='w':b.uninitialized.difference_update(range(row[2],row[2]+len(bytes.fromhex(row[3]))))
 # Whole actual component output, never a patched kind byte or query result.
 b.regions[SPTM]=bytearray(component_ram)
 restore_frame(f,checkpoint['frame'])
 assert f.pc==B+0x810eba4 and val(b,B+0xaba0fa4,4)==1
 assert val(b,inventory['metadata']+2,1)==11 and val(b,SPTM+0xa53f8)==0x17b
 return b,ordering.architecture(a,b,ns['Arch']),f


if __name__=='__main__':
 (OUT/'experiment.json').write_text(json.dumps(dict(
  hypothesis='the actual884c8 component result is accepted by the real same-domain VM ownership query and continues the pending kmem/waitq allocation',
  expected='kind11/counts0 -> status0,last1; actual grab returns its page, then stops at the next missing resource',
  reject='new kind/ready/query/kmem result seeded by host or mixing physical domains',**component_provenance()),indent=2)+'\n')
 n=consumer();o=consumer();results=[]
 results.append(compare('component-page-grab-to-real-ownership-query',n,o,B+0x8726e18))
 assert n[2].x[0]==inventory['physical'] and n[2].x[1]==0
 # Clone the target query entry for an independent readable-C consumer.
 pb,pa,pf=consumer();pb.regions=copy.deepcopy(n[0].regions);pb.image.overlay=dict(n[0].image.overlay)
 pb.uninitialized=set(n[0].uninitialized);errors=[]
 R=C.CFUNCTYPE(C.c_int,C.c_void_p,U,C.c_void_p,U)
 W=C.CFUNCTYPE(C.c_int,C.c_void_p,U,C.c_void_p,U)
 M=C.CFUNCTYPE(C.c_int,C.c_void_p,U,U)
 class API(C.Structure):_fields_=[('context',C.c_void_p),('read',R),('write',W),('maintain',M)]
 @R
 def rd(ctx,address,out,nbytes):
  try:C.memmove(out,pb.read_backing(address,nbytes),nbytes);return 0
  except Exception as e:errors.append(repr(e));return 1
 @W
 def wr(ctx,address,source,nbytes):
  try:pb.write_backing(address,C.string_at(source,nbytes));pb.uninitialized.difference_update(range(address,address+nbytes));return 0
  except Exception as e:errors.append(repr(e));return 1
 @M
 def maintenance(ctx,root,va):errors.append('query cannot request maintenance');return 1
 api=API(None,rd,wr,maintenance);lib=C.CDLL(str(OUT/'available_retype.so'))
 lib.available_retype_last_mapping.argtypes=[C.POINTER(API),U,U,U,U,C.POINTER(U),C.POINTER(U)]
 status=U(0xa5);last=U(0xa5);output=n[2].x[2]
 assert lib.available_retype_last_mapping(C.byref(api),B,n[2].x[0],n[2].x[1],output,C.byref(status),C.byref(last))==0 and not errors
 results.append(compare('component-real-owned-query-returns',n,o,B+0x810c650))
 assert n[2].x[0]==status.value==0 and val(n[0],output,1)==last.value==1
 assert pb.regions==n[0].regions and pb.image.overlay==n[0].image.overlay and pb.uninitialized==n[0].uninitialized
 dump('component-owned-query-state',*n)
 query_path=OUT/'component-owned-query-state.json';query_saved=json.loads(query_path.read_text())
 query_saved.update(component_provenance(),uninitialized=sorted(n[0].uninitialized),producer_checkpoint=str(component_root/'continued.json'),
  paused_wakeup_frame=old_panic['paused_wakeup_frame'],retained_page_wait_frame=old_panic['retained_page_wait_frame'],
  normal_memory_ordering=dict(profile=n[1].profile,state=n[1].read_completion))
 query_path.write_text(json.dumps(query_saved,indent=2)+'\n')
 results.append(compare('component-owned-page-through-kmem-waitq',n,o,RETURN))
 assert n[1].registers==o[1].registers and n[0].uninitialized==o[0].uninitialized
 dump('component-vm-state',*n)
 path=OUT/'component-vm-state.json';saved=json.loads(path.read_text())
 saved.update(component_provenance(),uninitialized=sorted(n[0].uninitialized),
  producer_checkpoint=str(component_root/'continued.json'),original_boot_panic_checkpoint='runs/apfs-same-domain-page/same-domain-page-ownership-state.json',
  paused_wakeup_frame=old_panic['paused_wakeup_frame'],retained_page_wait_frame=old_panic['retained_page_wait_frame'],
  normal_memory_ordering=dict(profile=n[1].profile,state=n[1].read_completion))
 path.write_text(json.dumps(saved,indent=2)+'\n')
 report=dict(result='PASS',**component_provenance(),checks=results,
  independent_readable_ownership_query=dict(status=status.value,last=last.value,complete_memory_equal=True),
  old_page_producer_checks_reexecuted=False,new_ram_inputs=[],physical=hex(inventory['physical']),
  free_count=val(n[0],B+0xaba0fa4,4),page_state=hex(val(n[0],PAGE+36,4)),
  endpoint=hex(n[2].pc),error=n[2].error,detail=hex(n[2].detail),checkpoint=str(path))
 (OUT/'checks.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report,indent=2))
