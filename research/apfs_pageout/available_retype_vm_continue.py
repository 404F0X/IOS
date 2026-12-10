"""Only the new successor of the accepted owned-query/grabber checkpoint."""
import ast,pathlib,copy
setup=pathlib.Path(__file__).with_name('available_retype_vm_check.py');nodes=[]
for node in ast.parse(setup.read_text()).body:
 if isinstance(node,ast.If) and isinstance(node.test,ast.Compare):break
 nodes.append(node)
exec(compile(ast.Module(body=nodes,type_ignores=[]),str(setup)+':engine-only','exec'))
from research.apfs_pageout import available_retype_ordering as next_ordering
saved=json.loads((OUT/'component-vm-state.json').read_text())
ns['Original']=next_ordering.original_type(ns['Original'])


def resume_component():
 b,a,f=prepare()
 b.regions={int(k,16):bytearray.fromhex(v)for k,v in saved['memory'].items()}
 b.image.overlay={int(k,16):v for k,v in saved['image_overlay'].items()}
 b.uninitialized=set(saved['uninitialized'])
 a.pac.tokens={(k,m,t):p for k,m,t,p in saved['software_pac_tokens']};a.registers=dict(saved['architecture_registers'])
 restore_frame(f,saved['frame']);assert f.pc==B+0x810c83c
 a=next_ordering.architecture(a,b,ns['Arch'])
 a.read_completion.update(copy.deepcopy(saved['normal_memory_ordering']['state']))
 return b,a,f


if __name__=='__main__':
 n=resume_component();o=resume_component()
 result=compare('component-second-read-barrier-through-kmem',n,o,B+0x80c87fc)
 assert n[1].registers==o[1].registers and n[0].uninitialized==o[0].uninitialized
 assert n[1].read_completion==o[1].read_completion
 dump('component-vm-continued-state',*n)
 path=OUT/'component-vm-continued-state.json';continuation=json.loads(path.read_text())
 continuation.update(component_provenance(),uninitialized=sorted(n[0].uninitialized),
  producer_checkpoint=saved['producer_checkpoint'],original_boot_panic_checkpoint=saved['original_boot_panic_checkpoint'],
  paused_wakeup_frame=saved['paused_wakeup_frame'],retained_page_wait_frame=saved['retained_page_wait_frame'],
  normal_memory_ordering=dict(profile=n[1].profile,state=n[1].read_completion))
 path.write_text(json.dumps(continuation,indent=2)+'\n')
 report=dict(result='PASS',**component_provenance(),check=result,
  endpoint=hex(n[2].pc),error=n[2].error,detail=hex(n[2].detail),
  ordering=n[1].read_completion,free_count=val(n[0],B+0xaba0fa4,4),
  page_state=hex(val(n[0],PAGE+36,4)),checkpoint=str(path),old_checks_reexecuted=False)
 (OUT/'continued-checks.json').write_text(json.dumps(report,indent=2)+'\n')
 print(json.dumps({k:report[k]for k in('result','endpoint','error','detail','checkpoint')},indent=2))
