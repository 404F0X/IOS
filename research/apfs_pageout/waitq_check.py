"""Real waitq bootstrap from the retained consumer and explicit boot input."""
import ast,pathlib
setup=pathlib.Path(__file__).with_name('swap_error_check.py');nodes=[]
for node in ast.parse(setup.read_text()).body:
 if isinstance(node,ast.If) and isinstance(node.test,ast.Compare):break
 nodes.append(node)
exec(compile(ast.Module(body=nodes,type_ignores=[]),str(setup)+':engine-only','exec'))
checkpoint=json.loads(pathlib.Path('runs/apfs-swap-error/swap-error-state.json').read_text())
BOOTARGS=0x300000

def resume_waitq():
 b,a,f=fixture()
 b.regions={int(k,16):bytearray.fromhex(v) for k,v in checkpoint['memory'].items()}
 storage=ns['StrictImage'](raw,0x6fa010,{},a.pac);b.image.segments.extend(s for s in storage.segments if s not in b.image.segments)
 b.image.fixups=fixups;b.image.fixup_bytes={a+j:a for a in fixups for j in range(8)}
 b.image.overlay={int(k,16):v for k,v in checkpoint['image_overlay'].items()}
 b.uninitialized=set(checkpoint['uninitialized'])
 a.pac.tokens={(k,m,t):p for k,m,t,p in checkpoint['software_pac_tokens']};a.registers=dict(checkpoint['architecture_registers'])
 restore_frame(f,checkpoint['frame'])
 assert f.pc==B+0x873166c and val(b,B+0x79d3a60)==B+0xac165f0
 # Explicit minimal firmware boot-argument input; actual target parser owns
 # the integer result. Forty-eight bytes select two24B hash queues.
 b.declare(BOOTARGS,bytes(0x100));b.write_backing(BOOTARGS+0x6c,b'wqsize=48\0')
 put(b,B+0x7ad5568,BOOTARGS)
 f.pc=B+0x8731374;f.sp=0x28ff00;f.x[30]=RETURN
 return b,a,f

if __name__=='__main__':
 n=resume_waitq();o=resume_waitq();results=[]
 for label,end in [('waitq-parser-sizing-to-real-kmem',B+0x80c8148),('waitq-allocation-to-real-page-wait',B+0x810eba4)]:
  results.append(compare(label,n,o,end))
  assert n[2].pc==end and n[0].uninitialized==o[0].uninitialized and n[1].registers==o[1].registers
  if end==B+0x80c8148:
   assert list(n[2].x[:6])==[0x17000,0x4000,0,0x100103,0x11,0]
   assert val(n[0],B+0x79d3a68,4)==2
   dump('waitq-allocation-request',*n)
 assert val(n[0],B+0x79d3a60)==B+0xac165f0 and val(n[0],B+0xac165f5,1)==0
 assert val(n[0],0x28fed8)==48 and n[2].x[0]==0
 pb,pa,pf=resume_waitq();errors=[];calls=[];blocked=[]
 Read=C.CFUNCTYPE(C.c_int,U,C.c_uint,C.POINTER(U));Write=C.CFUNCTYPE(C.c_int,U,C.c_uint,U)
 Call=C.CFUNCTYPE(C.c_int,U,C.POINTER(U),C.c_uint,C.POINTER(U))
 class API(C.Structure):_fields_=[('read',Read),('write',Write),('call',Call)]
 @Read
 def rd(address,width,out):
  try:
   if any(v in pb.uninitialized for v in range(address,address+width)):return 1
   out[0]=val(pb,address,width);return 0
  except Exception as e:errors.append(repr(e));return 1
 @Write
 def wr(address,width,value):
  try:pb.write_backing(address,int(value).to_bytes(width,'little'));pb.uninitialized.difference_update(range(address,address+width));return 0
  except Exception as e:errors.append(repr(e));return 1
 @Call
 def call(pc,args,count,out):
  try:
   f=ABI.Frame();f.pc=pc;f.sp=0x28fed0;f.x[30]=B+0x8731440
   for j in range(count):f.x[j]=args[j]
   calls.append(dict(pc=hex(pc),args=[hex(v) for v in args[:count]]))
   st=run(pb,pa,f,B+0x810eba4,artifact_root=P,run_root=OUT)
   blocked.append(dict(pc=hex(f.pc),detail=hex(f.detail),stop=st))
   return 1
  except Exception as e:errors.append(repr(e));return 1
 api=API(rd,wr,call);lib=C.CDLL(str(OUT/'waitq.so'))
 lib.waitq_bootstrap_pending.argtypes=[C.POINTER(API),C.POINTER(U),C.POINTER(U)]
 queues=U();allocation=U()
 assert lib.waitq_bootstrap_pending(C.byref(api),C.byref(queues),C.byref(allocation))==1,errors
 assert queues.value==2 and allocation.value==0x4000 and not errors,(queues.value,allocation.value,errors)
 assert blocked[-1]['pc']==hex(n[2].pc) and blocked[-1]['detail']=='0x0',blocked
 for address in pb.regions:
  if address in (0x280000,0x30000):continue
  assert pb.regions[address]==n[0].regions[address],('readable persistent region',hex(address))
 assert pb.image.overlay==n[0].image.overlay and pb.uninitialized==n[0].uninitialized
 dump('waitq-bootstrap-state',*n)
 path=OUT/'waitq-bootstrap-state.json';saved=json.loads(path.read_text());saved['uninitialized']=sorted(n[0].uninitialized);saved['paused_wakeup_frame']=checkpoint['frame'];path.write_text(json.dumps(saved,indent=2))
 startup=[dict(field=hex(field),**record) for field,record in fixups.items() if record['target']==B+0x8731374]
 report=dict(checks=results,old_checks_reexecuted=False,original_gpr_simd_memory_ordered_beats_definedness_arch_equal=True,
  independent_readable_bootstrap_sizing_and_persistent_state_equal=True,
  initializer=hex(B+0x8731374),startup_references=startup,
  produced=dict(parsed_wqsize=48,queue_count=val(n[0],B+0x79d3a68,4),kmem_allocation_size=allocation.value,kmem_flags=hex(0x100103),kmem_tag=0x11),
  explicit_inputs=['minimal firmware bootargs object300000 with command line wqsize=48 at+6c and corresponding bootargs pointer7ad5568; actual target numeric parser computes the size','explicit invocation of the real startup initializer at8731374 on the accepted Bus while the previous wakeup Frame remains paused; no physical pages or waitq-valid/type fields supplied'],
  entry=hex(B+0x8731374),endpoint=hex(n[2].pc),
  table_pointer=hex(val(n[0],B+0x79d3a60)),boot_waitq_valid=val(n[0],B+0xac165f5,1),
  resource_state=dict(percpu_free_page_list=hex(val(n[0],B+0xab481a0)),vm_page_free_count=val(n[0],B+0xaba0fa4,4)),
  boundary='real kmem_alloc_guard80c8148 requests one16KiB page via8110e08 -> vm_page_grab_options810c2f0; its perCPU free list and global free count are zero, so810c440 calls vm_page_wait810eba4 before acquiring a page; global waitq pointer publication8731444 and queue initialization873146c remain pending; old wakeup remains paused',
  readable_calls=calls,readable_blocked=blocked)
 (OUT/'checks.json').write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))
