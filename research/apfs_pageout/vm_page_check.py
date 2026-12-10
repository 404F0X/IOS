"""Produce one lab free page using target writers, preserving paused wakeup."""
import ast,pathlib,os
setup=pathlib.Path(__file__).with_name('waitq_check.py');nodes=[]
for node in ast.parse(setup.read_text()).body:
 if isinstance(node,ast.If) and isinstance(node.test,ast.Compare):break
 nodes.append(node)
exec(compile(ast.Module(body=nodes,type_ignores=[]),str(setup)+':engine-only','exec'))
checkpoint=json.loads(pathlib.Path('runs/apfs-waitq-init/waitq-bootstrap-state.json').read_text())
PAGE=0xc2030;PPNUM=0x1235

def resume_pages():
 b,a,f=fixture()
 b.regions={int(k,16):bytearray.fromhex(v) for k,v in checkpoint['memory'].items()}
 storage=ns['StrictImage'](raw,0x6fa010,{},a.pac);b.image.segments.extend(s for s in storage.segments if s not in b.image.segments)
 b.image.fixups=fixups;b.image.fixup_bytes={a+j:a for a in fixups for j in range(8)}
 b.image.overlay={int(k,16):v for k,v in checkpoint['image_overlay'].items()}
 b.uninitialized=set(checkpoint['uninitialized'])
 a.pac.tokens={(k,m,t):p for k,m,t,p in checkpoint['software_pac_tokens']};a.registers=dict(checkpoint['architecture_registers'])
 restore_frame(f,checkpoint['frame']);assert f.pc==B+0x810eba4
 # Explicit finite lab inventory extends the existing descriptor array by
 # one48B record. Index0 stays the original resident page; index1 is unused
 # raw storage. These are inventory/range inputs, never a free-list result.
 assert len(b.regions[0xc2000])==48 and val(b,B+0xab81af0)==PAGE
 b.regions[0xc2000].extend(bytes([0xa5])*48);put(b,B+0xab81af0,PAGE+48)
 assert val(b,B+0x79d88e0)==0xc2000 and val(b,B+0xab81af8,4)==0x1234
 assert val(b,B+0xaba0fa4,4)==0
 f.pc=B+0x8735afc;f.sp=0x28f000
 return b,a,f

def init_frame(state):
 b,a,f=state;f.pc=B+0x810680c;f.x[11]=PAGE;f.x[12]=0xc2000;f.x[10]=PAGE+48;f.x[8]=PPNUM

def resume_produced():
 # Reuse the successful producer checkpoint when developing only its new
 # successor. Restore definedness by applying its archived target writes.
 b,a,f=resume_pages();saved=json.loads((OUT/'finite-page-free-state.json').read_text())
 b.regions={int(k,16):bytearray.fromhex(v) for k,v in saved['memory'].items()}
 b.image.overlay={int(k,16):v for k,v in saved['image_overlay'].items()}
 a.pac.tokens={(k,m,t):p for k,m,t,p in saved['software_pac_tokens']};a.registers=dict(saved['architecture_registers'])
 for access in saved['accesses']:
  if access[0]=='w':b.uninitialized.difference_update(range(access[2],access[2]+len(bytes.fromhex(access[3]))))
 restore_frame(f,saved['frame']);return b,a,f

if __name__=='__main__':
 reuse=os.environ.get('VM_PAGE_REUSE_PRODUCER')=='1';results=[]
 if reuse:
  n=resume_produced();o=resume_produced();pb,pa,pf=resume_produced()
  for label in ('real-free-color-queue-initialization','real-inlined-vm-page-initialization','real-vm-page-release-startup'):
   row=json.loads((OUT/(label+'-boundary.json')).read_text());row['reused_successful_original_comparison']=True;results.append(row)
 else:
  n=resume_pages();o=resume_pages()
  results.append(compare('real-free-color-queue-initialization',n,o,B+0x8735b90))
  for state in (n,o):init_frame(state)
  results.append(compare('real-inlined-vm-page-initialization',n,o,B+0x810683c))
  assert val(n[0],PAGE+24)==0xffffffffffffffff and val(n[0],PAGE+44,4)==1
  for b,a,f in (n,o):f.pc=B+0x8106ccc;f.x[0]=PAGE;f.x[30]=RETURN
  results.append(compare('real-vm-page-release-startup',n,o,RETURN))
  assert val(n[0],B+0xaba0fa4,4)==1 and val(n[0],PAGE+36,4)==0x30000
  assert val(n[0],B+0xab5de40,4)==0x80000001
  dump('finite-page-free-state',*n)
  pb,pa,pf=resume_pages()
 errors=[]
 Read=C.CFUNCTYPE(C.c_int,U,C.c_uint,C.POINTER(U));Write=C.CFUNCTYPE(C.c_int,U,C.c_uint,U)
 Call=C.CFUNCTYPE(C.c_int,U,C.POINTER(U),C.c_uint,C.POINTER(U))
 class API(C.Structure):_fields_=[('read',Read),('write',Write),('call',Call)]
 @Read
 def rd(address,width,out):
  try:out[0]=val(pb,address,width);return 0
  except Exception as e:errors.append(repr(e));return 1
 @Write
 def wr(address,width,value):
  try:pb.write_backing(address,int(value).to_bytes(width,'little'));pb.uninitialized.difference_update(range(address,address+width));return 0
  except Exception as e:errors.append(repr(e));return 1
 @Call
 def call(pc,args,count,out):return 1
 api=API(rd,wr,call);lib=C.CDLL(str(OUT/'vm_page.so'))
 lib.vm_page_finite_release.argtypes=[C.POINTER(API),U,U]
 if not reuse:assert lib.vm_page_finite_release(C.byref(api),PAGE,PPNUM)==0,errors
 for b,a,f in (n,o,(pb,pa,pf)):
  # Finite cache-color boot input; target parser produces the actual mask
  # and magazine refill limit, which were zero in the paused bootstrap.
  b.write_backing(BOOTARGS+0x6c,b'wqsize=48 colors=1\0')
  f.pc=B+0x8736080;f.sp=0x28f000;f.x[28]=B+0x7ad5000
 results.append(compare('real-color-parser-and-refill-limit',n,o,B+0x8736110))
 lib.vm_page_finite_colors.argtypes=[C.POINTER(API)]
 assert lib.vm_page_finite_colors(C.byref(api))==0,errors
 for address in pb.regions:
  if address in (0x280000,0x30000):continue
  assert pb.regions[address]==n[0].regions[address],('readable persistent region',hex(address))
 assert pb.image.overlay==n[0].image.overlay and pb.uninitialized==n[0].uninitialized
 for b,a,f in (n,o):restore_frame(f,checkpoint['frame'])
 results.append(compare('real-page-wait-refill-to-physical-monitor',n,o,B+0x8726ff8))
 assert n[2].pc==B+0x8726ff8 and n[2].x[0]==PPNUM<<14
 assert val(n[0],B+0xaba0fa4,4)==0 and val(n[0],PAGE+36,4)==0x40000
 assert n[1].registers==o[1].registers and n[0].uninitialized==o[0].uninitialized
 dump('vm-page-consumer-state',*n)
 path=OUT/'vm-page-consumer-state.json';saved=json.loads(path.read_text());saved['uninitialized']=sorted(n[0].uninitialized);saved['paused_wakeup_frame']=checkpoint['paused_wakeup_frame'];path.write_text(json.dumps(saved,indent=2))
 # The preserved initialized flag is zero. Execute the real query's own
 # NOT_INITIALIZED result and the actual grabber's diagnostic branch.
 assert val(n[0],B+0x7ad6468,1)==0
 results.append(compare('real-physical-query-error-to-panic-call',n,o,B+0x872d078))
 assert n[2].x[0]==B+0x705b337
 assert n[1].registers==o[1].registers and n[0].uninitialized==o[0].uninitialized
 dump('vm-page-monitor-error-state',*n)
 path=OUT/'vm-page-monitor-error-state.json';saved=json.loads(path.read_text());saved['uninitialized']=sorted(n[0].uninitialized);saved['paused_wakeup_frame']=checkpoint['paused_wakeup_frame'];path.write_text(json.dumps(saved,indent=2))
 report=dict(checks=results,old_checks_reexecuted=False,independent_readable_init_release_persistent_state_equal=True,
  explicit_inputs=['one additional48B lab descriptor atc2030 with ppnum1235, extending accepted arrayc2000..c2060; original resident record retained','explicit caller Frame for the target inlined vm_page_init writer810680c, plus invocation of actual startup queue/release writers; whole pmap_startup memory enumeration is outside this finite resource case','boot command line adds colors=1; actual parser and vm_page_set_colors writers produce colors1/mask0/refill4'],
  produced=dict(free_count_after_release=1,free_count_after_refill=val(n[0],B+0xaba0fa4,4),page_q_state=val(n[0],PAGE+36,4)>>16,physical_request=hex(PPNUM<<14),colors=val(n[0],B+0xab814e8,4),color_mask=val(n[0],B+0xab60ef0,4),refill_limit=val(n[0],B+0xab5dbe4,4),physical_query_status=1),
  entry=hex(B+0x8735afc),endpoint=hex(n[2].pc),boundary='vm_page_grab_options removes the produced page and queries PA48d4000 using8726ff8; actual initialized flag7ad6468 is zero, so the query returns status1 and the grabber takes810ca94 diagnostic to panic872d078; panic body is pending. Physical-monitor startup/inventory remains absent; kmem allocation and waitq table publication remain pending')
 (OUT/'checks.json').write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))
