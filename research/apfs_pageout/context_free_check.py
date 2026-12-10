"""Continue accepted empty-registry failure through real context free and geometry."""
import ast,pathlib
setup=pathlib.Path(__file__).with_name('empty_registry_check.py');nodes=[]
for node in ast.parse(setup.read_text()).body:
 if isinstance(node,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='n' for t in node.targets):break
 nodes.append(node)
exec(compile(ast.Module(body=nodes,type_ignores=[]),str(setup)+':engine-only','exec'))
checkpoint=json.loads(pathlib.Path('runs/apfs-empty-registry/empty-registry-state.json').read_text())
CONTEXT,CTX_CACHE,CTX_STATS,CTX_SLOTS=0x240000,0x244000,0x248000,0x2f0000
CTX_ZONE=B+0xab60f40+103*0xc0

def resume_free():
 b,a,f=fixture();r=checkpoint['frame']
 b.regions={int(k,16):bytearray.fromhex(v) for k,v in checkpoint['memory'].items()}
 storage=ns['StrictImage'](raw,0x6fa010,{},a.pac);b.image.segments.extend(s for s in storage.segments if s not in b.image.segments)
 b.image.fixups=fixups;b.image.fixup_bytes={a+j:a for a in fixups for j in range(8)}
 b.image.overlay={int(k,16):v for k,v in checkpoint['image_overlay'].items()}
 b.uninitialized=set(checkpoint['uninitialized'])
 a.pac.tokens={(k,m,t):p for k,m,t,p in checkpoint['software_pac_tokens']};a.registers=dict(checkpoint['architecture_registers'])
 for j,v in enumerate(r['x']):f.x[j]=v
 for j,v in enumerate(r['q']):f.q[j][:]=bytes.fromhex(v)
 f.sp=r['sp'];f.pc=r['pc'];f.nzcv=r['nzcv']
 # Complete the finite allocator resource used by the accepted allocation:
 # its context page belongs to that same zone103, with one empty free magazine.
 assert val(b,B+0x7ad98e0)==CTX_ZONE and val(b,CTX_ZONE+0x34,2)==16
 assert val(b,CTX_ZONE+0x40)==CTX_CACHE and val(b,CTX_ZONE+8)==CTX_STATS
 assert val(b,CTX_CACHE+4,2)==0 and val(b,CTX_STATS)==16
 table=val(b,B+0x79d3b18);assert table==0xa0000
 b.declare(table+(CONTEXT>>14)*16,bytes(16));put(b,table+(CONTEXT>>14)*16,103,2)
 b.declare(CTX_SLOTS,bytes(8*8));put(b,CTX_CACHE+0x10,CTX_SLOTS)
 put(b,CTX_ZONE+0x30,1,4);put(b,CTX_ZONE+0x36,0,2)
 # The bounded arena declaration now includes this earlier allocated element.
 put(b,B+0x79d3ab8,0x250000)
 return b,a,f

def restore_blockmap(f):
 # The original blockmap Frame predates the explicit container production.
 r=json.loads(pathlib.Path('runs/apfs-pageout/staged-state.json').read_text())['frame']
 for j,v in enumerate(r['x']):f.x[j]=v
 for j,v in enumerate(r['q']):f.q[j][:]=bytes.fromhex(v)
 f.sp=r['sp'];f.pc=B+0xa739954;f.nzcv=r['nzcv'];f.error=f.detail=0

if __name__=='__main__':
 n=resume_free();o=resume_free();results=[]
 def phase(label,end):
  row=compare(label,n,o,end);assert n[0].uninitialized==o[0].uninitialized
  assert n[1].registers==o[1].registers;results.append(row)
 phase('context-release-and-blocksize-publication',B+0xa6fa780)
 assert n[2].pc==B+0xa6fa780 and val(n[0],0x2044f4,4)==val(n[0],0x2044f0,4)==512
 assert n[0].read_backing(CONTEXT,16)==bytes(16)
 assert val(n[0],CTX_CACHE+6,2)==1 and val(n[0],CTX_SLOTS)==CONTEXT
 assert val(n[0],CTX_STATS)==16 and val(n[0],CTX_STATS+8)==16
 dump('published-blocksize-state',*n)
 for b,a,f in (n,o):restore_blockmap(f)
 phase('blockmap-consumes-fallback-returns-erange',B+0x818e4bc)
 assert n[2].pc==B+0x818e4bc and n[2].x[0]==34
 phase('cluster-pageout-upl-error-cleanup',RETURN)
 assert n[2].pc==B+0x8500cc4 and n[2].error==3
 assert n[0].read_backing(UPL,0xa0)==bytes(0xa0)
 # The independent model supplies its semantic errno to the retained real
 # epilogue. The unchanged XNU consumer then owns pageout/UPL cleanup.
 pb,pa,pf=resume_free();errors=[];calls=[]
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
   f=ABI.Frame();f.pc=pc;f.sp=0x28ff00;f.x[30]=RETURN
   for j in range(count):f.x[j]=args[j]
   calls.append(hex(pc));st=run(pb,pa,f,RETURN,artifact_root=P,run_root=OUT)
   if f.pc!=RETURN:errors.append((hex(f.pc),hex(f.detail),st));return 1
   out[0]=f.x[0];return 0
  except Exception as e:errors.append(repr(e));return 1
 api=API(rd,wr,call);lib=C.CDLL(str(OUT/'context_free.so'))
 lib.context_free_publish.argtypes=[C.POINTER(API),U,U,U,C.POINTER(U)]
 lib.blockmap_unallocated_stream.argtypes=[C.POINTER(API),U,U,C.POINTER(U)]
 fallback=U();errno=U()
 assert lib.context_free_publish(C.byref(api),CONTEXT,THREAD,0x204000,C.byref(fallback))==0,errors
 restore_blockmap(pf)
 assert lib.blockmap_unallocated_stream(C.byref(api),VOLUME,pf.x[20],C.byref(errno))==0,errors
 assert fallback.value==512 and errno.value==34 and not errors,(fallback.value,errno.value,errors)
 pf.pc=B+0xa739a60;pf.x[28]=errno.value
 model_stop=run(pb,pa,pf,RETURN,artifact_root=P,run_root=OUT)
 assert pf.pc==n[2].pc and pf.error==n[2].error,(model_stop,hex(pf.pc))
 for address in pb.regions:
  if address in (0x280000,0x30000):continue
  assert pb.regions[address]==n[0].regions[address],('readable persistent region',hex(address))
 assert pb.image.overlay==n[0].image.overlay,'readable image globals'
 assert pb.uninitialized==n[0].uninitialized
 dump('context-free-pageout-state',*n)
 path=OUT/'context-free-pageout-state.json';saved=json.loads(path.read_text());saved['uninitialized']=sorted(n[0].uninitialized);path.write_text(json.dumps(saved,indent=2))
 report=dict(checks=results,old_checks_reexecuted=False,
  original_gpr_simd_memory_ordered_beats_definedness_arch_equal=True,
  independent_readable_persistent_state_and_errno_equal=True,
  entry=hex(B+0x808d708),endpoint=hex(n[2].pc),endpoint_error=n[2].error,
  produced=dict(context_zero_bytes=16,context_free_magazine_count=val(n[0],CTX_CACHE+6,2),context_free_slot=hex(val(n[0],CTX_SLOTS)),context_allocated_bytes=val(n[0],CTX_STATS),context_freed_bytes=val(n[0],CTX_STATS+8),device_blocksize_4f4=val(n[0],0x2044f4,4),device_blocksize_4f0=val(n[0],0x2044f0,4),blockmap_errno=34,upl_zeroed_bytes=0xa0,vnode_iocount=val(n[0],VNODE+0x64,4)),
  no_media_extent_or_ioctl_success_supplied=True,
  explicit_inputs=['complete finite zone103 page membership at a0900 for already allocated context240000; zone/size/cache/stats identities retained from the accepted allocation','same finite allocator arena upper bound250000, reciprocal1/offset0 for the page-aligned16B element, one empty8-slot free magazine2f0000; capacity8 inherited','restore retained blockmap Frame and replay only geometry-address loads at a739954; provider constructor remains paused before its next blockcount query'],
  boundary='pageout and UPL error cleanup reach vm_swapfile_io return8500cc4 with errno34; outstanding caller software-PAC identity (ib, modifier33f90, token5fc62d534a4ce47b) absent from retained checkpoint',
  kernel_services_for_readable_locks=calls)
 (OUT/'checks.json').write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))
