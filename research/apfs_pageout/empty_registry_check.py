"""New empty-registry production; retained driver/caller continuation only."""
import ast,pathlib
setup=pathlib.Path(__file__).with_name('spec_check.py');nodes=[]
for node in ast.parse(setup.read_text()).body:
 if isinstance(node,ast.FunctionDef) and node.name=='resume':break
 nodes.append(node)
exec(compile(ast.Module(body=nodes,type_ignores=[]),str(setup)+':engine-and-fixups-only','exec'))
checkpoint=json.loads(pathlib.Path('runs/apfs-spec-device/spec-device-state.json').read_text())
REGISTRY,CACHE,STATS,SLOTS=0x2b0000,0x2b4000,0x2b8000,0x2bc000
SITE=B+0x7e9f508;ZONE=B+0xab60f40+185*0xc0

def resume_empty():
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
 # The inherited VM fixture shadows raw pageab35000 as anonymous memory.
 # Apply its untouched static msgbuf buffer-pointer chained rebase through
 # StrictImage, exactly as for image-backed fields; this is loader input.
 for field in (B+0xab35bb0,B+0x79d8390,B+0x79d83a0):
  record=fixups[field];assert val(b,field)==record['raw']
  b.write_backing(field,b.image.read(field,8))
 # One clean16B free element; actual constructor allocates, initializes,
 # and publishes it. No media, minor entry, geometry, or errno is supplied.
 for base,size in ((REGISTRY,16),(CACHE,0x40),(STATS,0x20),(SLOTS,8)):b.declare(base,bytes(size))
 for off,v,n in ((0,ZONE,8),(8,STATS,8),(0x34,16,2),(0x40,CACHE,8)):put(b,ZONE+off,v,n)
 put(b,CACHE+4,1,2);put(b,CACHE+8,SLOTS);put(b,SLOTS,REGISTRY);put(b,STATS+0x1c,1,4)
 put(b,SITE,ZONE);put(b,SITE+8,STATS)
 # Replace the old partially declared device storage with a clean finite
 # free element, then let the actual full allocator/prefix republish fields.
 device_zone=B+0xab60f40+186*0xc0
 for base,size in ((0x2d4000,0x40),(0x2d8000,0x20),(0x2dc000,8)):b.declare(base,bytes(size))
 b.write_backing(0x204000,bytes(0x568));b.uninitialized.difference_update(range(0x204000,0x204568))
 for off,v,w in ((0,device_zone,8),(8,0x2d8000,8),(0x34,0x568,2),(0x40,0x2d4000,8)):put(b,device_zone+off,v,w)
 for address,v,w in ((B+0x7f6b0b0,device_zone,8),(B+0x7f6b0b8,0x2d8000,8),(0x2d4004,1,2),(0x2d4008,0x2dc000,8),(0x2dc000,0x204000,8),(0x2d801c,1,4)):put(b,address,v,w)
 b.declare(0x2e0000,bytes(8))
 f.pc=B+0xa15fec8;f.sp=0x28ff00;f.x[0]=B+0xadf6068;f.x[30]=RETURN
 return b,a,f

def restore_driver(f):
 r=checkpoint['frame']
 for j,v in enumerate(r['x']):f.x[j]=v
 for j,v in enumerate(r['q']):f.q[j][:]=bytes.fromhex(v)
 f.sp=r['sp'];f.pc=B+0xa15f37c;f.nzcv=r['nzcv']

# Original Unicorn lacks STLURB at the logging lock-release entry as well.
class OriginalLoggingRCPC2(ns['Original']):
 def hook(self,u,pc,size,ctx):
  super().hook(u,pc,size,ctx)
  if pc in self.boundaries or pc==B+0x802f590:return
  i=self.current_instruction
  if i.mnemonic=='stlurb':
   mem=i.operands[1].mem;assert not mem.index and not i.writeback
   address=(self.readreg(i.reg_name(mem.base))+mem.disp)&((1<<64)-1)
   try:
    data=bytes([self.readreg(i.reg_name(i.operands[0].reg))&255]);self.bus.write(address,data);u.mem_write(address,data);self.writereg('pc',pc+4)
   except KeyError as e:self.rollback=True;self.fault_address=address;self.fail(('strict',e.args),1,address)
ns['Original']=OriginalLoggingRCPC2

n=resume_empty();o=resume_empty();results=[]
def phase(label,end):
 row=compare(label,n,o,end);assert n[0].uninitialized==o[0].uninitialized
 assert n[1].registers==o[1].registers
 results.append(row)
phase('minor-registry-real-initialization',B+0xa15fef8)
assert val(n[0],B+0xadf6068)==REGISTRY and n[0].read_backing(REGISTRY,16)==bytes(16)
for b,a,f in (n,o):f.pc=B+0xa6fa650;f.sp=0x28ff00;f.x[0]=0x218000;f.x[1]=0x2e0000;f.x[30]=RETURN
phase('device-real-allocation-and-request',B+0xa6fa774)
assert val(n[0],0x204008)==0 and val(n[0],0x204000)==DEVVNODE
for b,a,f in (n,o):restore_driver(f)
phase('empty-minor-returns-ebadf-through-vnop',B+0xa6fa5dc)
assert n[2].x[0]==9 and val(n[0],0x30fd8)==0
phase('apfs-real-error-log-fallback-and-context-free',RETURN)
assert n[2].pc==B+0x808d708 and n[2].detail==0xa0900
assert val(n[0],0x30fd8)==512 and val(n[0],0x2044f4,4)==0
# Compiled readable model owns the new algorithms; kernel logging and free
# services remain their real executable implementations on an independent bus.
pb,pa,pf=resume_empty();errors=[];calls=[];blocked=[]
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
  f=ABI.Frame();f.pc=pc;f.sp=0x30fc0;f.x[29]=0x30ff0;f.x[19]=0x240000;f.x[20]=0x204000
  f.x[30]=B+(0xa6fa62c if pc==B+0xa737ec4 else 0xa6fa63c)
  for j in range(count):f.x[j]=args[j]
  calls.append(hex(pc));end=int(f.x[30]);st=run(pb,pa,f,end,artifact_root=P,run_root=OUT)
  if f.pc!=end:blocked.append(dict(pc=hex(f.pc),detail=hex(f.detail),stop=st));return 1
  out[0]=f.x[0];return 0
 except Exception as e:errors.append(repr(e));return 1
api=API(rd,wr,call);lib=C.CDLL(str(OUT/'empty_registry.so'))
lib.minor_registry_create.argtypes=[C.POINTER(API),U,C.POINTER(U)]
lib.apfs_device_prefix.argtypes=[C.POINTER(API),U,U,U,C.POINTER(U)]
lib.empty_minor_ioctl.argtypes=[C.POINTER(API),U,U,C.POINTER(U)]
lib.apfs_blocksize_error.argtypes=[C.POINTER(API),U,U,U,U,C.POINTER(U)]
reg=U();device=U();errno=U(0xdeadbeef);fallback=U(0xdeadbeef)
assert lib.minor_registry_create(C.byref(api),THREAD,C.byref(reg))==0,errors
assert lib.apfs_device_prefix(C.byref(api),THREAD,0x218000,0x2e0000,C.byref(device))==0,errors
assert lib.empty_minor_ioctl(C.byref(api),0x1000000,0x30fd8,C.byref(errno))==0 and errno.value==9,errors
assert lib.apfs_blocksize_error(C.byref(api),device.value,0x240000,0x30fc0,errno.value,C.byref(fallback))==1,errors
assert not errors and fallback.value==512 and blocked[-1]['pc']==hex(n[2].pc) and blocked[-1]['detail']=='0xa0900',(errors,blocked)
assert pb.image.overlay==n[0].image.overlay,'readable globals, log bytes, publication'
for address in pb.regions:
 if address in (0x280000,0x30000):continue
 assert pb.regions[address]==n[0].regions[address],('readable persistent region',hex(address))
assert pb.uninitialized==n[0].uninitialized
assert pb.regions[UPL]==n[0].regions[UPL]
dump('empty-registry-state',*n)
p=OUT/'empty-registry-state.json';saved=json.loads(p.read_text());saved['uninitialized']=sorted(n[0].uninitialized);p.write_text(json.dumps(saved,indent=2))
report=dict(checks=results,original_gpr_simd_memory_ordered_beats_definedness_and_arch_equal=True,readable_persistent_state_and_errno_fallback_equal=True,
 old_checks_reexecuted=False,minor_registry=hex(reg.value),registry_entries=0,driver_errno=errno.value,ioctl_output_untouched_on_error=True,
 apfs_fallback=512,geometry_published=False,kernel_services=calls,endpoint=hex(n[2].pc),missing=hex(n[2].detail),
 boundary='actual VFS context release/kfree_type needs slab metadata for context240000 at a0900; no new allocator resource supplied; APFS caller still waiting and UPL unchanged',
 explicit_inputs=['one clean16B minor registry element and matching finite typed-zone/cache/stats/site fields','replace staged partial device storage by one clean568B free element, actual IOMallocType/constructor prefix republish the device request fields','original chained fixups for untouched msgbuf/console pointers shadowed by inherited anonymous raw pages; no live media or minor mapping'],
 staged_entry_contract='constructor prefix phases, then restore the retained driver Frame and replay two read-only registry-address loads; device wrapper keeps the same handle204000',
 readable_calls_blocked=blocked)
(OUT/'checks.json').write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))
