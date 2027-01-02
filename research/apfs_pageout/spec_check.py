"""One new path: real built-in opvector -> bdevvp -> retained IOCTL."""
import ast,pathlib
setup=pathlib.Path(__file__).with_name('check.py');nodes=[]
for node in ast.parse(setup.read_text()).body:
 if isinstance(node,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='results' for t in node.targets):break
 nodes.append(node)
exec(compile(ast.Module(body=nodes,type_ignores=[]),str(setup)+':definitions-only','exec'))
# Unicorn lacks STLURB (FEAT_LRCPC2). Keep the original word and execute
# its exact single-byte release store through the same ordered strict Bus.
class OriginalRCPC2(ns['Original']):
 def hook(self,u,pc,size,ctx):
  super().hook(u,pc,size,ctx)
  if pc not in self.boundaries and pc==B+0x802f590:
   assert self.code[pc]==bytes.fromhex('08200019')
   address=self.readreg('x0')+2
   try:
    data=bytes([self.readreg('w8')&255]);self.bus.write(address,data);u.mem_write(address,data);self.writereg('pc',pc+4)
   except KeyError as e:self.rollback=True;self.fault_address=address;self.fail(('strict',e.args),1,address)
ns['Original']=OriginalRCPC2
checkpoint=json.loads(pathlib.Path('runs/apfs-context/context-ioctl-state.json').read_text())
p=D.parent/'sep-ap-request-r58/fixups.py';scope=dict(struct=struct,source=types.SimpleNamespace(data=raw,read=lambda a,n:raw[a-B-0x7004000:a-B-0x7004000+n]))
exec(compile(ast.Module(body=[n for n in ast.parse(p.read_text()).body if isinstance(n,ast.FunctionDef) and n.name=='members'],type_ignores=[]),str(p),'exec'),scope)
fixups=scope['members']()
DEVVNODE=0x21c000;OUTCELL=0x270000;DEV=0x01000000

def resume():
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
 b.declare(0x280000,bytes(0x10000));b.declare(OUTCELL,bytes(8))
 # Finite clean allocation resources. Vector and vnode fields start as zero;
 # all operation entries/type/dev/specinfo are guest-produced.
 def pool(zid,size,elements,cache,stats,slots,site=None):
  zone=B+0xab60f40+zid*0xc0
  for base,length in ((cache,0x40),(stats,0x20),(slots,8*len(elements))):b.declare(base,bytes(length))
  for off,v,n in ((0,zone,8),(8,stats,8),(0x34,size,2),(0x40,cache,8)):put(b,zone+off,v,n)
  put(b,cache+4,len(elements),2);put(b,cache+8,slots);put(b,stats+0x1c,1,4)
  for j,element in enumerate(elements):
   (b.write_backing(element,bytes(size)) if element in b.regions else b.declare(element,bytes(size)));b.uninitialized.difference_update(range(element,element+size));put(b,slots+j*8,element)
  if site is not None:put(b,B+site,zone);put(b,B+site+8,stats)
 # Built-in vector allocator is zalloc_permanent, not a zone cache.
 b.declare(0x260000,bytes(0x4000));b.declare(0x274000,bytes(0x20));b.declare(val(b,B+0x79d3b18)+0x98*16,bytes(16))
 put(b,B+0xab61008,0x274000);put(b,B+0xab61080,0,4)
 put(b,B+0xab6109c,0x98,4);put(b,B+0xab610a8,0x4000,4)
 # Preserve the existing slab metadata base used by proc validation.
 # The existing successful R77 ordinal initializer also published numops63.
 for j in range(4):b.image.overlay[B+0xab86b50+j]=registration['overlay'][hex(B+0xab86b50+j)]
 pool(180,256,[DEVVNODE],0x278000,0x279000,0x27a000)
 put(b,B+0x7a67140,B+0xab60f40+180*0xc0)
 pool(184,0x50,[0x27c000],0x27d000,0x27e000,0x27f000,0x7ad8c20)
 # Existing current-process identity and ordinary p_lflag projection.
 b.declare(0x2a045a,bytes(1));put(b,0xd0040+0x18,0x2a0000)
 # Explicit finite vnode capacity and ordinary configured pool policy.
 for off,v,n in ((0xaba0e84,100,4),(0xab86a20,100,4),(0xab86a24,200,4),(0xabed448,1,4),(0xab86a04,100,4),(0xab86a18,1,4),(0xab86a1c,2,4),(0xab9a3f0,1,8),(0xab86a28,1,8),(0xab41c3c,1,4)):
  put(b,B+off,v,n)
 for h in (0xab86a38,0xab86a48,0xab86a58,0xab86a68):put(b,B+h,0);put(b,B+h+8,B+h)
 f.pc=B+0x8198188;f.sp=0x28ff00;f.x[30]=RETURN
 return b,a,f

def install_retained_frame(f):
 r=checkpoint['frame']
 for j,v in enumerate(r['x']):f.x[j]=v
 for j,v in enumerate(r['q']):f.q[j][:]=bytes.fromhex(v)
 f.sp=r['sp'];f.pc=r['pc'];f.nzcv=r['nzcv']

n=resume();o=resume();results=[]
def phase(label,end):
 row=compare(label,n,o,end)
 assert n[0].uninitialized==o[0].uninitialized
 results.append(row)
phase('builtin-vector-producers',RETURN)
for b,a,f in (n,o):f.pc=B+0x81a2d44;f.sp=0x28ff00;f.x[0]=DEV;f.x[1]=OUTCELL;f.x[30]=RETURN
phase('bdevvp-vnode-create-and-ref',B+0x81a2e58)
assert val(n[0],0x28fea8)==DEVVNODE
assert val(n[0],DEVVNODE+0xd0)==val(n[0],B+0xab8d1d0)==0x2603f0
assert val(n[0],DEVVNODE+0x70,2)==3 and val(n[0],DEVVNODE+0x72,2)==0
assert val(n[0],DEVVNODE+0x54,4)&0x20
for b,a,f in (n,o):f.pc=B+0x857c328;f.sp=0x28ff00;f.x[0]=1;f.x[1]=B+0xadf5e10;f.x[30]=RETURN
phase('iomedia-bdevsw-real-publication',RETURN)
assert n[2].x[0]==1
for b,a,f in (n,o):install_retained_frame(f)
phase('retained-ioctl-to-iomedia-registry',RETURN)
assert n[2].pc==B+0xa15f384 and n[2].detail==8
assert list(n[2].x[:5])==[DEV,0x40046418,0x30fd8,0,0x2a0000]
assert 0x2044f4 in n[0].uninitialized
# Independent readable flow reuses only real kernel allocator/vnode services.
pb,pa,pf=resume();errors=[];calls=[]
Read=C.CFUNCTYPE(C.c_int,U,C.c_uint,C.POINTER(U));Write=C.CFUNCTYPE(C.c_int,U,C.c_uint,U)
Call=C.CFUNCTYPE(C.c_int,U,C.POINTER(U),C.c_uint,C.POINTER(U));Auth=C.CFUNCTYPE(C.c_int,U,U,C.POINTER(U))
class API(C.Structure):_fields_=[('read',Read),('write',Write),('call',Call),('auth',Auth)]
@Read
def rd(address,width,out):
 try:
  if any(v in pb.uninitialized for v in range(address,address+width)):return 1
  out[0]=val(pb,address,width);return 0
 except KeyError:return 1
 except Exception as e:errors.append(repr(e));return 1
@Write
def wr(address,width,value):
 try:pb.write_backing(address,int(value).to_bytes(width,'little'));pb.uninitialized.difference_update(range(address,address+width));return 0
 except Exception as e:errors.append(repr(e));return 1
@Auth
def auth(token,modifier,out):
 try:out[0]=pa.pac.auth(token,modifier,'ia' if modifier==0x495f else 'da');return 0
 except Exception as e:errors.append(repr(e));return 1
@Call
def call(pc,args,count,out):
 try:
  f=ABI.Frame();f.pc=pc;f.sp=0x28f000;f.x[30]=RETURN
  for j in range(count):f.x[j]=args[j]
  calls.append(hex(pc));st=run(pb,pa,f,RETURN,artifact_root=P,run_root=OUT)
  assert f.pc==RETURN,st
  out[0]=f.x[0];return 0
 except Exception as e:errors.append(repr(e));return 1
api=API(rd,wr,call,auth);lib=C.CDLL(str(OUT/'spec.so'))
lib.spec_vectors.argtypes=[C.POINTER(API)]
lib.bdevvp_construct.argtypes=[C.POINTER(API)]+[U]*4
lib.register_block_driver.argtypes=[C.POINTER(API),U]
lib.spec_block_ioctl.argtypes=[C.POINTER(API),U,C.POINTER(U),C.POINTER(U),C.POINTER(U)]
assert lib.spec_vectors(C.byref(api))==0,errors
assert lib.bdevvp_construct(C.byref(api),DEV,THREAD,0x28fe50,0x28fea8)==0,errors
assert lib.register_block_driver(C.byref(api),1)==0,errors
callback=U();values=(U*5)();missing=U()
assert lib.spec_block_ioctl(C.byref(api),0x30f60,C.byref(callback),values,C.byref(missing))==1,errors
assert not errors and callback.value==B+0xa15f35c and list(values)==list(n[2].x[:5]) and missing.value==8
assert pb.image.overlay==n[0].image.overlay,'readable image/global/vector publication'
# All persistent anonymous fields match; only scratch/kernel stacks differ.
for address in pb.regions:
 if address in (0x280000,0x30000):continue
 assert pb.regions[address]==n[0].regions[address],('readable persistent region',hex(address))
assert pb.uninitialized==n[0].uninitialized
# Driver identity came from a target static table copied by bdevsw_add.
assert pa.pac.auth(val(pb,B+0xab3bbc8),0x495f,'ia')==callback.value
dump('spec-device-state',*n)
p=OUT/'spec-device-state.json';saved=json.loads(p.read_text());saved['uninitialized']=sorted(n[0].uninitialized);p.write_text(json.dumps(saved,indent=2))
report=dict(checks=results,old_checks_reexecuted=False,original_register_simd_memory_ordered_beats_and_definedness_equal=True,
 readable_c_persistent_state_and_driver_arguments_equal=True,readable_kernel_services=calls,
 produced=dict(spec_vector='0x2603f0',vnode=hex(DEVVNODE),vnode_type=3,vnode_flag=hex(val(n[0],DEVVNODE+0x54,4)),vnode_refcount=val(n[0],DEVVNODE+0x60,4),specinfo='0x27c000',dev_t=hex(DEV),driver=hex(callback.value)),
 explicit_inputs=['finite clean16KiB permanent arena; one clean vnode256B; one clean specinfo80B; cache/stats/site bindings','existing proc identity2a0000 with ordinary flag byte+45a=0; bounded configured vnode capacity/empty queues','explicit registration request major1 plus target IOStorageFamily block tableadf5e10; dev_t major1 minor0 request; actual disk identity unknown'],
 constructor_boundary='bdevvp81a2e58 after full vnode_create, VBDEVVP/VT_NON, vnode_ref; fsync/invalidate/open tail pending',
 endpoint=hex(n[2].pc),missing=hex(missing.value),boundary='actual IOMediaBSDClient block ioctl first minor registry dereference; globaladf6068 is zero, live IOMedia/device registry required; no blocksize result')
(OUT/'checks.json').write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))
