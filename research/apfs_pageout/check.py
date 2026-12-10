"""Resume saved pageout and check new original-word APFS/producer paths only."""
import ast,ctypes as C,gzip,hashlib,json,pathlib,struct,sys,types
import unicorn as uc
from unicorn import arm64_const as A
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/'vm_upl_target'))
from inputs import *
from adapter import load_abi,run
U=C.c_uint64;D=P/'reconstruction/firmware-runtime/apfs-vnode-pagein-r77'
def bounded(*a,**kw):
 e=uc.Uc(*a,**kw);e.ctl_set_tcg_buffer_size(16*1024**2);return e
bu=types.SimpleNamespace(**vars(uc));bu.Uc=bounded
ns=dict(C=C,U=U,json=json,pathlib=pathlib,hashlib=hashlib,struct=struct,uc=bu,A=A,Cs=Cs,CS_ARCH_ARM64=CS_ARCH_ARM64,CS_MODE_ARM=CS_MODE_ARM)
for file,names in (('runtime.py',{'SoftwarePAC','StrictImage'}),('engine.py',{'Bus','Arch','Original'})):
 exec(compile(ast.Module(body=[n for n in ast.parse((D/file).read_text()).body if isinstance(n,ast.ClassDef) and n.name in names],type_ignores=[]),str(D/file),'exec'),ns)
ABI=load_abi(str(P));snapshot=json.loads(pathlib.Path('runs/vm-upl-pageout/pageout-state.json').read_text())
code={int(w[0],16):bytes.fromhex(w[1]) for f in json.loads((OUT/'source-receipt.json').read_text())['functions'] for w in f['words']}
VNODE,THREAD,UPL,FSNODE,VOLUME,MOUNT,GROUP,ARGS=0xb0000,0x60000,0x50000,0x100000,0x104000,0x108000,0x10a000,0x10b000
RETURN=0x90000

def put(b,a,v,n=8):b.write_backing(a,v.to_bytes(n,'little'))
def val(b,a,n=8):return int.from_bytes(b.read_backing(a,n),'little')
def regs(f):return dict(x=list(f.x),q=[bytes(q).hex() for q in f.q],sp=f.sp,pc=f.pc,nzcv=f.nzcv)
registration=json.loads(gzip.decompress((D/'checks/1796476372690973393/native.json.gz').read_bytes()))
# Actual R77 descriptor ordinal publications are needed by subsequent VNOPs too.
ordinal_overlay={int(k,16):v for k,v in registration['overlay'].items() if B+0xab31000<=int(k,16)<B+0xab39000}
def fixture():
 pac=ns['SoftwarePAC']({k:hashlib.sha256(('explicit lifetime test '+k).encode()).digest() for k in ('ia','ib','da','db')})
 pac.tokens={(k,m,t):p for k,m,t,p in snapshot['software_pac_tokens']}
 image=ns['StrictImage'](raw,0x8000,{},pac)
 apfs=ns['StrictImage'](raw,0x951720,{},pac)
 image.segments.extend(s for s in apfs.segments if s not in image.segments)
 image.overlay={int(a,16):v for a,v in snapshot['image_overlay'].items()};image.overlay.update(ordinal_overlay)
 bus=ns['Bus'](image);bus.code=code
 bus.regions={int(a,16):bytearray.fromhex(d) for a,d in snapshot['memory'].items()}
 arch=ns['Arch'](pac,dict(snapshot['architecture_registers']));f=ABI.Frame();r=snapshot['frame']
 for j,v in enumerate(r['x']):f.x[j]=v
 for j,v in enumerate(r['q']):f.q[j][:]=bytes.fromhex(v)
 f.sp=r['sp'];f.pc=r['pc'];f.nzcv=r['nzcv']
 return bus,arch,f

def dump(name,b,a,f):
 (OUT/(name+'.json')).write_text(json.dumps(dict(frame=regs(f),memory={hex(k):bytes(v).hex() for k,v in b.regions.items()},image_overlay={hex(k):v for k,v in b.image.overlay.items()},software_pac_tokens=[list(k)+[v] for k,v in a.pac.tokens.items()],architecture_registers=a.registers,accesses=b.log),indent=2))

def compare(label,n,o,end):
 nb,na,nf=n;ob,oa,of=o
 old=ns['Original'](ob,oa,of,code)
 stop=run(nb,na,nf,end,artifact_root=P,run_root=OUT)
 ost=old.run({int(nf.pc)},limit=100000)
 row=dict(label=label,pc=hex(nf.pc),native=stop,original=ost,last_access=nb.raw_access[-12:],events=nb.log[-12:])
 (OUT/(label+'-boundary.json')).write_text(json.dumps(row,indent=2))
 assert regs(nf)==regs(of),('regs',label,stop,ost,hex(of.pc))
 assert nb.regions==ob.regions,('memory',label)
 assert nb.image.overlay==ob.image.overlay,('overlay',label)
 assert [v for v in nb.log if v[0] in ('r','w')]==[v for v in ob.log if v[0] in ('r','w')],('beats',label)
 row['registers_simd_memory_overlay_ordered_beats_equal']=True
 return row

results=[]
n=fixture();o=fixture();results.append(compare('retained-no-fs-state',n,o,RETURN));dump('retained-boundary',*n)
# Independent staged construction over explicit raw storage and caller contexts.
# These are not claimed to originate from a live mounted volume/disk image.
def stage_fixture():
 b,a,f=fixture()
 for base,size in ((FSNODE,0x1a8),(VOLUME,0x22e8),(MOUNT,0xa00),(GROUP,0x100),(ARGS,0x100)):
  b.declare(base,bytes([0xa5])*size if base in (FSNODE,VOLUME) else bytes(size))
 # Genuine constructor globals need an existing group (counts tracked) and default attr.
 for off in (0xce8,0xcf0):put(b,B+0xae14000+off,GROUP)
 put(b,B+0xae14ce0,0);put(b,B+0xae14de0,0)
 a.registers['dczva_bytes']=64
 f.pc=B+0x7fc0c00;f.x[0]=VOLUME;f.x[1]=int.from_bytes(raw[0x7f6ad4c-0x7004000:0x7f6ad50-0x7004000],'little');f.sp=0x32000;f.x[30]=RETURN
 assert f.x[1]==0x22e8
 return b,a,f
n=stage_fixture();o=stage_fixture()
results.append(compare('volume-object-zero-production',n,o,RETURN))
assert n[0].regions[VOLUME]==bytes(0x22e8)
for b,a,f in (n,o):f.pc=B+0xa708e0c;f.x[0]=FSNODE
results.append(compare('fsnode-zero-lock-production',n,o,B+0xa708eec))
assert n[2].pc==B+0xa708eec
assert val(n[0],FSNODE+0x98)==1<<44 and val(n[0],FSNODE+0x190)==0
assert val(n[0],GROUP+0x14,4)==3
# Volume constructor's lock-only slice, skipped prefix is explicitly unresolved.
for b,a,f in (n,o):
 f.pc=B+0xa7cbcd0;f.x[19]=VOLUME;f.x[21]=B+0xae14000;f.x[23]=B+0xae14000
results.append(compare('volume-lock-production',n,o,B+0xa7cbd94))
# Actual mount fsprivate setter performs lock/CAS and writes mount+8f8.
for b,a,f in (n,o):
 put(b,MOUNT+0x18,0x22000000,4)
 f.pc=B+0x81cff58;f.x[0]=MOUNT;f.x[1]=VOLUME;f.x[30]=RETURN
results.append(compare('mount-fsprivate-production',n,o,RETURN))
assert val(n[0],MOUNT+0x8f8)==VOLUME
# vnode_create's real argument consumption slice produces vector/type/fsnode.
for b,a,f in (n,o):
 put(b,ARGS+8,1,4);put(b,ARGS+0x20,FSNODE);put(b,ARGS+0x28,B+0x80400)
 f.pc=B+0x81a3f7c;f.x[21]=VNODE;put(b,f.sp+0x60,ARGS)
results.append(compare('vnode-private-production',n,o,B+0x81a3fa0))
assert val(n[0],VNODE+0xe0)==FSNODE
# Explicit existing vnode->mount link and disk-derived metadata are additional
# inputs. Keep this scenario labelled staged; no actual mount/bootstrap claim.
for b,a,f in (n,o):
 mod=((VNODE+0xd8)&0xffffffffffff)|(0xd6ef<<48)
 put(b,VNODE+0xd8,a.pac.sign(MOUNT,mod,'da'))
 # Existing decoded inode xfield: type8 data-stream, 40B, size0x100000.
 b.declare(0x10c000,bytes.fromhex('08002800'))
 b.declare(0x10d000,(0x100000).to_bytes(8,'little')+bytes(32))
 put(b,FSNODE+0x148,1,2);put(b,FSNODE+0x150,0x10c000);put(b,FSNODE+0x158,0x10d000)
 # vnode reverse link is an explicit existing association.
 put(b,FSNODE+0x20,VNODE)
 # Retain pageout call Frame exactly; produced state and PAC registry persist.
 r=snapshot['frame']
 for j,v in enumerate(r['x']):f.x[j]=v
 for j,v in enumerate(r['q']):f.q[j][:]=bytes.fromhex(v)
 f.sp=r['sp'];f.pc=r['pc'];f.nzcv=r['nzcv']
dump('staged-input',*n)
results.append(compare('staged-apfs-to-io',n,o,RETURN));dump('staged-state',*n)
report=dict(checks=results,coverage='complete APFS operation + producer slices + XNU cluster_pageout callers',staged_profile=True,additional_inputs=['raw allocated fsnode/volume/mount storage','existing lock group/default attr','vnode->mount association','decoded type8 inode data-stream size0x100000 and reverse vnode link'],continuous_boundary=results[0]['pc'],staged_boundary=results[-1]['pc'])
(OUT/'checks.json').write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))



# Independent readable control flow against the exact original-word prefix.
initial=json.loads((OUT/'staged-input.json').read_text())
def prefix_fixture():
 b,a,f=fixture();b.regions={int(k,16):bytearray.fromhex(v) for k,v in initial['memory'].items()}
 b.image.overlay={int(k,16):v for k,v in initial['image_overlay'].items()}
 a.pac.tokens={(k,m,t):p for k,m,t,p in initial['software_pac_tokens']}
 a.registers=dict(initial['architecture_registers'])
 r=initial['frame']
 for j,v in enumerate(r['x']):f.x[j]=v
 for j,v in enumerate(r['q']):f.q[j][:]=bytes.fromhex(v)
 f.sp=r['sp'];f.pc=r['pc'];f.nzcv=r['nzcv']
 return b,a,f
pb,pa,pf=prefix_fixture();tb,ta,tf=prefix_fixture()
ReadFn=C.CFUNCTYPE(C.c_int,U,C.c_uint,C.POINTER(U))
CallFn=C.CFUNCTYPE(C.c_int,U,C.POINTER(U),C.c_uint,C.POINTER(U))
class API(C.Structure):_fields_=[('read',ReadFn),('call',CallFn)]
pb.declare(0x120000,bytes(0x100));pb.declare(0x130000,bytes(0x10000))
model_errors=[];model_dispatch=[];model_calls=[]
@ReadFn
def mread(address,width,result):
 try:result[0]=val(pb,address,width);return 0
 except Exception as exc:model_errors.append(repr(exc));return 1
@CallFn
def mcall(pc,args,count,result):
 try:
  values=[args[j] for j in range(count)];model_calls.append(hex(pc))
  if pc==B+0x818ddc8:model_dispatch.append(values);return 1
  helper=ABI.Frame();helper.pc=pc;helper.sp=0x13f000;helper.x[30]=RETURN
  for j,v in enumerate(values):helper.x[j]=v
  stop=run(pb,pa,helper,RETURN,artifact_root=P,run_root=OUT)
  assert helper.pc==RETURN,stop
  result[0]=helper.x[0];return 0
 except Exception as exc:model_errors.append(repr(exc));return 1
prefix=C.CDLL(str(OUT/'prefix.so'));prefix.apfs_upl_prefix.argtypes=[C.POINTER(API),U,U,C.POINTER(U)]
mr=U(0xdeadbeef);api=API(mread,mcall)
assert prefix.apfs_upl_prefix(C.byref(api),pf.x[0],0x120000,C.byref(mr))==1
assert not model_errors,model_errors
assert mr.value==0xdeadbeef
stop=run(tb,ta,tf,B+0x818ddc8,artifact_root=P,run_root=OUT)
assert tf.pc==B+0x818ddc8,stop
assert model_dispatch==[list(tf.x[:7])],(model_dispatch,list(tf.x[:7]))
for address in (VNODE,FSNODE,VOLUME,MOUNT,GROUP,THREAD,UPL):
 assert pb.regions[address]==tb.regions[address],('readable persistent state',hex(address))
readable=dict(compiled=True,persistent_state_equal=True,cluster_arguments_equal=True,
 arguments=[hex(v) for v in model_dispatch[0]],services=model_calls,return_sentinel_untouched=True)
(OUT/'readable-checks.json').write_text(json.dumps(readable,indent=2));print(json.dumps(readable,indent=2))
