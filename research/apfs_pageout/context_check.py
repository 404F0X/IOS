"""One new continuation from retained allocator failure to actual IOCTL ABI."""
import ast,pathlib
setup=pathlib.Path(__file__).with_name('check.py');nodes=[]
for node in ast.parse(setup.read_text()).body:
 if isinstance(node,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='results' for t in node.targets):break
 nodes.append(node)
exec(compile(ast.Module(body=nodes,type_ignores=[]),str(setup)+':definitions-only','exec'))
checkpoint=json.loads(pathlib.Path('runs/apfs-container/continued-container-state.json').read_text())
CTX_FREE,CACHE,STATS,SLOTS=0x240000,0x244000,0x248000,0x24c000
SITE=B+0x7ad98e0;ZONE=B+0xab60f40+103*0xc0
DEVVNODE,DEVICE=0x21c000,0x204000

def resume_context():
 b,a,f=fixture();r=checkpoint['frame']
 b.regions={int(k,16):bytearray.fromhex(v) for k,v in checkpoint['memory'].items()}
 b.image.overlay={int(k,16):v for k,v in checkpoint['image_overlay'].items()}
 b.uninitialized=set(checkpoint['uninitialized'])
 a.pac.tokens={(k,m,t):p for k,m,t,p in checkpoint['software_pac_tokens']}
 a.registers=dict(checkpoint['architecture_registers'])
 for j,v in enumerate(r['x']):f.x[j]=v
 for j,v in enumerate(r['q']):f.q[j][:]=bytes.fromhex(v)
 f.sp=r['sp'];f.pc=r['pc'];f.nzcv=r['nzcv']
 assert f.pc==B+0x8027628 and f.x[0]==SITE
 # Explicit finite clean16B allocator pool, with CPU0 cache/stat projections.
 # No allocated context contents or IOCTL result are supplied.
 for base,size in ((CTX_FREE,16),(CACHE,0x40),(STATS,0x20),(SLOTS,8)):b.declare(base,bytes(size))
 put(b,SITE,ZONE);put(b,SITE+8,STATS)
 put(b,ZONE+0x34,16,2);put(b,ZONE+0x40,CACHE);put(b,ZONE+8,STATS)
 put(b,CACHE+4,1,2);put(b,CACHE+8,SLOTS);put(b,SLOTS,CTX_FREE);put(b,STATS+0x1c,1,4)
 assert val(b,val(b,THREAD+0x1a0),2)==0
 # The stopped request already loaded null site fields into registers.
 # Replay only side-effect-free metadata/CPU reads at760c..7624, allowing
 # target code to compute its new stats pointer rather than patching registers.
 f.pc=B+0x802760c
 return b,a,f

n=resume_context();o=resume_context();initial_preempt=val(n[0],THREAD+0x1a8,4)
row=compare('context-cache-hit-to-ioctl',n,o,RETURN)
assert n[0].uninitialized==o[0].uninitialized
assert n[2].pc==B+0x81d31cc and n[2].detail==DEVVNODE+0xd0,row
assert val(n[0],CACHE+4,2)==0 and val(n[0],SLOTS)==0 and val(n[0],STATS)==16
assert n[0].read_backing(CTX_FREE,16)==n[0].read_backing(0xd0040,16)
assert val(n[0],THREAD+0x1a8,4)==initial_preempt
assert DEVICE+0x4f4 in n[0].uninitialized
argument_record=int(n[2].sp)
record=n[0].read_backing(argument_record,48)
fields=struct.unpack('<QQQQIIQ',record)
assert fields==(B+0xab313e8,DEVVNODE,0x40046418,0x30fd8,0,0,CTX_FREE),[hex(v) for v in fields]
# Compiled readable implementation on its own initial bus.
pb,pa,pf=resume_context();errors=[]
Read=C.CFUNCTYPE(C.c_int,U,C.c_uint,C.POINTER(U))
Write=C.CFUNCTYPE(C.c_int,U,C.c_uint,U)
class API(C.Structure):_fields_=[('read',Read),('write',Write)]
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
lib=C.CDLL(str(OUT/'context.so'));lib.context_ioctl_prefix.argtypes=[C.POINTER(API)]+[U]*7+[C.POINTER(U),C.POINTER(U)]
api=API(rd,wr);context=U(0);ret=U(0xdeadbeef)
assert lib.context_ioctl_prefix(C.byref(api),SITE,THREAD,DEVVNODE,0x40046418,0x30fd8,argument_record,B+0xab313e8,C.byref(context),C.byref(ret))==1,errors
assert not errors and context.value==CTX_FREE and ret.value==0xdeadbeef
assert pb.read_backing(argument_record,48)==record
for address in (CTX_FREE,CACHE,STATS,SLOTS,THREAD,UPL,DEVICE,DEVVNODE):
 assert pb.regions[address]==n[0].regions[address],('readable persistent state',hex(address))
dump('context-ioctl-state',*n)
path=OUT/'context-ioctl-state.json';saved=json.loads(path.read_text());saved['uninitialized']=sorted(n[0].uninitialized);path.write_text(json.dumps(saved,indent=2))
report=dict(check=row,original_word_state_order_and_undefined_bytes_equal=True,readable_c_state_and_ioctl_record_equal=True,
 entry='8027628 retained failure; side-effect-free metadata reads replayed from802760c',
 endpoint=hex(n[2].pc),missing=hex(n[2].detail),
 produced=dict(context=hex(CTX_FREE),context_bytes=n[0].read_backing(CTX_FREE,16).hex(),pool_remaining=0,allocated_bytes=16,ioctl_record=record.hex(),ioctl_fields=[hex(v) for v in fields]),
 explicit_inputs='one clean16B free element; CPU0 zone103/cache/stats/site binding; no device-vnode bytes or ioctl result',
 boundary='actual VNOP_IOCTL operation-vector read: backing device identity/operation table missing; blocksize and blockmap remain waiting',previous_checks_reexecuted=False)
(OUT/'checks.json').write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))
