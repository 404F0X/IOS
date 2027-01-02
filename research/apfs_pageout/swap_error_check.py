"""Recover a saved caller PAC by replaying its actual BL/PACIBSP producer."""
import ast,pathlib
setup=pathlib.Path(__file__).with_name('context_free_check.py');nodes=[]
for node in ast.parse(setup.read_text()).body:
 if isinstance(node,ast.If) and isinstance(node.test,ast.Compare):break
 nodes.append(node)
exec(compile(ast.Module(body=nodes,type_ignores=[]),str(setup)+':engine-only','exec'))
checkpoint=json.loads(pathlib.Path('runs/apfs-context-free/context-free-pageout-state.json').read_text())

def restore_frame(f,r):
 for j,v in enumerate(r['x']):f.x[j]=v
 for j,v in enumerate(r['q']):f.q[j][:]=bytes.fromhex(v)
 f.sp=r['sp'];f.pc=r['pc'];f.nzcv=r['nzcv'];f.error=f.detail=0

def resume_swap():
 b,a,f=fixture()
 b.regions={int(k,16):bytearray.fromhex(v) for k,v in checkpoint['memory'].items()}
 storage=ns['StrictImage'](raw,0x6fa010,{},a.pac);b.image.segments.extend(s for s in storage.segments if s not in b.image.segments)
 b.image.fixups=fixups;b.image.fixup_bytes={a+j:a for a in fixups for j in range(8)}
 b.image.overlay={int(k,16):v for k,v in checkpoint['image_overlay'].items()}
 b.uninitialized=set(checkpoint['uninitialized'])
 a.pac.tokens={(k,m,t):p for k,m,t,p in checkpoint['software_pac_tokens']};a.registers=dict(checkpoint['architecture_registers'])
 restore_frame(f,checkpoint['frame'])
 assert f.pc==B+0x8500cc4 and f.sp==0x33f90 and f.x[0]==34
 # An inherited anonymous raw page shadows this untouched image pointer.
 # Normalize its original chained rebase through the existing image loader.
 field=B+0x79d3a60;assert val(b,field)==fixups[field]['raw']
 b.write_backing(field,b.image.read(field,8))
 return b,a,f

def prepare_pac_producer(state):
 b,a,f=state
 archive=json.loads(pathlib.Path('runs/vm-upl-acquisition/continuous-acquisition.json').read_text())
 saved=[v for v in archive['accesses'] if v[0]=='w' and v[1]==B+0x8500be4 and v[2]==f.sp-8]
 assert len(saved)==1 and int.from_bytes(bytes.fromhex(saved[0][3]),'little')==f.x[30]
 # BL@80b7738 supplies its architectural PC+4 to the real PACIBSP entry.
 # The old STP at8500be4 archived this exact signed return value.
 assert code[B+0x80b7738]==bytes.fromhex('26251194')
 assert code[B+0x8500bd0]==bytes.fromhex('7f2303d5')
 f.pc=B+0x80b7738
 return saved[0]

if __name__=='__main__':
 n=resume_swap();o=resume_swap();results=[]
 archived=prepare_pac_producer(n);prepare_pac_producer(o)
 results.append(compare('recover-archived-return-pac-producer',n,o,B+0x8500bd4))
 assert n[1].registers==o[1].registers and n[0].uninitialized==o[0].uninitialized
 for b,a,f in (n,o):
  assert f.x[30]==checkpoint['frame']['x'][30]
  assert a.pac.auth(f.x[30],f.sp,'ib')==B+0x80b773c
  restore_frame(f,checkpoint['frame'])
 panic=B+0x873166c
 results.append(compare('swapfile-error-frees-slot-to-waitq-boundary',n,o,panic))
 assert n[2].pc==panic and n[1].registers==o[1].registers and n[0].uninitialized==o[0].uninitialized
 assert val(n[0],0xb2000,1)==2 and val(n[0],0xb3010)==0
 assert val(n[0],0xb1048,4)==0 and val(n[0],0xb1038,4)==1 and val(n[0],B+0xab5b2cc,4)==1
 assert val(n[0],VNODE+0x64,4)==2
 assert n[2].x[0]==B+0xac165f0 and val(n[0],n[2].x[0]+5,1)==0
 pb,pa,pf=resume_swap();errors=[];calls=[];blocked=[]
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
   calls.append(dict(pc=hex(pc),args=[hex(v) for v in args[:count]]))
   end=panic if pc==B+0x8047c54 else RETURN
   st=run(pb,pa,f,end,artifact_root=P,run_root=OUT)
   if f.pc!=RETURN:blocked.append(dict(pc=hex(f.pc),detail=hex(f.detail),stop=st));return 1
   out[0]=f.x[0];return 0
  except Exception as e:errors.append(repr(e));return 1
 api=API(rd,wr,call);lib=C.CDLL(str(OUT/'swap_error.so'))
 lib.archived_call_identity.argtypes=[C.c_uint32,U,U,C.POINTER(U)]
 retpc=U();assert lib.archived_call_identity(int.from_bytes(code[B+0x80b7738],'little'),B+0x80b7738,B+0x8500bd0,C.byref(retpc))==0
 assert retpc.value==B+0x80b773c
 lib.swap_error_finish.argtypes=[C.POINTER(API),U,U,U,U,U,C.POINTER(U)]
 result=U(0xdeadbeef)
 assert lib.swap_error_finish(C.byref(api),0xb1000,0x55020,34,1,THREAD,C.byref(result))==1,errors
 assert result.value==0xdeadbeef and not errors and blocked[-1]['pc']==hex(panic),(errors,blocked)
 for address in pb.regions:
  if address in (0x280000,0x30000):continue
  assert pb.regions[address]==n[0].regions[address],('readable persistent region',hex(address))
 assert pb.image.overlay==n[0].image.overlay and pb.uninitialized==n[0].uninitialized
 dump('swap-error-state',*n)
 path=OUT/'swap-error-state.json';saved=json.loads(path.read_text());saved['uninitialized']=sorted(n[0].uninitialized);path.write_text(json.dumps(saved,indent=2))
 report=dict(checks=results,old_checks_reexecuted=False,original_registers_simd_memory_ordered_beats_definedness_arch_equal=True,
  independent_readable_persistent_state_and_boundary_equal=True,
  recovered_pac=dict(archived_write=archived,caller_bl=hex(B+0x80b7738),producer=hex(B+0x8500bd0),modifier=hex(checkpoint['frame']['sp']),token=hex(checkpoint['frame']['x'][30]),return_pc=hex(retpc.value)),
  produced=dict(vnode_iocount=val(n[0],VNODE+0x64,4),swapfile_io_count=val(n[0],0xb1048,4),swap_bitmap=val(n[0],0xb2000,1),swap_cseg_slot2=val(n[0],0xb3010),swapfile_used=val(n[0],0xb1038,4),global_swap_used=val(n[0],B+0xab5b2cc,4),swap_data_lock=hex(val(n[0],B+0xab9a2d0))),
  entry=hex(B+0x8500cc4),endpoint=hex(panic),wakeup_event=hex(B+0xab5b274),waitq=hex(n[2].x[0]),waitq_valid_byte=val(n[0],n[2].x[0]+5,1),
  explicit_inputs=['restore the accepted error checkpoint; replay only the actual80b7738 BL and8500bd0 PACIBSP with the retained SP; compare the signed result to the original8500be4 STP archive','normalize untouched waitq-table pointer79d3a60 through its original chained fixup hidden by an inherited anonymous raw page'],
  boundary='8082c24 reads static waitqac165f0+5=0; target8082d14 branches to invalid-waitq panic873166c; actual global waitq initialization remains absent; free_now and put_failures increments and upper completion are pending',
  readable_calls=calls,readable_blocked=blocked)
 (OUT/'checks.json').write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))
