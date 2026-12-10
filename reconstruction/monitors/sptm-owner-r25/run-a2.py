import sys,pathlib,hashlib,json,ctypes as C,subprocess,contextlib,io
sys.dont_write_bytecode=True
D=pathlib.Path(__file__).resolve().parent;sys.path.insert(0,str(D.parent/'sptm-dispatch-r18'))
with contextlib.redirect_stdout(io.StringIO()):import loader
import capstone
from unicorn import *
from unicorn.arm64_const import *
B=0xfffffff027000000;N=0xd0000
H=lambda p:hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()
def put(b,o,v,n=8):b[o:o+n]=v.to_bytes(n,'little')
class Event(C.Structure):_fields_=[('pc',C.c_uint64),('opcode',C.c_uint64),('operand',C.c_uint64)]
def main():
 subprocess.run(['clang','-shared','-fPIC','-O2',str(D/'owner-a2.c'),'-o',str(D/'owner-a2.so')],check=True)
 files=[D/'owner-a2.c',D/'owner-a2.so',D/'linux-sysreg-a2.h',D/'qemu-helper-a2.c',pathlib.Path(__file__),pathlib.Path(loader.__file__),pathlib.Path(sys.modules['probe'].__file__),D.parents[2]/'firmware/sptm.t8132.release.im4p.payload']
 inputs={str(p):H(p) for p in files}
 for mod in list(sys.modules.values()):
  p=getattr(mod,'__file__',None)
  if p and pathlib.Path(p).is_file() and ('unicorn' in p or p.endswith('.so')):inputs[p]=H(p)
 lib=C.CDLL(str(D/'owner-a2.so'));lib.owner_prefix.argtypes=[C.c_void_p,C.POINTER(C.c_uint64),C.POINTER(C.c_uint64)];lib.owner_prefix.restype=C.c_uint64
 lib.owner_cpu_context.argtypes=[C.c_void_p,C.POINTER(C.c_uint64),C.c_uint64];lib.owner_cpu_context.restype=C.c_uint64
 lib.owner_empty_callbacks.argtypes=[C.c_void_p,C.POINTER(C.c_uint64),C.c_uint64];lib.owner_empty_callbacks.restype=C.c_uint64
 lib.owner_metadata.argtypes=[C.c_void_p,C.c_uint64,C.c_uint64,C.c_uint64];lib.owner_metadata.restype=C.c_uint64
 lib.owner_complete.argtypes=[C.c_void_p,C.c_uint64,C.c_uint64,C.c_uint64,C.c_uint64,C.POINTER(Event)];lib.owner_complete.restype=C.c_uint64
 cases=[];fixtures=[]
 for pa,kind in [(0x200000,0x1f),(0x204000,0x1f),(0x208000,0x1f)]:
  b=bytearray(N)
  for s in loader.segs:b[s[1]-B:s[1]-B+s[4]]=loader.b[s[3]:s[3]+s[4]]
  # Only data pointers are materialized, executable bytes remain original.
  for va,row in loader.chains().items():put(b,va-B,int(row['target'],16))
  put(b,0xa53f8,0x100);put(b,0xa5a58,1,4);put(b,0xa5a60,0x200000);put(b,0xa5a68,B+0xa8000);put(b,0xa5a70,6,4);put(b,0x5bb30,0x214000);put(b,0x5c758,B+0xb9000);put(b,0xb9038,3,1);put(b,0xb9000,B+0xb9100);put(b,0xb9100+3*0x38+0x10,0);put(b,0xb9100+3*0x38+0x18,0);put(b,0xb0052,0x11,1);put(b,0xb9048,0x4000);put(b,0xb9050,14);put(b,0xbc000,0x200603);put(b,0xb8410,2,1);put(b,0x5bb40,0x200000);put(b,0x5bb48,0x218000);put(b,0x594e0,B+0xb0000)
  for i in range(6):put(b,0xb0000+i*16+2,kind,1)
  put(b,0xb0052,0x11,1);put(b,0xbc000,0x200603|(((pa-0x200000)//0x4000)<<53))
  x=[0]*31;x[:4]=[pa,kind,0x30,0];x[30]=B+0xc0000
  fixtures.append((b,x))
 for i,(b,x) in enumerate(fixtures):(D/f'a2-before-{i}.bin').write_bytes(b);inputs[str(D/f'a2-before-{i}.bin')]=H(D/f'a2-before-{i}.bin')
 (D/'binding-a2.json').write_text(json.dumps(inputs,indent=2))
 for i,(b,x) in enumerate(fixtures):
  u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);u.ctl_set_cpu_model(UC_CPU_ARM64_MAX);u.mem_map(B,N);u.mem_write(B,bytes(b));ids=[UC_ARM64_REG_X0+j for j in range(29)]+[UC_ARM64_REG_X29,UC_ARM64_REG_X30]
  for reg,v in zip(ids,x):u.reg_write(reg,v)
  u.reg_write(UC_ARM64_REG_SP,B+0xc8000);trace=[]
  def hook(u,p,z,d):
   trace.append(hex(p-B))
   if p==B+0x8f840:u.emu_stop()
  u.hook_add(UC_HOOK_CODE,hook);u.emu_start(B+0x8f7a8,B+N,count=500)
  arr=C.create_string_buffer(bytes(b));rr=(C.c_uint64*31)(*x);sp=C.c_uint64(B+0xc8000);pc=lib.owner_prefix(arr,rr,C.byref(sp))
  actual=bytes(u.mem_read(B,N));native=arr.raw[:N];diff=[hex(j) for j,(a,c) in enumerate(zip(actual,native)) if a!=c]
  rd=[(j,hex(u.reg_read(reg)),hex(rr[j])) for j,reg in enumerate(ids) if u.reg_read(reg)!=rr[j]]
  assert not diff and not rd,(diff[:10],rd)
  assert pc==u.reg_read(UC_ARM64_REG_PC) and sp.value==u.reg_read(UC_ARM64_REG_SP)
  # Typed CPU context resumes after the actual custom MRS, without pretending to execute it.
  cpu=B+0xb8000;u.reg_write(UC_ARM64_REG_X10,cpu);u.emu_start(B+0x8f844,B+0x8f88c,count=100)
  nextpc=lib.owner_cpu_context(arr,rr,cpu)
  assert nextpc==u.reg_read(UC_ARM64_REG_PC)
  assert [u.reg_read(reg) for reg in ids]==list(rr)
  assert bytes(u.mem_read(B,N))==arr.raw[:N]
  # Validate each real callback destination is its exact known BTI/RET body.
  for call,ret,modifier in [(0x8f88c,0x8f890,0xd507),(0x8f9c0,0x8f9c4,0xe833)]:
   if call==0x8f9c0:u.emu_start(B+0x8f890,B+call,count=200)
   target=u.reg_read(UC_ARM64_REG_X8);assert target in [B+0x8c07c,B+0x8c084]
   assert u.reg_read(UC_ARM64_REG_X17)==modifier
   assert bytes(u.mem_read(target,8)).hex()=='5f2403d5c0035fd6'
   u.reg_write(UC_ARM64_REG_X30,B+ret);u.emu_start(target,B+ret,count=5)
  u.emu_start(B+0x8f9c4,B+0x8f9e4,count=30)
  end=lib.owner_empty_callbacks(arr,rr,sp.value)
  assert end==u.reg_read(UC_ARM64_REG_PC)
  assert [u.reg_read(reg) for reg in ids]==list(rr)
  assert bytes(u.mem_read(B,N))==arr.raw[:N]
  u.emu_start(B+0x8f9e4,B+0x86b38,count=1000)
  events=[];md=capstone.Cs(capstone.CS_ARCH_ARM64,capstone.CS_MODE_ARM)
  def maintenance(u,p,z,d):
   ins=next(md.disasm(bytes(u.mem_read(p,4)),p))
   if ins.mnemonic in ['dsb','dmb','isb','tlbi'] or (ins.mnemonic=='sys' and ins.op_str.startswith('#0, c9, c3, #5')):
    operand=u.reg_read(UC_ARM64_REG_X9) if ins.mnemonic in ['tlbi','sys'] else 0
    events.append(dict(pc=hex(p-B),opcode=bytes(u.mem_read(p,4)).hex(),asm=ins.mnemonic+' '+ins.op_str,operand=operand));u.reg_write(UC_ARM64_REG_PC,p+4)
  u.hook_add(UC_HOOK_CODE,maintenance)
  try:u.emu_start(B+0x86b38,B+0xc0000,count=1000)
  except UcError as e:raise RuntimeError((hex(u.reg_read(UC_ARM64_REG_PC)),events,trace[-15:])) from e
  assert u.reg_read(UC_ARM64_REG_PC)==B+0xc0000
  ev=(Event*4)();result=lib.owner_complete(arr,rr[0],rr[1],rr[2],rr[21]&255,ev)
  assert result==u.reg_read(UC_ARM64_REG_X0)==0
  assert [(int(e['pc'],16)+B,int.from_bytes(bytes.fromhex(e['opcode']),'little'),e['operand']) for e in events]==[(e.pc,e.opcode,e.operand) for e in ev]
  
  am=bytes(u.mem_read(B,N));nm=arr.raw[:N]
  assert am[:0xc0000]==nm[:0xc0000] and am[0xc8000:]==nm[0xc8000:]
  (D/f'a2-actual-{i}.bin').write_bytes(am);(D/f'a2-native-{i}.bin').write_bytes(nm)
  cases.append(dict(pa=x[0],kind=x[1],pc=hex(pc),prefix_all_memory_registers_equal=True,events=events,return_x0=result,trace=trace))
 (D/'evidence-a2.json').write_text(json.dumps(dict(contract='sptm-owner-r25/a2',cases=cases,inputs=inputs,software_owner_transition_complete=True,metadata_persistent_equal=True,metadata_boundary="normal RET; architectural event model only",metadata_comparison_excludes_stack=["c0000","c8000"]),indent=2));print('PASS',len(cases))
if __name__=='__main__':main()
