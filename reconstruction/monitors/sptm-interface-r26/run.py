import sys,pathlib,contextlib,io,json,ctypes as C,hashlib,subprocess
sys.dont_write_bytecode=True
D=pathlib.Path(__file__).resolve().parent;sys.path.insert(0,str(D.parent/'sptm-dispatch-r18'))
with contextlib.redirect_stdout(io.StringIO()):import loader
from unicorn import *
from unicorn.arm64_const import *
import capstone
B=0xfffffff027000000;N=0xd0000;CPU=B+0xb8000
H=lambda p:hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()
def put(b,o,v,n=8):b[o:o+n]=v.to_bytes(n,'little')
def machine(b):
 u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);u.ctl_set_cpu_model(UC_CPU_ARM64_MAX);u.mem_map(B,N);u.mem_write(B,bytes(b));u.reg_write(UC_ARM64_REG_SP,B+0xc8000)
 events=[];trace=[];returns=[];fixups=loader.chains();md=capstone.Cs(capstone.CS_ARCH_ARM64,capstone.CS_MODE_ARM)
 def adapter(u,p,z,d):
  ins=next(md.disasm(bytes(u.mem_read(p,4)),p));trace.append(hex(p-B));a=ins.op_str
  if ins.mnemonic=='mrs':
   reg,name=a.split(', ');value=CPU if name in ['s3_6_c15_c11_1','tpidr_el2'] else 1 if name=='s3_6_c15_c8_0' else None
   if value is None:raise RuntimeError(('opaque unknown',name))
   u.reg_write(ids[int(reg[1:])],value);u.reg_write(UC_ARM64_REG_PC,p+4)
  elif ins.mnemonic in ['paciza','xpaci','autibsp','pacibsp']:
   if ins.mnemonic=='paciza':assert p==B+0x750e4 and u.reg_read(UC_ARM64_REG_X16)==B+0x8efc8
   elif ins.mnemonic=='xpaci':assert p==B+0x8eda4 and u.reg_read(UC_ARM64_REG_X1)==B+0x8efc8
   elif ins.mnemonic=='pacibsp':returns.append((u.reg_read(UC_ARM64_REG_SP),u.reg_read(UC_ARM64_REG_X30)))
   else:assert returns.pop()==(u.reg_read(UC_ARM64_REG_SP),u.reg_read(UC_ARM64_REG_X30))
   u.reg_write(UC_ARM64_REG_PC,p+4)
  elif ins.mnemonic in ['braa','blraa','blraaz']:
   parts=a.split(', ');target=u.reg_read(ids[int(parts[0][1:])]);modifier=u.reg_read(ids[int(parts[1][1:])]) if len(parts)>1 else 0
   allowed={(B+0x8ec5c,B+0x6021c,0xd7e1),(B+0x60320,B+0x8f7a8,0),(B+0x8f88c,B+0x8c07c,0xd507),(B+0x8f9c0,B+0x8c084,0xe833)}
   source={B+0x8ec5c:B+0x59af8+2*0x180+2*32+8,B+0x60320:B+0x5b948,B+0x8f88c:B+0x5bb50+0x1f*0x38+0x30,B+0x8f9c0:B+0x5bb50+0x30*0x38+0x28}.get(p)
   assert source in fixups and int(fixups[source]['target'],16)==target and fixups[source]['key']==0 and fixups[source]['addrDiv']==0
   assert fixups[source]['diversity']==modifier
   assert (p,target,modifier) in allowed,(hex(p),hex(target),hex(modifier))
   if ins.mnemonic!='braa':u.reg_write(UC_ARM64_REG_X30,p+4)
   u.reg_write(UC_ARM64_REG_PC,target)
  elif ins.mnemonic=='retab':
   assert returns.pop()==(u.reg_read(UC_ARM64_REG_SP),u.reg_read(UC_ARM64_REG_X30))
   u.reg_write(UC_ARM64_REG_PC,u.reg_read(UC_ARM64_REG_X30))
  elif ins.mnemonic=='msr':
   assert a.startswith(('spsel,','daif,','daifset,')),a
   u.reg_write(UC_ARM64_REG_PC,p+4)
  elif ins.mnemonic in ['dsb','dmb','isb','tlbi'] or (ins.mnemonic=='sys' and a.startswith('#0, c9, c3, #5')):
   events.append(dict(pc=hex(p-B),opcode=bytes(u.mem_read(p,4)).hex(),asm=ins.mnemonic+' '+a,operand=u.reg_read(UC_ARM64_REG_X9) if ins.mnemonic in ['sys','tlbi'] else 0));u.reg_write(UC_ARM64_REG_PC,p+4)
 u.hook_add(UC_HOOK_CODE,adapter);return u,events,trace
ids=[UC_ARM64_REG_X0+j for j in range(29)]+[UC_ARM64_REG_X29,UC_ARM64_REG_X30]
class Event(C.Structure):_fields_=[('pc',C.c_uint64),('opcode',C.c_uint64),('operand',C.c_uint64)]
def main():
 subprocess.run(['clang','-shared','-fPIC','-O2',str(D/'interface.c'),'-o',str(D/'interface.so')],check=True)
 files=[D/'interface.c',D/'interface.so',pathlib.Path(__file__),pathlib.Path(loader.__file__),pathlib.Path(sys.modules['probe'].__file__),D.parents[2]/'firmware/sptm.t8132.release.im4p.payload',D.parent/'sptm-owner-r25/owner-a2.c',D.parent/'sptm-owner-r25/a2-before-0.bin']
 inputs={str(p):H(p) for p in files}
 inputs[str(pathlib.Path(sys.executable))]=H(sys.executable)
 for mod in list(sys.modules.values()):
  p=getattr(mod,'__file__',None)
  if p and pathlib.Path(p).is_file() :inputs[p]=H(p)
 for line in pathlib.Path('/proc/self/maps').read_text().splitlines():
  part=line.split()[-1]
  if part.startswith('/') and pathlib.Path(part).is_file():inputs[part]=H(part)
 lib=C.CDLL(str(D/'interface.so'));lib.initialize.argtypes=[C.c_void_p,C.c_uint];lib.initialize.restype=C.c_uint64
 lib.route.argtypes=[C.c_void_p,C.c_uint64,C.c_uint64,C.POINTER(Event)];lib.route.restype=C.c_uint64
 b=bytearray((D.parent/'sptm-owner-r25/a2-before-0.bin').read_bytes())
 put(b,0xb8410,0,1)
 for slot in [0x594f0,0x59508,0x59520]:put(b,slot,0)
 (D/'init-before.bin').write_bytes(b);inputs[str(D/'init-before.bin')]=H(D/'init-before.bin')
 (D/'init-binding.json').write_text(json.dumps(inputs,indent=2))
 u,events,trace=machine(b);u.reg_write(UC_ARM64_REG_X30,B+0xc0000);u.emu_start(B+0x750dc,B+0x7511c,count=300)
 initialized=bytes(u.mem_read(B,N));arr=C.create_string_buffer(bytes(b));assert lib.initialize(arr,0)==B+0x7511c
 nm=arr.raw[:N];assert initialized[:0xc0000]==nm[:0xc0000] and initialized[0xc8000:]==nm[0xc8000:]
 (D/'initialized.bin').write_bytes(initialized)
 fixtures=[]
 for name,pa,request,permissions,nesting in [('normal',0x200000,0x100000003,4,1),('page1',0x204000,0x100000003,4,1),('nested',0x208000,0x100000003,4,2),('reserved-method',0x200000,0x1000000e3,4,1),('permission',0x200000,0x100000003,0,1),('invalid-interface',0x200000,0x300000003,0,1),('metadata',0x204000,0x100000003,4,1)]:
  b=bytearray(initialized);put(b,0xb8438,2,1);put(b,0xb8440,nesting);put(b,0xb8420,B+0xc7000);put(b,0xb8428,B+0xc8000);put(b,0x59510,permissions)
  put(b,0xb8780,0x6a,1)
  if name=='metadata':put(b,0xbc000,0x60000000200603)
  for i,v in enumerate([pa,0x1f,0x30,0,0,0,0,0]):put(b,0xb8448+i*8,v)
  p=D/(name+'-before.bin');p.write_bytes(b);inputs[str(p)]=H(p);fixtures.append((name,b,request))
 (D/'binding.json').write_text(json.dumps(inputs,indent=2));cases=[]
 for name,b,request in fixtures:
  u,events,trace=machine(b);u.reg_write(UC_ARM64_REG_X0,2);u.reg_write(UC_ARM64_REG_X1,request);u.reg_write(UC_ARM64_REG_X30,B+0xc0000)
  def stop(u,p,z,d):
   if p in [B+0x8ebd0,B+0x8eb08,B+0x8eb6c,B+0x8f0d8]:u.emu_stop()
  u.hook_add(UC_HOOK_CODE,stop)
  u.emu_start(B+0x8e918,B+0x6026c,count=4000)
  arr=C.create_string_buffer(bytes(b));ev=(Event*4)();pc=lib.route(arr,CPU,request,ev)
  assert pc==u.reg_read(UC_ARM64_REG_PC),(name,hex(pc),hex(u.reg_read(UC_ARM64_REG_PC)))
  actual=bytes(u.mem_read(B,N));native=arr.raw[:N]
  diff=[hex(i) for i,(a,c) in enumerate(zip(actual,native)) if a!=c and not 0xc0000<=i<0xc8000];assert not diff,(name,diff[:20])
  if pc==B+0x6026c:
   assert [(int(e['pc'],16)+B,int.from_bytes(bytes.fromhex(e['opcode']),'little'),e['operand']) for e in events]==[(e.pc,e.opcode,e.operand) for e in ev]
  else:assert not events
  for suffix,data in [('actual',actual),('native',native)]: (D/(name+'-'+suffix+'.bin')).write_bytes(data)
  cases.append(dict(name=name,pc=hex(pc),request=hex(request),events=events,persistent_context_equal=True,result_register_pack=actual[0xb8448:0xb8488].hex(),trace=trace))
 (D/'evidence.json').write_text(json.dumps(dict(contract='sptm-interface-r26/a1',inputs=inputs,init_persistent_equal=True,cases=cases,comparison_excludes_stack=['c0000','c8000'],hardware=False),indent=2));print('PASS init + route',len(cases))
if __name__=='__main__':main()
