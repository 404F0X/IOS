"""New complete-function producer prefix vs original words; saved native output."""
import argparse
import ctypes as C
import json
from pathlib import Path
import subprocess
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_MEM_READ_UNMAPPED
from unicorn.arm64_const import *
from initializer_registry import prepare_registry
from initializer_registry_discover import SLOT
from ap_pauth import lab_profile


def check(kernel,payload,artifact_root,source_checkpoint,map_directory,output,sign_oracle,auth_oracle,prefix_trace=None):
    source,bus,abi,arch,maps,fixups=prepare_registry(kernel,payload,artifact_root,source_checkpoint,map_directory)
    saved=json.loads((output/'checkpoint.json').read_text())
    initial=saved['initializer']['registry_producer']['initial_frame']
    prefix=json.loads(prefix_trace.read_text()) if prefix_trace is not None else dict(accesses=[])
    tail=json.loads((output/'trace.json').read_text())
    stack=saved['initializer']['registry_producer']['explicit_inputs']['stack']
    bus.put(int(stack['address'],16),b'\xCC'*stack['size'])
    final_ram={int(r['address'],16)+k:v for r in saved['ram'] for k,v in enumerate(bytes.fromhex(r['data']))}
    uc=Uc(UC_ARCH_ARM64,UC_MODE_ARM);uc.ctl_set_cpu_model(UC_CPU_ARM64_MAX)
    pages=set()
    def admit(a,n=1):
        for p in range(a&~0xFFF,(a+n-1&~0xFFF)+0x1000,0x1000):
            if p not in pages:uc.mem_map(p,0x1000);pages.add(p)
    for a,b in bus.code.items():admit(a,4);uc.mem_write(a,b)
    admit(int(stack['address'],16),stack['size']);admit(0xFFFFFE000AB4D000,8)
    regs=list(range(UC_ARM64_REG_X0,UC_ARM64_REG_X0+29))+[UC_ARM64_REG_X29,UC_ARM64_REG_X30]
    for r,v in zip(regs,initial['x']):uc.reg_write(r,int(v,16))
    uc.reg_write(UC_ARM64_REG_SP,int(initial['sp'],16))
    uc.reg_write(UC_ARM64_REG_PSTATE,int(initial['nzcv'],16)<<28|4)
    for n in range(32):uc.reg_write(UC_ARM64_REG_Q0+n,int.from_bytes(bytes.fromhex(initial['q'])[n*16:n*16+16],'little'))
    sign=C.CDLL(str(sign_oracle.resolve())).sign_ptr
    auth=C.CDLL(str(auth_oracle.resolve())).auth_ptr
    for fn in (sign,auth):fn.argtypes=[C.c_uint64]*4+[C.c_int]*2;fn.restype=C.c_uint64
    config=lab_profile();executed=[]
    stop=int(saved['frame']['pc'],16)
    assert stop==0xFFFFFE00085C08EC and bus.code[stop]==bytes.fromhex('88d038d5')
    def instruction(u,pc,size,user):
        if pc==stop:u.emu_stop();return
        executed.append(hex(pc))
        if pc not in arch.format_sites:return
        word,operation=arch.format_sites[pc]
        assert bus.code[pc]==word.to_bytes(4,'little') and operation in ('pacibsp','retab')
        pointer=u.reg_read(UC_ARM64_REG_X30);modifier=u.reg_read(UC_ARM64_REG_SP)
        key=config['keys']['APIB']
        value=(sign if operation=='pacibsp' else auth)(pointer,modifier,key['lo'],key['hi'],0,0)
        if operation=='pacibsp':u.reg_write(UC_ARM64_REG_X30,value);u.reg_write(UC_ARM64_REG_PC,pc+4)
        else:u.reg_write(UC_ARM64_REG_PC,value)
    def read(u,t,a,n,v,user):
        bus.pc=u.reg_read(UC_ARM64_REG_PC);data=bus.read(a,n);admit(a,n);u.mem_write(a,data)
    def write(u,t,a,n,v,user):
        bus.pc=u.reg_read(UC_ARM64_REG_PC);bus.write(a,(v&((1<<(n*8))-1)).to_bytes(n,'little'))
    uc.hook_add(UC_HOOK_CODE,instruction);uc.hook_add(UC_HOOK_MEM_READ,read);uc.hook_add(UC_HOOK_MEM_WRITE,write)
    uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED,lambda u,t,a,n,v,d:(admit(a,n) or True))
    uc.emu_start(int(initial['pc'],16),stop+4,count=10000)
    assert [hex(uc.reg_read(r)) for r in regs]==saved['frame']['x']
    assert hex(uc.reg_read(UC_ARM64_REG_PC))==saved['frame']['pc']
    assert hex(uc.reg_read(UC_ARM64_REG_SP))==saved['frame']['sp']
    assert (uc.reg_read(UC_ARM64_REG_PSTATE)>>28)&15==int(saved['frame']['nzcv'],16)
    assert all(uc.reg_read(UC_ARM64_REG_Q0+n).to_bytes(16,'little')==bytes.fromhex(saved['frame']['q'])[n*16:n*16+16] for n in range(32))
    assert bus.bytes==final_ram
    native_writes=[r for r in prefix['accesses']+tail['accesses'] if r[0]=='w']
    writes=[r for r in bus.accesses if r[0]=='w']
    def byte_writes(rows):return [(r[1],r[2]+k,v) for r in rows for k,v in enumerate(bytes.fromhex(r[4]))]
    assert byte_writes(writes)==byte_writes(native_writes)
    assert saved['architecture']['pending_operations']==[dict(pc=hex(stop),word='0xd538d088',a='0x0',b='0x0')]
    assert all(SLOT+k not in final_ram for k in range(8))
    assert saved['initializer']['consumer_frame']==source['frame']
    so=output/'registry-readable.so'
    subprocess.run(['cc','-std=c11','-Wall','-Wextra','-Werror','-shared','-fPIC','-O2',str(Path(__file__).with_name('initializer_registry.c')),'-o',str(so)],check=True,capture_output=True,text=True)
    lib=C.CDLL(str(so.resolve()));lib.initializer_registry_name.argtypes=[C.c_void_p,C.c_size_t]
    lib.initializer_registry_name.restype=C.c_size_t;buf=C.create_string_buffer(33)
    assert lib.initializer_registry_name(buf,33)==12
    # Live preserved registers at the actual symbol-pool boundary.
    name=int(saved['frame']['x'][24],16);poolcopy=int(saved['frame']['x'][23],16)
    assert int(saved['frame']['x'][19],16)==12 and int(saved['frame']['x'][22],16)==0xFFFFFE000ABF7878
    assert bytes(final_ram[name+k] for k in range(13))==buf.raw[:13]==b'IODeviceTree\0'
    assert bytes(final_ram[poolcopy+k] for k in range(13))==buf.raw[:13]
    report=dict(status='PASS',cases=1,new_executed_instructions=len(executed),native_writes=len(native_writes),
        oracle='only new registry producer prefix original words in Unicorn; existing QEMU C LAB sign/auth; all GPR/SIMD/SP/PC/NZCV/full RAM/ordered write bytes equal; C name/length equal',
        entry=initial['pc'],stop_pc=hex(stop),word='0xd538d088 MRS X8,TPIDR_EL1',
        required='actual AP current-thread/CPU context for OSSymbolPool SMR entry',
        real_plane_name='IODeviceTree',symbol_length=12,symbol_pool='0xfffffe000abf7878',
        gIODTPlane_published=False,consumer_resumed=False,consumer_pc=source['frame']['pc'],
        native_case_reexecuted=False,old_formatter_GOT_PAuth_mode_AFPP_reexecuted=False,
        new_map_instructions=1765,new_ISA_semantics=0)
    (output/'oracle-trace.json').write_text(json.dumps(dict(executed=executed,accesses=bus.accesses),indent=2)+'\n')
    (output/'checks.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','payload','artifact-root','source-checkpoint','map-directory','output','sign-oracle','auth-oracle'):
        p.add_argument('--'+n,required=True,type=Path)
    p.add_argument('--prefix-trace',type=Path,help='optional earlier saved native fragment, not reexecuted')
    check(**vars(p.parse_args()))
