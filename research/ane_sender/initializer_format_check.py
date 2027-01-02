"""Compare only the saved new formatter tail against original words and C."""
import argparse
import ctypes as C
import json
from pathlib import Path
import subprocess
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_MEM_READ_UNMAPPED
from unicorn.arm64_const import *
from initializer_format import prepare_format
from ap_pauth import lab_profile


def check(kernel,payload,artifact_root,source_checkpoint,map_directory,output,auth_oracle):
    saved,bus,abi,arch,maps,fixups=prepare_format(kernel,payload,artifact_root,source_checkpoint,map_directory)
    produced=json.loads((output/'checkpoint.json').read_text())
    trace=json.loads((output/'trace.json').read_text())
    source_ram=dict(bus.bytes)
    final_ram={int(r['address'],16)+n:v for r in produced['ram'] for n,v in enumerate(bytes.fromhex(r['data']))}
    uc=Uc(UC_ARCH_ARM64,UC_MODE_ARM);uc.ctl_set_cpu_model(UC_CPU_ARM64_MAX)
    pages=set()
    def admit(address,width=1):
        for page in range(address&~0xFFF,(address+width-1&~0xFFF)+0x1000,0x1000):
            if page not in pages:uc.mem_map(page,0x1000);pages.add(page)
    # Only the three existing formatting functions and caller are executed.
    ranges=((0xFFFFFE0008036178,0xFFFFFE0008036F18),(0xFFFFFE0008497994,0xFFFFFE0008497A28),
            (0xFFFFFE0008EB1308,0xFFFFFE0008EB18F0))
    for a,b in bus.code.items():
        if any(lo<=a<hi for lo,hi in ranges):admit(a,4);uc.mem_write(a,b)
    admit(0x7C0000,0x3000)
    admit(0xFFFFFE000AB51E58,4)
    regs=list(range(UC_ARM64_REG_X0,UC_ARM64_REG_X0+29))+[UC_ARM64_REG_X29,UC_ARM64_REG_X30]
    for r,v in zip(regs,saved['frame']['x']):uc.reg_write(r,int(v,16))
    uc.reg_write(UC_ARM64_REG_SP,int(saved['frame']['sp'],16))
    uc.reg_write(UC_ARM64_REG_PSTATE,int(saved['frame']['nzcv'],16)<<28|4)
    for n in range(32):uc.reg_write(UC_ARM64_REG_Q0+n,int.from_bytes(bytes.fromhex(saved['frame']['q'])[16*n:16*n+16],'little'))
    auth=C.CDLL(str(auth_oracle.resolve())).auth_ptr
    auth.argtypes=[C.c_uint64]*4+[C.c_int]*2;auth.restype=C.c_uint64
    config=lab_profile();pauth=[];executed=[]
    def instruction(u,pc,size,user):
        if pc==0xFFFFFE0008EB1388:u.emu_stop();return
        executed.append(hex(pc))
        if pc not in arch.format_sites:return
        word,operation=arch.format_sites[pc]
        assert bus.code[pc]==word.to_bytes(4,'little')
        assert operation in ('blraa','retab')
        key=config['keys']['APIA' if operation=='blraa' else 'APIB']
        pointer=u.reg_read(UC_ARM64_REG_X21 if operation=='blraa' else UC_ARM64_REG_X30)
        modifier=u.reg_read(UC_ARM64_REG_X17 if operation=='blraa' else UC_ARM64_REG_SP)
        result=auth(pointer,modifier,key['lo'],key['hi'],0,0)
        pauth.append(dict(pc=hex(pc),pointer=hex(pointer),modifier=hex(modifier),result=hex(result)))
        if operation=='blraa':u.reg_write(UC_ARM64_REG_X30,pc+4)
        u.reg_write(UC_ARM64_REG_PC,result)
    def read(u,access,address,width,value,user):
        bus.pc=u.reg_read(UC_ARM64_REG_PC)
        data=bus.read(address,width);admit(address,width);u.mem_write(address,data)
    def write(u,access,address,width,value,user):
        bus.pc=u.reg_read(UC_ARM64_REG_PC)
        bus.write(address,value.to_bytes(width,'little'))
    def unmapped(u,access,address,width,value,user):admit(address,width);return True
    uc.hook_add(UC_HOOK_CODE,instruction)
    uc.hook_add(UC_HOOK_MEM_READ,read);uc.hook_add(UC_HOOK_MEM_WRITE,write)
    uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED,unmapped)
    uc.emu_start(0xFFFFFE0008036508,0xFFFFFE0008EB1388,count=10000)
    assert [hex(uc.reg_read(r)) for r in regs]==produced['frame']['x']
    assert hex(uc.reg_read(UC_ARM64_REG_SP))==produced['frame']['sp']
    assert hex(uc.reg_read(UC_ARM64_REG_PC))==produced['frame']['pc']
    assert (uc.reg_read(UC_ARM64_REG_PSTATE)>>28)&15==int(produced['frame']['nzcv'],16)
    assert all(uc.reg_read(UC_ARM64_REG_Q0+n).to_bytes(16,'little')==bytes.fromhex(produced['frame']['q'])[16*n:16*n+16] for n in range(32))
    assert bus.bytes==final_ram
    writes=[list(r) for r in bus.accesses if r[0]=='w']
    native_writes=[r for r in trace['accesses'] if r[0]=='w']
    # Unicorn reports a 128-bit vector store as two sequential 8B beats;
    # Native's strict Bus reports one 16B beat. Compare ordered guest bytes.
    def ordered_bytes(rows):
        return [(r[1],r[2]+k,value) for r in rows for k,value in enumerate(bytes.fromhex(r[4]))]
    assert ordered_bytes(writes)==ordered_bytes(native_writes)
    assert trace['accesses'][-1]==['fault',0xFFFFFE0008EB1388,0xFFFFFE000ABA4208,8]
    assert bus.static_initializer_reads==trace['static_initializer_reads']==[dict(pc='0xfffffe0008036508',
        address='0xfffffe000ab51e58',width=4,value='00000000',symbol='_doprnt_truncates',producer='target Mach-O S_ZEROFILL / C static initializer')]
    assert all(a not in final_ram for a in range(0xFFFFFE000AB51E58,0xFFFFFE000AB51E5C))
    so=output/'initializer-format-readable.so'
    subprocess.run(['cc','-std=c11','-Wall','-Wextra','-Werror','-shared','-fPIC','-O2',
        str(Path(__file__).with_name('initializer_format.c')),'-o',str(so)],check=True,capture_output=True,text=True)
    lib=C.CDLL(str(so.resolve()));lib.initializer_format_reference.argtypes=[C.c_void_p,C.c_size_t,C.c_int]
    buf=C.create_string_buffer(32)
    assert lib.initializer_format_static_policy()==0
    assert lib.initializer_format_reference(buf,32,0)==int(produced['frame']['x'][0],16)==12
    actual=bytes(final_ram[0x7C2E70+n] for n in range(32))
    assert actual==buf.raw and actual[:13]==b'/arm-io/ane0\0'
    newchars=[r for r in writes if r[2] in (0x7C2E7B,0x7C2E7C) and r[3]==1]
    assert [r[4] for r in newchars]==['30','00']
    assert source_ram[0x7C2E7B]==source_ram[0x7C2E7C]==0
    report=dict(status='PASS',cases=1,new_tail_instructions=len(executed),writes=len(native_writes),oracle_write_beats=len(writes),
        oracle='new formatter tail original words in Unicorn; LAB auth hook uses existing QEMU C; all GPR/SIMD/SP/PC/NZCV/full RAM/ordered write bytes equal; independent C snprintf/BSS result equal',
        write_beat_note='Unicorn splits 128-bit vector writes into two sequential 8B beats; normalized ordered bytes',
        returned_count=12,output='/arm-io/ane0',next_pc=produced['frame']['pc'],
        missing_address='0xfffffe000aba4208',missing_width=8,policy='_doprnt_truncates, loader S_ZEROFILL FALSE',
        policy_runtime_override_supplied=False,native_case_reexecuted=False,old_GOT_PAuth_mode_AFPP_cases_reexecuted=False,
        new_map_words=0,new_ISA_semantics=0)
    (output/'oracle-trace.json').write_text(json.dumps(dict(executed=executed,accesses=bus.accesses,lab_auth=pauth),indent=2)+'\n')
    (output/'checks.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','payload','artifact-root','source-checkpoint','map-directory','output','auth-oracle'):
        p.add_argument('--'+n,required=True,type=Path)
    check(**vars(p.parse_args()))
