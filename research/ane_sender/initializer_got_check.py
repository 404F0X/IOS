"""Compare saved new GOT/guard/formatter behavior; no old native cases rerun."""
import argparse
import ctypes as C
import json
from pathlib import Path
import subprocess
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_WRITE
from unicorn.arm64_const import *
from initializer_got import loader,GOT_GUARD


def check(kernel,artifact_root,source_checkpoint,map_directory,output):
    raw,outer,ap,image,fixups=loader(kernel,artifact_root)
    source=json.loads(source_checkpoint.read_text())
    strict=json.loads((output/'strict-guard-checkpoint.json').read_text())
    first=json.loads((output/'trace.json').read_text())
    continued=output/'final/lab-checkpoint.json'
    final=json.loads((continued if continued.exists() else output/'lab-checkpoint.json').read_text())
    last=json.loads((output/'final/trace.json').read_text()) if continued.exists() else dict(accesses=[])
    rec=json.loads((map_directory/'source-receipt.json').read_text())
    words={int(w[0],16):bytes.fromhex(w[1]) for f in rec['functions'] for w in f['words']}
    so=output/'initializer-got-readable.so'
    subprocess.run(['cc','-std=c11','-Wall','-Wextra','-Werror','-O2','-shared','-fPIC',
        str(Path(__file__).with_name('initializer_got.c')),'-o',str(so)],check=True,capture_output=True,text=True)
    lib=C.CDLL(str(so.resolve()))
    lib.initializer_got_rebase.argtypes=[C.c_uint64,C.c_uint64,C.POINTER(C.c_uint64)]
    lib.initializer_guard_publication.argtypes=[C.c_uint64];lib.initializer_guard_publication.restype=C.c_uint64
    record=fixups[GOT_GUARD];guard=record['target'];rebased=C.c_uint64()
    assert lib.initializer_got_rebase(record['raw'],0xFFFFFE0007004000,C.byref(rebased))==1
    assert rebased.value==guard==int.from_bytes(image.read(GOT_GUARD,8),'little')==0xFFFFFE000AB4D000
    assert record['raw']!=guard and record['auth']==0
    regs=list(range(UC_ARM64_REG_X0,UC_ARM64_REG_X0+29))+[UC_ARM64_REG_X29,UC_ARM64_REG_X30]
    uc=Uc(UC_ARCH_ARM64,UC_MODE_ARM);uc.ctl_set_cpu_model(UC_CPU_ARM64_MAX)
    uc.mem_map(0xFFFFFE0008EB1000,0x1000);uc.mem_map(GOT_GUARD&~0xFFF,0x1000)
    uc.mem_write(0xFFFFFE0008EB133C,words[0xFFFFFE0008EB133C])
    uc.mem_write(GOT_GUARD,rebased.value.to_bytes(8,'little'))
    for r,v in zip(regs,source['frame']['x']):uc.reg_write(r,int(v,16))
    uc.reg_write(UC_ARM64_REG_SP,int(source['frame']['sp'],16))
    uc.reg_write(UC_ARM64_REG_PSTATE,int(source['frame']['nzcv'],16)<<28|4)
    for n in range(32):
        q=bytes.fromhex(source['frame']['q'])[n*16:(n+1)*16]
        uc.reg_write(UC_ARM64_REG_Q0+n,int.from_bytes(q,'little'))
    uc.emu_start(0xFFFFFE0008EB133C,0xFFFFFE0008EB1340,count=1)
    assert [hex(uc.reg_read(r)) for r in regs]==strict['frame']['x']
    assert hex(uc.reg_read(UC_ARM64_REG_PC))==strict['frame']['pc']
    assert hex(uc.reg_read(UC_ARM64_REG_SP))==strict['frame']['sp']
    assert (uc.reg_read(UC_ARM64_REG_PSTATE)>>28)&15==int(strict['frame']['nzcv'],16)
    assert all(uc.reg_read(UC_ARM64_REG_Q0+n).to_bytes(16,'little')==bytes.fromhex(strict['frame']['q'])[n*16:(n+1)*16] for n in range(32))
    strict_ram={int(r['address'],16)+j:v for r in strict['ram'] for j,v in enumerate(bytes.fromhex(r['data']))}
    assert all(guard+k not in strict_ram for k in range(8))
    assert first['strict']['pc']=='0xfffffe0008eb1340'
    # Actual four-word producer, new random-return ABI, independent C mask.
    helper=first['producer']['frame'];sample=0x0123456789ABCDEF
    uc=Uc(UC_ARCH_ARM64,UC_MODE_ARM);uc.ctl_set_cpu_model(UC_CPU_ARM64_MAX)
    uc.mem_map(0xFFFFFE000814F000,0x1000);uc.mem_map(guard,0x1000)
    for a in range(0xFFFFFE000814FE28,0xFFFFFE000814FE38,4):uc.mem_write(a,words[a])
    uc.mem_write(guard,b'\xCC'*8);uc.reg_write(UC_ARM64_REG_X0,sample)
    uc.reg_write(UC_ARM64_REG_SP,int(helper['sp'],16))
    writes=[]
    uc.hook_add(UC_HOOK_MEM_WRITE,lambda u,t,a,n,v,d:writes.append((u.reg_read(UC_ARM64_REG_PC),a,n,v.to_bytes(n,'little').hex())))
    uc.emu_start(0xFFFFFE000814FE28,0xFFFFFE000814FE38,count=4)
    assert [hex(uc.reg_read(r)) for r in regs]==helper['x']
    expected=lib.initializer_guard_publication(sample)
    assert int.from_bytes(uc.mem_read(guard,8),'little')==expected==0x0123456789AB00EF
    actual=[tuple(r[1:]) for r in first['accesses'] if r[0]=='w' and r[1]==0xFFFFFE000814FE34]
    assert writes==actual==[(0xFFFFFE000814FE34,guard,8,expected.to_bytes(8,'little').hex())]
    # Readable prefix values appear in actual formatter's callee-save stores;
    # the initializer computed them before the real snprintf call.
    class Prefix(C.Structure):
        _fields_=[(n,C.c_uint64) for n in ('driver_e0a8','driver_34d4','driver_13c','format','root_slot','output','capacity','guard_stack')]
    lib.initializer_before_format.argtypes=[C.c_uint64,C.c_uint64,C.c_uint64,C.POINTER(Prefix)]
    sp=int(source['frame']['sp'],16);root=fixups[GOT_GUARD+0x18]['target'];p=Prefix()
    lib.initializer_before_format(0x290000,sp,root,C.byref(p))
    accesses=first['accesses']+last['accesses'];stores=[r for r in accesses if r[0]=='w']
    assert any(r[1]==0xFFFFFE0008EB1344 and r[2]==p.guard_stack and int.from_bytes(bytes.fromhex(r[4]),'little')==expected for r in stores)
    for value in (p.driver_e0a8,p.driver_34d4,p.driver_13c,p.format,p.root_slot):
        assert any(r[1] in range(0xFFFFFE0008036180,0xFFFFFE0008036198,4) and int.from_bytes(bytes.fromhex(r[4]),'little')==value for r in stores)
    # Formatter varargs/output/capacity are target-produced, not a host return.
    assert any(r[1]==0xFFFFFE00084979A8 and r[2]==sp-0x20 and int.from_bytes(bytes.fromhex(r[4]),'little')==p.output for r in stores)
    assert any(r[1]==0xFFFFFE00084979AC and int.from_bytes(bytes.fromhex(r[4]),'little')==p.capacity for r in stores)
    fmt=b''
    while True:
        ch=image.read(p.format+len(fmt),1);fmt+=ch
        if ch==b'\0':break
    lib.initializer_literal_prefix.argtypes=[C.c_void_p,C.c_size_t,C.c_char_p]
    lib.initializer_literal_prefix.restype=C.c_size_t
    buf=C.create_string_buffer(32);n=lib.initializer_literal_prefix(buf,32,fmt)
    emitted=[r for r in stores if r[1]==0xFFFFFE0008497A14 and r[3]==1]
    assert b''.join(bytes.fromhex(r[4]) for r in emitted)==buf.raw[:n]==b'/arm-io/ane'
    assert [r[2] for r in emitted]==list(range(p.output,p.output+n))
    assert final['frame']['pc']=='0xfffffe0008036508'
    assert (last['accesses'] or first['accesses'])[-1]==['fault',0xFFFFFE0008036508,0xFFFFFE000AB51E58,4]
    report=dict(status='PASS',cases=4,GOT_target=hex(guard),guard_producer='0xfffffe000814fe28..814fe34',
        LAB_early_random=hex(sample),produced_guard=hex(expected),native_main_reexecuted=False,
        initializer_fields=dict(x21=hex(p.driver_e0a8),x22=hex(p.driver_34d4),x23=hex(p.driver_13c),root_slot=hex(root)),
        snprintf_format=fmt[:-1].decode(),actual_literal_bytes=buf.raw[:n].decode(),
        next_pc=final['frame']['pc'],missing='mutable formatter global fffffe000ab51e58, width4',
        old_PAuth_mode_AFPP_reexecuted=False,full_initializer_returned=False,mode_publication_reached=False)
    (output/'checks.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','artifact-root','source-checkpoint','map-directory','output'):
        p.add_argument('--'+n,required=True,type=Path)
    check(**vars(p.parse_args()))
