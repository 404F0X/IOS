"""New AP descriptor layouts and pre-content server allocation vs original words."""
import argparse
import ctypes
import json
from pathlib import Path
import sys
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_WRITE
from unicorn.arm64_const import *

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'ane_worker'))
import check as worker
from check_accounting import load_frame
from machine import WorkerState
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'avd'))
from locate import macho,map_va

def check(kernel,payload,source_checkpoint,artifact_root,map_directory,output):
    raw,kr=payload.read_bytes(),kernel.read_bytes()
    saved=json.loads(source_checkpoint.read_text())
    e=next(e for e in macho(kr)['entries'] if e['id']=='com.apple.driver.AppleH16ANEInterface')
    image=macho(kr,e['file_offset'])
    ap=0xFFFFFE0008F05C8C
    off=map_va(image,ap,0x4C)
    results=[]
    for case in ('ap-mode-zero','ap-mode-nonzero','server-pre-content-allocation'):
        bus=worker.WorkerMemory(raw)
        for r in saved['ram']:bus.put(int(r['address'],16),bytes.fromhex(r['data']))
        bus.put(0x7C0000,bytes([0xCC])*0x3000)
        f=load_frame(worker.handler_adapter.load_abi(artifact_root),saved)
        arch=WorkerState(**saved['architecture'])
        f.x[:]=[0x100+n for n in range(31)]
        f.sp,f.x[30],f.nzcv=0x7C2F00,0x400F00,0
        ctypes.memset(ctypes.addressof(f.q),0xA5,ctypes.sizeof(f.q))
        get=lambda a,n=8:int.from_bytes(bytes(bus.bytes[a+k] for k in range(n)),'little')
        if case.startswith('ap-'):
            mode=int(case=='ap-mode-nonzero')
            bus.put(0x7D1000,bytes([mode]))
            bus.put(0x7D0000,(0x123400).to_bytes(8,'little')+bytes(8)+(0x900008000).to_bytes(8,'little'))
            f.pc,f.x[8],f.x[10],f.x[29],end=ap,0x7D1000,0x7D0000,f.sp+0xB0,ap+0x4C
        else:
            f.pc,f.x[0],f.x[1],f.x[2],f.x[3],end=0x884BC,get(0x220178),4,0x40,0x7D0000,0x886FC
        start=int(f.pc)
        uc=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
        uc.ctl_set_cpu_model(UC_CPU_ARM64_MAX)
        for page in sorted(set(range(0,0xD4000,0x1000))|{a&~0xFFF for a in bus.bytes}|{ap&~0xFFF}):uc.mem_map(page,0x1000)
        uc.mem_write(0,raw[0x4000:0xD8000])
        uc.mem_write(ap,kr[off:off+0x4C])
        for r in worker.checkpoint(f,arch,bus)['ram']:uc.mem_write(int(r['address'],16),bytes.fromhex(r['data']))
        regs=list(range(UC_ARM64_REG_X0,UC_ARM64_REG_X0+29))+[UC_ARM64_REG_X29,UC_ARM64_REG_X30]
        for reg,value in zip(regs,f.x):uc.reg_write(reg,int(value))
        uc.reg_write(UC_ARM64_REG_PSTATE,arch.daif|4)
        uc.reg_write(UC_ARM64_REG_SP,f.sp)
        uc.reg_write(UC_ARM64_REG_CPACR_EL1,arch.cpacr_el1)
        uc.reg_write(UC_ARM64_REG_TPIDRRO_EL0,arch.tpidrro_el0)
        for n in range(32):uc.reg_write(UC_ARM64_REG_Q0+n,int.from_bytes(bytes(f.q[n]),'little'))
        writes=[]
        uc.hook_add(UC_HOOK_MEM_WRITE,lambda u,access,a,n,value,user:writes.append((u.reg_read(UC_ARM64_REG_PC),a,n)))
        uc.emu_start(start,end,count=100000)
        stop=worker.handler_adapter.run(bus,arch,f,artifact_root=artifact_root,map_directory=map_directory,boundary=end)
        assert not f.error and f.pc==uc.reg_read(UC_ARM64_REG_PC)==end,(case,stop,hex(f.pc))
        assert list(f.x)==[uc.reg_read(r) for r in regs],case
        assert f.sp==uc.reg_read(UC_ARM64_REG_SP) and f.nzcv==((uc.reg_read(UC_ARM64_REG_PSTATE)>>28)&15),case
        assert all(bytes(f.q[n])==uc.reg_read(UC_ARM64_REG_Q0+n).to_bytes(16,'little') for n in range(32)),case
        native=[(a[1],a[2],a[3]) for a in bus.accesses if a[0]=='w']
        def beats(rows):return [(pc,a+k,min(8,n-k)) for pc,a,n in rows for k in range(0,n,8)]
        zva=0x93588
        assert {a+k for pc,a,n in native if pc==zva for k in range(n)}=={a+k for pc,a,n in writes if pc==zva for k in range(n)}
        assert beats([r for r in native if r[0]!=zva])==beats([r for r in writes if r[0]!=zva]),case
        for pc,a,n in native:assert bytes(bus.bytes[a+k] for k in range(n))==bytes(uc.mem_read(a,n)),(case,hex(a))
        row=dict(case=case,entry=hex(start),end=hex(end),writes=len(native),all_registers_and_memory_equal=True)
        if case.startswith('ap-'):
            packet=f.sp+0x30
            assert get(packet+4,2)==0x205 and get(packet+8,4)==1
            assert get(packet+0x18,4)==(3 if mode else 1)
            assert get(packet+0x20)==0x900008000 and get(packet+0x28)==0x123400
            row.update(raw_packet=bytes(bus.bytes[packet+k] for k in range(56)).hex(),
                fixture='oracle-only mode byte and surface size/PA; not delivered to live firmware')
        results.append(row)
    report=dict(status='PASS',cases=1,fragments=results,oracle='Unicorn exact AP/firmware original words and readable descriptor field expectations',
        comparison='all GPR/SIMD/SP/PC/NZCV, ordered 8B store beats, ZVA exact byte-set, final written memory')
    output.mkdir(parents=True,exist_ok=True)
    (output/'oracle-checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report))

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','payload','source-checkpoint','artifact-root','map-directory','output'):p.add_argument('--'+n,required=True,type=Path)
    check(**vars(p.parse_args()))
