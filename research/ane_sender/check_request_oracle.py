"""New default-lifecycle index-pool constructor against exact original words."""
import argparse
import ctypes
import json
from pathlib import Path
import sys
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_MEM_WRITE
from unicorn.arm64_const import *

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'ane_worker'))
import check as worker
from check_accounting import load_frame
from machine import WorkerState


def check(payload,source_checkpoint,artifact_root,map_directory,output):
    raw=payload.read_bytes()
    saved=json.loads(source_checkpoint.read_text())
    bus=worker.WorkerMemory(raw)
    for r in saved['ram']:
        bus.put(int(r['address'],16),bytes.fromhex(r['data']))
    storage,stack=0x7B0000,0x7B1000
    assert not any(storage<=a<stack+0x2000 for a in bus.bytes)
    bus.put(storage,bytes([0xCC])*0x80)
    bus.put(stack,bytes([0xCC])*0x2000)
    f=load_frame(worker.handler_adapter.load_abi(artifact_root),saved)
    arch=WorkerState(**saved['architecture'])
    f.pc,f.sp=0x229DC,stack+0x2000
    f.x[:]=[0x100+n for n in range(31)]
    f.x[0],f.x[1],f.x[30]=storage,80,0x400E00
    f.nzcv=0
    ctypes.memset(ctypes.addressof(f.q),0xA5,ctypes.sizeof(f.q))
    uc=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    uc.ctl_set_cpu_model(UC_CPU_ARM64_MAX)
    for page in sorted(set(range(0,0xD4000,0x1000))|{a&~0xFFF for a in bus.bytes}):
        uc.mem_map(page,0x1000)
    uc.mem_write(0,raw[0x4000:0xD8000])
    for r in worker.checkpoint(f,arch,bus)['ram']:
        uc.mem_write(int(r['address'],16),bytes.fromhex(r['data']))
    regs=list(range(UC_ARM64_REG_X0,UC_ARM64_REG_X0+29))+[UC_ARM64_REG_X29,UC_ARM64_REG_X30]
    for reg,value in zip(regs,f.x):
        uc.reg_write(reg,int(value))
    uc.reg_write(UC_ARM64_REG_PSTATE,arch.daif|4)
    uc.reg_write(UC_ARM64_REG_SP,f.sp)
    uc.reg_write(UC_ARM64_REG_CPACR_EL1,arch.cpacr_el1)
    uc.reg_write(UC_ARM64_REG_TPIDRRO_EL0,arch.tpidrro_el0)
    for n in range(32):
        uc.reg_write(UC_ARM64_REG_Q0+n,int.from_bytes(bytes(f.q[n]),'little'))
    writes=[]
    uc.hook_add(UC_HOOK_MEM_WRITE,lambda u,access,a,n,value,user:
        writes.append((u.reg_read(UC_ARM64_REG_PC),a,n)))
    uc.emu_start(f.pc,0x400E00,count=100000)
    stop=worker.handler_adapter.run(bus,arch,f,artifact_root=artifact_root,
        map_directory=map_directory,boundary=0x400E00)
    assert not f.error and f.pc==uc.reg_read(UC_ARM64_REG_PC)==0x400E00,(stop,hex(f.pc))
    assert list(f.x)==[uc.reg_read(r) for r in regs]
    assert f.sp==uc.reg_read(UC_ARM64_REG_SP)
    assert f.nzcv==((uc.reg_read(UC_ARM64_REG_PSTATE)>>28)&15)
    assert all(bytes(f.q[n])==uc.reg_read(UC_ARM64_REG_Q0+n).to_bytes(16,'little') for n in range(32))
    native=[(a[1],a[2],a[3]) for a in bus.accesses if a[0]=='w']
    def beats(rows):
        return [(pc,a+k,min(8,n-k)) for pc,a,n in rows for k in range(0,n,8)]
    assert beats(native)==beats(writes),'ordered writes differ'
    for pc,a,n in native:
        assert bytes(bus.bytes[a+k] for k in range(n))==bytes(uc.mem_read(a,n)),hex(a)
    get=lambda a,n=8:int.from_bytes(bytes(bus.bytes[a+k] for k in range(n)),'little')
    # Readable list invariants cover every populated index and both link ends.
    head,tail=get(storage+0x20),get(storage+0x28)
    cells=[]
    cursor=head
    while cursor:
        cells.append(cursor)
        cursor=get(cursor)
        assert len(cells)<=80
    assert len(cells)==80 and cells[-1]==tail
    assert [get(a+8) for a in cells]==list(range(1,81))
    assert get(storage)==0xD48D0 and get(storage+0x40)==80
    assert get(storage+0x30)==80 and get(storage+0x38)==0
    report=dict(status='PASS',cases=1,oracle='Unicorn exact original words plus readable 80-index list invariants',
        entry='0x229dc',end=hex(f.pc),capacity=80,writes=len(native),
        all_gpr_simd_sp_pc_nzcv_ordered_writes_and_memory_equal=True,
        source_checkpoint=str(source_checkpoint),explicit_test_input=dict(storage=hex(storage),stack=hex(stack),fill='cc'))
    output.mkdir(parents=True,exist_ok=True)
    (output/'oracle-checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('payload','source-checkpoint','artifact-root','map-directory','output'):
        p.add_argument('--'+n,required=True,type=Path)
    check(**vars(p.parse_args()))
