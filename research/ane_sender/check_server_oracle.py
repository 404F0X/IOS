"""New heap-region production and server-only ISA versus exact original words."""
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


def check(payload,source_checkpoint,artifact_root,map_directory,output,boot_words_only=False):
    raw=payload.read_bytes()
    saved=json.loads(source_checkpoint.read_text())
    results=[]
    cases=(('real-boot-default-words','descriptor-movi-all-ones') if boot_words_only else
           ('real-heap-add-region','server-movi-d1','base-movi-q0',
            'ccmn-ne-overflow','ccmn-eq-immediate'))
    for case in cases:
        bus=worker.WorkerMemory(raw)
        for r in saved['ram']:
            bus.put(int(r['address'],16),bytes.fromhex(r['data']))
        f=load_frame(worker.handler_adapter.load_abi(artifact_root),saved)
        arch=WorkerState(**saved['architecture'])
        f.sp=0x742F00
        f.x[:]=[0x100+n for n in range(31)]
        f.x[30]=0x400B00
        f.nzcv=0
        ctypes.memset(ctypes.addressof(f.q),0xAA,ctypes.sizeof(f.q))
        if case=='real-boot-default-words':
            bus.put(0x750000,bytes([0xCC])*0x400)
            f.pc,f.x[0],end=0x1CB78,0x750000,0x1CBB4
        elif case=='descriptor-movi-all-ones':
            f.pc,end=0xC3BC,0xC3C0
        elif case=='real-heap-add-region':
            assert not any(0x800000<=a<0xA00000 for a in bus.bytes)
            bus.put(0x800000,bytes([0xCC])*0x200000)
            f.pc,f.x[0],f.x[1],f.x[2]=0x99F98,0x600000,0x800000,0x200000
            end=0x400B00
        elif case=='server-movi-d1':
            f.pc,end=0x87E78,0x87E7C
        elif case=='base-movi-q0':
            f.pc,end=0x87C78,0x87C7C
        else:
            f.pc,end=0x9A088,0x9A08C
            f.x[11]=0x7FFFFFFF
            f.nzcv=4 if case=='ccmn-eq-immediate' else 0
        start=int(f.pc)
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
        uc.reg_write(UC_ARM64_REG_PSTATE,arch.daif|4|(int(f.nzcv)<<28))
        uc.reg_write(UC_ARM64_REG_SP,f.sp)
        uc.reg_write(UC_ARM64_REG_CPACR_EL1,arch.cpacr_el1)
        for n in range(32):
            uc.reg_write(UC_ARM64_REG_Q0+n,int.from_bytes(bytes(f.q[n]),'little'))
        writes=[]
        uc.hook_add(UC_HOOK_MEM_WRITE,lambda u,access,a,n,value,user:writes.append((u.reg_read(UC_ARM64_REG_PC),a,n)))
        uc.emu_start(start,end,count=100000)
        stop=worker.handler_adapter.run(bus,arch,f,artifact_root=artifact_root,map_directory=map_directory,boundary=end)
        assert not f.error and f.pc==uc.reg_read(UC_ARM64_REG_PC)==end,(case,stop,hex(f.pc))
        assert list(f.x)==[uc.reg_read(r) for r in regs],case
        assert f.sp==uc.reg_read(UC_ARM64_REG_SP),case
        assert f.nzcv==((uc.reg_read(UC_ARM64_REG_PSTATE)>>28)&15),case
        assert all(bytes(f.q[n])==uc.reg_read(UC_ARM64_REG_Q0+n).to_bytes(16,'little') for n in range(32)),case
        native=[(a[1],a[2],a[3]) for a in bus.accesses if a[0]=='w']
        def beats(rows):
            return [(pc,a+k,min(8,n-k)) for pc,a,n in rows for k in range(0,n,8)]
        assert (beats(native)==beats(writes) if boot_words_only else native==writes),(case,'write sequence')
        for pc,a,n in native:
            assert bytes(bus.bytes[a+k] for k in range(n))==bytes(uc.mem_read(a,n)),(case,hex(a))
        results.append(dict(fragment=case,entry=hex(start),end=hex(end),writes=len(native),all_gpr_simd_sp_pc_nzcv_write_sequence_and_memory_equal=True))
    report=dict(status='PASS',cases=1,oracle='Unicorn exact original words',fragments=results)
    output.mkdir(parents=True,exist_ok=True)
    (output/('boot-oracle-checks.json' if boot_words_only else 'oracle-checks.json')).write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('payload','source-checkpoint','artifact-root','map-directory','output'):
        p.add_argument('--'+n,required=True,type=Path)
    p.add_argument('--boot-words-only',action='store_true')
    check(**vars(p.parse_args()))
