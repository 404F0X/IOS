"""New IRQ constructor and register-mask behavior versus original Unicorn words."""
import argparse
import ctypes
import json
from pathlib import Path
import struct
import sys
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_WRITE
from unicorn.arm64_const import *

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'ane_worker'))
import check as worker
from check_accounting import load_frame
from machine import WorkerState


def check(payload,source_checkpoint,artifact_root,map_directory,output):
    raw=payload.read_bytes()
    saved=json.loads(source_checkpoint.read_text())
    rows=[]
    for case in ('full-irq-constructor','irq-mask-word'):
        bus=worker.WorkerMemory(raw)
        for r in saved['ram']:
            bus.put(int(r['address'],16),bytes.fromhex(r['data']))
        f=load_frame(worker.handler_adapter.load_abi(artifact_root),saved)
        arch=WorkerState(**saved['architecture'])
        f.x[:]=[0x100+n for n in range(31)]
        f.sp=0x743000
        f.x[30]=0x400A00
        f.nzcv=0
        ctypes.memset(ctypes.addressof(f.q),0,ctypes.sizeof(f.q))
        if case=='full-irq-constructor':
            bus.put(0x770000,bytes(0x50))
            bus.put(0x770100,b'ANE bounded IRQ manager\0')
            bus.put(0x5085D8,bytes(8))
            f.pc,f.x[0],f.x[1],f.x[2]=0x8ACC,0x770000,0x770100,0
        else:
            # Exact scalar helper reached for translated IRQ 0x10068.
            bus.put(0xD9F70,bytes(0x60))
            for a,v in ((0xD9F78,0x790000),(0xD9FB0,0x780000),(0xD9FB8,0x780008)):
                bus.put(a,struct.pack('<Q',v))
            bus.put(0x780000,struct.pack('<I',0xFFFFFFFF)+bytes(12))
            bus.put(0x790000,bytes(0x2000))
            f.pc,f.x[0],f.x[1],f.x[2]=0x976B8,0xD9F70,0x10068,0
        uc=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
        uc.ctl_set_cpu_model(UC_CPU_ARM64_MAX)
        pages=set(range(0,0xD4000,0x1000))|{a&~0xFFF for a in bus.bytes}
        for p in sorted(pages):
            uc.mem_map(p,0x1000)
        uc.mem_write(0,raw[0x4000:0xD8000])
        for r in worker.checkpoint(f,arch,bus)['ram']:
            uc.mem_write(int(r['address'],16),bytes.fromhex(r['data']))
        regs=list(range(UC_ARM64_REG_X0,UC_ARM64_REG_X0+29))+[UC_ARM64_REG_X29,UC_ARM64_REG_X30]
        for reg,value in zip(regs,f.x):
            uc.reg_write(reg,int(value))
        uc.reg_write(UC_ARM64_REG_PSTATE,(arch.daif|4))
        uc.reg_write(UC_ARM64_REG_SP,f.sp)
        uc.reg_write(UC_ARM64_REG_CPACR_EL1,arch.cpacr_el1)
        writes=[]
        uc.hook_add(UC_HOOK_MEM_WRITE,lambda u,access,a,n,value,user:writes.append((u.reg_read(UC_ARM64_REG_PC),a,n)))
        uc.emu_start(f.pc,0x400A00,count=100000)
        stop=worker.handler_adapter.run(bus,arch,f,artifact_root=artifact_root,
                                        map_directory=map_directory,boundary=0x400A00)
        assert f.error==0 and f.pc==uc.reg_read(UC_ARM64_REG_PC)==0x400A00,(case,stop,hex(f.pc))
        assert list(f.x)==[uc.reg_read(r) for r in regs],case
        assert f.sp==uc.reg_read(UC_ARM64_REG_SP),case
        native=[(a[1],a[2],a[3]) for a in bus.accesses if a[0]=='w']
        def merge(beats):
            result=[]
            for pc,a,n in beats:
                if result and result[-1][0]==pc and result[-1][1]+result[-1][2]==a:
                    result[-1]=(pc,result[-1][1],result[-1][2]+n)
                else:
                    result.append((pc,a,n))
            return result
        expected,actual=merge(native),merge(writes)
        # DC ZVA is a block effect. Unicorn reports its internal byte writes
        # (including repeat writes) rather than the adapter's block callback.
        # Compare the exact byte set for ZVA and the ordered remaining stores.
        zva=0x93588
        ez={a+k for pc,a,n in native if pc==zva for k in range(n)}
        az={a+k for pc,a,n in writes if pc==zva for k in range(n)}
        assert ez==az,(case,'ZVA byte-set mismatch',len(ez),len(az))
        expected=merge([b for b in native if b[0]!=zva])
        actual=merge([b for b in writes if b[0]!=zva])
        assert expected==actual,(case,'instruction write-order mismatch',len(expected),len(actual),
            next(((e,a) for e,a in zip(expected,actual) if e!=a),None))
        for pc,a,n in native:
            assert bytes(bus.bytes[a+k] for k in range(n))==bytes(uc.mem_read(a,n)),(case,hex(a))
        rows.append(dict(case=case,writes=len(writes),all_gpr_sp_pc_and_final_written_bytes_equal=True))
    report=dict(status='PASS',cases=2,oracle='Unicorn exact original instructions',results=rows)
    output.mkdir(parents=True,exist_ok=True)
    (output/'oracle-checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('payload','source-checkpoint','artifact-root','map-directory','output'):
        p.add_argument('--'+n,required=True,type=Path)
    check(**vars(p.parse_args()))
