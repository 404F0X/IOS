"""One targeted original-word comparison of companion failure and done flag sites."""
import argparse
import json
from pathlib import Path
import sys
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_WRITE
from unicorn.arm64_const import *

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'ane_worker'))
import check as worker
from check_accounting import load_frame
from machine import WorkerState


def check(payload,source_checkpoint,producer_checkpoint,artifact_root,map_directory,output):
    raw=payload.read_bytes()
    initial=json.loads(source_checkpoint.read_text())
    recovered=json.loads(producer_checkpoint.read_text())
    results=[]
    for name,start,end in (('allocation-failure',0x3D3A4,0x3D3B8),
                           ('mandatory-server-consumer',0x407C8,0x291A4),
                           ('done-producer-block',0x416B8,0x416C4),
                           ('initial-flags-reset-word',0x3CD68,0x3CD6C)):
        saved=recovered if name=='mandatory-server-consumer' else initial
        bus=worker.WorkerMemory(raw)
        for r in saved['ram']:
            bus.put(int(r['address'],16),bytes.fromhex(r['data']))
        f=load_frame(worker.handler_adapter.load_abi(artifact_root),saved)
        arch=WorkerState(**saved['architecture'])
        f.pc=start
        if name!='mandatory-server-consumer':
            f.sp=0x743000
            f.x[19]=f.x[20]=0x220000
            f.x[24]=0x508828
        if name=='done-producer-block':
            f.sp=0x742F00  # The follow-up guard writes an outgoing stack arg.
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
        uc.reg_write(UC_ARM64_REG_PSTATE,(arch.daif|4|(int(f.nzcv)<<28)))
        uc.reg_write(UC_ARM64_REG_SP,f.sp)
        uc.reg_write(UC_ARM64_REG_CPACR_EL1,arch.cpacr_el1)
        for n in range(32):
            uc.reg_write(UC_ARM64_REG_Q0+n,int.from_bytes(bytes(f.q[n]),'little'))
        writes=[]
        uc.hook_add(UC_HOOK_MEM_WRITE,lambda u,access,a,n,value,user:writes.append((u.reg_read(UC_ARM64_REG_PC),a,n)))
        try:
            uc.emu_start(start,end,count=100000)
        except Exception as error:
            raise RuntimeError((name,hex(uc.reg_read(UC_ARM64_REG_PC)),str(error))) from error
        stop=worker.handler_adapter.run(bus,arch,f,artifact_root=artifact_root,map_directory=map_directory,boundary=end)
        if name=='done-producer-block':
            # Feed the target-produced done=1 into the real repeated-SET2
            # guard on the same isolated oracle memory, with block ABI X20.
            uc.emu_start(0x3EB44,0x291A4,count=100000)
            f.pc=0x3EB44
            stop=worker.handler_adapter.run(bus,arch,f,artifact_root=artifact_root,map_directory=map_directory,boundary=0x291A4)
            end=0x291A4
            assert f.x[2]==0x8CA
        assert f.error==0 and f.pc==uc.reg_read(UC_ARM64_REG_PC)==end,(name,stop,hex(f.pc))
        assert list(f.x)==[uc.reg_read(r) for r in regs],name
        assert f.sp==uc.reg_read(UC_ARM64_REG_SP),name
        assert f.nzcv==((uc.reg_read(UC_ARM64_REG_PSTATE)>>28)&15),name
        native=[(a[1],a[2],a[3]) for a in bus.accesses if a[0]=='w']
        assert native==writes,(name,'write sequence')
        for pc,a,n in native:
            assert bytes(bus.bytes[a+k] for k in range(n))==bytes(uc.mem_read(a,n)),(name,hex(a))
        results.append(dict(fragment=name,entry=hex(start),end=hex(end),writes=len(native),
            isolated_followup='3eb44 consumes produced done=1 and asserts line8ca' if name=='done-producer-block' else None,
            all_gpr_sp_pc_nzcv_write_sequence_and_memory_equal=True))
    report=dict(status='PASS',cases=1,oracle='Unicorn exact original words',fragments=results,
        scope='The done producer and initialization reset are isolated block/word comparisons. Continuous request remains on the null-server path with done=0.')
    output.mkdir(parents=True,exist_ok=True)
    (output/'oracle-checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('payload','source-checkpoint','producer-checkpoint','artifact-root','map-directory','output'):
        p.add_argument('--'+n,required=True,type=Path)
    check(**vars(p.parse_args()))
