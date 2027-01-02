"""Bulk execution of already-bound KC words; the hook only observes the CPU.

The caller installs its domain/fetch-journal hooks first and materializes every
supported word plus any pending destination's first word. This module neither
binds memory nor supplies architectural state. `supported` contains offsets from
code.runtime (absolute PCs are also accepted); raw_fetch_records is the number
of new journal records, including an observed but unretired boundary word.
"""
from __future__ import annotations
import operator
import unicorn as uc
from unicorn import arm64_const as A
import sptm_xnu_slide_check as prior

SIGNING=prior.SIGNING
PACIBSP=0xd503237f
RETAB=0xd65f0fff

def run(d,code,supported,events,limit,call_offset=None):
    limit=operator.index(limit)
    if limit<0:raise ValueError('negative instruction budget')
    cpu=d.cpu;runtime=code.runtime
    fetch_start=len(d.pac_fetches)
    def result(status,instructions):
        pc=cpu.reg_read(A.UC_ARM64_REG_PC)
        return dict(status=status,stop=pc,
            strict=[]if status==0 else[[status,pc,pc if status==4 else 0,0]],
            instructions=instructions,raw_fetch_records=len(d.pac_fetches)-fetch_start,
            returned=status==0)
    if not limit:return result(6,0)
    words={pc if pc>=runtime else runtime+pc:None for pc in supported}
    for pc in words:words[pc]=int.from_bytes(d.main_words[pc],'little')
    entered=0;last_pc=None;last_word=None;pending=None;boundary=False
    def finish_pending(next_pc):
        nonlocal pending
        if pending is None:return
        pc,word,kind,operand,carrier=pending
        if kind in(17,18):
            value=cpu.reg_read(A.UC_ARM64_REG_LR)if kind==17 else next_pc
            events.append(prior.stacks.dt.event(d,pc,kind,operand,carrier,value))
        else:
            events.append(dict(pc=pc,kind=kind,word=word,operand=operand,
                input_pointer=carrier,value=cpu.reg_read(A.UC_ARM64_REG_X17),
                execution='actual retained-CPU bound KC signing word'))
        pending=None
    def observe(machine,pc,size,_):
        nonlocal entered,last_pc,last_word,pending,boundary
        # The previous word has retired even if this next PC is unsupported.
        finish_pending(pc)
        if (last_pc is not None and call_offset is not None and last_pc-runtime==call_offset)or pc not in words:
            boundary=True;machine.emu_stop();return
        word=words[pc];entered+=1;last_pc=pc;last_word=word
        if word in SIGNING:
            pending=(pc,word,SIGNING[word],machine.reg_read(A.UC_ARM64_REG_X16),machine.reg_read(A.UC_ARM64_REG_X17))
        elif word in(PACIBSP,RETAB):
            pending=(pc,word,17 if word==PACIBSP else 18,
                     machine.reg_read(A.UC_ARM64_REG_LR),machine.reg_read(A.UC_ARM64_REG_SP))
    handle=cpu.hook_add(uc.UC_HOOK_CODE,observe)
    try:
        cpu.emu_start(cpu.reg_read(A.UC_ARM64_REG_PC),0,count=limit)
        # On a normal count stop the final entered word has also retired.
        # On exception this is deliberately skipped: a faulting PAC/RETAB has
        # no successful post-event. The finally block still removes the hook.
        finish_pending(cpu.reg_read(A.UC_ARM64_REG_PC))
    finally:
        cpu.hook_del(handle)
    if last_pc is not None and call_offset is not None and last_pc-runtime==call_offset:
        return result(4,entered)
    if last_word==RETAB:return result(0,entered)
    if boundary:return result(4,entered)
    if entered!=limit:
        raise RuntimeError(('bulk execution stopped outside budget/boundary',entered,limit,
                            cpu.reg_read(A.UC_ARM64_REG_PC)))
    return result(6,entered)

def _probe(out):
    """Small fresh CPUs only; compare PAC event shapes to existing providers."""
    import json
    from pathlib import Path
    from types import SimpleNamespace
    out=Path(out);out.mkdir(parents=True,exist_ok=True)
    base=0x10000
    tests=[
        ('zero',{0:PACIBSP,4:0xd503201f},{0},0,None,6,0),
        ('normal-budget',{0:0xd503201f,4:0xd503201f,8:0xd503201f},{0,4,8},2,None,6,2),
        ('four-signers-count',{0:0xd503211f,4:0xd503215f,8:0xdac10a11,12:0xdac10e11,16:0xd503201f},{0,4,8,12},4,None,6,4),
        ('four-signers-boundary',{0:0xd503211f,4:0xd503215f,8:0xdac10a11,12:0xdac10e11,16:0xd503201f},{0,4,8,12},9,None,4,4),
        ('PAC-last-budget',{0:0xd503211f,4:0xd503201f},{0,4},1,None,6,1),
        ('return-count',{0:PACIBSP,4:0xd503201f,8:RETAB,0x40:0xd503201f},{0,4,8},3,None,0,3),
        ('return-boundary',{0:PACIBSP,4:0xd503201f,8:RETAB,0x40:0xd503201f},{0,4,8},9,None,0,3),
        ('call-count',{0:0x94000004,0x10:0xd503201f},{0,0x10},1,0,4,1),
        ('call-boundary',{0:0x94000004,0x10:0xd503201f},{0,0x10},9,0,4,1),
        ('internal-BL-RET',{0:0x94000004,4:0x91000400,8:0x14000006,0x10:0xd65f03c0,0x20:0xd503201f},{0,4,8,0x10},20,None,4,4),
        ('internal-RETAB',{0:0x94000004,4:0x91000400,8:0x14000006,0x10:PACIBSP,0x14:RETAB,0x20:0xd503201f},{0,4,8,0x10,0x14},20,None,4,5),
    ]
    def cpu_for(word_map):
        cpu=uc.Uc(uc.UC_ARCH_ARM64,uc.UC_MODE_ARM);cpu.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX)
        cpu.mem_map(base,0x1000);cpu.mem_map(0x200000,0x1000)
        # Explicit fresh diagnostic controls permit architectural PAC at EL1.
        cpu.cpr_write(3,6,1,1,0,0x30431);cpu.cpr_write(3,4,1,1,0,0x30080000000)
        cpu.reg_write(A.UC_ARM64_REG_PSTATE,0x600003c5)
        for n in range(8):cpu.cpr_write(3,0,2,1+n//4,n%4,0x123456789abc0000+n)
        cpu.cpr_write(3,0,1,0,0,cpu.cpr_read(3,0,1,0,0)|(1<<31)|(1<<30)|(1<<27)|(1<<13))
        cpu.reg_write(A.UC_ARM64_REG_SP,0x200800)
        cpu.reg_write(A.UC_ARM64_REG_LR,base+0x40)
        cpu.reg_write(A.UC_ARM64_REG_X16,0x200400);cpu.reg_write(A.UC_ARM64_REG_X17,0x12345678)
        cpu.reg_write(A.UC_ARM64_REG_PC,base)
        words={base+off:word.to_bytes(4,'little')for off,word in word_map.items()}
        for pc,raw in words.items():cpu.mem_write(pc,raw)
        d=SimpleNamespace(cpu=cpu,main_words=words,pac_fetches=[])
        def journal(machine,pc,size,_):d.pac_fetches.append(dict(pc=pc))
        cpu.hook_add(uc.UC_HOOK_CODE,journal)
        return d,SimpleNamespace(runtime=base)
    rows=[]
    for name,word_map,supported,limit,call,status,instructions in tests:
        d,code=cpu_for(word_map);events=[]
        try:result=run(d,code,supported,events,limit,call)
        except Exception as error:raise RuntimeError(('fresh probe case',name))from error
        assert(result['status'],result['instructions'])==(status,instructions),(name,result)
        ref,ref_code=cpu_for(word_map);expected=[];last=None
        for j in range(limit):
            pc=ref.cpu.reg_read(A.UC_ARM64_REG_PC)
            if pc-base not in supported:break
            word=word_map[pc-base]
            if word in SIGNING:
                _,event=prior.signing(ref,ref_code,SIGNING[word],pc,ref.cpu.reg_read(A.UC_ARM64_REG_X16),ref.cpu.reg_read(A.UC_ARM64_REG_X17));expected.append(event)
            elif word==PACIBSP:
                _,event=prior.pac(ref,ref_code,pc,ref.cpu.reg_read(A.UC_ARM64_REG_LR),ref.cpu.reg_read(A.UC_ARM64_REG_SP));expected.append(event)
            elif word==RETAB:
                lr,sp=ref.cpu.reg_read(A.UC_ARM64_REG_LR),ref.cpu.reg_read(A.UC_ARM64_REG_SP)
                ref.cpu.emu_start(pc,0,count=1)
                expected.append(prior.stacks.dt.event(ref,pc,18,lr,sp,ref.cpu.reg_read(A.UC_ARM64_REG_PC)))
            else:ref.cpu.emu_start(pc,0,count=1)
            last=pc
            if call is not None and pc-base==call:break
        assert events==expected,(name,events,expected)
        registers=[getattr(A,'UC_ARM64_REG_X'+str(n))for n in range(29)]+[A.UC_ARM64_REG_FP,A.UC_ARM64_REG_LR,A.UC_ARM64_REG_SP,A.UC_ARM64_REG_PC,A.UC_ARM64_REG_PSTATE]
        assert all(d.cpu.reg_read(reg)==ref.cpu.reg_read(reg)for reg in registers),name
        # A later provider execution must not reach the bulk observer.
        before=len(events)
        if name=='PAC-last-budget':d.cpu.emu_start(base,0,count=1);assert len(events)==before
        rows.append(dict(name=name,result=result,events=events,prior_events_equal=True,full_GPR_SP_PC_PSTATE_equal=True))
    # A real guest exception must remove the observer as well.
    d,code=cpu_for({0:0,4:0xd503211f});events=[]
    try:run(d,code,{0,4},events,2)
    except uc.UcError:pass
    else:raise AssertionError('expected real UDF exception')
    d.cpu.emu_start(base+4,0,count=1);assert not events
    checks=dict(result='PASS_FRESH_CPU_BULK_OBSERVER',unicorn=uc.__version__,cases=rows,
                exception_cleanup=True,main_guest_words_executed=0)
    (out/'checks.json').write_text(json.dumps(checks,indent=2)+'\n')
    print(checks['result'],len(rows),'cases, actual PAC and return events equal prior providers')

if __name__=='__main__':
    import argparse
    from pathlib import Path
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--probe-output',type=Path,default=Path(__file__).resolve().parents[4]/'xnu-bulk-probe')
    _probe(parser.parse_args().probe_output)
