"""Execute the real caller MOV/BL into the full initializer's strict PAC entry.

Only the two newly executed caller words run in Unicorn.  The original
PACIBSP is observed at its PC, never replaced with a hint or a signed-LR
fixture.  Existing field-block/AFPP results are inputs, not repeated tests.
"""
import argparse
import ctypes as C
from dataclasses import dataclass,field
import json
from pathlib import Path
import sys
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE
from unicorn.arm64_const import *

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'ane_worker'))
import check as worker
from initializer_build import INITIALIZER,CALLER,CALL_BLOCK,WINDOWS


@dataclass
class InitializerArchitecture:
    """AP architecture is independent of the saved RTKit worker architecture.

    The required APIB/effective key, PAuth feature and routing state have no
    supplied AP producer.  Reject before modifying LR or guest memory.
    """
    requests:list=field(default_factory=list)
    stack_pointer:int=0

    def capture_active_sp(self,frame):
        self.stack_pointer=int(frame.sp)

    def operation(self,pc,word,a,b):
        self.requests.append(dict(pc=hex(pc),word=hex(word),pointer=hex(a),modifier=hex(b)))
        raise KeyError('AP PAuth architecture/effective APIB context is required')


def check(payload,source_checkpoint,artifact_root,map_directory,output):
    saved=json.loads(source_checkpoint.read_text())
    assert saved['frame']['pc']=='0xfffffe0008f05cb4'
    bus=worker.WorkerMemory(payload.read_bytes())
    for row in saved['ram']:
        bus.put(int(row['address'],16),bytes.fromhex(row['data']))
    before=dict(bus.bytes)
    abi=worker.handler_adapter.load_abi(artifact_root)
    frame=abi.Frame()
    frame.x[:]=[0x100+n for n in range(31)]
    C.memset(C.addressof(frame.q),0xA5,C.sizeof(frame.q))
    # Real caller 30c8 copies entry X0 (driver) into callee-saved X19.
    # The staged call-block ABI supplies this sole live argument, never X21/W20.
    frame.pc,frame.sp,frame.x[19]=CALL_BLOCK,int(saved['frame']['sp'],16),0x290000
    frame.nzcv=0xA
    arch=InitializerArchitecture()
    receipt=json.loads((map_directory/'source-receipt.json').read_text())
    words={int(w[0],16):w for f in receipt['functions'] for w in f['words']}
    for start,end in WINDOWS:
        assert all(a in words for a in range(start,end,4))
    assert words[CALLER][2]=='pacibsp'
    assert words[0xFFFFFE0008EB30C8][2:]==['mov','x19, x0']
    assert words[CALL_BLOCK][2:]==['mov','x0, x19']
    assert words[CALL_BLOCK+4][2:]==['bl','#0xfffffe0008eb1308']
    assert words[INITIALIZER][1]=='7f2303d5'
    # Observe original words until the unbound architectural instruction.
    uc=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    uc.ctl_set_cpu_model(UC_CPU_ARM64_MAX)
    for page in sorted({a&~0xFFF for a in (CALL_BLOCK,INITIALIZER)}):
        uc.mem_map(page,0x1000)
    for a in (CALL_BLOCK,CALL_BLOCK+4,INITIALIZER):
        uc.mem_write(a,bytes.fromhex(words[a][1]))
    regs=list(range(UC_ARM64_REG_X0,UC_ARM64_REG_X0+29))+[UC_ARM64_REG_X29,UC_ARM64_REG_X30]
    for reg,value in zip(regs,frame.x):uc.reg_write(reg,int(value))
    uc.reg_write(UC_ARM64_REG_SP,frame.sp)
    uc.reg_write(UC_ARM64_REG_PSTATE,frame.nzcv<<28|4)
    for n in range(32):
        uc.reg_write(UC_ARM64_REG_Q0+n,int.from_bytes(bytes(frame.q[n]),'little'))
    observed=[]
    def before_word(u,pc,size,user):
        observed.append(hex(pc))
        if pc==INITIALIZER:u.emu_stop()
    uc.hook_add(UC_HOOK_CODE,before_word)
    uc.emu_start(CALL_BLOCK,INITIALIZER+4,count=10)
    stop=worker.handler_adapter.run(bus,arch,frame,artifact_root=artifact_root,map_directory=map_directory)
    assert observed==[hex(CALL_BLOCK),hex(CALL_BLOCK+4),hex(INITIALIZER)]
    assert frame.error==3 and frame.detail==0xD503237F
    assert frame.pc==uc.reg_read(UC_ARM64_REG_PC)==INITIALIZER
    assert list(frame.x)==[uc.reg_read(r) for r in regs]
    assert frame.sp==uc.reg_read(UC_ARM64_REG_SP)
    assert frame.nzcv==((uc.reg_read(UC_ARM64_REG_PSTATE)>>28)&15)
    assert all(bytes(frame.q[n])==uc.reg_read(UC_ARM64_REG_Q0+n).to_bytes(16,'little') for n in range(32))
    assert frame.x[0]==frame.x[19]==0x290000 and frame.x[30]==CALL_BLOCK+8
    assert frame.x[20]==0x114 and frame.x[21]==0x115
    assert before==bus.bytes and not bus.accesses and not bus.events
    assert arch.requests==[dict(pc=hex(INITIALIZER),word='0xd503237f',
        pointer=hex(CALL_BLOCK+8),modifier=hex(frame.sp))]
    output.mkdir(parents=True,exist_ok=True)
    cp=worker.checkpoint(frame,arch,bus)
    cp['initializer']=dict(source_checkpoint=str(source_checkpoint),entry=hex(CALL_BLOCK),
        driver='0x290000',original_ap_frame=saved['frame'],native_stop=stop,
        argument_provenance='caller30c8 X19=entryX0;3160 X0=X19;3164 BL1308',
        explicit_inputs=['call-block X19=driver pointer','AP stack from saved AP Frame',
            'other GPR/SIMD/NZCV sentinel values, unused before missing PAC'],
        full_initializer_returned=False,mode_publication_reached=False)
    (output/'checkpoint.json').write_text(json.dumps(cp,indent=2)+'\n')
    (output/'trace.json').write_text(json.dumps(dict(instructions=observed,
        architecture_requests=arch.requests,accesses=bus.accesses,events=bus.events),indent=2)+'\n')
    report=dict(status='PASS',cases=1,entry=hex(CALL_BLOCK),stop_pc=hex(frame.pc),
        actual_initializer_entry=hex(INITIALIZER),stop_word='0xd503237f PACIBSP',
        reason='missing actual AP PAuth controls, routing and effective APIB context',
        driver=hex(frame.x[0]),link_register=hex(frame.x[30]),stack=hex(frame.sp),
        x21_w20_produced=False,staged_x21_w20_inputs=False,memory_writes=0,
        original_ap_frame_resumed=False,mode_publication_reached=False,
        oracle='two newly executed original caller words vs Unicorn; PAC observed but not executed; all GPR/SIMD/SP/PC/NZCV and unchanged RAM equal',
        map_new_instructions=receipt['new_instructions'],new_isa_semantics=0,
        full_initializer_words=(WINDOWS[0][1]-INITIALIZER)//4,
        caller_prefix_words=(WINDOWS[1][1]-CALLER)//4,
        old_mode_and_afpp_cases_reexecuted=False)
    (output/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('payload','source-checkpoint','artifact-root','map-directory','output'):
        p.add_argument('--'+n,required=True,type=Path)
    check(**vars(p.parse_args()))
