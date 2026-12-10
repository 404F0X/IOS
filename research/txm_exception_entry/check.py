"""One new LAB exception handoff: real SVC interrupt versus entry service."""
import argparse
import ctypes as C
import importlib.util
import json
from pathlib import Path
import subprocess
import sys

from entry import (EntryArch, EntryStop, LabContext, SEMANTICS, SVC, B,
                   VBAR, SPSR, ESR, ELR, ASPSR, deliver_svc, resume_receiver, image_read)
from panic_target import images
from receiver_adapter import load_abi

spec = importlib.util.spec_from_file_location('old_receiver_word_oracle', Path(__file__).resolve().parents[1] / 'txm_sptm_panic/check.py')
old = importlib.util.module_from_spec(spec)
spec.loader.exec_module(old)
import unicorn
from unicorn import arm64_const as A

CPU, USER_SP, MONITOR_SP = 0x180000, 0x40000, 0x244000
BOUNDARY = B + 0x619a4


class Reference(C.Structure):
    _fields_ = [(name, C.c_uint64) for name in ('pc', 'sp', 'pstate', 'spsr', 'elr', 'esr', 'aspsr')]


class RawSVC(old.Original):
    """Unicorn raises the real SVC interrupt; C supplies the explicit GXF hook."""
    def __init__(self, *args, reference, **kwargs):
        super().__init__(*args, **kwargs)
        self.reference = reference
        self.traps = []
        self.u.hook_add(unicorn.UC_HOOK_INTR, self.interrupt)

    def interrupt(self, u, number, _):
        next_pc = u.reg_read(A.UC_ARM64_REG_PC)
        assert number == 2 and next_pc == SVC + 4, (number, hex(next_pc))
        word = int.from_bytes(bytes(u.mem_read(next_pc - 4, 4)), 'little')
        c, r = self.arch.context, Reference()
        assert self.reference.lab_entry(word, next_pc, c.pstate, self.arch.registers[VBAR],
            self.arch.banks[1], c.sctlr_el1, self.arch.registers[ASPSR], C.byref(r)) == 0
        self.arch.registers.update({SPSR: r.spsr, ESR: r.esr, ELR: r.elr, ASPSR: r.aspsr})
        self.arch.banks[0] = u.reg_read(A.UC_ARM64_REG_SP)
        self.arch.spsel, c.user, c.pstate = 1, False, r.pstate
        u.reg_write(A.UC_ARM64_REG_SP, r.sp)
        u.reg_write(A.UC_ARM64_REG_NZCV, r.pstate & 0xf0000000)
        u.reg_write(A.UC_ARM64_REG_PC, r.pc)
        self.traps.append(dict(interrupt=number, next_pc=hex(next_pc),
                               entry={n:hex(getattr(r,n)) for n,_ in r._fields_}))


def check(root, output):
    output.mkdir(parents=True, exist_ok=True)
    sources, abi = images(root), load_abi(root)
    receipt = json.loads((output / 'map/source-receipt.json').read_text())
    code = {int(w[0],16):bytes.fromhex(w[1]) for f in receipt['functions'] for w in f['words']}
    code[SVC] = image_read(sources, SVC, 4)
    compile_result = subprocess.run(['cc','-shared','-fPIC','-O0','-Wall','-Wextra','-Werror',
        '-o',str(output/'reference.so'),str(Path(__file__).with_name('reference.c'))],
        capture_output=True,text=True,timeout=30)
    assert compile_result.returncode == 0, compile_result.stderr
    reference = C.CDLL(str(output/'reference.so'))
    reference.lab_entry.argtypes = [C.c_uint32] + [C.c_uint64]*6 + [C.POINTER(Reference)]
    reference.lab_entry.restype = C.c_int
    identities = (object(), object())

    def fixture():
        bus = old.Bus(sources, dict(code), {})
        bus.put(CPU, bytes([0xa5])*0x1000)
        bus.put(MONITOR_SP-16, bytes([0xa5])*16)
        bus.put(CPU+0x428,MONITOR_SP.to_bytes(8,'little'))
        frame = abi.Frame()
        frame.pc,frame.sp = B+0x6b8bc,MONITOR_SP
        context = LabContext(SEMANTICS,'LAB','SPTM',False,0x3c5,1<<44,
            dict(pan=True,ssbs=True,mte=False,nmi=False),bus,*identities,True)
        registers = {VBAR:0, SPSR:0x1111, ESR:0x2222, ELR:0x3333, ASPSR:0x40,
                     's3_6_c15_c11_1':CPU}
        arch = EntryArch(code,registers,{0:USER_SP,1:MONITOR_SP},spsel=1,context=context)
        return bus,arch,frame

    bus,arch,frame = fixture()
    other,other_arch,other_frame = fixture()
    engine = abi.Native(bus,arch,frame,output/'map/map.so')
    stop = engine.run(B+0x6b8c8)
    old.Original(other,other_arch,other_frame,B+0x6b8c8).run()
    assert stop is None and old.architectural(frame)==old.architectural(other_frame)
    assert arch.registers==other_arch.registers and arch.registers[VBAR]==B+0x64000
    assert bus.memory==other.memory and bus.accesses==other.accesses
    writer_events = list(arch.events)

    for f,a in ((frame,arch),(other_frame,other_arch)):
        f.x[:] = [0x1000+i for i in range(31)]
        f.x[0],f.x[16] = 0x50000,0xfe00000000
        for i,q in enumerate(f.q):q[:] = bytes([i])*16
        f.pc,f.sp,f.nzcv = SVC,USER_SP,10
        a.spsel,a.context.user,a.context.pstate = 0,True,0xa00013c0
    bus.accesses,other.accesses = [],[]
    original_frame,original_memory,original_registers = bytes(frame),dict(bus.memory),dict(arch.registers)
    rejected = []
    for mode in ('missing-context','unbound-vbar'):
        context,events = arch.context,arch.events
        if mode=='missing-context':arch.context=None
        else:arch.events=[]
        try:
            deliver_svc(bus,arch,frame)
            raise AssertionError(mode)
        except EntryStop as exc:
            rejected.append(dict(case=mode,stop=exc.args,pc=hex(frame.pc)))
        finally:
            arch.context,arch.events=context,events
        assert bytes(frame)==original_frame and bus.memory==original_memory
        assert arch.registers==original_registers and arch.spsel==0 and context.user

    event = deliver_svc(bus,arch,frame)
    at_entry = bytes(frame).hex()
    assert bus.memory==original_memory and list(frame.x)==list(other_frame.x)
    assert arch.registers[SPSR]==0xa00013c0 and arch.registers[ELR]==SVC+4
    assert arch.registers[ESR]==0x56000000 and frame.pc==B+0x64400
    result = resume_receiver(bus,arch,frame,BOUNDARY,artifact_root=root,map_directory=output/'map')
    other.code[SVC]=code[SVC]
    raw = RawSVC(other,other_arch,other_frame,BOUNDARY,reference=reference)
    raw.run()
    other_arch.context.pstate = (other_arch.context.pstate & ~0xf0000000) | (int(other_frame.nzcv)<<28)
    assert result['reached_boundary'] and frame.pc==BOUNDARY and raw.failure is None
    assert old.architectural(frame)==old.architectural(other_frame)
    assert bus.memory==other.memory and bus.accesses==other.accesses
    assert arch.registers==other_arch.registers and arch.banks==other_arch.banks
    assert arch.context.pstate==other_arch.context.pstate and arch.spsel==other_arch.spsel==1
    assert arch.context.mmu_identity is identities[0] and arch.context.key_identity is identities[1]
    assert arch.registers[ASPSR]==0x41 and len(raw.traps)==1
    assert bus.peek(MONITOR_SP-16,16)==original_frame[8*8:10*8]
    report = dict(status='PASS', words=22, raw_svc_traps=raw.traps,
        source_frame=original_frame.hex(), delivered_frame=at_entry, final_frame=bytes(frame).hex(),
        next_pc=hex(frame.pc), rejected=rejected, event=event, vbar_writer=writer_events,
        register_bank={k:hex(v) for k,v in arch.registers.items()}, pstate=hex(arch.context.pstate),
        accesses=bus.accesses, blocks=old.blocks(bus.memory),
        source_bindings=dict(svc=dict(pc=hex(SVC),word=code[SVC].hex()),
            vbar_writer=dict(pc=hex(B+0x6b8c4),word=code[B+0x6b8c4].hex())),
        scope='explicit LAB SPTM EL0 finite view; QEMU A64 exception PSTATE profile and pinned m1n1 bank routing; no M4 hardware/GXF/PAC/key claim; stopped before old FE body')
    (output/'checks.json').write_text(json.dumps(report,indent=2))
    print(json.dumps(dict(status='PASS',new_cases=3,words=22,next_pc=hex(frame.pc),esr=hex(arch.registers[ESR]),elr=hex(arch.registers[ELR]))))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--artifact-root',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    check(args.artifact_root,args.output)
