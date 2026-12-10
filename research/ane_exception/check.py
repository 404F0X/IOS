"""New exception behavior only: consume accepted SVC checkpoint, never rerun SET2."""
import argparse
import ctypes
from dataclasses import asdict
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'ane'))
from check_handler import Memory
import handler_adapter
import adapter
from architecture import EL1State


class ExceptionMemory(Memory):
    def __init__(self, raw):
        super().__init__(raw)
        self.events = []

    def emit(self, row):
        assert row[0] == 'event' and row[2] == 3, row
        self.events.append(row)
        return True


def load_frame(abi, checkpoint):
    f = abi.Frame()
    saved = checkpoint['frame']
    f.x[:] = [int(v, 16) for v in saved['x']]
    f.pc, f.sp, f.nzcv = (int(saved[n], 16) for n in ('pc', 'sp', 'nzcv'))
    q = bytes.fromhex(saved['q'])
    assert len(q) == ctypes.sizeof(f.q)
    ctypes.memmove(ctypes.addressof(f.q), q, len(q))
    return f


def checkpoint_of(frame, arch, bus):
    result = dict(frame=dict(x=[hex(int(x)) for x in frame.x], pc=hex(frame.pc),
        sp=hex(frame.sp), nzcv=hex(frame.nzcv), q=bytes(frame.q).hex()),
        architecture=asdict(arch), ram=[])
    addresses = sorted(bus.bytes)
    cursor = 0
    while cursor < len(addresses):
        start, end = addresses[cursor], cursor + 1
        while end < len(addresses) and addresses[end] == addresses[end-1] + 1:
            end += 1
        result['ram'].append(dict(address=hex(start),
            data=bytes(bus.bytes[a] for a in addresses[cursor:end]).hex()))
        cursor = end
    return result


def check(payload, source_checkpoint, artifact_root, map_directory, output):
    raw = payload.read_bytes()
    saved = json.loads(source_checkpoint.read_text())
    abi = handler_adapter.load_abi(artifact_root)
    frame = load_frame(abi, saved)
    frame_address = ctypes.addressof(frame)
    assert frame.pc == 0x9B764 and saved['architecture'] == dict(daif=0x80, current_el=1, spsel=0)
    bus = ExceptionMemory(raw)
    for region in saved['ram']:
        bus.put(int(region['address'],16), bytes.fromhex(region['data']))
    original_x, original_q = list(frame.x), bytes(frame.q)
    original_sp, original_nzcv = int(frame.sp), int(frame.nzcv)
    context = 0x360000
    # Upstream context-buffer address and FP state remain explicit runtime inputs.
    bus.put(context, bytes([0xA5]) * 0x348)
    # Actual init code below computes this stack top from target ADR + literal.
    bus.put(0xEAA70, bytes([0xCC]) * 0x1000)
    arch = EL1State(sp_el0=original_sp, sp_el1=0, daif=0x80,
                    tpidrro_el0=context, cpacr_el1=0x300000, fpsr=0, fpcr=0)
    init = abi.Frame()
    init.x[:] = [0x100+n for n in range(31)]
    init.pc, init.sp = 0x94944, original_sp
    init_stops = []

    def run_init(boundary):
        stop = adapter.run(bus, arch, init, artifact_root=artifact_root,
                           map_directory=map_directory, boundary=boundary)
        assert init.error == 0 and init.pc == boundary, (stop,hex(init.pc),bus.failed_beat)
        init_stops.append(dict(pc=hex(init.pc), active_sp=hex(init.sp), spsel=arch.spsel))

    run_init(0x94960)       # Actual MSR SPSel,#1 selects the old bank, unused before MOV.
    run_init(0x94964)       # Actual MOV SP,X8 produces exception-stack bank value.
    arch.capture_active_sp(init)
    assert arch.sp_el1 == 0xEBA70
    run_init(0x94968)       # Actual MSR SPSel,#0 restores the caller bank.
    assert init.sp == original_sp and arch.spsel == 0
    init.pc = 0x949FC       # Independent real VBAR initialization block, explicit block ABI.
    run_init(0x94A0C)
    assert arch.vbar_el1 == 0x92800 and arch.daif == 0x80
    init_operations = list(arch.operations)
    marker = len(bus.accesses)
    # Execute architectural SVC semantics on the original, untouched sender Frame.
    word = int.from_bytes(raw[frame.pc+0x4000:frame.pc+0x4004], 'little')
    exception = arch.enter_svc(frame, word)
    assert (arch.elr_el1,arch.spsr_el1,arch.esr_el1) == (0x9B768,0x80000084,0x56000000)
    assert (frame.sp,frame.pc,arch.daif,arch.spsel) == (0xEBA70,0x92800,0x3C0,1)
    assert list(frame.x) == original_x and bytes(frame.q) == original_q
    assert frame.nzcv == original_nzcv and arch.sp_el0 == original_sp
    stop = adapter.run(bus, arch, frame, artifact_root=artifact_root,
                       map_directory=map_directory, boundary=0x947EC)
    assert frame.error == 0 and frame.pc == 0x947EC, (stop,hex(frame.pc),bus.failed_beat)
    assert ctypes.addressof(frame) == frame_address
    arch.capture_active_sp(frame)

    def data(address,width):
        return bytes(bus.bytes[address+n] for n in range(width))

    def get(address,width):
        return int.from_bytes(data(address,width),'little')

    for register in range(31):
        assert get(context + register*8,8) == original_x[register], register
    assert get(context+0xF8,8) == original_sp
    assert get(context+0x100,8) == arch.elr_el1 and get(context+0x108,8) == arch.spsr_el1
    assert get(context+0x110,8) == 0x300000
    assert get(context+0x118,8) == get(context+0x120,8) == 0
    assert data(context+0x128,512) == original_q
    assert (frame.x[0],frame.x[1],frame.x[2],frame.x[30],frame.sp) == (context,0x15,0,0x92C80,0xEBA70)
    assert get(0x342000,8) == 0x310000 and get(0x31002A,1) == 3
    assert get(0x340014,4) == 1 and get(0x50A5A8,8) == 0
    for region in saved['ram']:
        start = int(region['address'],16)
        original = bytes.fromhex(region['data'])
        if 0x300000 <= start < 0x305100:
            assert data(start,len(original)) == original
    # Missing bank state must reject before changing PC, SP or exception registers.
    missing = EL1State(sp_el0=original_sp,sp_el1=0,daif=0x80,tpidrro_el0=context,
                       cpacr_el1=0x300000,fpsr=0,fpcr=0,vbar_el1=0x92800)
    rejected = load_frame(abi,saved)
    before = bytes(rejected)
    try:
        missing.enter_svc(rejected,word)
    except ValueError as error:
        missing_diagnostic = str(error)
    else:
        raise AssertionError('missing SP_EL1 was accepted')
    assert bytes(rejected) == before and missing.elr_el1 == missing.esr_el1 == 0
    report = dict(status='PASS',cases=2,source_checkpoint=str(source_checkpoint),
        reran_set2_chain=False,sender_frame_preserved=True,
        initializers=dict(stack_region='94944..94968',vbar_region='949fc..94a0c',
            produced_sp_el1=hex(arch.sp_el1),produced_vbar_el1=hex(arch.vbar_el1),
            stops=init_stops,operations=init_operations,
            provenance='Real initialization blocks run on a separate init Frame. Stack bank is captured after target MOV SP. No startup function completion is claimed.'),
        explicit_architecture=dict(profile=arch.profile,tpidrro_el0=hex(context),
            context_size='0x348',cpacr_el1='0x300000',fpsr=0,fpcr=0,far_el1=0,
            routing='EL1t synchronous SVC; no EL2/EL3 routing or optional PSTATE feature extensions'),
        svc=exception,vector_operations=arch.operations[len(init_operations):],
        saved_context=dict(base=hex(context),gpr_count=31,sp_el0=hex(original_sp),
            elr_offset='0x100',spsr_offset='0x108',q_offset='0x128',q_bytes=512),
        stop=dict(pc=hex(frame.pc),lr=hex(frame.x[30]),sp=hex(frame.sp),
            x0=hex(frame.x[0]),x1=hex(frame.x[1]),x2=hex(frame.x[2]),
            description='Actual vector BL947ec, next scheduler thread-selection function; ready mask remains0, no worker context supplied.'),
        missing_input_case=dict(status='PASS',diagnostic=missing_diagnostic,no_mutation=True),
        remaining='Actual worker ready-list node and saved context, scheduler selector947ec dependencies; runtime provenance of TPIDRRO buffer remains explicit.',
        accesses=bus.accesses,vector_accesses=bus.accesses[marker:],events=bus.events)
    output.mkdir(parents=True,exist_ok=True)
    (output/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    (output/'checkpoint.json').write_text(json.dumps(checkpoint_of(frame,arch,bus),indent=2)+'\n')
    print(json.dumps(dict(status='PASS',cases=2,new_pc=hex(frame.pc),elr=hex(arch.elr_el1),
        spsr=hex(arch.spsr_el1),esr=hex(arch.esr_el1),reran_set2=False)))


if __name__ == '__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--payload',required=True,type=Path)
    p.add_argument('--source-checkpoint',required=True,type=Path)
    p.add_argument('--artifact-root',required=True,type=Path)
    p.add_argument('--map-directory',required=True,type=Path)
    p.add_argument('--output',required=True,type=Path)
    a=p.parse_args()
    check(a.payload,a.source_checkpoint,a.artifact_root,a.map_directory,a.output)
