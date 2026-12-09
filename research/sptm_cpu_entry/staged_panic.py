"""Restore the real CPU producer, then execute the existing staged FE panic chain.

ERET/GXF delivery is an explicit checkpoint handoff. The receiver, conversion,
panic dispatch and event9 dispatcher share one RAM object and one native Frame.
"""
import argparse
from collections.abc import MutableMapping
import copy
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys
import traceback

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT/'research/txm_panic_dispatch'))
from dispatch_runtime import Bus, DispatchArch, PanicProjection, OWNER, resume as dispatch_resume
from runtime import TranslationArch
from receiver_adapter import run as receiver_resume, load_abi
from panic_target import images, B, TB
from research.txm_panic_translation.resume import run as translation_resume
from research.sptm import adapter, event5, startup, owner_pac, caller_after_owner
from research.sptm.owner_pac_checks import lab_config
from research.sptm_cpu_entry.entry import WORDS

EVENT9_ROW = B+0x59f18
EVENT9_ACTION = B+0x612c8
EVENT9_FIXUP = 0x8200d7e10005d2c8


class ChainArch(TranslationArch, DispatchArch):
    """Existing providers on one projection/Bus, with no callee-result services."""
    def operation(self, pc, word, a, b):
        if B+0x61008 <= pc < B+0x610c0:
            return DispatchArch.operation(self, pc, word, a, b)
        return TranslationArch.operation(self, pc, word, a, b)


class FrameView(MutableMapping):
    """Dictionary ABI view into the same native Frame; no register copyback."""
    native_fields = ('x', 'q', 'sp', 'pc', 'nzcv')
    def __init__(self, frame, extra): self.frame, self.extra = frame, dict(extra)
    def __getitem__(self, key):
        if key in self.native_fields: return getattr(self.frame, key)
        return self.extra[key]
    def __setitem__(self, key, value):
        if key in ('x', 'q'): raise TypeError('whole-register-array replacement is unsupported')
        if key in self.native_fields: setattr(self.frame, key, value)
        else: self.extra[key] = value
    def __delitem__(self, key):
        if key in self.native_fields: raise TypeError('native Frame field cannot be deleted')
        del self.extra[key]
    def __iter__(self): return iter((*self.native_fields, *self.extra))
    def __len__(self): return len(self.native_fields)+len(self.extra)


class StagedEventArch(event5.Event5Arch):
    """Consume an explicit immutable-code/epoch contract at the staged boundary.

This is compiled-word admission for the explicit register-storage experiment.
It does not infer hardware fetch/ISB state across the missing GXF transition.
"""
    function_entries = (0x8e918,)
    def __init__(self, *args, token, stage_inventory, **kwargs):
        super().__init__(*args, **kwargs)
        self.code_words = dict(WORDS)
        self.token, self.stage_inventory = copy.deepcopy(token), stage_inventory
    def admit_compiled_fetch(self, pc, token, state):
        self._bound(pc)
        if (state is not self.state or token != self.token or
            self.stage_inventory != dict(complete=True, code='same-immutable-target-words',
                fetch='explicit-staged-compiled-stream', hardware_context_sync='unknown') or
            type(token.get('epoch')) is not int or token['epoch'] < 0):
            self._stop(pc, 'NEED_EXPLICIT_STAGED_FETCH_CONTEXT')
        self.memory.domain._record(self.memory.actor, 'compiled-fetch-admitted', pc, None, 0,
            epoch=token['epoch'], code_image=token['code_image'], compiled_dispatch=token['compiled_dispatch'],
            admission='explicit-staged-compiled-stream', hardware_context_sync='unknown')


def receipt_code(directory):
    receipt = json.loads((directory/'source-receipt.json').read_text())
    return {int(row[0], 16):bytes.fromhex(row[1]) for fn in receipt['functions'] for row in fn['words']}


def run(a, out):
    producer = json.loads(a.cpu_checkpoint.read_text())
    ram = (a.cpu_checkpoint.parent/producer['ram']['path']).read_bytes()
    assert len(ram) == producer['ram']['size']
    base = int(producer['ram']['base'], 16); cpu = int(producer['cpu'], 16)
    assert cpu == B+0x9c030 and producer['next_boundary']['pc'] == hex(B+0x60b60)
    memory = dict(enumerate(ram, base))
    saved = json.loads(a.txm_checkpoint.read_text())
    overlap = 0
    for row in saved['blocks']:
        address = int(row['address'], 16)
        for k, byte in enumerate(bytes.fromhex(row['bytes'])):
            location = address+k
            if location in memory:
                if memory[location] != byte: raise ValueError(('conflicting checkpoint byte', hex(location)))
                overlap += 1
            memory[location] = byte
    abi = load_abi(a.artifact_root)
    frame = abi.Frame.from_buffer_copy(bytes.fromhex(saved['frame']))
    assert frame.pc == TB+0x5805c and frame.x[16] == 0xfe00000000
    txm_pc, txm_sp, message, txm_lr = frame.pc, frame.sp, frame.x[0], frame.x[30]
    code = receipt_code(a.receiver_map)
    bus = Bus(images(a.artifact_root), code, memory, cas_failure_writeback='observed-value')
    assert bus.peek(cpu+0x438, 1) == b'\2'
    saved_env = bus.peek(cpu+0x960, 40)
    state_before = bus.peek(cpu+0x438, 1)
    inputs = []
    def put(address, value, width=8, source='explicit-integration-memory'):
        data = value if isinstance(value, bytes) else value.to_bytes(width, 'little')
        try: before = bus.peek(address, len(data)).hex()
        except KeyError: before = None
        bus.put(address, data)
        inputs.append(dict(address=hex(address), width=len(data), before=before, value=data.hex(), source=source))
    record, translation_stack = 0x260000, 0x284000
    put(record, bytes([0xa5])*0x80, source='explicit-panic-record-RAM')
    put(translation_stack-0x4000, bytes([0xa5])*0x4000, source='explicit-translation-stack-RAM')
    put(B+0x65028, record, source='explicit-panic-record-pointer')
    put(B+0xa4eb8, translation_stack, source='explicit-translation-stack-pointer')
    # Preserve the producer's mapping row. Append a complete panic-message row;
    # flags and CPU environment/state are not replaced by a different snapshot.
    first_row = bus.peek(B+0xa5a60, 24)
    put(B+0xa5a58, 2, 4, source='explicit-two-row-region-inventory')
    for off, value, width in ((0, 0x890000000, 8), (8, 0x3c000, 8), (16, 2, 4)):
        put(B+0xa5a78+off, value, width, source='explicit-panic-message-region')
    assert bus.peek(B+0xa5a60, 24) == first_row
    put(OWNER, 0x8000, 2, source='explicit-unowned-panic-owner-input')
    put(cpu+0xdc8, 0, 2, source='explicit-current-CPU-id; producer-not-yet-executed')
    # Real state2/event9 row and runtime authenticated loader pointer.
    raw = int.from_bytes(bus.peek(EVENT9_ROW+8, 8), 'little')
    # normal-before.bin resolves chained fixups; bind the original payload too.
    sources = bus.sources
    from panic_target import image_read
    file_raw = int.from_bytes(image_read(sources, EVENT9_ROW+8, 8), 'little')
    assert file_raw == EVENT9_FIXUP
    assert bus.peek(EVENT9_ROW, 1) == b'\x0f' and bus.peek(EVENT9_ROW+0x10, 1) == b'\2'
    assert int.from_bytes(bus.peek(EVENT9_ROW+0x18, 8), 'little') == 0
    key_b = lab_config(); key_a = dict(key_b, key_name='APIA', enia=True); del key_a['enib']
    key_a['key_lo'] ^= 0x1111111111111111; key_a['key_hi'] ^= 0x2222222222222222
    signed_action = event5.qarma.sign_canonical48(EVENT9_ACTION, 0xd7e1, key_a['key_lo'], key_a['key_hi'],
        algorithm=key_a['algorithm'], version=key_a['version'])
    put(EVENT9_ROW+8, signed_action, source='explicit-loader-APIA-fixup; target-loader-not-executed')
    monitor_stack = int.from_bytes(bus.peek(cpu+0x428, 8), 'little')
    registers = dict(producer['registers'], s3_6_c15_c10_5=0x56000000)
    projection = PanicProjection(code, registers, {0:txm_sp, 1:monitor_stack}, spsel=1,
        pointer_profile=dict(va_bits=48, tbi=False, address_type='instruction'),
        dmb_inventory=dict(complete=True, ordinary_memory='same-domain-synchronous-serial', other_async_operations=[]))
    arch = ChainArch(bus, projection, config=key_b)
    # Explicit missing hardware handoff. Saved TXM GPR/SIMD are retained; only
    # the receiver PC/SP and error metadata are installed as declared stage input.
    frame.pc, frame.sp, frame.error, frame.detail = B+0x64400, monitor_stack, 0, 0
    before_identity = id(frame), id(bus.memory), id(bus.domain)
    received = receiver_resume(bus, arch, frame, B+0x87a74,
        artifact_root=a.artifact_root, map_directory=a.receiver_map)
    assert received['reached_boundary'], received
    assert frame.x[0] == message and bus.peek(cpu+0x438, 1) == state_before
    restored_env = dict(projection.registers)
    names = ('s3_6_c15_c1_5', 'mdscr_el1', 's3_1_c15_c1_5', 's3_4_c15_c0_4', 'sctlr_el1')
    assert [restored_env[k] for k in names] == [int.from_bytes(saved_env[i*8:i*8+8], 'little') for i in range(5)]
    converted = translation_resume(bus, arch, frame, artifact_root=a.artifact_root,
        map_directory=a.translation_map, boundary=B+0x61008)
    assert converted['reached_boundary'], converted
    expected_pa = 0x890000000+(message-0x3c000)
    assert int.from_bytes(bus.peek(record+0x38, 8), 'little') == expected_pa
    dispatched = dispatch_resume(bus, arch, frame, artifact_root=a.artifact_root,
        map_directory=a.dispatch_map)
    assert dispatched['reached_boundary'], dispatched
    assert frame.x[0] == 9 and bus.peek(cpu+0x438, 1) == b'\2'
    assert bus.peek(cpu+0x960, 40) == saved_env
    event_entry = dict(pc=hex(frame.pc), event=int(frame.x[0]), payload=hex(frame.x[1]),
        state=int.from_bytes(bus.peek(cpu+0x438, 1), 'little'))
    # Dictionary route operates on this exact native Frame and backing/domain.
    api = adapter.load_artifacts(a.artifact_root)
    completion = api.ordered_arch.CompletionMemory(bus.ordered, completion_contract='synchronous-return')
    context = copy.deepcopy(producer['execution_context'])
    context['banks'][context['bank']]['daif'] = projection.daif
    stack = dict(complete=True, current_el=context['current_el'], guarded=context['guarded'],
        world_bank=context['bank'], pstate_sp=projection.spsel,
        sp_banks={'SP_EL0':projection.banks[0], 'SP_EL1':frame.sp})
    view = FrameView(frame, dict(current_el=context['current_el'], guarded=context['guarded'],
        pstate_bank=context['bank'], daif=projection.daif, pstate_sp=projection.spsel,
        active_sp_bank='SP_EL1', sp_world_bank=context['bank']))
    owner = owner_pac.OwnerPACArch(None, completion, view, config=key_b)
    caller = caller_after_owner.CallerArch(owner, completion, view, config=key_b, context=context, stack_context=stack)
    token = producer['fetch_token']
    event_arch = StagedEventArch(None, caller, completion, view, key_b=key_b, key_a=key_a,
        cpu_context=dict(complete=True, world_bank=context['bank'], mode=1, tpidr_el2=cpu),
        token=token, stage_inventory=dict(complete=True, code='same-immutable-target-words',
            fetch='explicit-staged-compiled-stream', hardware_context_sync='unknown'))
    route = api.Route(completion, event_arch, view)
    result = startup.execute(route, token, 0x8e918, return_pc=EVENT9_ACTION)
    assert result == dict(status='RETURNED', pc=EVENT9_ACTION)
    consumed = [e for e in bus.domain.events if e['kind']=='read' and e['pc']==B+0x8e944 and e['address']==cpu+0x438]
    assert len(consumed)==1 and consumed[0]['value']=='02'
    assert bus.peek(cpu+0x438, 1)==b'\x0f' and bus.peek(cpu+0x410, 1)==b'\2'
    assert any(e['kind']=='event5-action-authenticated' and e['target']==EVENT9_ACTION for e in event_arch.events)
    assert before_identity == (id(frame), id(bus.memory), id(bus.domain))
    assert bus.peek(cpu+0x960, 40)==saved_env
    # Keep a compact reusable checkpoint: unchanged image comes from the producer
    # snapshot; only actual integration changes are encoded as RAM overlay blocks.
    changed = {address:byte for address,byte in bus.memory.items()
               if not base<=address<base+len(ram) or byte!=ram[address-base]}
    from check import blocks
    report = dict(result='PASS', new_cases=1, uid=os.getuid(), cpu=hex(cpu),
        producer_checkpoint=str(a.cpu_checkpoint), txm_checkpoint=str(a.txm_checkpoint),
        checkpoint_overlap_equal_bytes=overlap, stage=dict(txm_pc=hex(txm_pc), txm_sp=hex(txm_sp),
            txm_lr=hex(txm_lr), receiver_pc=hex(B+0x64400), receiver_sp=hex(monitor_stack), esr='0x56000000',
            hardware_transition_executed=False),
        handoffs=[received,converted,dispatched], event_entry=event_entry,
        actual_state_read=consumed[0], next_action=hex(frame.pc), state_after=15,
        translated_message=hex(expected_pa), retained_environment=saved_env.hex(),
        explicit_inputs=inputs, architecture_events=event_arch.events,
        register_events=projection.events, ordered_events=bus.domain.events,
        frame=bytes(frame).hex(), blocks=blocks(changed),
        register_slots=projection.registers, stack_context=stack,
        frame_view_extra=view.extra, fetch_token=token,
        fetch_contract='explicit staged compiled stream; hardware context synchronization remains unknown',
        overlay_base_checkpoint=str(a.cpu_checkpoint),
        next_boundary='actual612c8 action entry; no action result or WFE progress installed')
    (out/'checkpoint.json').write_text(json.dumps(report, indent=2)+'\n')
    (out/'checks.json').write_text(json.dumps({k:v for k,v in report.items() if k not in ('blocks','frame')}, indent=2)+'\n')
    print(json.dumps(dict(result='PASS', new_cases=1, cpu=hex(cpu), consumed_state=2,
        published_state=15, next_action=hex(frame.pc), output=str(out))))


def main():
    p=argparse.ArgumentParser();p.add_argument('--artifact-root', required=True, type=Path)
    p.add_argument('--cpu-checkpoint', type=Path, default=ROOT/'runs/sptm-cpu-entry/20261209T231805.429285Z/checkpoint.json')
    p.add_argument('--txm-checkpoint', type=Path, default=ROOT/'runs/txm-relocation-panic/checks.json')
    p.add_argument('--receiver-map', type=Path, default=ROOT/'runs/txm-sptm-panic/map')
    p.add_argument('--translation-map', type=Path, default=ROOT/'runs/txm-panic-translation/map')
    p.add_argument('--dispatch-map', type=Path, default=ROOT/'runs/txm-panic-dispatch/map')
    a=p.parse_args();out=ROOT/'runs/sptm-cpu-panic'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ')
    out.mkdir(parents=True)
    try:run(a,out)
    except BaseException:(out/'failure.txt').write_text(traceback.format_exc());raise


if __name__=='__main__':main()
