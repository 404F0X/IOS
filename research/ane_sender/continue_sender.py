"""Restore the actual saved sender after the accepted manager barrier reply.

The sole reconstruction handoff associates two accepted checkpoint identities;
9b29c publishes that association. No saved register, stack or return is invented.
"""
import argparse
import ctypes
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'ane_worker'))
import check as worker
from check_accounting import load_frame
from machine import WorkerState


def continue_sender(payload, source_checkpoint, exception_checkpoint,
                    artifact_root, map_directory, output):
    raw = payload.read_bytes()
    saved = json.loads(source_checkpoint.read_text())
    original = json.loads(exception_checkpoint.read_text())
    assert saved['frame']['pc'] == '0x250f4'
    assert original['frame']['pc'] == '0x947ec'
    bus = worker.WorkerMemory(raw)
    for region in saved['ram']:
        bus.put(int(region['address'], 16), bytes.fromhex(region['data']))
    frame = load_frame(worker.handler_adapter.load_abi(artifact_root), saved)
    arch = WorkerState(**saved['architecture'])
    address = ctypes.addressof(frame)
    context = original['architecture']['tpidrro_el0']
    def data(a, n):
        return bytes(bus.bytes[a+k] for k in range(n))
    def get(a, n=8):
        return int.from_bytes(data(a, n), 'little')
    original_ram = {}
    for region in original['ram']:
        original_ram.update(enumerate(bytes.fromhex(region['data']), int(region['address'], 16)))
    sender = int.from_bytes(bytes(original_ram[0xD9E28+k] for k in range(8)), 'little')
    assert sender == 0x310000
    context_bytes = bytes(original_ram[context+k] for k in range(0x328))
    assert data(context, 0x328) == context_bytes
    sender_sp = int.from_bytes(context_bytes[0xF8:0x100], 'little')
    sender_stack = bytes(original_ram[a] for a in range(sender_sp, 0x305100))
    assert data(sender_sp, len(sender_stack)) == sender_stack
    assert get(sender+0x48) == 0xAAAAAAAAAAAAAAAA
    assert get(sender+0x2A, 1) == 0 and get(0x342000) == 0
    observations, exceptions, inputs = [], [], []
    output.mkdir(parents=True, exist_ok=True)
    def save():
        (output/'checkpoint.json').write_text(json.dumps(worker.checkpoint(frame, arch, bus), indent=2)+'\n')
        (output/'trace.json').write_text(json.dumps(dict(observations=observations,
            exceptions=exceptions, accesses=bus.accesses, events=bus.events,
            failed_beat=getattr(bus, 'failed_beat', None)), indent=2)+'\n')
    # A single real field writer, with a deliberately declared block ABI.
    # X0 is recovered from the exception checkpoint's actual TPIDRRO, not a
    # new allocator result. The original constructor remains an input boundary.
    publish = worker.handler_adapter.load_abi(artifact_root).Frame()
    publish.pc, publish.x[0], publish.x[19] = 0x9B29C, context, sender
    worker.handler_adapter.run(bus, arch, publish, artifact_root=artifact_root,
                              map_directory=map_directory, boundary=0x9B2A0)
    assert publish.error == 0 and publish.pc == 0x9B2A0
    assert get(sender+0x48) == context and data(context, 0x328) == context_bytes
    # The earlier finite manager fixture did not provide the derived-manager
    # mutex. Acquire a real resource through the target constructor block.
    pool, mutex, init_stack = 0x740000, 0x741000, 0x742000
    def put(a, value, why):
        bus.put(a, value)
        inputs.append(dict(address=hex(a), size=len(value), source=why))
    put(pool, bytes(0x220), 'upstream finite mutex resource pool/free-queue storage')
    put(mutex, bytes(0x18), 'one free, unowned mutex resource')
    put(init_stack, bytes(0x1000), 'independent constructor-block stack')
    for a, fmt, value in ((0x508758, '<Q', pool), (pool+0x40, '<I', 1),
            (pool+0x50, '<Q', pool+0x100), (pool+0x100, '<I', 2),
            (pool+0x108, '<Q', 8), (pool+0x114, '<I', 1),
            (pool+0x118, '<Q', pool+0x200)):
        put(a, struct.pack(fmt, value), 'explicit upstream resource-pool field')
    put(pool+0x200, b'\1'+struct.pack('<Q', mutex), 'resource identity in free queue')
    publish.pc, publish.sp = 0x14508, init_stack+0x1000
    publish.x[8], publish.x[19], publish.x[21] = 0x508000, 0x200000, 0
    worker.handler_adapter.run(bus, arch, publish, artifact_root=artifact_root,
                              map_directory=map_directory, boundary=0x14524)
    assert publish.error == 0 and publish.pc == 0x14524, (hex(publish.pc), bus.failed_beat)
    assert get(0x2047E0) == mutex and get(mutex) == 0
    def resume(boundary, label, stop_at_eret=False):
        while True:
            stop = worker.handler_adapter.run(bus, arch, frame, artifact_root=artifact_root,
                        map_directory=map_directory, boundary=boundary)
            if frame.error != 2 or frame.pc != 0x9B764:
                break
            arch.capture_active_sp(frame)
            svc = arch.enter_svc(frame, int.from_bytes(raw[frame.pc+0x4000:frame.pc+0x4004], 'little'))
            worker.handler_adapter.run(bus, arch, frame, artifact_root=artifact_root,
                                      map_directory=map_directory, boundary=0x92D60)
            if frame.error or frame.pc != 0x92D60:
                break
            if stop_at_eret:
                exceptions.append(dict(svc=svc))
                break
            eret = arch.eret(frame, int.from_bytes(raw[frame.pc+0x4000:frame.pc+0x4004], 'little'))
            exceptions.append(dict(svc=svc, eret=eret))
        observations.append(dict(label=label, pc=hex(frame.pc), error=int(frame.error),
            x0=hex(frame.x[0]), x1=hex(frame.x[1]), sp=hex(frame.sp), lr=hex(frame.x[30]), stop=stop))
        save()
        assert frame.error == 0 and frame.pc == boundary, observations[-1]
    resume(0x92D60, 'worker actual wait -> SVC -> selector reads published sender context -> restore', True)
    assert get(0xD9E28) == sender and arch.tpidrro_el0 == context
    expected_x = [int.from_bytes(context_bytes[n*8:n*8+8], 'little') for n in range(31)]
    assert list(frame.x) == expected_x and bytes(frame.q) == context_bytes[0x128:0x328]
    assert arch.sp_el0 == sender_sp and arch.elr_el1 == 0x9B768
    assert arch.spsr_el1 == int.from_bytes(context_bytes[0x108:0x110], 'little')
    assert (arch.cpacr_el1, arch.fpsr, arch.fpcr) == tuple(
        int.from_bytes(context_bytes[k:k+8], 'little') for k in (0x110, 0x118, 0x120))
    assert data(sender_sp, len(sender_stack)) == sender_stack
    restored = dict(gpr_count=31, simd_bytes=512, stack_bytes=len(sender_stack),
                    sp=hex(sender_sp), elr=hex(arch.elr_el1), spsr=hex(arch.spsr_el1))
    exceptions[-1]['eret'] = arch.eret(frame, int.from_bytes(raw[frame.pc+0x4000:frame.pc+0x4004], 'little'))
    resume(0x40784, 'sender scheduler return -> original wait -> original queue call -> barrier24570 returns')
    assert get(0xD9E28) == sender and frame.x[0] == 0
    (output/'barrier-return-checkpoint.json').write_text(json.dumps(worker.checkpoint(frame, arch, bus), indent=2)+'\n')
    resume(0x23DEC, 'original SET2 caller40784 -> argument assembly -> full1a72c -> queue entry')
    assert ctypes.addressof(frame) == address
    node = int(frame.x[1])
    assert get(node+0x18, 4) == 2
    report = dict(status='PASS', cases=1, same_frame_and_bus=True,
        source_checkpoint=str(source_checkpoint), exception_checkpoint=str(exception_checkpoint),
        explicit_recovery_input=dict(thread=hex(sender), context=hex(context),
            publisher='9b29c STR X0,[X19,#0x48]',
            provenance='Recover thread/context association from the original current-thread identity and actual vector-saved TPIDRRO context. Block ABI only; original allocator/constructor not executed.'),
        restored=restored, observations=observations,
        explicit_mutex_resource_inputs=inputs, actual_mutex_publisher='14508 -> 34a70 -> 3464c -> 1451c',
        barrier_returned=True, set2_dispatch=get(node+0x18, 4), next_node=hex(node),
        next_pc=hex(frame.pc),
        remaining='Context/thread association is a recovered snapshot input. Original sender constructor/allocator, initial device identity and AP transport remain external boundaries.')
    (output/'checks.json').write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps(report))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('payload', 'source-checkpoint', 'exception-checkpoint', 'artifact-root', 'map-directory', 'output'):
        parser.add_argument('--'+name, required=True, type=Path)
    continue_sender(**vars(parser.parse_args()))
