"""Check new publisher provenance and its actual retained-Bus missing read."""
import argparse
import json
import os
from pathlib import Path
import mapper_association as m


def fault_oracle(bus, initial, expected_address):
    """Execute the actual first LDRB, including its failed read, in Unicorn."""
    from unicorn import Uc, UcError, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_MEM_READ_UNMAPPED
    from unicorn import arm64_const as A
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX)
    uc.mem_map(m.GATE & ~0xfff, 0x1000)
    uc.mem_write(m.GATE, bus.code[m.GATE])
    regs = list(range(A.UC_ARM64_REG_X0, A.UC_ARM64_REG_X0+29))+[
        A.UC_ARM64_REG_X29, A.UC_ARM64_REG_X30]
    for r, value in zip(regs, initial['x']):
        uc.reg_write(r, int(value, 16))
    uc.reg_write(A.UC_ARM64_REG_SP, int(initial['sp'], 16))
    uc.reg_write(A.UC_ARM64_REG_PSTATE, int(initial['nzcv'], 16)<<28 | 4)
    for n in range(32):
        uc.reg_write(A.UC_ARM64_REG_Q0+n, int.from_bytes(
            bytes.fromhex(initial['q'])[n*16:n*16+16], 'little'))
    before, prior = dict(bus.bytes), list(bus.accesses)
    faults = []
    def read(machine, kind, address, width, value, user):
        assert (address, width) == (expected_address, 1)
        bus.pc = m.GATE
        try:
            bus.read(address, width)
        except KeyError:
            faults.append((address, width))
            return False
        raise AssertionError('unknown live flag was supplied')
    uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED, read)
    try:
        uc.emu_start(m.GATE, m.GATE+4, count=1)
    except UcError:
        pass
    assert faults == [(expected_address, 1)]
    assert [hex(uc.reg_read(r)) for r in regs] == initial['x']
    assert uc.reg_read(A.UC_ARM64_REG_PC) == m.GATE
    assert hex(uc.reg_read(A.UC_ARM64_REG_SP)) == initial['sp']
    assert uc.reg_read(A.UC_ARM64_REG_PSTATE)>>28 & 15 == int(initial['nzcv'], 16)
    assert b''.join(uc.reg_read(A.UC_ARM64_REG_Q0+n).to_bytes(16, 'little')
                    for n in range(32)).hex() == initial['q']
    assert bus.bytes == before
    assert bus.accesses[len(prior):] == [('fault', m.GATE, expected_address, 1)]
    bus.accesses = prior
    return dict(attempted_original_instructions=1, completed_original_instructions=0,
        equal='all GPR/SIMD/SP/PC/NZCV, full retained RAM and failed read address/width')


def check(kernel, payload, artifact_root, dma_checkpoint, allocator_checkpoint, base_map, output):
    from program_variant_build import build
    from initializer_registry_thread import frame_json
    output.mkdir(parents=True, exist_ok=True)
    (output/'experiment.json').write_text(json.dumps(dict(
        hypothesis='driver+360 is produced by target index1 IOMapper lookup, gated by the actual T8132 config flag',
        expected='retained Bus lacks +11c before pending 96B allocation returns; original gate load stops without publishing a mapper',
        rejection='a host-injected flag/object/result or any unexpected native write rejects this connection'), indent=2)+'\n')
    discovery = m.discover(kernel, artifact_root, output)
    build(payload, artifact_root, base_map, output/'discovery.json',
          output/'map', windows=m.WINDOWS)
    dma, config, allocator, bus, abi, arch, maps, frame, driver = m.restore(
        kernel, payload, artifact_root, dma_checkpoint, allocator_checkpoint, output/'map')
    retained_frame, memory = frame_json(frame), dict(bus.bytes)
    trace = m.probe_gate(bus, abi, arch, maps, frame, driver)
    oracle = fault_oracle(bus, trace['initial_frame'], driver+0x11c)
    assert frame_json(frame) == retained_frame and bus.bytes == memory
    assert all(driver+0x360+n not in bus.bytes for n in range(8))
    (output/'gate-trace.json').write_text(json.dumps(trace, indent=2)+'\n')
    checkpoint = dict(schema=1, source_checkpoint=os.path.relpath(dma_checkpoint, output),
        allocator_checkpoint=os.path.relpath(allocator_checkpoint, output),
        reference_kind='checkpoint-relative',
        retained_DMA_frame=retained_frame, paused_configuration_frame=config['frame'],
        paused_allocator_frame=allocator['frame'],
        ram_overlay=[], diagnostic_frame=trace['final_frame'],
        required=dict(pc=hex(m.GATE), address=hex(driver+0x11c), width=1,
            producer=hex(m.B+0x8eb22fc), preceding_allocation=hex(m.B+0x85ed560)),
        association_published=False, native_DMA_advanced=False)
    (output/'checkpoint.json').write_text(json.dumps(checkpoint, indent=2)+'\n')
    report = dict(status='PASS_STRICT_BOUNDARY', association_status='BLOCKED',
        verified_target_words=sum(len(w) for w in discovery['target_windows'].values()),
        new_map_words=len(discovery['words']), gate_oracle=oracle,
        native_DMA_pc=retained_frame['pc'], missing_flag=hex(driver+0x11c),
        paused_allocator_pc=allocator['frame']['pc'],
        publisher=dict(call=hex(m.GATE+16), original_service=hex(m.MAPPER),
            index=1, store=hex(m.PUBLISH), destination=hex(driver+0x360)),
        selector='actual mapper identity equals DMA X22 -> +370; otherwise +368',
        retained_RAM_changed=False, association_published=False,
        next='finish existing 96B typed allocation and config/OSString call, retain real start provider Frame, then resume target publisher; lookup consumes iommu-parent registry/service state',
        old_246_and_community_and_formatter_cases_executed=0)
    (output/'checks.json').write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps(report))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('kernel', 'payload', 'artifact-root', 'dma-checkpoint', 'allocator-checkpoint', 'base-map', 'output'):
        parser.add_argument('--'+name, type=Path, required=True)
    check(**vars(parser.parse_args()))
