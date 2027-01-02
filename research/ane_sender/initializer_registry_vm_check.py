"""Original-word comparison for the new own-ANE early VM path only."""
import argparse
import ctypes as C
import gzip
import json
from pathlib import Path

from unicorn import (Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE,
                     UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_HOOK_MEM_READ_UNMAPPED)
from unicorn import arm64_const as A

from initializer_registry_vm import prepare, read_checkpoint, STACK, STACK_SIZE
from initializer_registry_thread import frame_json
from research.apfs_pageout.early_vm_inventory_support import producer_static_storage


def check(kernel, payload, artifact_root, source_checkpoint, target_maps, retained, output):
    source, bus, abi, arch, maps, image = prepare(
        kernel, payload, artifact_root, source_checkpoint, target_maps)
    final = read_checkpoint(retained / 'continued/checkpoint.json.gz')
    meta = final['initializer']['registry_vm']
    for row in producer_static_storage():
        bus.put(row['base'], image.read(row['base'], row['size']))
    bus.put(STACK, b'\xCC' * STACK_SIZE)
    expected = {}
    for row in final['ram']:
        expected.update({int(row['address'], 16) + n: value
                         for n, value in enumerate(bytes.fromhex(row['data']))})
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX)
    uc.ctl_set_tcg_buffer_size(16 * 1024 ** 2)
    pages = set()

    def admit(address, width=1):
        for page in range(address & ~0xFFF, ((address + width - 1) & ~0xFFF) + 0x1000, 0x1000):
            if page not in pages:
                uc.mem_map(page, 0x1000)
                pages.add(page)

    for pc, word in bus.code.items():
        admit(pc, 4)
        uc.mem_write(pc, word)
    for page in {a & ~0xFFF for a in expected}:
        admit(page)
    registers = list(range(A.UC_ARM64_REG_X0, A.UC_ARM64_REG_X0 + 29)) + [A.UC_ARM64_REG_X29, A.UC_ARM64_REG_X30]
    stop_pc, executed, stages = 0, 0, []

    def instruction(machine, pc, width, user):
        nonlocal executed
        if pc == stop_pc:
            machine.emu_stop()
            return
        executed += 1
        word = int.from_bytes(bus.code[pc], 'little')
        if pc in arch.provider.read_sites:
            value = arch.provider.operation(pc, word, 0, 0)
            machine.reg_write(registers[word & 31], value)
            machine.reg_write(A.UC_ARM64_REG_PC, pc + 4)
            return
        if pc not in arch.sites:
            return
        _, operation = arch.sites[pc]
        if operation in ('pacibsp', 'autibsp', 'retab'):
            pointer, modifier = machine.reg_read(A.UC_ARM64_REG_X30), machine.reg_read(A.UC_ARM64_REG_SP)
        elif operation in ('pacia', 'pacda', 'autia', 'autda'):
            pointer = machine.reg_read(registers[word & 31])
            modifier = machine.reg_read(registers[word >> 5 & 31])
        else:
            pointer = machine.reg_read(registers[word >> 5 & 31])
            modifier = machine.reg_read(registers[word & 31])
        value = arch.operation(pc, word, pointer, modifier)
        if operation in ('pacibsp', 'autibsp'):
            machine.reg_write(A.UC_ARM64_REG_X30, value)
            machine.reg_write(A.UC_ARM64_REG_PC, pc + 4)
        elif operation in ('pacia', 'pacda', 'autia', 'autda'):
            machine.reg_write(registers[word & 31], value)
            machine.reg_write(A.UC_ARM64_REG_PC, pc + 4)
        else:
            if operation == 'blraa':
                machine.reg_write(A.UC_ARM64_REG_X30, pc + 4)
            machine.reg_write(A.UC_ARM64_REG_PC, value)

    def read(machine, kind, address, width, value, user):
        bus.pc = machine.reg_read(A.UC_ARM64_REG_PC)
        data = bus.read(address, width)
        admit(address, width)
        machine.mem_write(address, data)

    def write(machine, kind, address, width, value, user):
        bus.pc = machine.reg_read(A.UC_ARM64_REG_PC)
        bus.write(address, (value & ((1 << (width * 8)) - 1)).to_bytes(width, 'little'))

    uc.hook_add(UC_HOOK_CODE, instruction)
    uc.hook_add(UC_HOOK_MEM_READ, read)
    uc.hook_add(UC_HOOK_MEM_WRITE, write)
    uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED, lambda m, k, a, n, v, d: (admit(a, n) or True))
    for stage in meta['stages']:
        initial, target = stage['initial_frame'], stage['final_frame']
        for register, value in zip(registers, initial['x']):
            uc.reg_write(register, int(value, 16))
        uc.reg_write(A.UC_ARM64_REG_SP, int(initial['sp'], 16))
        uc.reg_write(A.UC_ARM64_REG_PSTATE, int(initial['nzcv'], 16) << 28 | 4)
        for n in range(32):
            uc.reg_write(A.UC_ARM64_REG_Q0 + n,
                         int.from_bytes(bytes.fromhex(initial['q'])[16*n:16*n+16], 'little'))
        stop_pc, before = int(target['pc'], 16), executed
        admit(stop_pc, 4)
        uc.emu_start(int(initial['pc'], 16), stop_pc + 4, count=1000000)
        assert [hex(uc.reg_read(r)) for r in registers] == target['x'], ('GPR', target['pc'])
        assert hex(uc.reg_read(A.UC_ARM64_REG_PC)) == target['pc'], 'PC'
        assert hex(uc.reg_read(A.UC_ARM64_REG_SP)) == target['sp'], 'SP'
        assert uc.reg_read(A.UC_ARM64_REG_PSTATE) >> 28 & 15 == int(target['nzcv'], 16), 'NZCV'
        assert b''.join(uc.reg_read(A.UC_ARM64_REG_Q0+n).to_bytes(16, 'little')
                        for n in range(32)).hex() == target['q'], 'SIMD'
        stages.append(dict(entry=initial['pc'], stop=target['pc'], original_instructions=executed-before))
    assert bus.bytes == expected, 'full own ANE RAM'
    native = []
    for path in (retained / 'effects.json.gz', retained / 'continued/effects.json.gz'):
        with gzip.open(path, 'rt') as stream:
            native += json.load(stream)['accesses']
    flatten = lambda rows: [(row[1], row[2] + n, value) for row in rows if row[0] == 'w'
                            for n, value in enumerate(bytes.fromhex(row[4]))]
    assert flatten(bus.accesses) == flatten(native), 'ordered target write bytes'
    assert meta['paused_allocator_frame'] == source['frame'], 'paused allocator Frame'
    report = dict(status='PASS', original_instructions=executed, stages=stages,
                  full_Frame_and_own_RAM_equal=True, ordered_write_bytes_equal=True,
                  VM_RAM_imported=False, paused_allocator_retained=True,
                  architecture='retained explicit ANE LAB context, previously checked PAC algorithm',
                  old_seed_checks_reexecuted=False)
    output.mkdir(parents=True, exist_ok=True)
    (output / 'checks.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('kernel', 'payload', 'artifact-root', 'source-checkpoint', 'retained', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--target-maps', type=Path, action='append', required=True)
    check(**vars(parser.parse_args()))
