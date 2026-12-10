"""Execute the ANE SoC-config entry and its explicitly staged DT selector.

The full initializer stops at its real missing IORegistry provider.  The second
component uses an OSData-return/bootarg ABI, never an invented final variant.
The paused DMA consumer is retained until the enclosing initializer completes.
"""
import argparse
import ast
import ctypes as C
import json
import os
from pathlib import Path
import struct

from initializer_got import loader, GOTMemory, macho, RejectImagePAC
from initializer_got_runtime import FormatterPAuth, run_maps, worker, load_frame
from initializer_check import InitializerArchitecture
from initializer_registry_thread import frame_json
from ap_pauth import lab_profile

B = 0xFFFFFE0000000000
ENTRY, SELECTOR = B + 0x8EB1904, B + 0x8EB1B58
ALLOCATION = B + 0x85ED560
STACK, PROPERTY = 0x6D010000, 0x6D000000


def target_properties(device_tree):
    # Reuse the established DT parser without importing an unrelated runtime.
    source = Path(__file__).resolve().parents[1] / 'sptm_startup_memory/device_tree.py'
    tree = ast.parse(source.read_text())
    function = next(n for n in tree.body if isinstance(n, ast.FunctionDef)
                    and n.name == 'project_template')
    namespace = {'struct': struct}
    exec(compile(ast.Module(body=[function], type_ignores=[]), str(source), 'exec'), namespace)
    _, _, nodes = namespace['project_template'](device_tree.read_bytes())
    props = nodes['/device-tree/arm-io/ane']
    if props['compatible'] != b'ane,t8132exclave\0' or len(props['ane-type']) != 4:
        raise ValueError('T8132 ane-type property required')
    return props


def prepare(kernel, payload, artifact_root, source_checkpoint, map_directory):
    saved = json.loads(source_checkpoint.read_text())
    if saved['frame']['pc'] != hex(B + 0x8EA7B98):
        raise ValueError('expected retained DMA-map variant boundary')
    if saved['architecture']['profile'] != lab_profile()['label']:
        raise ValueError('explicit retained AP LAB context required')
    raw, outer, ap, image, fixups = loader(kernel, artifact_root)
    entry = next(e for e in outer['entries'] if e['id'] == 'com.apple.kernel')
    inner = macho(raw, entry['file_offset'])
    kernel_image = type(image)(raw, entry['file_offset'], fixups, RejectImagePAC())
    bus = GOTMemory(payload.read_bytes(), ap, image, ((inner, kernel_image),))
    for region in saved['ram']:
        bus.put(int(region['address'], 16), bytes.fromhex(region['data']))
    abi = worker.handler_adapter.load_abi(artifact_root)
    receipt = json.loads((map_directory / 'source-receipt.json').read_text())
    sites, code = {}, {}
    for function in receipt['functions']:
        for address, word, mnemonic, operands in function['words']:
            pc, data = int(address, 16), bytes.fromhex(word)
            code_image = next(view for parsed, view in bus.views if any(
                segment['va'] <= pc < pc+4 <= segment['va']+segment['file_size']
                for segment in parsed['segments']))
            if bytes(code_image.raw_byte(pc + k) for k in range(4)) != data:
                raise ValueError('target config word mismatch at ' + address)
            code[pc] = data
            if mnemonic in ('pacibsp', 'autibsp', 'retab', 'pacia', 'autia', 'blraa', 'braa'):
                sites[pc] = (int.from_bytes(data, 'little'), mnemonic)
    bus.code = code
    arch = FormatterPAuth(InitializerArchitecture(), bus, sites, config=lab_profile())
    driver = int(saved['initializer']['consumer_frame']['x'][19], 16)
    if driver != 0x290000:
        raise ValueError('retained driver identity changed')
    bus.storage_admissions = []
    previous_write = bus.write

    def write(address, data):
        # Only actual target writes admit still-unwritten driver storage.
        # Reads of absent provider/object/heap fields continue to fault.
        if driver <= address and address + len(data) <= driver + 0xE128:
            missing = [a for a in range(address, address + len(data)) if a not in bus.bytes]
            for a in missing:
                bus.bytes[a] = 0xCC
            if missing:
                bus.storage_admissions.append(dict(pc=hex(bus.pc), address=hex(address),
                                                   size=len(data), newly_admitted=len(missing)))
        previous_write(address, data)

    bus.write = write
    return saved, bus, abi, arch, [(map_directory, code)], driver


def original_check(bus, arch, initial_frame, initial_ram, expected_frame, expected_ram, accesses):
    """Compare this new component with original instructions in Unicorn.

    PAuth uses the already-checked explicit LAB architecture operation. All
    ordinary instructions, register effects and memory accesses execute in UC.
    """
    from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_HOOK_MEM_READ_UNMAPPED
    from unicorn import arm64_const as A
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX)
    pages = set()

    def admit(address, width):
        for page in range(address & ~0xFFF, ((address + width - 1) & ~0xFFF) + 0x1000, 0x1000):
            if page not in pages:
                uc.mem_map(page, 0x1000)
                pages.add(page)

    for pc, word in bus.code.items():
        admit(pc, 4)
        uc.mem_write(pc, word)
    for page in {a & ~0xFFF for a in expected_ram}:
        admit(page, 1)
    registers = list(range(A.UC_ARM64_REG_X0, A.UC_ARM64_REG_X0 + 29)) + [A.UC_ARM64_REG_X29, A.UC_ARM64_REG_X30]
    for register, value in zip(registers, initial_frame['x']):
        uc.reg_write(register, int(value, 16))
    uc.reg_write(A.UC_ARM64_REG_SP, int(initial_frame['sp'], 16))
    uc.reg_write(A.UC_ARM64_REG_PSTATE, int(initial_frame['nzcv'], 16) << 28 | 4)
    for n in range(32):
        uc.reg_write(A.UC_ARM64_REG_Q0 + n, int.from_bytes(bytes.fromhex(initial_frame['q'])[n*16:n*16+16], 'little'))
    final_pc = int(expected_frame['pc'], 16)
    observed, original_memory, executed = [], bus.bytes, []
    native_event_count = len(arch.events)
    native_admission_count = len(bus.storage_admissions)
    bus.bytes = dict(initial_ram)

    def instruction(machine, pc, width, user):
        if pc == final_pc:
            machine.emu_stop()
            return
        executed.append(pc)
        if pc in arch.format_sites:
            word, operation = arch.format_sites[pc]
            if operation != 'pacibsp':
                raise AssertionError(('unexpected new architecture operation', hex(pc), operation))
            value = arch.operation(pc, word, machine.reg_read(A.UC_ARM64_REG_X30), machine.reg_read(A.UC_ARM64_REG_SP))
            machine.reg_write(A.UC_ARM64_REG_X30, value)
            machine.reg_write(A.UC_ARM64_REG_PC, pc + 4)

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
    bus.accesses = observed
    admit(final_pc, 4)
    try:
        uc.emu_start(int(initial_frame['pc'], 16), final_pc + 4, count=100000)
        assert [hex(uc.reg_read(r)) for r in registers] == expected_frame['x'], 'GPR'
        assert hex(uc.reg_read(A.UC_ARM64_REG_PC)) == expected_frame['pc'], 'PC'
        assert hex(uc.reg_read(A.UC_ARM64_REG_SP)) == expected_frame['sp'], 'SP'
        assert uc.reg_read(A.UC_ARM64_REG_PSTATE) >> 28 & 15 == int(expected_frame['nzcv'], 16), 'NZCV'
        assert b''.join(uc.reg_read(A.UC_ARM64_REG_Q0+n).to_bytes(16, 'little') for n in range(32)).hex() == expected_frame['q'], 'SIMD'
        assert bus.bytes == expected_ram, 'full own RAM'
        flatten = lambda rows: [(row[1], row[2]+k, value) for row in rows if row[0]=='w'
                                for k, value in enumerate(bytes.fromhex(row[4]))]
        assert flatten(observed) == flatten(accesses), 'ordered write bytes'
    finally:
        bus.bytes = original_memory
        bus.accesses = accesses
        del arch.events[native_event_count:]
        del bus.storage_admissions[native_admission_count:]
    return dict(instructions=len(executed), comparisons='all GPR/SIMD/SP/PC/NZCV, full own RAM, ordered write bytes',
                architecture='existing checked LAB PAuth provider; Unicorn ordinary target words')


def run(kernel, payload, artifact_root, source_checkpoint, map_directory, device_tree, output):
    saved, bus, abi, arch, maps, driver = prepare(kernel, payload, artifact_root, source_checkpoint, map_directory)
    source_ram = dict(bus.bytes)
    props = target_properties(device_tree)
    if props['ane-type'] != bytes.fromhex('00010000'):
        raise ValueError('expected this target DT ane-type=0x100')
    if any(a in bus.bytes for a in range(STACK, STACK+0x8000)):
        raise ValueError('producer stack overlaps retained storage')
    bus.put(STACK, b'\xCC' * 0x8000)
    frame = abi.Frame()
    frame.x[:] = [0x100+n for n in range(31)]
    C.memset(C.addressof(frame.q), 0xA5, C.sizeof(frame.q))
    frame.pc, frame.sp, frame.x[0], frame.x[30] = ENTRY, STACK+0x7F00, driver, 0x7FFF0000
    stages = []

    def stage(label, boundary=None):
        before, memory = frame_json(frame), dict(bus.bytes)
        bus.accesses = []
        result = run_maps(bus, arch, frame, abi, maps, boundary=boundary)
        after, accesses = frame_json(frame), list(bus.accesses)
        oracle = original_check(bus, arch, before, memory, after, dict(bus.bytes), accesses)
        stages.append(dict(label=label, initial_frame=before, final_frame=after, result=result,
                           accesses=accesses, oracle=oracle))

    stage('full initializeANESoCConfig entry; strict IORegistry provider boundary')
    assert frame.error == 1 and frame.pc == B+0x8EB194C and frame.detail == driver+0x1F0
    assert int.from_bytes(bytes(bus.bytes[driver+0xE118+k] for k in range(4)), 'little') == 0
    # New component ABI: getBytesNoCopy has returned actual ane-type bytes.
    # IORegistry/OSData lifetime, two logs, platform getter and bootarg parsing
    # remain outstanding. No return value or object is fabricated for them.
    bus.put(PROPERTY, props['ane-type'])
    frame.pc, frame.x[0] = B+0x8EB1A5C, PROPERTY
    stage('actual OSData-byte load and driver+15c publication ABI', B+0x8EB1A64)
    assert not frame.error
    # Explicit function-suffix ABI after bootarg handling. These live address
    # relations are from19f8/19fc,1a90/1a94 and1aec. The DT value at+15c is
    # preserved under the explicit absent-aneType-override case.
    frame.pc = SELECTOR
    frame.x[23], frame.x[24] = driver+0x3588, driver+0x39F4
    frame.x[25], frame.x[26] = driver+0x104, B+0x731D419
    stage('DT type0x100 selector and target T8132 profile stores')
    assert frame.error == 2 and frame.pc == ALLOCATION
    variant = int.from_bytes(bytes(bus.bytes[driver+0xE118+k] for k in range(4)), 'little')
    assert variant == 0xC0
    assert frame.x[0] == B+0x7C2EFC0 and frame.x[1] == 0x60
    assert bus.bytes[0x220244] == bus.bytes[0x220245] == 0
    changes = sorted(a for a, value in bus.bytes.items() if source_ram.get(a) != value)
    regions = []
    for address in changes:
        if regions and address == int(regions[-1]['address'], 16) + len(regions[-1]['data'])//2:
            regions[-1]['data'] += bytes([bus.bytes[address]]).hex()
        else:
            regions.append(dict(address=hex(address), data=bytes([bus.bytes[address]]).hex()))
    result = dict(status='PASS', driver=hex(driver), DT_ane_type='0x100', published_variant=hex(variant),
                  configuration_complete=False, consumer_resumed=False, next_pc=hex(frame.pc),
                  next_service='target typed allocation: X0=7c2efc0, X1=0x60',
                  full_entry_boundary=hex(B+0x8EB194C),
                  bootarg_contract='explicit absent aneType override; runtime bootargs producer pending',
                  software_LAB=True, hardware_binding=False, stages=stages,
                  source_checkpoint=os.path.relpath(source_checkpoint, output),
                  source_reference_kind='checkpoint-relative', paused_DMA_frame=saved['frame'],
                  frame=frame_json(frame), ram_overlay=regions, storage_admissions=bus.storage_admissions,
                  OSData_contract='actual DT bytes at explicit getBytesNoCopy return ABI; registry/OSData object production pending')
    output.mkdir(parents=True, exist_ok=True)
    (output/'checkpoint.json').write_text(json.dumps(result, indent=2)+'\n')
    summary = {k: v for k, v in result.items() if k not in ('stages','ram_overlay','storage_admissions','frame','paused_DMA_frame')}
    summary['new_original_instructions'] = sum(s['oracle']['instructions'] for s in stages)
    summary['cases'] = len(stages)
    (output/'checks.json').write_text(json.dumps(summary, indent=2)+'\n')
    print(json.dumps(summary))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('kernel','payload','artifact-root','source-checkpoint','map-directory','device-tree','output'):
        parser.add_argument('--'+name, type=Path, required=True)
    run(**vars(parser.parse_args()))
