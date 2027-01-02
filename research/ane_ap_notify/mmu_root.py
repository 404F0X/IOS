"""Execute RTKit's actual MMU-root producer; keep native AT/PAR pending.

The primary case is the real94cd0 caller and its file-backed40-bit input.
Other cases are named function ABIs on independent fresh software memories.
No generated root is inserted into the existing native config/factory Bus.
"""
from __future__ import annotations
import argparse
import ctypes as C
import json
import subprocess
from pathlib import Path
import factory_receiver as factory

pool, client, thread = factory.pool, factory.client, factory.thread
CONTEXT, ALLOCATOR, STATIC_ROOT = 0x50BF20, 0x50BF08, 0x50A560
ARENA, STACK, SP, RETURN = 0x7B600000, 0x7D700000, 0x7D70FF00, 0x7D710000
WINDOWS = ((0x94CD0, 0x94CE0), (0x966CC, 0x96798),
           (0x9633C, 0x9638C), (0x95DC4, 0x95E00), (0xA5284, 0xA528C))


class Case:
    def __init__(self, args, binding, name):
        self.args, self.out = args, args.output / name
        self.out.mkdir(parents=True, exist_ok=True)
        self.code, self.words, self.raw, self.image = binding
        self.bus = pool.WorkerMemory(self.raw)
        self.bus.code, self.bus.storage_admissions = self.code, []
        self.abi, self.arch = pool.load_abi(args.artifact_root), thread.Architecture()
        self.rows, self.inputs = [], []
        self.admit(STACK, b'\xCC' * 0x10000, 'fresh independent function-call stack')
        self.pending = self.abi.Frame()
        self.pending.x[:] = [0xABC100 + j for j in range(31)]
        C.memset(C.addressof(self.pending.q), 0xA5, C.sizeof(self.pending.q))
        self.pending.sp, self.pending.x[30] = SP, RETURN
        self.engine = self.abi.Native(self.bus, self.arch, self.pending,
                                      args.output / 'map/map.so')
        self.admit(0xB4080, pool.read_va(self.raw, self.image['segments'], 0xB4080, 12),
                   'target file-backed geometry constants,14/4000/11')

    def admit(self, address, data, role):
        assert all(address + j not in self.bus.bytes for j in range(len(data)))
        self.bus.put(address, data)
        self.inputs.append(dict(address=hex(address), size=len(data), role=role))

    def stage(self, name, frame, end):
        cached = self.out / (name + '.json.gz')
        if cached.exists():
            assert client.unpack(pool.read(cached)['initial_ram']) == self.bus.bytes
        return factory.Receiver.stage(self, name, frame, end)

    def save(self, frame, result):
        result.update(new_original_instructions=sum(r['instructions'] for r in self.rows),
                      stages=self.rows, inputs=self.inputs, hardware_operations=0,
                      native_AT_PAR_supplied=False, other_Bus_RAM_imported=False)
        pool.write(self.out / 'checkpoint.json.gz', dict(
            frame=pool.frame_json(frame), error=int(frame.error), detail=hex(frame.detail),
            ram_overlay=pool.pack_overlay({}, self.bus.bytes), check=result,
            software_DAIF=hex(self.arch.daif)))
        return result


def restore_checkpoint(payload, artifact_root, directory):
    saved = pool.read(directory / 'checkpoint.json.gz')
    source = pool.read(directory.parent / 'source.json')
    bus = pool.WorkerMemory(payload.read_bytes())
    bus.code = {int(w[0], 16): bytes.fromhex(w[1]) for w in source['words']}
    bus.storage_admissions = []
    bus.bytes = client.unpack(saved['ram_overlay'])
    arch = thread.Architecture()
    arch.daif = int(saved['software_DAIF'], 16)
    abi = pool.load_abi(artifact_root)
    frame = pool.restore_frame(abi, saved['frame'], saved['error'], int(saved['detail'], 16))
    return saved, bus, arch, frame, abi.Native(bus, arch, frame, directory.parent / 'map/map.so')


def check_root(args, binding, library, name, bits, base, used=0, capacity=2, caller=False):
    c = Case(args, binding, name)
    c.admit(CONTEXT, b'\xCC' * 32, 'raw output context; all valid fields target-written')
    root = STATIC_ROOT if bits > 36 else ARENA + used * 0x4000
    size = (1 << (bits - 36)) * 8 if bits > 36 else 0x4000
    table = (C.c_uint64 * (size // 8))()
    C.memset(C.addressof(table), 0xCC, C.sizeof(table))
    before_context = bytes(c.bus.bytes[CONTEXT + j] for j in range(32))
    model_context = (C.c_ubyte * 32).from_buffer_copy(before_context)
    pool_input = (C.c_uint64 * 3)(ARENA, capacity, used)
    count = C.c_uint64()
    diagnostic = library.ane_mmu_root(model_context, pool_input, table, STATIC_ROOT,
                                       base, bits, 14, 11, C.byref(count))
    if bits <= 36:
        c.admit(ALLOCATOR, bytes((C.c_uint64 * 3)(ARENA, capacity, used)),
                 'explicit finite table-page allocator function ABI; no physical-memory assertion')
    if not diagnostic:
        c.admit(root, b'\xCC' * size, 'raw table storage; target9637c produces every descriptor')
    f = c.pending
    if caller:
        assert bits == 40 and base == 0
        c.admit(0xECA70, pool.read_va(c.raw, c.image['segments'], 0xECA70, 4),
                 'target file-backed40-bit initializer read by actual94cd0; live boot value unobserved')
        f.pc, f.x[23], f.x[25], end = 0x94CD0, ALLOCATOR, 0xECA70, 0x94CE0
    else:
        f.pc, f.x[0], f.x[1], f.x[2] = 0x966CC, CONTEXT, base, bits
        end = 0x9F270 if diagnostic else RETURN
    initial = pool.frame_json(f)
    f = c.stage('actual-root-producer', f, end)
    assert not f.error and f.pc == end
    assert bytes(model_context) == bytes(c.bus.bytes[CONTEXT + j] for j in range(32))
    if bits <= 36:
        assert bytes(pool_input) == bytes(c.bus.bytes[ALLOCATOR + j] for j in range(24))
    if not diagnostic:
        assert bytes(table) == bytes(c.bus.bytes[root + j] for j in range(size))
        assert all((v & 1) == 0 for v in table), 'root initialization leaves invalid entries'
    else:
        assert f.x[0] == 0xCD809
        assert bytes(c.bus.bytes[CONTEXT + 16 + j] for j in range(16)) == b'\xCC' * 16
    if not caller and not diagnostic:
        assert f.sp == int(initial['sp'], 16)
        assert list(f.x[19:30]) == [int(v, 16) for v in initial['x'][19:30]]
    return c.save(f, dict(name=name, status='PASS_ALLOCATION_DIAGNOSTIC' if diagnostic else 'PASS',
                         caller_scope='actual94cd0..94ce0' if caller else 'explicit966cc function ABI',
                         virtual_base=hex(base), address_bits=bits, table_entries=count.value,
                         root=hex(pool.value(c.bus, CONTEXT)), root_stride=pool.value(c.bus, CONTEXT + 8),
                         whole_context_and_table_C=True, initializer_returned=not diagnostic,
                         native_boot_completed=False))


def check_fill(args, binding, library, name, count, base, attributes, stride):
    c = Case(args, binding, name)
    size = max(count, 1) * 8
    address = ARENA
    c.admit(address, b'\xCC' * size, 'explicit descriptor-array output ABI')
    model = (C.c_uint64 * max(count, 1))()
    C.memset(C.addressof(model), 0xCC, C.sizeof(model))
    library.ane_mmu_entries(model, count, base, attributes, stride, 14)
    f = c.pending
    f.pc = 0x9633C
    f.x[0:5] = [address, count, base, attributes, stride]
    f = c.stage('actual-descriptor-fill', f, RETURN)
    assert not f.error and f.pc == RETURN and f.sp == SP
    assert bytes(model) == bytes(c.bus.bytes[address + j] for j in range(size))
    return c.save(f, dict(name=name, status='PASS', count=count, whole_table_C=True))


def run(args):
    args.output.mkdir(parents=True, exist_ok=True)
    assert not (args.output / 'checks.json').exists(), 'completed new-input result exists'
    pool.write(args.output / 'experiment.json', dict(
        hypothesis='the actual94cd0 boot caller/966cc can produce a translation-root context and descriptors, making the MMU initialization dependency executable without inventing an AT/PAR result',
        expected='40-bit static root with16 invalid entries, actual finite allocator branch/diagnostic, exact independent C geometry and full descriptor bytes',
        boundaries='new function components only; actual94cb0 SCTLR branch and94d70 TTBR installation have not run; no input or root copied into pending config',
        source='target original words and immutable page constants; lower-width/allocator cases named software function ABIs'))
    binding = pool.build_map(args.payload, args.artifact_root, args.base_map,
                             args.output / 'map', WINDOWS)
    code, words, raw, image = binding
    assert image['uuid'] == ['ccdf9835-1b7b-3e14-b2f9-a57ed24f0167']
    assert pool.read_va(raw, image['segments'], 0xB4080, 12) == bytes.fromhex('0e000000004000000b000000')
    assert int.from_bytes(pool.read_va(raw, image['segments'], 0xECA70, 4), 'little') == 40
    pool.write(args.output / 'source.json', dict(words=words, UUID=image['uuid'],
        actual_caller='94cd0 LDR W2,[X25];94cd4 MOV X1,0;94cd8 ADD X0,X23,18;94cdc BL966cc',
        caller_register_sources='94cb8 ADR X25,eca70;94c90 ADD X23,50bf08',
        context_consumer='94d6c LDR X8,[X23,18];94d70 MSR TTBR0_EL1,X8 (not executed here)',
        table_publication='96724/96738 context root/stride;9675c page-base/page-count;9637c descriptor stores',
        original_native_config='ane-config-native-chain remains967e8 AT S1E1R X8=38000'))
    shared = args.output / 'reference.so'
    subprocess.run(['gcc', '-shared', '-fPIC', '-O2', '-Wall', '-Wextra', '-Werror',
                    '-o', str(shared), str(Path(__file__).with_suffix('.c'))], check=True)
    library = C.CDLL(str(shared.resolve()))
    library.ane_mmu_entries.argtypes = [C.c_void_p, C.c_uint64, C.c_uint64, C.c_uint64, C.c_uint32, C.c_uint32]
    library.ane_mmu_root.argtypes = [C.c_void_p, C.c_void_p, C.c_void_p, C.c_uint64,
                                    C.c_uint64, C.c_uint32, C.c_uint32, C.c_uint32, C.c_void_p]
    rows = [check_root(args, binding, library, 'real40-bit-root-caller', 40, 0, caller=True),
            check_root(args, binding, library, 'finite36-bit-root', 36, 0x400000, used=1),
            check_root(args, binding, library, 'exhausted36-bit-root', 36, 0, used=2)]
    rows += [check_fill(args, binding, library, 'empty-fill', 0, 0, 0, 36),
             check_fill(args, binding, library, 'attribute-mask-and-stride', 5, 0x123456789ABC, 0xFFF800000000012D, 14),
             check_fill(args, binding, library, 'sentinel-fill', 4, 0xFFFFFFFFFFFFFFFF, 0x11B, 25),
             check_fill(args, binding, library, 'physical-mask-wrap', 3, 0x3FFFFC00000, 0x483, 25)]
    check = dict(status='PASS', cases=len(rows), new_original_instructions=sum(r['new_original_instructions'] for r in rows),
                 old_inputs_reexecuted=0, hardware_operations=0, native_AT_PAR_supplied=False,
                 native_config_resumed=False, cases_detail=rows)
    pool.write(args.output / 'checks.json', check)
    print(json.dumps({k: v for k, v in check.items() if k != 'cases_detail'}, indent=2))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    for name, default in [('payload', '../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),
                          ('artifact-root', '../recovered-artifacts'), ('base-map', '../../ane-target-task/dma-map'),
                          ('output', '../../ane-mmu-root')]:
        parser.add_argument('--' + name, type=Path, default=Path(default))
    run(parser.parse_args())
