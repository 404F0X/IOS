"""Continue the saved TXM panic through actual dense metadata and L1/L2/L3 walk."""
import argparse
import ctypes as C
import json
from pathlib import Path
import resource
import subprocess

from check_translation import (Bus, TranslationArch, RegisterProjection, Original,
    architectural, blocks, LAB_APIB, U, Read, Resolve, Walk, Diagnostic, Translation,
    B, images, load_abi, RECORD)
from resume import run as resume


def run(a):
    a.output.mkdir(parents=True, exist_ok=True)
    lib_path = a.output / 'readable.so'
    subprocess.run(['cc', '-shared', '-fPIC', '-O2', '-Wall', '-Wextra', '-Werror',
                    '-o', str(lib_path), str(Path(__file__).with_name('translation.c'))], check=True)
    library = C.CDLL(str(lib_path.resolve()))
    for name, args in (
        ('sptm_virtual_to_physical', [C.POINTER(Translation), U, C.POINTER(U)]),
        ('sptm_dense_frame_metadata', [C.POINTER(Translation), U, C.POINTER(U)]),
        ('sptm_panic_table_walk', [C.POINTER(Translation), U, U, C.c_uint, U, U, C.POINTER(U)])):
        getattr(library, name).argtypes = args
        getattr(library, name).restype = C.c_int
    sources, abi = images(a.artifact_root), load_abi(a.artifact_root)
    saved = json.loads(a.checkpoint.read_text())
    receipt = json.loads((a.map / 'source-receipt.json').read_text())
    code = {int(w[0], 16): bytes.fromhex(w[1]) for fn in receipt['functions'] for w in fn['words']}
    memory = {int(row['address'], 16) + k: byte for row in saved['blocks']
              for k, byte in enumerate(bytes.fromhex(row['bytes']))}
    frame = abi.Frame.from_buffer_copy(bytes.fromhex(saved['frame']))
    assert frame.pc == B + 0x87a74
    bus = Bus(sources, code, memory)
    def put(address, value, width=8): bus.put(address, value.to_bytes(width, 'little'))
    physical_base, virtual_base = 0x880000000, 0x30000000
    metadata, descriptor, layers = 0x400000, 0x410000, 0x420000
    put(B + 0xa53f8, 0x100)
    put(B + 0x5bb40, physical_base)
    put(B + 0x5bb48, physical_base + 0x10000)
    put(B + 0x594e0, metadata)
    put(B + 0x5bb30, physical_base + 0x4000)
    put(B + 0xa5a58, 1, 4)
    for offset, value, width in ((0, physical_base, 8), (8, virtual_base, 8), (16, 4, 4)):
        put(B + 0xa5a60 + offset, value, width)
    put(metadata + 0x10 + 10, 0, 1)
    put(B + 0x5c758, descriptor)
    put(descriptor, layers)
    put(descriptor + 0x38, 1, 1)
    for level, shift, mask in ((1, 36, 0x7000000000), (2, 25, 0xffe000000),
                                (3, 14, 0x1ffc000)):
        put(layers + level * 56 + 16, shift)
        put(layers + level * 56 + 24, mask)
    for index, level in ((2, 2), (3, 3)):
        put(metadata + index * 16 + 2, 19, 1)
        put(metadata + index * 16 + 4, level, 1)
    input_va, input_sp = frame.x[0], frame.sp
    final_pa = 0x8a0000000
    put(virtual_base + 0x4000, (physical_base + 0x8000) | 3)
    put(virtual_base + 0x8000, (physical_base + 0xc000) | 3)
    leaf = virtual_base + 0xc000 + ((input_va & 0x1ffc000) >> 14) * 8
    put(leaf, final_pa | 3)
    projection = RegisterProjection(bus.code, saved['register_slots'],
                    {int(k): v for k, v in saved['stack_banks'].items()}, spsel=saved['spsel'])
    arch = TranslationArch(bus, projection, config=LAB_APIB)
    oracle_bus, model_bus = (Bus(sources, dict(code), bus.memory) for _ in range(2))
    oracle_frame = abi.Frame.from_buffer_copy(bytes(frame))
    oracle_arch = TranslationArch(oracle_bus, projection.fork(), config=LAB_APIB)
    boundary = B + 0x61008
    resumed = resume(bus, arch, frame, artifact_root=a.artifact_root,
                     map_directory=a.map, boundary=boundary)
    stop = resumed['stop']
    original = Original(oracle_bus, oracle_arch, oracle_frame, boundary)
    original.run()
    if frame.pc != boundary:
        raise AssertionError((hex(frame.pc), stop, original.failure,
                              [(e[0], hex(e[1]), hex(e[2])) for e in bus.accesses[-6:]]))
    assert stop is None and architectural(frame) == architectural(oracle_frame)
    assert bus.memory == oracle_bus.memory and bus.accesses == oracle_bus.accesses
    assert bus.domain.events == oracle_bus.domain.events
    assert [s.events for s in arch.signers] == [s.events for s in oracle_arch.signers]
    calls, callback_errors = [], []
    @Read
    def read(ctx, pc, address, width, out):
        try:
            model_bus.pc = pc
            out[0] = int.from_bytes(model_bus.read(address, width), 'little')
            return 0
        except Exception as exc:
            callback_errors.append(repr(exc)); return 99
    @Read
    def acquire(ctx, pc, address, width, out):
        try:
            out[0] = model_bus.ordered.acquire_read(pc, address, width)
            return 0
        except Exception as exc:
            callback_errors.append(repr(exc)); return 99
    @Resolve
    def resolve(ctx, physical, out):
        calls.append(['8c08c', hex(physical)])
        return library.sptm_dense_frame_metadata(C.byref(services), physical, out)
    @Walk
    def walk(ctx, md, va, level, previous, page, out):
        calls.append(['86694', hex(md), hex(va), level, previous, page])
        return library.sptm_panic_table_walk(C.byref(services), md, va, level, previous, page, out)
    @Diagnostic
    def diagnostic(ctx, fmt, argument):
        calls.append(['94a84', hex(fmt), hex(argument)])
        return 98
    services = Translation(None, read, acquire, resolve, walk, diagnostic)
    result = U(0xa5a5a5a5a5a5a5a5)
    rc = library.sptm_virtual_to_physical(C.byref(services), input_va, C.byref(result))
    assert rc == 0 and not callback_errors, (rc, callback_errors)
    expected = final_pa + (input_va & 0x3fff)
    assert result.value == expected
    assert bus.peek(RECORD + 0x38, 8) == expected.to_bytes(8, 'little')
    assert frame.sp == int.from_bytes(bus.peek(input_sp + 0x18, 8), 'little')
    # The readable implementation omits CPU stack/PAC bookkeeping. Everything
    # else read by these three target functions must retain exact PC/order/value.
    reads = [e for e in bus.accesses if e[0] == 'r' and e[2] not in code
             and not input_sp - 0x1000 <= e[2] < input_sp + 0x100]
    assert reads == model_bus.accesses, next(((x, y) for x, y in
                      zip(reads, model_bus.accesses) if x != y), (len(reads), len(model_bus.accesses)))
    assert len(calls) == 6 and len(arch.signers[1].events) == 10
    report = dict(status='PASS', new_cases=1, words=len(code), input_va=hex(input_va),
                  physical=hex(expected), leaf_pte_address=hex(leaf), pc=hex(frame.pc),
                  stop=stop, readable_calls=calls, data_reads=reads,
                  order_events=bus.domain.events,
                  pac_events=[s.events for s in arch.signers])
    (a.output / 'checks.json').write_text(json.dumps(report, indent=2))
    (a.output / 'checkpoint.json').write_text(json.dumps(dict(
        **report, frame=bytes(frame).hex(), blocks=blocks(bus.memory),
        register_slots=projection.registers, stack_banks=projection.banks,
        spsel=projection.spsel), indent=2))
    print(json.dumps({k: report[k] for k in ('status', 'new_cases', 'words', 'input_va', 'physical', 'pc')}))


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--artifact-root', type=Path, required=True)
    p.add_argument('--map', type=Path, required=True)
    p.add_argument('--checkpoint', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args()
    resource.setrlimit(resource.RLIMIT_CPU, (60, 60))
    resource.setrlimit(resource.RLIMIT_AS, (2 * 1024**3, 2 * 1024**3))
    run(a)
