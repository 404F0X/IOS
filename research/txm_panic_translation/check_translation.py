"""New full-function differential cases, continuing the saved panic receiver."""
import argparse
import ctypes as C
import json
from pathlib import Path
import resource
import subprocess

from runtime import Bus, TranslationArch
from check import Original as BaseOriginal, architectural, blocks, RECORD
from panic_target import B, images
from projection import RegisterProjection
from receiver_adapter import load_abi
from unicorn import arm64_const as A

LAB_APIB = dict(algorithm='qarma5', version='base', key_lo=0x0123456789abcdef,
                key_hi=0xfedcba9876543210, key_name='APIB', va_bits=48, tbi=False,
                el=1, enib=True, el2_enabled=True, hcr_api=True, el3_present=False,
                scr_api=True, fpac=False, fpaccombined=False, bti=False, gcs=False, pauth_lr=False)


class Original(BaseOriginal):
    def instruction(self, u, pc, size, context):
        super().instruction(u, pc, size, context)
        if self.failure is not None or pc == self.boundary or pc not in self.bus.code:
            return
        word = int.from_bytes(self.bus.code[pc], 'little')
        try:
            if pc in self.arch.pac_sites:
                result = self.arch.operation(pc, word, u.reg_read(A.UC_ARM64_REG_X30),
                                             u.reg_read(A.UC_ARM64_REG_SP))
                if pc == self.arch.pac_sites[pc].SIGN_PC:
                    u.reg_write(A.UC_ARM64_REG_X30, result)
                    u.reg_write(A.UC_ARM64_REG_PC, pc + 4)
                else:
                    u.reg_write(A.UC_ARM64_REG_PC, result)
            elif pc in {B + p for p in (0x87a94, 0x8c0ec, 0x86708, 0x86850)}:
                register = {0x87a94: 8, 0x8c0ec: 10, 0x86708: 28, 0x86850: 28}[pc - B]
                result = self.arch.operation(pc, word, u.reg_read(self.reg('x' + str(register))), 8)
                destination = 10 if pc == B + 0x8c0ec else 8
                u.reg_write(self.reg('x' + str(destination)), result)
                u.reg_write(A.UC_ARM64_REG_PC, pc + 4)
        except KeyError as exc:
            self.failure = ['architecture', pc, str(exc)]
            self.rollback = True
            u.emu_stop()


U = C.c_uint64
Read = C.CFUNCTYPE(C.c_int, C.c_void_p, U, U, C.c_uint, C.POINTER(U))
Resolve = C.CFUNCTYPE(C.c_int, C.c_void_p, U, C.POINTER(U))
Walk = C.CFUNCTYPE(C.c_int, C.c_void_p, U, U, C.c_uint, U, U, C.POINTER(U))
Diagnostic = C.CFUNCTYPE(C.c_int, C.c_void_p, U, U)


class Translation(C.Structure):
    _fields_ = [('context', C.c_void_p), ('read', Read), ('acquire', Read),
                ('resolve', Resolve), ('walk', Walk), ('diagnostic', Diagnostic)]


def readable(library, bus, va):
    calls = []
    @Read
    def read(ctx, pc, address, width, out):
        bus.pc = pc
        out[0] = int.from_bytes(bus.read(address, width), 'little')
        return 0
    @Read
    def acquire(ctx, pc, address, width, out):
        out[0] = bus.ordered.acquire_read(pc, address, width)
        return 0
    @Resolve
    def resolve(ctx, physical, out):
        calls.append(['resolve_8c08c', physical])
        return 71
    @Walk
    def walk(ctx, metadata, address, level, previous, page, out):
        calls.append(['walk_86694', metadata, address, level, previous, page])
        return 72
    @Diagnostic
    def diagnostic(ctx, fmt, argument):
        calls.append(['diagnostic_94a84', fmt, argument])
        return 73
    services = Translation(None, read, acquire, resolve, walk, diagnostic)
    out = U(0xa5a5a5a5a5a5a5a5)
    code = library.sptm_virtual_to_physical(C.byref(services), va, C.byref(out))
    return code, out.value, calls


def run(a):
    a.output.mkdir(parents=True, exist_ok=True)
    lib_path = a.output / 'readable.so'
    subprocess.run(['cc', '-shared', '-fPIC', '-O2', '-Wall', '-Wextra', '-Werror',
                    '-o', str(lib_path), str(Path(__file__).with_name('translation.c'))], check=True)
    library = C.CDLL(str(lib_path.resolve()))
    library.sptm_virtual_to_physical.argtypes = [C.POINTER(Translation), U, C.POINTER(U)]
    library.sptm_virtual_to_physical.restype = C.c_int
    sources, abi = images(a.artifact_root), load_abi(a.artifact_root)
    saved = json.loads(a.checkpoint.read_text())
    receipt = json.loads((a.map / 'source-receipt.json').read_text())
    code = {int(w[0], 16): bytes.fromhex(w[1]) for f in receipt['functions'] for w in f['words']}
    initial = {int(row['address'], 16) + k: byte for row in saved['blocks']
               for k, byte in enumerate(bytes.fromhex(row['bytes']))}
    reports = {}
    for name in ('direct-map', 'second-region', 'page-walk-boundary', 'missing-APIB'):
        f = abi.Frame.from_buffer_copy(bytes.fromhex(saved['frame']))
        assert f.pc == B + 0x87a74
        bus = Bus(sources, dict(code), initial)
        def put(address, value, width=8): bus.put(address, value.to_bytes(width, 'little'))
        put(B + 0xa53f8, 0 if name in ('direct-map', 'missing-APIB') else 0x100)
        put(B + 0x59220, 0x30000)
        put(B + 0x5bb40, 0x880000000)
        put(B + 0xa5a58, 2 if name == 'second-region' else 0, 4)
        # The first table row intentionally misses; second includes the panic VA.
        for row, values in ((0xa5a60, (0x900000000, 0x100000, 1)),
                            (0xa5a78, (0x890000000, 0x3c000, 2))):
            for offset, value, width in zip((0, 8, 16), values, (8, 8, 4)):
                put(B + row + offset, value, width)
        put(B + 0x5bb30, 0x800040000)
        config = None if name == 'missing-APIB' else LAB_APIB
        projection = RegisterProjection(bus.code, saved['register_slots'],
                        {int(k): v for k, v in saved['stack_banks'].items()}, spsel=saved['spsel'])
        arch = TranslationArch(bus, projection, config=config)
        other_bus = Bus(sources, dict(code), bus.memory)
        other_frame = abi.Frame.from_buffer_copy(bytes(f))
        other_arch = TranslationArch(other_bus, projection.fork(), config=config)
        boundary = B + (0x8c08c if name == 'page-walk-boundary' else 0x61008)
        model_bus = Bus(sources, dict(code), bus.memory)
        va, input_sp = f.x[0], f.sp
        native_stop = abi.Native(bus, arch, f, a.map / 'map.so').run(boundary)
        original = Original(other_bus, other_arch, other_frame, boundary)
        original.run()
        assert architectural(f) == architectural(other_frame), name
        assert bus.memory == other_bus.memory and bus.accesses == other_bus.accesses, name
        assert bus.domain.events == other_bus.domain.events, (name,
            next(((x, y) for x, y in zip(bus.domain.events, other_bus.domain.events) if x != y),
                 (len(bus.domain.events), len(other_bus.domain.events))))
        assert arch.signer.events == other_arch.signer.events, name
        report = dict(status='PASS', pc=hex(f.pc), native_stop=native_stop,
                      oracle_stop=original.failure, input_va=hex(va),
                      record_pointer=hex(int.from_bytes(bus.peek(RECORD + 0x38, 8), 'little')),
                      order_events=bus.domain.events, pac_events=arch.signer.events)
        if name == 'missing-APIB':
            assert f.pc == B + 0x87a74 and not bus.accesses
        else:
            rc, physical, calls = readable(library, model_bus, va)
            report['readable'] = dict(stop=rc, physical=hex(physical), calls=calls)
            # Compare all function data reads, excluding stack and code PAC reads.
            data_reads = [e for e in bus.accesses if e[0] == 'r' and
                          B + 0x50000 <= e[2] < B + 0xb0000 and e[2] not in code]
            assert data_reads == model_bus.accesses, name
            if name == 'page-walk-boundary':
                assert rc == 71 and f.pc == boundary and f.x[0] == 0x800040000
                assert calls == [['resolve_8c08c', f.x[0]]]
                assert bus.peek(RECORD + 0x38, 8) == va.to_bytes(8, 'little')
            else:
                assert rc == 0 and f.pc == boundary and native_stop is None
                expected = ((0x880000000 + va - 0x30000) if name == 'direct-map'
                            else (0x890000000 + va - 0x3c000))
                assert physical == expected
                assert bus.peek(RECORD + 0x38, 8) == physical.to_bytes(8, 'little')
                assert f.sp == int.from_bytes(bus.peek(input_sp + 0x18, 8), 'little')
                assert len(arch.signer.events) == 2
                if name == 'direct-map':
                    (a.output / 'checkpoint.json').write_text(json.dumps(dict(
                        frame=bytes(f).hex(), blocks=blocks(bus.memory),
                        register_slots=projection.registers, stack_banks=projection.banks,
                        spsel=projection.spsel, **report), indent=2))
        reports[name] = report
    (a.output / 'checks.json').write_text(json.dumps(dict(status='PASS', new_cases=4,
                        words=len(code), cases=reports), indent=2))
    print(json.dumps(dict(status='PASS', new_cases=4, words=len(code),
                         next_pc=hex(B + 0x61008))))


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--artifact-root', type=Path, required=True)
    p.add_argument('--map', type=Path, required=True)
    p.add_argument('--checkpoint', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    args = p.parse_args()
    resource.setrlimit(resource.RLIMIT_CPU, (60, 60))
    resource.setrlimit(resource.RLIMIT_AS, (2 * 1024**3, 2 * 1024**3))
    run(args)
