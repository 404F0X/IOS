"""Differential check: readable C caller versus actual 260ac instructions.

Both sides call the existing target-word parser/evaluator. This isolates the
new caller reconstruction; it is not a second implementation of those callees.
"""
import argparse
import ctypes as C
import json
from pathlib import Path
import struct
import subprocess
import adapter
from check import Bus, FixturePAC, STACK, RETURN
from discover import B, ENTRY, target

U = C.c_uint64
PARSER, MATERIALIZER = B + 0x50c70, B + 0x50f2c


class Context(C.Structure):
    _fields_ = [('kind', U), ('begin', U), ('end', U)]


Zero = C.CFUNCTYPE(C.c_int, C.c_void_p, U, U)
Read = C.CFUNCTYPE(C.c_int, C.c_void_p, U, U, C.POINTER(U))
Parse = C.CFUNCTYPE(C.c_int, C.c_void_p, U, U, U, C.POINTER(Context), C.POINTER(U))
Materialize = C.CFUNCTYPE(C.c_int, C.c_void_p, U, C.POINTER(Context), U, C.POINTER(U))


class Services(C.Structure):
    _fields_ = [('opaque', C.c_void_p), ('zero16', Zero), ('read64', Read),
                ('parse', Parse), ('materialize', Materialize)]


class Result(C.Structure):
    _fields_ = [('completed', C.c_uint32), ('status', C.c_uint32), ('boundary_pc', U)]


def check(payload, artifact_root, map_directory, output):
    output.mkdir(parents=True, exist_ok=True)
    root = Path(__file__).resolve().parent
    library = output / 'context-model.so'
    proc = subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-shared', '-fPIC', '-O2', '-o', str(library), str(root / 'context.c')], capture_output=True, text=True, timeout=45)
    (output / 'build.json').write_text(json.dumps(dict(returncode=proc.returncode, stdout=proc.stdout, stderr=proc.stderr), indent=2))
    if proc.returncode:
        raise RuntimeError(proc.stderr)
    model = C.CDLL(str(library))
    model.txm_context_initialize.argtypes = [C.POINTER(Services), U, U, U, U]
    model.txm_context_initialize.restype = Result
    raw, parsed = target(payload)
    abi = adapter.load_abi(artifact_root)
    original_native = abi.Native
    rows = {}
    cases = [('embedded-policy', B + 0x10470, B + 0x10620, B + 0xc6c4, 0x12b, None, 0x40),
             ('null-der', B + 0x10470, B + 0x10620, 0, 0x12b, None, 0x12c40),
             ('zero-length', B + 0x10470, B + 0x10620, B + 0xc6c4, 0, None, 0x22c40),
             ('span-overflow', B + 0x10470, B + 0x10620, 0xfffffffffffffff0, 0x20, None, 0x32140),
             ('null-owner', 0, B + 0x10620, B + 0xc6c4, 0x12b, None, 0x40240),
             ('fresh-parser-sentinel', B + 0x10470, B + 0x10620, B + 0xc6c4, 0x12b, PARSER, 0x50140),
             ('fresh-materializer-sentinel', B + 0x10470, B + 0x10620, B + 0xc6c4, 0x12b, MATERIALIZER, 0x60140),
             ('second-zero-beat-fault', B + 0x10470, 0x60000, B + 0xc6c4, 0x12b, None, None)]

    def fixture(output_address):
        bus = Bus(raw, parsed)
        if output_address == 0x60000:
            bus.put(output_address, b'\xaa' * 16)
        return bus

    def mutate(bus):
        value = int.from_bytes(bus.read(B + 0x5c228, 8), 'little')
        bus.put(B + 0x5c228, struct.pack('<Q', value ^ 1))

    for name, owner, out, der, length, change_after, expected in cases:
        reference, projected = fixture(out), fixture(out)
        reference_calls, projected_calls = [], []
        class ObservedNative(original_native):
            def run(self, boundary=None):
                entry = int(self.frame.pc)
                if entry in (PARSER, MATERIALIZER):
                    count = 4 if entry == PARSER else 3
                    reference_calls.append(dict(target=hex(entry), args=list(self.frame.x[:count])))
                result = super().run(boundary)
                # A separately controlled mutation just after the callee
                # returns, before the caller reloads the global sentinel.
                if change_after == PARSER and self.frame.pc == B + 0x26128:
                    mutate(reference)
                if change_after == MATERIALIZER and self.frame.pc == B + 0x2615c:
                    mutate(reference)
                return result
        abi.Native = ObservedNative
        frame = abi.Frame()
        frame.sp, frame.pc, frame.x[30] = STACK, ENTRY, RETURN
        frame.x[0], frame.x[1], frame.x[2], frame.x[3] = owner, out, der, length
        try:
            reference_result = adapter.run(reference, FixturePAC(), frame, RETURN, artifact_root=artifact_root, map_directory=map_directory)
        finally:
            abi.Native = original_native

        fault = []
        context_address = STACK - 0x60 + 0x18
        copied_address = STACK - 0x60
        def target_call(entry, args, callee_return):
            projected_calls.append(dict(target=hex(entry), args=list(args)))
            callee = abi.Frame()
            callee.sp, callee.pc, callee.x[30] = STACK - 0x60, entry, callee_return
            callee.x[:len(args)] = args
            result = adapter.run(projected, FixturePAC(), callee, callee_return, artifact_root=artifact_root, map_directory=map_directory)
            if not result['returned']:
                raise KeyError(('target callee boundary', result))
            if entry == change_after:
                mutate(projected)
            return int(callee.x[0])

        @Zero
        def zero(_, pc, address):
            try:
                projected.pc = pc
                projected.write(address, bytes(16))
                return 1
            except KeyError as exc:
                fault.append(dict(pc=pc, address=address, reason=str(exc)))
                return 0
        @Read
        def read(_, pc, address, destination):
            try:
                projected.pc = pc
                destination[0] = int.from_bytes(projected.read(address, 8), 'little')
                return 1
            except KeyError as exc:
                fault.append(dict(pc=pc, address=address, reason=str(exc)))
                return 0
        @Parse
        def parse(_, owner_arg, begin, end, context, result):
            try:
                result[0] = target_call(PARSER, (owner_arg, context_address, begin, end), B + 0x26128)
                values = struct.unpack('<3Q', projected.read(context_address, 24))
                context[0] = Context(*values)
                return 1
            except KeyError as exc:
                fault.append(dict(service='parse', reason=str(exc)))
                return 0
        @Materialize
        def materialize(_, owner_arg, context, output_arg, result):
            try:
                value = context[0]
                projected.put(copied_address, struct.pack('<3Q', value.kind, value.begin, value.end))
                result[0] = target_call(MATERIALIZER, (owner_arg, copied_address, output_arg), B + 0x2615c)
                return 1
            except KeyError as exc:
                fault.append(dict(service='materialize', reason=str(exc)))
                return 0
        services = Services(None, zero, read, parse, materialize)
        result = model.txm_context_initialize(C.byref(services), owner, out, der, length)
        width = 16 if expected is None else 64
        original_output, model_output = reference.read(out, width), projected.read(out, width)
        assert original_output == model_output, name
        assert reference_calls == projected_calls, (name, reference_calls, projected_calls)
        if expected is None:
            assert not result.completed and frame.error == 1
            assert result.boundary_pc == frame.pc == B + 0x260d8
            assert fault[-1]['address'] == frame.detail == out + 16
            assert model_output == bytes(16)
        else:
            assert reference_result['returned'] and result.completed
            assert result.status == frame.x[0] == expected, (name, hex(result.status), hex(frame.x[0]))
        rows[name] = dict(status='PASS', completed=bool(result.completed), result=hex(result.status) if result.completed else None, boundary=hex(result.boundary_pc), calls=projected_calls, output=model_output.hex(), faults=fault)
        (output / 'checks.json').write_text(json.dumps(dict(cases=rows), indent=2))
    report = dict(cases=rows, scope='readable C caller versus target 260ac words; callees shared as implemented target-word services', provenance='file-backed target constants/DER and explicit stack/PAC; controlled sentinel mutations are test inputs')
    (output / 'checks.json').write_text(json.dumps(report, indent=2))
    print(json.dumps({name: row['status'] for name, row in rows.items()}))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--payload', type=Path, required=True)
    parser.add_argument('--artifact-root', type=Path, required=True)
    parser.add_argument('--map-directory', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    check(args.payload, args.artifact_root, args.map_directory, args.output)
