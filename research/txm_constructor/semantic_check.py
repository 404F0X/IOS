"""Readable full constructor/UDID versus instrumented target words.

Only external calls are shared. Constructor/UDID branches and writes are the C
implementation, with state effects, call order and failure frontiers compared.
"""
import argparse
import ctypes as C
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'txm_pacia'))
from provider import PACIAArch
spec = importlib.util.spec_from_file_location('txm_pacia_fixtures', HERE.parent / 'txm_pacia/constructor_check.py')
fixtures = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixtures)
log, B = fixtures.log, fixtures.B
from discover import target, read_va

U, N = C.c_uint64, C.c_uint32
Read = C.CFUNCTYPE(C.c_int, C.c_void_p, U, U, C.c_void_p, N)
Write = C.CFUNCTYPE(C.c_int, C.c_void_p, U, U, C.c_void_p, N)
Call = C.CFUNCTYPE(C.c_int, C.c_void_p, U, U, U, C.POINTER(U), C.POINTER(U))
Sign = C.CFUNCTYPE(C.c_int, C.c_void_p, U, U, U, C.POINTER(U))


class Services(C.Structure):
    _fields_ = [('opaque', C.c_void_p), ('read', Read), ('write', Write), ('call', Call), ('pacia', Sign)]


class Result(C.Structure):
    _fields_ = [('completed', N), ('boundary_pc', U)]


ARGUMENTS = {0x210a4: 0, 0x20e64: 0, 0x1ccf8: 1, 0x20fcc: 0,
             0x18470: 1, 0x41834: 4, 0x41a4c: 5, 0x2157c: 2,
             0x2487c: 6, 0x260ac: 4, 0x2117c: 0, 0x20bdc: 2, 0x209b4: 1}


def observed(base):
    class Observed(base):
        def __init__(self, *args, case, **kwargs):
            super().__init__(*args, **kwargs)
            self.case, self.calls, self.pending_call = case, [], None

        def peek(self, address, width):
            return bytes(self.memory[address + i] if address + i in self.memory else
                         read_va(self.raw, self.parsed, address + i, 1)[0] for i in range(width))

        def capture(self, pc, entry, sp, arguments):
            if entry == B + 0x21380:  # The readable UDID is part of the model.
                return
            count = ARGUMENTS[entry - B]
            row = dict(pc=pc, entry=entry, sp=sp, args=list(arguments[:count]))
            if entry == B + 0x1ccf8:
                text = self.peek(arguments[0], 128).split(b'\0')[0]
                if b'%' in text:
                    row['varargs'] = [int.from_bytes(self.peek(sp, 8), 'little')]
            if entry == B + 0x2157c:
                row['varargs'] = list(struct.unpack('<QQ', self.peek(sp, 16)))
            self.calls.append(row)

        def emit(self, event):
            _, pc, kind, word, entry, a, b, c = event
            if kind == 100:
                self.pending_call = dict(pc=pc, entry=entry, sp=c, args=[a, b])
            elif kind == 101:
                self.pending_call['args'].extend((a, b, c))
            elif kind == 102:
                call = self.pending_call
                call['args'].extend((a, b, c))
                self.capture(call['pc'], call['entry'], call['sp'], call['args'])
                self.pending_call = None
            return super().emit(event)

        def write(self, address, value):
            failure = {'partial-policy-write': B + 0x1b308,
                       'partial-signed-pointer': B + 0x1b37c}.get(self.case)
            if self.pc == failure and address == (B + 0x10560 if self.case == 'partial-policy-write' else B + 0x10598):
                super().write(address, value[:4])
                self.failed_beat = (address + 4,)
                raise KeyError(('explicit partial write', address + 4))
            return super().write(address, value)
    return Observed


def create(raw, parsed, abi, case):
    # Reuse only explicit backing setup; no old test is re-executed.
    base, frame = log.bus_and_frame(raw, parsed, abi, completed=7)
    bus = observed(type(base))(raw, parsed, completion_contract='serial-synchronous', case=case)
    bus.memory, bus.accesses = dict(base.memory), []
    props = [('name', b'chosen\0'), ('research-enabled', struct.pack('<I', 1)),
             ('amfi-only-platform-code', struct.pack('<I', 0 if case == 'restore-policy' else 1)),
             ('chip-id', struct.pack('<I', 0x8132)),
             ('unique-chip-id', struct.pack('<Q', 0x0123456789abcdef))]
    chosen = log.node(props)
    product = log.node([('name', b'product\0'), ('udid-version', struct.pack('<I', 1 if case == 'unsupported-udid-version' else 2))])
    model = b'Mac14,2\0' if case == 'mac-policy' else b'iPad16,3\0'
    tree = log.node([('name', b'device-tree\0'), ('model', model)],
                    [chosen] if case == 'missing-product' else [chosen, product])
    bus.put(log.DT, tree + bytes(32))
    bus.put(B + 0x10458, struct.pack('<QQB', log.DT, len(tree), 1))
    boot = b'-restore\0' if case == 'restore-policy' else b'\0'
    bus.put(log.BOOTARGS, boot.ljust(32, b'\0'))
    bus.put(B + 0x10670, struct.pack('<Q', log.BOOTARGS))
    if case == 'invalid-embedded-der': bus.put(B + 0xc6c4, b'\0')
    frame.pc = B + 0x1b214
    pac = PACIAArch(log.PAC(), bus, config=None if case == 'missing-pac-context' else fixtures.LAB_CONFIG)
    return bus, frame, pac, log.SerialLogArch(pac, bus)


def in_state(address):
    return (B + 0x10428 <= address < B + 0x10689 or
            log.LOG <= address < log.LOG + log.LOG_SIZE or
            B + 0x5c364 <= address < B + 0x5c36c)


def effects(bus):
    return [row for row in bus.accesses if row[0] == 'w' and in_state(int(row[2], 16))]


def run(args):
    args.output.mkdir(parents=True, exist_ok=True)
    library = args.output / 'constructor-model.so'
    build = subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-shared', '-fPIC', '-O2',
                            str(HERE / 'constructor.c'), '-o', str(library)], capture_output=True, text=True, timeout=45)
    (args.output / 'build.json').write_text(json.dumps(dict(returncode=build.returncode, stderr=build.stderr), indent=2))
    if build.returncode: raise RuntimeError(build.stderr)
    model = C.CDLL(str(library.resolve()))
    model.txm_constructor_initialize.argtypes = [C.POINTER(Services), U]
    model.txm_constructor_initialize.restype = Result
    raw, parsed = target(args.payload)
    abi = log.adapter.load_abi(args.artifact_root)
    maps = (args.trace_map, args.restore_map, args.log_map, args.helper_map)
    def execute(bus, arch, frame, returned):
        return log.adapter.run(bus, arch, frame, returned, artifact_root=args.artifact_root,
                               map_directory=args.context_map, extra_maps=maps)
    cases = ('ipad-constructor', 'mac-policy', 'restore-policy', 'unsupported-udid-version',
             'missing-product', 'missing-pac-context', 'partial-policy-write',
             'partial-signed-pointer', 'invalid-embedded-der')
    reports = {}
    for name in cases:
        reference, frame, reference_pac, reference_arch = create(raw, parsed, abi, name)
        original = execute(reference, reference_arch, frame, log.RETURN)
        projected, _, projected_pac, projected_arch = create(raw, parsed, abi, name)
        faults = []

        @Read
        def read(_, pc, address, destination, width):
            try:
                projected.pc = pc
                C.memmove(destination, projected.read(address, width), width)
                return 1
            except Exception as exc:
                faults.append(dict(operation='read', pc=pc, address=address, reason=str(exc))); return 0

        @Write
        def write(_, pc, address, source, width):
            try:
                projected.pc = pc
                projected.write(address, C.string_at(source, width))
                return 1
            except Exception as exc:
                faults.append(dict(operation='write', pc=pc, address=projected.failed_beat[0], reason=str(exc))); return 0

        @Call
        def call(_, pc, entry, sp, registers, value):
            try:
                projected.capture(pc, entry, sp, list(registers[:8]))
                callee = abi.Frame()
                callee.x[:8] = registers[:8]
                callee.sp, callee.pc, callee.x[30] = sp, entry, pc + 4
                result = execute(projected, projected_arch, callee, pc + 4)
                if not result['returned']:
                    faults.append(dict(operation='call', pc=pc, entry=entry, target_pc=int(callee.pc),
                                       target_error=int(callee.error), result=result)); return 0
                value[0] = int(callee.x[0])
                return 1
            except Exception as exc:
                faults.append(dict(operation='call', pc=pc, entry=entry, reason=str(exc))); return 0

        @Sign
        def sign(_, pc, pointer, modifier, value):
            try:
                value[0] = projected_pac.operation(pc, 0xdac10230, pointer, modifier)
                return 1
            except Exception as exc:
                faults.append(dict(operation='pacia', pc=pc, reason=str(exc))); return 0

        services = Services(None, read, write, call, sign)
        result = model.txm_constructor_initialize(C.byref(services), log.STACK)
        report = dict(status='PENDING', original=original, native_pc=int(frame.pc),
                      model_completed=bool(result.completed), model_boundary=int(result.boundary_pc),
                      faults=faults, original_calls=reference.calls, projected_calls=projected.calls,
                      original_writes=effects(reference), projected_writes=effects(projected),
                      original_pacia=reference_pac.events, projected_pacia=projected_pac.events)
        reports[name] = report
        (args.output / 'checks.json').write_text(json.dumps(dict(cases=reports), indent=2))
        assert effects(reference) == effects(projected), (name, 'state write sequence')
        assert reference.calls == projected.calls, (name, 'external calls')
        assert reference_pac.events == projected_pac.events, (name, 'PACIA')
        for address, width in ((B + 0x10428, 0x261), (log.LOG, log.LOG_SIZE), (B + 0x5c364, 8)):
            assert reference.peek(address, width) == projected.peek(address, width), (name, hex(address))
        assert bool(result.completed) == original['returned'], (name, 'completion', faults)
        if result.completed:
            assert frame.sp == log.STACK
        elif faults[-1]['operation'] == 'call':
            assert faults[-1]['target_pc'] == frame.pc, (name, faults[-1], hex(frame.pc))
        else:
            assert result.boundary_pc == frame.pc, (name, hex(result.boundary_pc), hex(frame.pc))
        report['status'] = 'PASS'
    final = dict(cases=reports, provenance='readable constructor/UDID control and writes; all external callees execute target words on each side; explicit laboratory PAC and DT/boot/log fixtures',
                 comparison='state write address/width/value/order, complete state/log/counters, PACIA and external call arguments/order, return or precise dependency/fault stop; CPU stack-save/register equivalence outside projection')
    (args.output / 'checks.json').write_text(json.dumps(final, indent=2))
    print(json.dumps(dict(result='PASS', new_cases=len(cases), cases=list(cases))))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--payload', type=Path, required=True)
    parser.add_argument('--artifact-root', type=Path, required=True)
    parser.add_argument('--trace-map', type=Path, required=True)
    parser.add_argument('--restore-map', type=Path, required=True)
    parser.add_argument('--log-map', type=Path, required=True)
    parser.add_argument('--helper-map', type=Path, required=True)
    parser.add_argument('--context-map', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    run(parser.parse_args())
