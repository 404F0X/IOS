"""New receiver continuation cases: original words, translated code, readable C."""
import argparse
import ctypes as C
import json
from pathlib import Path
import resource
import subprocess

from dispatch_runtime import Bus, DispatchArch, PanicProjection, B, OWNER, resume
from check import Original as BaseOriginal, architectural, blocks
from panic_target import images
from receiver_adapter import load_abi
from unicorn import arm64_const as A

PROFILE = dict(va_bits=48, tbi=False, address_type='instruction')
INVENTORY = dict(complete=True, ordinary_memory='same-domain-synchronous-serial',
                 other_async_operations=[])


class Original(BaseOriginal):
    """CASH executes in Unicorn; architectural projection effects are explicit."""
    def __init__(self, *args):
        super().__init__(*args, cpu_model=A.UC_CPU_ARM64_MAX)
        self.pending_cas = None
        self.pending_sp = None

    def finish_previous(self):
        if self.pending_cas is not None:
            pc, address, expected, desired, section = self.pending_cas
            try:
                self.bus.record_cas(pc, address, expected, desired,
                                    self.u.reg_read(A.UC_ARM64_REG_X8))
            finally:
                section.__exit__(None, None, None)
                self.pending_cas = None
        if self.pending_sp is not None:
            pc, word = self.pending_sp
            self.arch.operation(pc, word, self.u.reg_read(A.UC_ARM64_REG_SP), 0)
            self.pending_sp = None

    def instruction(self, u, pc, size, context):
        self.finish_previous()
        super().instruction(u, pc, size, context)
        if self.failure is not None or pc == self.boundary or pc not in self.bus.code:
            return
        word = int.from_bytes(self.bus.code[pc], 'little')
        try:
            if pc == B + 0x6101c:
                value = self.arch.operation(pc, word, u.reg_read(A.UC_ARM64_REG_X9), 0)
                u.reg_write(A.UC_ARM64_REG_SP, value)
                u.reg_write(A.UC_ARM64_REG_PC, pc + 4)
            elif pc == B + 0x61020:
                value = self.arch.operation(pc, word, u.reg_read(A.UC_ARM64_REG_X30), 0)
                u.reg_write(A.UC_ARM64_REG_X30, value)
                u.reg_write(A.UC_ARM64_REG_PC, pc + 4)
            elif pc == B + 0x61058:
                self.pending_sp = pc, word
            elif pc == B + 0x61074:
                section = self.bus.domain.serial_section()
                section.__enter__()
                self.pending_cas = (pc, u.reg_read(A.UC_ARM64_REG_X10),
                    u.reg_read(A.UC_ARM64_REG_X8), u.reg_read(A.UC_ARM64_REG_X9), section)
            elif pc == B + 0x61098:
                self.arch.operation(pc, word, 0, 0)
                u.reg_write(A.UC_ARM64_REG_PC, pc + 4)
        except KeyError as exc:
            self.failure = ['architecture', pc, str(exc)]
            self.rollback = True
            u.emu_stop()

    def run(self):
        try:
            super().run()
        finally:
            if self.pending_cas is not None:
                self.pending_cas[-1].__exit__(None, None, None)
                self.pending_cas = None


U = C.c_uint64
Read = C.CFUNCTYPE(C.c_int, C.c_void_p, U, U, C.c_uint, C.POINTER(U))
Write = C.CFUNCTYPE(C.c_int, C.c_void_p, U, U, C.c_uint, U)
Arch = C.CFUNCTYPE(C.c_int, C.c_void_p, U, C.c_uint32, U, U, C.POINTER(U))


class Services(C.Structure):
    _fields_ = [('context', C.c_void_p), ('read', Read), ('write', Write), ('arch', Arch)]


class Dispatch(C.Structure):
    _fields_ = [(k, U) for k in ('sp', 'fp', 'lr', 'message', 'record', 'event',
                                'dispatch_pc', 'dispatch_lr')]


def readable(library, bus, arch, frame):
    errors = []
    @Read
    def read(ctx, pc, address, width, out):
        try:
            bus.pc = pc
            out[0] = int.from_bytes(bus.read(address, width), 'little')
            return 0
        except Exception as exc:
            errors.append([pc, repr(exc)]); return 91
    @Write
    def write(ctx, pc, address, width, value):
        try:
            bus.pc = pc
            bus.write(address, value.to_bytes(width, 'little'))
            return 0
        except Exception as exc:
            errors.append([pc, repr(exc)]); return 92
    @Arch
    def architecture(ctx, pc, word, a, b, out):
        try:
            out[0] = arch.operation(pc, word, a, b)
            return 0
        except KeyError as exc:
            errors.append([pc, repr(exc)]); return 93
    services = Services(None, read, write, architecture)
    state = Dispatch(frame.sp, frame.x[29], frame.x[30], frame.x[0], 0, 0, 0, 0)
    stop = library.sptm_prepare_panic_dispatch(C.byref(services), C.byref(state))
    return stop, state, errors


def run(a):
    a.output.mkdir(parents=True, exist_ok=True)
    library_path = a.output / 'readable.so'
    subprocess.run(['cc', '-shared', '-fPIC', '-O2', '-Wall', '-Wextra', '-Werror',
                    '-o', str(library_path), str(Path(__file__).with_name('dispatch.c'))], check=True)
    library = C.CDLL(str(library_path.resolve()))
    library.sptm_prepare_panic_dispatch.argtypes = [C.POINTER(Services), C.POINTER(Dispatch)]
    library.sptm_prepare_panic_dispatch.restype = C.c_int
    sources, abi = images(a.artifact_root), load_abi(a.artifact_root)
    saved = json.loads(a.checkpoint.read_text())
    receipt = json.loads((a.map / 'source-receipt.json').read_text())
    code = {int(w[0], 16): bytes.fromhex(w[1]) for fn in receipt['functions'] for w in fn['words']}
    initial = {int(row['address'], 16) + k: byte for row in saved['blocks']
               for k, byte in enumerate(bytes.fromhex(row['bytes']))}
    results = {}
    for name, owner in (('first-panic', 0x8000), ('same-owner', 2),
                        ('other-owner', 3), ('missing-DMB-inventory', 0x8000)):
        frame = abi.Frame.from_buffer_copy(bytes.fromhex(saved['frame']))
        assert frame.pc == B + 0x61008
        bus = Bus(sources, dict(code), initial, cas_failure_writeback='observed-value')
        bus.put(OWNER, owner.to_bytes(2, 'little'))
        cpu = saved['register_slots']['s3_6_c15_c11_1']
        bus.put(cpu + 0xdc8, (2).to_bytes(2, 'little'))
        bus.put(B + 0xa4ec8, bytes([0xa5]) * 40)
        if name == 'same-owner':
            # Explicit signed-pointer input exercises XPACI's non-identity path.
            frame.x[30] = 0x9e9efff017020b68
        inventory = None if name == 'missing-DMB-inventory' else INVENTORY
        def projection():
            return PanicProjection(dict(code), saved['register_slots'],
                {int(k): v for k, v in saved['stack_banks'].items()}, spsel=saved['spsel'],
                pointer_profile=PROFILE, dmb_inventory=inventory)
        arch = DispatchArch(bus, projection())
        other_bus, model_bus = (Bus(sources, dict(code), bus.memory,
                    cas_failure_writeback='observed-value') for _ in range(2))
        other_arch, model_arch = DispatchArch(other_bus, projection()), DispatchArch(model_bus, projection())
        other_frame, model_frame = (abi.Frame.from_buffer_copy(bytes(frame)) for _ in range(2))
        original_sp, original_lr = frame.sp, frame.x[30]
        resumed = resume(bus, arch, frame, artifact_root=a.artifact_root, map_directory=a.map)
        stop = resumed['stop']
        original = Original(other_bus, other_arch, other_frame, B + 0x8e918)
        original.run()
        assert architectural(frame) == architectural(other_frame), (name, hex(frame.pc), stop, original.failure)
        assert bus.memory == other_bus.memory, (name, 'memory')
        if bus.accesses != other_bus.accesses:
            raise AssertionError((name, bus.accesses[-4:], other_bus.accesses[-4:]))
        assert bus.domain.events == other_bus.domain.events, (name, next(
            ((x, y) for x, y in zip(bus.domain.events, other_bus.domain.events) if x != y),
            (len(bus.domain.events), len(other_bus.domain.events))))
        assert arch.projection.events == other_arch.projection.events, name
        model_stop, model, errors = readable(library, model_bus, model_arch, model_frame)
        assert bus.memory == model_bus.memory and bus.accesses == model_bus.accesses, name
        assert arch.projection.events == model_arch.projection.events, name
        assert bus.domain.events == model_bus.domain.events, name
        assert frame.sp == model.sp and frame.x[29] == model.fp and frame.x[30] == model.lr, name
        selected_record = cpu + 0x930 if owner & 0x8000 else B + 0xa4ec8
        report = dict(status='PASS', pc=hex(frame.pc), stop=stop, readable_stop=model_stop,
                      readable_errors=errors, owner_before=hex(owner),
                      owner_after=hex(int.from_bytes(bus.peek(OWNER, 2), 'little')),
                      record=hex(selected_record), record_bytes=bus.peek(selected_record, 40).hex(),
                      entry_sp=hex(original_sp), entry_lr=hex(original_lr),
                      stack_banks=arch.projection.banks, spsel=arch.projection.spsel,
                      register_events=arch.projection.events, ordered_events=bus.domain.events)
        assert arch.projection.daif == 0x3c0 and arch.projection.spsel == 1
        assert arch.projection.banks[0] == original_sp and arch.projection.banks[1] == frame.sp
        assert int.from_bytes(bus.peek(selected_record + 16, 8), 'little') == original_sp
        if name == 'missing-DMB-inventory':
            assert frame.pc == B + 0x61098 and model_stop == 93 and len(errors) == 1
        else:
            assert frame.pc == B + 0x8e918 and stop is None and model_stop == 0 and not errors
            event = 11 if name == 'other-owner' else 9
            assert frame.x[0] == model.event == event and frame.x[1] == model.record == selected_record
            assert frame.x[30] == model.dispatch_lr == B + 0x610b4
            report['event'] = event
            if name == 'first-panic':
                (a.output / 'checkpoint.json').write_text(json.dumps(dict(
                    **report, frame=bytes(frame).hex(), blocks=blocks(bus.memory),
                    register_slots=arch.projection.registers, daif=arch.projection.daif), indent=2))
        results[name] = report
    (a.output / 'checks.json').write_text(json.dumps(dict(status='PASS', new_cases=4,
                        words=len(code), cases=results), indent=2))
    print(json.dumps(dict(status='PASS', new_cases=4, words=len(code), next_pc=hex(B + 0x8e918))))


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
