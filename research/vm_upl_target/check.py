"""New iodone-dispatch cases: readable C / lifted target / original words.

The caller-owned UPL and completion context are explicit fixtures. No real
filesystem callback or runtime PAC key is inferred, installed or emulated.
"""
import ast
import ctypes as C
import hashlib
import json
import pathlib
import struct
import types

import unicorn as uc
from unicorn import arm64_const as A
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

from inputs import P, OUT, B, raw
from adapter import load_abi, run

U = C.c_uint64
OLD = P / 'reconstruction/firmware-runtime/apfs-vnode-pagein-r77'


def bounded_unicorn(*args, **kwargs):
    emulator = uc.Uc(*args, **kwargs)
    emulator.ctl_set_tcg_buffer_size(16 * 1024**2)
    return emulator


bounded_uc = types.SimpleNamespace(**vars(uc))
bounded_uc.Uc = bounded_unicorn
ns = dict(C=C, U=U, json=json, pathlib=pathlib, hashlib=hashlib,
          struct=struct, uc=bounded_uc, A=A, Cs=Cs, CS_ARCH_ARM64=CS_ARCH_ARM64,
          CS_MODE_ARM=CS_MODE_ARM)
for filename, names in (('runtime.py', {'SoftwarePAC', 'StrictImage'}),
                        ('engine.py', {'Bus', 'Arch', 'Original'})):
    tree = ast.parse((OLD / filename).read_text())
    exec(compile(ast.Module(body=[n for n in tree.body if isinstance(n, ast.ClassDef)
                                and n.name in names], type_ignores=[]),
                 str(OLD / filename) + ':existing-engines', 'exec'), ns)
ABI = load_abi(str(P))
receipt = json.loads((OUT / 'source-receipt.json').read_text())
code = {int(w[0], 16): bytes.fromhex(w[1]) for fn in receipt['functions']
        for w in fn['words']}
UPL, CTX, PAYLOAD, THREAD = 0x50000, 0x55000, 0x58000, 0x60000
SP, RETURN, CALLBACK = 0x34000, 0x70000, 0x90000
ENTRY = B + 0x80f96a8


def fixture(refs):
    pac = ns['SoftwarePAC']({k: hashlib.sha256(('explicit test PAC ' + k).encode()).digest()
                             for k in ('ia', 'ib', 'da', 'db')})
    bus = ns['Bus'](ns['StrictImage'](raw, 0x8000, {}, pac))
    bus.code = code
    upl = bytearray(0x90)
    struct.pack_into('<I', upl, 0x10, refs)
    # Ordinary, nonvector UPL; no map_object is consumed before the boundary.
    struct.pack_into('<Q', upl, 0x50, CTX)
    bus.declare(UPL, upl)
    bus.declare(CTX, struct.pack('<QQI', PAYLOAD,
                               pac.sign(CALLBACK, 0xd507, 'ia'), (-35) & 0xffffffff))
    thread = bytearray(0x500)
    struct.pack_into('<I', thread, 0x4a0, 0x12345678)
    bus.declare(THREAD, thread)
    bus.declare(SP - 0x4000, b'\xa5' * 0x4000)
    frame = ABI.Frame()
    for i in range(31):
        frame.x[i] = 0xabc000 + i * 0x100
    for i in range(32):
        frame.q[i][:] = bytes([i]) * 16
    frame.x[0], frame.x[30] = UPL, RETURN
    frame.pc, frame.sp, frame.nzcv = ENTRY, SP, 0x9
    arch = ns['Arch'](pac, {'tpidr_el1': THREAD})
    return bus, arch, frame


class Completion(C.Structure):
    _fields_ = [(k, U) for k in ('pc', 'x0', 'x1', 'lr', 'sp', 'kind', 'detail')]


Read = C.CFUNCTYPE(C.c_int, U, U, C.c_void_p, C.c_uint)
Auth = C.CFUNCTYPE(C.c_int, U, C.c_uint32, U, U, C.POINTER(U))
library = C.CDLL(str(OUT / 'completion.so'))
library.upl_deallocate_readable.argtypes = [Read, Read, Auth, U, U, U, U,
                                           C.POINTER(Completion)]
library.upl_deallocate_readable.restype = C.c_int


def readable(bus, arch):
    count = 0
    auths = []

    def mark(pc):
        nonlocal count
        bus.pc, bus.step = pc, (0, count)
        count += 1

    @Read
    def read(pc, address, destination, width):
        mark(pc)
        try:
            C.memmove(destination, bus.read(address, width), width)
            return 1
        except KeyError:
            return 0

    @Read
    def write(pc, address, source, width):
        mark(pc)
        try:
            bus.write(address, C.string_at(source, width))
            return 1
        except KeyError:
            return 0

    @Auth
    def authenticate(pc, word, value, modifier, destination):
        try:
            destination[0] = arch.operation(pc, word, value, modifier)
            auths.append([hex(pc), hex(word), hex(value), hex(modifier), hex(destination[0])])
            return 1
        except KeyError:
            return 0

    result = Completion()
    rc = library.upl_deallocate_readable(read, write, authenticate, UPL, THREAD,
                                         SP, RETURN, C.byref(result))
    assert rc == 0
    return result, auths


def registers(frame):
    return dict(x=list(frame.x), sp=int(frame.sp), pc=int(frame.pc),
                nzcv=int(frame.nzcv), q=[bytes(q).hex() for q in frame.q])


def accesses(bus, persistent=False):
    rows = bus.log
    return [r for r in rows if r[0] in ('r', 'w') and
            (not persistent or not SP - 0x4000 <= r[2] < SP)]


results = []
for refs in (1, 2):
    native_bus, native_arch, native_frame = fixture(refs)
    stop = run(native_bus, native_arch, native_frame, RETURN,
               artifact_root=P, run_root=OUT)
    raw_bus, raw_arch, raw_frame = fixture(refs)
    original = ns['Original'](raw_bus, raw_arch, raw_frame, code)
    raw_stop = original.run([RETURN, CALLBACK], limit=1000)
    assert raw_stop is None, raw_stop
    assert registers(native_frame) == registers(raw_frame), 'all GPR/SIMD/PC/SP/NZCV'
    assert native_bus.regions == raw_bus.regions, 'all declared memory including saved stack'
    assert accesses(native_bus) == accesses(raw_bus), 'ordered original/lifted memory beats'
    readable_bus, readable_arch, _ = fixture(refs)
    result, auths = readable(readable_bus, readable_arch)
    for address in (UPL, CTX, THREAD):
        assert native_bus.regions[address] == readable_bus.regions[address]
    assert accesses(native_bus, True) == accesses(readable_bus, True), 'readable persistent access order'
    expected_pc = CALLBACK if refs == 1 else RETURN
    assert native_frame.pc == result.pc == expected_pc
    assert native_frame.sp == result.sp == (SP - 0x40 if refs == 1 else SP)
    assert int.from_bytes(native_bus.regions[UPL][0x10:0x14], 'little') == refs - 1
    assert native_bus.regions[UPL][8:16] == bytes(8)
    if refs == 1:
        assert native_frame.x[0] == result.x0 == PAYLOAD
        assert native_frame.x[1] == result.x1 == 0xffffffdd
        assert native_frame.x[30] == result.lr == B + 0x80f97b0
        assert result.kind == 1 and len(auths) == 1
        assert stop['error'] == 2 and stop['detail'] == hex(CALLBACK)
    else:
        assert result.kind == 0 and not auths and stop['returned']
        assert not any(UPL + 0x50 <= r[2] < UPL + 0x58 for r in accesses(native_bus))
    name = 'last-reference-iodone' if refs == 1 else 'retained-reference'
    (OUT / (name + '-memory.json')).write_text(json.dumps({hex(a): bytes(d).hex()
                                                            for a, d in native_bus.regions.items()}, indent=2))
    (OUT / (name + '-access.json')).write_text(json.dumps(accesses(native_bus), indent=2))
    (OUT / (name + '-frame.json')).write_text(json.dumps(registers(native_frame), indent=2))
    results.append(dict(case=name, reference_before=refs, reference_after=refs-1,
                        lock_after=0, native_stop=stop, original_stop=raw_stop,
                        pc=hex(native_frame.pc), x0=hex(native_frame.x[0]),
                        x1=hex(native_frame.x[1]), lr=hex(native_frame.x[30]),
                        sp=hex(native_frame.sp), readable_kind=int(result.kind),
                        auth_calls=auths, original_registers_memory_order_equal=True,
                        readable_persistent_memory_order_equal=True))
report = dict(target_words=sum(len(fn['words']) for fn in receipt['functions']),
              fixture=dict(upl=hex(UPL), completion=hex(CTX), io_context=hex(PAYLOAD),
                           thread=hex(THREAD), owner='0x12345678',
                           callback=hex(CALLBACK), io_error=-35, entry=hex(ENTRY),
                           note='caller-owned completed ordinary UPL/header and completion context; '
                                'software PAC keys and callback PC explicit; callback body absent'),
              comparison='Unicorn original words / lifted target all registers and memory beats; '
                         'readable C compares persistent memory and callback ABI', cases=results)
(OUT / 'result.json').write_text(json.dumps(report, indent=2))
print(json.dumps(report, indent=2))
