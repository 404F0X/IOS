"""One full raw-DT input case: real publication, then a real required lookup."""
import ast
import ctypes
import hashlib
import importlib.util
import json
import struct
import time
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from inputs import R, P, OUT, B, raw, read, segments, DT_FILE, ARGUMENT_ROOT

spec = importlib.util.spec_from_file_location('boot_dt_adapter', R / 'adapter.py')
join = importlib.util.module_from_spec(spec); spec.loader.exec_module(join)
abi = join.arguments.bootstrap.load_abi(str(P))
F = P / 'reconstruction/firmware-runtime'
spec = importlib.util.spec_from_file_location('boot_dt_runtime', F / 'apfs-vnode-pagein-r77/runtime.py')
runtime = importlib.util.module_from_spec(spec); spec.loader.exec_module(runtime)
nodes = [n for n in ast.parse((F / 'apfs-vnode-pagein-r77/engine.py').read_text()).body
         if isinstance(n, ast.ClassDef) and n.name in ('Bus', 'Arch')]
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'existing Bus/Arch', 'exec'))


def node(name, children=()):
    """Only this explicit test input serializer; no dynamic numeric property."""
    value = name.encode() + b'\0'
    return (struct.pack('<II', 1, len(children)) + b'name'.ljust(32, b'\0') +
            struct.pack('<I', len(value)) + value + bytes((-len(value)) % 4) + b''.join(children))


if DT_FILE is None:
    dt_path = OUT / 'input-no-dynamic-properties.dtb'
    dt_path.write_bytes(node('device-tree', (node('chosen', (node('memory-map'),)),)))
    dt_provenance = 'complete explicit minimal DT fixture, name properties only; no dynamic addresses or property values supplied'
else:
    dt_path = DT_FILE
    dt_provenance = 'caller-supplied complete raw DT bytes; no host parsing or rewriting of properties'
blob = dt_path.read_bytes()
keys = {k: hashlib.sha256(('explicit test PAC ' + k).encode()).digest() for k in ('ia', 'ib', 'da', 'db')}
pac = runtime.SoftwarePAC(keys)
# The image starts entirely unrelocated. The real 7378c loop produces the
# static wrapper pointer, including authenticated chain entries, before DT
# publication. No host relocation or static global-pointer fixture is used.
slot = B + 0x589a0
encoded = struct.unpack('<Q', read(slot, 8))[0]
preferred = min(va for _, va, *_ in segments)
assert encoded == 0x20000000054228
wrapper = preferred + (encoded & ((1 << 43) - 1))
assert wrapper == B + 0x58228
image = runtime.StrictImage(raw, 0, {}, pac)
bus = Bus(image)
bus.declare(0x30000, bytes(0x4000))
dt_address = 0x10000000
dt_storage = blob + bytes((-len(blob)) % 4096)
bus.declare(dt_address, dt_storage)
bootargs_source = 0x40000
bootargs = bytearray(0x488)
struct.pack_into('<QI', bootargs, 0x60, dt_address, len(blob))
bus.declare(bootargs_source, bootargs)


class SerialFixtureArch(Arch):
    """Existing explicit software PAC; RCpc reads the identical serial backing."""
    def __init__(self):
        super().__init__(pac, {})
        self.acquires = []
        self.chain_signings = 0

    def operation(self, pc, word, a, b):
        if pc == B + 0x73850:
            assert word == 0xd503211f
            self.chain_signings += 1
            return pac.sign(a, b, 'ia')
        if pc == B + 0x72990:
            assert word == int.from_bytes(read(pc, 4), 'little') and a == B + 0xa53f8 and b == 8
            value = int.from_bytes(bus.read_backing(a, b), 'little')
            self.acquires.append(dict(pc=hex(pc), address=hex(a), width=b, observed=hex(value), domain='explicit single-thread same Bus backing'))
            return value
        return super().operation(pc, word, a, b)


arch = SerialFixtureArch()
frame = abi.Frame(); frame.pc = B + 0x73638; frame.sp = 0x34000
# Actual enclosing function entry ABI: X0 points to complete caller BootArgs.
frame.x[0] = bootargs_source; frame.x[30] = 0x60000
aligned = 0
for fn in json.loads((OUT / 'source-receipt.json').read_text())['functions']:
    for pc, word, *_ in fn['words']:
        assert read(int(pc, 16), 4) == bytes.fromhex(word)
        aligned += 1
assert aligned == 683
started = time.monotonic()


def run(boundary):
    return join.run(bus, arch, frame, boundary, artifact_root=P, run_root=OUT, argument_root=ARGUMENT_ROOT)


published = run(B + 0x73698)
assert bytes(image.read(B + 0x58258, 0x488)) == bootargs
assert int.from_bytes(image.read(slot, 8), 'little') == wrapper
publication = dict(result=published, pc=hex(frame.pc), sp=hex(frame.sp),
                   wrapper_pointer=hex(wrapper), wrapper_bytes=image.read(wrapper, 16).hex(),
                   memory_map_node=hex(int.from_bytes(image.read(B + 0x586f8, 8), 'little')),
                   flags=hex(int.from_bytes(image.read(B + 0xa53f8, 8), 'little')))
lookup = None
if published['returned']:
    assert arch.acquires == [dict(pc=hex(B + 0x72990), address=hex(B + 0xa53f8), width=8, observed='0x1', domain='explicit single-thread same Bus backing')]
    assert int.from_bytes(image.read(wrapper, 8), 'little') == dt_address
    assert int.from_bytes(image.read(wrapper + 8, 8), 'little') == len(blob)
    map_node = int.from_bytes(image.read(B + 0x586f8, 8), 'little')
    assert dt_address <= map_node < dt_address + len(blob)
    if DT_FILE is None:
        assert map_node == dt_address + 108
    assert int.from_bytes(image.read(B + 0xa53f8, 8), 'little') == 3
    # A separately labelled ordinary local invocation on the published Bus,
    # not a claimed cold/main continuation past73698. The real prefix supplies
    # the required CL4-entry helper's arguments and LR without host returns.
    frame.pc = B + 0x74fe8
    lookup_result = run(0xfffffffffffffff0)
    lookup = dict(result=lookup_result, pc=hex(frame.pc), x0=hex(frame.x[0]),
                  lr=hex(frame.x[30]), sp=hex(frame.sp))
    if DT_FILE is None:
        assert frame.pc == B + 0x94a44 and frame.x[30] == B + 0x72908, lookup
        assert image.read(B + 0x586e0, 8) == read(B + 0x586e0, 8)
else:
    # Unmodified archived templates may take the real structural diagnostic.
    assert DT_FILE is not None, published

important = {B + x for x in (0x7382c, 0x72954, 0x725fc, 0x729a4, 0x72874, 0x7288c, 0x72728)}
observed = [dict(kind=row[0], pc=hex(row[1]), address=hex(row[2]), width=row[3],
                 data=row[4].hex() if isinstance(row[4], bytes) else row[4])
            for row in bus.raw_access if row[1] in important and (row[1] != B + 0x7382c or row[2] == slot)]
output = dict(original_words_aligned=aligned, dt_input=dict(path=str(dt_path), size=len(blob),
    provenance=dt_provenance, storage_address=hex(dt_address), storage_padding='explicit zero padding to4096 for mapped-memory string overreads',
    raw_bytes=blob.hex() if len(blob) <= 4096 else 'complete bytes remain in caller file'),
    inputs=dict(bootargs_source=hex(bootargs_source), bootargs_size='0x488',
                bootargs_fields='only +60 DT pointer/+68 DT length are set; all other bytes explicitly zero fixture',
                static_pointer_production=dict(slot=hex(slot), raw=hex(encoded), target=hex(wrapper), writer=hex(B + 0x7382c), source='actual guest pointer-chain relocation loop; no host fixup'),
                stack='30000..34000 explicit fixture', pac='existing explicit software PAC fixture; no hardware claim',
                dynamic_numeric_properties='none'),
    publication=publication, required_lookup=lookup, rcpc_acquires=arch.acquires,
    real_chain_pacia1716_calls=arch.chain_signings,
    accesses=observed, actual_dt_read_count=sum(1 for row in bus.raw_access if row[0] == 'r' and dt_address <= row[2] < dt_address + len(blob)),
    elapsed_seconds=round(time.monotonic() - started, 3),
    xnu='existing205/872d324 remains unexecuted; complete SPTMArgs and handoff still absent')
(OUT / 'checks.json').write_text(json.dumps(output, indent=2))
print(json.dumps({k: v for k, v in output.items() if k != 'accesses'}, indent=2))
