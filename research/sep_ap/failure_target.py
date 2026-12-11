"""Bind the real SEP panic-buffer path reached after offline postMailbox."""
import ast
import json
from pathlib import Path
import subprocess
import textwrap

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from capstone.arm64 import *
from target import B, DEFAULT_KERNEL, image_binding

FAILURE, PANIC_STATE, SYNC, CREATE = (B + a for a in (0x951ae44, 0x9523ac4, 0x9522fbc, 0x9523938))
BACKING = B + 0xa1449d0
BUFFER = B + 0x8651914
WINDOWS = [('manager_panic_buffer_check', FAILURE, B+0x951ae84),
    ('AppleSEPPanicBuffer_state', PANIC_STATE, B+0x9523b04),
    ('shared_memory_channel_sync', SYNC, B+0x95230e0),
    ('AppleSEPPanicBuffer_create', CREATE, B+0x9523a08),
    ('IOSlaveMemory_backing', BACKING, B+0xa1449dc),
    ('manager_panic_buffer_publication', B+0x9518f30, B+0x9518f3c)]


def build(kernel, artifacts, q, *, out_name='sep-panic-buffer', windows=WINDOWS,
          retained_path='sep-constructor-pipeline'):
    out = q / out_name
    out.mkdir(exist_ok=True)
    _, _, image, fixups = image_binding(kernel)
    cs = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    cs.detail = True
    r77 = artifacts/'reconstruction/firmware-runtime/apfs-vnode-pagein-r77'
    lift = artifacts/'vm-vfs-upl/evidence/target/r40-upl-fault-return/lift.py'
    ns = dict(globals())
    exec(compile(ast.Module(body=[n for n in ast.parse(lift.read_text()).body
        if isinstance(n, ast.FunctionDef)], type_ignores=[]), str(lift), 'exec'), ns)
    original = (r77/'build.py').read_text()
    loop = next(n for n in ast.walk(ast.parse(original)) if isinstance(n, ast.For)
        and isinstance(n.target, ast.Name) and n.target.id == 'i'
        and isinstance(n.iter, ast.Name) and n.iter.id == 'decoded')
    translate = textwrap.dedent(ast.get_source_segment(original, loop)).replace(
        "if i.mnemonic in ('ldp','ldnp') and", "if False and i.mnemonic in ('ldp','ldnp') and", 1)
    functions, cases = [], []
    for name, a, z in windows:
        data = bytes(image.raw_byte(a+n) for n in range(z-a))
        context = dict(globals(), ns=ns, raw=data, off=0, va=a,
            decoded=list(cs.disasm(data, a)), cases=[], words=[], unsupported=[], calls=set(), emitted=set())
        exec(compile(translate, __file__+':R77', 'exec'), context)
        assert not context['unsupported'], context['unsupported']
        functions.append(dict(name=name, entry=hex(a), end=hex(z), words=context['words']))
        cases += context['cases']
    retained = json.loads((q/retained_path/'map/source-receipt.json').read_text())['functions']
    cases.append((q/retained_path/'map/lifted.inc').read_text())
    table = fixups[B+0x7cf7018]['target']
    assert fixups[table+0x88]['target'] == BACKING
    assert bytes(image.raw_byte(B+0x74a428a+n) for n in range(20)) == b'AppleSEPPanicBuffer\0'
    source = dict(kernel=str(kernel), functions=functions+retained,
        new_words=sum(len(f['words']) for f in functions),
        image_fixups={hex(a): fixups[a] for a in (B+0x7cf7018, table+0x88)},
        class_name='AppleSEPPanicBuffer', class_name_address=hex(B+0x74a428a),
        metaclass=hex(B+0xad7a4b8), size=0x28,
        allocator=dict(target=hex(B+0x8581240), view=hex(B+0x7d013d8), size=0x28),
        manager_field=dict(offset=0xf8, writer=hex(B+0x9518f38), input_memory_field=0x118),
        native_panic_buffer_produced=False)
    if out_name == 'sep-panic-buffer-memory':
        slot = B+0x7ad2770
        assert fixups[slot]['target'] == BUFFER and fixups[slot]['diversity'] == 0xf4f4
        source['buffer_method'] = dict(target=hex(BUFFER), vtable=hex(slot-0x148),
            slot=hex(slot), fixup=fixups[slot],
            public_source='xnu-10063.141.1/iokit/Kernel/IOBufferMemoryDescriptor.cpp:851..859',
            runtime_object_scope='explicit separate IOBufferMemoryDescriptor method ABI')
    directory = out/'map'
    directory.mkdir(exist_ok=True)
    (directory/'lifted.inc').write_text('\n'.join(cases)+'\n')
    for name in ('map.c', 'map.h'):
        (directory/name).write_bytes((r77/name).read_bytes())
    (directory/'source-receipt.json').write_text(json.dumps(source, indent=2)+'\n')
    (out/'source.json').write_text(json.dumps(source, indent=2)+'\n')
    (out/'target.asm').write_text('\n'.join(' '.join(w) for f in functions for w in f['words'])+'\n')
    subprocess.run(['cc', '-shared', '-fPIC', '-O0', '-o', str(directory/'map.so'), str(directory/'map.c')], check=True)
    subprocess.run(['cc', '-shared', '-fPIC', '-O2', '-Wall', '-Wextra', '-Werror', '-o',
        str(out/'failure.so'), str(Path(__file__).with_name('failure.c'))], check=True)
    return out, source
