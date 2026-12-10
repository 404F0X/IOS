"""One target-word map for a real postMailbox -> lock -> ports -> unlock call."""
import ast
import json
from pathlib import Path
import subprocess
import textwrap

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from capstone.arm64 import *
from target import B, DEFAULT_KERNEL, image_binding

POST, STATUS, TRACE = B + 0x884ec10, B + 0x884ac5c, B + 0x8851978
VT = B + 0x7b1b4b8
NEW_WINDOWS = [('inbox_empty_bit17', STATUS, B + 0x884aca4),
               ('send_trace_entry', TRACE, B + 0x8851990)]


def build(kernel, artifacts, q):
    out = q / 'sep-pipeline'
    out.mkdir(exist_ok=True)
    _, _, image, fixups = image_binding(kernel)
    # Re-lift the accepted component words into one dispatch map. No old
    # execution cases run, and no component checkpoint RAM is imported.
    retained = []
    for path in ('sep-ap-send/transport-21G93/map/source-receipt.json',
                 'sep-interrupt-lock/map/source-receipt.json',
                 'sep-ap-mailbox-receive/map/source-receipt.json'):
        for fn in json.loads((q / path).read_text())['functions']:
            entry = int(fn['entry'], 16)
            if entry in (POST, B + 0x884b3e4, B + 0x884b428, B + 0x884abf8,
                         B + 0x815ab30, B + 0x8156844, B + 0x81568cc,
                         B + 0x802fb84, B + 0x884b4ec, B + 0x8851694,
                         B + 0x8851918):
                if not any(row['entry'] == fn['entry'] for row in retained):
                    retained.append(fn)
    assert len(retained) == 11, len(retained)
    cs = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    cs.detail = True
    functions = []
    for name, a, z in NEW_WINDOWS:
        data = bytes(image.raw_byte(a + n) for n in range(z - a))
        functions.append(dict(name=name, entry=hex(a), end=hex(z), words=[
            [hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str] for i in cs.disasm(data, a)]))
    new_words = sum(len(f['words']) for f in functions)
    functions += retained
    r77 = artifacts / 'reconstruction/firmware-runtime/apfs-vnode-pagein-r77'
    lift = artifacts / 'vm-vfs-upl/evidence/target/r40-upl-fault-return/lift.py'
    ns = dict(globals())
    exec(compile(ast.Module(body=[n for n in ast.parse(lift.read_text()).body
        if isinstance(n, ast.FunctionDef)], type_ignores=[]), str(lift), 'exec'), ns)
    original = (r77 / 'build.py').read_text()
    loop = next(n for n in ast.walk(ast.parse(original)) if isinstance(n, ast.For)
        and isinstance(n.target, ast.Name) and n.target.id == 'i'
        and isinstance(n.iter, ast.Name) and n.iter.id == 'decoded')
    translate = textwrap.dedent(ast.get_source_segment(original, loop))
    translate = translate.replace("if i.mnemonic in ('ldp','ldnp') and",
        "if False and i.mnemonic in ('ldp','ldnp') and", 1)
    cases = []
    for fn in functions:
        a, z = int(fn['entry'], 16), int(fn['end'], 16)
        data = bytes(image.raw_byte(a + n) for n in range(z - a))
        assert data == b''.join(bytes.fromhex(w[1]) for w in fn['words'])
        context = dict(globals(), ns=ns, raw=data, off=0, va=a,
            decoded=list(cs.disasm(data, a)), cases=[], words=[], unsupported=[],
            calls=set(), emitted=set())
        exec(compile(translate, __file__ + ':same-Bus-map', 'exec'), context)
        assert not context['unsupported'], context['unsupported']
        cases += context['cases']
    slots = []
    for offset in (0x5f0, 0x5f8, 0x638, 0x640, 0x688):
        slots.append(dict(address=VT + offset, offset=offset, **fixups[VT + offset]))
    source = dict(kernel=str(kernel), functions=functions, vtable=VT, slots=slots,
        new_words=new_words, retained_words=sum(len(f['words']) for f in retained),
        entry_contract='explicit ready-object method ABI; no constructor or mapping success inferred',
        runtime_vtable_signatures='explicit software LAB loader inputs from actual format8 targets')
    directory = out / 'map'
    directory.mkdir(exist_ok=True)
    (directory / 'lifted.inc').write_text('\n'.join(cases) + '\n')
    for name in ('map.c', 'map.h'):
        (directory / name).write_bytes((r77 / name).read_bytes())
    (directory / 'source-receipt.json').write_text(json.dumps(source, indent=2) + '\n')
    (out / 'source.json').write_text(json.dumps(source, indent=2) + '\n')
    (out / 'target.asm').write_text('\n'.join(' '.join(w) for f in functions for w in f['words']) + '\n')
    subprocess.run(['cc', '-shared', '-fPIC', '-O0', '-o', str(directory / 'map.so'),
                    str(directory / 'map.c')], check=True)
    subprocess.run(['cc', '-shared', '-fPIC', '-O2', '-Wall', '-Wextra', '-Werror',
                    '-o', str(out / 'pipeline.so'), str(Path(__file__).with_name('pipeline.c'))], check=True)
    return out, source
