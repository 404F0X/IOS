"""Compile actual environment save, FE receiver, and panic publication words."""
import argparse
import ast
import json
from pathlib import Path
import subprocess
import textwrap
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from capstone.arm64 import *
from panic_target import B, SPANS, image_read, images


def build(root, output, *, spans=SPANS, translate_extension=None):
    sources = images(root)
    old = root / 'reconstruction/firmware-runtime/apfs-vnode-pagein-r77'
    lift = root / 'vm-vfs-upl/evidence/target/r40-upl-fault-return/lift.py'
    ns = dict(globals())
    tree = ast.parse(lift.read_text())
    exec(compile(ast.Module(body=[n for n in tree.body if isinstance(n, ast.FunctionDef)],
                            type_ignores=[]), str(lift), 'exec'), ns)
    translate_original = ns['translate']

    def translate(i):
        if translate_extension is not None:
            extension = translate_extension(i)
            if extension is not None:
                return extension
        if i.mnemonic == 'msr' and i.op_str.startswith('spsel,'):
            # The old general translator passes zero for an immediate operand.
            # This operation must save the actual outgoing working SP.
            return f's->sp=archop(s,{int.from_bytes(i.bytes,"little")}U,s->sp,0);'
        return translate_original(i)

    ns['translate'] = translate
    source = (old / 'build.py').read_text()
    loop = next(n for n in ast.walk(ast.parse(source)) if isinstance(n, ast.For)
                and isinstance(n.target, ast.Name) and n.target.id == 'i'
                and isinstance(n.iter, ast.Name) and n.iter.id == 'decoded')
    body = textwrap.dedent(ast.get_source_segment(source, loop))
    cs = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    cs.detail = True
    cases, functions = [], []
    for lo, hi in spans:
        va = B + lo
        raw = image_read(sources, va, hi - lo)
        decoded = list(cs.disasm(raw, va))
        assert len(decoded) * 4 == len(raw)
        context = dict(globals(), ns=ns, va=va, raw=raw, off=0, decoded=decoded,
                       cases=[], words=[], unsupported=[], calls=set(), emitted=set())
        exec(compile(body, str(old / 'build.py') + ':translation-loop', 'exec'), context)
        assert not context['unsupported'], context['unsupported']
        cases.extend(context['cases'])
        functions.append(dict(entry=hex(va), end=hex(B + hi), words=context['words']))
    output.mkdir(parents=True, exist_ok=True)
    (output / 'lifted.inc').write_text('\n'.join(cases))
    (output / 'map.h').write_bytes((old / 'map.h').read_bytes())
    machine = (old / 'map.c').read_text().replace('0xfffffe0000000000ULL', hex(B) + 'ULL')
    (output / 'map.c').write_text(machine)
    (output / 'source-receipt.json').write_text(json.dumps(dict(
        uuids=[p['uuid'][0] for _, p in sources], functions=functions, unsupported=[]), indent=2))
    result = subprocess.run(['cc', '-shared', '-fPIC', '-O0', '-o', str(output / 'map.so'),
                             str(output / 'map.c')], capture_output=True, text=True, timeout=45)
    report = dict(returncode=result.returncode, stderr=result.stderr, words=len(cases))
    (output / 'build.json').write_text(json.dumps(report, indent=2))
    print(json.dumps(report))
    if result.returncode:
        raise SystemExit(result.returncode)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--artifact-root', required=True, type=Path)
    p.add_argument('--output', required=True, type=Path)
    a = p.parse_args()
    build(a.artifact_root, a.output)
