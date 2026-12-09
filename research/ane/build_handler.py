"""Lift the bounded target handler with the established R77 translator."""
import argparse
import ast
import json
from pathlib import Path
import subprocess
import textwrap
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from capstone.arm64 import *
from ipc_buffer_validation import bind_target, read_va
from ane_inspect import macho

ENTRY, END = 0x1917c, 0x19c0c


def build(payload, artifact_root, output):
    output.mkdir(parents=True, exist_ok=True)
    raw = payload.read_bytes()
    bind_target(raw)
    parsed = macho(raw)
    old = artifact_root / 'reconstruction/firmware-runtime/apfs-vnode-pagein-r77'
    lift = artifact_root / 'vm-vfs-upl/evidence/target/r40-upl-fault-return/lift.py'
    pure = ast.parse(lift.read_text())
    ns = dict(globals())
    exec(compile(ast.Module(body=[n for n in pure.body if isinstance(n, ast.FunctionDef)], type_ignores=[]), str(lift), 'exec'), ns)
    source = (old / 'build.py').read_text()
    loop = next(n for n in ast.walk(ast.parse(source)) if isinstance(n, ast.For) and isinstance(n.target, ast.Name) and n.target.id == 'i' and isinstance(n.iter, ast.Name) and n.iter.id == 'decoded')
    translate = textwrap.dedent(ast.get_source_segment(source, loop))
    cs = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    cs.detail = True
    data = read_va(raw, parsed['segments'], ENTRY, END - ENTRY)
    decoded = list(cs.disasm(data, ENTRY))
    assert len(decoded) * 4 == len(data)
    # R77's loop binds each word to the source buffer before translating it.
    context = dict(globals(), ns=ns, raw=data, off=0, va=ENTRY, decoded=decoded,
                   cases=[], words=[], unsupported=[], calls=set(), emitted=set(),
                   B=0xfffffe0000000000)
    exec(compile(translate, str(old / 'build.py') + ':translation-loop', 'exec'), context)
    assert not context['unsupported'], context['unsupported']
    (output / 'lifted.inc').write_text('\n'.join(context['cases']))
    (output / 'map.h').write_bytes((old / 'map.h').read_bytes())
    machine = (old / 'map.c').read_text()
    unrelated = 'if(s->pc==B+0x8198414||s->pc==B+0xa714c60||s->pc==0x10000)break;'
    assert unrelated in machine
    (output / 'map.c').write_text(machine.replace(unrelated, ''))
    included = {int(w[0], 16) for w in context['words']}
    receipt = dict(uuid=parsed['uuid'], functions=[dict(entry=hex(ENTRY), end=hex(END), words=context['words'])], unsupported=[], unresolved_direct_destinations=[hex(x) for x in sorted(context['calls'] - included)], instruction_budget=100000, budget_source='researcher limit')
    (output / 'source-receipt.json').write_text(json.dumps(receipt, indent=2))
    result = subprocess.run(['cc', '-shared', '-fPIC', '-O0', '-o', str(output / 'map.so'), str(output / 'map.c')], capture_output=True, text=True)
    report = dict(returncode=result.returncode, stdout=result.stdout, stderr=result.stderr, instructions=len(decoded), unsupported=[])
    (output / 'build.json').write_text(json.dumps(report, indent=2))
    print(json.dumps(report))
    if result.returncode:
        raise SystemExit(result.returncode)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--payload', type=Path, required=True)
    parser.add_argument('--artifact-root', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    build(args.payload, args.artifact_root, args.output)
