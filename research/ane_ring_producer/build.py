"""Lift full ring constructor, base construction, uncontended locking and finite-heap allocation dependencies."""
import argparse
import ast
import json
from pathlib import Path
import subprocess
import sys
import textwrap

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from capstone.arm64 import *

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'ane'))
from ane_inspect import macho
from ipc_buffer_validation import read_va

WINDOWS = ((0x25E50,0x26110),(0x261A4,0x261C8),(0x323C4,0x3273C),
    (0x32E04,0x32EF8),(0x32F4C,0x32F50),(0xBC60,0xBC80),(0x2CF5C,0x2CF6C),
    (0x940B4,0x94138),(0x93AC8,0x93B4C),(0x9A3C4,0x9A4BC),
    (0x9A24C,0x9A318),(0x9BAA8,0x9BB28),(0x9B964,0x9B990),
    (0xA51D0,0xA51D8),(0xA5680,0xA568C),(0xA563C,0xA5654),
    (0xA56F8,0xA5704),(0xA54A4,0xA54AC),(0xA5068,0xA5070))


def build(payload, artifact_root, base_directory, output):
    raw = payload.read_bytes()
    parsed = macho(raw)
    assert parsed['uuid'] == ['ccdf9835-1b7b-3e14-b2f9-a57ed24f0167']
    old = artifact_root / 'reconstruction/firmware-runtime/apfs-vnode-pagein-r77'
    lift = artifact_root / 'vm-vfs-upl/evidence/target/r40-upl-fault-return/lift.py'
    pure = ast.parse(lift.read_text())
    ns = dict(globals())
    exec(compile(ast.Module(body=[n for n in pure.body if isinstance(n, ast.FunctionDef)],
                            type_ignores=[]), str(lift), 'exec'), ns)
    source = (old / 'build.py').read_text()
    loop = next(n for n in ast.walk(ast.parse(source)) if isinstance(n, ast.For)
        and isinstance(n.target, ast.Name) and n.target.id == 'i'
        and isinstance(n.iter, ast.Name) and n.iter.id == 'decoded')
    translate = textwrap.dedent(ast.get_source_segment(source, loop))
    # CAS has the same compare/store data semantics as the existing CASAL lift;
    # the established R77 callback delimits this case's serialized transaction.
    translate = translate.replace("'casal','casalh')", "'casal','casalh','cas')")
    cs = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    cs.detail = True
    cases, functions, calls, included = [], [], set(), set()
    for entry, end in WINDOWS:
        data = read_va(raw, parsed['segments'], entry, end - entry)
        decoded = list(cs.disasm(data, entry))
        assert len(decoded) * 4 == len(data)
        context = dict(globals(), ns=ns, raw=data, off=0, va=entry, decoded=decoded,
            cases=[], words=[], unsupported=[], calls=set(), emitted=set(), B=0xfffffe0000000000)
        exec(compile(translate, str(old / 'build.py') + ':translation-loop', 'exec'), context)
        assert not context['unsupported'], context['unsupported']
        cases.extend(context['cases'])
        functions.append(dict(entry=hex(entry), end=hex(end), words=context['words']))
        calls.update(context['calls'])
        included.update(int(w[0], 16) for w in context['words'])
    # Reuse accepted dispatch/handler source verbatim, without a second decode or check of it. The underlying C machine and Frame ABI are unchanged.
    previous = json.loads((base_directory / 'source-receipt.json').read_text())
    functions.extend(previous['functions'])
    included.update(int(w[0], 16) for f in previous['functions'] for w in f['words'])
    calls.update(int(x, 16) for x in previous['unresolved_direct_destinations'])
    output.mkdir(parents=True, exist_ok=True)
    (output / 'lifted.inc').write_text('\n'.join(cases) + '\n' +
                                     (base_directory / 'lifted.inc').read_text())
    for name in ('map.h', 'map.c'):
        (output / name).write_bytes((base_directory / name).read_bytes())
    receipt = dict(uuid=parsed['uuid'], functions=functions, unsupported=[],
        new_instructions=sum(len(f['words']) for f in functions[:len(WINDOWS)]),
        reused_dispatch_receipt=str(base_directory / 'source-receipt.json'),
        unresolved_direct_destinations=[hex(x) for x in sorted(calls - included)],
        instruction_budget=100000, budget_source='existing R77 researcher limit')
    (output / 'source-receipt.json').write_text(json.dumps(receipt, indent=2) + '\n')
    result = subprocess.run(['cc', '-shared', '-fPIC', '-O0', '-o',
        str(output / 'map.so'), str(output / 'map.c')], capture_output=True, text=True)
    report = dict(returncode=result.returncode, stdout=result.stdout, stderr=result.stderr,
        new_instructions=sum((end-entry)//4 for entry,end in WINDOWS), reused_dispatch_instructions=sum(len(f['words']) for f in previous['functions']), unsupported=[])
    (output / 'build.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report))
    if result.returncode:
        raise SystemExit(result.returncode)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--payload', required=True, type=Path)
    p.add_argument('--artifact-root', required=True, type=Path)
    p.add_argument('--base-directory', required=True, type=Path)
    p.add_argument('--output', required=True, type=Path)
    a = p.parse_args()
    build(a.payload, a.artifact_root, a.base_directory, a.output)
