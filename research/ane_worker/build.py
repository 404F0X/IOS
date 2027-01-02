"""Add complete worker factory/thread constructors and real allocation dependencies."""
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

from windows import WINDOWS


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
    translate = translate.replace("'casal','casalh')", "'casal','casalh','cas')")
    cs = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    cs.detail = True
    previous = json.loads((base_directory / 'source-receipt.json').read_text())
    existing = {int(w[0],16) for f in previous['functions'] for w in f['words']}
    ranges = []
    for start, end in WINDOWS:
        cursor = start
        while cursor < end:
            if cursor in existing:
                cursor += 4
                continue
            first = cursor
            while cursor < end and cursor not in existing:
                existing.add(cursor)
                cursor += 4
            ranges.append((first,cursor))
    cases, functions, calls, included = [], [], set(), set()
    for entry, end in ranges:
        data = read_va(raw, parsed['segments'], entry, end - entry)
        decoded = list(cs.disasm(data, entry))
        assert len(decoded) * 4 == len(data)
        custom, ordinary = [], []
        for instruction in decoded:
            op = instruction.op_str
            if instruction.mnemonic == 'prfm':
                # Architectural prefetch hint: this functional RAM model has
                # no cache timing state, and the hint has no GPR/RAM effect.
                body = 'break;'
            elif instruction.mnemonic == 'fmov' and op in ('d0, x19','d0, x20'):
                register = int(op.split('x')[1])
                body = f'memcpy(s->q[0],&s->x[{register}],8);memset(s->q[0]+8,0,8);break;'
            elif (instruction.mnemonic,op) == ('cnt','v0.8b, v0.8b'):
                body = 'for(unsigned n=0;n<8;n++)s->q[0][n]=__builtin_popcount((unsigned)s->q[0][n]);memset(s->q[0]+8,0,8);break;'
            elif (instruction.mnemonic,op) == ('uaddlv','h0, v0.8b'):
                body = 'unsigned sum=0;for(unsigned n=0;n<8;n++)sum+=s->q[0][n];memset(s->q[0],0,16);s->q[0][0]=sum&255;s->q[0][1]=sum>>8;break;'
            elif (instruction.mnemonic,op) == ('mneg','w9, w9, w11'):
                body = 's->x[9]=(uint32_t)(0u-(uint32_t)s->x[9]*(uint32_t)s->x[11]);break;'
            elif instruction.mnemonic == 'movi' and op in ('v0.16b, #1','v0.8b, #1'):
                width = 16 if '.16b' in op else 8
                body = f'memset(s->q[0],1,{width});' + ('memset(s->q[0]+8,0,8);' if width == 8 else '') + 'break;'
            else:
                ordinary.append(instruction)
                continue
            custom.append(instruction)
            cases.append(f'case {instruction.address:#x}ULL:{{{body}}}')
        context = dict(globals(), ns=ns, raw=data, off=0, va=entry, decoded=decoded,
            cases=[], words=[], unsupported=[], calls=set(), emitted=set(), B=0xfffffe0000000000)
        context['decoded'] = ordinary
        exec(compile(translate, str(old / 'build.py') + ':translation-loop', 'exec'), context)
        assert not context['unsupported'], context['unsupported']
        cases.extend(context['cases'])
        context['words'].extend([[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str] for i in custom])
        context['words'].sort(key=lambda word:int(word[0],16))
        functions.append(dict(entry=hex(entry), end=hex(end), words=context['words']))
        calls.update(context['calls'])
        included.update(int(w[0], 16) for w in context['words'])
    # Reuse the accepted exception map. The C machine and Frame ABI are unchanged.
    new_count = sum(len(f['words']) for f in functions)
    functions.extend(previous['functions'])
    included.update(int(w[0], 16) for f in previous['functions'] for w in f['words'])
    calls.update(int(x, 16) for x in previous['unresolved_direct_destinations'])
    output.mkdir(parents=True, exist_ok=True)
    (output / 'lifted.inc').write_text('\n'.join(cases) + '\n' +
                                     (base_directory / 'lifted.inc').read_text())
    for name in ('map.h', 'map.c'):
        (output / name).write_bytes((base_directory / name).read_bytes())
    receipt = dict(uuid=parsed['uuid'], functions=functions, unsupported=[],
        new_instructions=new_count,
        reused_handler_receipt=str(base_directory / 'source-receipt.json'),
        unresolved_direct_destinations=[hex(x) for x in sorted(calls - included)],
        instruction_budget=100000, budget_source='existing R77 researcher limit')
    (output / 'source-receipt.json').write_text(json.dumps(receipt, indent=2) + '\n')
    result = subprocess.run(['cc', '-shared', '-fPIC', '-O0', '-o',
        str(output / 'map.so'), str(output / 'map.c')], capture_output=True, text=True)
    report = dict(returncode=result.returncode, stdout=result.stdout, stderr=result.stderr,
        new_instructions=new_count, reused_handler_instructions=sum(len(f["words"]) for f in previous["functions"]), unsupported=[])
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
