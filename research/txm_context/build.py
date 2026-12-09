"""Compile selected TXM spans, defaulting to 260ac and its local dependencies."""
import argparse
import ast
import json
from pathlib import Path
import subprocess
import textwrap
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from capstone.arm64 import *
from discover import B, ENTRY, END, target, read_va


def build(payload, artifact_root, output, *, spans=None, translation_extension=None):
    raw_image, parsed = target(payload)
    old = artifact_root / 'reconstruction/firmware-runtime/apfs-vnode-pagein-r77'
    lift = artifact_root / 'vm-vfs-upl/evidence/target/r40-upl-fault-return/lift.py'
    ns = dict(globals())
    exec(compile(ast.Module(body=[n for n in ast.parse(lift.read_text()).body if isinstance(n, ast.FunctionDef)], type_ignores=[]), str(lift), 'exec'), ns)
    source = (old / 'build.py').read_text()
    loop = next(n for n in ast.walk(ast.parse(source)) if isinstance(n, ast.For) and isinstance(n.target, ast.Name) and n.target.id == 'i' and isinstance(n.iter, ast.Name) and n.iter.id == 'decoded')
    translate = textwrap.dedent(ast.get_source_segment(source, loop))
    translate = translate.replace("if i.mnemonic in ('ldp','ldnp')", "if i.mnemonic=='rev' and i.op_str.startswith('x'):\n                    code=ns['target'](i.reg_name(i.operands[0].reg),'__builtin_bswap64('+ns['val'](i,i.operands[1])+')')\n                elif i.mnemonic=='uxtb':\n                    code=ns['target'](i.reg_name(i.operands[0].reg),'(uint8_t)('+ns['val'](i,i.operands[1])+')')\n                elif i.mnemonic in ('ldp','ldnp')", 1)
    translate = translate.replace("if i.mnemonic=='rev'", "if i.mnemonic=='dup' and i.op_str.startswith('v'):\n                    dst=int(i.reg_name(i.operands[0].reg)[1:]);value=ns['val'](i,i.operands[1]);assert '.16b' in i.op_str\n                    code=f'for(unsigned j=0;j<16;j++)s->q[{dst}][j]=(uint8_t)({value});'\n                elif i.mnemonic=='sub' and i.op_str.startswith('v'):\n                    assert i.op_str.count('.16b')==3\n                    dst,left,right=[int(i.reg_name(o.reg)[1:]) for o in i.operands]\n                    code=f'for(unsigned j=0;j<16;j++)s->q[{dst}][j]=(uint8_t)(s->q[{left}][j]-s->q[{right}][j]);'\n                elif i.mnemonic=='rev'", 1)
    if translation_extension is not None:
        translate = translation_extension(translate)
    cs = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    cs.detail = True
    context = dict(globals(), ns=ns, cases=[], unsupported=[], calls=set(), emitted=set())
    receipt_functions = []
    if spans is None:
        spans = ((ENTRY, END), (B + 0x24b60, B + 0x24b70), (B + 0x23250, B + 0x23370), (B + 0x23140, B + 0x23230), (B + 0x2c1b0, B + 0x2c1bc))
    for start, end in spans:
        raw = read_va(raw_image, parsed, start, end - start)
        decoded = list(cs.disasm(raw, start))
        assert len(decoded) * 4 == len(raw)
        context.update(raw=raw, off=0, va=start, decoded=decoded, words=[])
        exec(compile(translate, str(old / 'build.py') + ':translation-loop', 'exec'), context)
        receipt_functions.append(dict(entry=hex(start), end=hex(end), words=context['words']))
    assert not context['unsupported'], context['unsupported']
    output.mkdir(parents=True, exist_ok=True)
    (output / 'lifted.inc').write_text('\n'.join(context['cases']))
    (output / 'map.h').write_bytes((old / 'map.h').read_bytes())
    machine = (old / 'map.c').read_text()
    unrelated = 'if(s->pc==B+0x8198414||s->pc==B+0xa714c60||s->pc==0x10000)break;'
    assert unrelated in machine
    (output / 'map.c').write_text(machine.replace(unrelated, '').replace('0xfffffe0000000000ULL', hex(B) + 'ULL'))
    receipt = dict(uuid=parsed['uuid'], functions=receipt_functions, unsupported=[], instruction_budget=100000, budget_source='researcher limit')
    (output / 'source-receipt.json').write_text(json.dumps(receipt, indent=2))
    result = subprocess.run(['cc', '-shared', '-fPIC', '-O0', '-o', str(output / 'map.so'), str(output / 'map.c')], capture_output=True, text=True, timeout=45)
    report = dict(returncode=result.returncode, stdout=result.stdout, stderr=result.stderr, instructions=len(context['cases']), unsupported=[])
    (output / 'build.json').write_text(json.dumps(report, indent=2))
    print(json.dumps(report))
    if result.returncode:
        raise SystemExit(result.returncode)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--payload', type=Path, required=True)
    parser.add_argument('--artifact-root', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    build(args.payload, args.artifact_root, args.output)
