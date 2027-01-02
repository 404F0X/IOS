"""Real SPTM DT publication/lookup, required helper, strcmp and argument copy."""
import ast
import hashlib
import json
import subprocess
from pathlib import Path
from inputs import R, P, OUT, B, read

# Reuse only our existing generator setup and established translator. Its
# constructor emission/build/output section is not executed or rerun.
old = R.parent / 'sptm_boot_args/build.py'
prefix = []
for node in ast.parse(old.read_text()).body:
    if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == 'spans' for t in node.targets):
        break
    prefix.append(node)
else:
    raise RuntimeError('existing generator boundary not found')
exec(compile(ast.Module(body=prefix, type_ignores=[]), str(old) + ':translator-only', 'exec'), globals())
existing_translate = ns['translate']


def dt_translate(i):
    if i.mnemonic == 'pacia1716':
        return f's->x[17]=archop(s,{int.from_bytes(i.bytes,"little")}U,s->x[17],s->x[16]);'
    if i.mnemonic == 'ldsetl':
        width = 4 if i.op_str.startswith('w') else 8
        return (f'a={ns["addr"](i,i.operands[2])};b={ns["val"](i,i.operands[0])};'
                f'if(a&{width-1}ULL)stop(s,7,a);' +
                ns['target'](i.reg_name(i.operands[1].reg), f'atomic(s,a,b,0,{width},2)'))
    return existing_translate(i)


ns['translate'] = dt_translate
spans = (
    (0x73638, 0x73698, 'actual entry/prologue, argument copy and DT publication call'),
    (0x7378c, 0x73870, 'actual complete local pointer-chain relocation loop'),
    (0x6dc28, 0x6dc30, 'actual argument-copy wrapper'),
    (0x6bb30, 0x6bdfc, 'complete actual memmove implementation'),
    (0x72440, 0x72844, 'DT path lookup, property read and recursive skips'),
    (0x72858, 0x729f8, 'required property helper and actual DT global publisher'),
    (0x6dc94, 0x6dc9c, 'actual strcmp wrapper'),
    (0x6be10, 0x6bef8, 'complete actual strcmp implementation'),
)
for lo, hi, purpose in spans:
    va = B + lo; end = B + hi; off = 0
    data = read(va, end - va)
    decoded = list(cs.disasm(data, va)); words = []; raw = data
    assert len(decoded) * 4 == len(data)
    exec(compile(translate, str(D / 'build.py') + ':existing-translation-loop', 'exec'), globals())
    receipt.append(dict(entry=hex(va), end=hex(end), purpose=purpose,
                        sha256=hashlib.sha256(data).hexdigest(), words=words))
assert not unsupported, unsupported
(OUT / 'lifted.inc').write_text('\n'.join(cases))
for name in ('map.c', 'map.h'):
    (OUT / name).write_bytes((D / name).read_bytes())
(OUT / 'source-receipt.json').write_text(json.dumps(dict(functions=receipt, unsupported=unsupported,
    unresolved_direct_destinations=[hex(x) for x in sorted(calls - emitted)]), indent=2))
(OUT / 'discovery.asm').write_text('\n'.join(f'{w[0]} {w[1]} {w[2]} {w[3]}' for fn in receipt for w in fn['words']))
argv = ['cc', '-shared', '-fPIC', '-O1', '-o', str(OUT / 'map.so'), str(OUT / 'map.c')]
result = subprocess.run(argv, capture_output=True, text=True, timeout=45)
output = dict(argv=argv, returncode=result.returncode, stdout=result.stdout,
              stderr=result.stderr, words=len(cases), unsupported=unsupported)
(OUT / 'build-result.json').write_text(json.dumps(output, indent=2))
print(json.dumps(output))
assert result.returncode == 0
