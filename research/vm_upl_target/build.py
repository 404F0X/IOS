"""Lift the complete actual upl_deallocate, retaining unsupported callees."""
import ast
import hashlib
import json
import subprocess
import textwrap
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from capstone.arm64 import *
from inputs import P, R, OUT, B, bounds, read

D = P / 'reconstruction/firmware-runtime/apfs-vnode-pagein-r77'
lift = P / 'vm-vfs-upl/evidence/target/r40-upl-fault-return/lift.py'
pure = lift.read_text().replace('elif o.ext==ARM64_EXT_UXTB:', "elif o.ext==ARM64_EXT_UXTH:v=f'(uint64_t)(uint16_t)({v})'\n elif o.ext==ARM64_EXT_UXTB:")
ns = dict(globals())
exec(compile(ast.Module(body=[n for n in ast.parse(pure).body if isinstance(n, ast.FunctionDef)], type_ignores=[]), str(lift), 'exec'), ns)
source = (D / 'build.py').read_text()
loop = next(n for n in ast.walk(ast.parse(source)) if isinstance(n, ast.For) and isinstance(n.target, ast.Name) and n.target.id == 'i' and isinstance(n.iter, ast.Name) and n.iter.id == 'decoded')
translate = textwrap.dedent(ast.get_source_segment(source, loop))
cs = Cs(CS_ARCH_ARM64, CS_MODE_ARM); cs.detail = True
va, end = bounds(B + 0x80f96a8); assert va == B + 0x80f96a8 and end == B + 0x80f9834
data = read(va, end-va); raw = data; off = 0
decoded = list(cs.disasm(data, va)); words = []; cases = []; unsupported = []; calls = set(); emitted = set()
exec(compile(translate, str(D / 'build.py') + ':translation-loop', 'exec'), globals())
assert not unsupported, unsupported
(OUT / 'lifted.inc').write_text('\n'.join(cases))
for name in ('map.c', 'map.h'):
    (OUT / name).write_bytes((D / name).read_bytes())
(OUT / 'source-receipt.json').write_text(json.dumps(dict(functions=[dict(entry=hex(va), end=hex(end), sha256=hashlib.sha256(data).hexdigest(), words=words)], unsupported=unsupported), indent=2))
(OUT / 'target.asm').write_text('\n'.join(f'{w[0]} {w[1]} {w[2]} {w[3]}' for w in words))
results = []
for source_file, output in ((OUT/'map.c', OUT/'map.so'), (R/'completion.c', OUT/'completion.so')):
    argv = ['cc', '-shared', '-fPIC', '-O1', '-Wall', '-Wextra', '-Werror', '-o', str(output), str(source_file)]
    if source_file.name == 'map.c':
        argv.remove('-Werror'); argv.remove('-Wextra'); argv.remove('-Wall')
    result = subprocess.run(argv, capture_output=True, text=True, timeout=45)
    results.append(dict(argv=argv, returncode=result.returncode, stdout=result.stdout, stderr=result.stderr))
(OUT/'build-result.json').write_text(json.dumps(dict(words=len(words), unsupported=unsupported, builds=results), indent=2))
print(json.dumps(dict(words=len(words), builds=results)))
assert all(r['returncode'] == 0 for r in results)
