"""Lift the actual SPTM argument writers, complete constructor and handoff prefix."""
import ast
import hashlib
import json
import subprocess
import textwrap
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from capstone.arm64 import *
from inputs import P, OUT, B, read, cstring, segments

D = P / 'reconstruction/firmware-runtime/apfs-vnode-pagein-r77'
lift = P / 'vm-vfs-upl/evidence/target/r40-upl-fault-return/lift.py'
pure = lift.read_text().replace('elif o.ext==ARM64_EXT_UXTB:', "elif o.ext==ARM64_EXT_UXTH:v=f'(uint64_t)(uint16_t)({v})'\n elif o.ext==ARM64_EXT_UXTB:")
pure = pure.replace("('cmp','cmn','tst','ccmp')", "('cmp','cmn','tst','ccmp','ccmn')").replace("if m=='ccmp':", "if m in ('ccmp','ccmn'):")
ns = dict(globals())
exec(compile(ast.Module(body=[n for n in ast.parse(pure).body if isinstance(n, ast.FunctionDef)], type_ignores=[]), str(lift), 'exec'), ns)
source = (D / 'build.py').read_text()
inner = next(n for n in ast.walk(ast.parse(source)) if isinstance(n, ast.For) and isinstance(n.target, ast.Name) and n.target.id == 'i' and isinstance(n.iter, ast.Name) and n.iter.id == 'decoded')
translate = textwrap.dedent(ast.get_source_segment(source, inner))
# A real RCpc acquire requires its explicit architectural provider. Do not
# silently reduce it to an ordinary host/Bus load. The provider receives the
# exact instruction, address and width, and owns its same-backing observation.
base_translate = ns['translate']


def ordered_translate(i):
    if i.mnemonic == 'ldapr':
        width = 4 if i.op_str.startswith('w') else 8
        return ns['target'](i.reg_name(i.operands[0].reg),
                            f'archop(s,{int.from_bytes(i.bytes,"little")}U,{ns["addr"](i,i.operands[1])},{width})')
    return base_translate(i)


ns['translate'] = ordered_translate

cs = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
cs.detail = True
cases = []; receipt = []; unsupported = []; calls = set(); emitted = set()
# Each is an actual finite target span, not a synthetic call sequence. Gaps
# remain gaps. The custom transition at 60eb0 is an unimplemented boundary.
spans = (
    (0x74fe8, 0x75034, 'three required DT values and the 586e0 writer'),
    (0x751a0, 0x751d8, 'both real 58220 byte writers'),
    (0x75df8, 0x75e14, 'actual X2 object argument and transition call'),
    (0x75e14, 0x7615c, 'complete local SPTMArgs constructor'),
    (0x60e50, 0x60eb0, 'actual transition prefix; stop before GEXIT 00201400'),
)
for lo, hi, purpose in spans:
    va = B + lo; end = B + hi; off = 0
    data = read(va, end - va)
    decoded = list(cs.disasm(data, va))
    assert len(decoded) * 4 == len(data)
    words = []
    # The established loop's independent file-offset assertion reads this span.
    raw = data
    exec(compile(translate, str(D / 'build.py') + ':existing-translation-loop', 'exec'), globals())
    receipt.append(dict(entry=hex(va), end=hex(end), purpose=purpose, sha256=hashlib.sha256(data).hexdigest(), words=words))
assert not unsupported, unsupported
(OUT / 'lifted.inc').write_text('\n'.join(cases))
for name in ('map.c', 'map.h'):
    (OUT / name).write_bytes((D / name).read_bytes())
(OUT / 'source-receipt.json').write_text(json.dumps(dict(functions=receipt, unsupported=unsupported, unresolved_direct_destinations=[hex(x) for x in sorted(calls - emitted)]), indent=2))
(OUT / 'discovery.asm').write_text('\n'.join(f'{w[0]}: {w[1]} {w[2]} {w[3]}' for fn in receipt for w in fn['words']))
evidence = ((0x72858, 0x72924), (0x74fc4, 0x750e8), (0x751a0, 0x751f0), (0x75cc8, 0x75e14), (0x60e50, 0x60eb4))
(OUT / 'producer-evidence.asm').write_text('\n\n'.join('\n'.join(f'{hex(i.address)}: {i.bytes.hex()} {i.mnemonic} {i.op_str}' for i in cs.disasm(read(B + lo, hi - lo), B + lo)) for lo, hi in evidence))
(OUT / 'layout.json').write_text(json.dumps(dict(object=hex(B + 0xa5018), target_copy_size='0x188', sk_bootstrapped=dict(offset='0xc0', writer=hex(B + 0x7602c), source_byte=hex(B + 0x58220), true_writer=hex(B + 0x751b4), false_writer=hex(B + 0x751d4), condition_global=hex(B + 0x586e0), condition='u64 != UINT64_MAX'), required_condition_properties={hex(off): cstring(off) for off in (0x6a75, 0x69c0, 0x6a7f)}, condition_formula='property(69c0)[0] + property(6a75)[0] - property(6a7f)[0] (u64)', object_properties={hex(off): cstring(off) for off in (0x66fe, 0x66f4, 0x69ab)}, segments=segments, custom_transition=dict(pc=hex(B + 0x60eb0), word=read(B + 0x60eb0, 4).hex(), status='not executed; no register/frame handoff provider supplied')), indent=2))
argv = ['cc', '-shared', '-fPIC', '-O1', '-o', str(OUT / 'map.so'), str(OUT / 'map.c')]
r = subprocess.run(argv, capture_output=True, text=True, timeout=45)
result = dict(argv=argv, returncode=r.returncode, stdout=r.stdout, stderr=r.stderr, words=len(cases), unsupported=unsupported)
(OUT / 'build-result.json').write_text(json.dumps(result, indent=2))
print(json.dumps(result))
assert r.returncode == 0
