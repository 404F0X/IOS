"""Build the target SEP AP receive-dispatch window and endpoint lookup leaf."""
import argparse
import ast
import json
from pathlib import Path
import subprocess
import sys
import textwrap
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from capstone.arm64 import *

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'avd'))
from general_descriptor_build import image_binding, B

ENTRY, END = B + 0x951803C, B + 0x95181D8
LOOKUP, TABLE = B + 0x9501D50, B + 0xAD79B00
RANGES = [(ENTRY, END), (LOOKUP, B + 0x9501D74),
          (B + 0x951825C, B + 0x9518270)]


def build(kernel, artifacts, output):
    raw, outer, image, fixups = image_binding(kernel)
    r77 = artifacts / 'reconstruction/firmware-runtime/apfs-vnode-pagein-r77'
    lift = artifacts / 'vm-vfs-upl/evidence/target/r40-upl-fault-return/lift.py'
    ns = dict(globals())
    tree = ast.parse(lift.read_text())
    exec(compile(ast.Module(body=[n for n in tree.body if isinstance(n, ast.FunctionDef)],
                            type_ignores=[]), str(lift), 'exec'), ns)
    old = (r77 / 'build.py').read_text()
    loop = next(n for n in ast.walk(ast.parse(old)) if isinstance(n, ast.For)
                and isinstance(n.target, ast.Name) and n.target.id == 'i'
                and isinstance(n.iter, ast.Name) and n.iter.id == 'decoded')
    translate = textwrap.dedent(ast.get_source_segment(old, loop))
    # New byte-sized LSE CAS. The original Unicorn path executes CASALB itself.
    translate = translate.replace("'casal','casalh')", "'casal','casalh','casalb')")
    translate = translate.replace("width=2 if i.mnemonic.endswith('h') else 4",
                                  "width=1 if i.mnemonic.endswith('b') else 2 if i.mnemonic.endswith('h') else 4")
    cs = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    cs.detail = True
    decoded = []
    for first, last in RANGES:
        data = bytes(image.raw_byte(first + n) for n in range(last - first))
        part = list(cs.disasm(data, first))
        assert len(part) * 4 == len(data)
        decoded.extend(part)
    # R77's loop reads four bytes using off + instruction.address - va.
    # The bounded code ranges share this flat target-address view.
    first, last = min(a for a, z in RANGES), max(z for a, z in RANGES)
    code_view = bytes(image.raw_byte(first + n) for n in range(last - first))
    context = dict(globals(), ns=ns, raw=code_view, off=0, va=first, decoded=decoded, cases=[], words=[],
                   unsupported=[], calls=set(), emitted=set())
    exec(compile(translate, __file__ + ':R77-loop-with-CASALB', 'exec'), context)
    assert not context['unsupported'], context['unsupported']
    output.mkdir(parents=True, exist_ok=True)
    directory = output / 'map'
    directory.mkdir(exist_ok=True)
    (directory / 'lifted.inc').write_text('\n'.join(context['cases']) + '\n')
    for name in ('map.c', 'map.h'):
        (directory / name).write_bytes((r77 / name).read_bytes())
    source = dict(kernel=str(kernel), component='AppleSEPManager AP receive dispatch',
                  input_contract='post-successful-popMailbox register/stack ABI; no transport result synthesized',
                  ranges=[[hex(a), hex(z)] for a, z in RANGES],
                  words=context['words'], word_count=len(decoded),
                  endpoint_table=hex(TABLE), endpoint_lookup=hex(LOOKUP),
                  endpoint_table_publisher_recovered=False,
                  queue_input_contract='separate post-lock call ABI; original push stores only',
                  sep_firmware_body_recovered=False)
    (output / 'source.json').write_text(json.dumps(source, indent=2) + '\n')
    (output / 'target.asm').write_text('\n'.join(' '.join(w) for w in source['words']) + '\n')
    functions = [dict(entry=hex(a), end=hex(z), words=[w for w in context['words']
                 if a <= int(w[0], 16) < z]) for a, z in RANGES]
    (directory / 'source-receipt.json').write_text(json.dumps(dict(
        functions=functions, unsupported=[], new_instructions=len(decoded),
        unresolved_direct_destinations=list(map(hex, sorted(context['calls']))),
        target_kernel=str(kernel)), indent=2) + '\n')
    subprocess.run(['cc', '-shared', '-fPIC', '-O0', '-o', str(directory / 'map.so'),
                    str(directory / 'map.c')], check=True)
    return source


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ('kernel', 'artifacts', 'output'):
        parser.add_argument('--' + key, type=Path, required=True)
    build(**vars(parser.parse_args()))
