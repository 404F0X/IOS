"""Rebuild R77 from original translator/source and published historical ranges.

No old fixture, trace, native result, or business behavior is executed.  The
lost R40/R27 provider-PC filter is replaced by its exact published R74 closure:
R77 has the same initial entries and immutable provider inputs.  The published
parent ranges and word counts are checked before the original R77 emitter runs.
Outputs are newly generated; historical hashes are comparisons, never inputs.
"""
import ast
import ctypes
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import subprocess
from types import SimpleNamespace


D = Path(__file__).resolve().parent
P = D.parents[2]
RECOVERY = D / 'recovery-inputs'
B = 0xfffffe0000000000


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def assign(node, name):
    return isinstance(node, ast.Assign) and any(
        isinstance(t, ast.Name) and t.id == name for t in node.targets)


def execute(nodes, namespace):
    exec(compile(ast.Module(body=nodes, type_ignores=[]),
                 str(D / 'build.py') + ':exact-recovered-source', 'exec'), namespace)


def main():
    contract_path = RECOVERY / 'historical-range-contract.json'
    contract = json.loads(contract_path.read_text())
    spec = importlib.util.spec_from_file_location('recovered_r77_original_builder', D / 'build.py')
    original = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(original)
    main_nodes = next(n for n in ast.parse((D / 'build.py').read_text()).body
                      if isinstance(n, ast.FunctionDef) and n.name == 'main').body
    inputs = [D / 'build.py', P / 'vm-vfs-upl/evidence/target/kernelcache.macho',
              P / 'vm-vfs-upl/evidence/target/r40-upl-fault-return/lift.py',
              RECOVERY / 'r40-map.c', RECOVERY / 'r40-map.h']
    namespace = dict(vars(original), inputs=inputs)
    first = next(i for i, n in enumerate(main_nodes) if assign(n, 'raw'))
    initial = next(i for i, n in enumerate(main_nodes) if assign(n, 'entries'))
    # Original target digest, Mach-O segment/LC_FUNCTION_STARTS parser and pure
    # R40 helper import; no legacy discovery, generated-file bindings or checks.
    execute(main_nodes[first:initial + 1], namespace)
    raw, segments, cs = (namespace[k] for k in ('raw', 'segments', 'cs'))

    def read(address, width):
        seg = next(s for s in segments if s[1] <= address and address + width <= s[1] + s[4])
        offset = seg[3] + address - seg[1]
        return raw[offset:offset + width]

    parents = []
    for name, ranges in contract['parents'].items():
        emitted = set()
        functions = []
        for row in ranges:
            lo, hi = int(row['entry'], 16), int(row['end'], 16)
            decoded = list(cs.disasm(read(lo, hi - lo), lo))
            assert len(decoded) * 4 == hi - lo, row
            words = [[hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str]
                     for i in decoded if i.address not in emitted]
            assert len(words) == row['words'], (name, row, len(words))
            emitted.update(i.address for i in decoded)
            functions.append(dict(entry=row['entry'], end=row['end'], words=words))
        source = json.dumps(dict(functions=functions))
        parents.append(SimpleNamespace(read_text=lambda source=source: source))

    r74 = contract['parents']['vnode-opvector-r74-a2']
    initial_entries = namespace['entries']
    assert [int(r['entry'], 16) - B for r in r74[:len(initial_entries)]] == initial_entries
    cut = next(i for i, r in enumerate(r74) if int(r['entry'], 16) == B + 0x81983a8)
    namespace['entries'] = [int(r['entry'], 16) - B for r in r74[:cut]]
    namespace['parents'] = parents
    # The next original statement is the first explicit post-provider entry.
    first = next(i for i, n in enumerate(main_nodes)
                 if isinstance(n, ast.Expr) and isinstance(n.value, ast.Call)
                 and isinstance(n.value.func, ast.Attribute)
                 and isinstance(n.value.func.value, ast.Name)
                 and n.value.func.value.id == 'entries'
                 and n.value.func.attr == 'extend'
                 and isinstance(n.value.args[0], ast.Tuple)
                 and ast.literal_eval(n.value.args[0]) == (0x81983a8, 0xa714c0c))
    last = next(i for i, n in enumerate(main_nodes)
                if isinstance(n, ast.Import) and n.names[0].name == 'supervise')
    # Original parent-word union assertion (17703), declared ranges, every
    # instruction translation, C source transforms and receipt serialization.
    execute(main_nodes[first:last], namespace)
    assert not namespace['unsupported'], namespace['unsupported']

    argv = ['/usr/bin/cc', '-shared', '-fPIC', '-O0', '-o', str(D / 'map.so'), str(D / 'map.c')]
    proc = subprocess.run(argv, capture_output=True, text=True)
    (D / 'recovery-build.log').write_text(proc.stdout + proc.stderr)
    comparisons = {}
    for name, pin in contract['historical_pins']['files'].items():
        actual = digest(D / name) if (D / name).exists() else None
        comparisons[name] = dict(pin, actual_sha256=actual, equal=actual == pin['sha256'])
    result = dict(scope='new build from recovered original source and historical declared ranges',
                  behavior_pass=False, target_sha256=digest(inputs[1]),
                  contract_sha256=digest(contract_path), original_initial_entries=len(initial_entries),
                  published_provider_closure_entries=cut, parent_union_words=len(namespace['parent_words']),
                  functions=len(namespace['receipt']), words=len(namespace['cases']), unsupported=0,
                  compile=dict(argv=argv, returncode=proc.returncode), historical_comparisons=comparisons)
    # The saved lifted.inc pin predates these four explicitly added caller
    # windows; compare that historical scope without removing current coverage.
    later_windows = ((0x85b6a38, 0x85b6bb4), (0xa714b50, 0xa714b64),
                     (0xa714bfc, 0xa714c0c), (0xa714d44, 0xa714d54))
    prior = []
    for line in (D / 'lifted.inc').read_text().splitlines():
        pc = int(re.match(r'case (0x[0-9a-f]+)ULL:', line)[1], 16) - B
        if not any(lo <= pc < hi for lo, hi in later_windows):
            prior.append(line)
    prior_hash = hashlib.sha256('\n'.join(prior).encode()).hexdigest()
    result['historical_pre_parent_projection'] = dict(
        excluded_explicit_later_windows=[[hex(lo), hex(hi)] for lo, hi in later_windows],
        words=len(prior), sha256=prior_hash,
        equal=prior_hash == comparisons['lifted.inc']['sha256'])
    (D / 'recovery-build-result.json').write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))
    proc.check_returncode()
    # Loading verifies the generated ELF and exported core symbols only.
    library = ctypes.CDLL(str(D / 'map.so'))
    for symbol in ('reason3_run', 'r77_current_pc', 'r77_current_step', 'r77_set_fault', 'r77_set_boundary'):
        getattr(library, symbol)


if __name__ == '__main__':
    main()
