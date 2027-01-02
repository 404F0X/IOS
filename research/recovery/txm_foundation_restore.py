"""Restore complete historical TXM build sources; build only on explicit request.

Reads only the project's recorded session scope. Source recovery uses complete
stdout, preserving the old algorithms/ranges. Build products come from the
recovered generators and the real target payload, with no execution of checks.
"""
import argparse
import ast
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT_THREAD = '01a23304-2aaa-7430-8dff-97161ea1bfd5'
SOURCES = {
    'parser_build': (ROOT_THREAD, 'rollout-2026-12-03T13-47-19-', 35529),
    'parser_model': ('01a24c97-dad0-7541-a1f5-9e50d68d68d0', '', 133),
    'evaluator_build': ('01a24c12-0d34-7502-8a71-52e93f599255', '', 636),
    'bounds_repair': ('01a24c12-0d34-7502-8a71-52e93f599255', '', 790),
    'initial_tables': ('01a24c12-0d34-7502-8a71-52e93f599255', '', 274),
    'initial_constructor': ('01a24c12-0d34-7502-8a71-52e93f599255', '', 372),
    'initial_completion': ('01a24c12-0d34-7502-8a71-52e93f599255', '', 381),
    'initial_repair': ('01a24c12-0d34-7502-8a71-52e93f599255', '', 423),
}


def source_records(root, keys=None):
    scope = json.loads((root / 'sptm-source-session-scope.json').read_text())
    assert scope['root_thread_id'] == ROOT_THREAD
    wanted = {}
    for key, (thread, prefix, row) in SOURCES.items():
        if keys is not None and key not in keys:
            continue
        matches = [s for s in scope['sessions'] if s['id'] == thread
                   and Path(s['path']).name.startswith(prefix)]
        assert len(matches) == 1, (key, matches)
        wanted.setdefault(matches[0]['path'], {})[row] = key
    result = {}
    for session, rows in wanted.items():
        with Path(session).open(encoding='utf-8') as stream:
            for row, line in enumerate(stream, 1):
                if row not in rows:
                    continue
                event = json.loads(line)
                item = event['payload']['item']
                assert item['type'] == 'CommandExecution'
                result[rows[row]] = dict(item=item, session=session, row=row)
                if len([k for k in rows.values() if k in result]) == len(rows):
                    break
    return result


def normalize(text):
    return re.sub(r'\r+\n', '\n', text).rstrip('\n') + '\n'


def restore(root):
    records = source_records(root, {'parser_build', 'parser_model', 'evaluator_build', 'bounds_repair'})
    marker = '"""Reuse R77\'s HOST-C target-word translator for only the new producer spans."""'
    parser_text = normalize(records['parser_build']['item']['aggregated_output'])
    parser_text = parser_text[:parser_text.index('\nadapter.py\n')].rstrip() + '\n'
    assert parser_text.startswith(marker)
    evaluator_text = normalize(records['evaluator_build']['item']['aggregated_output'])
    split = evaluator_text.index(marker)
    prepare_text, evaluator_text = evaluator_text[:split].rstrip() + '\n', evaluator_text[split:]
    model_text = normalize(records['parser_model']['item']['aggregated_output'])
    model_text = model_text[:model_text.index('\n"""Same-memory/Frame')].rstrip() + '\n'
    # Evaluate only the historical parser source expression. This applies the
    # original three bounds repairs and relative-path adjustment verbatim.
    command = normalize(records['bounds_repair']['item']['command'][-1])
    original = re.search(r"@'\n(.*?)\n'@", command, re.S).group(1)
    tree = ast.parse(original)
    assignment = next(n for n in tree.body if isinstance(n, ast.Assign)
                      and any(isinstance(t, ast.Name) and t.id == 's' for t in n.targets))

    class SourcePath:
        def __truediv__(self, name):
            assert name == 'parser.py'
            return self

        def read_text(self):
            return model_text

    repaired = eval(compile(ast.Expression(assignment.value), '<historical-bounds-expression>', 'eval'),
                    {'base': SourcePath()})
    parts = {
        'txm-context-parser-r173/integration-r1/build.py': (parser_text, 'parser_build'),
        'txm-entitlements-evaluator-r174/build.py': (evaluator_text, 'evaluator_build'),
        'txm-entitlements-evaluator-r174/prepare.py': (prepare_text, 'evaluator_build'),
        'txm-context-parser-r173/parser.py': (model_text, 'parser_model'),
        'txm-context-parser-r173/bounds-repair-r2/parser.py': (repaired, 'bounds_repair'),
    }
    receipt = []
    for name, (text, key) in parts.items():
        compile(text, name, 'exec')
        destination = root / 'reconstruction/runtime' / name
        if destination.exists():
            assert normalize(destination.read_text(encoding='utf-8')) == normalize(text), name
        else:
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_text(text, encoding='utf-8', newline='\n')
        record = records[key]
        receipt.append(dict(file=name, bytes=len(text.encode()), session=record['session'],
                            row=record['row'], method='complete stdout' if key != 'bounds_repair'
                            else 'original source expression'))
    output = root / 'reconstruction/runtime/txm-foundation-recovery'
    output.mkdir(exist_ok=True)
    (output / 'source-recovery.json').write_text(json.dumps(receipt, indent=2))
    return receipt


def original_script(record):
    command = normalize(record['item']['command'][-1])
    return re.search(r"@'\n(.*?)\n'@", command, re.S).group(1)


def repair_expression(source, script):
    """Run historical s=... expressions only; no test programs or commands."""
    class SourcePath:
        def __truediv__(self, name):
            assert name in ('constructor.py', 'completion-r1/constructor.py')
            return self

        def read_text(self):
            return source

    ns = {'p': SourcePath(), 'base': SourcePath()}
    for statement in ast.parse(script).body:
        if isinstance(statement, ast.Assign) and any(
                isinstance(t, ast.Name) and t.id == 's' for t in statement.targets):
            ns['s'] = eval(compile(ast.Expression(statement.value), '<historical-replacement>', 'eval'), ns)
    return ns['s']


def restore_legacy_parser(root):
    keys = {'initial_tables', 'initial_constructor', 'initial_completion', 'initial_repair'}
    records = source_records(root, keys)
    initial = ast.parse(original_script(records['initial_constructor']))
    writes = [n for n in ast.walk(initial) if isinstance(n, ast.Call)
              and isinstance(n.func, ast.Attribute) and n.func.attr == 'write_text']
    assert len(writes) == 1
    original = ast.literal_eval(writes[0].args[0])
    completed = repair_expression(original, original_script(records['initial_completion']))
    repaired = repair_expression(completed, original_script(records['initial_repair']))
    parts = {
        'txm-initial-state-r167/completion-r1/constructor.py': (completed, ['initial_constructor', 'initial_completion']),
        'txm-initial-state-r167/repair-r2/constructor.py': (repaired, ['initial_constructor', 'initial_completion', 'initial_repair']),
        'txm-initial-state-r167/recover_tables.py': (original_script(records['initial_tables']) + '\n', ['initial_tables']),
    }
    report = []
    for name, (text, keys) in parts.items():
        compile(text, name, 'exec')
        destination = root / 'reconstruction/runtime' / name
        if destination.exists():
            assert normalize(destination.read_text(encoding='utf-8')) == normalize(text), name
        else:
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_text(text, encoding='utf-8', newline='\n')
        report.append(dict(file=name, sources=[dict(session=records[k]['session'], row=records[k]['row']) for k in keys]))
    (root / 'reconstruction/runtime/txm-foundation-recovery/legacy-parser-recovery.json').write_text(json.dumps(report, indent=2))
    return report


def generate_legacy_tables(root):
    """Use the exact original extractor; adapt only its output-directory setup."""
    directory = root / 'reconstruction/runtime/txm-initial-state-r167'
    source = (directory / 'recover_tables.py').read_text(encoding='utf-8')
    old = 'research_artifacts/apple-m4-ipados-17.6.1-20261202'
    tree = ast.parse(source)
    changed = {'path': 0, 'mkdir': 0}
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and node.value == old:
            node.value = str(root)
            changed['path'] += 1
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name) and node.func.value.id == 'w'
                and node.func.attr == 'mkdir'):
            assert len(node.keywords) == 1 and node.keywords[0].arg == 'exist_ok'
            node.keywords[0].value.value = True
            changed['mkdir'] += 1
    assert changed == {'path': 1, 'mkdir': 1}, changed
    exec(compile(tree, str(directory / 'recover_tables.py'), 'exec'), {})


def restore_r171_dependency(root, install=False):
    """Invert the exact recorded R174 prepare replacements and round-trip them."""
    directory = root / 'reconstruction/runtime/txm-entitlements-evaluator-r174'
    prepare = (directory / 'prepare.py').read_text(encoding='utf-8')
    current = (directory / 'build.py').read_text(encoding='utf-8')
    pairs = []

    def chain(node):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            chain(node.func.value)
            if node.func.attr == 'replace':
                old, new = map(ast.literal_eval, node.args)
                if old != new:
                    pairs.append((old, new))

    for statement in ast.parse(prepare).body:
        if isinstance(statement, ast.Assign) and any(
                isinstance(t, ast.Name) and t.id == 's' for t in statement.targets):
            chain(statement.value)
    candidate = current
    for old, new in reversed(pairs):
        assert candidate.count(new) == 1, (new, candidate.count(new))
        candidate = candidate.replace(new, old)
    forward = candidate
    for old, new in pairs:
        assert forward.count(old) == 1, (old, forward.count(old))
        forward = forward.replace(old, new)
    assert forward == current
    compile(candidate, 'oskext-initialize-r171/build.py', 'exec')
    output = root / 'reconstruction/runtime/txm-foundation-recovery/restored-dependencies/oskext-initialize-r171/build.py'
    output.parent.mkdir(parents=True, exist_ok=True)
    if output.exists():
        assert output.read_text(encoding='utf-8') == candidate
    else:
        output.write_text(candidate, encoding='utf-8', newline='\n')
    report = dict(file=str(output), method='inverse original prepare replacement chain; exact forward equality',
                  prepare=str(directory / 'prepare.py'), original_build=str(directory / 'build.py'),
                  replacements=len(pairs), bytes=len(candidate.encode()))
    if install:
        destination = root / 'reconstruction/firmware-runtime/oskext-initialize-r171/build.py'
        if destination.exists():
            assert destination.read_text(encoding='utf-8') == candidate
        else:
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_text(candidate, encoding='utf-8', newline='\n')
        report['installed'] = str(destination)
    (root / 'reconstruction/runtime/txm-foundation-recovery/r171-recovery.json').write_text(json.dumps(report, indent=2))
    return report


def build(root):
    research = Path(__file__).resolve().parents[1]
    payload = root / 'firmware/txm.iphoneos.release.im4p.payload'
    runtime = root / 'reconstruction/runtime'
    commands = [[sys.executable, '-B', str(runtime / name / 'build.py')]
                for name in ('txm-entitlements-evaluator-r174',
                             'txm-context-parser-r173/integration-r1')]
    for component, name in [('txm_context', 'txm-context-caller-restored'),
                            ('txm_constructor', 'txm-constructor-restored')]:
        commands.append([sys.executable, '-B', str(research / component / 'build.py'),
                         '--payload', str(payload), '--artifact-root', str(root),
                         '--output', str(runtime / name / 'map')])
    report = []
    for command in commands:
        result = subprocess.run(command, capture_output=True, text=True, timeout=60)
        report.append(dict(command=command, returncode=result.returncode,
                           stdout=result.stdout, stderr=result.stderr))
        (runtime / 'txm-foundation-recovery/build-recovery.json').write_text(json.dumps(report, indent=2))
        if result.returncode:
            break
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('artifact_root', type=Path)
    parser.add_argument('--build', action='store_true')
    parser.add_argument('--legacy-parser', action='store_true')
    parser.add_argument('--legacy-tables', action='store_true')
    parser.add_argument('--r171-dependency', action='store_true')
    parser.add_argument('--install-r171', action='store_true')
    args = parser.parse_args()
    if args.legacy_parser:
        print(json.dumps(restore_legacy_parser(args.artifact_root), indent=2))
    elif args.legacy_tables:
        generate_legacy_tables(args.artifact_root)
    elif args.r171_dependency:
        print(json.dumps(restore_r171_dependency(args.artifact_root, args.install_r171), indent=2))
    elif args.build:
        results = build(args.artifact_root)
        print(json.dumps(results, indent=2))
        raise SystemExit(next((r['returncode'] for r in results if r['returncode']), 0))
    else:
        print(json.dumps(restore(args.artifact_root), indent=2))
