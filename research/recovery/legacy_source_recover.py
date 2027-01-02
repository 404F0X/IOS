"""Replay exact project session source records; never synthesize missing code.

Restricted to the recorded root thread and its saved descendant-session list.
--owner replays the original diagnostics generator against complete historical
disassembly stdout. --runtime replays FileChange add/update records for TXM
runtime sources and the R182 shared ABI. No target code/check is executed.
"""
import argparse
import collections
import hashlib
import json
import pathlib
import re

ROOT_THREAD = '01a23304-2aaa-7430-8dff-97161ea1bfd5'
OWNER_SESSION = '01a247a1-593f-7bf3-8639-c73b1d93aade'
REVIEW_SESSION = '01a24c97-dad0-7541-a1f5-9e50d68d68d0'
OWNER_RANGES = [(0x8fae4, 0x8fb48), (0x8fbf0, 0x8fe18)]


def sessions(artifact_root):
    scope = json.loads((artifact_root / 'sptm-source-session-scope.json').read_text())
    if scope['root_thread_id'] != ROOT_THREAD:
        raise ValueError('wrong project session scope')
    return scope['sessions']


def events(meta):
    with pathlib.Path(meta['path']).open(encoding='utf-8') as stream:
        for row, line in enumerate(stream, 1):
            yield row, json.loads(line)


def replay_owner(root):
    wanted = {pc for lo, hi in OWNER_RANGES for pc in range(lo, hi, 4)}
    rows, sources = {}, set()
    for meta in sessions(root):
        if meta['id'] not in {OWNER_SESSION, REVIEW_SESSION}:
            continue
        for rownum, event in events(meta):
            item = event.get('payload', {}).get('item', {})
            if item.get('type') != 'CommandExecution':
                continue
            text = item.get('aggregated_output', '')
            for match in re.finditer(
                    r'(?m)^([0-9a-f]{16}) ([0-9a-f]{8}) (\S+)(?: ([^\r\n]*))?\r?$', text):
                pc = int(match[1], 16) - 0xfffffff027000000
                if pc not in wanted:
                    continue
                value = (match[2], match[3], (match[4] or '').rstrip())
                if pc in rows and rows[pc] != value:
                    raise ValueError(('conflicting historical assembly', hex(pc)))
                rows[pc] = value
                sources.add((meta['path'], rownum))
    if rows.keys() != wanted:
        raise ValueError(('missing assembly', [hex(pc) for pc in sorted(wanted - rows.keys())]))
    directory = root / 'reconstruction/monitors/sptm-svc-route-r175'
    generator = (directory / 'generate_diagnostics.py').read_text(encoding='utf-8')
    assembly = ''.join(f'{pc + 0xfffffff027000000:016x} {word} {op} {args}\n'
                       for pc, (word, op, args) in sorted(rows.items()))
    output = {}

    class RecordedPath:
        def __init__(self, value):
            self.value = str(value)

        def resolve(self):
            return self

        @property
        def parent(self):
            return self

        def __truediv__(self, value):
            return RecordedPath(value)

        def read_text(self):
            if self.value != 'sptm-complete.asm':
                raise ValueError(('unexpected generator read', self.value))
            return assembly

        def write_text(self, text):
            if self.value != 'owner_diagnostics.py':
                raise ValueError(('unexpected generator write', self.value))
            output[self.value] = text

    # Only replace the original import's pathlib binding, not generator logic.
    class RecordedPathlib:
        Path = RecordedPath

    original_import = __import__

    def recorded_import(name, *args, **kwargs):
        return RecordedPathlib if name == 'pathlib' else original_import(name, *args, **kwargs)

    import builtins
    namespace = {'__file__': str(directory / 'generate_diagnostics.py'),
                 '__builtins__': dict(vars(builtins), __import__=recorded_import)}
    exec(compile(generator, str(directory / 'generate_diagnostics.py'), 'exec'), namespace)
    text = output['owner_diagnostics.py']
    compile(text, 'owner_diagnostics.py', 'exec')
    destination = directory / 'owner_diagnostics.py'
    if destination.exists() and destination.read_text(encoding='utf-8') != text:
        raise ValueError('refusing to replace a different existing diagnostics file')
    destination.write_text(text, encoding='utf-8', newline='\n')
    return {'file': str(destination), 'bytes': len(text.encode()),
            'assembly_rows': len(rows), 'historical_sources': sorted(sources)}


def frozen_newlines(root):
    """Restore the R180 Windows line endings checked by the original R178 pin."""
    destination = root / 'reconstruction/monitors/sptm-tlbi-cache-r180/tlbi.py'
    expected = '0a8490d6304f3b2d15806a9ed54f0fda55183e57fcede60eb6eb88a4f55d7972'
    data = destination.read_bytes()
    if hashlib.sha256(data).hexdigest() == expected:
        return {'file': str(destination), 'already_exact': True}
    original = data.replace(b'\r\n', b'\n').replace(b'\n', b'\r\n')
    if hashlib.sha256(original).hexdigest() != expected:
        raise ValueError('R180 source content differs beyond its recorded line endings')
    destination.write_bytes(original)
    return {'file': str(destination), 'restored': 'CRLF', 'sha256': expected}


def apply_diff(source, diff):
    old = source.splitlines(keepends=True)
    lines = diff.splitlines(keepends=True)
    out, cursor, i = [], 0, 0
    while i < len(lines):
        match = re.match(r'@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@', lines[i])
        if not match:
            i += 1
            continue
        start = int(match[1]) - (0 if match[2] == '0' else 1)
        if start < cursor or start > len(old):
            raise ValueError('invalid or overlapping diff hunk')
        out.extend(old[cursor:start])
        cursor = start
        i += 1
        while i < len(lines) and not lines[i].startswith('@@ '):
            line = lines[i]
            if line.startswith((' ', '-')):
                if cursor >= len(old) or old[cursor].rstrip('\r\n') != line[1:].rstrip('\r\n'):
                    raise ValueError(f'diff context mismatch at source line {cursor + 1}')
                cursor += 1
            if line.startswith((' ', '+')):
                out.append(line[1:])
            i += 1
    out.extend(old[cursor:])
    return ''.join(out)


def runtime_name(path):
    path = path.replace('\\', '/')
    offset = path.find('reconstruction/')
    if offset < 0:
        return None
    path = path[offset:]
    if not path.endswith(('.py', '.c', '.h', '.inc')):
        return None
    if path.startswith('reconstruction/runtime/txm-') or path.startswith(
            'reconstruction/firmware-runtime/bootstrap-thread-state-r182/'):
        return path
    return None


def replay_runtime(root):
    records = []
    for meta in sessions(root):
        for rownum, event in events(meta):
            item = event.get('payload', {}).get('item', {})
            if item.get('type') != 'FileChange':
                continue
            for path, change in item.get('changes', {}).items():
                name = runtime_name(path)
                if name:
                    records.append((event['timestamp'], meta['path'], rownum, name, change))
    contents, provenance, gaps = {}, collections.defaultdict(list), collections.defaultdict(list)
    for _, session, rownum, name, change in sorted(records):
        kind = change.get('type')
        try:
            if kind == 'add':
                contents[name] = change['content']
                gaps.pop(name, None)
            elif kind == 'update':
                contents[name] = apply_diff(contents[name], change['unified_diff'])
            elif kind == 'delete':
                contents.pop(name, None)
            else:
                raise ValueError(('unknown change kind', kind))
            provenance[name].append([session, rownum])
        except (KeyError, ValueError) as exc:
            gaps[name].append([session, rownum, str(exc)])
    written = []
    for name, text in sorted(contents.items()):
        if name in gaps:
            continue
        destination = root / name
        if destination.exists():
            if destination.read_text(encoding='utf-8') != text:
                raise ValueError(('refusing to overwrite different existing source', name))
            continue
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(text, encoding='utf-8', newline='\n')
        written.append({'file': name, 'bytes': len(text.encode()), 'sources': provenance[name]})
    return {'written': written, 'gaps': gaps, 'record_count': len(records)}


def replay_entry_reads(root):
    """Complete small adapters printed below their historical -TotalCount caps."""
    meta = next(m for m in sessions(root) if m['id'] == ROOT_THREAD and
                pathlib.Path(m['path']).name.startswith('rollout-2026-12-03T13-47-19-'))
    outputs = {}
    for rownum, event in events(meta):
        if rownum in {35229, 35513, 35521}:
            outputs[rownum] = re.sub(r'\r+\n', '\n',
                                    event['payload']['item']['aggregated_output'])
    marker = '"""Exact R174 Frame/Bus entry; no scratch memory, PAC or service fabricated."""'
    combined = outputs[35521]
    split = combined.index(marker, combined.index(marker) + len(marker))
    parts = {
        'reconstruction/firmware-runtime/bootstrap-thread-state-r182/locator-repair-r1/adapter.py':
            (outputs[35229], 35229),
        'reconstruction/runtime/txm-entitlements-evaluator-r174/adapter.py':
            (combined[:split], 35521),
        'reconstruction/runtime/txm-context-parser-r173/integration-r1/adapter.py':
            (combined[split:combined.index('\nrg: ', split)], 35521),
        'reconstruction/runtime/txm-context-parser-r173/integration-r1/integration.py':
            (outputs[35513].split('\n# R173 local context parser candidate')[0], 35513),
    }
    written = []
    for name, (text, rownum) in parts.items():
        # Original small files end with their run/evaluate function, well below
        # the recorded read caps; exclude following commands' unrelated stdout.
        text = text.rstrip('\n') + '\n'
        compile(text, name, 'exec')
        destination = root / name
        if destination.exists():
            if destination.read_text(encoding='utf-8').rstrip('\n') != text.rstrip('\n'):
                raise ValueError(('different existing entry source', name))
            continue
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(text, encoding='utf-8', newline='\n')
        written.append({'file': name, 'bytes': len(text.encode()),
                        'source': [meta['path'], rownum]})
    return written


def replay_fixture_sources(root):
    """Preserve original R18/R25/R26 generators without running their mains."""
    scope = sessions(root)
    selected = {
        '01a23b13-4eb4-7c42-9bab-cdbc187b8cdd': {45, 61},
        '01a23c79-6d84-7b62-a75a-88870f4c6fb0': {406, 471},
        '01a23c82-142e-7751-841d-93983dfc4634': {503},
    }
    recorded = {}
    for meta in scope:
        if meta['id'] not in selected:
            continue
        for rownum, event in events(meta):
            if rownum not in selected[meta['id']]:
                continue
            item = event['payload']['item']
            recorded[(meta['id'], rownum)] = (item, meta['path'])
    parts = {}
    for rownum, filename in [(45, 'probe.py'), (61, 'loader.py')]:
        item, session = recorded[('01a23b13-4eb4-7c42-9bab-cdbc187b8cdd', rownum)]
        source = re.search(r"@'\r?\n(.*?)\r?\n'@", item['command'][-1], re.S).group(1)
        parts['reconstruction/monitors/sptm-dispatch-r18/' + filename] = (
            re.sub(r'\r+\n', '\n', source) + '\n', session, rownum)
    item, session = recorded[('01a23c79-6d84-7b62-a75a-88870f4c6fb0', 406)]
    source = re.sub(r'\r+\n', '\n', item['aggregated_output'])
    boundary = source.index('#include <stdint.h>')
    for filename, text in [('run-a2.py', source[:boundary]), ('owner-a2.c', source[boundary:])]:
        parts['reconstruction/monitors/sptm-owner-r25/' + filename] = (text, session, 406)
    item, session = recorded[('01a23c79-6d84-7b62-a75a-88870f4c6fb0', 471)]
    parts['reconstruction/monitors/sptm-interface-r26/run.py'] = (
        re.sub(r'\r+\n', '\n', item['aggregated_output']), session, 471)
    item, session = recorded[('01a23c82-142e-7751-841d-93983dfc4634', 503)]
    source = re.search(r"@'\r?\n(.*?)\r?\n'@", item['command'][-1], re.S).group(1)
    parts['reconstruction/monitors/sptm-interface-r26/interface.c'] = (
        re.sub(r'\r+\n', '\n', source), session, 503)
    result = []
    for name, (text, session, rownum) in parts.items():
        text = text.rstrip('\n') + '\n'
        if name.endswith('.py'):
            compile(text, name, 'exec')
        destination = root / name
        if destination.exists():
            if destination.read_text(encoding='utf-8').rstrip('\n') != text.rstrip('\n'):
                raise ValueError(('different existing fixture source', name))
            continue
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(text, encoding='utf-8', newline='\n')
        result.append({'file': name, 'bytes': len(text.encode()), 'source': [session, rownum]})
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('artifact_root', type=pathlib.Path)
    parser.add_argument('--owner', action='store_true')
    parser.add_argument('--runtime', action='store_true')
    parser.add_argument('--frozen-newlines', action='store_true')
    parser.add_argument('--entry-reads', action='store_true')
    parser.add_argument('--fixture-sources', action='store_true')
    args = parser.parse_args()
    result = {}
    if args.owner:
        result['owner'] = replay_owner(args.artifact_root)
    if args.frozen_newlines:
        result['frozen_newlines'] = frozen_newlines(args.artifact_root)
    if args.runtime:
        result['runtime'] = replay_runtime(args.artifact_root)
    if args.entry_reads:
        result['entry_reads'] = replay_entry_reads(args.artifact_root)
    if args.fixture_sources:
        result['fixture_sources'] = replay_fixture_sources(args.artifact_root)
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
