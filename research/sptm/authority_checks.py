"""One new invalid-flags owner/callback/94a64 case; old cases are reused."""
import argparse
import ast
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import resource
import struct
import traceback
if __package__:
    from . import adapter
else:
    import adapter


def source_binding(api):
    """Read only Mach-O load commands and the selected target instructions."""
    authority = api.authority
    expected = {api.B + 0x869f4: 0x100f5028,
                authority.METADATA_ACQUIRE.pc: authority.METADATA_ACQUIRE.word,
                api.B + 0x8902c: 0x100e1e75,
                api.B + 0x89098: 0x52802008,
                api.B + 0x8909c: 0xf86832a8}
    expected.update({authority.ENTRY + 4 * i: word
                     for i, word in enumerate(authority.WORDS)})
    payload = api.artifact_root / 'firmware/sptm.t8132.release.im4p.payload'
    records = []
    with payload.open('rb') as f:
        header = struct.unpack('<8I', f.read(32))
        assert header[0] == 0xfeedfacf
        commands = f.read(header[5]); cursor = 0; segments = []
        for _ in range(header[4]):
            cmd, size = struct.unpack_from('<II', commands, cursor)
            if cmd == 0x19:
                row = struct.unpack_from('<II16sQQQQIIII', commands, cursor)
                segments.append((row[3], row[5], row[6]))
            cursor += size
        for pc, word in expected.items():
            start, offset, _ = next(s for s in segments
                                    if s[0] <= pc and pc + 4 <= s[0] + s[2])
            offset += pc - start
            f.seek(offset)
            actual = int.from_bytes(f.read(4), 'little')
            assert actual == word, (hex(pc), hex(actual), hex(word))
            records.append(dict(pc=hex(pc), word=hex(word), fileoffset=offset))
    return records


def run(api, output):
    resource.setrlimit(resource.RLIMIT_AS, (2 * 1024**3,) * 2)
    resource.setrlimit(resource.RLIMIT_CPU, (30, 30))
    resource.setrlimit(resource.RLIMIT_FSIZE, (8 * 1024**2,) * 2)
    B = api.B; cb = api.callbacks; Stop = api.base.base.base.Stop
    binding = source_binding(api)
    # Extract definitions only: the old checks' top-level execution is excluded.
    fixture_source = api.monitors / 'sptm-metadata-fullstate-r178/checks.py'
    definitions = [n for n in ast.parse(fixture_source.read_text()).body
                   if isinstance(n, (ast.ClassDef, ast.FunctionDef))
                   and n.name in ('Memory', 'AcquireMemory', 'Arch', 'fixture')]
    namespace = dict(B=B, IMAGE=api.monitors / 'sptm-interface-r26/normal-before.bin',
                     adapter=api)
    exec(compile(ast.Module(body=definitions, type_ignores=[]), str(fixture_source), 'exec'),
         namespace)
    Memory, Arch, fixture = (namespace[k] for k in ('Memory', 'Arch', 'fixture'))
    m, _, s, _ = fixture(Memory)
    initial_sp = s['sp']; frame = m.integer(B + 0x594e0)
    assert m.integer(cb.SLOT) == cb.ENTRY  # Reuse the existing decoded table.
    m.seed(frame + 2, 0, 1)
    s['x'][:4] = [0x200000, 0, cb.KIND, 4]
    s['x'][30] = B + 0x60324; s['pc'] = B + 0x8f7a8
    a = Arch(); r = api.Route(m, a, s)
    try:
        r.owner_8f7a8()
        raise AssertionError('missing 94948 service passed')
    except Stop as exc:
        s['pc'] = exc.pc
        out = dict(pc=hex(exc.pc), reason=exc.why)
    assert out == dict(pc=hex(B + 0x94948),
                       reason='NEED_FULL_STATE_SERVICE from ' + hex(B + 0x94a80))
    callback_call = next(t for t in r.trace if t.get('kind') == 'owner-callback-local-call')
    assert callback_call['pc'] == hex(B + 0x8f9c0)
    assert callback_call['arguments'][:3] == [frame, cb.KIND, 4]
    wrapper_call = next(t for t in r.trace if t.get('kind') == 'callback-diagnostic-local-call')
    assert wrapper_call['pc'] == hex(B + 0x8b884)
    assert wrapper_call['arguments'][:2] == [1, B + 0xf490]
    assert r.trace[-1]['pc'] == hex(B + 0x94a80)
    assert r.trace[-1]['target'] == hex(B + 0x94948)
    cursor = initial_sp - 0x110
    assert s['sp'] == initial_sp - 0x130
    assert s['x'][0:3] == [1, B + 0xf490, cursor]
    assert s['x'][8] == cursor and s['x'][29] == s['sp'] + 0x10
    assert s['x'][30] == B + 0x94a84
    assert m.integer(s['sp'] + 8) == cursor
    assert m.integer(s['sp'] + 0x10) == cursor + 0x40
    assert m.integer(s['sp'] + 0x18) == B + 0x8b888
    arguments = [m.integer(cursor + i * 8) for i in range(7)]
    assert arguments == [B + 0xd855, B + 0xf6ad, 0x111, B + 0xf711,
                         0, B + 0xf7cc, 4]
    assert any(e == ['SYNTHETIC_PAC', hex(B + 0x94a64), 'PACIBSP'] for e in a.effects)
    assert any(e[:3] == ['write', hex(B + 0x94a78), hex(s['sp'] + 8)] for e in m.effects)
    assert not any(e[0] == 'write' and e[1] == hex(B + 0x8b830) for e in m.effects)
    assert not any(t.get('target') == hex(B + 0x86990) for t in r.trace)
    result = dict(result='PASS', new_cases=1,
                  case='actual-owner-invalid-flags-through-94a64', out=out,
                  source_binding=binding, acquire=api.authority.METADATA_ACQUIRE._asdict(),
                  relevant_flag8_producer=api.authority.FLAG8_PRODUCER,
                  diagnostic_cursor=hex(cursor), packed_arguments=[hex(v) for v in arguments],
                  memory_effects=m.effects, architecture=a.effects, trace=r.trace,
                  runtime='SYNTHETIC live frame/flags/CAS/PAC; no acquire_read implementation',
                  reused_evidence=['runs/sptm/original-20261209/checks-result.json',
                                   'runs/sptm-callback/20261209T194426.496565Z/checks.json'],
                  uid=os.getuid(), gid=os.getgid())
    (output / 'checks.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(dict(result='PASS', new_cases=1, out=out,
                          output=str(output), uid=os.getuid())))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--artifact-root')
    parser.add_argument('--output-dir', type=Path)
    args = parser.parse_args()
    try:
        api = adapter.load_artifacts(args.artifact_root)
    except (ValueError, FileNotFoundError) as exc:
        parser.error(str(exc))
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ')
    output = (args.output_dir or Path(__file__).resolve().parents[2] /
              'runs/sptm-authority' / stamp).resolve()
    if output.is_relative_to(api.artifact_root):
        parser.error('output-dir must be separate from artifact-root')
    output.mkdir(parents=True, exist_ok=False)
    try:
        run(api, output)
    except BaseException:
        (output / 'failure.txt').write_text(traceback.format_exc())
        raise


if __name__ == '__main__':
    main()
