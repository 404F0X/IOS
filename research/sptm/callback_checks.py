"""Two new finite synthetic owner-prefix checks; no old suites or whole save/return chain."""
import argparse
import ast
import copy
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
    """Existing arm64e firmware fixup convention, selected target bytes only.

    The file pointer is provenance, not an authenticated runtime pointer.
    Its target is relative to the Mach-O's minimum segment VA (B+4000).
    """
    cb = api.callbacks
    payload = api.artifact_root / 'firmware/sptm.t8132.release.im4p.payload'
    with payload.open('rb') as f:
        header = struct.unpack('<8I', f.read(32)); assert header[0] == 0xfeedfacf
        commands = f.read(header[5]); cursor = 0; segments = []
        for _ in range(header[4]):
            cmd, size = struct.unpack_from('<II', commands, cursor)
            if cmd == 0x19:
                row = struct.unpack_from('<II16sQQQQIIII', commands, cursor)
                segments.append((row[3], row[5], row[6]))
            cursor += size
        def read(va, size):
            start, offset, _ = next(s for s in segments if s[0] <= va and va + size <= s[0] + s[2])
            offset += va - start
            f.seek(offset); data = f.read(size); assert len(data) == size
            return offset, data
        offset, data = read(cb.SLOT, 8); raw = int.from_bytes(data, 'little')
        assert raw == cb.RAW_FIXUP and raw >> 63 == 1 and (raw >> 62) & 1 == 0
        image_base = min(s[0] for s in segments)
        target = image_base + (raw & 0xffffffff)
        assert target == cb.ENTRY
        assert ((raw >> 49) & 3, (raw >> 48) & 1, (raw >> 32) & 0xffff) == (0, 0, 0xe833)
        code_offset, code = read(target, len(cb.WORDS) * 4)
        assert code == b''.join(word.to_bytes(4, 'little') for word in cb.WORDS)
        caller_offset, caller = read(api.B + 0x8f9a4, 0x20)
        return dict(kind=cb.KIND, slot=hex(cb.SLOT), slot_fileoffset=offset,
                    raw=hex(raw), image_base=hex(image_base), target=hex(target),
                    key=0, addrDiv=0, diversity=0xe833,
                    body_fileoffset=code_offset, body_words=len(cb.WORDS),
                    body_raw=code.hex(), caller_pc=hex(api.B + 0x8f9c0),
                    caller_fileoffset=caller_offset, caller_raw=caller.hex())

def run(api, output):
    resource.setrlimit(resource.RLIMIT_AS, (2 * 1024**3,) * 2)
    resource.setrlimit(resource.RLIMIT_CPU, (30, 30))
    resource.setrlimit(resource.RLIMIT_FSIZE, (8 * 1024**2,) * 2)
    B = api.B; cb = api.callbacks; Stop = api.base.base.base.Stop
    image = api.monitors / 'sptm-interface-r26/normal-before.bin'
    fixture_source = api.monitors / 'sptm-metadata-fullstate-r178/checks.py'
    definitions = [n for n in ast.parse(fixture_source.read_text()).body
                   if isinstance(n, (ast.ClassDef, ast.FunctionDef))
                   and n.name in ('Memory', 'AcquireMemory', 'Arch', 'fixture')]
    namespace = dict(B=B, IMAGE=image, adapter=api)
    exec(compile(ast.Module(body=definitions, type_ignores=[]), str(fixture_source), 'exec'), namespace)
    Memory, Arch, fixture = (namespace[k] for k in ('Memory', 'Arch', 'fixture'))
    binding = source_binding(api)

    class SyntheticArch(Arch):
        def authenticate_call(self, pc, target, modifier, state):
            if pc == B + 0x8f9c0:
                assert target == int(binding['target'], 16) and modifier == binding['diversity']
                assert self.memory.integer(cb.SLOT) == target
            super().authenticate_call(pc, target, modifier, state)
        def pac(self, pc, state, operation):
            if pc == cb.ENTRY:
                self.before_callback = (copy.deepcopy(state), bytes(self.memory.data),
                                        copy.deepcopy(self.memory.effects), copy.deepcopy(self.effects))
            super().pac(pc, state, operation)

    class MissingCallbackPAC(SyntheticArch):
        def pac(self, pc, state, operation):
            if pc == cb.ENTRY:
                raise Stop(pc - B, 'NEED_ARCH_AUTHORITY pac callback')
            super().pac(pc, state, operation)

    def setup(arch_class):
        m, _, s, _ = fixture(Memory)
        frame = m.integer(B + 0x594e0)
        # Only live frame/request inputs are synthetic. The callback table is the
        # existing image-backed fixture; this test never installs a target address.
        assert m.integer(cb.SLOT) == int(binding['target'], 16)
        assert m.integer(B + 0x5bb40) == 0x200000
        m.seed(frame + 2, 0, 1)
        s['x'][:4] = [0x200000, 0, cb.KIND, 3]
        s['x'][30] = B + 0x60324; s['pc'] = B + 0x8f7a8
        a = arch_class(); a.memory = m
        return m, a, s, api.Route(m, a, s), frame

    def owner_prefix(r):
        try:
            r.owner_8f7a8()
            raise AssertionError('missing acquire authority passed')
        except Stop as exc:
            r.s['pc'] = exc.pc
            return dict(pc=hex(exc.pc), reason=exc.why)

    records = []
    m, a, s, r, frame = setup(SyntheticArch)
    out = owner_prefix(r)
    assert out['pc'] == hex(B + 0x869fc) and out['reason'] == 'NEED_ACQUIRE_READ_AUTHORITY'
    callback_call = next(t for t in r.trace if t.get('kind') == 'owner-callback-local-call')
    assert callback_call['pc'] == hex(B + 0x8f9c0)
    assert callback_call['continuation'] == hex(B + 0x8f9c4)
    assert callback_call['arguments'][:3] == [frame, cb.KIND, 3]
    assert m.integer(frame + 4, 1) == 3
    assert any(e[:3] == ['write', hex(B + 0x8b830), hex(frame + 4)] for e in m.effects)
    assert any(e == ['SYNTHETIC_PAC', hex(B + 0x8b83c), 'RETAB'] for e in a.effects)
    assert any(t.get('target') == hex(B + 0x86990) for t in r.trace)
    records.append(dict(case='actual-table-nonempty-callback-normal-return', out=out,
                        callback=callback_call, frame_flag_byte=m.integer(frame + 4, 1),
                        memory_effects=m.effects, architecture=a.effects, trace=r.trace))
    before = a.before_callback

    m, a, s, r, frame = setup(MissingCallbackPAC)
    out = owner_prefix(r)
    assert out == dict(pc=hex(cb.ENTRY), reason='NEED_ARCH_AUTHORITY pac callback')
    assert s == before[0] and bytes(m.data) == before[1]
    assert m.effects == before[2] and a.effects == before[3]
    assert not any(e[0] == 'write' and e[1] == hex(B + 0x8b830) for e in m.effects)
    records.append(dict(case='missing-callback-PAC-input', out=out,
                        partial_sp=hex(s['sp']), arguments=s['x'][:4],
                        callback_entry_state_and_prior_effects_equal=True))
    result = dict(result='PASS', new_cases=2, source_binding=binding, cases=records,
                  runtime='SYNTHETIC owner-prefix only; no hardware PAC or exception return',
                  uid=os.getuid(), gid=os.getgid())
    (output / 'checks.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(dict(result='PASS', new_cases=2, source_binding=binding,
                          stops=[c['out'] for c in records], output=str(output), uid=os.getuid())))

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
    output = (args.output_dir or Path(__file__).resolve().parents[2] / 'runs/sptm-callback' / stamp).resolve()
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
