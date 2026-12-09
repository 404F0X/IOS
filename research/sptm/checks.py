"""Only this delta: one differential, one missing SYS, one new wrapper path.

All runtime inputs and architecture implementations below are SYNTHETIC.
No hardware TLB/cache/PAC/ERET success follows from these comparisons.
"""
import ast
import copy
import json
import os
import pathlib
import resource
import struct
import traceback
import argparse
from datetime import datetime, timezone
if __package__:
    from . import adapter as implementation
else:
    import adapter as implementation


def run(adapter, output_dir):
    resource.setrlimit(resource.RLIMIT_AS, (2 * 1024**3,) * 2)
    resource.setrlimit(resource.RLIMIT_CPU, (30, 30))
    resource.setrlimit(resource.RLIMIT_FSIZE, (8 * 1024**2,) * 2)
    B = adapter.B
    IMAGE = adapter.monitors / 'sptm-interface-r26/normal-before.bin'
    # Definition-only reuse: never execute historical tests or their file writes.
    source = adapter.monitors / 'sptm-metadata-fullstate-r178/checks.py'
    tree = ast.parse(source.read_text())
    definitions = [n for n in tree.body if isinstance(n, (ast.ClassDef, ast.FunctionDef))
                   and n.name in ('Memory', 'AcquireMemory', 'Arch', 'fixture')]
    namespace = dict(IMAGE=IMAGE, B=B, adapter=adapter)
    exec(compile(ast.Module(body=definitions, type_ignores=[]), str(source), 'exec'), namespace)
    AcquireMemory, Arch, fixture = (namespace[k] for k in ('AcquireMemory', 'Arch', 'fixture'))

    class SyntheticMemory(AcquireMemory):
        def release_store(self, pc, address, width, value):
            self.effects.append(['SYNTHETIC_RELEASE', hex(pc), hex(address), width, value])
            self.seed(address, value, width)

    class SyntheticOldArch(Arch):
        def barrier(self, pc, name, state):
            self.effects.append(['SYNTHETIC_BARRIER', hex(pc), name])
        def opaque(self, pc, word, state):
            # Independently specified target operation for the one differential path.
            assert pc == B + 0x86eb0 and word == 0xd50893a9
            self.before_system = (copy.deepcopy(state), bytes(self.memory.data),
                                  copy.deepcopy(self.memory.effects), copy.deepcopy(self.effects))
            self.effects.append(['SYNTHETIC_SYSTEM', hex(pc), word, 0, 9, 3, 5, 9, state['x'][9]])

    class SyntheticTypedArch(SyntheticOldArch):
        def system_instruction(self, pc, operation, state):
            assert state is self.expected_state
            assert tuple(operation[:6]) == (0xd50893a9, 0, 9, 3, 5, 9)
            assert operation.operand == state['x'][9]
            self.effects.append(['SYNTHETIC_SYSTEM', hex(pc), *operation])

    def setup(route_class, arch_class):
        m, _, s, _ = fixture(SyntheticMemory)
        a = arch_class(); a.memory = m; a.expected_state = s
        # Same finite old-kind0 -> new-kind2 owner input as the existing R183 source
        # fixture; no runtime CPU/PAC provenance is asserted.
        frame = m.integer(B + 0x594e0)
        m.seed(frame + 2, 0, 1); s['x'][1] = 0; s['x'][2] = 2
        return m, a, s, route_class(m, a, s)

    def target_words():
        # Read only the Mach-O header/load commands and selected instruction bytes.
        payload = adapter.artifact_root / 'firmware/sptm.t8132.release.im4p.payload'
        selected = {B + pc: word for pc, word in adapter.TARGET_SYS.items()}
        wrapper = [0xd503237f, 0xd10083ff, 0xa9017bfd, 0x910043fd,
                   0x910043a8, 0xf90007e8, 0x910043a1, 0x97ffff4d]
        selected.update({B + 0x94a84 + i * 4: word for i, word in enumerate(wrapper)})
        records = []
        with payload.open('rb') as f:
            header = f.read(32)
            magic, _, _, _, ncmds, sizeofcmds, _, _ = struct.unpack('<8I', header)
            assert magic == 0xfeedfacf
            commands = f.read(sizeofcmds); cursor = 0; segments = []
            for _ in range(ncmds):
                cmd, size = struct.unpack_from('<II', commands, cursor)
                if cmd == 0x19:
                    _, _, name, va, vmsize, offset, filesize, *_ = struct.unpack_from('<II16sQQQQIIII', commands, cursor)
                    segments.append((va, offset, filesize))
                cursor += size
            for va, word in sorted(selected.items()):
                segment = next((s for s in segments if s[0] <= va and va + 4 <= s[0] + s[2]), None)
                assert segment is not None, hex(va)
                offset = segment[1] + va - segment[0]
                f.seek(offset); actual = f.read(4)
                assert actual == word.to_bytes(4, 'little'), (hex(va), actual.hex())
                records.append(dict(pc=hex(va), fileoffset=offset, raw=actual.hex()))
        return records

    records = []
    try:
        words = target_words()
        old_m, old_a, old_s, old_r = setup(adapter.base.Route, SyntheticOldArch)
        old_out = old_r.run()
        m, a, s, r = setup(adapter.Route, SyntheticTypedArch)
        out = r.run()
        assert out == old_out and out['status'] == 'ERET_PENDING'
        assert s == old_s and m.data == old_m.data and m.effects == old_m.effects
        assert a.effects == old_a.effects and r.trace == old_r.trace
        system_events = [e for e in a.effects if e[0] == 'SYNTHETIC_SYSTEM']
        assert len(system_events) == 1 and system_events[0][1] == hex(B + 0x86eb0)
        records.append(dict(case='same-state-owner-differential', out=out,
                            system=system_events, architecture_order=a.effects,
                            full_state_memory_and_order_equal=True))

        m, a, s, r = setup(adapter.Route, SyntheticOldArch)
        out = r.run()
        assert out['pc'] == B + 0x86eb0 and out['reason'] == 'NEED_ARCH_AUTHORITY system_instruction'
        before_s, before_bytes, before_memory, before_arch = old_a.before_system
        assert s == before_s and bytes(m.data) == before_bytes
        assert m.effects == before_memory and a.effects == before_arch
        assert not hasattr(a, 'before_system')  # Existing opaque() cannot fulfil this obligation.
        records.append(dict(case='missing-system-operation', out=out,
                            partial_sp=hex(s['sp']), operand_x9=hex(s['x'][9]),
                            matches_reference_before_effect=True))

        m, a, s, r = setup(adapter.Route, SyntheticOldArch)
        start_sp = s['sp']; s['x'][20] = 0x4001
        try:
            adapter.base.base.tlbi.cold(r, 0x86ef8)
            raise AssertionError('diagnostic service fabricated')
        except adapter.base.base.base.Stop as exc:
            assert exc.pc == B + 0x947d4 and 'NEED_FULL_STATE_SERVICE' in exc.why
            assert s['sp'] == start_sp - 0x20 and s['x'][29] == start_sp - 0x10
            assert s['x'][8] == s['x'][1] == start_sp
            assert s['x'][30] == B + 0x94aa4 and m.integer(start_sp - 0x18) == start_sp
            assert m.integer(start_sp + 8) == 0x4001  # Prior actual cold-block argument store.
            records.append(dict(case='new-local-diagnostic-wrapper', stop_pc=hex(exc.pc),
                                reason=exc.why, continuation=hex(s['x'][30]),
                                argument_cursor=hex(s['x'][1]), partial_sp=hex(s['sp'])))
        result = dict(result='PASS', cases=records, target_words=words,
                      runtime='SYNTHETIC software only', uid=os.getuid(), gid=os.getgid())
        (output_dir / 'checks-result.json').write_text(json.dumps(result, indent=2) + '\n')
        print(json.dumps(result))
    except BaseException:
        (output_dir / 'checks-failure.txt').write_text(traceback.format_exc())
        raise

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--artifact-root', help='P containing reconstruction/monitors; or APPLE_RESEARCH_ROOT')
    parser.add_argument('--output-dir', type=pathlib.Path, help='default: repository runs/sptm/<UTC timestamp>')
    args = parser.parse_args()
    try:
        artifacts = implementation.load_artifacts(args.artifact_root)
    except (ValueError, FileNotFoundError) as exc:
        parser.error(str(exc))
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ')
    output = (args.output_dir or pathlib.Path(__file__).resolve().parents[2] / 'runs/sptm' / stamp).resolve()
    if output.is_relative_to(artifacts.artifact_root):
        parser.error('output-dir must be separate from external artifact-root')
    output.mkdir(parents=True, exist_ok=False)
    run(artifacts, output)

if __name__ == '__main__':
    main()
