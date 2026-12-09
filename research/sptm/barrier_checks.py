"""New owner-to-DSB-to-SYS and scope/store-completion fault cases only."""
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


def barrier_binding(api):
    arch = api.ordered_arch
    payload = api.artifact_root / 'firmware/sptm.t8132.release.im4p.payload'
    with payload.open('rb') as source:
        header = struct.unpack('<8I', source.read(32)); assert header[0] == 0xfeedfacf
        commands = source.read(header[5]); cursor = 0
        for _ in range(header[4]):
            command, size = struct.unpack_from('<II', commands, cursor)
            if command == 0x19:
                row = struct.unpack_from('<II16sQQQQIIII', commands, cursor)
                if row[3] <= arch.BARRIER_PC and arch.BARRIER_PC + 4 <= row[3] + row[6]:
                    offset = row[5] + arch.BARRIER_PC - row[3]
                    source.seek(offset); word = int.from_bytes(source.read(4), 'little')
                    assert word == arch.BARRIER_WORD
                    return dict(pc=hex(arch.BARRIER_PC), word=hex(word), fileoffset=offset,
                                operation='DSB ISHST', scope='inner-shareable', access='stores')
            cursor += size
    raise AssertionError('target barrier is not file-backed')


def run(api, output):
    resource.setrlimit(resource.RLIMIT_AS, (2 * 1024**3,) * 2)
    resource.setrlimit(resource.RLIMIT_CPU, (30, 30))
    resource.setrlimit(resource.RLIMIT_FSIZE, (8 * 1024**2,) * 2)
    B = api.B; Stop = api.base.base.base.Stop
    ordered, arch_api = api.ordered_memory, api.ordered_arch
    binding = barrier_binding(api)
    source = api.monitors / 'sptm-metadata-fullstate-r178/checks.py'
    definitions = [n for n in ast.parse(source.read_text()).body
                   if isinstance(n, (ast.ClassDef, ast.FunctionDef))
                   and n.name in ('Memory', 'AcquireMemory', 'Arch', 'fixture')]
    ns = dict(B=B, IMAGE=api.monitors / 'sptm-interface-r26/normal-before.bin', adapter=api)
    exec(compile(ast.Module(body=definitions, type_ignores=[]), str(source), 'exec'), ns)
    Memory, Arch, fixture = (ns[k] for k in ('Memory', 'Arch', 'fixture'))
    backing, provider, state, _ = fixture(Memory)
    frame = backing.integer(B + 0x594e0)
    backing.seed(frame + 2, 0, 1)
    state['x'][:4] = [0x200000, 0, api.callbacks.KIND, 3]
    state['x'][30] = B + 0x60324; state['pc'] = B + 0x8f7a8
    domain = ordered.SerialOrderDomain(backing, name='explicit-barrier-serial-domain')
    bus = ordered.OrderedMemory(backing, domain, actor='owner')
    memory = arch_api.CompletionMemory(bus, completion_contract='synchronous-return')
    snapshots = []
    class ObservedArch(arch_api.OrderedArch):
        def barrier(self, pc, operation, same_state):
            before = copy.deepcopy(same_state)
            result = super().barrier(pc, operation, same_state)
            assert same_state == before and same_state is state
            snapshots.append(dict(pc=hex(pc), full_state_preserved=True))
            return result
    arch = ObservedArch(provider, memory, state)
    route = api.Route(memory, arch, state)
    assert route.s is state and route.m.backing is backing
    assert backing.integer(api.callbacks.SLOT) == api.callbacks.ENTRY
    try:
        route.owner_8f7a8(); raise AssertionError('missing SYS provider passed')
    except Stop as exc:
        state['pc'] = exc.pc
        out = dict(pc=hex(exc.pc), reason=exc.why)
    assert out == dict(pc=hex(B + 0x86eb0), reason='NEED_ARCH_AUTHORITY system_instruction'), out
    barrier = [e for e in domain.events if e['kind'] == 'completed-barrier']
    assert len(barrier) == 1 and barrier[0]['pc'] == B + 0x86b38
    assert barrier[0]['prior_domain_sequence'] == barrier[0]['sequence'] - 1
    prior_completed_stores = [op for op in memory.completed_stores
                              if op['through_sequence'] <= barrier[0]['prior_domain_sequence']]
    assert barrier[0]['completed_store_calls'] == len(prior_completed_stores) > 0
    acquire = next(e for e in domain.events if e['kind'] == 'completed-acquire' and e['pc'] == B + 0x869fc)
    pte = next(e for e in domain.events if e['kind'] == 'write' and e['pc'] == B + 0x86b08)
    following = next(e for e in domain.events if e['kind'] == 'read' and e['pc'] == B + 0x86b3c)
    assert acquire['sequence'] < pte['sequence'] < barrier[0]['sequence'] < following['sequence']
    assert not memory.pending and not memory.unresolved
    assert backing.integer(frame + 4, 1) == 3 and len(snapshots) == 1
    required_sys = route.trace[-1]
    assert required_sys['kind'] == 'system-instruction-authority-required'
    assert required_sys['operation'] == dict(word=0xd50893a9, op1=0, crn=9, crm=3,
                                           op2=5, rt=9, operand=state['x'][9])
    records = [dict(case='owner-callback-acquire-pte-barrier-next-sys', out=out,
                    same_state_and_backing=True, barrier_state=list(snapshots),
                    next_system_instruction=required_sys, ordered_events=list(domain.events),
                    memory_effects=backing.effects, architecture=provider.effects, trace=route.trace)]
    before = copy.deepcopy(state)
    before_events = len(domain.events)
    try:
        arch.barrier(B + 0x86b38, 'DSB_SY', state)
        raise AssertionError('unsupported scope passed')
    except arch_api.OrderedArchError as exc:
        assert str(exc) == 'NEED_BARRIER_SCOPE: only 86b38 DSB_ISHST is implemented'
        reason = str(exc)
    assert state == before and len(snapshots) == 1
    faults = domain.events[before_events:]
    assert len(faults) == 1 and faults[0]['kind'] == 'barrier-fault'
    assert not any(e['kind'] == 'completed-barrier' for e in faults)
    # A failed ordinary read is not an incomplete store. A failed write has
    # unknown partial effects and must block the store-completion gate.
    try:
        memory.read(B + 0x86b38, 0, 8)
        raise AssertionError('unmapped read passed')
    except ValueError:
        pass
    assert not memory.pending and not memory.unresolved and len(memory.faults) == 1
    arch.barrier(B + 0x86b38, 'DSB_ISHST', state)
    assert domain.events[-1]['kind'] == 'completed-barrier' and state == before
    try:
        memory.write(B + 0x86b38, 0, bytes(8))
        raise AssertionError('unmapped write passed')
    except ValueError:
        pass
    assert not memory.pending and len(memory.unresolved) == 1
    assert memory.unresolved[0]['effect'] == 'unresolved-partial-write'
    try:
        arch.barrier(B + 0x86b38, 'DSB_ISHST', state)
        raise AssertionError('unresolved write passed barrier')
    except arch_api.OrderedArchError as exc:
        assert str(exc) == 'NEED_MEMORY_COMPLETION barrier'
    assert domain.events[-1]['kind'] == 'barrier-fault' and state == before
    records.append(dict(case='scope-and-store-completion-faults', scope_reason=reason,
                        read_fault_allows_store_barrier=True, unresolved_write_blocks_barrier=True,
                        unresolved=memory.unresolved, full_state_preserved=True,
                        ordered_events=domain.events[before_events:]))
    result = dict(result='PASS', new_cases=2, source_binding=binding, cases=records,
                  model='DSB ISHST in same-proxy synchronous-return serial subset',
                  synthetic_inputs='live owner frame/flags and existing CAS/PAC fixture',
                  reused_evidence=['runs/sptm-order/20261209T200335.877385Z/checks.json',
                                   'runs/sptm-order/20261209T200643.750528Z/checks.json'],
                  uid=os.getuid(), gid=os.getgid())
    (output / 'checks.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(dict(result='PASS', new_cases=2, normal_stop=out,
                          next_system_instruction=required_sys, output=str(output), uid=os.getuid())))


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
    output = (args.output_dir or Path(__file__).resolve().parents[2] / 'runs/sptm-barrier' / stamp).resolve()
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
