"""New finite TLBI architecture cases only; explicit non-device state fixtures."""
import argparse
import ast
import copy
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import resource
import traceback
if __package__:
    from . import adapter
else:
    import adapter

OPERAND = 0x00000fffff0270a8
VA = 0xfffffff0270a8000


def architecture_inputs(policy='retain', xs0_complete=False):
    context = dict(regime='EL1&0', vmid=7, vmid_bits=8, security='nonsecure',
                   granule=16384, ia_bits=48, asid_bits=16, issuer_pe='cpu0',
                   pe_domains={'cpu0': 'ish0', 'cpu1': 'ish0', 'cpu2': 'ish1'},
                   xs1_policy=policy, inventory_complete=True,
                   features=dict(aa64=True, xs=True, ttl=True, rme=False, fgt=False, nv3=False, d128=False),
                   controls=dict(current_el=1, el2_enabled=True, hcr_ttlb=False, hcr_ttlbis=False,
                                 hcr_e2h=False, hcr_tge=False, scr_ns=True, tbi=False))
    def entry(identifier, **changes):
        value = dict(id=identifier, pe='cpu0', regime='EL1&0', vmid=7, security='nonsecure',
                     granule=16384, size=16384, stage=1, leaf=True, va=VA, asid=0,
                     global_=False, xs=0, valid=True)
        value['global'] = value.pop('global_'); value.update(changes)
        return value
    entries = [entry('local-xs0'), entry('broadcast-global-xs0', pe='cpu1', asid=9, **{'global': True}),
               entry('in-scope-xs1', pe='cpu1', xs=1), entry('other-asid', asid=3),
               entry('other-va', va=VA + 16384), entry('other-vmid', vmid=8),
               entry('other-domain', pe='cpu2'), entry('other-security', security='secure'),
               entry('other-regime', regime='EL2&0'), entry('stage2', stage=2),
               entry('not-leaf', leaf=False)]
    accesses = [dict(id='old-xs0', entry='local-xs0', xs=0, complete=xs0_complete),
                dict(id='old-xs1', entry='in-scope-xs1', xs=1, complete=False),
                dict(id='outside-xs0', entry='other-domain', xs=0, complete=False)]
    return context, entries, accesses


def run(api, output):
    resource.setrlimit(resource.RLIMIT_AS, (2 * 1024**3,) * 2)
    resource.setrlimit(resource.RLIMIT_CPU, (30, 30))
    resource.setrlimit(resource.RLIMIT_FSIZE, (8 * 1024**2,) * 2)
    B = api.B; tlbi = api.tlbi_va; Stop = api.base.base.base.Stop
    source = api.monitors / 'sptm-metadata-fullstate-r178/checks.py'
    definitions = [n for n in ast.parse(source.read_text()).body
                   if isinstance(n, (ast.ClassDef, ast.FunctionDef))
                   and n.name in ('Memory', 'AcquireMemory', 'Arch', 'fixture')]
    ns = dict(B=B, IMAGE=api.monitors / 'sptm-interface-r26/normal-before.bin', adapter=api)
    exec(compile(ast.Module(body=definitions, type_ignores=[]), str(source), 'exec'), ns)
    Memory, fixture = ns['Memory'], ns['fixture']
    backing, provider, state, _ = fixture(Memory)
    frame = backing.integer(B + 0x594e0); backing.seed(frame + 2, 0, 1)
    state['x'][:4] = [0x200000, 0, api.callbacks.KIND, 3]
    state['x'][30] = B + 0x60324; state['pc'] = B + 0x8f7a8
    domain = api.ordered_memory.SerialOrderDomain(backing, name='finite-tlbi-experiment')
    bus = api.ordered_memory.OrderedMemory(backing, domain, actor='owner')
    memory = api.ordered_arch.CompletionMemory(bus, completion_contract='synchronous-return')
    context, entries, accesses = architecture_inputs()
    received = []
    class ObservedTLBI(tlbi.FiniteTLBIArch):
        def system_instruction(self, pc, operation, same_state):
            before = copy.deepcopy(same_state)
            result = super().system_instruction(pc, operation, same_state)
            assert same_state is state and same_state == before
            received.append(operation._asdict())
            return result
    finite = ObservedTLBI(provider, memory, state, context=context, entries=entries, accesses=accesses)
    arch = api.ordered_arch.OrderedArch(finite, memory, state)
    route = api.Route(memory, arch, state)
    assert route.s is state and route.m.backing is backing
    assert backing.integer(api.callbacks.SLOT) == api.callbacks.ENTRY
    try:
        route.owner_8f7a8(); raise AssertionError('next unsupported DSB passed')
    except Stop as exc:
        state['pc'] = exc.pc; out = dict(pc=hex(exc.pc), reason=exc.why)
    assert out == dict(pc=hex(B + 0x86b5c),
                       reason='NEED_BARRIER_SCOPE: only 86b38 DSB_ISHST is implemented'), out
    assert len(received) == 1 and received[0]['operand'] == OPERAND
    assert received[0] == dict(word=tlbi.WORD, op1=0, crn=9, crm=3, op2=5, rt=9, operand=OPERAND)
    assert [e['id'] for e in entries if not e['valid']] == ['local-xs0', 'broadcast-global-xs0']
    request = finite.requests[0]
    assert request['va'] == VA and request['ttl'] == request['asid'] == 0
    assert request['status'] == 'issued-pending-old-accesses' and not request['old_accesses_complete']
    assert not any(e['kind'] == 'tlbi-completed' for e in domain.events)
    barrier = next(e for e in domain.events if e['kind'] == 'completed-barrier')
    issue = next(e for e in domain.events if e['kind'] == 'tlbi-issued')
    assert barrier['pc'] == B + 0x86b38 and barrier['sequence'] < issue['sequence']
    assert domain.events[-1]['pc'] == B + 0x86b5c and domain.events[-1]['kind'] == 'barrier-fault'
    records = [dict(case='owner-target-operand-retain-xs1-pending-xs0', out=out,
                    experimental_context=copy.deepcopy(context), received=received,
                    entries=copy.deepcopy(entries), accesses=copy.deepcopy(accesses),
                    requests=copy.deepcopy(finite.requests), ordered_events=copy.deepcopy(domain.events),
                    trace=copy.deepcopy(route.trace), full_frame_preserved_at_sys=True)]
    # Completion is a separate caller observation, after the real successor stop.
    accesses[0]['complete'] = True
    finite.observe_completions()
    assert finite.requests[0]['status'] == 'completed' and accesses[1]['complete'] is False
    assert state['pc'] == B + 0x86b5c and domain.events[-1]['kind'] == 'tlbi-completed'
    records[0]['separate_completion_observation'] = copy.deepcopy(domain.events[-1])

    def direct_inputs():
        m = Memory(); d = api.ordered_memory.SerialOrderDomain(m, name='direct-finite-tlbi')
        bus = api.ordered_memory.OrderedMemory(m, d, actor='issuer')
        mem = api.ordered_arch.CompletionMemory(bus, completion_contract='synchronous-return')
        s = dict(x=[0] * 31, pc=tlbi.PC, sp=0, nzcv=0, q=[bytes(16)] * 32)
        s['x'][9] = OPERAND | 3  # Official 16K low-two-bit ignore rule.
        c, e, a = architecture_inputs('invalidate', True)
        model = tlbi.FiniteTLBIArch(object(), mem, s, context=c, entries=e, accesses=a)
        return d, s, c, e, a, model
    d, s, c, e, a, model = direct_inputs()
    before = copy.deepcopy(s)
    model.system_instruction(tlbi.PC, adapter.system_instruction(tlbi.WORD, s), s)
    assert s == before
    assert [v['id'] for v in e if not v['valid']] == ['local-xs0', 'broadcast-global-xs0', 'in-scope-xs1']
    assert model.requests[0]['status'] == 'completed' and model.requests[0]['va'] == VA
    assert a[1]['complete'] is a[2]['complete'] is False and d.events[-1]['kind'] == 'tlbi-completed'
    assert not any(v['kind'] == 'completed-barrier' for v in d.events)
    records.append(dict(case='invalidate-xs1-and-ignore-low-two-va-bits', experimental_context=c,
                        entries=e, accesses=a, requests=model.requests, ordered_events=d.events,
                        full_frame_preserved_at_sys=True))
    for case in ('unknown-xs1-policy', 'el2-trap', 'unknown-last-entry'):
        d, s, c, e, a, model = direct_inputs()
        if case == 'unknown-xs1-policy': c['xs1_policy'] = None
        elif case == 'el2-trap': c['controls']['hcr_ttlbis'] = True
        else: e[-1]['xs'] = None
        before_entries = copy.deepcopy(e); before_state = copy.deepcopy(s)
        try:
            model.system_instruction(tlbi.PC, adapter.system_instruction(tlbi.WORD, s), s)
            raise AssertionError('unknown/trapped input passed')
        except tlbi.TLBIError as exc:
            reason = str(exc)
        assert e == before_entries and s == before_state and model.requests == []
        assert len(d.events) == 1 and d.events[0]['kind'] == 'tlbi-fault'
        records.append(dict(case=case, reason=reason, no_partial_invalidation=True, ordered_events=d.events))
    result = dict(result='PASS', new_cases=len(records), cases=records, uid=os.getuid(), gid=os.getgid(),
                  source='runs/sptm-isa-source/tlbi-vale1is.json and research/sptm/sys93a9-source.md',
                  runtime='EXPERIMENTAL finite TLB/XS/regime/trap inputs; real target architecture state unknown',
                  reused_evidence='runs/sptm-barrier/20261209T201908.990567Z/checks.json')
    (output / 'checks.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(dict(result='PASS', new_cases=len(records), next_boundary=out,
                          operand=hex(OPERAND), output=str(output), uid=os.getuid())))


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
    output = (args.output_dir or Path(__file__).resolve().parents[2] / 'runs/sptm-tlbi' / stamp).resolve()
    if output.is_relative_to(api.artifact_root): parser.error('output-dir must be separate from artifact-root')
    output.mkdir(parents=True, exist_ok=False)
    try:
        run(api, output)
    except BaseException:
        (output / 'failure.txt').write_text(traceback.format_exc()); raise


if __name__ == '__main__': main()
