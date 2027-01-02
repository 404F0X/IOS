"""One new guarded-EL2 PAC/save/restore/RETAB component case; no old reruns."""
import argparse
import ast
import copy
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import traceback
if __package__:
    from . import adapter, owner_pac
    from .owner_pac_checks import lab_config
else:
    import adapter, owner_pac
    from owner_pac_checks import lab_config


def run(api, output):
    B = api.B
    source = api.monitors / 'sptm-metadata-fullstate-r178/checks.py'
    definitions = [n for n in ast.parse(source.read_text()).body
                   if isinstance(n, (ast.ClassDef, ast.FunctionDef))
                   and n.name in ('Memory', 'AcquireMemory', 'Arch', 'fixture')]
    ns = dict(B=B, IMAGE=api.monitors / 'sptm-interface-r26/normal-before.bin', adapter=api)
    exec(compile(ast.Module(body=definitions, type_ignores=[]), str(source), 'exec'), ns)
    backing, prior, state, _ = ns['fixture'](ns['Memory'])
    state['pc'] = owner_pac.SIGN; state['x'][30] = B + 0x60324
    original = copy.deepcopy(state)
    domain = api.ordered_memory.SerialOrderDomain(backing, name='explicit-guarded-EL2-owner-PAC')
    memory = api.ordered_arch.CompletionMemory(
        api.ordered_memory.OrderedMemory(backing, domain, actor='owner'), completion_contract='synchronous-return')
    config = dict(lab_config(), el=2, hcr_api=False, guarded=True,
                  key_scope='caller-supplied-effective-APIB-for-selected-world')
    arch = owner_pac.OwnerPACArch(prior, memory, state, config=config)
    route = api.Route(memory, arch, state)
    probes = []
    def reject(config, reason):
        arch.config = config
        held = copy.deepcopy(state); effects = len(backing.effects)
        try:
            arch.pac(owner_pac.SIGN, state, 'PACIBSP')
            raise AssertionError('unsupported context passed')
        except owner_pac.OwnerPACError as exc:
            assert exc.why == reason
            probes.append(dict(reason=reason, no_frame_or_memory_progress=True))
        assert state == held and len(backing.effects) == effects and arch.active_context is None
    reject(dict(lab_config(), hcr_api=False), 'NEED_ENABLED_UNTRAPPED_OWNER_APIB')
    reject(dict(config, el3_present=True, scr_api=False), 'NEED_ENABLED_UNTRAPPED_OWNER_APIB')
    reject({k: v for k, v in config.items() if k != 'key_scope'}, 'NEED_EXPLICIT_OWNER_APIB_CONTEXT')
    arch.config = config
    # The existing helper executes the actual owner entry and its five STP pairs.
    # The main owner body/translation chain is outside this component experiment.
    route.prologue(0x8f7a8, 0xc0, [(0x70, 26, 25), (0x80, 24, 23), (0x90, 22, 21),
                                  (0xa0, 20, 19), (0xb0, 29, 30)])
    slot = original['sp'] - 8
    signed = backing.integer(slot)
    assert signed == state['x'][30] != original['x'][30]
    assert any(e[:3] == ['write', hex(B + 0x8f7c0), hex(slot)] for e in backing.effects)
    state['x'][30] = 0  # A caller-clobbered LR must be restored from actual memory.
    for pc, offset, i, j in ((0x8fbd4, 0xb0, 29, 30), (0x8fbd8, 0xa0, 20, 19),
                              (0x8fbdc, 0x90, 22, 21), (0x8fbe0, 0x80, 24, 23), (0x8fbe4, 0x70, 26, 25)):
        state['x'][i], state['x'][j] = route.restore(pc, state['sp'] + offset)
    state['sp'] += 0xc0
    target = route.need_arch('pac', 0x8fbec, state, 'RETAB')
    state['pc'] = target
    assert target == original['x'][30] and state['x'][30] == signed
    assert state['sp'] == original['sp'] and state['x'][19:30] == original['x'][19:30]
    assert arch.active_context is None and prior.effects == []
    assert len([e for e in arch.events if e['kind'] == 'owner-pac-signed']) == 1
    assert len([e for e in arch.events if e['kind'] == 'owner-pac-authenticated']) == 1
    result = dict(result='PASS', new_cases=1, uid=os.getuid(), gid=os.getgid(),
                  case='explicit-guarded-EL2-effective-key-HCR-API-not-applicable',
                  execution=dict(el=2, guarded=True, el2_enabled=True, hcr_api=False,
                                 el3_present=False, effective_key_scope=config['key_scope']),
                  fragment='owner PACIBSP/prologue STP; epilogue LDP/SP restore; RETAB only',
                  signed_lr_slot=hex(slot), signed_lr=hex(signed), target=hex(target),
                  x30=hex(state['x'][30]), sp=hex(state['sp']), key_material_logged=False,
                  probes=probes, events=arch.events, memory_effects=backing.effects,
                  full_owner_or_TLBI_chain_executed=False,
                  target_runtime_EL_guarded_key_binding='unknown; explicit laboratory effective key',
                  reused_evidence='runs/sptm-owner-pac/20261209T212800.665835Z/checks.json')
    (output / 'checks.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(dict(result='PASS', new_cases=1, el=2, hcr_api=False,
                          target=hex(target), context_refusals=len(probes), output=str(output), uid=os.getuid())))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--artifact-root')
    parser.add_argument('--output-dir', type=Path)
    args = parser.parse_args()
    try: api = adapter.load_artifacts(args.artifact_root)
    except (ValueError, FileNotFoundError) as exc: parser.error(str(exc))
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ')
    output = (args.output_dir or Path(__file__).resolve().parents[2] / 'runs/sptm-owner-pac-el2' / stamp).resolve()
    if output.is_relative_to(api.artifact_root): parser.error('output-dir must be separate from artifact-root')
    output.mkdir(parents=True, exist_ok=False)
    try: run(api, output)
    except BaseException:
        (output / 'failure.txt').write_text(traceback.format_exc()); raise


if __name__ == '__main__': main()
