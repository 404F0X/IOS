"""Only new event5 continuation and missing-APIA/resume cases."""
import argparse
import copy
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import struct
import traceback
if __package__:
    from . import adapter, caller_after_owner as caller, event5
    from .caller_checks import prepare_owner_return
    from .owner_pac_checks import lab_config
else:
    import adapter, caller_after_owner as caller, event5
    from caller_checks import prepare_owner_return
    from owner_pac_checks import lab_config


def source_binding(api):
    """Read only selected Mach-O rows/code, keeping auth fixup provenance."""
    payload = api.artifact_root / 'firmware/sptm.t8132.release.im4p.payload'
    with payload.open('rb') as f:
        h = struct.unpack('<8I', f.read(32)); assert h[0] == 0xfeedfacf
        commands = f.read(h[5]); cursor = 0; segments = []
        for _ in range(h[4]):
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
        offset, raw = read(event5.SLOT, 8); raw = int.from_bytes(raw, 'little')
        assert raw == event5.RAW_FIXUP and raw >> 63 == 1 and (raw >> 62) & 1 == 0
        base = min(s[0] for s in segments)
        assert base + (raw & 0xffffffff) == event5.ACTION
        assert ((raw >> 49) & 3, (raw >> 48) & 1, (raw >> 32) & 0xffff) == (0, 0, 0xd7e1)
        rows = []
        for state in range(17):
            address = event5.TABLE + state * 0x180 + 5 * 32
            _, data = read(address, 32)
            assert int.from_bytes(data[24:], 'little') == 0
            rows.append(dict(state=state, address=hex(address), next_state=data[0],
                             action_fixup=hex(int.from_bytes(data[8:16], 'little')),
                             domain=data[16], flags=0))
        for pc, word in event5.WORDS.items():
            _, data = read(api.B + pc, 4)
            assert data == word.to_bytes(4, 'little'), hex(pc)
    return dict(payload=str(payload), slot=hex(event5.SLOT), fileoffset=offset, raw=hex(raw),
                image_base=hex(base), target=hex(event5.ACTION), key='APIA', addrDiv=0,
                diversity=0xd7e1, event5_rows=rows, exact_bound_words=len(event5.WORDS))


def run(api, output):
    binding = source_binding(api)
    p = prepare_owner_return(api)  # Constructor, not any old check suite.
    B, s, route, bank = p.B, p.state, p.route, p.bank_arch
    returned_results = list(s['x'][:8]); q = copy.deepcopy(s['q'])
    s.update(pstate_sp=0, active_sp_bank='SP_EL0', sp_world_bank=p.context['bank'])
    bank.stack_context = dict(complete=True, current_el=1, guarded=True,
        world_bank=p.context['bank'], pstate_sp=0,
        sp_banks={'SP_EL0': s['sp'], 'SP_EL1': B + 0xc9000})
    boundary = caller.resume_60324(route, p.token)
    assert boundary['pc'] == B + 0x8e918 and s['x'][:2] == [5, 0]
    assert p.backing.integer(B + 0xb8438, 1) == 2
    assert p.backing.integer(event5.SLOT) == event5.ACTION
    old_counts = (len(p.finite.requests), sum(e['kind'] == 'context-synchronized' for e in p.domain.events))
    key_b = lab_config()
    key_a = dict(key_b, key_name='APIA', enia=key_b['enib']); del key_a['enib']
    # Different public experimental keys, never a claim of captured device keys.
    key_a['key_lo'] ^= 0x1111111111111111; key_a['key_hi'] ^= 0x2222222222222222
    signed_action = event5.qarma.sign_canonical48(event5.ACTION, binding['diversity'],
        key_a['key_lo'], key_a['key_hi'], algorithm=key_a['algorithm'], version=key_a['version'])
    # An explicit loader input: the target file contains an authenticated fixup,
    # while normal-before.bin has a canonical resolved pointer, not runtime PAC.
    # The old backing protocol requires an integer provenance PC: zero denotes
    # this external input write, and is outside the SPTM target address range.
    p.memory.write(0, event5.SLOT, signed_action.to_bytes(8, 'little'))
    publication = p.domain._record('experimental-loader-input', 'explicit-auth-fixup-publication',
        None, event5.SLOT, 8, raw_fixup=binding['raw'], target=event5.ACTION,
        signed_pointer=signed_action, key_name='APIA', diversity=binding['diversity'],
        addrDiv=0, target_loader_executed=False, key_material_logged=False)
    arch = event5.Event5Arch(route.a, bank, p.memory, s, key_b=key_b, key_a=None,
        cpu_context=dict(complete=True, world_bank=p.context['bank'], mode=1, tpidr_el2=None))
    route.a = arch
    event_entry = copy.deepcopy(s); shared_before = p.backing.integer(B + 0xa53f8)
    assert shared_before == 0x100
    missing = p.stop(lambda: event5.run_8e918(route, p.token))
    assert missing == dict(pc=hex(B + 0x8ec5c), reason='NEED_EXPLICIT_EVENT5_APIA_CONTEXT'), missing
    assert s['x'][23] == signed_action and s['x'][8] == 0xd7e1
    assert s['sp'] == event_entry['sp'] - 0xa0
    assert bank.stack_context['sp_banks']['SP_EL1'] == s['sp']
    # Actual STRB state/domain before the failed architectural branch survive.
    assert p.backing.integer(B + 0xb8438, 1) == p.backing.integer(B + 0xb8410, 1) == 0
    assert not any(e['kind'] == 'event5-action-authenticated' for e in arch.events)
    saved = copy.deepcopy(s); writes = sum(e[0] == 'write' for e in p.backing.effects)
    retry = p.stop(lambda: event5.resume_8ec5c(route, p.token))
    assert retry == missing and s == saved and sum(e[0] == 'write' for e in p.backing.effects) == writes
    assert len(arch.signers[B + 0x8e918].events) == 1
    arch.key_a = dict(key_a, key_lo=key_a['key_lo'] ^ 1)
    corrupt = p.stop(lambda: event5.resume_8ec5c(route, p.token))
    assert corrupt == dict(pc=hex(B + 0x8ec5c), reason='UNSUPPORTED_EVENT5_BRAA_AUTH_FAILURE_BRANCH'), corrupt
    assert s == saved and sum(e[0] == 'write' for e in p.backing.effects) == writes
    failed = [e for e in arch.events if e['kind'] == 'event5-action-auth-failed']
    assert len(failed) == 1 and (failed[0]['qemu_auth_result'] >> 61) & 3 == 1
    assert not any(e['kind'] == 'event5-action-authenticated' for e in arch.events)
    # Same original PC, registers, backing and fetch epoch; supply only the
    # missing architecture context and authenticate the already loaded pointer.
    arch.key_a = key_a
    final = p.stop(lambda: event5.resume_8ec5c(route, p.token))
    assert final == dict(pc=hex(B + 0x947d4), reason='NEED_LOCAL_DIAGNOSTIC_SERVICE_947D4'), final
    restored = [e for e in route.trace if e['kind'] == 'event5-restored-tail-branch']
    assert len(restored) == 1 and restored[0]['arguments'] == returned_results
    alternate_sp = p.backing.integer(B + 0xb8420)
    assert restored[0]['sp'] == hex(alternate_sp) and restored[0]['lr'] == hex(B + 0x61ec4)
    assert restored[0]['fp'] == '0x0' and restored[0]['pstate_sp'] == 0
    assert s['sp'] == alternate_sp - 0x60
    assert s['sp'] == bank.stack_context['sp_banks']['SP_EL0']
    assert bank.stack_context['sp_banks']['SP_EL1'] == event_entry['sp']
    assert s['pstate_sp'] == 0 and s['active_sp_bank'] == 'SP_EL0'
    assert s['x'][0] == B + 0x6ab4 and s['x'][1] == alternate_sp - 0x40
    assert s['x'][30] == B + 0x94a64 and s['x'][2:8] == returned_results[2:8]
    assert p.backing.integer(s['sp'] + 8) == s['x'][1]
    assert p.backing.integer(B + 0xa53f8) == shared_before and s['q'] == q
    # Register saves preserve the exact actual STP pair ordering.
    dispatch_sp = event_entry['sp'] - 0xa0
    for disp, first, second in ((0x60, 24, 23), (0x70, 22, 21), (0x80, 20, 19)):
        assert p.backing.integer(dispatch_sp + disp) == event_entry['x'][first]
        assert p.backing.integer(dispatch_sp + disp + 8) == event_entry['x'][second]
    auth = [e for e in arch.events if e['kind'] == 'event5-action-authenticated']
    assert len(auth) == 1 and auth[0]['target'] == event5.ACTION
    assert auth[0]['signed_pointer'] == signed_action and auth[0]['modifier'] == 0xd7e1
    acquires = [e for e in p.domain.events if e['kind'] == 'completed-acquire' and e['pc'] == B + 0x75ce4]
    assert len(acquires) == 1 and acquires[0]['observed'] == shared_before
    for pc in (0x8e918, 0x75cc8, 0x94a44):
        assert len([e for e in arch.signers[B + pc].events if e['kind'] == 'owner-pac-signed']) == 1
    assert old_counts == (len(p.finite.requests), sum(e['kind'] == 'context-synchronized' for e in p.domain.events))
    fetches = [e for e in p.domain.events if e['kind'] == 'compiled-fetch-admitted' and e['pc'] in
               {B + pc for pc in event5.WORDS} | {B + 0x947d4}]
    assert fetches[-1]['pc'] == B + 0x947d4 and all(e['epoch'] == p.token['epoch'] for e in fetches)
    result = dict(result='PASS', new_cases=3, uid=os.getuid(), gid=os.getgid(),
        cases=[dict(case='missing-APIA-preserves-published-state-and-resumes-original-BRAA', stop=missing,
                    repeated_stop=retry, signed_pointer_already_loaded=True),
               dict(case='wrong-effective-APIA-rejects-the-real-signed-action-without-branch', stop=corrupt,
                    qemu_error_code=1, preserved_frame=True),
               dict(case='actual-state2-event5-action-restores-frame-and-follows-bit14-clear-diagnostic',
                    final_stop=final, restored_tail=restored[0], shared_word=hex(shared_before))],
        binding=binding, explicit_loader_input=publication, key_material_logged=False,
        architecture_inputs='EL1 guarded experiment; same explicit banks/SP/CPU pointer; mode=1; QARMA5/base APIA+APIB lab keys',
        final_state=dict(pc=hex(s['pc']), sp=hex(s['sp']), x=s['x'], nzcv=s['nzcv'],
                         daif=s['daif'], pstate_sp=s['pstate_sp'], active_sp_bank=s['active_sp_bank']),
        stack_banks=bank.stack_context, event5_architecture_events=arch.events,
        pac_events={hex(pc): signer.events for pc, signer in arch.signers.items()},
        ordered_events=p.domain.events, execution_trace=route.trace, memory_effects=p.backing.effects,
        reused_evidence='runs/sptm-caller-stack-regression/20261209T220114.554643Z/checks.json')
    (output / 'checks.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(dict(result='PASS', new_cases=3, action=hex(event5.ACTION), missing=missing,
        final_stop=final, output=str(output), uid=os.getuid())))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--artifact-root'); parser.add_argument('--output-dir', type=Path)
    args = parser.parse_args()
    try: api = adapter.load_artifacts(args.artifact_root)
    except (ValueError, FileNotFoundError) as exc: parser.error(str(exc))
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ')
    output = (args.output_dir or Path(__file__).resolve().parents[2] / 'runs/sptm-event5' / stamp).resolve()
    if output.is_relative_to(api.artifact_root): parser.error('output-dir must be separate from artifact-root')
    output.mkdir(parents=True, exist_ok=False)
    try: run(api, output)
    except BaseException:
        (output / 'failure.txt').write_text(traceback.format_exc()); raise


if __name__ == '__main__': main()
