"""Actual full chained signing, then saved-state callback authentication."""
import argparse
import copy
import importlib.util
import json
from pathlib import Path
import sys

from architecture import RelocationArch, B, SIGN, AUTH

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('txm_semantic_fixtures', HERE.parent / 'txm_constructor/semantic_check.py')
fixtures = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixtures)
log, LAB = fixtures.log, fixtures.fixtures.LAB_CONFIG
PROFILE = dict(LAB, bti=False, gcs=False, pauth_lr=False)
from discover import target


def blocks(memory):
    rows = []
    for address in sorted(memory):
        if not rows or address != rows[-1][0] + len(rows[-1][1]): rows.append([address, bytearray()])
        rows[-1][1].append(memory[address])
    return [dict(address=hex(address), bytes=bytes(data).hex()) for address, data in rows]


def run(args):
    raw, parsed = target(args.payload)
    abi = log.adapter.load_abi(args.artifact_root)
    args.output.mkdir(parents=True, exist_ok=True)
    maps = (args.output / 'map', args.udid_map, args.restore_map, args.log_map, args.constructor_map)
    def execute(bus, arch, frame):
        return log.adapter.run(bus, arch, frame, log.RETURN,
                               artifact_root=args.artifact_root, map_directory=args.context_map,
                               extra_maps=maps)
    def create():
        return fixtures.create(raw, parsed, abi, 'invalid-embedded-der')

    reports = {}
    # Raw fixup metadata is established R16 evidence, not a newly rerun loader.
    records = json.loads((args.artifact_root / 'reconstruction/monitors/txm-crypto-r16/relocations.json').read_text())['records']
    bus, frame, _, provider = create()
    arch = RelocationArch(provider, bus, signing=PROFILE)
    frame.pc = B + 0x54000
    relocated = execute(bus, arch, frame)
    reports['full-relocation-and-error-callback'] = dict(relocation=relocated, pc=hex(frame.pc), signs=len(arch.events))
    (args.output / 'checks.json').write_text(json.dumps(reports, indent=2))
    assert relocated['returned'] and frame.sp == log.STACK, relocated
    signed_records = [record for record in records if record['auth']]
    signed_events = [event for event in arch.events if event['kind'] == 'relocation-signed']
    stores = [row for row in bus.accesses if row[:2] == ['w', hex(B + 0x540bc)]]
    assert len(records) == 1179 and len(signed_records) == len(signed_events) == len(stores)
    for record, event, store in zip(signed_records, signed_events, stores):
        source, pointer = int(record['source'], 16), int(record['target'], 16)
        diversity = record['diversity']
        modifier = source if not diversity else (source & ((1 << 48) - 1)) | (diversity << 48)
        if not record['addrDiv']: modifier = diversity
        assert event['pointer'] == pointer and event['modifier'] == modifier
        assert int(store[2], 16) == source and bytes.fromhex(store[3]) == event['result'].to_bytes(8, 'little')
        assert bus.peek(source, 8) == bytes.fromhex(store[3])
    for record in records:
        if not record['auth']:
            assert int.from_bytes(bus.peek(int(record['source'], 16), 8), 'little') == int(record['target'], 16)
    callback_word = int.from_bytes(bus.peek(B + 0x10488, 8), 'little')
    callback_event = next(event for record, event in zip(signed_records, signed_events)
                          if int(record['source'], 16) == B + 0x10488)
    assert callback_event['pointer'] == B + 0x20728 and callback_event['modifier'] == 0x6bff
    assert callback_word == callback_event['result']
    # Separate real-function invocation using the same Frame and relocated Bus;
    # the intervening TXM boot sequence has not been executed.
    frame.pc, frame.x[30] = B + 0x1b214, log.RETURN
    paused = execute(bus, arch, frame)
    assert not paused['returned'] and frame.pc == AUTH, paused
    assert frame.x[8] == callback_word and frame.x[17] == 0x6bff
    checkpoint_memory, checkpoint_frame = dict(bus.memory), bytes(frame)
    checkpoint_code = dict(bus.code)
    checkpoint_writes = copy.deepcopy(bus.completed_writes)
    checkpoint_atomics = copy.deepcopy(bus.atomic_events)
    (args.output / 'checkpoint.json').write_text(json.dumps(dict(
        frame=checkpoint_frame.hex(), blocks=blocks(checkpoint_memory),
        pc=hex(AUTH), context='explicit public experimental QARMA5 IA; keys stay in source fixture, not this snapshot'), indent=2))
    arch.authentication = PROFILE
    resumed = execute(bus, arch, frame)
    report = reports['full-relocation-and-error-callback']
    report.update(dict(paused=paused, resumed=resumed, final_pc=hex(frame.pc),
                       callback_slot=hex(B + 0x10488), callback_word=hex(callback_word),
                       relocation_records=len(records), signed_records=len(signed_records),
                       events=arch.events, writes=bus.completed_writes,
                       slots=log.slots(bus, min(int.from_bytes(bus.peek(B + 0x5c364, 4), 'little'), 8))))
    (args.output / 'checks.json').write_text(json.dumps(reports, indent=2))
    authenticated = [event for event in arch.events if event['kind'] == 'callback-authenticated']
    assert len(authenticated) == 1 and authenticated[0]['result'] == B + 0x20728
    assert report['slots'][3] == 'TXM [Log]: [validate_V0]: entitlements blob does not have CCDER_CONSTRUCTED_SET coding\n'
    # Save the precise successor before deciding which additional code to lift.
    assert frame.pc != AUTH and any('TXM [Log]:' in text for text in report['slots'])
    report['status'] = 'PASS'

    # Fork only the actual pre-authentication checkpoint; do not re-run signing.
    bad_bus, _, _, bad_provider = create()
    bad_bus.memory, bad_bus.code = dict(checkpoint_memory), dict(checkpoint_code)
    bad_bus.accesses = []
    bad_bus.completed_writes, bad_bus.atomic_events = checkpoint_writes, checkpoint_atomics
    bad_frame = abi.Frame.from_buffer_copy(checkpoint_frame)
    wrong = dict(PROFILE, key_lo=PROFILE['key_lo'] ^ 1)
    bad_arch = RelocationArch(bad_provider, bad_bus, signing=PROFILE, authentication=wrong)
    bad = execute(bad_bus, bad_arch, bad_frame)
    assert not bad['returned'] and bad_frame.pc == AUTH and bad_frame.error == 3
    assert bad_bus.memory == checkpoint_memory and bad_arch.events[-1]['kind'] == 'authentication-rejected'
    reports['wrong-effective-key'] = dict(status='PASS', result=bad, pc=hex(bad_frame.pc),
                                         events=bad_arch.events, no_memory_write=True,
                                         input='fork of saved actual pre-BLRAA Frame/Bus; key changed explicitly')
    absent_bus, absent_frame, _, absent_provider = create()
    absent_arch = RelocationArch(absent_provider, absent_bus)
    absent_frame.pc = B + 0x54000
    absent = execute(absent_bus, absent_arch, absent_frame)
    assert not absent['returned'] and absent_frame.pc == SIGN and absent_frame.error == 3
    assert not absent_arch.events and not absent_bus.completed_writes
    assert int.from_bytes(absent_bus.peek(B + 0x10000, 8), 'little') == int(records[0]['original'], 16)
    reports['missing-signing-context'] = dict(status='PASS', result=absent, pc=hex(absent_frame.pc),
                                              no_pointer_store=True)
    (args.output / 'checks.json').write_text(json.dumps(dict(cases=reports,
        provenance='target 54000 signer and callback wrapper; all 1179 original metadata entries checked against prior source records; effective IA algorithm/key/controls explicit laboratory inputs; stack PAC remains earlier fixture'), indent=2))
    print(json.dumps(dict(result='PASS', new_cases=3, relocations=len(records), signed=len(signed_records),
                          callback_target=hex(B + 0x20728), next_pc=hex(frame.pc))))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--payload', type=Path, required=True)
    parser.add_argument('--artifact-root', type=Path, required=True)
    parser.add_argument('--udid-map', type=Path, required=True)
    parser.add_argument('--restore-map', type=Path, required=True)
    parser.add_argument('--log-map', type=Path, required=True)
    parser.add_argument('--constructor-map', type=Path, required=True)
    parser.add_argument('--context-map', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    run(parser.parse_args())
