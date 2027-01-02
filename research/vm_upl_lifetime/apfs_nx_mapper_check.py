"""Follow descriptor initialization through explicit system-mapper policies.

Hypothesis: the compiled cold gSystem=1 goes to waitForSystemMapper and stops
at the real absent mapper lock. A separate conditional software no-system-
mapper input, produced by the actual zero-store component of setMapperRequired
(false), lets the same 4 KiB virtual descriptor reach its next missing input.
The native platform's IOPlatformMapperPresent property is unknown. The latter
case assumes that policy selected false and reached its protected store; it
does not complete the lock/wakeup lifecycle or claim an observed device state.
"""
import argparse
import copy
from pathlib import Path

import apfs_nx_descriptor_check as prior
from apfs_nx_descriptor_check import (ACTORS, B, KC, LIVE, add_words,
    compressed, drive, load, memory, parent, save, select, stop, value)

SYSTEM, MAPPER_LOCK, CACHED_SYSTEM = (B+n for n in (0xab3f2c0, 0xabf7e80, 0xabf7e98))
ENTRY, WAIT_LOCK_READ = B+0x86642f8, B+0x8658a1c
ZERO_WRITER, AFTER_ZERO_WRITER = B+0x86589a0, B+0x86589a8


def image(k):
    return add_words(k, prior.image(k), [(0x8658950, 0x8658ad4)])


def bindings(k):
    old = load(LIVE.parent/'avd-mapper-policy/source.json')
    cold, cold_proof = parent.section(k, SYSTEM, 8)
    cached, cached_proof = parent.section(k, CACHED_SYSTEM, 8)
    assert int.from_bytes(cold, 'little') == 1 and cached == bytes(8)
    publisher = next(p for p in old['publishers'] if p['entry'] == hex(B+0x8658950))
    writer = [r for r in publisher['words'] if ZERO_WRITER <= int(r[0], 0) < AFTER_ZERO_WRITER]
    assert [(r[2], r[3]) for r in writer] == [
        ('adrp', 'x8, #0xfffffe000ab3f000'), ('str', 'xzr, [x8, #0x2c0]')]
    return dict(public_source={
        'IOMapper.h:65-71': dict(no_mapper=0, unknown=1, has_mapper=2, wait_mask=3),
        'IOMapper.h:96-101': 'gSystem & 3 invokes waitForSystemMapper',
        'IOMapper.cpp:63': 'compiled cold declaration is kUnknown, not null',
        'IOMapper.cpp:143-153': 'false stores null under sMapperLock, unlocks and wakes waiters; true stores sentinel 2',
        'IOMapper.cpp:119-122': 'a started system mapper publishes its actual object under the same lock',
        'IOPlatformExpert.cpp:157': 'setMapperRequired(getProperty(IOPlatformMapperPresent) != NULL)',
        'IOMemoryDescriptor.cpp:2097-2112': 'default mapper checks gSystem and caches the result before flags/task/ranges initialization'},
        existing_target_evidence=str(LIVE.parent/'avd-mapper-policy/source.json'),
        existing_policy_checks=str(LIVE.parent/'avd-mapper-policy/checks.json'),
        native_platform_policy='unknown: requires actual runtime IOPlatformMapperPresent property',
        target_policy_call=old['caller_policy_conversion'],
        target_false_store_component=writer,
        target_policy_entry=hex(B+0x8658950), target_platform_caller=hex(B+0x866e920),
        target_live_mapper_store=hex(B+0x865818c),
        target_descriptor_gate=[dict(pc=hex(B+pc), bytes=k.word(B+pc)[0].hex())
            for pc in range(0x86642f8, 0x8664318, 4)],
        cold_global=dict(address=hex(SYSTEM), bytes=cold.hex(), proof=cold_proof),
        cache_storage=dict(address=hex(CACHED_SYSTEM), bytes=cached.hex(), proof=cached_proof,
            role='ordinary compiled storage for the initializer own write; no mapper object'),
        software_control=dict(value=0,
            condition='platform policy selected no mapper and reached setMapperRequired(false) protected store',
            executed_component='86589a0 ADRP; 86589a4 STR XZR',
            excluded='policy query, lock ownership, unlock/wakeup completion, native mapper/device state'))


def summarize(rows):
    strict = rows[-1]['strict']
    result = dict(rows=rows, executed_words=sum(r['words'] for r in rows),
        stop=rows[-1]['stop'], strict=strict)
    if strict:
        kind, pc, address, width = strict[0]
        result['missing'] = dict(kind=kind, pc=hex(pc), address=hex(address), bytes=width)
    return result


def follow(root, cases, k, words, source):
    task = cases['target']['registers'][24]
    descriptor = cases['target']['registers'][19]
    end = cases['target']['return_sentinel']
    before = memory(cases['target']['blocks'])
    payload = bytes(before[prior.BACKING+i] for i in range(4096))
    for c in cases.values():
        m = memory(c['blocks'])
        assert c['entry'] == ENTRY and c['registers'][24] == task
        assert value(m, B+0x7ad2790) == task
        assert SYSTEM not in m and task+0x28 not in m and MAPPER_LOCK not in m

    cold = copy.deepcopy(cases)
    for c in cold.values():
        assert parent.declare(c, k, SYSTEM, 8) == bytes.fromhex(source['cold_global']['bytes'])
        c['mapper_policy_input'] = 'actual compiled cold kUnknown=1; no runtime platform policy selected'
    cold_rows = drive(root/'cold-unknown', cold, words, k, end)
    assert cold_rows[-1]['strict'] == [[1, WAIT_LOCK_READ, MAPPER_LOCK, 8]]
    for actor, c in cold.items():
        assert value(memory(c['blocks']), SYSTEM) == 1
        compressed(root/f'cold-{actor}.json.gz', c)

    software = copy.deepcopy(cases)
    for c in software.values():
        parent.declare(c, k, SYSTEM, 8)
    writers = copy.deepcopy(software)
    for c in writers.values():
        c.update(entry=ZERO_WRITER)
        c['mapper_policy_component'] = source['software_control']
    writer_rows = stop(root, 'software-zero-writer', writers, words, k, AFTER_ZERO_WRITER)
    for actor, c in software.items():
        produced = memory(writers[actor]['blocks'])
        assert value(produced, SYSTEM) == 0
        parent.dictionary.replace(c, SYSTEM, 8, value(produced, SYSTEM))
        m = memory(c['blocks'])
        assert CACHED_SYSTEM not in m
        assert parent.declare(c, k, CACHED_SYSTEM, 8) == bytes(8)
        c['mapper_policy_input'] = source['software_control']
        c['mapper_cache_storage'] = source['cache_storage']
    active = drive(root/'no-system-mapper', software, words, k, end)
    assert active[-1]['strict'] == [[1, B+0x86645ec, task+0x28, 8]]
    for actor, c in software.items():
        m = memory(c['blocks'])
        assert value(m, SYSTEM) == value(m, CACHED_SYSTEM) == 0
        assert value(m, descriptor+0x20, 4) == 0x112
        assert value(m, descriptor+0x70) == task
        assert value(m, descriptor+0x60) == descriptor+0x78
        assert value(m, descriptor+0x78) == prior.BACKING
        assert value(m, descriptor+0x80) == 4096 and value(m, descriptor+0x68, 4) == 1
        assert bytes(m[prior.BACKING+i] for i in range(4096)) == payload
        compressed(root/f'{actor}.json.gz', c)
    m = memory(software['target']['blocks'])
    return dict(cold_unknown=summarize(cold_rows),
        software_zero_writer=summarize(writer_rows), conditional_no_mapper=summarize(active),
        descriptor=hex(descriptor), kernel_task=hex(task),
        object_flags=hex(value(m, descriptor+0x20, 4)),
        object_task=hex(value(m, descriptor+0x70)),
        object_range_pointer=hex(value(m, descriptor+0x60)),
        object_single_range=[hex(value(m, descriptor+0x78)), value(m, descriptor+0x80)],
        object_ranges_count=value(m, descriptor+0x68, 4),
        object_length=value(m, descriptor+0x50),
        object_initialized=value(m, descriptor+0x8c, 1),
        next_dependency=dict(role='actual task->map field before vm_map_range_physical_size',
            address=hex(task+0x28), bytes=8, read_pc=hex(B+0x86645ec)),
        original_payload_preserved=True, native_policy_observed=False,
        condition=source['software_control']['condition'])


def run(args):
    args.output.mkdir(parents=True, exist_ok=True)
    k = KC(args.kernel)
    source = bindings(k)
    save(args.output/'source.json', source)
    save(args.output/'experiment.json', dict(hypothesis=__doc__,
        expected='cold=1 reaches mapper wait lock; conditional no-mapper reaches the next actual external input',
        failure='divergent KC/C result, payload mutation, unknown input filled, or implicit native mapper policy'))
    words = image(k)
    reports = {}
    for name in ('vm', '8g'):
        cases = {actor: load(args.parent/name/f'{actor}.json.gz') for actor in ACTORS}
        reports[name] = r = follow(args.output/name, cases, k, words, source)
        print(name, 'cold', r['cold_unknown'].get('missing'),
            'conditional-no-mapper', r['conditional_no_mapper'].get('missing'), flush=True)
    save(args.output/'compact.json', dict(status='PASS_APFS_NX_MAPPER_CONDITIONAL_BOUNDARY',
        reports=reports, native_platform_policy='unknown',
        source='source.json', software_no_mapper_control=True,
        actual_mapper_object_or_mapping_supplied=False,
        device_state_observed=False, hardware_input=False, device_completion=False,
        implementation='actual KC words and existing scalar-C transcription; all missing services remain strict'))
    print('PASS_APFS_NX_MAPPER_CONDITIONAL_BOUNDARY', flush=True)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel', type=Path, default=select.KERNEL)
    p.add_argument('--parent', type=Path, default=LIVE/'apfs-nx-descriptor')
    p.add_argument('--output', type=Path, default=LIVE/'apfs-nx-mapper')
    run(p.parse_args())
