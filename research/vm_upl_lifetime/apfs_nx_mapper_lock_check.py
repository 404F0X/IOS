"""Execute the software IOMapper lock publisher and its two original users.

Use the retained APFS IOKit mutex group and finite, already initialized typed
magazine. Execute the actual static constructor's IOLockAlloc/store component,
then the archived absent-key policy frame through acquire, publication and
release. Preserve its first unprovided wakeup dependency. Transfer only the
produced persistent delta to the descriptor's saved waitForSystemMapper frame;
its original lock/check/unlock path then continues without a mapper. These are
independent serialized software components, not a captured boot-time schedule.
"""
import argparse
import copy
from pathlib import Path

import apfs_nx_mapper_platform_check as platform
import apfs_nx_mapper_check as mapper
from apfs_media_return_check import stage
from apfs_nx_mapper_check import (ACTORS, B, KC, LIVE, MAPPER_LOCK, SYSTEM,
    CACHED_SYSTEM, add_words, compressed, drive, load, memory, parent, save,
    select, stop, value)

CTOR, PUBLISHED = B+0x86587e8, B+0x86587f4
UNLOCKED, WAKE_HASH = B+0x86589c4, B+0x79d3a60
VIEW, GROUP_GLOBAL = B+0x7ad6fa0, B+0xaba20b8
HELP_STACK, HELP_SP, HELP_END = 0x9f40000, 0x9f48000, 0x9f50000


def image(k):
    return add_words(k, mapper.image(k), [(0x86587a0, 0x86587fc),
        (0x866e920, 0x866e92c), (0x8047c54, 0x8047d74)])


def instructions(k, lo, hi):
    cs = parent.Cs(parent.CS_ARCH_ARM64, parent.CS_MODE_ARM)
    rows = []
    for pc in range(B+lo, B+hi, 4):
        raw = k.word(pc)[0]
        i = next(cs.disasm(raw, pc))
        rows.append([hex(pc), raw.hex(), i.mnemonic, i.op_str])
    return rows


def summarize(rows):
    return mapper.summarize(rows)


def accesses(root, rows, actor='target'):
    return [a for r in rows for a in
        load(root/f"slice-{r['slice']:02d}"/f'{actor}.json.gz')['accesses']]


def spans(cells):
    result = []
    for a in sorted(cells):
        if result and a == result[-1][0]+len(result[-1][1]):
            result[-1][1].append(cells[a])
        else:
            result.append((a, bytearray([cells[a]])))
    return result


def apply_delta(c, before, produced):
    """Share actual persistent writes/admissions, preserving the consumer Frame."""
    delta = {a: v for a, v in produced.items()
        if before.get(a) != v and not HELP_STACK <= a < HELP_END}
    old = memory(c['blocks'])
    # The previously admitted cold sentinel is the sole independently
    # supplied field overwritten by a new declaration in this publication.
    for a, v in delta.items():
        if a in old and a in before:
            assert old[a] == before[a], ('component input mismatch', hex(a))
    for a, raw in spans(delta):
        parent.limits.omit(c, a, len(raw))
        c['blocks'].append(dict(address=a, data=raw.hex(),
            source='actual mapper lock allocation/publication and policy writes'))
    return [dict(address=hex(a), bytes=len(raw)) for a, raw in spans(delta)]


def follow(root, args, k, words):
    cases = {a: load(args.parent/root.name/f'{a}.json.gz') for a in ACTORS}
    baseline = {a: memory(c['blocks']) for a, c in cases.items()}
    first = cases['target']
    m = baseline['target']
    assert first['entry'] == B+0x8658984
    assert MAPPER_LOCK not in m and SYSTEM not in m
    zone, group = value(m, VIEW), value(m, GROUP_GLOBAL)
    cache = value(m, zone+0x40)
    count, slots = value(m, cache+4, 2), value(m, cache+8)
    assert count > 0 and value(m, zone+0x34, 2) == 16
    expected_lock = value(m, slots+8*(count-1))
    group_count = value(m, group+0x10, 4)
    helpers = copy.deepcopy(cases)
    for c in helpers.values():
        parent.ctor.add(c, HELP_STACK, HELP_END-HELP_STACK)
        c.update(entry=CTOR, sp=HELP_SP)
        assert parent.declare(c, k, MAPPER_LOCK, 8) == bytes(8)
        c['mapper_lock_component'] = dict(entry=hex(CTOR), end=hex(PUBLISHED),
            ABI='original static constructor IOLockAlloc call and fWaitLock publication; separate helper stack',
            class_metadata_constructor_reexecuted=False,
            inventory='inherited APFS 16-byte typed mutex magazine; no supplied allocation return')
    ctor_rows = stop(root, 'constructor', helpers, words, k, PUBLISHED)
    for a, c in helpers.items():
        after = memory(c['blocks'])
        assert value(after, MAPPER_LOCK) == expected_lock
        assert value(after, expected_lock, 4) == 0x22000000
        assert value(after, expected_lock+4, 4) == value(after, group+4, 4)
        assert value(after, expected_lock+8) == 0
        assert value(after, cache+4, 2) == count-1
        assert value(after, group+0x10, 4) == group_count+1
        # Resume the original post-getProperty -> false-policy caller Frame.
        cases[a]['blocks'] = c['blocks']
        assert parent.declare(cases[a], k, SYSTEM, 8) == (1).to_bytes(8, 'little')
    published_rows = stop(root, 'policy-unlocked', cases, words, k, UNLOCKED)
    policy_access = accesses(root/'policy-unlocked', published_rows)
    tid = value(memory(cases['target']['blocks']), first['architecture']['tpidr_el1']+0x4a0, 4)
    owner_writes = [a for a in policy_access if a[0] == 'w' and a[2] == expected_lock+8]
    assert [(a[1], a[3], int.from_bytes(bytes.fromhex(a[4]), 'little')) for a in owner_writes] == [
        (B+0x8658994, 8, tid), (B+0x86589b8, 4, 0)], owner_writes
    assert ['w', B+0x86589a4, SYSTEM, 8, bytes(8).hex()] in policy_access
    for c in cases.values():
        after = memory(c['blocks'])
        assert value(after, expected_lock+8) == value(after, SYSTEM) == 0
    unlocked = copy.deepcopy(cases)
    # global_waitqs is SECURITY_READ_ONLY_LATE: the compiled __DATA_CONST
    # pointer and count are startup declarations, not an observed runtime
    # queue. Keep this first read strict rather than auto-admit it as a KC
    # literal through drive()'s generic immutable-section convenience.
    pair = stage(root/'policy-wakeup', 0, cases, words, end=platform.AFTER_POLICY)
    wake_rows = [dict(slice=0, words=pair['target']['instructions'],
        stop=hex(pair['target']['stop']), strict=pair['target']['strict'])]
    for a, result in pair.items():
        parent.resume(cases[a], result)
    save(root/'policy-wakeup/checks.json', dict(rows=wake_rows,
        new_words=sum(r['words'] for r in wake_rows),
        late_readonly_globals='runtime publication required; cold declaration not admitted'))
    assert wake_rows[-1]['strict'] == [[1, B+0x8047c74, WAKE_HASH, 8]], wake_rows[-1]
    for a, c in cases.items():
        assert value(memory(c['blocks']), expected_lock+8) == 0
        assert value(memory(c['blocks']), SYSTEM) == 0
        compressed(root/f'policy-{a}.json.gz', c)

    # The retained descriptor actor has already called the original wait
    # function after observing cold=1, and stopped before acquiring this
    # absent lock. The independent false publisher's now-unlocked persistent
    # state is the explicit serialized handoff, before its pending wakeup.
    descriptors = {a: load(args.descriptor/root.name/f'cold-{a}.json.gz') for a in ACTORS}
    transferred = {}
    for a, c in descriptors.items():
        assert c['entry'] == mapper.WAIT_LOCK_READ
        transferred[a] = apply_delta(c, baseline[a], memory(unlocked[a]['blocks']))
        m = memory(c['blocks'])
        assert value(m, SYSTEM) == 0 and value(m, MAPPER_LOCK) == expected_lock
        assert value(m, expected_lock+8) == 0
        assert CACHED_SYSTEM not in m
        assert parent.declare(c, k, CACHED_SYSTEM, 8) == bytes(8)
        c['mapper_lock_handoff'] = dict(kind='independent serialized software component',
            publication='policy-unlocked', wakeup_completion=False,
            condition='archived late registry absent-key projection; boot-time equivalence unknown',
            source_actor_frame_retained=True, task_or_map_supplied=False)
    # Inside waitForSystemMapper x19 is the thread; the enclosing initializer's
    # object is saved on its caller stack. Use the already saved factory
    # result instead of relying on a callee-clobbered register.
    original = load(args.initializer/root.name/'target.json.gz')
    obj, task = original['registers'][19], original['registers'][24]
    desc_rows = drive(root/'descriptor', descriptors, words, k, original['return_sentinel'])
    assert desc_rows[-1]['strict'] == [[1, B+0x86645ec, task+0x28, 8]], desc_rows[-1]
    desc_access = accesses(root/'descriptor', desc_rows)
    lock_writes = [a for a in desc_access if a[0] == 'w' and a[2] == expected_lock+8]
    assert [(a[1], a[3], int.from_bytes(bytes.fromhex(a[4]), 'little')) for a in lock_writes] == [
        (B+0x8658a2c, 8, tid), (B+0x8658a90, 4, 0)], lock_writes
    comparisons = {}
    for a, c in descriptors.items():
        m = memory(c['blocks'])
        old = load(args.descriptor/root.name/f'{a}.json.gz')
        old_m = memory(old['blocks'])
        assert c['entry'] == old['entry'] == B+0x86645ec
        differences = [dict(register=f'x{i}', previous=hex(x), current=hex(y))
            for i, (x, y) in enumerate(zip(old['registers'], c['registers'])) if x != y]
        assert [d['register'] for d in differences] == ['x9', 'x10'], differences
        assert c['registers'][9:11] == [tid, expected_lock+8]
        assert c['sp'] == old['sp']
        assert bytes(m[obj+i] for i in range(176)) == bytes(old_m[obj+i] for i in range(176))
        assert value(m, expected_lock+8) == value(m, SYSTEM) == value(m, CACHED_SYSTEM) == 0
        assert value(m, obj+0x70) == task and task+0x28 not in m
        assert value(m, obj+0x68, 4) == 1
        comparisons[a] = dict(previous=str(args.descriptor/root.name/f'{a}.json.gz'),
            same_other_GPRs_and_SP=True, caller_saved_differences=differences,
            difference_source='original waiter leaves x9=thread ID and x10=mutex owner address',
            same_descriptor_176_bytes=True,
            same_task_map_boundary=True, lock_released=True)
        compressed(root/f'{a}.json.gz', c)
    report = dict(constructor=summarize(ctor_rows), policy_unlocked=summarize(published_rows),
        wakeup=summarize(wake_rows), descriptor=summarize(desc_rows),
        constructor_component=[hex(CTOR), hex(PUBLISHED)],
        inherited_typed_zone=hex(zone), inherited_group=hex(group), mutex=hex(expected_lock),
        mutex_bytes=bytes(memory(unlocked['target']['blocks'])[expected_lock+i] for i in range(16)).hex(),
        group_mutex_count=[group_count, group_count+1], magazine_count=[count, count-1],
        policy_owner_writes=owner_writes, descriptor_owner_writes=lock_writes,
        policy_store_pc=hex(B+0x86589a4), gSystem=0,
        pending_wakeup=dict(pc=hex(B+0x8047c74), address=hex(WAKE_HASH), bytes=8,
            role='thread_wakeup_prim event-hash waitq array pointer', publication_complete=True,
            owner_released=True, wakeup_returned=False),
        transferred_persistent_delta=transferred['target'], previous_no_mapper_comparison=comparisons,
        kernel_task=hex(task), descriptor_object=hex(obj),
        descriptor_missing=dict(pc=hex(B+0x86645ec), address=hex(task+0x28), bytes=8,
            role='actual task->map; not present in archived software task identity'),
        native_boot_policy='unknown', native_device_mapper_state='not inferred',
        global_lifetime='allocated and published; static destructor not invoked while users remain active')
    save(root/'report.json', report)
    return report


def run(args):
    args.output.mkdir(parents=True, exist_ok=True)
    k = KC(args.kernel)
    words = image(k)
    source = dict(public_source={
        'iokit/Kernel/IOMapper.cpp:65-99': 'static IOMapperLock owns fWaitLock; constructor IOLockAlloc, destructor IOLockFree',
        'iokit/Kernel/IOMapper.cpp:143-168': 'false policy locks/stores/unlocks/wakes; waiter locks/checks/unlocks',
        'iokit/Kernel/IOLocks.cpp:54-56': 'IOLockAlloc calls lck_mtx_alloc_init(IOLockGroup, NULL)',
        'iokit/Kernel/IOLocks.cpp:98-100': 'IOLockWakeup delegates thread_wakeup_prim(event, oneThread, THREAD_AWAKENED)'},
        static_constructor=instructions(k, 0x86587a0, 0x86587fc),
        lock_allocation=instructions(k, 0x85edda0, 0x85ede14),
        policy=instructions(k, 0x8658950, 0x8658a00),
        waiter=instructions(k, 0x8658a00, 0x8658ad4),
        wakeup_prefix=instructions(k, 0x8047c54, 0x8047d4c),
        wakeup_runtime_input=dict(address=hex(WAKE_HASH),
            source='osfmk/kern/waitq.c:368-390 global_waitqs and g_num_waitqs are SECURITY_READ_ONLY_LATE startup declarations',
            policy='retain first missing runtime read; do not treat the compiled __DATA_CONST startup queue as an observed initialized waitq table'),
        profile='inherited ordinary APFS software group and finite 16-byte magazine, archived key-absence policy projection',
        lifecycle_scope='execute original lock-constructor component and both original callers; global not destroyed during its active lifetime')
    save(args.output/'source.json', source)
    save(args.output/'experiment.json', dict(hypothesis=__doc__,
        expected='actual allocation and lock publication, false store under ownership, release, strict wakeup input; waiter reaches saved task-map boundary',
        failure='allocation return injection, boot policy inference, missing waitq/task map supplied, or KC/C divergence'))
    reports = {}
    for name in ('vm', '8g'):
        reports[name] = r = follow(args.output/name, args, k, words)
        print(name, 'lock', r['mutex'], 'group', r['group_mutex_count'],
            'wakeup', r['pending_wakeup'], 'descriptor', r['descriptor_missing'], flush=True)
    result = dict(status='PASS_APFS_NX_MAPPER_LOCK_BOUNDARY', reports=reports,
        scope='independent ordinary offline software initialization and archived absent-key projection',
        boot_time_policy='unknown', native_mapper_or_mapping_supplied=False,
        actual_lock_allocation_publication_acquire_store_release=True,
        policy_wakeup_completed=False, descriptor_matches_previous_no_mapper=True,
        implementation='actual KC words against existing scalar-C transcription; strict runtime dependency callbacks')
    save(args.output/'compact.json', result)
    print(result['status'], flush=True)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel', type=Path, default=select.KERNEL)
    p.add_argument('--parent', type=Path, default=LIVE/'apfs-nx-mapper-platform')
    p.add_argument('--descriptor', type=Path, default=LIVE/'apfs-nx-mapper')
    p.add_argument('--initializer', type=Path, default=LIVE/'apfs-nx-descriptor')
    p.add_argument('--output', type=Path, default=LIVE/'apfs-nx-mapper-lock')
    run(p.parse_args())
