"""Finish the actual false-policy tail using the established empty-waitq ABI.

The old waitq_bootstrap experiment stops before allocation/publication. Reuse
the existing vnode_wakeup_input software empty-queue profile instead: only
absent table pointer/count, the event's 24-byte queue and absent IRQ-mask input
are supplied. Retain the original mapper policy return Frame and all thread,
CPU, lock and accounting state. Execute the actual wakeup instructions to the
original publisher caller's return boundary, keeping any new dependency strict.
"""
import argparse
from pathlib import Path

import apfs_nx_mapper_lock_check as prior
import vnode_wakeup_input as wake
from apfs_nx_mapper_lock_check import (ACTORS, B, KC, LIVE, MAPPER_LOCK,
    SYSTEM, WAKE_HASH, add_words, compressed, load, memory, parent, save,
    select, stage, value)

ENTRY, END = B+0x8047c74, B+0x866e92c


def run_one(root, args, k, words):
    cases = {a: load(args.parent/root.name/f'policy-{a}.json.gz') for a in ACTORS}
    before = {a: memory(c['blocks']) for a, c in cases.items()}
    inputs = {}
    original_sp = cases['target']['sp']
    thread = cases['target']['architecture']['tpidr_el1']
    lock = value(before['target'], MAPPER_LOCK)
    for a, c in cases.items():
        assert c['entry'] == ENTRY and c['registers'][30] == END
        assert value(before[a], SYSTEM) == value(before[a], lock+8) == 0
        assert WAKE_HASH not in before[a] and WAKE_HASH+8 not in before[a]
        arch = dict(c['architecture'])
        wake.inventory(c, event=SYSTEM, return_pc=END)
        declaration = c['vnode_wakeup_input']
        queue = int(declaration['queue'], 16)
        m = memory(c['blocks'])
        assert value(m, WAKE_HASH) == wake.TABLE and value(m, WAKE_HASH+8, 4) == 64
        assert bytes(m[queue+i] for i in range(24)) == (
            (1).to_bytes(4, 'little')+(0x100).to_bytes(4, 'little')+bytes(16))
        assert all(m[address] == byte for address, byte in before[a].items())
        inputs[a] = dict(**declaration,
            admitted_bytes=sum(r['size'] for r in declaration['appended_ranges']),
            newly_supplied_architecture={name: v for name, v in c['architecture'].items()
                if name not in arch}, preexisting_memory_preserved=True)
        c['mapper_wakeup_input'] = dict(source='vnode_wakeup_input.inventory',
            scope='explicit serialized software empty global waitq; native scheduler table unknown',
            event=hex(SYSTEM), caller_return=hex(END), completed_result_supplied=False)
    pair = stage(root/'wakeup', 0, cases, words, end=END)
    r = pair['target']
    report = dict(instructions=r['instructions'], stop=hex(r['stop']), strict=r['strict'],
        inputs=inputs['target'], mutex=hex(lock), actual_return_boundary=hex(END),
        original_entry=hex(ENTRY), original_sp=hex(original_sp),
        native_waitq_table='unknown; explicit existing software empty-queue profile selected')
    if r['strict']:
        kind, pc, address, width = r['strict'][0]
        report.update(completed=False,
            missing=dict(kind=kind, pc=hex(pc), address=hex(address), bytes=width))
    else:
        assert r['stop'] == END
        queue = int(inputs['target']['queue'], 16)
        comparisons = {}
        for a, result in pair.items():
            m = memory(result['blocks'])
            assert result['frame']['sp'] == original_sp+0x30
            assert result['frame']['x'][0] == 48  # mach/kern_return.h:306 KERN_NOT_WAITING
            assert value(m, SYSTEM) == value(m, lock+8) == 0
            assert bytes(m[lock+i] for i in range(16)) == bytes(before[a][lock+i] for i in range(16))
            assert value(m, queue, 4) == 1 and value(m, queue+6, 2) == 0x0101
            assert value(m, queue+8, 16) == 0
            assert value(m, thread+0x1a8, 4) == value(before[a], thread+0x1a8, 4)
            assert not any(address == MAPPER_LOCK or SYSTEM <= address < SYSTEM+8
                for op, _, address, _, _ in result['accesses'] if op == 'w')
            comparisons[a] = dict(caller_sp_restored=True,
                gSystem_zero=True, mapper_mutex_16_bytes_preserved=True,
                preemption_depth_before=value(before[a], thread+0x1a8, 4),
                preemption_depth_after=value(m, thread+0x1a8, 4),
                actual_tail_result=result['frame']['x'][0],
                queue_tickets=value(m, queue+6, 2), queue_remains_empty=True)
        save(root/'memory-order.json', dict(target=r['accesses'], C=pair['C']['accesses'],
            queue_accesses=[a for a in r['accesses'] if queue <= a[2] < queue+24]))
        report.update(completed=True, actual_tail_result=r['frame']['x'][0],
            result_name='KERN_NOT_WAITING from the actual empty waitq path; setMapperRequired itself is void',
            final_sp=hex(r['frame']['sp']), comparisons=comparisons,
            queue_accesses=[a for a in r['accesses'] if queue <= a[2] < queue+24])
    for a, result in pair.items():
        parent.resume(cases[a], result)
        compressed(root/f'{a}.json.gz', cases[a])
    save(root/'report.json', report)
    return report


def run(args):
    args.output.mkdir(parents=True, exist_ok=True)
    k = KC(args.kernel)
    words = add_words(k, prior.image(k), wake.SPANS)
    old = load(LIVE/'apfs-vnode-recycle/empty-waitq/checks.json')
    assert not old['strict'] and old['stop'] == hex(B+0xa708e00)
    source = dict(existing_software_input='research/vm_upl_lifetime/vnode_wakeup_input.py:37-77',
        existing_successful_consumer=dict(file=str(LIVE/'apfs-vnode-recycle/empty-waitq/checks.json'),
            words=old['words'], strict=old['strict'], stop=old['stop'], reexecuted=False),
        original_bootstrap=dict(file='research/apfs_pageout/waitq_check.py:73-84',
            state='allocation pending at vm_page_wait; 8731444 pointer publication and 873146c queue initialization pending',
            vm_page_successor='research/apfs_pageout/vm_page_check.py:109 retains pending waitq allocation/publication'),
        selected_input='existing explicit 64-entry software table profile, supplying only this event slot; no boot initializer completion inferred',
        public_source={
            'osfmk/kern/waitq.c:368-390': 'late-read-only global table/count and event hash',
            'osfmk/kern/waitq.c:1516-1555': 'all_locked selects zero threads, unlocks and returns KERN_NOT_WAITING',
            'osfmk/mach/kern_return.h:306': 'KERN_NOT_WAITING is 48',
            'osfmk/kern/waitq.c:2379-2397': 'wakeup64_all validates and acquires queue then invokes all_locked',
            'osfmk/kern/sched_prim.c:1753-1768': 'thread_wakeup_prim maps event to global queue and wakes all'},
        original_publisher_return=hex(END), event=hex(SYSTEM), added_code_spans=wake.SPANS,
        architecture='existing CPU/thread retained; existing profile declares absent DAIF=0x80 IRQ-masked',
        completed_call_results_supplied=False)
    save(args.output/'source.json', source)
    save(args.output/'experiment.json', dict(hypothesis=__doc__,
        expected='actual empty-queue wakeup returns through original false-policy tail to 866e92c',
        failure='KC/C difference, prefilled call return, reset existing state, or hidden missing dependency'))
    reports = {name: run_one(args.output/name, args, k, words) for name in ('vm', '8g')}
    complete = all(r['completed'] for r in reports.values())
    result = dict(status='PASS_APFS_NX_MAPPER_WAKEUP' if complete else 'PASS_APFS_NX_MAPPER_WAKEUP_BOUNDARY',
        reports=reports, selected_profile='explicit software empty global event queue',
        publisher_returned=complete, native_boot_policy='unknown', native_waitq_table='not captured',
        implementation='actual KC and existing scalar-C transcription with strict callbacks; no call-result injection',
        scope='this publisher return boundary only')
    save(args.output/'compact.json', result)
    for name, r in reports.items():
        print(name, 'words', r['instructions'], 'stop', r['stop'],
            'tail-result', r.get('actual_tail_result'), 'strict', r['strict'], flush=True)
    print(result['status'], flush=True)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel', type=Path, default=select.KERNEL)
    p.add_argument('--parent', type=Path, default=LIVE/'apfs-nx-mapper-lock')
    p.add_argument('--output', type=Path, default=LIVE/'apfs-nx-mapper-wakeup')
    run(p.parse_args())
