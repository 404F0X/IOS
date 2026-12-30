"""Follow the empty sysctl tree error through both logs and real APFS frees.

Hypothesis: the retained ENOENT frame returns from the singleton initializer,
logs nx_mount's failure, frees the NXSB and closes the software device. Keep
the first missing input; all call bodies execute in the original CPU and C.
"""
import argparse
from pathlib import Path

import apfs_device_log_check as log
import apfs_nx_globals_check as globals_check
from apfs_device_buffers_check import APFS_BYTES, GROUP, IO_BYTES, ZONE_BASE
from apfs_device_caller_check import VIEW as DEVICE_ALLOC_VIEW
from apfs_nx_globals_check import (ACTORS, B, KC, LIVE, add_words, compressed,
    drive, load, memory, parent, save, select, value)

LOG = B+0xa737ec4
GLOBAL_BACK = B+0xa7f00b0
MOUNT_BACK = B+0xa7eb8fc
SECOND_BACK = B+0xa7ebf80
CLOSE = B+0xa6fab4c
CLOSED = B+0xa7eb1f0
DEVICE_FREE_VIEW = B+0x7f6b170


def image(k):
    return add_words(k, globals_check.image(k), [
        (0xa737ec4, 0xa737ef0),
        (0xa7eb1c4, 0xa7eb1f4), (0xa7eb648, 0xa7eb684),
        (0xa7eb8fc, 0xa7eb904),
        (0xa7ebf64, 0xa7ebfcc), (0xa6fab4c, 0xa6fad0c),
        (0x85ed510, 0x85ed560)])


def snapshot(c, device):
    cells = memory(c['blocks'])
    group = value(cells, GROUP)
    freed = {}
    for size, index in ((4096, 15), (16384, 19)):
        zone = ZONE_BASE+(parent.DATA_BASE+index)*0xc0
        cache = value(cells, zone+0x40)
        count = value(cells, cache+6, 2)
        slots = value(cells, cache+0x10)
        freed[str(size)] = [hex(value(cells, slots+8*j)) for j in range(count)]
    return dict(apfs_bytes=value(cells, APFS_BYTES),
                io_bytes=value(cells, IO_BYTES),
                locks=[value(cells, group+i, 4) for i in (0x10, 0x14)],
                buffers=[hex(value(cells, device+i)) for i in (0x68, 0x90)],
                freed_data=freed,
                pc=hex(c['entry']), sp=hex(c['sp']))


def device_stock(cases, device):
    """Complete only the existing single-device detached allocation stock.

    808D708 consumes the page's zone index. 80883E8..8088414 subsequently
    consumes the first-element offset and alignment multiplier; this stock
    has one existing object at its observed page offset. 8088464..8088470
    consumes the previously unused free-magazine pointer and first slot.
    """
    records = []
    for a, c in cases.items():
        cells = memory(c['blocks'])
        zone = value(cells, DEVICE_ALLOC_VIEW)
        stats = value(cells, DEVICE_ALLOC_VIEW+8)
        index, rem = divmod(zone-ZONE_BASE, 0xc0)
        assert not rem and index == parent.DEVICE_ID == 672
        size = value(cells, zone+0x34, 2)
        cache = value(cells, zone+0x40)
        assert size == 0x568 and value(cells, cache+4, 2) == 0
        assert value(cells, cache+6, 2) == value(cells, cache+0x10) == 0
        assert value(cells, value(cells, cache+8)) == 0  # consumed slot was cleared
        meta = value(cells, B+0x79d3b18)+((device >> 14) & 0xffffffff)*16
        assert all(meta+j not in cells for j in range(16))
        assert value(cells, B+0x79d3ab0) <= device < value(cells, B+0x79d3ab8)
        # Inventory.zone uses the same 16-byte page descriptor and multiplier.
        # The actual single allocation is at +0x200 within its carrier page.
        parent.dictionary.replace(c, meta, 16, index)
        assert value(cells, zone+0x30, 4) == value(cells, zone+0x36, 2) == 0
        parent.dictionary.replace(c, zone+0x30, 4, ((1 << 32)+size-1)//size)
        parent.dictionary.replace(c, zone+0x36, 2, device & 0x3fff)
        # The creator placed stats at cache+0x80, so its unused tail after
        # stats, aligned to a cache line, holds the separate free magazine.
        slots = (max(cache+0x50, stats+0x30)+0x3f) & ~0x3f
        assert all(slots+j not in cells for j in range(64))
        parent.ctor.add(c, slots, 64)
        parent.dictionary.replace(c, cache+0x10, 8, slots)
        source = dict(actor=a, zone=hex(zone), index=index, stats=hex(stats),
                      device=hex(device), page_metadata=hex(meta),
                      first_element_offset=device & 0x3fff,
                      free_slots=hex(slots), bytes=64,
                      source='existing apfs_device_caller.allocate single-device stock; Inventory.zone page and magazine ABI')
        c['device_release_stock'] = source
        records.append(source)
    return records


def run(args):
    root = args.output
    root.mkdir(parents=True, exist_ok=True)
    k = KC(args.kernel)
    words = image(k)
    if args.resume_device_free:
        cases = {a: load(root/f'device-close-{a}.json.gz') for a in ACTORS}
        report = load(root/'compact.json')
        report['stages'] = [r for r in report['stages'] if r['name'] not in
                            ('device-free', 'device-release', 'mount-return')]
        device = cases['target']['registers'][19]
        assert all(c['entry'] == B+0x85eced4 for c in cases.values())
        report['strict'] = [[1, B+0x85eced4, DEVICE_FREE_VIEW, 8]]
    else:
        cases = {a: load(args.parent/f'error-{a}.json.gz') for a in ACTORS}
        assert all(c['entry'] == LOG for c in cases.values())
        device = cases['target']['registers'][24]
        report = dict(hypothesis=__doc__, hardware_input=False,
                      initial=snapshot(cases['target'], device), stages=[])
    save(root/'experiment.json', dict(hypothesis=__doc__, hardware_input=False))

    def phase(label, end, *, stack_pcs=()):
        rows = drive(root/label, cases, words, k, end, stack_pcs=stack_pcs)
        report['stages'].append(dict(name=label, rows=rows))
        report.update(stop=hex(cases['target']['entry']), strict=rows[-1]['strict'],
                      current=snapshot(cases['target'], device))
        for a, c in cases.items():
            compressed(root/f'{label}-{a}.json.gz', c)
        report['status'] = 'PASS_APFS_NX_UNWIND_BOUNDARY' if report['strict'] else 'PASS_APFS_NX_UNWIND_PHASE'
        save(root/'compact.json', report)
        return not rows[-1]['strict']

    needs_view = args.resume_device_free
    if not args.resume_device_free:
        for c in cases.values():
            c['architecture']['cntvctss_el0'] += 24
        if not phase('global-error-log', GLOBAL_BACK):
            return
        report['global_error_message'] = log.message(cases['target']).splitlines()[-1]
        if not phase('global-return', MOUNT_BACK):
            return
        assert all(c['registers'][0] == 2 for c in cases.values())
        report['nxsb'] = hex(cases['target']['registers'][19])
        if not phase('mount-error', LOG, stack_pcs=(B+0xa7ebf68, B+0xa7ebf70)):
            return
        for c in cases.values():
            c['architecture']['cntvctss_el0'] += 24
        if not phase('mount-error-log', SECOND_BACK):
            return
        report['mount_error_message'] = log.message(cases['target']).splitlines()[-1]
        if not phase('nxsb-release', CLOSE):
            return
        assert all(c['registers'][0] == device for c in cases.values())
        needs_view = not phase('device-close', CLOSED)
    if needs_view:
        if report['strict'] != [[1, B+0x85eced4, DEVICE_FREE_VIEW, 8]]:
            return
        for c in cases.values():
            state = snapshot(c, device)
            assert state['freed_data']['16384'] == report['initial']['buffers']
            assert len(state['freed_data']['4096']) == 1
            if 'nxsb' in report:
                assert state['freed_data']['4096'] == [report['nxsb']]
            assert state['io_bytes'] == report['initial']['io_bytes']-0x9000 == 0
            assert state['apfs_bytes'] == report['initial']['apfs_bytes']-0x9000
            assert state['locks'] == [report['initial']['locks'][0]-2,
                                      report['initial']['locks'][1]-1]
        report['released_data_bytes'] = 0x9000
        views = []
        for a, c in cases.items():
            cells = memory(c['blocks'])
            assert c['registers'][:2] == [DEVICE_FREE_VIEW, device]
            zone = value(cells, DEVICE_ALLOC_VIEW)
            stats = value(cells, DEVICE_ALLOC_VIEW+8)
            assert value(cells, zone+0x34, 2) == 0x568
            # Both compiler views describe the same device type. Preserve the
            # real allocation's detached zone and accounting, including its
            # missing free-magazine inputs; do not allocate a new free zone.
            parent.dictionary.replace(c, DEVICE_FREE_VIEW, 16, zone | (stats << 64))
            declaration = parent.declare(c, k, DEVICE_FREE_VIEW+0x28, 8)
            assert int.from_bytes(declaration[4:], 'little') & 0xfffff8 == 0x568
            c['device_free_view_source'] = (
                'same software device zone and stats published by '
                'apfs_device_caller_check.allocate at view 0x7f6b0b0')
            views.append(dict(actor=a, zone=hex(zone), stats=hex(stats),
                              source=c['device_free_view_source']))
        report['device_free_view'] = views
        if not phase('device-free', CLOSED):
            missing = report['strict']
            if len(missing) != 1 or missing[0][:2] != [1, B+0x808d708]:
                return
            report['device_release_stock'] = device_stock(cases, device)
            if not phase('device-release', CLOSED):
                return
    for c in cases.values():
        cells = memory(c['blocks'])
        zone = value(cells, DEVICE_ALLOC_VIEW)
        cache = value(cells, zone+0x40)
        assert value(cells, cache+6, 2) == 1
        assert value(cells, value(cells, cache+0x10)) == device
        assert not any(cells[device+j] for j in range(0x568))
        assert value(cells, APFS_BYTES) == report['initial']['apfs_bytes']-0x9000-0x568
        assert c['entry'] == CLOSED
    report['device_released'] = True
    caller = value(memory(cases['target']['blocks']), cases['target']['sp']+0x208)
    report['mount_caller'] = hex(caller)
    if not phase('mount-return', caller):
        return
    assert all(c['registers'][0] == 2 for c in cases.values())
    report['errno'] = 2
    report['status'] = 'PASS_APFS_NX_UNWIND'
    save(root/'compact.json', report)
    print(report['status'], report['stop'], report['current'], flush=True)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel', type=Path, default=select.KERNEL)
    p.add_argument('--parent', type=Path, default=LIVE/'apfs-nx-globals')
    p.add_argument('--output', type=Path, default=LIVE/'apfs-nx-unwind')
    p.add_argument('--resume-device-free', action='store_true',
                   help='Resume only the retained missing free-view checkpoint')
    run(p.parse_args())
