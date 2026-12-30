"""Compare the hand-written normal constructor tail with saved VM/8G execution.

Only clock seconds and the actual 192-byte allocation return cross service
boundaries. Constructor bytes, labels, locks and counts are computed in C.
The full constructor composition also runs from each saved A7CB8F0 frame.
No original instruction execution or hardware access is required.
"""
import argparse
import ctypes as C
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

import context_free_check as free
from apfs_name_select_check import B, Bus, U, load, memory, save, value
from apfs_xfield_append_check import Result
from apfs_hash_setup_check import LIVE

HERE = Path(__file__).resolve().parent
ENTRY, RETURN = B+0xa7cbd9c, B+0xa7f7d58
COUNTERS = (B+0xae14de0, B+0xaba38a8)
VOLUME_SIZE = 0x22e8


class Inputs(C.Structure):
    _fields_ = [('clock_seconds', C.c_int64), ('allocation_return', U)]


def build(folder):
    so = Path(folder)/'volume-finish.so'
    units = ('apfs_volume_finish', 'apfs_volume_start', 'apfs_volume_construct',
             'apfs_volume_locks', 'apfs_fsnode_initialize', '../typed_heap/iomalloc_allocator')
    subprocess.run(['gcc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
                    '-shared', '-fPIC', *[str(HERE/(n+'.c')) for n in units],
                    '-o', str(so)], check=True)
    lib = C.CDLL(str(so))
    for name in ('apfs_volume_finish_reference', 'apfs_volume_complete_reference'):
        fn = getattr(lib, name)
        fn.argtypes = [C.POINTER(Bus), C.POINTER(U), C.POINTER(U),
                       C.POINTER(free.CPUProfile), C.POINTER(Inputs), C.POINTER(Result)]
        fn.restype = C.c_int
    return lib


def execute(lib, c, service, complete=False, tpidr_sites=()):
    x, sp = (U*31)(*c['registers']), U(c['sp'])
    fn = lib.apfs_volume_complete_reference if complete else lib.apfs_volume_finish_reference

    def component(bus, cpu):
        r = Result()
        status = fn(C.byref(bus), x, C.byref(sp), C.byref(cpu), C.byref(service), C.byref(r))
        assert status == r.status
        return r

    g = free.zva_reference(lib, c, component=component, tpidr_sites=tpidr_sites)
    assert not g['strict'] and not g['errors'] and not g['calls'], g
    r = g['result']
    assert r['status'] == 0 and r['returned'] == 1 and r['stop'] == RETURN, r
    g['frame'] = dict(x=list(x), sp=sp.value)
    return g


def service_inputs(c, end):
    m, e = memory(c['blocks']), memory(end['blocks'])
    v = c['registers'][19]
    cpu = value(m, c['architecture']['tpidr_el1']+0x1a0)
    ticks = (c['architecture']['cntvctss_el0']+value(m, cpu+0x50)) & ((1 << 64)-1)
    seconds = ticks//value(m, B+0xab28000, 4)
    assert seconds < 1 << 63
    # A service return, deliberately not a copied clock/volume-object output.
    allocation = value(e, v+0x2180+0x20)
    assert allocation
    return Inputs(seconds, allocation)


def compare(c, target, g, service, *, complete):
    before, expected, actual = [memory(z['blocks']) for z in (c, target, g)]
    v = c['registers'][0] if complete else c['registers'][19]
    mismatch = [hex(a-v) for a in range(v, v+VOLUME_SIZE)
                if actual[a] != expected[a]]
    assert not mismatch, ('volume mismatch', mismatch[:24])
    groups = sorted({value(before, B+off) for off in (0xae14ce8, 0xae14cf0)})
    for group in groups:
        assert bytes(actual[group+i] for i in range(32)) == bytes(expected[group+i] for i in range(32))
    increments = [value(actual, a)-value(before, a) for a in COUNTERS]
    assert increments == ([2896, 2896] if complete else [192, 192]), increments
    assert all(value(actual, a) == value(expected, a) for a in COUNTERS)
    # Compare complete associated APSB and the unchanged container/device links.
    header = value(actual, v+0xc0)
    assert bytes(actual[header+i] for i in range(4096)) == bytes(expected[header+i] for i in range(4096))
    assert g['frame']['x'][0] == target['registers'][0] == 0
    assert g['frame']['x'][19:] == target['registers'][19:]
    assert g['frame']['sp'] == target['sp']
    label = bytes(actual[v+0x21f0+i] for i in range(32)).split(b'\0')[0]
    assert label == b'disk0s1s1'
    assert value(actual, v+0x2190) == service.clock_seconds//3600*3600
    assert [value(actual, v+off, 4) for off in (0x2198, 0x219c)] == [3600, 24]
    assert value(actual, v+0x21a0) == service.allocation_return
    assert value(actual, v+0x21a8) == 0
    mutex_group = value(before, B+0xae14ce8)
    rw_group = value(before, B+0xae14cf0)
    lock_delta = [value(actual, mutex_group+16, 4)-value(before, mutex_group+16, 4),
                  value(actual, rw_group+20, 4)-value(before, rw_group+20, 4)]
    assert lock_delta == ([24, 14] if complete else [2, 1]), lock_delta
    return dict(volume=hex(v), volume_bytes=VOLUME_SIZE, APSB_bytes=4096,
                volume_mismatches=0, lock_group_bytes=32*len(groups),
                allocation_bytes_delta=increments, mutex_rw_count_delta=lock_delta,
                label=label.decode(), clock_seconds=service.clock_seconds,
                allocation_return=hex(service.allocation_return),
                return_value=0, stop=hex(RETURN), sp=hex(g['frame']['sp']),
                callee_saved_registers_equal=True, C_reads=g['result']['reads'],
                C_writes=g['result']['writes'])


def run(args):
    args.output.mkdir(parents=True, exist_ok=True)
    reports = {}
    with TemporaryDirectory(prefix='apfs-volume-finish-') as folder:
        lib = build(folder)
        for name in ('vm', '8g'):
            start_path = args.parent/name/'target.json.gz'
            end_path = args.returned/name/'return-target.json.gz'
            c, target = load(start_path), load(end_path)
            assert c['entry'] == ENTRY and target['entry'] == RETURN
            service = service_inputs(c, target)
            g = execute(lib, c, service)
            tail = compare(c, target, g, service, complete=False)
            full_path = args.parent/name/'start/slice-00/target-input.json.gz'
            receipt_path = args.parent/name/'start/slice-00/target.json.gz'
            full, receipt = load(full_path), load(receipt_path)
            assert full['entry'] == B+0xa7cb8f0
            # Only authorize TPIDR reads already present in the saved prefix.
            sites = {(e['pc'], e['operand']) for e in receipt['architecture_events'] if e['kind'] == 8}
            composed = execute(lib, full, service, complete=True, tpidr_sites=sites)
            whole = compare(full, target, composed, service, complete=True)
            reports[name] = dict(tail=tail, composed=whole,
                                 input=str(start_path), expected=str(end_path),
                                 constructor_input=str(full_path))
            print(name, tail['label'], tail['allocation_bytes_delta'], whole['allocation_bytes_delta'], flush=True)
    result = dict(status='PASS_APFS_VOLUME_FINISH', reports=reports,
                  entry=hex(ENTRY), stop=hex(RETURN), hardware_input=False,
                  original_words_reexecuted=0,
                  service_inputs=['848E0D4 software clock seconds from saved architectural inputs',
                                  '85ED4C4 actual nonnull 192-byte return pointer from saved return'],
                  modeled=['entire 0x22e8-byte volume', 'APSB', 'lock groups and counts',
                           'both allocation accounting counters', 'snprintf %ss%d result',
                           'caller SP, X0 and X19..X30', 'composition with apfs_volume_start_reference'],
                  boundaries=['192-byte heap metadata/zeroing and allocation service implementation',
                              'clock implementation', 'snapshot/suffixed names', 'allocation failure cleanup',
                              'lock-group slow reference', 'PAC authentication and concurrent interleavings',
                              'volatile scratch registers and private nested stack'],
                  comparison='saved target RAM and function outputs; access ordering is not asserted')
    save(args.output/'compact.json', result)
    print(result['status'], flush=True)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--parent', type=Path, default=LIVE/'apfs-nx-construct')
    p.add_argument('--returned', type=Path, default=LIVE/'apfs-nx-construct-return')
    p.add_argument('--output', type=Path, default=LIVE/'apfs-volume-finish')
    run(p.parse_args())
