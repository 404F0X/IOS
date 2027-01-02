"""Check the hand C range/page/metadata arithmetic against saved executions.

Only the existing single virtual kernel-task range is checked. No target words
are reexecuted and no allocation output is supplied to the C implementation.
"""
import argparse
import ctypes as C
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from apfs_name_select_check import B, load, memory, save, value
from apfs_hash_setup_check import LIVE

HERE = Path(__file__).resolve().parent
QUERY, SPAN, RESERVE = (B + n for n in (0x80e2a64, 0x8664690, 0x866399c))
OBJECT_SIZE = 176
U = C.c_uint64


class Inputs(C.Structure):
    _fields_ = [(n, U) for n in ('descriptor', 'map', 'task', 'kernel_task',
        'address', 'length', 'mapper', 'max_mem', 'map_page_shift', 'range_count',
        'range_index', 'initial_length', 'initial_pages', 'memory_type')]


class Outputs(C.Structure):
    _fields_ = [(n, U) for n in ('covered_start', 'covered_end', 'covered_bytes',
        'length', 'pages', 'metadata_bytes', 'max_pages', 'query_return',
        'pending_pc', 'call_descriptor', 'call_size', 'call_mapper')]


def read(m, a, n):
    return bytes(m[a + j] for j in range(n))


def check(fn, folder, actor):
    paths = {n: folder / f'{n}-{actor}.json.gz' for n in ('query', 'span', 'reserve')}
    query, span, reserve = [load(paths[n]) for n in ('query', 'span', 'reserve')]
    assert [c['entry'] for c in (query, span, reserve)] == [QUERY, SPAN, RESERVE]
    before, middle, expected = [memory(c['blocks']) for c in (query, span, reserve)]
    x, sp = query['registers'], query['sp']
    obj = x[19]
    task = value(before, obj + 0x70)
    inputs = Inputs(descriptor=obj, map=x[0], task=task,
        kernel_task=value(before, B + 0x7ad2790), address=x[1], length=x[2],
        mapper=value(before, sp + 0x18), max_mem=value(before, B + 0xaba2ac0),
        map_page_shift=value(before, x[0] + 0x34, 2),
        range_count=value(before, obj + 0x68, 4), range_index=x[22],
        initial_length=x[20], initial_pages=x[28], memory_type=x[26])
    assert x[3] == sp + 56 and x[30] == SPAN
    assert inputs.address == value(before, obj + 0x78)
    assert inputs.length == value(before, obj + 0x80) == 4096
    raw = read(before, obj, OBJECT_SIZE)
    object_bytes = (C.c_uint8 * OBJECT_SIZE).from_buffer_copy(raw)
    out = Outputs()
    assert fn(C.byref(inputs), object_bytes, C.byref(out)) == 0

    assert span['registers'][0] == out.query_return == 0
    assert value(middle, sp + 56) == out.covered_bytes == 16384
    assert read(middle, obj, OBJECT_SIZE) == raw
    assert bytes(object_bytes) == read(expected, obj, OBJECT_SIZE)
    assert reserve['registers'][:3] == [out.call_descriptor, out.call_size, out.call_mapper]
    assert reserve['registers'][30] == B + 0x8664760 and reserve['sp'] == sp
    assert out.pending_pc == RESERVE
    assert value(expected, obj + 0x50) == out.length == 4096
    assert value(expected, obj + 0x98, 4) == out.pages == 1
    assert out.metadata_bytes == 136
    changed = [j for j in range(OBJECT_SIZE) if object_bytes[j] != raw[j]]
    assert changed == [0x51, 0x98]
    assert all(read(m, inputs.address, 4096) == read(before, inputs.address, 4096)
        for m in (middle, expected))
    return dict(input=str(paths['query']), span=str(paths['span']),
        expected=str(paths['reserve']), descriptor=hex(obj), task=hex(task),
        map=hex(inputs.map), page_shift=inputs.map_page_shift,
        address=hex(inputs.address), requested_bytes=inputs.length,
        coverage=[hex(out.covered_start), hex(out.covered_end)],
        covered_bytes=out.covered_bytes, pages=out.pages,
        max_mem=inputs.max_mem, page_limit=out.max_pages,
        metadata_bytes=out.metadata_bytes, metadata_formula='48 + pages*8 + (range_count*2)*40',
        pending_call=[hex(out.call_descriptor), out.call_size, hex(out.call_mapper)],
        descriptor_bytes_compared=OBJECT_SIZE, changed_byte_offsets=list(map(hex, changed)),
        source_fields={'0x50': '_length', '0x98': '_pages'},
        query_object_unchanged=True, payload_bytes_unchanged=4096, stop=hex(RESERVE))


def run(args):
    reports = {}
    with TemporaryDirectory(prefix='apfs-map-range-reference-') as tmp:
        library = Path(tmp) / 'reference.so'
        subprocess.run(['gcc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
            '-shared', '-fPIC', str(HERE / 'apfs_nx_map_range_reference.c'),
            '-o', str(library)], check=True)
        fn = C.CDLL(str(library)).apfs_nx_map_range_reference
        fn.argtypes = [C.POINTER(Inputs), C.POINTER(C.c_uint8), C.POINTER(Outputs)]
        fn.restype = C.c_int
        for sample in ('vm', '8g'):
            reports[sample] = {actor: check(fn, args.parent / sample, actor)
                for actor in ('target', 'C')}
            r = reports[sample]['target']
            print(sample, r['covered_bytes'], r['pages'], r['metadata_bytes'], flush=True)
    result = dict(status='PASS_APFS_NX_MAP_RANGE_REFERENCE', reports=reports,
        kind='hand-written portable C; existing single normal virtual range only',
        entry=hex(QUERY), stop=hex(RESERVE), original_words_reexecuted=0,
        public_sources=['iokit/Kernel/IOMemoryDescriptor.cpp:136-174,205-207,2255-2322',
            'osfmk/vm/vm_map.c:18929-18966,22092-22124'],
        target_evidence=['80E2AA4 map+0x34 page shift; 80E2AF0..80E2B34 rounded coverage and kernel-page return',
            '86646E8/86646EC descriptor length/pages stores',
            '8664744..866475C: 0x50*count + (pages<<3) + 0x30; pending initMemoryEntries'],
        inherited_inputs=['saved conditional kernel_map publication and map+0x34=14',
            'saved task identity and its final-map store component',
            'existing descriptor/range bytes, software max_mem and null mapper'],
        boundaries=['zero-length, wraparound and kernel error branches',
            'different map/kernel page sizes and copy-map conversion',
            'UIO, physical, null-task and multiple ranges',
            'metadata allocation and initialization, mapper services and descriptor completion'],
        comparison='whole 176-byte descriptor, query scalar output and pending metadata call arguments')
    args.output.mkdir(parents=True, exist_ok=True)
    save(args.output / 'compact.json', result)
    print(result['status'], flush=True)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--parent', type=Path, default=LIVE / 'apfs-nx-map-range')
    p.add_argument('--output', type=Path, default=LIVE / 'apfs-nx-map-range-reference')
    run(p.parse_args())
