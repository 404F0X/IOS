"""Read the two retained constructor publications; report only counts/booleans.

No guest instructions or constructor are rerun. The receiver is also usable
directly against a current vm_monitor_published_read/publication.address pair.
"""
from contextlib import closing
import ctypes as C
import gzip
import json
from pathlib import Path
import struct
import subprocess
import tempfile

from sptm_loader_backing import LoaderBacking

HERE = Path(__file__).resolve().parent
Q = HERE.parents[3]
ROOT = Q / 'sptm-boot-entry-targets/new-source-abi/positive/handoff/constructor'
OUT = Q / 'sptm-boot-region-transition-live/monitor-boot-origin/compact.json'
U = C.c_uint64
MonitorRead = C.CFUNCTYPE(C.c_int, C.c_void_p, U, C.c_void_p, C.c_size_t)
REGIONS, DEBUG, HEADER, COPY, ARGS_TREE, TREE, CAPACITY, MAPPING, MATCH = (
    1 << i for i in range(9))
COMPLETE = (1 << 9) - 1


class Origin(C.Structure):
    _fields_ = [(name, U) for name in (
        'known', 'first_gap', 'missing', 'width', 'reads', 'bytes', 'region_count',
        'debug_header', 'sptm_header', 'copy_va', 'copy_pa', 'args_tree_va',
        'tree_va', 'tree_capacity', 'tree_pa')] + [('status', C.c_int)]


def bind(lib):
    fn = lib.vm_monitor_boot_origin
    fn.argtypes = [MonitorRead, C.c_void_p, U, U, U, C.POINTER(Origin)]
    fn.restype = C.c_int
    return fn


def load(path):
    with gzip.open(path, 'rt') as stream:
        return json.load(stream)


class Snapshot:
    def __init__(self, memory, case, saved):
        self.memory = memory
        base = case['barrier_image_base']
        # The constructor publishes this ordinary SPTMArgs object. Both
        # anchors are ordinary physical reads in this actor's own journal.
        self.args = base + 0xa5018
        def anchor(offset):
            values = {row['PA'] for row in saved['translated_accesses']
                      if row['mode'] == 'r' and row['VA'] == base + offset}
            assert len(values) == 1
            return values.pop()
        self.count_pa, self.rows_pa = anchor(0xa5a58), anchor(0xa5a60)
        for row in saved['overlays']:
            memory.write(row['address'], bytes.fromhex(row['data']))
        count, = struct.unpack('<I', memory.read(self.count_pa, 4))
        self.rows = [struct.unpack('<QQI', memory.read(self.rows_pa + 24*i, 20))
                     for i in range(count)]
        debug, = struct.unpack('<Q', self.virtual(self.args + 0x60, 8))
        envelope = self.virtual(debug, 48)
        self.header, = struct.unpack_from('<Q', envelope, 16)
        # The test withholds every physical byte covered by named TXM-ro.
        # The receiver itself never reads this descriptor inventory.
        self.txm = None
        image_count, = struct.unpack('<I', self.virtual(base + 0xa5410, 4))
        for i in range(image_count):
            row = self.virtual(base + 0xa5418 + 40*i, 40)
            name, = struct.unpack_from('<Q', row)
            if self.virtual(name, 40).split(b'\0', 1)[0] == b'TXM-ro':
                pa, va, pages = struct.unpack_from('<QQI', row, 16)
                assert self.locate(va, pages*0x4000) == pa and self.txm is None
                self.txm = pa, pages*0x4000
        assert self.txm is not None

    def locate(self, address, width):
        values = [pa + address - va for pa, va, pages in self.rows
                  if va and va <= address and address + width <= va + pages*0x4000]
        assert len(values) == 1
        return values[0]

    def virtual(self, address, width):
        return self.memory.read(self.locate(address, width), width)


def receive(fn, source, *, hole=None, replace=None):
    reads = []
    failures = []
    @MonitorRead
    def physical(_, address, out, width):
        reads.append((address, width))
        try:
            if hole and address < hole[0] + hole[1] and hole[0] < address + width:
                failures.append((address, width))
                return 0
            data = source.memory.read(address, width)
            if replace and address == replace[0] and width == len(replace[1]):
                data = replace[1]
            if len(data) != width:
                return 0
            C.memmove(out, data, width)
            return 1
        except Exception:
            failures.append((address, width))
            return 0
    result = Origin()
    rc = fn(physical, None, source.count_pa, source.rows_pa, source.args, C.byref(result))
    assert rc == result.status
    assert result.reads == len(reads)
    return result, reads, failures


def check(fn, actor):
    case = load(ROOT/'input.json.gz')
    saved = load(ROOT/('target.json.gz' if actor == 'target' else 'C-v1/C.json.gz'))
    with closing(LoaderBacking(case['plan'])) as memory:
        source = Snapshot(memory, case, saved)
        positive, reads, failures = receive(fn, source)
        assert not failures and positive.status == 0 and positive.first_gap == 0
        assert positive.known == COMPLETE
        assert positive.sptm_header == source.header
        assert positive.copy_va == source.header - 0x4000 + 0x58258
        assert positive.copy_pa == source.locate(positive.copy_va, 1160)
        assert positive.tree_va == positive.args_tree_va
        assert positive.tree_pa == source.locate(positive.tree_va, positive.tree_capacity)
        assert positive.tree_capacity > 0
        assert not any(a < source.txm[0]+source.txm[1] and source.txm[0] < a+n
                       for a, n in reads)

        absent, absent_reads, absent_failures = receive(fn, source, hole=source.txm)
        assert bytes(absent) == bytes(positive) and reads == absent_reads and not absent_failures

        length_pa = source.locate(positive.copy_va+104, 4)
        no_length, _, length_failures = receive(fn, source, hole=(length_pa, 4))
        assert no_length.status == 1 and no_length.first_gap == 8
        assert (no_length.missing, no_length.width) == (length_pa, 4)
        assert length_failures == [(length_pa, 4)]
        assert no_length.known == COMPLETE & ~(CAPACITY | MAPPING)
        assert no_length.tree_va == positive.tree_va and no_length.tree_capacity == 0

        tree_pa = source.locate(positive.copy_va+96, 8)
        no_tree, _, tree_failures = receive(fn, source, hole=(tree_pa, 8))
        assert no_tree.status == 1 and no_tree.first_gap == 7
        assert (no_tree.missing, no_tree.width) == (tree_pa, 8)
        assert tree_failures == [(tree_pa, 8)]
        assert no_tree.known == COMPLETE & ~(TREE | MAPPING | MATCH)
        assert no_tree.tree_capacity == positive.tree_capacity

        args_pa = source.locate(source.args+8, 8)
        mismatched, _, _ = receive(fn, source, replace=(args_pa, struct.pack('<Q', positive.tree_va+4)))
        assert mismatched.status == 2 and mismatched.first_gap == 9
        assert (mismatched.missing, mismatched.width) == (source.args+8, 8)
        assert mismatched.known == COMPLETE & ~MATCH

        return dict(cases=5, regions=positive.region_count, physical_reads=positive.reads,
                    physical_bytes=positive.bytes, private_copy_extent_bytes=1160,
                    private_copy_read_bytes=12, debug_read_bytes=48,
                    all_subitems_known=True, args_copy_pointer_matches=True,
                    tree_capacity_mapped=True, no_txm_image_reads=True,
                    missing_txm_result_equal=True, missing_length_exact_gap=True,
                    missing_length_preserves_header_and_tree=True,
                    missing_pointer_preserves_capacity=True, pointer_mismatch_reported=True)


def main():
    with tempfile.TemporaryDirectory(prefix='monitor-boot-origin-') as tmp:
        library = Path(tmp)/'origin.so'
        subprocess.run(['gcc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
                        '-shared', '-fPIC', str(HERE/'monitor_boot_origin.c'),
                        str(HERE/'monitor_regions.c'), '-o', str(library)],
                       check=True, capture_output=True, text=True)
        fn = bind(C.CDLL(str(library)))
        actors = {actor: check(fn, actor) for actor in ('target', 'C')}
    assert actors['target'] == actors['C']
    report = dict(passed=True, actors=actors, actors_equal=True, cases=10,
                  historical_guest_instructions_executed=0, source_memory_writes=0)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps(dict(passed=True, actors=2, cases=10)))


if __name__ == '__main__':
    main()
