"""Continue the produced firmware heap through delete/coalescing/reallocation."""
from __future__ import annotations
import argparse
import ctypes as C
import gzip
import os
import subprocess
import types
from pathlib import Path
import method_heap as heap

pool, client, thread = heap.pool, heap.client, heap.thread
WINDOWS = ((0x93974, 0x93BEC),)
STACK, SP, RETURN = 0x7D020000, 0x7D02FF00, 0x7D030000


def trace_evidence(directory):
    traces = {p.name: [int(pc, 16) for pc in gzip.open(p, 'rt').read().split()]
              for p in directory.glob('*-pcs.gz')}
    both = traces['delete-32B-and-coalesce-both-neighbors-pcs.gz']
    assert both.count(0x9A1C4) == both.count(0x9A1EC) == 1
    assert all(0x93BD4 not in pcs for pcs in traces.values())
    return dict(next_neighbor_unlink=1, previous_neighbor_unlink=1,
                runtime_free_fallback_taken=False)


class Lifetime:
    stage = thread.Thread.stage

    def __init__(self, args):
        self.args, self.out, self.rows = args, args.output, []
        self.saved, self.bus, self.arch, self.pending, _ = heap.restore_checkpoint(
            args.payload, args.artifact_root, args.parent)
        self.abi = pool.load_abi(args.artifact_root)
        # Reuse the pure builder with a local set of source windows.
        build = types.FunctionType(heap.build.__code__,
            dict(heap.build.__globals__, EXTRA=heap.EXTRA + WINDOWS))
        self.code, self.words, _, self.image = build(
            args.payload, args.artifact_root, args.base_map, self.out / 'map')
        assert all(self.bus.code[pc] == self.code[pc]
                   for pc in self.bus.code.keys() & self.code.keys())
        self.bus.code = self.code
        self.engine = self.abi.Native(self.bus, self.arch, self.pending,
                                      self.out / 'map/map.so')

    def frame(self, pc, argument):
        frame = pool.restore_frame(self.abi, pool.frame_json(self.pending))
        frame.pc, frame.sp, frame.x[0], frame.x[30] = pc, SP, argument, RETURN
        frame.error = frame.detail = 0
        return frame


def restore_checkpoint(payload, artifact_root, directory):
    saved = pool.read(directory / 'checkpoint.json')
    parent = (directory / saved['source_checkpoint']).resolve().parent
    _, bus, arch, _, _ = heap.restore_checkpoint(payload, artifact_root, parent)
    abi = pool.load_abi(artifact_root)
    source = pool.read(directory / 'source.json')
    bus.bytes = client.unpack(saved['ram_overlay'])
    bus.code = {int(w[0], 16): bytes.fromhex(w[1]) for w in source['words']}
    arch.daif = int(saved['software_DAIF'], 16)
    frame = pool.restore_frame(abi, saved['frame'], saved['frame_error'],
                               int(saved['frame_detail'], 16))
    return saved, bus, arch, frame, abi.Native(bus, arch, frame, directory / 'map/map.so')


def run(args):
    out = args.output
    out.mkdir(parents=True, exist_ok=True)
    assert not (out / 'checks.json').exists(), 'completed new-input result exists'
    pool.write(out / 'experiment.json', dict(
        hypothesis='real method-heap delete can return both produced allocations, coalesce both neighbors and service a fresh allocation without return services',
        expected='actual93b4c ownership/locks/free/list insertion; full1MiB heap equals independent boundary-tag C model; parent resources and caller remain intact',
        reject='replace heap metadata/inventory, import another Bus RAM, replay parent inputs, or substitute a free/allocate return service',
        source='ane-method-heap/checkpoint.json; same software region/guard/thread ABI'))
    h = Lifetime(args)
    bus = h.bus
    ancestor = dict(bus.bytes)
    assert all(STACK + i not in bus.bytes for i in range(0x10000))
    bus.put(STACK, b'\xCC' * 0x10000)
    pool.write(out / 'source.json', dict(words=h.words, UUID=h.image['uuid'],
        parent='../ane-method-heap/checkpoint.json', delete='93b4c',
        ownership='93974', real_free='9a4bc ->9a17c', allocate='940b4',
        coalescing='boundary tags, next/previous free neighbors, ascending-size free list',
        ABI='inherited explicit software region/guard/RTKit thread; fresh call stack only',
        allocation_return_services=0, free_return_services=0))
    library = out / 'reference.so'
    subprocess.run(['gcc', '-shared', '-fPIC', '-O2', '-Wall', '-Wextra', '-Werror',
                    '-o', str(library), str(Path(__file__).with_suffix('.c'))], check=True)
    lib = C.CDLL(str(library.resolve()))
    args_common = [C.c_void_p, C.c_uint64, C.c_uint64]
    lib.method_heap_lifetime_free.argtypes = args_common + [C.c_uint64, C.c_uint64]
    lib.method_heap_lifetime_free.restype = C.c_uint64
    lib.method_heap_lifetime_allocate.argtypes = args_common + [C.POINTER(C.c_uint64), C.c_uint64]
    lib.method_heap_lifetime_allocate.restype = C.c_uint64
    base, size = heap.REGION + heap.RUNTIME_BYTES, heap.SIZE - heap.RUNTIME_BYTES
    image = (C.c_ubyte * size).from_buffer_copy(bytes(bus.bytes[base+i] for i in range(size)))
    head = C.c_uint64(pool.value(bus, heap.METHOD + 0x90))
    allocations = h.saved['check']['real_locked_allocations']
    large, small = (int(v['address'], 16) for v in allocations)
    expected_first = pool.value(bus, base) & ~3
    operations = []

    def compare(name, result=None):
        actual = bytes(bus.bytes[base+i] for i in range(size))
        expected = bytes(image)
        if actual != expected:
            offsets = [i for i, (a, b) in enumerate(zip(actual, expected)) if a != b]
            raise AssertionError((name, [(hex(base+i), actual[i], expected[i]) for i in offsets[:16]]))
        assert pool.value(bus, heap.METHOD+0x90) == head.value
        assert pool.value(bus, heap.OUTER+8) == 0, 'method mutex still owned'
        operations.append(dict(name=name, free_head=hex(head.value),
            free_bytes=pool.value(bus, head.value) & ~3,
            full_region_bytes=size, result=hex(result) if result is not None else None))

    for name, pointer in [('delete-middle-88B-block', large),
                          ('delete-32B-and-coalesce-both-neighbors', small)]:
        h.stage(name, h.frame(0x93B4C, pointer), RETURN)
        head.value = lib.method_heap_lifetime_free(image, base, size, head.value, pointer)
        compare(name)
    assert head.value == base
    assert pool.value(bus, base) & ~3 == expected_first + 96 + 40
    assert pool.value(bus, base+8) == pool.value(bus, base+16) == 0
    model_address = lib.method_heap_lifetime_allocate(image, base, size, C.byref(head), 88)
    result = h.stage('reallocate-88B-from-coalesced-inventory', h.frame(0x940B4, 88), RETURN)
    assert result.x[0] == model_address == large
    compare('reallocate-88B-from-coalesced-inventory', result.x[0])
    h.stage('delete-reallocated-block-and-return-inventory', h.frame(0x93B4C, result.x[0]), RETURN)
    head.value = lib.method_heap_lifetime_free(image, base, size, head.value, result.x[0])
    compare('delete-reallocated-block-and-return-inventory')
    # Preserve every earlier resource byte outside the heap and its head field.
    allowed = lambda address: base <= address < base+size or heap.METHOD+0x90 <= address < heap.METHOD+0x98
    assert all(bus.bytes[a] == v for a, v in ancestor.items() if not allowed(a))
    check = dict(status='PASS', new_original_instructions=sum(r['instructions'] for r in h.rows),
        actual_branch_evidence=trace_evidence(out),
        operations=operations, independent_C='full1MiB boundary-tag region and free-list head after each operation',
        both_neighbors_coalesced=True, actual_reallocation_reused_address=hex(large),
        parent_resources_and_pending_caller_preserved=True, all_method_locks_released=True,
        allocation_return_services=0, free_return_services=0, parent_guest_replayed=0,
        native_region_guard_thread='same explicit software ABI inherited from parent', stages=h.rows)
    pool.write(out / 'checkpoint.json', dict(
        source_checkpoint=os.path.relpath(args.parent/'checkpoint.json', out),
        lifecycle='PRODUCED_METHOD_HEAP_AFTER_REAL_DELETE_COALESCE_REALLOCATE_DELETE',
        frame=pool.frame_json(h.pending), frame_error=int(h.pending.error), frame_detail=hex(h.pending.detail),
        ram_overlay=pool.pack_overlay({}, bus.bytes), software_DAIF=hex(h.arch.daif), check=check))
    pool.write(out / 'checks.json', check)
    print(__import__('json').dumps(check, indent=2))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    for name, default in [('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),
        ('artifact-root','../recovered-artifacts'), ('parent','../../ane-method-heap'),
        ('base-map','../../ane-target-task/dma-map'), ('output','../../ane-method-heap-lifetime')]:
        parser.add_argument('--'+name, type=Path, default=Path(default))
    run(parser.parse_args())
