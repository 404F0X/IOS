"""Bound makeMapping override and the base implementation's real lock prefix."""
import argparse
import json
from pathlib import Path
import mapping_target as prior
from target import B, DEFAULT_KERNEL

MAKE, BASE = B + 0x8661a04, B + 0x865c514
LOCK = B + 0xabf7e90
INITIALIZE, LOCK_ALLOC = B + 0x86685b8, B + 0x85edf24


def build(kernel, artifacts, output):
    windows = prior.WINDOWS
    prior.WINDOWS = [
        ('same_Bus_initial_map_fields', prior.INIT_FIELDS, B + 0x865d738),
        ('IOGeneralMemoryDescriptor_makeMapping', MAKE, B + 0x8661ae4),
        ('IOMemoryDescriptor_makeMapping_to_global_lock', BASE, B + 0x865c578),
        ('IOMemoryDescriptor_initialize_real_publisher', INITIALIZE, B + 0x86685f0),
        ('IORecursiveLockAlloc_group_and_typed_view_prefix', LOCK_ALLOC, B + 0x85edf4c),
    ]
    try:
        source = prior.build(kernel, artifacts, output)
    finally:
        prior.WINDOWS = windows
    # The old builder's descriptive mapping inventory is retained; these are
    # the actual newly lifted windows, not a claim that all inventory ran.
    raw, outer, image, fixups = prior.image_binding(kernel)
    slot = fixups[B + 0x7a9b680]
    assert slot['target'] == MAKE and slot['diversity'] == 0xf358
    source['makeMapping_slot'] = dict(address=hex(B + 0x7a9b680), **slot)
    source['immutable_inputs'] = [dict(address=hex(B + 0x700d918),
        data_hex=bytes(image.raw_byte(B + 0x700d918+n) for n in range(8)).hex(),
        pc=hex(B + 0x865c54c), role='base method stack-local queue initializer constant')]
    source['current_boundary'] = dict(address=hex(LOCK), pc=hex(B + 0x865c570),
        name='gIOMemoryLock; real IORecursiveLock runtime publisher required')
    source['real_lock_publisher'] = dict(initializer=hex(INITIALIZE),
        allocation_call=hex(B+0x86685d4),allocator=hex(LOCK_ALLOC),
        store=hex(B+0x86685d8),global_address=hex(LOCK),
        inlined_copy_store=hex(B+0x85ef2e4),
        allocator_group_read=dict(pc=hex(B+0x85edf38),address=hex(B+0xaba20b8)),
        allocator_typed_view='0xfffffe0007ae54a0')
    source['public_makeMapping'] = 'IOMemoryDescriptor.cpp:4855..4885; base definition located separately by source symbol'
    (output / 'source.json').write_text(json.dumps(source, indent=2) + '\n')
    return source


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel', type=Path, default=DEFAULT_KERNEL)
    p.add_argument('--artifacts', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    print(json.dumps(dict(words=build(**vars(p.parse_args()))['word_count'])))
