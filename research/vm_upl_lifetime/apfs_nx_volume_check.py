"""Read the real offline APFS volume after scanning its complete NX ring.

All supplied block bytes come unchanged from the saved 21G101 descriptor
ring and *.block files. Controls only withhold reads or vary the requested
volume index. No kernel, instruction interpreter, or parent check is used.
"""
import argparse
import ctypes as C
import json
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
LIVE = Path('../../sptm-boot-region-transition-live')
BS = 4096
Read = C.CFUNCTYPE(C.c_int, C.c_void_p, C.c_uint64, C.POINTER(C.c_ubyte))


class Volume(C.Structure):
    _fields_ = [(n, C.c_uint64) for n in (
        'blocks', 'xid', 'checkpoint_map', 'checkpoint', 'omap', 'tree',
        'volume_oid', 'volume_xid', 'volume_block', 'fs_flags', 'incompatible')]
    _fields_ += [('tree_types', C.c_uint32*3), ('name', C.c_char*256),
                ('superblock', C.c_ubyte*BS)]


def u32(raw, offset):
    return int.from_bytes(raw[offset:offset+4], 'little')


def u64(raw, offset):
    return int.from_bytes(raw[offset:offset+8], 'little')


def fields(v):
    result = {n: getattr(v, n) for n, _ in Volume._fields_[:-3]}
    result['tree_types'] = list(v.tree_types)
    result['name'] = v.name.decode()
    return result


def invoke(fn, blocks, index=0, fail=(), fail_first_ring=None):
    reads, counts, faults = [], {}, []
    failed = set(fail)
    @Read
    def read(_context, physical, target):
        reads.append(physical)
        counts[physical] = counts.get(physical, 0)+1
        occurrence = counts[physical]
        deny = (physical, occurrence) in failed
        if fail_first_ring is not None:
            base, count = fail_first_ring
            deny |= base <= physical < base+count and occurrence == 1
        if deny or physical not in blocks:
            faults.append(dict(block=physical, occurrence=occurrence,
                               reason='injected read failure' if deny else 'offline block absent'))
            return 0
        C.memmove(target, blocks[physical], BS)
        return 1
    storage = (C.c_ubyte * (C.sizeof(Volume)+8))()
    C.memset(storage, 0xa5, C.sizeof(storage))
    volume = C.cast(storage, C.POINTER(Volume))
    last = C.c_uint64(0xa5a5a5a5a5a5a5a5)
    status = fn(read, None, index, volume, C.byref(last))
    assert bytes(storage)[-8:] == b'\xa5'*8
    assert reads and reads[-1] == last.value
    row = dict(status=status, reads=reads, last_block=last.value, read_failures=faults)
    if status:
        assert bytes(storage) == b'\xa5'*C.sizeof(storage)
        row['volume_output_unchanged'] = True
    else:
        row['volume'] = fields(volume.contents)
    return row, bytes(volume.contents.superblock) if status == 0 else None


def run(args):
    args.output.mkdir(parents=True, exist_ok=True)
    so = args.output.resolve()/'apfs_nx_volume.so'
    subprocess.run(['gcc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-O2',
        '-shared', '-fPIC', str(HERE/'apfs_restore_volume.c'),
        str(HERE/'apfs_nx_select.c'), '-o', str(so)], check=True)
    lib = C.CDLL(str(so))
    for name in ('apfs_restore_read_volume', 'apfs_restore_scan_volume'):
        fn = getattr(lib, name)
        fn.argtypes = [Read, C.c_void_p, C.c_uint32, C.POINTER(Volume), C.POINTER(C.c_uint64)]
        fn.restype = C.c_int
    fast, scan = lib.apfs_restore_read_volume, lib.apfs_restore_scan_volume
    blocks = {int(p.stem): p.read_bytes() for p in args.blocks.glob('*.block')}
    assert 0 in blocks and all(len(raw) == BS for raw in blocks.values())
    nxsb = blocks[0]
    count, base = u32(nxsb, 0x68), u64(nxsb, 0x70)
    descriptors = args.descriptors.read_bytes()
    assert not count & 0x80000000 and len(descriptors) == count*BS
    for slot in range(count):
        physical = base+slot
        raw = descriptors[slot*BS:(slot+1)*BS]
        if physical in blocks:
            assert blocks[physical] == raw
        blocks[physical] = raw
    reference = json.loads((args.image/'volume.json').read_text())
    fast_row, fast_apsb = invoke(fast, blocks)
    assert fast_row['status'] == 0
    old_order = [o['paddr'] for o in reference['objects']]
    assert fast_row['reads'] == old_order
    sample, apsb = invoke(scan, blocks)
    assert sample['status'] == 0, sample
    v = sample['volume']
    expected_order = [0]+list(range(base, base+count))+[
        v['checkpoint'], v['checkpoint_map'], v['omap'], v['tree'], v['volume_block']]
    assert sample['reads'] == expected_order
    assert v == fast_row['volume'] and apsb == fast_apsb
    assert apsb == (args.image/'21G101-APSB.bin').read_bytes()
    assert (v['checkpoint']-base, v['xid']) == (3, 423)
    assert v['name'] == reference['volume'] and v['volume_oid'] == reference['volume_oid']
    (args.output/'selected-APSB.bin').write_bytes(apsb)

    cases = {}
    def case(name, status, fail=(), fail_first_ring=None, index=0, expected=None):
        row, raw = invoke(scan, blocks, index, fail, fail_first_ring)
        assert row['status'] == status, (name, row)
        if status == 0:
            assert row['volume'] == v and raw == apsb
        if expected is not None:
            assert row['reads'] == expected, (name, row['reads'], expected)
        cases[name] = row

    prefix = [0]+list(range(base, base+count))
    cp, cmap = v['checkpoint'], v['checkpoint_map']
    case('older_checkpoint_pair_unreadable', 0,
         fail=((base, 1), (base+1, 1)), expected=expected_order)
    case('empty_slot_read_failure', 0, fail=((base+10, 1),), expected=expected_order)
    case('newest_nx_unreadable_leaves_newest_map_candidate', 3,
         fail=((cp, 1),), expected=prefix)
    # Both newer descriptors are withheld during scanning. The unmodified
    # older pair selects XID 422; its OMAP is absent from the six-block cache.
    older_nx = blocks[base+1]
    older_map = base+u32(older_nx, 0x88)
    older_omap = u64(older_nx, 0xa0)
    assert older_omap not in blocks
    case('older_checkpoint_selected_then_its_omap_is_missing', 1,
         fail=((cmap, 1), (cp, 1)), expected=prefix+[base+1, older_map, older_omap])
    case('all_ring_reads_fail', 5, fail_first_ring=(base, count), expected=prefix)
    case('selected_nx_reread_fails', 1, fail=((cp, 2),), expected=prefix+[cp])
    case('same_transaction_map_reread_fails', 1, fail=((cmap, 2),), expected=prefix+[cp, cmap])
    case('primary_nx_missing', 1, fail=((0, 1),), expected=[0])
    for i, (name, physical) in enumerate([
            ('selected_omap_missing', v['omap']), ('root_leaf_missing', v['tree']),
            ('volume_superblock_missing', v['volume_block'])]):
        case(name, 1, fail=((physical, 1),), expected=expected_order[:len(prefix)+3+i])
    case('empty_volume_slot', 5, index=1, expected=prefix+[cp])
    report = dict(status='PASS_APFS_NX_VOLUME', sample=sample,
        selected_slot=cp-base, ring_slots=count,
        fast_api=fast_row, fast_api_volume_and_apsb_equal=True,
        extra_reads=len(sample['reads'])-len(fast_row['reads']),
        branches=cases, branch_count=len(cases),
        block_sources=[str(args.descriptors), str(args.blocks/'*.block')],
        input_bytes='all original saved 21G101 blocks, unchanged; controls only fail reads or vary volume index',
        implementation='handwritten C scan entry calls apfs_nx_select and shares existing OMAP/APSB parsing',
        scope='flat 4096-byte ring; selected NX active interval has two blocks; fixed-key root-leaf OMAP',
        validation=['selected NX checksum, full type/subtype, NXSB magic, container OID and UUID',
            'block size/count, ring count/base, selected slot, selected XID, active interval',
            'same-XID checkpoint map checksum and full type/subtype',
            'existing OMAP, root leaf and APSB checks'],
        diagnostic_output='last_block records the attempted read even on failure',
        hardware_input=False, executable_oracle=False)
    (args.output/'compact.json').write_text(json.dumps(report, indent=2)+'\n', encoding='utf-8')
    print('sample slot', cp-base, 'xid', v['xid'], 'volume', v['name'], flush=True)
    print('scan_reads', len(sample['reads']), 'fast_reads', len(fast_row['reads']),
          'branch_cases', len(cases), flush=True)
    print(report['status'], flush=True)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--blocks', type=Path, default=LIVE/'apfs-restore-volume')
    p.add_argument('--image', type=Path, default=LIVE/'apfs-volume-image')
    p.add_argument('--descriptors', type=Path, default=LIVE/'apfs-nx-ring'/'21G101-descriptors.bin')
    p.add_argument('--output', type=Path, default=LIVE/'apfs-nx-volume')
    run(p.parse_args())
