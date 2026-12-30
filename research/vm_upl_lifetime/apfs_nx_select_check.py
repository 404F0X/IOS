"""Test handwritten C APFS descriptor selection on offline ordinary FS bytes.

Runtime dependencies are stdlib, gcc and the C source. No kernel execution,
instruction translation, parent check, machine image or hardware is required.
The real contiguous descriptor ring and NXSB are external caller-owned files.
"""
import argparse
import ctypes as C
import json
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
LIVE = Path('../../sptm-boot-region-transition-live')
BS = 4096
NX, MAP = 0x80000001, 0x4000000c
U32_MAX = (1 << 32)-1
GUARD = b'\xa5' * 8
Read = C.CFUNCTYPE(C.c_int, C.c_void_p, C.c_uint64, C.c_void_p)


class Result(C.Structure):
    _fields_ = [('slot', C.c_uint32), ('type', C.c_uint32),
               ('xid', C.c_uint64), ('physical_block', C.c_uint64)]
    _fields_ += [(n, C.c_uint32) for n in (
        'read_attempts', 'read_failures', 'empty_slots', 'wrong_types',
        'bad_checksums', 'wrong_subtypes', 'zero_xids')]


def u32(data, offset):
    return int.from_bytes(data[offset:offset+4], 'little')


def u64(data, offset):
    return int.from_bytes(data[offset:offset+8], 'little')


def put(data, offset, value, size=8):
    data[offset:offset+size] = value.to_bytes(size, 'little')


def checked_block(kind, xid, subtype=0, oid=1):
    block = bytearray(BS)
    put(block, 8, oid)
    put(block, 16, xid)
    put(block, 24, kind, 4)
    put(block, 28, subtype, 4)
    # Independent Python fixture encoder, reducing both Fletcher sums each
    # step instead of the C validator's unreduced 64-bit accumulation.
    a = b = 0
    for i in range(8, BS, 4):
        a = (a + u32(block, i)) % U32_MAX
        b = (b + a) % U32_MAX
    lo = U32_MAX - (a+b) % U32_MAX
    hi = U32_MAX - (a+lo) % U32_MAX
    put(block, 0, hi << 32 | lo)
    return bytes(block)


def header(count, base=0x1234):
    block = bytearray(BS)
    put(block, 0x24, BS, 4)
    put(block, 0x68, count, 4)
    put(block, 0x70, base)
    return bytes(block)


def invoke(lib, nxsb, blocks, failures=(), expected_status=0):
    count = u32(nxsb, 0x68) & U32_MAX >> 1
    base = u64(nxsb, 0x70)
    accesses, callback_errors = [], []
    failure_set = set(failures)
    @Read
    def read(_context, physical, target):
        accesses.append(physical)
        slot = (physical-base) & ((1 << 64)-1)
        if slot in failure_set:
            return 0
        if slot >= len(blocks) or len(blocks[slot]) != BS:
            callback_errors.append((physical, slot))
            return -1
        C.memmove(target, blocks[slot], BS)
        return 1
    source = (C.c_ubyte * BS).from_buffer_copy(nxsb)
    # Surround the exact result ABI with a trailing guard.
    storage = (C.c_ubyte * (C.sizeof(Result)+8))()
    C.memset(storage, 0xa5, C.sizeof(storage))
    result = C.cast(storage, C.POINTER(Result))
    status = lib.apfs_nx_select(read, None, source, result)
    assert status == expected_status, (status, expected_status)
    assert bytes(storage)[-8:] == GUARD
    assert bytes(source) == nxsb
    assert not callback_errors, callback_errors
    if status in (0, 2):
        assert accesses == [(base+i) & ((1 << 64)-1) for i in range(count)]
        assert result.contents.read_attempts == count
        assert result.contents.read_failures == len(failure_set)
        row = {n: getattr(result.contents, n) for n, _ in Result._fields_}
        row['status'] = status
        return row
    assert not accesses
    assert bytes(storage) == b'\xa5'*C.sizeof(storage)
    return dict(status=status, unchanged_output=True)


def real_sample(lib, nxsb_path, descriptors_path, output):
    nxsb = nxsb_path.read_bytes()
    assert len(nxsb) == BS
    descriptors = descriptors_path.read_bytes()
    count = u32(nxsb, 0x68) & 0x7fffffff
    assert len(descriptors) == count*BS
    blocks = [descriptors[i*BS:(i+1)*BS] for i in range(count)]
    row = invoke(lib, nxsb, blocks)
    assert row['slot'] == 3 and row['xid'] == 423 and row['type'] == NX, row
    (output/'selected-descriptor.bin').write_bytes(blocks[row['slot']])
    row.update(nxsb_source=str(nxsb_path), descriptor_source=str(descriptors_path),
               descriptor_blocks=count, bytes_read=len(descriptors))
    return row


def branches(lib):
    rows = {}
    def case(name, blocks, slot, xid, kind=NX, failures=(), status=0):
        result = invoke(lib, header(len(blocks)), blocks, failures, status)
        assert (result['slot'], result['xid'], result['type']) == (slot, xid, kind), (name, result)
        rows[name] = result
        return result

    # The later NX is retained across an equal-XID map; same-kind equal-XID
    # candidates replace their predecessor. Higher XID always takes priority.
    case('equal_xid_nx_priority_and_later_same_type',
         [checked_block(MAP, 7), checked_block(NX, 7), checked_block(MAP, 7),
          checked_block(NX, 7), checked_block(MAP, 8), checked_block(MAP, 8),
          checked_block(NX, 8), checked_block(NX, 8), checked_block(MAP, 8)], 7, 8)
    case('maps_are_candidates_and_later_map_wins',
         [checked_block(MAP, 17), checked_block(MAP, 17)], 1, 17, MAP)
    case('newer_map_over_older_nx', [checked_block(NX, 7), checked_block(MAP, 8)], 1, 8, MAP)
    case('older_nx_does_not_replace_newer_map',
         [checked_block(MAP, 8), checked_block(NX, 7)], 0, 8, MAP)
    case('unsigned_xid_comparison',
         [checked_block(NX, (1 << 63)+1), checked_block(NX, 0x7fffffffffffffff)], 0, (1 << 63)+1)

    corrupt = bytearray(checked_block(NX, 1000))
    corrupt[-1] ^= 1
    rejection = case('checksum_type_subtype_and_zero_xid_filters',
        [bytes(BS), checked_block(1, 1000), bytes(corrupt),
         checked_block(NX, 1000, 1), checked_block(MAP, 0), checked_block(NX, 2)], 5, 2)
    for field in ('empty_slots', 'wrong_types', 'bad_checksums', 'wrong_subtypes', 'zero_xids'):
        assert rejection[field] == 1
    # The original selector only checks type/subtype/XID and checksum; it can
    # select a descriptor without NXSB magic or the source header's OID/XID.
    case('no_additional_magic_oid_or_source_xid_filter', [checked_block(NX, 9999, oid=37)], 0, 9999)
    case('read_failures_skip_slots_and_continue',
         [checked_block(NX, 99), checked_block(MAP, 2), checked_block(NX, 3), checked_block(NX, 100)],
         2, 3, failures=(0, 3))
    case('all_reads_fail', [bytes(BS)]*3, U32_MAX, 0, 0, (0, 1, 2), 2)
    case('all_empty', [bytes(BS)]*3, U32_MAX, 0, 0, status=2)
    case('no_valid_candidate', [bytes(corrupt), checked_block(NX, 0)], U32_MAX, 0, 0, status=2)
    case('empty_ring', [], U32_MAX, 0, 0, status=2)
    rows['high_bit_empty_ring'] = invoke(lib, header(0x80000000), [], expected_status=2)
    rows['descriptor_tree_outside_contiguous_scope'] = invoke(lib, header(0x80000001), [], expected_status=45)
    invalid_header = bytearray(header(0))
    put(invalid_header, 0x24, 8192, 4)
    rows['non_4k_block_outside_scope'] = invoke(lib, bytes(invalid_header), [], expected_status=22)
    # Preserve the original 64-bit physical-address addition semantics.
    rows['physical_address_addition'] = invoke(lib, header(2, (1 << 64)-1),
        [checked_block(MAP, 1), checked_block(NX, 1)])
    assert rows['physical_address_addition']['physical_block'] == 0
    return rows


def run(args):
    args.output.mkdir(parents=True, exist_ok=True)
    so = args.output.resolve()/'apfs_nx_select.so'
    subprocess.run(['gcc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-O2',
        '-shared', '-fPIC', str(HERE/'apfs_nx_select.c'), '-o', str(so)], check=True)
    lib = C.CDLL(str(so))
    lib.apfs_nx_select.argtypes = [Read, C.c_void_p, C.c_void_p, C.POINTER(Result)]
    lib.apfs_nx_select.restype = C.c_int
    sample = real_sample(lib, args.nxsb, args.descriptors, args.output)
    synthetic = branches(lib)
    status = 'PASS_APFS_NX_SELECT'
    report = dict(status=status, sample=sample, synthetic=synthetic,
        synthetic_cases=len(synthetic),
        implementation='independent handwritten C, ordinary physical block read callback',
        source_logic='A7E9C98..A7E9F58; contiguous mapping A770BEC..A770C20',
        checksum='scalar APFS Fletcher over [8,4096)',
        same_xid_priority='NX above checkpoint map; later slot for equal type',
        read_error_semantics='skip failed slot and continue; status 2 only when no candidate remains',
        scope='validated input NXSB; contiguous descriptor ring; 4096-byte blocks',
        adaptations=['read callback returns 1 on success instead of the kernel device errno ABI',
            'stack scratch block replaces allocation; allocator ENOMEM path is outside this API',
            'extra counters report skipped slots; kernel diagnostics/accounting are excluded',
            'unsupported descriptor trees return 45; non-4096 block size returns 22'],
        hardware_input=False, executable_oracle=False)
    (args.output/'compact.json').write_text(json.dumps(report, indent=2)+'\n', encoding='utf-8')
    print('sample slot', sample['slot'], 'xid', sample['xid'],
          'physical_block', sample['physical_block'], 'reads', sample['read_attempts'], flush=True)
    print('synthetic_cases', len(synthetic), flush=True)
    print(status, flush=True)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--nxsb', type=Path, default=LIVE/'apfs-volume-image'/'21G101-NXSB.bin')
    p.add_argument('--descriptors', type=Path, default=LIVE/'apfs-nx-ring'/'21G101-descriptors.bin')
    p.add_argument('--output', type=Path, default=LIVE/'apfs-nx-select')
    run(p.parse_args())
