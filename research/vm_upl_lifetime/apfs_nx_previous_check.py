"""Acquire only XID-422 volume objects, then check the ordinary C scan reader.

Windows: python -B research/vm_upl_lifetime/apfs_nx_previous_check.py --fetch
WSL: python -B research/vm_upl_lifetime/apfs_nx_previous_check.py --check
Acquisition reuses saved ranges and caps new Apple Range responses at 4 MiB.
Every block is original media data; newer descriptors are withheld by the C
test read callback, never modified. --check is entirely offline.
"""
import argparse
import ctypes as C
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
LIVE = Path('../../sptm-boot-region-transition-live')
BS, BUDGET = 4096, 4*1024*1024
Read = C.CFUNCTYPE(C.c_int, C.c_void_p, C.c_uint64, C.POINTER(C.c_ubyte))


def uint(raw, at, n=8):
    return int.from_bytes(raw[at:at+n], 'little')


def save(path, value):
    path.write_text(json.dumps(value, indent=2)+'\n', encoding='utf-8')


def preserve(path, data):
    if path.exists():
        assert path.read_bytes() == data, ('existing data differs', str(path))
    else:
        path.write_bytes(data)


def acquire(args):
    sys.path.insert(0, str(HERE.parent/'recovery'))
    from apfs_system_volume import SystemImage, check_object
    from firmware_restore import RangeFile

    class BudgetRanges(RangeFile):
        def __init__(self):
            super().__init__()
            prior = args.output/'acquisition.json'
            self.attempts = json.loads(prior.read_text())['requests'] if prior.exists() else []
            if any('rejected' in r for r in self.attempts):
                raise ValueError('an earlier remote rejection forbids another acquisition attempt')
            self.reserved = sum(r['bytes'] for r in self.attempts)
            self.requests = [dict(offset=r['offset'], bytes=r['received_bytes'])
                             for r in self.attempts if 'received_bytes' in r]

        def read(self, n=-1):
            if not 0 < n <= 2**21 or self.reserved+n > BUDGET:
                raise ValueError('required run exceeds the 4 MiB acquisition budget')
            self.reserved += n
            record = dict(offset=self.pos, bytes=n,
                expected_content_range=f'bytes {self.pos}-{self.pos+n-1}/{self.size}')
            self.attempts.append(record)
            try:
                raw = super().read(n)
            except Exception as error:
                record['rejected'] = str(error)
                raise
            # RangeFile.read checks these exact response values and the body
            # length before returning or permitting a range-cache write.
            record.update(response_status=206,
                response_content_range=record['expected_content_range'],
                received_bytes=len(raw), exact_response_validated=True)
            return raw

    class CachedImage(SystemImage):
        def read(self, pos, n, name=None):
            filename = (name or f'{pos}-{n}')+'.raw'
            own = self.out/filename
            cached = args.image/filename
            if not own.exists() and cached.exists():
                preserve(own, cached.read_bytes())
            return super().read(pos, n, name)

    args.output.mkdir(parents=True, exist_ok=True)
    for path in args.blocks.glob('*.block'):
        preserve(args.output/path.name, path.read_bytes())
    ring = args.descriptors.read_bytes()
    preserve(args.output/'21G101-descriptors.bin', ring)
    nx0 = (args.output/'0.block').read_bytes()
    count, base = uint(nx0, 0x68, 4), uint(nx0, 0x70)
    assert len(ring) == count*BS
    candidates = [(uint(ring[s*BS:(s+1)*BS], 16), s) for s in range(count)
        if uint(ring[s*BS:(s+1)*BS], 24, 4) == 0x80000001 and
           uint(ring[s*BS:(s+1)*BS], 16) < uint(nx0, 16)]
    xid, slot = max(candidates)
    nx = ring[slot*BS:(slot+1)*BS]
    check_object(nx)
    assert nx[32:36] == b'NXSB' and nx[72:88] == nx0[72:88]
    assert uint(nx, 0x8c, 4) == 2 and (uint(nx, 0x88, 4)+1) % count == slot
    cmap = base+uint(nx, 0x88, 4)
    map_raw = ring[(cmap-base)*BS:(cmap-base+1)*BS]
    check_object(map_raw)
    assert uint(map_raw, 24, 4) == 0x4000000c and uint(map_raw, 16) == xid
    preserve(args.output/f'{base+slot}.block', nx)
    preserve(args.output/f'{cmap}.block', map_raw)
    remote = BudgetRanges()
    report = dict(status='ACQUIRING_APFS_NX_PREVIOUS', xid=xid, selected_slot=slot,
        checkpoint=base+slot, checkpoint_map=cmap, network_limit_bytes=BUDGET,
        requests=remote.attempts, objects=[], original_bytes=True)
    try:
        image = CachedImage(args.root, args.output/'ranges', False)
        image.remote = remote if args.fetch else None
        def block(number, kind):
            path = args.output/f'{number}.block'
            if path.exists():
                raw = path.read_bytes()
                check_object(raw)
                assert uint(raw, 24, 2) == kind
            else:
                raw = image.block(number, kind)
                preserve(path, raw)
            report['objects'].append(dict(paddr=number, type=uint(raw, 24, 4),
                oid=uint(raw, 8), xid=uint(raw, 16), bytes=len(raw)))
            return raw
        omap_number = uint(nx, 0xa0)
        omap = block(omap_number, 11)
        assert uint(omap, 8) == omap_number and 0 < uint(omap, 16) <= xid
        tree_number = uint(omap, 48)
        tree = block(tree_number, 2)
        assert uint(tree, 8) == tree_number and 0 < uint(tree, 16) <= xid
        assert uint(tree, 28, 4) == 11 and uint(tree, 32, 2) & 7 == 7 and uint(tree, 34, 2) == 0
        assert struct.unpack_from('<III', tree, BS-36) == (BS, 16, 16)
        slots = uint(nx, 0xb4, 4)
        volume_pairs = [(i, uint(nx, 0xb8+i*8)) for i in range(slots) if uint(nx, 0xb8+i*8)]
        assert len(volume_pairs) == 1
        volume_index, oid = volume_pairs[0]
        toc = 56+uint(tree, 40, 2)
        keys = toc+uint(tree, 42, 2)
        selected = []
        for i in range(uint(tree, 36, 4)):
            ko, vo = struct.unpack_from('<HH', tree, toc+4*i)
            key, tx = struct.unpack_from('<QQ', tree, keys+ko)
            if key == oid and tx <= xid:
                selected.append((tx, BS-40-vo))
        volume_xid, offset = max(selected)
        flags, size, number = struct.unpack_from('<IIQ', tree, offset)
        assert flags == 0 and size == BS
        apsb = block(number, 13)
        assert apsb[32:36] == b'APSB' and uint(apsb, 8) == oid and uint(apsb, 16) == volume_xid
        assert uint(apsb, 36, 4) == volume_index
        report.update(status='ACQUIRED_APFS_NX_PREVIOUS', omap=omap_number, tree=tree_number,
            volume_block=number, volume_oid=oid, volume_xid=volume_xid, volume_index=volume_index,
            volume=apsb[0x2c0:0x3c0].split(b'\0')[0].decode(),
            ranges=image.ranges, requested_bytes=sum(r['bytes'] for r in remote.requests))
    except Exception as error:
        report.update(status='BLOCKED_APFS_NX_PREVIOUS', error=f'{type(error).__name__}: {error}',
            requested_bytes=sum(r['bytes'] for r in remote.requests))
        save(args.output/'acquisition.json', report)
        save(args.output/'compact.json', report)
        print(report['status'], report['error'], flush=True)
        return False
    save(args.output/'acquisition.json', report)
    print(report['status'], 'xid', xid, 'objects', [r['paddr'] for r in report['objects']],
          'network_bytes', report['requested_bytes'], flush=True)
    return True


class Volume(C.Structure):
    _fields_ = [(n, C.c_uint64) for n in (
        'blocks', 'xid', 'checkpoint_map', 'checkpoint', 'omap', 'tree',
        'volume_oid', 'volume_xid', 'volume_block', 'fs_flags', 'incompatible')]
    _fields_ += [('tree_types', C.c_uint32*3), ('name', C.c_char*256), ('superblock', C.c_ubyte*BS)]


def check(args):
    acquisition = json.loads((args.output/'acquisition.json').read_text())
    assert acquisition['status'] == 'ACQUIRED_APFS_NX_PREVIOUS'
    blocks = {int(p.stem): p.read_bytes() for p in args.output.glob('*.block')}
    nx0 = blocks[0]
    base, count = uint(nx0, 0x70), uint(nx0, 0x68, 4)
    ring = (args.output/'21G101-descriptors.bin').read_bytes()
    blocks.update({base+s: ring[s*BS:(s+1)*BS] for s in range(count)})
    newest_map = base+uint(nx0, 0x88, 4)
    newest_nx = base+(uint(nx0, 0x88, 4)+1) % count
    so = args.output.resolve()/'apfs_nx_previous.so'
    subprocess.run(['gcc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-O2',
        '-shared', '-fPIC', str(HERE/'apfs_restore_volume.c'), str(HERE/'apfs_nx_select.c'),
        '-o', str(so)], check=True)
    fn = C.CDLL(str(so)).apfs_restore_scan_volume
    fn.argtypes = [Read, C.c_void_p, C.c_uint32, C.POINTER(Volume), C.POINTER(C.c_uint64)]
    fn.restype = C.c_int
    def invoke(previous=True, missing=None):
        reads, occurrences, skipped = [], {}, []
        @Read
        def read(_context, physical, target):
            reads.append(physical)
            occurrences[physical] = occurrences.get(physical, 0)+1
            if (previous and physical in (newest_map, newest_nx) and occurrences[physical] == 1) or physical == missing:
                skipped.append(physical)
                return 0
            if physical not in blocks:
                return 0
            C.memmove(target, blocks[physical], BS)
            return 1
        out = Volume()
        C.memset(C.byref(out), 0xa5, C.sizeof(out))
        last = C.c_uint64()
        status = fn(read, None, 0, C.byref(out), C.byref(last))
        assert reads[-1] == last.value
        row = dict(status=status, reads=reads, last_block=last.value, withheld_reads=skipped)
        if status:
            assert bytes(out) == b'\xa5'*C.sizeof(out)
            row['volume_output_unchanged'] = True
            return row, None
        row['volume'] = {n: getattr(out, n) for n, _ in Volume._fields_[:-3]}
        row['volume'].update(name=out.name.decode(), tree_types=list(out.tree_types))
        return row, bytes(out.superblock)
    previous, apsb = invoke()
    assert previous['status'] == 0
    v = previous['volume']
    for key in ('xid', 'checkpoint_map', 'checkpoint', 'omap', 'tree', 'volume_oid', 'volume_xid', 'volume_block'):
        assert v[key] == acquisition[key], (key, v[key], acquisition[key])
    assert v['name'] == acquisition['volume']
    assert apsb == blocks[v['volume_block']]
    prefix = [0]+list(range(base, base+count))
    assert previous['reads'] == prefix+[v['checkpoint'], v['checkpoint_map'], v['omap'], v['tree'], v['volume_block']]
    newest, _ = invoke(False)
    assert newest['status'] == 0 and newest['volume']['xid'] == uint(nx0, 16)
    controls = {}
    for key in ('omap', 'tree', 'volume_block'):
        row, _ = invoke(missing=v[key])
        assert row['status'] == 1
        controls[key+'_missing'] = row
    report = dict(status='PASS_APFS_NX_PREVIOUS', acquisition=acquisition,
        previous=previous, newest=newest, missing_controls=controls,
        transaction_chain=dict(checkpoint=v['xid'], omap=uint(blocks[v['omap']], 16),
            root_leaf=uint(blocks[v['tree']], 16), selected_omap_key=v['volume_xid'],
            apsb=uint(apsb, 16)),
        reader_semantics='sample-validated: inherited OMAP/root-leaf XIDs are nonzero and no later than their referencing object; APSB XID equals the selected OMAP key',
        previous_apsb_compared_bytes=BS,
        input_bytes='original saved/downloaded media bytes; newest pair withheld only during scan',
        scope='XID 422 fallback through existing C scan-volume API; same flat ring/root-leaf OMAP limits',
        offline_reproduction='--check with archived *.block and 21G101-descriptors.bin; no network or lzfse required',
        hardware_input=False)
    save(args.output/'compact.json', report)
    print(report['status'], 'xid', v['xid'], 'volume_xid', v['volume_xid'],
          'block', v['volume_block'], 'reads', len(previous['reads']), flush=True)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    mode = p.add_mutually_exclusive_group()
    mode.add_argument('--fetch', action='store_true')
    mode.add_argument('--acquire', action='store_true')
    mode.add_argument('--check', action='store_true')
    p.add_argument('--root', type=Path, default=Path('../recovered-artifacts'))
    p.add_argument('--image', type=Path, default=LIVE/'apfs-volume-image')
    p.add_argument('--blocks', type=Path, default=LIVE/'apfs-restore-volume')
    p.add_argument('--descriptors', type=Path, default=LIVE/'apfs-nx-ring'/'21G101-descriptors.bin')
    p.add_argument('--output', type=Path, default=LIVE/'apfs-nx-previous')
    args = p.parse_args()
    if args.fetch or args.acquire:
        raise SystemExit(0 if acquire(args) else 2)
    check(args)
