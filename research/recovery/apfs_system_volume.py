"""Resolve the 21G101 OS volume from the stored IPSW member via bounded UDIF reads."""
import argparse
import json
from pathlib import Path
import plistlib
import struct

from firmware_restore import RangeFile, URL, write_json

ROOT = Path('../recovered-artifacts')
OUT = Path('../../sptm-boot-region-transition-live/apfs-volume-image')


def uint(block, start, n=8):
    return int.from_bytes(block[start:start+n], 'little')


def check_object(block):
    if len(block) != 4096:
        raise ValueError('expected one 4 KiB APFS object')
    a = b = 0
    for word, in struct.iter_unpack('<I', block[8:]):
        a += word
        b += a
    mod = (1 << 32) - 1
    lo = mod - (a+b) % mod
    hi = mod - (a+lo) % mod
    if uint(block, 0) != (hi << 32) | lo:
        raise ValueError('APFS object checksum mismatch')


class SystemImage:
    def __init__(self, root, out, online):
        self.out, self.remote = out, RangeFile() if online else None
        self.ranges, self.objects, self.cache = [], [], {}
        out.mkdir(parents=True, exist_ok=True)
        manifest = plistlib.loads((root/'vm-vfs-upl/evidence/target/BuildManifest.plist').read_bytes())
        assert manifest['ProductBuildVersion'] == '21G101' and manifest['ProductVersion'] == '17.6.1'
        names = {i['Info']['DeviceClass']: i['Manifest']['OS']['Info']['Path']
                 for i in manifest['BuildIdentities']}
        assert set(names) == {'j717ap','j718ap','j720ap','j721ap'} and len(set(names.values())) == 1
        self.name = names['j717ap']
        inventory = json.loads((root/'firmware/firmware-inventory.json').read_text())
        assert inventory['url'] == URL
        entry = inventory['central_directory'][self.name]
        assert entry['method'] == 0 and entry['size'] == entry['compressed']
        self.size = entry['size']
        self.base = entry['offset']
        header = self.read(0, 30, 'local-header')
        assert header[:4] == b'PK\x03\x04' and uint(header,8,2) == 0
        n, extra = struct.unpack_from('<HH',header,26)
        assert self.read(30,n,'local-name') == self.name.encode()
        self.base += 30 + n + extra
        tail = self.read(self.size-512,512)
        assert tail[:4] == b'koly' and struct.unpack_from('>II',tail,4) == (4,512)
        offset,length = struct.unpack_from('>QQ',tail,216)
        resources = plistlib.loads(self.read(offset,length))['resource-fork']['blkx']
        table, = [e['Data'] for e in resources if e['Name'] == 'Apple_APFS']
        assert table[:4] == b'mish'
        self.start, self.sectors, self.data_offset = struct.unpack_from('>QQQ',table,8)
        count = struct.unpack_from('>I',table,200)[0]
        self.rows = [struct.unpack_from('>IIQQQQ',table,204+i*40) for i in range(count)]

    def read(self, pos, n, name=None):
        if not (0 <= pos < self.size and 0 < n <= 2**21 and pos+n <= self.size):
            raise ValueError('outside the supported UDIF range')
        path = self.out/((name or f'{pos}-{n}')+'.raw')
        if not path.exists():
            if not self.remote:
                raise FileNotFoundError(f'{path} missing, use --fetch to read just this range')
            self.remote.seek(self.base+pos)
            data = self.remote.read(n)
            path.write_bytes(data)
        data = path.read_bytes()
        assert len(data) == n
        self.ranges.append(dict(ipsw_offset=self.base+pos, length=n, file=path.name))
        return data

    def block(self, number, kind):
        sec = number*8
        row, = [r for r in self.rows if r[2] <= sec and sec+8 <= r[2]+r[3]]
        method,_,first,count,at,n = row
        if method != 0x80000007 or count > 8192:
            raise ValueError('expected one bounded LZFSE run')
        if first not in self.cache:
            import lzfse
            data = lzfse.decompress(self.read(self.data_offset+at,n))
            assert len(data) == count*512
            self.cache[first] = data
        offset = (sec-first)*512
        block = self.cache[first][offset:offset+4096]
        check_object(block)
        assert uint(block,24,2) == kind
        self.objects.append(dict(paddr=number, oid=uint(block,8), xid=uint(block,16),
                                 kind=kind, checksum=hex(uint(block,0)), run_sector=first))
        return block

    def container_block(self):
        nx = self.block(0,1)
        assert nx[32:36] == b'NXSB' and uint(nx,36,4) == 4096 and uint(nx,40)*8 == self.sectors
        dest = self.out/'21G101-NXSB.bin'
        if dest.exists() and dest.read_bytes() != nx:
            raise ValueError('existing NXSB does not match block zero')
        if not dest.exists():
            dest.write_bytes(nx)
        return nx

    def resolve(self):
        nx = self.container_block()
        count, first = uint(nx,104,4), uint(nx,112)
        index, length = uint(nx,136,4), uint(nx,140,4)
        # The restore image has one active checkpoint map followed by its NXSB.
        assert 0 < count < 2**31 and length == 2 and index < count
        cmap = self.block(first+index,12)
        checkpoint = self.block(first+(index+1)%count,1)
        xid = uint(nx,16)
        assert checkpoint[32:36] == b'NXSB' and checkpoint[72:88] == nx[72:88]
        assert uint(checkpoint,16) == uint(cmap,16) == xid
        assert checkpoint[0xa0:0xc0] == nx[0xa0:0xc0]
        volumes = [uint(checkpoint,0xb8+i*8) for i in range(uint(checkpoint,0xb4,4))]
        oid, = [v for v in volumes if v]
        omap_addr = uint(checkpoint,0xa0)
        omap = self.block(omap_addr,11)
        assert uint(omap,8) == omap_addr and uint(omap,16) == xid
        tree_addr = uint(omap,48)
        tree = self.block(tree_addr,2)
        assert uint(tree,8) == tree_addr and uint(tree,16) == xid and uint(tree,28,4) == 11
        assert uint(tree,32,2) & 7 == 7 and uint(tree,34,2) == 0
        assert struct.unpack_from('<III',tree,len(tree)-36) == (4096,16,16)
        toc = 56+uint(tree,40,2)
        keys = toc+uint(tree,42,2)
        candidates = []
        for i in range(uint(tree,36,4)):
            ko, vo = struct.unpack_from('<HH',tree,toc+4*i)
            key, tx = struct.unpack_from('<QQ',tree,keys+ko)
            if key == oid and tx <= xid:
                candidates.append((tx, len(tree)-40-vo))
        tx, offset = max(candidates)
        flags, size, paddr = struct.unpack_from('<IIQ',tree,offset)
        assert flags == 0 and size == 4096
        ap = self.block(paddr,13)
        assert ap[32:36] == b'APSB' and uint(ap,8) == oid and uint(ap,16) == tx
        assert uint(ap,36,4) == volumes.index(oid)
        name = ap[0x2c0:0x3c0].split(b'\0')[0].decode('utf8')
        assert '21G101' in name
        result = dict(build='21G101', url=URL, member=self.name, member_start=self.base,
                      partition_sector=self.start, reads=self.ranges, objects=self.objects,
                      volume=name, volume_oid=oid, xid=tx, paddr=paddr, fs_flags=uint(ap,0x108),
                      incompatible_features=uint(ap,0x38), tree_types=struct.unpack_from('<III',ap,0x74))
        dest = self.out/'21G101-APSB.bin'
        if dest.exists() and dest.read_bytes() != ap:
            raise ValueError('existing APSB does not match this object map')
        if not dest.exists():
            dest.write_bytes(ap)
        write_json(self.out/'volume.json',result)
        print(name, 'XID',tx,'paddr',hex(paddr),'fs_flags',hex(result['fs_flags']),
              'range bytes',sum(r['length'] for r in self.ranges))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--fetch',action='store_true',help='Fetch missing bounded ranges from Apple')
    parser.add_argument('--root',type=Path,default=ROOT)
    parser.add_argument('--output',type=Path,default=OUT)
    parser.add_argument('--container-only',action='store_true',help='Export just the first APFS partition block')
    args = parser.parse_args()
    image = SystemImage(args.root,args.output,args.fetch)
    if args.container_only:
        block=image.container_block()
        print(image.name,'NXSB',uint(block,40),'blocks, XID',uint(block,16))
    else:
        image.resolve()
