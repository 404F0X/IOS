"""Check a hand-written range leaf against all four emitted page states."""
import argparse
import ctypes as C
import gzip
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

HERE=Path(__file__).resolve().parent
LIVE=Path('../../sptm-boot-region-transition-live')
Page=C.c_ubyte*4096


def snapshot(path):
    with gzip.open(path) as f:c=json.load(f)
    cells={base['address']+i:v for base in c['blocks']
           for i,v in enumerate(bytes.fromhex(base['data']))}
    def raw(a,n):return bytes(cells[a+i] for i in range(n))
    def value(a,n=8):return int.from_bytes(raw(a,n),'little')
    return c['registers'],raw,value


def compare(root,name,lib):
    x,_,value=snapshot(root/'apfs-nx-checkpoint'/name/'target.json.gz')
    cache=value(x[0]+0xd0)
    oid=value(cache+0x190)
    nx=x[23]
    size=value(nx+0x28)
    ranges=[(0,1),(value(nx+0x70),value(nx+0x68,4)),(value(nx+0x78),value(nx+0x6c,4))]
    x,raw,value=snapshot(root/'apfs-nx-range-root'/name/'target.json.gz')
    page=value(x[0]+0x38)
    buf=Page()
    lib.apfs_nx_range_init(buf,oid)
    assert bytes(buf)==raw(page,4096)
    for label,(start,count) in zip(('first','descriptor','data'),ranges,strict=True):
        assert lib.apfs_nx_range_add(buf,size,start,count)==0
        _,raw,value=snapshot(root/'apfs-nx-range-insert'/name/f'{label}-target.json.gz')
        expected=raw(page,4096)
        assert bytes(buf)==expected,(name,label,[i for i,v in enumerate(buf) if v!=expected[i]][:12])
    unchanged=bytes(buf)
    for start,count,code in ((0,1,17),(ranges[1][0]-1,2,17),(ranges[2][0]+1,1,17),
                             (size,1,22),(size-1,2,22)):
        assert lib.apfs_nx_range_add(buf,size,start,count)==code and bytes(buf)==unchanged
    assert lib.apfs_nx_range_add(buf,size,1,1)==0
    return dict(oid=oid,inputs=ranges,bytes_compared=4*4096,free_after_three=value(page+46,2),
                initialized_and_inserted_pages=4,unchanged_failure_controls=5,adjacent_accepted=True)


def run(args):
    with TemporaryDirectory() as tmp:
        so=Path(tmp)/'range-leaf.so'
        subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',
                        str(HERE/'apfs_nx_range_leaf.c'),'-o',str(so)],check=True)
        lib=C.CDLL(str(so));ptr=C.POINTER(C.c_ubyte)
        lib.apfs_nx_range_init.argtypes=[ptr,C.c_uint64]
        lib.apfs_nx_range_init.restype=None
        lib.apfs_nx_range_add.argtypes=[ptr]+[C.c_uint64]*3
        lib.apfs_nx_range_add.restype=C.c_int
        reports={name:compare(args.parent,name,lib) for name in ('vm','8g')}
    args.output.mkdir(parents=True,exist_ok=True)
    status='PASS_APFS_NX_RANGE_LEAF'
    (args.output/'compact.json').write_text(json.dumps(dict(status=status,reports=reports,
        hardware_input=False),indent=2)+'\n')
    print(status,[r['bytes_compared'] for r in reports.values()])


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--parent',type=Path,default=LIVE)
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-range-leaf')
    run(p.parse_args())
