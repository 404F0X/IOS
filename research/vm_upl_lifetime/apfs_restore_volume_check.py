"""Exercise the small APFS volume reader against offline 21G101 blocks.

--prepare uses the existing UDIF range cache and lzfse. The C reader gets
only a physical read callback and a volume index, never an OID or mapping.
"""
import argparse
from contextlib import contextmanager
import ctypes as C
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

HERE=Path(__file__).resolve().parent
LIVE=Path('../../sptm-boot-region-transition-live')
BS=4096
Read=C.CFUNCTYPE(C.c_int,C.c_void_p,C.c_uint64,C.POINTER(C.c_ubyte))


class Volume(C.Structure):
    _fields_=[(name,C.c_uint64) for name in (
        'blocks','xid','checkpoint_map','checkpoint','omap','tree','volume_oid',
        'volume_xid','volume_block','fs_flags','incompatible')]+[
        ('tree_types',C.c_uint32*3),('name',C.c_char*256),('superblock',C.c_ubyte*BS)]


def prepare(args,reference):
    sys.path.insert(0,str(HERE.parent/'recovery'))
    from apfs_system_volume import SystemImage,ROOT
    source=SystemImage(ROOT,args.image,False)
    for row in reference['objects']:
        number=row['paddr']
        raw=source.block(number,row['kind'])
        assert source.objects[-1]==row
        path=args.output/f'{number}.block'
        if path.exists():
            assert path.read_bytes()==raw
        else:
            path.write_bytes(raw)
    print('21G101 offline partition blocks',len(source.objects),flush=True)


def read_volume(fn,blocks,index=0,missing=None):
    reads=[]
    @Read
    def read(_,number,destination):
        reads.append(number)
        if number==missing or number not in blocks:return 0
        C.memmove(destination,blocks[number],BS)
        return 1
    out=Volume();last=C.c_uint64()
    C.memset(C.byref(out),0xa5,C.sizeof(out))
    status=fn(read,None,index,C.byref(out),C.byref(last))
    assert reads and reads[-1]==last.value
    if status:
        assert bytes(out)==bytes([0xa5])*C.sizeof(out)
    return status,reads,out


@contextmanager
def reader():
    with TemporaryDirectory() as tmp:
        so=Path(tmp)/'volume.so'
        subprocess.run(['gcc','-std=c11','-Wall','-Wextra','-Werror','-O2','-fPIC',
            '-shared',str(HERE/'apfs_restore_volume.c'),str(HERE/'apfs_nx_select.c'),
            '-o',str(so)],check=True)
        fn=C.CDLL(str(so)).apfs_restore_read_volume
        fn.argtypes=[Read,C.c_void_p,C.c_uint32,C.POINTER(Volume),C.POINTER(C.c_uint64)]
        fn.restype=C.c_int
        yield fn


def run(args,reference,fn):
    blocks={int(p.stem):p.read_bytes() for p in args.output.glob('*.block')}
    assert all(len(b)==BS for b in blocks.values())
    order=[o['paddr'] for o in reference['objects']]
    status,reads,v=read_volume(fn,blocks)
    assert status==0 and reads==order,(status,reads)
    assert [v.checkpoint_map,v.checkpoint,v.omap,v.tree,v.volume_block]==order[1:]
    assert v.xid==v.volume_xid==reference['xid'] and v.blocks==1708544
    assert v.name.decode()==reference['volume'] and v.volume_oid==reference['volume_oid']
    assert v.volume_block==reference['paddr'] and v.fs_flags==reference['fs_flags']
    assert v.incompatible==reference['incompatible_features'] and list(v.tree_types)==reference['tree_types']
    assert bytes(v.superblock)==(args.image/'21G101-APSB.bin').read_bytes()
    for j,paddr in enumerate(order):
        failed,prior,_=read_volume(fn,blocks,missing=paddr)
        assert failed==1 and prior==order[:j+1]
    absent,prior,_=read_volume(fn,blocks,index=1)
    assert absent==5 and prior==order[:3]
    summary=dict(status='PASS_APFS_RESTORE_VOLUME',reads=reads,volume=v.name.decode(),
         object_id=v.volume_oid,xid=v.volume_xid,block=v.volume_block,blocks=v.blocks,
         tree_types=list(v.tree_types),fs_flags=v.fs_flags,incompatible=v.incompatible,
         missing_block_controls=len(order),empty_volume_slot=1,bytes_compared=BS,
         input='cached 21G101 Apple_APFS partition objects')
    (args.output/'compact.json').write_text(json.dumps(summary,indent=2)+'\n')
    print(summary['status'],reads,summary['volume'],v.xid,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--prepare',action='store_true')
    p.add_argument('--image',type=Path,default=LIVE/'apfs-volume-image')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-restore-volume')
    args=p.parse_args()
    args.output.mkdir(parents=True,exist_ok=True)
    ref=json.loads((args.image/'volume.json').read_text())
    assert ref['build']=='21G101'
    if args.prepare:
        prepare(args,ref)
    else:
        with reader() as fn:
            run(args,ref,fn)
