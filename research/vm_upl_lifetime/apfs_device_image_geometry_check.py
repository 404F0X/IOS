"""Use the restore partition length as the IOMedia size in a separate run.

Recompute the block-count ioctl and project the per-actor size and published
count before the first use in dev_init:306. The earlier registry, allocations
and line 303 are shared, without carrying forward the old block count.
"""
import argparse
import ctypes as C
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

import apfs_device_count_check as count
import apfs_device_first_block_check as first
import apfs_device_log_check as log
import apfs_device_return_check as returned
from apfs_media_return_check import (ACTORS,B,HERE,KC,LIVE,compressed,limits,
    load,memory,parent,save,select,value)
from apfs_name_select_check import put


def read_count(root,k,args,lib,size):
    words=select.source(k,root,count.SPANS)
    cases={a:count.inputs(args.geometry,a,k,512,size) for a in ACTORS}
    execute=count.caller.joined_reference(words,lib.apfs_device_count_reference)
    pair,_=count.caller.outer.stage(root,'count',cases,words,lib,execute,count.END)
    for row in pair.values():
        assert not row['strict'] and row['stop']==count.END
        cells=memory(row['blocks'])
        assert value(cells,count.MEDIA+count.SIZE_OFFSET)==size
        assert value(cells,count.mount.SLOT+0x510)==size//512
        assert [op for op in row['accesses'] if op[1]==B+0xa159930]==[
            ['r',B+0xa159930,count.MEDIA+count.SIZE_OFFSET,8,size.to_bytes(8,'little').hex()]]
    return pair


def run(args,lib):
    k=KC(args.kernel);root=args.output;root.mkdir(parents=True,exist_ok=True)
    _,source=first.restore_block()
    size=source['blocks']*first.UNIT
    pair=read_count(root,k,args,lib,size)
    cases={a:load(args.parent/f'first-{a}.json.gz') for a in ACTORS}
    for a,c in cases.items():
        assert c['entry']==log.FIRST and c['registers'][19]==count.mount.SLOT
        cells=memory(c['blocks'])
        assert value(cells,count.MEDIA+count.SIZE_OFFSET)==c['media_bytes']
        assert value(cells,count.mount.SLOT+0x510)==c['media_bytes']//512
        put(c,count.MEDIA+count.SIZE_OFFSET,size)
        n=count.attach(c,root,count.mount.SLOT,count.mount.ALT,a,'count')
        assert n==source['blocks']*8
        c.update(media_bytes=size,hardware_media_source='21G101 restore partition length, software IOMedia')
        c['architecture']['cntvctss_el0']+=24
    second=log.drive(root/'log',cases,log.image(k),k,log.SECOND)
    assert not second[-1]['strict'],second[-1]
    for c in cases.values():
        assert f'block size 512 block count {n} features 0 internal ' in log.message(c)
    words=first.add_words(k,({},{}),[(0xa6fab24,0xa6fab4c),
        (0xa7eb128,0xa7eb12c),(0xa7eb2e8,0xa7eb35c)])
    results,record=returned.compare(cases,words,lib.apfs_device_constructor_return,
                                     512,False,expected_count=n)
    assert record['normalized_count']==source['blocks'] and record['unrepresented_bytes']==0
    for a,r in results.items():
        parent.resume(cases[a],r)
        assert cases[a]['registers'][27]==size
        compressed(root/f'geometry-{a}.json.gz',cases[a])
    io=first.image(k)
    allocation=first.allocate(root,cases,k,io,1)
    hit=first.warm(root,cases,k,io)
    for c in cases.values():
        cells=memory(c['blocks']);x=c['registers']
        assert value(cells,x[19]+0x28)==value(cells,x[24]+0x510)==source['blocks']
        assert x[27]==value(cells,count.MEDIA+count.SIZE_OFFSET)==size
    status='PASS_APFS_DEVICE_IMAGE_GEOMETRY'
    save(root/'compact.json',dict(status=status,source=source,bytes=size,logical_blocks=n,
         ioctl_words=pair['target']['instructions'],log=second,reblock=record,
         allocation=allocation,cached=hit,hardware_input=False))
    print(status,n,source['blocks'],size,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-device-log/w1')
    p.add_argument('--geometry',type=Path,default=LIVE/'apfs-device-geometry')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-device-image-geometry')
    args=p.parse_args()
    with TemporaryDirectory() as tmp:
        so=Path(tmp)/'image-geometry.so'
        subprocess.run(['gcc','-std=c11','-Wall','-Wextra','-Werror','-O2','-fPIC',
            '-shared','-Wl,--no-undefined',*[str(HERE/(u+'.c')) for u in limits.UNITS],
            '-o',str(so)],check=True)
        run(args,C.CDLL(str(so)))
