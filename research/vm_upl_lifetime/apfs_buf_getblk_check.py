"""Follow the APFS metadata miss into XNU buf_getblk and the buffer hash.

Keep the original missing bufhashtbl pointer, then use a private 64-bucket
software cache. The lock enters the ordinary uncontended spin path.
"""
import argparse
from pathlib import Path

from apfs_device_first_block_check import (ACTORS,B,KC,LIVE,REQUEST,UNIT,
    add_words,compressed,ctor,drive,load,memory,parent,save,select,value)

GETBLK=B+0x8186d00
NEWBUF=B+0x8187aa0
HASH=B+0xab826e0
MASK=HASH-8
MUTEX=B+0xabec310
BUCKETS=B+0x1d280000


def image(k):
    return add_words(k,({},{}),[(0xa6f9ba0,0xa6f9c28),(0xa6f9db4,0xa6f9df8),
        (0x81d10a4,0x81d10b0),(0x8186d00,0x8186e20)])


def prepare(root,cases,k,words):
    """Follow the metadata request up to the first buffer hash read."""
    assert all(c['entry']==REQUEST for c in cases.values())
    call=drive(root/'request',cases,words,k,GETBLK)
    assert not call[-1]['strict'],call[-1]
    for a,c in cases.items():
        x=c['registers'];cells=memory(c['blocks'])
        vp=value(cells,x[21])
        assert value(cells,vp+0x70,2)==3 and x[:6]==[vp,0,UNIT,0,0,0x10]
        assert x[30]==B+0xa6f9c28
        compressed(root/f'getblk-{a}.json.gz',c)
    start=drive(root/'hash',cases,words,k,NEWBUF)
    assert start[-1]['strict']==[[1,B+0x8186d48,HASH,8]],start[-1]
    for a,c in cases.items():
        compressed(root/f'missing-hash-{a}.json.gz',c)
        cells=memory(c['blocks'])
        for addr,n in ((MASK,16),(MUTEX+8,8),(BUCKETS,64*8)):
            assert not any(addr+i in cells for i in range(n))
        parent.dictionary.replace(c,MASK,8,63)
        parent.dictionary.replace(c,HASH,8,BUCKETS)
        ctor.add(c,MUTEX+8,8)
        ctor.add(c,BUCKETS,64*8)
        c['buf_profile']='64 empty hash buckets, unlocked buf_mtx owner word'
    return call,start,vp


def run(args):
    k=KC(args.kernel);words=image(k);reports=[]
    for w in (0,1):
        root=args.output/f'w{w}'
        cases={a:load(args.parent/f'w{w}'/f'cold-{a}.json.gz') for a in ACTORS}
        call,start,vp=prepare(root,cases,k,words)
        miss=drive(root/'empty',cases,words,k,NEWBUF)
        assert not miss[-1]['strict'],miss[-1]
        for a,c in cases.items():
            x=c['registers'];cells=memory(c['blocks'])
            assert x[20]==vp and x[21]==0 and x[22]==(vp>>8)&63
            assert x[26]==BUCKETS and x[28]==0x10 and x[30]==B+0x8186e20
            assert x[0]==c['sp']+0x44 and value(cells,x[0],4)==3
            assert value(cells,MUTEX+8)==value(cells,x[23]+0x4a0,4)|0x30000000
            compressed(root/f'empty-{a}.json.gz',c)
        reports.append(dict(writable=w,call=call,start=start,miss=miss,bucket=x[22],
                            operation='BLK_META',bytes=UNIT))
    status='PASS_APFS_BUF_GETBLK'
    save(args.output/'compact.json',dict(status=status,reports=reports,hardware_input=False))
    print(status,len(reports),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-device-first-block')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-buf-getblk')
    run(p.parse_args())
