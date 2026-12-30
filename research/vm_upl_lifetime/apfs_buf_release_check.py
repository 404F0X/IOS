"""Follow a completed XNU metadata buffer back through the APFS read.

Check that the bytes reach the caller before invalidation, the storage is
detached before kheap_free, and the header returns to BQ_EMPTY, not BQ_META.
"""
import argparse
from pathlib import Path

from apfs_buf_incore_check import (BUFFER,BUSY,END as ENTRY,INCORE,MUTEX,QUEUE)
from apfs_buf_store_check import INDEX,ZONE
from apfs_device_first_block_check import (ACTORS,B,HEADER,KC,LIVE,UNIT,add_words,
    compressed,ctor,drive,load,memory,parent,restore_block,save,select,value)
from apfs_name_select_check import put

RELEASE=B+0x818418c
FREE=B+0x80271b4
BIO=B+0x7a66ef0
INVALID=B+0xab826e8
EMPTY=B+0xabec360
NEEDED=B+0xabec3b8


def image(k):
    return add_words(k,parent.image(k),[(0xa6f9c28,0xa6f9c64),(0xa6f9d20,0xa6f9d44),
        (0xa6f9df8,0xa6f9e0c),(0xa6f9fd4,0xa6fa018),(0xa6f99f0,0xa6f9a6c),
        (0xa7eb390,0xa7eb3a4),(0x81817e8,0x8181828),(0x8181acc,0x8181af0),
        (0x8181bb4,0x8181bc0),(0x8181c98,0x8181cc4),(0x8181db8,0x8181dd4),
        (0x8187f64,0x818808c),(0x818418c,0x8184a30)])


def consume(root,cases,k,words,block):
    before=memory(cases['target']['blocks'])
    data=value(before,BUFFER+0x68)
    dst=value(before,cases['target']['sp']+0xa0+0xc0+0x60)
    assert data!=dst and not any(before[dst+i] for i in range(UNIT))
    assert bytes(before[data+i] for i in range(UNIT))==block
    copy=drive(root/'copy',cases,words,k,RELEASE)
    assert not copy[-1]['strict'],copy[-1]
    for a,c in cases.items():
        cells=memory(c['blocks'])
        assert c['registers'][0]==BUFFER and c['registers'][30]==B+0xa6f9a34
        assert value(cells,BUFFER+0x4c,4)==0x8070101 and value(cells,BUFFER+0x50,4)==1
        assert value(cells,BUFFER+0x68)==data and value(cells,BUFFER+0x58,4)==UNIT
        assert bytes(cells[dst+i] for i in range(UNIT))==block
        compressed(root/f'copied-{a}.json.gz',c)
    detach=drive(root/'detach',cases,words,k,FREE)
    assert not detach[-1]['strict'],detach[-1]
    for a,c in cases.items():
        cells=memory(c['blocks'])
        assert c['registers'][:3]==[BIO,data,UNIT]
        assert value(cells,BUFFER+0x68)==value(cells,BUFFER+0x58,4)==0
        assert value(cells,BUSY,4)==1 and value(cells,BUFFER+0x50,4)==1
        compressed(root/f'detached-{a}.json.gz',c)
    return dict(copy=copy,detach=detach,source=hex(data),destination=hex(dst))


def release(root,cases,k,words,block):
    cells=memory(cases['target']['blocks'])
    bucket=value(cells,BUFFER+8);vlist=value(cells,BUFFER+0x18)
    assert value(cells,bucket)==value(cells,vlist)==BUFFER
    cache=value(cells,ZONE+0x40)
    assert value(cells,cache+6,2)==0
    freed=drive(root/'free',cases,words,k,HEADER)
    assert freed[-1]['strict']==[[1,B+0x8184904,INVALID,8]],freed[-1]
    for a,c in cases.items():
        cells=memory(c['blocks'])
        stats=c['metadata_stats'];data=c['metadata_data']
        assert value(cells,stats)==value(cells,stats+8)==UNIT
        assert value(cells,cache+4,2)==6 and value(cells,cache+6,2)==1
        assert value(cells,value(cells,cache+16))==data
        assert not any(cells[data+j] for j in range(UNIT))
        assert value(cells,bucket)==value(cells,vlist)==value(cells,BUFFER+0x88)==0
        assert value(cells,BUFFER+0x10)==0x87654321
        compressed(root/f'missing-invalid-{a}.json.gz',c)
        for addr,n in [(INVALID,8),(EMPTY,16),(NEEDED,4)]:
            assert not any(addr+j in cells for j in range(n))
            ctor.add(c,addr,n)
        put(c,EMPTY+8,EMPTY)
        c['buffer_lists']='invalhash and BQ_EMPTY initially empty, no waiters'
    queued=drive(root/'requeue',cases,words,k,HEADER)
    assert not queued[-1]['strict'],queued[-1]
    for a,c in cases.items():
        x=c['registers'];cells=memory(c['blocks'])
        assert x[:3]==[x[19],UNIT,0] and x[30]==B+0xa7eb3a4
        assert bytes(cells[x[19]+i] for i in range(UNIT))==block
        assert value(cells,BUFFER+0x48,4)==3 and value(cells,BUFFER+0x50,4)==0
        assert value(cells,BUSY,4)==value(cells,MUTEX+8)==value(cells,QUEUE)==0
        assert value(cells,INCORE)==1 and value(cells,QUEUE+8)==QUEUE
        assert value(cells,INVALID)==value(cells,EMPTY)==BUFFER
        assert value(cells,BUFFER+8)==INVALID and value(cells,BUFFER+0x28)==EMPTY
        assert value(cells,EMPTY+8)==BUFFER+0x20 and value(cells,BUFFER+0x20)==0
        assert value(cells,BUFFER+0x4c,4)==0x70001
        assert value(cells,x[24]+0x7c,4)==value(cells,x[24]+0xa4,4)==0
        compressed(root/f'hit-{a}.json.gz',c)
    return dict(free=freed,requeue=queued,empty_queue=hex(EMPTY),invalid_hash=hex(INVALID),
                zone=INDEX,zone_free_count=1,allocated_bytes=UNIT,freed_bytes=UNIT,cleared=UNIT)


def run(args):
    root=args.output;k=KC(args.kernel);words=image(k)
    cases={a:load(args.parent/f'{a}.json.gz') for a in ACTORS}
    assert all(c['entry']==ENTRY and c['registers'][0]==BUFFER for c in cases.values())
    block,source=restore_block()
    copy=consume(root,cases,k,words,block)
    done=release(root,cases,k,words,block)
    status='PASS_APFS_BUF_RELEASE'
    save(root/'compact.json',dict(status=status,copy=copy,release=done,source=source,
         hardware_input=False,stop=hex(HEADER),bytes=UNIT))
    print(status,hex(HEADER),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-buf-incore')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-buf-release')
    run(p.parse_args())
