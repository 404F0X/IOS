"""Reuse the previously released BQ_EMPTY header for a metadata output."""
import argparse
from pathlib import Path

from apfs_nx_sync_check import (ACTORS,B,BUCKETS,BUFFER,EMPTY,KC,LIVE,MUTEX,
    NEWBUF,add_words,compressed,load,memory,parent,save,select,stop,value)
from apfs_buf_release_check import INVALID
from apfs_buf_store_check import ALLOC,INDEX,STATS
from apfs_nx_resolve_check import replenish

REUSED=B+0x8186e20
MISSES=B+0xab82710
READY=B+0xa6f8d54
OUTPUT=B+0x8185ccc
BACKING=B+0x1dbe0000


def image(k):
    return add_words(k,parent.image(k),[(0x8187aa0,0x8187edc),
        (0x8182538,0x8182f94),(0x8186e20,0x81876ac),
        (0xa6f8d54,0xa6f8ea4),(0x8183000,0x8183018),(0x8181db8,0x8181dd4),
        (0x8181e18,0x8181e4c),(0x8181cc4,0x8181ce0)])


def follow(root,cases,k,words):
    for c in cases.values():
        x=c['registers'];m=memory(c['blocks']);vp=x[20];lbn=x[21]
        bucket=BUCKETS+8*x[22]
        assert c['entry']==NEWBUF and value(m,EMPTY)==value(m,INVALID)==BUFFER
        assert not value(m,bucket) and not value(m,BUFFER+0x68)
        assert value(m,STATS)==value(m,STATS+8)==4096
    reused=stop(root,'reuse',cases,words,k,REUSED)
    for c in cases.values():
        m=memory(c['blocks'])
        assert c['registers'][0]==BUFFER and not value(m,EMPTY) and value(m,EMPTY+8)==EMPTY
        assert not value(m,INVALID) and value(m,BUFFER+0x50,4)&1
    attach=stop(root,'attach',cases,words,k,ALLOC)
    for c in cases.values():
        m=memory(c['blocks'])
        assert c['registers'][:2]==[BUFFER,4096] and not value(m,MUTEX+8)
        assert value(m,bucket)==value(m,vp+0x80)==BUFFER
        assert value(m,BUFFER+8)==bucket and value(m,BUFFER+0x18)==vp+0x80
        assert value(m,BUFFER+0x88)==vp and value(m,BUFFER+0x4c,4)&0x100
        assert value(m,BUFFER+0x70)==value(m,BUFFER+0x78)==lbn
        assert MISSES not in m
        parent.ctor.add(c,MISSES,8)
        replenish(c,INDEX,4096,BACKING,1)
        c['bio_profile']='inherited BQ_EMPTY, one fresh 4 KiB slot, miss counter baseline zero'
    ready=stop(root,'ready',cases,words,k,READY)
    for c in cases.values():
        x=c['registers'];m=memory(c['blocks']);device=x[19];source=x[25]
        assert x[0]==BUFFER and value(m,BUFFER+0x68)==BACKING
        assert value(m,BUFFER+0x58,4)==value(m,BUFFER+0x5c,4)==4096
        assert value(m,MISSES)==1 and value(m,STATS)==8192
        assert source==value(m,device+0x68) and source!=BACKING
        assert value(m,source+8)==65550 and value(m,source+16)==419
        page=bytes(m[source+i] for i in range(4096))
    output=stop(root,'output',cases,words,k,OUTPUT)
    for a,c in cases.items():
        m=memory(c['blocks']);x=c['registers']
        assert x[0]==BUFFER and x[30]==B+0xa6f8ea0
        assert bytes(m[BACKING+i] for i in range(4096))==page
        assert value(m,BUFFER+0xd0)==device
        assert value(m,BUFFER+0x80)&0xffffffffffff==(B+0xa6f8fa8)&0xffffffffffff
        assert value(m,BUFFER+0x4c,4)&0x800902==0x800902
        compressed(root/f'{a}.json.gz',c)
    return dict(reused=reused,attach=attach,ready=ready,output=output,
                buffer=hex(BUFFER),storage=hex(BACKING),copied_bytes=len(page),
                lbn=lbn,oid=65550,xid=419,flags=hex(value(m,BUFFER+0x4c,4)))


def run(args):
    k=KC(args.kernel);words=image(k);reports={}
    for name in ('vm','8g'):
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        reports[name]=r=follow(args.output/name,cases,k,words)
        print(name,r['buffer'],r['copied_bytes'],r['flags'],flush=True)
    status='PASS_APFS_NX_RECYCLE'
    save(args.output/'compact.json',dict(status=status,reports=reports,
         stop=hex(OUTPUT),hardware_input=False,device_completion=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-sync')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-recycle')
    run(p.parse_args())
