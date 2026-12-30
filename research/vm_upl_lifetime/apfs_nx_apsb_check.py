"""Read the root leaf, resolve OID 1026 and compare the returned APSB page."""
import argparse
from pathlib import Path

import apfs_nx_resolve_check as resolve
from apfs_nx_resolve_check import (ACTORS,B,BLOCK,KC,LIVE,READ,add_words,
    compressed,load,memory,parent,prior,save,select,stop,value)

MAPPED=B+0xa7f78e4
VERIFIED=B+0xa7f6d20


def image(k):
    return add_words(k,resolve.image(k),[(0xa7fc2ac,0xa7fc2b4)])


def follow(root,cases,k,words,leaf,page):
    for c in cases.values():
        x=c['registers'];m=memory(c['blocks']);dev=x[0];tree=x[19];buf=x[3]
        assert c['entry']==READ and x[1:3]==[65540,1]
        assert bytes(m[value(m,dev+0x68)+BLOCK+i] for i in range(BLOCK))==leaf
        # The subtype 11 dispatch reads the first relative entry in __text.
        parent.declare(c,k,B+0xa7f3b80,4)
    mapped=stop(root,'mapped',cases,words,k,MAPPED)
    for c in cases.values():
        x=c['registers'];m=memory(c['blocks']);volume=x[19];dest=value(m,volume+0x38)
        assert x[0]==0 and bytes(m[buf+i] for i in range(BLOCK))==leaf
        assert value(m,tree+0x80)==65540 and value(m,tree+0x100)==B+0xa7fb2e8
        assert value(m,volume+0x70)==1026 and value(m,volume+0x80)==65537
        assert value(m,c['sp']+0x50)==423 and value(m,x[29]-0x54,4)==0
    read=stop(root,'read',cases,words,k,READ)
    for c in cases.values():
        x=c['registers']
        assert x[:6]==[dev,65537,1,dest,0,1]
        prior.warm(c,dev,65537,page)
    copied=stop(root,'copied',cases,words,k,cases['target']['registers'][30])
    for c in cases.values():
        m=memory(c['blocks'])
        assert c['registers'][0]==0 and bytes(m[dest+i] for i in range(BLOCK))==page
    verified=stop(root,'verified',cases,words,k,VERIFIED)
    for a,c in cases.items():
        m=memory(c['blocks']);x=c['registers']
        assert x[0]==0 and value(m,dest+8)==1026 and value(m,dest+16)==423
        assert bytes(m[dest+i] for i in range(BLOCK))==page
        compressed(root/f'{a}.json.gz',c)
    return dict(mapped=mapped,read=read,copied=copied,verified=verified,
                tree=hex(tree),volume=hex(volume),data=hex(dest),
                oid=1026,xid=423,block=65537,bytes_compared=BLOCK)


def run(args):
    k=KC(args.kernel);words=image(k);reports={}
    leaf=(args.source/'65540.block').read_bytes()
    page=(args.source/'65537.block').read_bytes()
    assert len(page)==len(leaf)==BLOCK and page[32:36]==b'APSB'
    assert args.model.read_bytes()==page
    for name in ('vm','8g'):
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        reports[name]=r=follow(args.output/name,cases,k,words,leaf,page)
        print(name,r['oid'],r['xid'],r['block'],r['bytes_compared'],flush=True)
    status='PASS_APFS_NX_APSB'
    save(args.output/'compact.json',dict(status=status,reports=reports,
         stop=hex(VERIFIED),hardware_input=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-resolve')
    p.add_argument('--source',type=Path,default=LIVE/'apfs-restore-volume')
    p.add_argument('--model',type=Path,default=LIVE/'apfs-nx-volume/selected-APSB.bin')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-apsb')
    run(p.parse_args())
