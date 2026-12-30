"""Run nx_unmount on the still-registered software device.

Use the original allocations for the transaction, its buffers, the tree
and the device. A free-site view borrows the allocation's published zone
and stats only when both fixups, flags and size identify the same type.
"""
import argparse
from pathlib import Path

import apfs_nx_unwind_check as device
import apfs_nx_volume_registered_check as prior
from apfs_device_buffers_check import APFS_BYTES,GROUP,IO_BYTES,ZONE_BASE
from apfs_nx_transaction_check import chain
from apfs_nx_volume_registered_check import (ACTORS,B,KC,LIVE,LOCK,NX_UNMOUNT,
    add_words,compressed,load,memory,parent,read,save,select,stop,value)

TREE_CASE=B+0xa7f06dc
CACHE_CLOSE=B+0xa7f1064
SPANS=[(0xa7edb24,0xa7edf80),(0xa770000,0xa7700c4),
        (0xa80c55c,0xa80c8c4),(0xa80c8c4,0xa80ca6c),(0xa80f014,0xa80f1f0),
        (0xa80f4fc,0xa80f694),(0x802bc84,0x802bcec),(0x815b5a0,0x815b5ac),
        (0xa80f340,0xa80f348),(0xa7e2958,0xa7e2bc8),(0xa7efdec,0xa7effb4),
        (0xa6fab4c,0xa6fad0c),(0x85ed510,0x85ed560),(0x8188e70,0x8188f44)]


def image(k):
    return add_words(k,prior.image(k),SPANS)


def free_view(c,k,m,source,dest,size):
    fixes=parent.limits.fixups(k)
    for off in (16,32):
        assert fixes[source+off]['target']==fixes[dest+off]['target']
    assert all(dest+i not in m for i in range(16))
    raw=parent.declare(c,k,dest+40,8)
    assert raw==read(m,source+40,8)
    assert int.from_bytes(raw[4:],'little')&0xfffff8==size
    zone=value(m,source)
    assert value(m,zone+0x34,2)==size
    for off in (0,8):
        parent.dictionary.replace(c,dest+off,8,value(m,source+off))
    c.setdefault('nx_free_views',[]).append(dict(alloc=hex(source),free=hex(dest),
        size=size,zone=hex(zone),stats=hex(value(m,source+8))))


def slots(m,index,free=True):
    cache=value(m,ZONE_BASE+index*0xc0+64)
    base=value(m,cache+(16 if free else 8))
    count=value(m,cache+(6 if free else 4),2)
    return [value(m,base+i*8) for i in range(count)]


def follow(root,cases,k,words):
    first=cases['target'];first_sp=first['sp'];m=memory(first['blocks']);nx=first['registers'][0]
    tx=value(m,nx+0xd8);items,pages=chain(m,tx)
    reaper=value(m,nx+0xf0);ref=value(m,reaper+24);tree=value(m,nx+0x118)
    dev=value(m,nx+0xc8);fx=value(m,nx+0x368);group=value(m,GROUP)
    node=value(m,LOCK+16);cache=value(m,nx+0xd0)
    old=value(m,APFS_BYTES);io=value(m,IO_BYTES)
    assert first['entry']==NX_UNMOUNT and value(m,tx+16)==424 and not value(m,tx+24,4)
    assert len(items)==4 and len(pages)==len(set(pages))==8
    assert read(m,value(m,dev+0x560),8)==b'disk0s1\0'
    buffers=[value(m,dev+i) for i in (0x68,0x90)]
    stages={}
    for c in cases.values():
        before=memory(c['blocks'])
        assert chain(before,tx)==(items,pages)
        for a,d,n in ((0x7f6bd70,0x7f6bdb0,56),(0x7f6f970,0x7f6f9f0,144),
                      (0x7f6f8f0,0x7f6fa30,232)):
            free_view(c,k,before,B+a,B+d,n)
    stages['defrag']=stop(root,'defrag',cases,words,k,B+0xa7edbdc)
    for c in cases.values():
        cur=memory(c['blocks'])
        assert not value(cur,nx+0x368) and slots(cur,667)==[fx]
        assert not any(read(cur,fx,56)) and value(cur,APFS_BYTES)==old-56
    stages['reaper']=stop(root,'reaper',cases,words,k,B+0xa7edbe4)
    for c in cases.values():
        cur=memory(c['blocks'])
        assert not value(cur,nx+0xf0) and value(cur,ref)==value(m,ref)-(1<<40)
        assert value(cur,ref)==1<<38 and value(cur,APFS_BYTES)==old-56
    stages['closing']=stop(root,'closing',cases,words,k,B+0xa80f014)
    for c in cases.values():
        assert c['registers'][:2]==[nx,8] and value(memory(c['blocks']),tx+24,4)==1
    stages['ready']=stop(root,'ready',cases,words,k,B+0xa7edc30)
    for c in cases.values():assert not c['registers'][0]
    stages['dispose']=stop(root,'dispose',cases,words,k,B+0xa80c55c)
    for c in cases.values():assert c['registers'][:3]==[nx,tx,4096]
    stages['buffers']=stop(root,'buffers',cases,words,k,B+0xa7edde4)
    for c in cases.values():
        cur=memory(c['blocks'])
        assert value(cur,tx+24,4)==1 and slots(cur,686)==items
        assert value(cur,APFS_BYTES)==old-33400 and value(cur,IO_BYTES)==io-32768
        # The first five frees complete the old free magazine, which
        # then changes roles. The final three go to the other magazine.
        assert slots(cur,655,False)==slots(m,655)+pages[:5]
        assert slots(cur,655)==slots(m,655,False)+pages[5:]
        assert all(not any(read(cur,p,4096)) for p in pages)
        assert all(not any(read(cur,p,144)) for p in items)
    stages['manager']=stop(root,'manager',cases,words,k,B+0xa7ede0c)
    for c in cases.values():
        cur=memory(c['blocks'])
        assert value(cur,APFS_BYTES)==old-33632 and value(cur,group+16,4)==value(m,group+16,4)-2
        assert slots(cur,685)==[tx] and not any(read(cur,tx,232))
    stages['tree-case']=stop(root,'tree-case',cases,words,k,B+0xa7ede54,[1,B+0xa7f0554,TREE_CASE,4])
    for c in cases.values():
        assert c['registers'][:3]==[tree,0x88000002,0x110]
        entry=parent.declare(c,k,TREE_CASE,4)
        assert B+0xa7f0558+int.from_bytes(entry,'little',signed=True)==B+0xa7f0564
    stages['tree']=stop(root,'tree',cases,words,k,B+0xa7ede54)
    for c in cases.values():
        cur=memory(c['blocks'])
        assert value(cur,APFS_BYTES)==old-38000 and not value(cur,value(m,tree+24))
        assert not any(read(cur,tree,0x110))
    stages['device-view']=stop(root,'device-view',cases,words,k,B+0xa7ede80,
        [1,B+0x85eced4,device.DEVICE_FREE_VIEW,8])
    for c in cases.values():
        cur=memory(c['blocks'])
        assert c['registers'][:2]==[device.DEVICE_FREE_VIEW,dev]
        assert slots(cur,659)[-2:]==buffers
        assert value(cur,APFS_BYTES)==old-38000-32768-8
        free_view(c,k,cur,device.DEVICE_ALLOC_VIEW,device.DEVICE_FREE_VIEW,0x568)
    device.device_stock(cases,dev)
    stages['device']=stop(root,'device',cases,words,k,B+0xa7ede80)
    for c in cases.values():
        cur=memory(c['blocks'])
        assert slots(cur,672)==[dev] and not any(read(cur,dev,0x568))
        assert value(cur,APFS_BYTES)==old-72160 and value(cur,IO_BYTES)==io-65544
    stages['cache']=stop(root,'cache',cases,words,k,CACHE_CLOSE)
    for a,c in cases.items():
        cur=memory(c['blocks'])
        assert c['registers'][0]==cache and c['registers'][30]==B+0xa71bdec
        assert c['sp']==first_sp and value(cur,LOCK+16)==node
        assert value(cur,node+24,4)==0x46000000
        compressed(root/f'{a}.json.gz',c)
    return dict(stages=stages,xid=424,container=hex(nx),transaction=hex(tx),
        nodes=list(map(hex,items)),buffers=list(map(hex,pages)),defrag=hex(fx),
        reaper=hex(reaper),tree=hex(tree),device=hex(dev),device_buffers=list(map(hex,buffers)),
        released_apfs_bytes=[56,33400,33632,38000,72160],released_io_bytes=65544,
        cache=hex(cache),stop=hex(CACHE_CLOSE),vfs_returned=False)


def run(args):
    k=KC(args.kernel);words=image(k);reports={}
    for name in ('vm','8g'):
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        reports[name]=r=follow(args.output/name,cases,k,words)
        print(name,r['released_apfs_bytes'],r['stop'],flush=True)
    status='PASS_APFS_NX_VOLUME_DETACH'
    save(args.output/'compact.json',dict(status=status,reports=reports,hardware_input=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-volume-registered')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-volume-detach')
    run(p.parse_args())
