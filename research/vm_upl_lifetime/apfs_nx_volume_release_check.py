"""Replay the unmount cleanup after the failed VFS eligibility decision.

Carry the original media error through the wakeup and release path. The
current 64-slot table supplies the event hash; only a missing event slot
gets the same explicit empty queue as for the earlier transaction.
"""
import argparse
from pathlib import Path
from uuid import UUID

import apfs_nx_volume_unwind_check as prior
import vnode_wakeup_input as waitq
from apfs_nx_volume_unwind_check import (ACTORS,B,KC,LIVE,UNMOUNT,add_words,
    compressed,load,memory,parent,read,save,select,stop,value)

CLOSED=B+0xa7c8528
SYNC=B+0xa159188
SYNC_RESULT=B+0xa15d498
ERRNO=B+0xa7c85e0
AWAKE=B+0xa7c869c
REMOVE=B+0xa72dacc
UUID_INIT=B+0x85bf7f0
UUID_STRING=B+0xa72db48
META=B+0xaba1990


def image(k):
    return add_words(k,prior.image(k),waitq.SPANS+[(0xa7c69dc,0xa7c6a5c),(0xa7c7a64,0xa7c7d80),(0xa7cbef8,0xa7cc118),
        (0xa6ec4b0,0xa6ec504),(0xa6fc89c,0xa6fc8f8),(0xa7cbe34,0xa7cbef8),
        (0x8497994,0x8497a28),(0x81858fc,0x8185ccc),(0x81a13a4,0x81a157c),
        (0xa6f88b8,0xa6f8ad0),(0x81d0c30,0x81d0c90),(0x81d3100,0x81d3250),
        (0x81dfc80,0x81dfdcc),(0x80909d4,0x8090a64),(0xa159188,0xa1592c0),
        (0x81d0db0,0x81d0e60),(0xa7e8bb0,0xa7e8d84),(0xa7e7bd4,0xa7e7da4),
        (0xa705a88,0xa705c68),(0xa7e810c,0xa7e8608),(0x8471450,0x8471460),(0xa72dacc,0xa72dcd8)])


def follow(root,cases,k,words):
    first=cases['target'];vol=first['registers'][0];m=memory(first['blocks'])
    nx=value(m,vol+0xd0);header=value(m,nx+0xc0)
    uuid=UUID(bytes=read(m,header+0x48,16))
    ref=value(m,vol+0x18);held=value(m,ref)
    event=vol+0x120;stamp=value(m,vol+0x148)
    assert first['entry']==UNMOUNT and stamp and value(m,event)==0x800
    assert not value(m,vol+0x354,4) and value(m,vol+0x3a8,4)==0x1000000
    stages={}
    stages['closed']=stop(root,'closed',cases,words,k,CLOSED)
    for c in cases.values():
        cur=memory(c['blocks'])
        assert value(cur,event)==0x800 and value(cur,vol+0x148)==stamp
    stages['sync']=stop(root,'sync',cases,words,k,SYNC)
    for c in cases.values():
        cur=memory(c['blocks']);media=c['registers'][0]
        assert value(cur,event)==0xa00 and not value(cur,media+0xb0,4)
        assert c['registers'][1:5]==[0,0,0,0] and c['registers'][30]==SYNC_RESULT
    stages['not-open']=stop(root,'not-open',cases,words,k,SYNC_RESULT)
    for c in cases.values():assert c['registers'][0]==0xe00002cd
    stages['errno']=stop(root,'errno',cases,words,k,ERRNO)
    for c in cases.values():
        assert c['registers'][0]==13 and value(memory(c['blocks']),vol+0x148)==stamp
    assert value(m,B+0x79d3a60)==waitq.TABLE and value(m,B+0x79d3a68,4)==64
    slot=waitq.TABLE+24*(waitq.event_hash(event)&63)
    stages['waitq']=stop(root,'waitq',cases,words,k,AWAKE,[1,B+0x8082c24,slot+5,1])
    for c in cases.values():
        cur=memory(c['blocks'])
        assert c['registers'][:2]==[slot,event] and not value(cur,vol+0x148)
        assert value(cur,event)==0x200 and not value(cur,vol+0x1f60)
        assert not any(slot+i in cur for i in range(24))
        previous=c.pop('vnode_wakeup_input')
        waitq.inventory(c,event,AWAKE)
        c['volume_wakeup_input']=c.pop('vnode_wakeup_input')
        c['vnode_wakeup_input']=previous
        assert int(c['volume_wakeup_input']['queue'],0)==slot
    stages['awake']=stop(root,'awake',cases,words,k,AWAKE)
    for c in cases.values():
        cur=memory(c['blocks'])
        assert c['registers'][0]==48 and value(cur,vol+0x3a8,4)==0x1000000
        assert not value(cur,slot+8,16) and value(cur,ref)==held
    stages['remove']=stop(root,'remove',cases,words,k,REMOVE)
    for c in cases.values():
        cur=memory(c['blocks'])
        assert c['registers'][:2]==[nx,vol] and not value(cur,vol+0x3a8,4)
        assert not value(cur,vol+0x370,16) and not value(cur,vol+0x2170)
    stages['uuid']=stop(root,'uuid',cases,words,k,UUID_INIT)
    for c in cases.values():
        cur=memory(c['blocks']);p=c['registers'][0]
        assert p==c['sp'] and UUID(read(cur,p,36).decode())==uuid and not value(cur,p+36,1)
    stages['class']=stop(root,'class',cases,words,k,UUID_STRING,[1,B+0x85bf80c,META,8])
    for a,c in cases.items():
        assert c['registers'][0]==META and value(memory(c['blocks']),ref)==held
        compressed(root/f'{a}.json.gz',c)
    return dict(stages=stages,volume=hex(vol),container=hex(nx),media=hex(media),
        sync_result=hex(0xe00002cd),sync_errno=13,flags=[0x800,0xa00,0x200],
        event=hex(event),queue=hex(slot),wake_result=48,stamp=0,device=0,
        container_uuid=str(uuid),vfs_returned=False)


def run(args):
    k=KC(args.kernel);words=image(k);reports={}
    for name in ('vm','8g'):
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        reports[name]=r=follow(args.output/name,cases,k,words)
        print(name,r['container_uuid'],r['flags'],r['sync_errno'],flush=True)
    status='PASS_APFS_NX_VOLUME_RELEASE'
    save(args.output/'compact.json',dict(status=status,reports=reports,hardware_input=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-volume-unwind')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-volume-release')
    run(p.parse_args())
