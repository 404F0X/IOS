"""Follow a zero-byte asynchronous write through XNU and the APFS callout.

Keep the error in the completed buf distinct from the return value of the
asynchronous submission. Track the zone slot originally handed to allocbuf
and the same header and caller frames through the next APFS window.
"""
import argparse
from pathlib import Path

import apfs_nx_descriptor_release_check as prior
from apfs_nx_descriptor_release_check import (ACTORS,B,BIODONE,BUFFER,KC,LIVE,
    add_words,compressed,load,memory,parent,read,save,select,stop,value)
from apfs_buf_release_check import BIO,BUSY,EMPTY,FREE,INVALID,RELEASE
from apfs_buf_store_check import INDEX,STATS,ZONE
from apfs_nx_sync_check import SEND

CLOCK_MODE=B+0xabed498
CALLBACK=B+0xa6f8fa8
REMOVE=B+0xa6f8ec4
DISK=B+0xa15d19c
DISPATCH=B+0x81df470
APFS=B+0xa6f8a84
WINDOW=B+0xa6f8948


def image(k):
    return add_words(k,prior.image(k),[(0x81837a4,0x8183c20),(0x81e3700,0x81e37d4),
        (0x81da440,0x81da758),(0x81a15f4,0x81a1738),(0x8181814,0x8181828),
        (0x8181acc,0x8181af0),(0xa6f88b8,0xa6f8d54),(0xa6f8ea0,0xa6f9064),
        (0x818418c,0x8184cd8),(0x81df000,0x81df988),(0x81876ac,0x8187aa0),
        (0x8185ccc,0x8185d4c),(0x848e0d4,0x848e124)])


def data_slot(c):
    m=memory(c['blocks']);data=value(m,BUFFER+0x68)
    assert value(m,BUFFER+0x58,4)==value(m,BUFFER+0x5c,4)==4096
    assert value(m,data+8)==65550 and value(m,data+16)==419
    meta=value(m,B+0x79d3b18)+((data>>14)&0xffffffff)*16
    assert value(m,meta,2)&0x3ff==INDEX and value(m,ZONE+52,2)==4096
    assert any(r['base']==hex(data) and r['index']==INDEX and r['count']==1
               for r in c['nx_extra_slots'])
    return data


def follow(root,cases,k,words):
    first=cases['target'];m=memory(first['blocks']);data=data_slot(first)
    device=value(m,BUFFER+0xd0);vp=value(m,BUFFER+0x88)
    cache=value(m,ZONE+0x40);count=value(m,cache+6,2)
    bucket=value(m,BUFFER+8);caller_sp=first['sp']
    assert value(m,device)==vp and value(m,vp+0xac,4)==1
    assert value(m,bucket)==value(m,vp+0x80)==BUFFER
    assert value(m,STATS)==8192 and value(m,STATS+8)==4096
    assert value(m,device+0x2c,4)==value(m,device+0xc0)==1 and not value(m,device+0x30,4)
    lbn=value(m,BUFFER+0x78);sector=value(m,device+0x4f0,4);unit=value(m,device+0x4f4,4)
    block=lbn*sector//unit
    assert (lbn,sector,unit,block)==(524400,512,4096,65550) and value(m,device+0xb8)==block
    for c in cases.values():
        cur=memory(c['blocks']);x=c['registers']
        assert c['entry']==BIODONE and x[0]==BUFFER and x[30]==DISK
        assert data_slot(c)==data and value(cur,BUFFER+0x80)==CALLBACK
        assert value(cur,BUFFER+0x54,4)==13 and value(cur,BUFFER+0x60,4)==unit
        assert CLOCK_MODE not in cur and parent.declare(c,k,CLOCK_MODE,1)==bytes(1)
        c['biodone_input']='cold timing policy byte; inherited APFS callback, error, vnode, zone and window'
    stages={}
    stages['callback']=stop(root,'callback',cases,words,k,CALLBACK)
    for c in cases.values():
        cur=memory(c['blocks'])
        assert c['registers'][:2]==[BUFFER,device] and value(cur,vp+0xac,4)==0
        assert value(cur,BUFFER+0x80)==value(cur,BUFFER+0xd0)==0
        assert value(cur,BUFFER+0x4c,4)==0x80a0102 and value(cur,BUFFER+0x54,4)==13
    stages['remove']=stop(root,'remove',cases,words,k,REMOVE)
    for c in cases.values():
        assert c['registers'][:2]==[device,block]
        assert value(memory(c['blocks']),device+0x2c,4)==1
    stages['release']=stop(root,'release',cases,words,k,RELEASE)
    for c in cases.values():
        cur=memory(c['blocks'])
        assert c['registers'][0]==BUFFER and value(cur,device+0x2c,4)==0
        assert value(cur,BUFFER+0x68)==data and value(cur,BUFFER+0x4c,4)==0x80e0102
    stages['detach']=stop(root,'detach',cases,words,k,FREE)
    for c in cases.values():
        cur=memory(c['blocks'])
        assert c['registers'][:3]==[BIO,data,unit]
        assert value(cur,BUFFER+0x68)==value(cur,BUFFER+0x58,4)==0
        assert read(cur,data,unit)==read(m,data,unit) and value(cur,BUSY,4)==1
    stages['disk']=stop(root,'disk',cases,words,k,DISK)
    for c in cases.values():
        cur=memory(c['blocks'])
        assert c['sp']==caller_sp and value(cur,cache+6,2)==count+1
        assert value(cur,value(cur,cache+16)+8*count)==data and read(cur,data,unit)==bytes(unit)
        assert value(cur,STATS)==value(cur,STATS+8)==8192
        assert value(cur,bucket)==value(cur,vp+0x80)==value(cur,BUFFER+0x88)==0
        assert value(cur,BUSY,4)==value(cur,BUFFER+0x50,4)==0
        assert value(cur,INVALID)==value(cur,EMPTY)==BUFFER and value(cur,EMPTY+8)==BUFFER+0x20
        assert value(cur,BUFFER+8)==INVALID and value(cur,BUFFER+0x28)==EMPTY
        assert value(cur,BUFFER+0x48,4)==3 and value(cur,BUFFER+0x4c,4)==0xe0000
        assert value(cur,BUFFER+0x54,4)==13 and value(cur,BUFFER+0x60,4)==unit
    for label,end in [('dispatch',DISPATCH),('apfs',APFS),('window',WINDOW)]:
        stages[label]=stop(root,label,cases,words,k,end)
        for c in cases.values():
            assert c['registers'][0]==0
    for c in cases.values():
        cur=memory(c['blocks'])
        assert all(not value(cur,device+i,n) for i,n in ((0x70,8),(0x7c,4),(0x80,8),(0x88,1)))
        assert value(cur,device+0x98)==8874 and value(cur,device+0xa4,4)==unit
    stages['second']=stop(root,'second',cases,words,k,SEND)
    for a,c in cases.items():
        cur=memory(c['blocks']);source=value(cur,device+0x90)
        assert c['registers'][:7]==[device,8874,1,source,0,1,0]
        assert value(cur,device+0x2c,4)==value(cur,device+0xc0)==1
        assert value(cur,device+0xb8)==8874 and value(cur,EMPTY)==BUFFER
        compressed(root/f'{a}.json.gz',c)
    return dict(stages=stages,error=13,residual=unit,transferred=0,
        callback=hex(CALLBACK),output_count=[1,0],pending_count=[1,0,1],
        removed_block=block,slot=hex(data),zone=INDEX,returned_slot_count=[count,count+1],
        cleared=unit,queue='BQ_EMPTY',submission_return=0,next_block=8874,
        next_source=hex(source),next_send=hex(SEND),device_completion=False)


def run(args):
    k=KC(args.kernel);words=image(k);reports={}
    for name in ('vm','8g'):
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        reports[name]=r=follow(args.output/name,cases,k,words)
        print(name,r['error'],r['output_count'],r['returned_slot_count'],r['next_block'],flush=True)
    status='PASS_APFS_NX_BIODONE'
    save(args.output/'compact.json',dict(status=status,reports=reports,hardware_input=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-descriptor-release')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-biodone')
    run(p.parse_args())
