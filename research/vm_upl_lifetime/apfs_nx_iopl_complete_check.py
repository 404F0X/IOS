"""Complete the actual kIOReturnNotOpen zero-byte callback on the resident case.

A write from a read-only prepared buffer still completes the descriptor.
Use the existing page-release configuration, first-use VM diagnostics and
the real IOMemoryDescriptorReserved allocation for the completion trace ID.
"""
import argparse
from pathlib import Path

import apfs_nx_media_write_check as prior
from apfs_nx_media_write_check import (ACTORS,B,BUFFER,COMPLETE,KC,LIVE,NOT_OPEN,
    add_words,compressed,load,memory,parent,read,save,select,stop,value)
from apfs_nx_descriptor_prepare_check import field
from apfs_nx_iopl_check import OBJECT,PAGE,DATA_BASE

COMMIT=B+0x80fe5b0
DROP=B+0x80f96a8
GET_ID=B+0x8661f08
RETURN=B+0xa160208
RESERVED=B+0x7ae68a0
ID=B+0xab3f2d0
FREE_VIEW=B+0x7aeb130
GROUP_COUNT=B+0xab410e4


def image(k):
    return add_words(k,prior.image(k),[(0x8661ae4,0x8661f90),(0x80fe5b0,0x80ffd54),
        (0x80f96a8,0x80f9ab0),(0x80e8418,0x80e8e20),(0x841bd8c,0x841be40)])


def reserved_stock(cases,k):
    identity=parent.limits.fixups(k)[RESERVED+16]['target']
    assert parent.section(k,identity,32)[0]==b'site.IOMemoryDescriptorReserved\0'
    for c in cases.values():
        m=memory(c['blocks'])
        assert RESERVED not in m and ID not in m
        raw=parent.declare(c,k,RESERVED+0x28,8)
        size=int.from_bytes(raw[4:],'little')
        assert size==96 and int.from_bytes(parent.declare(c,k,ID,8),'little')==1
    inv=parent.Inventory(k)
    inv.next_index=666;inv.next_address=B+0x1df00000
    inv.zone(cases,RESERVED,size)
    return inv.zones[RESERVED]['pointers'][-1]


def follow(root,cases,k,words):
    first=cases['target'];x=first['registers'];obj=x[0];m=memory(first['blocks'])
    assert first['entry']==COMPLETE and x[1]==0 and x[20]==NOT_OPEN and x[21]==0
    assert x[30]==RETURN and value(m,BUFFER+0xc0)==obj and value(m,obj+0x88,4)==1
    mixed=value(m,obj+0x90);data=value(m,mixed+0x10);up=value(m,data+56)
    assert value(m,up+0x88)==DATA_BASE and value(m,DATA_BASE)==1 and value(m,up+0x18,4)==0x10300
    assert value(m,PAGE+0x2c,4)==1 and value(m,OBJECT+0x78,4)==1
    profile=first['iopl_fixture'];work_cache=profile['work_cache'];bitmap_cache=profile['bitmap_cache']
    table=value(m,B+0x79d3b18)
    index=value(m,table+((up>>14)&0xffffffff)*16,2)&0x3ff
    zone=B+0xab60f40+index*192;header_cache=value(m,zone+0x40)
    chunk=value(m,zone+0x34,2)
    assert chunk==192 and value(m,header_cache+6,2)==value(m,bitmap_cache+6,2)==0
    invoked=stop(root,'commit',cases,words,k,COMMIT)
    for c in cases.values():
        y=c['registers'];cur=memory(c['blocks'])
        assert y[:6]==[up,0,4096,0,0,0] and y[30]==B+0x8661cdc
        assert value(cur,obj+0x88,4)==0 and value(cur,mixed+0x18)==96
        field(c,B+0xaba0db4,4,1,'page_release_check.py software paging mode')
        assert B+0xabe9db0 not in cur and parent.declare(c,k,B+0xabe9db0,16)==bytes(16)
    committed=stop(root,'committed',cases,words,k,DROP)
    for c in cases.values():
        cur=memory(c['blocks'])
        assert c['registers'][0]==up and c['registers'][30]==B+0x8661ce4
        assert value(cur,PAGE+0x2c,4)==value(cur,OBJECT+0x78,4)==value(cur,DATA_BASE)==0
        assert value(cur,OBJECT+0x28,4)==7 and value(cur,up+0x10,4)==1
        assert value(cur,work_cache+6,2)==2
        assert value(cur,B+0xabe9db0)==value(cur,B+0xabe9db8)==1
        for p,n in ((FREE_VIEW+0x48,4),(FREE_VIEW+8,8),(B+0xab34e28,4)):
            assert p not in cur
            parent.declare(c,k,p,n)
    disposed=stop(root,'disposed',cases,words,k,GET_ID)
    for c in cases.values():
        cur=memory(c['blocks'])
        assert value(cur,GROUP_COUNT,4)==0
        for cache,ptr,size in ((header_cache,up,chunk),(bitmap_cache,DATA_BASE,16)):
            assert value(cur,cache+6,2)==1 and value(cur,value(cur,cache+16))==ptr
            assert read(cur,ptr,size)==bytes(size)
        assert value(cur,obj+0x20,4)==0x112 and value(cur,mixed+0x18)==48
        assert value(cur,obj+0x10)==0 and c['registers'][0]==obj
    reservation=reserved_stock(cases,k)
    returned=stop(root,'returned',cases,words,k,RETURN)
    for a,c in cases.items():
        cur=memory(c['blocks']);y=c['registers']
        assert y[0]==0 and y[20]==NOT_OPEN and y[21]==0 and y[23]==obj
        assert value(cur,obj+0x10)==reservation and value(cur,reservation+0x18)==1
        assert value(cur,ID)==2 and value(cur,obj+0x88,4)==0
        compressed(root/f'{a}.json.gz',c)
    return dict(commit=invoked,committed=committed,disposed=disposed,returned=returned,
        descriptor=hex(obj),upl=hex(up),callback_status=hex(NOT_OPEN),transferred=0,
        descriptor_status=0,wire_count=[1,0],page_busy=[1,0],object_activity=[1,0],
        bitmap=[1,0],mixed_length=[96,48],header_returned_bytes=chunk,bitmap_returned_bytes=16,
        group_mutex_count=[1,0],reserved=hex(reservation),descriptor_id=1,
        returned_to=hex(RETURN),descriptor_release_pending=True,hardware_request=False)


def run(args):
    k=KC(args.kernel);words=image(k);reports={}
    for name in ('vm','8g'):
        cases={a:load(args.parent/name/f'closed-{a}.json.gz') for a in ACTORS}
        reports[name]=r=follow(args.output/name,cases,k,words)
        print(name,r['returned_to'],r['callback_status'],r['wire_count'],flush=True)
    status='PASS_APFS_NX_IOPL_COMPLETE'
    save(args.output/'compact.json',dict(status=status,reports=reports,hardware_input=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-media-write')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-iopl-complete')
    run(p.parse_args())
