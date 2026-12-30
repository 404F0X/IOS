"""Reuse the first write's actual returned buffer for the second APFS window.

Run the same serialized machine without replenishing any pool, replacing a
pointer, resetting the buf or installing another vm_page. Compare the data
to the archived 21G101 block. Follow the subsequent synchronize ioctl as a
separate call with its own return, after both asynchronous submissions.
"""
import argparse
from pathlib import Path

import apfs_nx_biodone_check as prior
import apfs_nx_bwrite_check as bwrite
import apfs_nx_dk_check as dk
import apfs_nx_recycle_check as recycle
import apfs_nx_spec_check as spec
import apfs_nx_wire_layout_check as layout
from apfs_nx_biodone_check import (ACTORS,B,BIODONE,BUFFER,CALLBACK,DISK,EMPTY,
    INVALID,KC,LIVE,SEND,STATS,WINDOW,ZONE,add_words,compressed,load,memory,
    read,save,select,stop,value)
from apfs_nx_descriptor_check import OBJECT_BYTES
from apfs_nx_iopl_check import OBJECT,PAGE
from apfs_nx_iopl_complete_check import ID
from apfs_nx_media_write_check import ACCESS,COMPLETION,MEDIA,MEDIA_WRITE,NOT_OPEN

DRAIN=B+0x81858fc
IOCTL=B+0x81d3100
SYNCHRONIZE=B+0xa159188
SYNC_RESULT=B+0xa15d498
ERRNO=B+0xa6f89c0
TX_RETURN=B+0xa80c928
DKIOCSYNCHRONIZE=0x80186416


def image(k):
    words=prior.image(k)
    for module in (recycle,bwrite,layout,spec,dk):
        for part,extra in zip(words,module.image(k)):
            part.update(extra)
    return add_words(k,words,[(0x8186d00,0x8186e20),(0x81858fc,0x8185ccc),
        (0xa159188,0xa1592c0)])


def follow(root,cases,k,words,raw):
    stages={}
    def reach(label,end):
        stages[label]=stop(root,label,cases,words,k,end)
    first=cases['target'];m=memory(first['blocks']);device,block,units,source=first['registers'][:4]
    vp=value(m,device);cache=value(m,ZONE+0x40)
    count=value(m,cache+6,2);returned=value(m,cache+16)
    va=value(m,returned+8*(count-1));size=len(raw);lbn=block*size//value(m,device+0x4f0,4)
    assert block==8874 and units==1 and size==4096 and lbn==70992
    assert [int.from_bytes(raw[j:j+8],'little') for j in (8,16)]==[41578,423]
    assert count==5 and value(m,cache+4,2)==0
    assert va==first['wire_input']['geometry']['software_va'] and read(m,va,size)==bytes(size)
    for c in cases.values():
        cur=memory(c['blocks'])
        assert c['entry']==SEND and c['registers'][:7]==[device,block,1,source,0,1,0]
        assert read(cur,source,size)==raw and value(cur,EMPTY)==value(cur,INVALID)==BUFFER
        assert value(cur,BUFFER+0x54,4)==13 and value(cur,BUFFER+0x60,4)==size
        assert value(cur,ID)==2 and value(cur,OBJECT_BYTES)==192 and not value(cur,ACCESS,4)
    reach('attach',recycle.ALLOC)
    for c in cases.values():
        cur=memory(c['blocks'])
        assert c['registers'][:2]==[BUFFER,size] and not value(cur,EMPTY)
        assert value(cur,BUFFER+0x54,4)==value(cur,BUFFER+0x60,4)==value(cur,BUFFER+0x68)==0
        assert value(cur,BUFFER+0x70)==value(cur,BUFFER+0x78)==lbn
    reach('allocated',recycle.READY)
    for c in cases.values():
        cur=memory(c['blocks'])
        assert c['registers'][0]==BUFFER and value(cur,BUFFER+0x68)==va
        assert value(cur,cache+4,2)==count-1 and value(cur,cache+6,2)==0
        assert value(cur,cache+8)==returned and read(cur,va,size)==bytes(size)
        assert value(cur,STATS)==12288 and value(cur,STATS+8)==8192
    reach('copied',recycle.OUTPUT)
    for c in cases.values():
        cur=memory(c['blocks'])
        assert read(cur,va,size)==raw and value(cur,BUFFER+0x80)==CALLBACK
        assert value(cur,BUFFER+0xd0)==device and value(cur,vp+0xac,4)==0
    reach('range',dk.RANGE)
    for c in cases.values():
        cur=memory(c['blocks']);x=c['registers']
        assert x[19]==BUFFER and x[21:23]==[block*size,size]
        assert value(cur,vp+0xac,4)==1 and not value(cur,BUFFER+0x54,4)
    reach('media',MEDIA_WRITE)
    for c in cases.values():
        cur=memory(c['blocks']);x=c['registers'];desc=x[3]
        assert x[0]==MEDIA and x[2]==block*size and value(cur,BUFFER+0xc0)==desc
        assert desc!=int(first['release_input']['descriptor'],0)
        assert value(cur,desc+0x78)==va and value(cur,desc+0x80)==size
        assert value(cur,desc+0x88,4)==value(cur,PAGE+0x2c,4)==value(cur,OBJECT+0x78,4)==1
        assert value(cur,OBJECT_BYTES)==408 and read(cur,va,size)==raw
    reach('rejected',COMPLETION)
    for c in cases.values():
        assert c['registers'][:4]==[BUFFER,0,NOT_OPEN,0]
    reach('completed',BIODONE)
    for c in cases.values():
        cur=memory(c['blocks'])
        assert c['registers'][0]==BUFFER and value(cur,ID)==3
        assert value(cur,OBJECT_BYTES)==192 and not value(cur,PAGE+0x2c,4)
        assert value(cur,OBJECT+0x78,4)==0 and value(cur,OBJECT+0x28,4)==7
        assert value(cur,BUFFER+0x54,4)==13 and value(cur,BUFFER+0x60,4)==size
        assert read(cur,va,size)==raw
    reach('released',DISK)
    for c in cases.values():
        cur=memory(c['blocks'])
        assert value(cur,cache+6,2)==1 and value(cur,value(cur,cache+16))==va
        assert value(cur,STATS)==value(cur,STATS+8)==12288 and read(cur,va,size)==bytes(size)
        assert value(cur,INVALID)==value(cur,EMPTY)==BUFFER
        assert value(cur,device+0x2c,4)==value(cur,vp+0xac,4)==0
    reach('window',WINDOW)
    for c in cases.values():
        cur=memory(c['blocks'])
        assert c['registers'][0]==0 and value(cur,device+0x70)==value(cur,device+0x98)==0
        assert value(cur,device+0x7c,4)==value(cur,device+0xa4,4)==0
    reach('drain',DRAIN)
    for c in cases.values():
        assert c['registers'][:3]==[vp,0,0] and value(memory(c['blocks']),vp+0xac,4)==0
    reach('ioctl',IOCTL)
    for c in cases.values():
        x=c['registers']
        assert x[:2]==[vp,DKIOCSYNCHRONIZE] and x[3]==0
        assert read(memory(c['blocks']),x[2],24)==bytes(24)
    reach('synchronize',SYNCHRONIZE)
    for c in cases.values():
        x=c['registers']
        assert x[:5]==[MEDIA,0,0,0,0] and x[30]==SYNC_RESULT
    for label,end,result in [('status',SYNC_RESULT,NOT_OPEN),('errno',ERRNO,13),('transaction',TX_RETURN,13)]:
        reach(label,end)
        for c in cases.values():assert c['registers'][0]==result
    for a,c in cases.items():
        cur=memory(c['blocks']);tx=c['registers'][20]
        assert value(cur,tx+0x10)==424 and value(cur,tx+0x18,4)==12
        assert read(cur,source,size)==raw
        compressed(root/f'{a}.json.gz',c)
    return dict(stages=stages,block=block,oid=41578,xid=423,logical_sector=lbn,
        offset=block*size,matching_bytes=size,reused_buffer=hex(BUFFER),reused_data=hex(va),
        free_slots=[count,0,1],allocated_bytes=12288,freed_bytes=12288,
        error_before_reuse=13,error_at_allocation=0,callback_status=hex(NOT_OPEN),
        completed_error=13,submission_return=0,transferred=0,descriptor=hex(desc),
        next_descriptor_id=3,synchronize_ioctl=hex(DKIOCSYNCHRONIZE),argument_bytes=24,
        synchronize_status=hex(NOT_OPEN),synchronize_errno=13,transaction=424,flags=12)


def run(args):
    k=KC(args.kernel);words=image(k);reports={};raw=args.block.read_bytes()
    for name in ('vm','8g'):
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        reports[name]=r=follow(args.output/name,cases,k,words,raw)
        print(name,r['offset'],r['matching_bytes'],r['submission_return'],r['synchronize_errno'],flush=True)
    status='PASS_APFS_NX_SECOND_WINDOW'
    save(args.output/'compact.json',dict(status=status,reports=reports,archived_block=str(args.block),
        hardware_input=False,storage_io_performed=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-biodone')
    p.add_argument('--block',type=Path,default=LIVE/'apfs-nx-ephemeral/8874.block')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-second-window')
    run(p.parse_args())
