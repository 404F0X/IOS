"""Follow the first synchronization through the APFS software device.

Nonempty windows came from the offline read fixture. Preserve them verbatim
and distinguish the generated I/O request from a device completion.
"""
import argparse
from pathlib import Path

import apfs_device_context_check as context
from apfs_buf_getblk_check import GETBLK,NEWBUF,BUCKETS,MUTEX
from apfs_buf_release_check import BUFFER,EMPTY
from apfs_nx_sm_table_check import (ACTORS,B,KC,LIVE,TRIM,add_words,
    compressed,load,memory,parent,save,select,stop,value)

CALLBACK=B+0xa6f88b8
SEND=B+0xa6f8c48


def image(k):
    return add_words(k,parent.image(k),context.SPANS+[
        (0xa7eda24,0xa7eda48),(0xa80f014,0xa80f1f0),
        (0xa80f4fc,0xa80f694),(0xa80c8c4,0xa80ca6c),
        (0xa6f88b8,0xa6f8d54),(0x8186d00,0x8186e20)])


def follow(root,cases,k,words):
    for c in cases.values():
        x=c['registers'];m=memory(c['blocks']);nx=x[0]
        assert c['entry']==TRIM
        device=value(m,nx+0xc8);tx=value(m,nx+0xd8);vp=value(m,device)
        assert value(m,tx+0x10)==424 and value(m,tx+0x18,4)==0
        assert value(m,EMPTY)==BUFFER
        physical=value(m,device+0x4f0,4);logical=value(m,device+0x4f4,4)
        assert (physical,logical)==(512,4096)
        source=value(m,device+0x68)
        windows=[value(m,device+i) for i in (0x70,0x98)]
        assert windows==[65550,8874] and value(m,source+16)==419
        assert all(value(m,device+i,4)==logical for i in (0x7c,0xa4))
    callback=stop(root,'callback',cases,words,k,CALLBACK)
    for c in cases.values():
        x=c['registers'];m=memory(c['blocks'])
        assert x[:2]==[device,0] and x[30]==B+0xa80c928
        assert value(m,tx+0x18,4)==12 and not value(m,tx+0x60)
    send=stop(root,'send',cases,words,k,SEND)
    for c in cases.values():
        x=c['registers'];m=memory(c['blocks'])
        assert x[:7]==[device,windows[0],1,source,0,1,0]
        assert value(m,device+0x88,1)==1 and value(m,device+0x2c,4)==1
        assert [value(m,device+i) for i in (0xb8,0xc0)]==[windows[0],1]
    request=stop(root,'getblk',cases,words,k,GETBLK)
    lbn=windows[0]*logical//physical
    for c in cases.values():
        x=c['registers']
        assert x[:6]==[vp,lbn,logical,0,0,0x10] and x[30]==B+0xa6f8d54
    miss=stop(root,'newbuf',cases,words,k,NEWBUF)
    for a,c in cases.items():
        x=c['registers'];m=memory(c['blocks'])
        assert x[20]==vp and x[21]==lbn and x[22]==((vp>>8)+lbn)&63
        assert x[26]==BUCKETS and x[28]==0x10 and value(m,EMPTY)==BUFFER
        assert value(m,MUTEX+8)==value(m,x[23]+0x4a0,4)|0x30000000
        compressed(root/f'{a}.json.gz',c)
    return dict(callback=callback,send=send,request=request,miss=miss,windows=windows,
                sector_size=physical,block_size=logical,lbn=lbn,bucket=x[22],
                cold_header=hex(BUFFER),source=hex(source))


def run(args):
    k=KC(args.kernel);words=image(k);reports={}
    for name in ('vm','8g'):
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        reports[name]=r=follow(args.output/name,cases,k,words)
        print(name,r['windows'],r['lbn'],r['bucket'],flush=True)
    status='PASS_APFS_NX_SYNC'
    save(args.output/'compact.json',dict(status=status,reports=reports,
         stop=hex(NEWBUF),hardware_input=False,device_completion=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-sm-table')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-sync')
    run(p.parse_args())
