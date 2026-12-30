"""Execute the active checkpoint map read and validate its five entries."""
import argparse
from pathlib import Path
import struct

import apfs_nx_scan_check as scan
from apfs_nx_range_insert_check import CHECK
from apfs_nx_scan_check import (ACTORS,APFS_BYTES,B,BS,IO_BYTES,KC,LIVE,READ,
    add_words,compressed,load,memory,parent,save,select,stop,value)

SUM=B+0xa70e9f8
ACCEPTED=B+0xa7ea418
BACK=B+0xa7ec758
NEXT=B+0xa7ea4b0


def image(k):
    return add_words(k,scan.image(k),[(0xa7ea178,0xa7ea4b0),
        (0xa7ec758,0xa7ec75c),(0xa7ec790,0xa7ec7a4)])


def validate(root,cases,k,words,source):
    for c in cases.values():
        x=c['registers'];m=memory(c['blocks']);obj,nx=x[:2];dev=value(m,obj+0xc8)
        assert c['entry']==CHECK and value(m,nx+16)==423
        index=value(m,nx+0x88,4);base=value(m,nx+0x70);block=base+index
        assert block==14678 and value(m,dev+0x70)==base and value(m,dev+0x7c,4)==4*BS
        page=value(m,dev+0x68)+index*BS
        assert bytes(m[page+i] for i in range(BS))==source
        before=[value(m,p) for p in (APFS_BYTES,IO_BYTES)]
    request=stop(root,'read',cases,words,k,READ)
    for c in cases.values():
        x=c['registers'];m=memory(c['blocks']);buf=x[3]
        assert x[:6]==[dev,block,1,buf,0,1] and x[30]==B+0xa7ea27c
        assert buf not in (page,nx) and [value(m,p) for p in (APFS_BYTES,IO_BYTES)]==[n+BS for n in before]
    copied=stop(root,'checksum',cases,words,k,SUM)
    for c in cases.values():
        m=memory(c['blocks']);x=c['registers']
        assert x[:2]==[buf,BS] and x[30]==B+0xa7ea290
        assert bytes(m[buf+j] for j in range(BS))==source
    accepted=stop(root,'accepted',cases,words,k,ACCEPTED)
    count=int.from_bytes(source[36:40],'little')
    entries=[]
    for i in range(count):
        kind,sub,size,_,fs,oid,addr=struct.unpack_from('<IIIIQQQ',source,40+i*40)
        entries.append(dict(type=hex(kind),subtype=sub,bytes=size,fs=fs,oid=oid,block=addr))
    assert count==5 and [e['block'] for e in entries]==list(range(8870,8875))
    trace=load(root/'accepted/slice-00/target.json.gz')['trace']
    assert trace.count(B+0xa7ea328)==trace.count(B+0xa7ea400)==count
    for c in cases.values():
        m=memory(c['blocks']);x=c['registers']
        assert x[10]==count and value(m,buf+8)==block and value(m,buf+16)==value(m,nx+16)
    released=stop(root,'released',cases,words,k,BACK)
    for c in cases.values():
        m=memory(c['blocks'])
        assert c['registers'][0]==0 and [value(m,p) for p in (APFS_BYTES,IO_BYTES)]==before
    call=stop(root,'next',cases,words,k,NEXT)
    for a,c in cases.items():
        x=c['registers']
        assert x[:4]==[obj,nx,x[29]-0xd8,x[29]-0xe0] and x[30]==B+0xa7ec7a4
        compressed(root/f'{a}.json.gz',c)
    return dict(read=request,copied=copied,accepted=accepted,released=released,next=call,
                block=block,xid=423,entries=entries,cache_refill=False,bytes_released=BS)


def run(args):
    k=KC(args.kernel);words=image(k);reports={}
    source=(args.blocks/'14678.block').read_bytes()
    for name in ('vm','8g'):
        root=args.output/name
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        reports[name]=result=validate(root,cases,k,words,source)
        print(name,result['block'],len(result['entries']),flush=True)
    status='PASS_APFS_NX_MAP'
    save(args.output/'compact.json',dict(status=status,reports=reports,
         stop=hex(NEXT),hardware_input=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-range-insert')
    p.add_argument('--blocks',type=Path,default=LIVE/'apfs-restore-volume')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-map')
    run(p.parse_args())
