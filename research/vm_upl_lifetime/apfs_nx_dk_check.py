"""Resolve the occupied IOMedia minor and byte range up to get_kernel_task."""
import argparse
from pathlib import Path

from apfs_nx_spec_check import (ACTORS,B,BUFFER,DRIVER,KC,LIVE,
    add_words,compressed,load,memory,parent,save,select,stop,value)

FORMATTED=B+0xa15cbb0
RANGE=B+0xa15cd90
TASK_READ=B+0xa15cde4
KERNEL_TASK=B+0x7ad2790
FACTORY=B+0x866708c


def image(k):
    return add_words(k,parent.image(k),[(0xa15cad4,0xa15d1ec),
        (0xa15992c,0xa159984),(0x8182fdc,0x8183094),
        (0x8181cfc,0x8181d58),(0x8181db8,0x8181dd4)])


def follow(root,cases,k,words):
    for c in cases.values():
        m=memory(c['blocks'])
        assert c['entry']==DRIVER and c['registers'][0]==BUFFER
        minor=value(m,value(m,value(m,B+0xadf6068)))
        media=value(m,minor+16);sector=value(m,minor+32)
        assert media==parent.count.MEDIA and sector==512
        size=value(m,media+0xa8);block=value(m,BUFFER+0x78)
        assert size==6998196224 and value(m,media+0xc8)==sector
        assert value(m,minor,1)&5==1 and block==524400
        payload=value(m,BUFFER+0x68);length=value(m,BUFFER+0x5c,4)
        assert value(m,payload+8)==65550 and value(m,payload+16)==419
    formatted=stop(root,'formatted',cases,words,k,FORMATTED)
    for c in cases.values():
        x=c['registers'];m=memory(c['blocks'])
        assert x[0]==1 and x[19]==BUFFER and x[20]==0 and x[24]==minor
        assert value(m,BUFFER+0xc0)==0
    bounds=stop(root,'range',cases,words,k,RANGE)
    for c in cases.values():
        x=c['registers']
        assert x[21]==block*sector==65550*4096 and x[22]==length==4096
        assert x[27]==size-x[21] and length<=x[27]
    task=stop(root,'kernel-task',cases,words,k,TASK_READ)
    for a,c in cases.items():
        x=c['registers'];m=memory(c['blocks'])
        assert x[8]==KERNEL_TASK and KERNEL_TASK not in m
        assert [value(m,c['sp']+o) for o in (0,8)]==[payload,size-block*sector]
        assert x[24]==2 and x[25]==length and not x[27]&0x61
        compressed(root/f'{a}.json.gz',c)
    return dict(formatted=formatted,bounds=bounds,task=task,media_bytes=size,
                sector_size=sector,lbn=block,byte_offset=block*sector,byte_count=length,
                payload=hex(payload),direction_out=2,kernel_task_slot=hex(KERNEL_TASK))


def run(args):
    k=KC(args.kernel);words=image(k);reports={}
    for name in ('vm','8g'):
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        reports[name]=r=follow(args.output/name,cases,k,words)
        print(name,r['byte_offset'],r['byte_count'],r['payload'],flush=True)
    status='PASS_APFS_NX_DK'
    save(args.output/'compact.json',dict(status=status,reports=reports,
         stop=hex(TASK_READ),hardware_input=False,device_completion=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-spec')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-dk')
    run(p.parse_args())
