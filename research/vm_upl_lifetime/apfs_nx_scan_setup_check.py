"""Follow both scratch allocations to the first descriptor-ring read."""
import argparse
from pathlib import Path

from apfs_device_buffers_check import APFS_BYTES,IO_BYTES
from apfs_device_first_block_check import READ
from apfs_nx_link_check import (ACTORS,ALLOC,B,KC,LIVE,add_words,
    compressed,drive,load,memory,parent,save,select,stop,value)

SCAN=B+0xa7e9c98
BACK=B+0xa7ec444
MAP=B+0xa770bec


def image(k):
    return add_words(k,parent.image(k),[(0xa7ec330,0xa7ec448),
        (0xa7e9c98,0xa7e9d70),(0xa770bec,0xa770c34)])


def start(root,cases,k,words):
    for c in cases.values():
        m=memory(c['blocks']);x=c['registers'];obj=x[22];sp=c['sp']
        assert c['entry']==ALLOC and x[0]==4096 and x[30]==B+0xa7ec330
        before=[value(m,p) for p in (APFS_BYTES,IO_BYTES)]
        nx=value(m,obj+0xc0);dev=value(m,obj+0xc8)
    first=stop(root,'scan',cases,words,k,SCAN)
    for c in cases.values():
        m=memory(c['blocks']);x=c['registers'];scratch=x[23]
        assert x[:3]==[obj,sp+0xe4,sp+0xe8] and x[30]==BACK
        assert scratch and scratch!=nx and not any(m[scratch+j] for j in range(4096))
        assert [value(m,p) for p in (APFS_BYTES,IO_BYTES)]==[n+4096 for n in before]
    second=stop(root,'map',cases,words,k,MAP)
    for c in cases.values():
        m=memory(c['blocks']);x=c['registers'];buffer=x[21]
        assert x[:3]==[obj,0,c['sp']+0x38] and x[30]==B+0xa7e9d38
        assert buffer and buffer not in (nx,scratch) and not any(m[buffer+j] for j in range(4096))
        assert [value(m,p) for p in (APFS_BYTES,IO_BYTES)]==[n+8192 for n in before]
        assert value(m,c['sp']+0x34,4)==0xffffffff and x[27]==0
    mapped=stop(root,'read',cases,words,k,READ)
    for a,c in cases.items():
        m=memory(c['blocks']);x=c['registers']
        base=value(m,nx+0x70);count=value(m,nx+0x68,4)
        assert value(m,c['sp']+0x38)==base and base==14676 and count==60
        assert x[:6]==[dev,base,1,buffer,0,1] and x[30]==B+0xa7e9d70
        compressed(root/f'{a}.json.gz',c)
    return dict(first=first,second=second,mapped=mapped,base=base,count=count,
                scratch=hex(scratch),buffer=hex(buffer),accounting_delta=8192)


def run(args):
    k=KC(args.kernel);words=image(k);reports={}
    for name in ('vm','8g'):
        root=args.output/name
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        reports[name]=result=start(root,cases,k,words)
        print(name,result['base'],result['count'],result['buffer'],flush=True)
    status='PASS_APFS_NX_SCAN_SETUP'
    save(args.output/'compact.json',dict(status=status,reports=reports,
         stop=hex(READ),hardware_input=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-link')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-scan-setup')
    run(p.parse_args())
