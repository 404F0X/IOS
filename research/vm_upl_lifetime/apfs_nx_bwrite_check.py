"""Run asynchronous metadata output through the registered specfs vector."""
import argparse
from pathlib import Path

import apfs_device_context_check as context
import apfs_device_dispatch_check as dispatch
from apfs_nx_recycle_check import (ACTORS,B,BUFFER,KC,LIVE,OUTPUT,add_words,
    compressed,load,memory,parent,save,select,stop,value)

NOP=B+0x81c5fdc
WRITE=B+0x81876ac
STRATEGY=B+0x81df000


def image(k):
    return add_words(k,parent.image(k),context.SPANS+[
        (0x8185ccc,0x8185d4c),(0x81a13a4,0x81a1578),
        (0x81c5fdc,0x81c5fe8),(0x81876ac,0x8187aa0)])


def follow(root,cases,k,words):
    for a,c in cases.items():
        m=memory(c['blocks']);vp=value(m,BUFFER+0x88)
        assert c['entry']==OUTPUT and c['registers'][0]==BUFFER
        assert value(m,vp+0xd0)==dispatch.VECTOR and value(m,vp+0xac,4)==0
        dispatch.install_spec(c,k,a)
    bwrite=stop(root,'bwrite',cases,words,k,NOP)
    for c in cases.values():
        x=c['registers'];m=memory(c['blocks'])
        assert x[30]==B+0x8185d38 and x[0]==c['sp']
        assert [value(m,x[0]+i) for i in [0,8]]==[dispatch.BWRITE,BUFFER]
        assert value(m,dispatch.IOCTL,4)==15 and value(m,dispatch.VECTOR+120)==B+0x81dfc80
    write=stop(root,'write',cases,words,k,WRITE)
    for c in cases.values():assert c['registers'][0]==BUFFER
    strategy=stop(root,'strategy',cases,words,k,STRATEGY)
    for a,c in cases.items():
        x=c['registers'];m=memory(c['blocks'])
        assert x[30]==B+0x81879b4 and x[0]==c['sp']+0x30
        assert [value(m,x[0]+i) for i in [0,8]]==[dispatch.STRATEGY,BUFFER]
        assert value(m,vp+0xac,4)==1 and value(m,BUFFER+0x88)==vp
        assert value(m,BUFFER+0x70)==value(m,BUFFER+0x78)==524400
        compressed(root/f'{a}.json.gz',c)
    return dict(bwrite=bwrite,write=write,strategy=strategy,buffer=hex(BUFFER),vnode=hex(vp),
                numoutput=1,ordinals=dict(strategy=1,bwrite=2,ioctl=15))


def run(args):
    k=KC(args.kernel);words=image(k);reports={}
    for name in ('vm','8g'):
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        reports[name]=r=follow(args.output/name,cases,k,words)
        print(name,r['ordinals'],r['numoutput'],flush=True)
    status='PASS_APFS_NX_BWRITE'
    save(args.output/'compact.json',dict(status=status,reports=reports,
         stop=hex(STRATEGY),hardware_input=False,device_completion=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-recycle')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-bwrite')
    run(p.parse_args())
