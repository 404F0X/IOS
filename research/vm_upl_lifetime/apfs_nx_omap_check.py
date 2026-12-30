"""Continue mode 2 through spaceman queue processing to the physical OMAP."""
import argparse
from pathlib import Path

from apfs_nx_queues_check import (ACTORS,B,KC,LIVE,QUEUES,READ,add_words,
    compressed,load,memory,parent,save,select,stop,tree,value)
import apfs_nx_object_check as obj

FINISHED=B+0xa76e12c
LOOKUP=B+0xa7f6544
VIEW=B+0x7f6f5f0
TEMPLATE=B+0x7f6ad10


def image(k):
    return add_words(k,tree.image(k),[(0xa76de4c,0xa76e1f8),
        (0xa7e24f4,0xa7e281c),(0xa6fa140,0xa6fa150),
        (0xa6fdda0,0xa6fddec),(0xa79ca18,0xa79ca98)])


def begin(root,cases,k,words):
    for c in cases.values():
        m=memory(c['blocks']);x=c['registers'];nx=x[19];sm=x[22]
        assert c['entry']==QUEUES and x[20]==2 and value(m,nx+0xe0)==sm
        nodes=[sm,value(m,sm+0x1b0),value(m,sm+0x1b8)]
        flags=[value(m,p+0x10) for p in nodes]
        assert all(f&(1<<37) for f in flags)
        parent.declare(c,k,B+0xa7e281c,4)
    processed=stop(root,'processed',cases,words,k,FINISHED)
    for c in cases.values():
        m=memory(c['blocks'])
        assert c['registers'][21]==0
        assert all(not value(m,p+0x10)&(1<<37) for p in nodes)
        assert all(value(m,p+0x100)==B+0xa803650 for p in nodes[1:])
        assert not value(m,nx+0x168,4)
    lookup=stop(root,'lookup',cases,words,k,LOOKUP)
    for c in cases.values():
        m=memory(c['blocks']);x=c['registers']
        block=value(m,value(m,nx+0xc0)+0xa0)
        assert block==65539 and x[0]==value(m,nx+0xd0)
        assert x[1:8]==[0x40000000,block,TEMPLATE,0,4096,0,0]
        assert value(m,c['sp'])==block and x[30]==B+0xa76e1f4
        for off in range(0,48,8):
            addr=TEMPLATE+off
            if addr in parent.limits.fixups(k):parent.iterator.fix(c,k,addr)
            else:parent.declare(c,k,addr,8)
        parent.declare(c,k,obj.TYPE_JUMP+10*4,4)
        raw=parent.declare(c,k,VIEW+0x28,8)
        assert int.from_bytes(raw[4:],'little')&0xfffff8==0x138
    request=stop(root,'request',cases,words,k,obj.CREATE)
    for c in cases.values():
        assert c['registers'][1:5]==[0x138,0x4000000b,4096,0x40000000]
    need=stop(root,'zone',cases,words,k,READ,[1,B+0x802711c,VIEW,8])
    obj.provision(cases,k,parent.NX_OMAP_ID,0x1d840000,0x138,VIEW)
    read=stop(root,'read',cases,words,k,READ)
    for a,c in cases.items():
        m=memory(c['blocks']);x=c['registers']
        assert x[:3]==[value(m,nx+0xc8),block,1] and x[3]
        compressed(root/f'{a}.json.gz',c)
    return dict(processed=processed,lookup=lookup,request=request,zone=need,
                read=read,block=block,buffer=hex(x[3]),callback=hex(B+0xa803650))


def run(args):
    k=KC(args.kernel);words=image(k);reports={}
    for name in ('vm','8g'):
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        reports[name]=r=begin(args.output/name,cases,k,words)
        print(name,r['block'],r['buffer'],flush=True)
    status='PASS_APFS_NX_OMAP'
    save(args.output/'compact.json',dict(status=status,reports=reports,
         stop=hex(READ),hardware_input=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-queues')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-omap')
    run(p.parse_args())
