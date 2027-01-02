"""Join the first named APFS cache to its live object memory manager."""
import argparse
from pathlib import Path

from apfs_nx_globals_check import SLOT
from apfs_nx_name_check import (ACTORS,B,KC,LIVE,LINK,add_words,
    compressed,drive,load,memory,parent,save,select,stop,value)

REBALANCE=B+0xa7f12a4
RETURN=B+0xa7ec318
ALLOC=B+0x85ed478


def image(k):
    return add_words(k,parent.image(k),[(0xa7f98d8,0xa7f9a34),
        (0xa7f12a4,0xa7f1580),(0x848e0d4,0x848e124),
        (0xa6e99a0,0xa6e9bfc),(0xa7ec318,0xa7ec330)])


def attach(root,cases,k,words):
    for c in cases.values():
        m=memory(c['blocks']);manager=value(m,SLOT);cache=c['registers'][25]
        assert c['entry']==LINK and c['registers'][:2]==[cache,0]
        assert value(m,manager+0x18,16)==0 and value(m,manager+0x38)==0
        assert value(m,manager+0x58,24)==0 and value(m,cache+0x500)==0
        limits=[value(m,cache+i) for i in (0x3a8,0x3b0,0x3b8)]
        assert limits[0]==limits[2] and limits[1]<limits[2]
    joined=stop(root,'joined',cases,words,k,REBALANCE)
    for c in cases.values():
        m=memory(c['blocks'])
        assert value(m,manager+0x18)==cache and value(m,manager+0x20)==0
        assert value(m,cache+0x398)==0 and value(m,cache+0x3a0)==manager+0x18
        assert value(m,manager+0x38)==value(m,cache+0x500)==1
        assert [value(m,manager+i) for i in (0x58,0x60,0x68)]==limits
        assert value(m,manager+8)==0x22000000
        assert value(m,manager+16)==value(m,parent.THREAD+0x4a0,4)!=0
        c['architecture']['cntvctss_el0']+=24
    return dict(joined=joined,manager=hex(manager),cache=hex(cache),
                budget=value(m,manager+0x30),limits=limits)


def finish(root,cases,k,words):
    rows=drive(root/'rebalance',cases,words,k,RETURN,
               stack_pcs=(B+0x848e118,B+0x848e11c))
    assert not rows[-1]['strict'],rows[-1]
    for a,c in cases.items():
        m=memory(c['blocks']);manager=value(m,SLOT);cache=c['registers'][25]
        assert value(m,manager+8)==0x22000000 and value(m,manager+16)==0
        cap=value(m,cache+0x3a8);count=value(m,cache+0x2a0,4)
        assert cap==value(m,manager+0x58)==value(m,cache+0x3b8)==count*4096
        assert value(m,manager+0x60)<=cap<=value(m,manager+0x30)
        compressed(root/f'balanced-{a}.json.gz',c)
    request=stop(root,'allocation',cases,words,k,ALLOC)
    for a,c in cases.items():
        x=c['registers'];m=memory(c['blocks'])
        assert x[0]==4096 and x[30]==B+0xa7ec330
        ring=[value(m,x[26]+i,4) for i in (0x68,0x6c)]
        assert all(0<n<1<<31 for n in ring)
        compressed(root/f'{a}.json.gz',c)
    return dict(rows=rows,capacity=cap,objects=count,request=request,ring=ring)


def run(args):
    k=KC(args.kernel);words=image(k);reports={}
    for name in ('vm','8g'):
        root=args.output/name
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        joined=attach(root,cases,k,words)
        result=finish(root,cases,k,words)
        reports[name]=dict(attach=joined,finish=result)
        print(name,joined['limits'],result['objects'],result['ring'],flush=True)
    status='PASS_APFS_NX_LINK'
    save(args.output/'compact.json',dict(status=status,reports=reports,
         stop=hex(ALLOC),hardware_input=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-name')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-link')
    run(p.parse_args())
