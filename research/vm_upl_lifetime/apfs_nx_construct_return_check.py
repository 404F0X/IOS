"""Finish the existing-volume constructor and retain its original caller."""
import argparse
from pathlib import Path

import apfs_device_log_check as printing
from apfs_nx_construct_check import (ACTORS,B,COUNTERS,KC,LIVE,add_words,
    base_image,compressed,load,locks,memory,parent,save,select,stop,value)

TIME_DONE=B+0xa7cbda0
FORMATTED=B+0xa7cbda8
RETURN=B+0xa7f7d58
PUBLISHED=B+0xa76e830


def image(k):
    words=base_image(k)
    for target,extra in zip(words,printing.image(k)):
        target.update(extra)
    return add_words(k,words,[(0xa7cbd9c,0xa7cbddc),(0xa7cb948,0xa7cb960),
        (0xa7cbe34,0xa7cbeac),(0xa70a144,0xa70a214),(0x848e0d4,0x848e124)])


def finish(root,cases,k,words):
    for c in cases.values():
        x=c['registers'];m=memory(c['blocks']);v=x[19];clock=x[0]
        assert c['entry']==locks.END and clock==v+0x2180
        assert value(m,c['sp']+0x38)==RETURN
        nx=value(m,v+0xd0);dev=value(m,nx+0xc8);name=value(m,dev+0x560)
        before=[value(m,p) for p in COUNTERS]
        group=value(m,B+0xae14ce8)
        counts=[value(m,group+i,4) for i in (16,20)]
        cpu=value(m,c['architecture']['tpidr_el1']+0x1a0)
        ticks=c['architecture']['cntvctss_el0']+value(m,cpu+0x50)
        seconds=ticks//value(m,B+0xab28000,4)
        assert parent.declare(c,k,B+0x798ac76,6)==b'%ss%d\0'
        assert parent.declare(c,k,B+0x7956210,8)==bytes.fromhex('100e000018000000')
    sizes=parent.ordinary_sizes()
    index=parent.DATA_BASE+sizes.index(192)
    inv=parent.Inventory(k);inv.next_index=index;inv.next_address=B+0x1da40000
    inv.zone(cases,None,192)
    timing=stop(root,'time',cases,words,k,TIME_DONE)
    for c in cases.values():
        m=memory(c['blocks'])
        assert value(m,clock+0x10)==seconds//3600*3600
        assert [value(m,clock+i,4) for i in (24,28)]==[3600,24]
        assert value(m,clock+0x20)==inv.zones[192]['pointers'][-1] and not value(m,clock+0x28)
        assert [value(m,p)-n for p,n in zip(COUNTERS,before)]==[192,192]
    formatted=stop(root,'formatted',cases,words,k,FORMATTED)
    for c in cases.values():
        m=memory(c['blocks'])
        device=bytes(m[name+i] for i in range(8)).split(b'\0')[0]
        number=value(m,value(m,v+0xc0)+0x24,4)+1
        label=bytes(m[v+0x21f0+i] for i in range(32)).split(b'\0')[0]
        assert label==device+b's'+str(number).encode()==b'disk0s1s1'
    returned=stop(root,'return',cases,words,k,RETURN)
    for c in cases.values():
        m=memory(c['blocks']);x=c['registers']
        assert x[0]==0 and x[19]==v
        assert [value(m,group+i,4)-n for i,n in zip((16,20),counts)]==[2,1]
        assert value(m,v+0x22c8,4)==0x22000000
        assert value(m,v+0x22b8)==value(m,B+0x700da10)
    published=stop(root,'published',cases,words,k,PUBLISHED)
    for a,c in cases.items():
        x=c['registers'];m=memory(c['blocks'])
        assert x[0]==0 and value(m,x[29]-0x88)==v
        assert value(m,v+0x70)==1026 and value(m,v+0x80)==65537
        compressed(root/f'{a}.json.gz',c)
    return dict(timing=timing,formatted=formatted,returned=returned,published=published,
                label=label.decode(),clock_seconds=seconds,allocation=192,
                mutexes=2,rwlocks=1,object=hex(v),result=x[0])


def run(args):
    k=KC(args.kernel);words=image(k);reports={}
    for name in ('vm','8g'):
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        reports[name]=r=finish(args.output/name,cases,k,words)
        print(name,r['label'],r['object'],r['result'],flush=True)
    status='PASS_APFS_NX_CONSTRUCT_RETURN'
    save(args.output/'compact.json',dict(status=status,reports=reports,
         stop=hex(PUBLISHED),hardware_input=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-construct')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-construct-return')
    run(p.parse_args())
