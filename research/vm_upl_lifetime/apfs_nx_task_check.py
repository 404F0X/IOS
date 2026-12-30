"""Connect dkreadwrite to the task_init pointer writer as a component.

A separate invocation starts at the proc/task sizing block. It uses the
existing reserved zone defaults, then one detached free element. Keep the
task_create_internal entry frame separate from the suspended disk caller.
"""
import argparse
import copy
from pathlib import Path

from apfs_nx_dk_check import (ACTORS,B,BUFFER,FACTORY,KC,KERNEL_TASK,LIVE,
    TASK_READ,add_words,compressed,load,memory,parent,save,select,stop,value)

START=B+0x80590dc
ZONE_CREATE=B+0x808a2f8
ALLOC=B+0x8088eb0
TASK_CREATE=B+0x805927c
PROC_SIZE=B+0xab35380
TASK_SIZE=B+0xab56a40
TOTAL_SIZE=B+0xab9a2a0
PROC_ZONE=B+0x7a7a1b0
KERNPROC=B+0x7ad6100
ZONE=B+0xab60f40+24*192
STATS=B+0xac167b8+24*32
SEC=B+0x79d69a8+24*4
NAME=B+0x7051135
CACHE=B+0x1c901800
SLOT=B+0x1dc40000+0x560
STACK=0x9fc0000
RESERVED=LIVE.parent/'typed-data-heap-producer/checkpoint.json.gz'


def image(k):
    return add_words(k,parent.image(k),[(0x80590dc,0x8059194),
        (0x802f57c,0x802f5c0),(0x802fb84,0x802fbc0),(0xa15cde4,0xa15ce00),
        (0xa15cee4,0xa15cef4)])


def inputs(c,k,seed,*,scratch=True):
    # Only these disjoint zone-manager fields cross over from the earlier
    # reserved-zone run. Preserve the APFS thread, startup phase and heap.
    m=memory(c['blocks'])
    for addr,n in ((ZONE,192),(B+0xabe4398,8),(B+0xab60f06,2),
                   (B+0xabe4490,2),(B+0xab610c0,8)):
        assert all(addr+i not in m for i in range(n))
        c['blocks'].append(dict(address=addr,data=bytes(seed[addr+i] for i in range(n)).hex()))
    assert not value(seed,ZONE) and not value(seed,B+0xab610c0)
    for addr,n in ((NAME,10),(PROC_SIZE,8),(TASK_SIZE,8),(TOTAL_SIZE,8),(PROC_ZONE,8),
                   (KERNPROC,8),(KERNEL_TASK,8),(SEC,4),(STATS,32)):
        assert all(addr+i not in m for i in range(n))
        parent.declare(c,k,addr,n)
    if scratch:
        assert not any(STACK+i in m for i in range(0x4000))
        parent.ctor.add(c,STACK,0x4000,0xcc)
        c.update(entry=START,sp=STACK+0x3e00)
    c['task_component']='proc sizing after task policy; reserved zone defaults, no completed task or map'


def single_slot(c,zone,cache,ptr,index,n):
    """Install one free element on a zone already created by the KC."""
    m=memory(c['blocks'])
    assert not value(m,zone+64) and ptr not in m and cache not in m
    assert value(m,zone+0x34,2)==n
    # The zone stores its first valid element after the chunk's leading
    # padding. A magazine can still return a page base, but zfree checks it.
    start=ptr&~0x3fff
    offset=value(m,zone+0x36,2)
    pages=value(m,zone+0x38,2)
    count=value(m,zone+0x3a,2)
    assert ptr-start==offset and pages*0x4000==offset+count*n
    parent.ctor.add(c,cache,0xc0);parent.ctor.add(c,ptr,n)
    for addr,size,v in ((cache+4,2,1),(cache+8,8,cache+64),(cache+16,8,cache+128),
                        (cache+64,8,ptr),(zone+64,8,cache)):
        parent.dictionary.replace(c,addr,size,v)
    meta=value(m,B+0x79d3b18)+((ptr>>14)&0xffffffff)*16
    parent.dictionary.replace(c,meta,16,index)
    parent.dictionary.replace(c,B+0x79d3ab8,8,max(value(m,B+0x79d3ab8),start+pages*0x4000))


def supply_slot(c):
    m=memory(c['blocks'])
    assert value(m,ZONE)==ZONE==value(m,PROC_ZONE)
    assert value(m,ZONE+8)==STATS and value(m,ZONE+0x34,2)==0xda0
    single_slot(c,ZONE,CACHE,SLOT,24,0xda0)
    c['task_allocation_input']='one free 3488-byte element on the newly created zone 24'


def follow(root,cases,k,words,seed):
    helpers=copy.deepcopy(cases)
    for c in helpers.values():
        assert c['entry']==TASK_READ and c['registers'][8]==KERNEL_TASK
        inputs(c,k,seed)
    sized=stop(root,'size',helpers,words,k,ZONE_CREATE)
    for c in helpers.values():
        m=memory(c['blocks']);x=c['registers']
        assert x[:5]==[NAME,0xda0,0x2000001,24,0]
        assert [value(m,p) for p in (PROC_SIZE,TASK_SIZE,TOTAL_SIZE)]==[0x740,0x660,0xda0]
        assert not value(m,KERNEL_TASK)
    created=stop(root,'zone',helpers,words,k,ALLOC)
    for c in helpers.values():
        assert c['registers'][:3]==[ZONE,STATS,4]
        supply_slot(c)
    published=stop(root,'publish',helpers,words,k,TASK_CREATE)
    for a,h in helpers.items():
        m=memory(h['blocks']);task=value(m,KERNEL_TASK)
        assert value(m,KERNPROC)==SLOT and task==SLOT+value(m,PROC_SIZE)
        assert not value(m,CACHE+4,2) and not value(m,CACHE+0x40)
        assert value(m,h['sp']+8)==task and h['registers'][:8]==[0,0,0,0,1,1,0,0]
        assert h['registers'][30]==B+0x8059194
        # The disk caller needs pointer identity only. Task/map initialization
        # is still pending, so its object body is not mapped into that caller.
        c=cases[a]
        assert KERNEL_TASK not in memory(c['blocks'])
        c['blocks'].append(dict(address=KERNEL_TASK,data=task.to_bytes(8,'little').hex()))
        c['kernel_task_input']='identity from task_init store at 8059160; task_create_internal pending'
    factory=stop(root,'factory',cases,words,k,FACTORY)
    for a,c in cases.items():
        m=memory(c['blocks']);x=c['registers']
        assert x[:4]==[value(m,BUFFER+0x68),4096,2,task] and x[30]==B+0xa15cef4
        assert task not in m and task+0x28 not in m
        compressed(root/f'{a}.json.gz',c)
    return dict(sized=sized,created=created,published=published,factory=factory,
                sizes=[0x740,0x660,0xda0],zone=hex(ZONE),zone_id=24,stats=hex(STATS),
                proc=hex(SLOT),task=hex(task),task_create=hex(TASK_CREATE),map_supplied=False)


def run(args):
    k=KC(args.kernel);words=image(k);reports={}
    seed=memory(load(args.reserved)['blocks'])
    for name in ('vm','8g'):
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        reports[name]=r=follow(args.output/name,cases,k,words,seed)
        print(name,r['sizes'],r['zone'],r['task'],flush=True)
    status='PASS_APFS_NX_TASK'
    save(args.output/'compact.json',dict(status=status,reports=reports,
         stop=hex(FACTORY),hardware_input=False,native_task_init_complete=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-dk')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-task')
    p.add_argument('--reserved',type=Path,default=RESERVED)
    run(p.parse_args())
