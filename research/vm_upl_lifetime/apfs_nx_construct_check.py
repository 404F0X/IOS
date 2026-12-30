"""Feed the resolved, live volume object into the ordinary volume constructor.

Compare the same invocation against the hand-written constructor and lock
implementation as well as the continuing pair of instruction executors.
"""
import argparse
import ctypes as C
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

import apfs_volume_construct_check as construct
import apfs_volume_locks_check as locks
import apfs_resource_caller_check as caller
from apfs_nx_range_insert_check import image as base_image
from apfs_nx_apsb_check import (ACTORS,B,KC,LIVE,VERIFIED,add_words,compressed,
    load,memory,parent,resolve,save,select,stop,value)

HERE=Path(__file__).resolve().parent
COUNTERS=(B+0xae14de0,B+0xaba38a8)


def image(k):
    return add_words(k,base_image(k),construct.SPANS+locks.SPANS)


def inventory(cases,k):
    sizes=parent.ordinary_sizes()
    inv=parent.Inventory(k);inv.next_address=B+0x1d940000
    for size in (2048,128,512):
        inv.next_index=parent.DATA_BASE+sizes.index(size)
        inv.zone(cases,None,size)
    for c in cases.values():
        m=memory(c['blocks']);group=value(m,B+0xae14ce8)
        assert group==value(m,B+0xae14cf0)
        zone=B+0xab60f40+parent.DATA_BASE*0xc0
        assert value(m,value(m,zone+0x40)+4,2)==1
        resolve.replenish(c,parent.DATA_BASE,16,B+0x1da00000,1)
        # The inherited mutex/RW group and attributes are already present.
        # The spin-group slot alone is absent on this caller path.
        assert B+0xae14cf8 not in m and locks.SPINGROUP not in m
        parent.ctor.add(c,B+0xae14cf8,8)
        parent.ctor.add(c,locks.SPINGROUP,32)
        parent.put(c,B+0xae14cf8,locks.SPINGROUP)
        parent.put(c,locks.SPINGROUP,1,4)
        c['nx_constructor_inputs']='three data zones, one extra 16-byte slot and a software spin group'


def library(folder):
    file=Path(folder)/'volume-start.so'
    units=('apfs_volume_start','apfs_volume_construct','apfs_volume_locks',
           'apfs_fsnode_initialize','../typed_heap/iomalloc_allocator')
    subprocess.run(['gcc','-std=c11','-Wall','-Wextra','-Werror','-O2','-fPIC','-shared',
                    *[str(HERE/(u+'.c')) for u in units],'-o',str(file)],check=True)
    return C.CDLL(str(file))


def construct_live(root,cases,k,words,lib,manual):
    for c in cases.values():
        x=c['registers'];m=memory(c['blocks'])
        assert c['entry']==VERIFIED and x[0]==0
        v=x[21];cache=value(m,v);nx=value(m,cache+0x180);data=value(m,v+0x38)
        assert value(m,v+0x80)==65537 and not value(m,v+0xc0)
    call=stop(root,'entry',cases,words,k,construct.ENTRY)
    for c in cases.values():
        x=c['registers'];m=memory(c['blocks'])
        assert x[0]==v and value(m,v+0x38)==data and value(m,v)==cache
        group=value(m,B+0xae14ce8)
        counters=[value(m,a) for a in COUNTERS]
        counts=[value(m,group+a,4) for a in (16,20)]
    inventory(cases,k)
    ran=stop(root,'start',cases,words,k,locks.END)
    for a,c in cases.items():
        m=memory(c['blocks']);x=c['registers']
        assert x[0]==v+0x2180 and x[19]==v
        assert value(m,v+0xc0)==data and value(m,v+0xd0)==nx
        assert [value(m,a)-n for a,n in zip(COUNTERS,counters)]==[2704,2704]
        assert [value(m,group+a,4)-n for a,n in zip((16,20),counts)]==[22,13]
        assert value(m,locks.SPINGROUP+8,4)==1
        allocations=[value(m,v+i) for i in (0x2090,0x20a8,0x2100,0x2118,0x2120)]
        assert len(set(allocations))==5 and all(allocations)
        compressed(root/f'{a}.json.gz',c)
    assert len(ran)==1
    stage=root/'start/slice-00'
    entry=load(stage/'target-input.json.gz')
    target=load(stage/'target.json.gz')
    hand=manual(lib,entry)
    assert hand['stop']==locks.END and not hand['strict'],hand['strict']
    _,beats=select.compare_memory(target,hand,(entry['sp']-0x4000,entry['sp']-0x40))
    assert target['frame']['sp']==hand['frame']['sp']==entry['sp']-0x40
    assert target['frame']['x'][19:]==hand['frame']['x'][19:]
    compressed(root/'manual.json.gz',hand)
    return dict(call=call,constructor=ran,manual_beats=beats,volume=hex(v),
                data=hex(data),container=hex(nx),allocations=list(map(hex,allocations)),
                bytes_allocated=2704,mutexes=22,rwlocks=13,spinlocks=1)


def run(args):
    k=KC(args.kernel);words=image(k);reports={}
    with TemporaryDirectory() as folder:
        lib=library(folder)
        manual=caller.joined_reference(words,lib.apfs_volume_start_reference)
        for name in ('vm','8g'):
            cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
            reports[name]=r=construct_live(args.output/name,cases,k,words,lib,manual)
            print(name,r['volume'],r['bytes_allocated'],r['manual_beats'],flush=True)
    status='PASS_APFS_NX_CONSTRUCT'
    save(args.output/'compact.json',dict(status=status,reports=reports,
         stop=hex(locks.END),hardware_input=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-apsb')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-construct')
    run(p.parse_args())
