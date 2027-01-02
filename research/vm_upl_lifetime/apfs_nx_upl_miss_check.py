"""Run the 4 KiB IOKit UPL request against the just-published empty map.

Use the actual reader lock and root from kmem_init's publication, before its
reservations. A missed lookup must unwind both nested calls and all reader
counts, without publishing a UPL, prep count or page-info block.
"""
import argparse
from pathlib import Path

import apfs_nx_descriptor_prepare_check as prepare
from apfs_nx_map_range_check import PUBLICATION
from apfs_nx_descriptor_prepare_check import (ACTORS,B,KC,KERNEL_MAP,LIVE,REQUEST,
    add_words,compressed,field,load,memory,parent,save,select,stop,value)

LOOKUP=B+0x80e5878
UPL_RETURN=B+0x8662858
CALLER=B+0xa15cfdc
CANNOT_WIRE=0xe00002de


def image(k):
    return add_words(k,prepare.image(k),[(0x80fb0a4,0x80fb1a4),(0x80fb7d0,0x80fb7e0),
        (0x80fb8c0,0x80fb8d4),(0x80fb9e0,0x80fba0c),(0x802dcbc,0x802dd54),
        (0x802e72c,0x802e890),(0x80e5878,0x80e5914),(0x8662858,0x8662860),
        (0x86629ec,0x8662ae4)])


def map_seed(path):
    raw=load(path)
    assert int(raw['stop']['pc'],0)==B+0x8733f0c and raw['stop']['error']==0
    m={int(a,0):v for a,v in raw['image_overlay'].items()}
    undef=set(raw['uninitialized'])
    km=value(m,KERNEL_MAP)
    assert value(m,km+0x30,4)==value(m,km+0x38)==0
    assert value(m,km+0x10)==value(m,km+0x18)==km+0x10
    assert not any(km+i in undef for i in range(0x40))
    assert value(m,km+8,4)&0xffff==0
    return dict(source=str(path),address=km,lock=value(m,km+8,8),root=value(m,km+0x38),
        entries=0,upstream_reservations_complete=False)


def inputs(folder,seed):
    cases={a:load(folder/f'{a}.json.gz') for a in ACTORS}
    for c in cases.values():
        m=memory(c['blocks']);km=seed['address']
        assert c['entry']==REQUEST and c['registers'][0]==value(m,KERNEL_MAP)==km
        field(c,km+8,8,seed['lock'],'kmem_init publication map reader lock')
        field(c,km+0x38,8,seed['root'],'kmem_init publication empty tree')
        c['map_publication_input']=seed
    return cases


def follow(root,cases,k,words,seed):
    first=cases['target'];x=first['registers'];km=x[0];obj=x[19]
    t=first['architecture']['tpidr_el1']
    base=memory(first['blocks']);cnt=value(base,t+0x204,4);mixed=value(base,obj+0x90)
    assert value(base,x[2],4)==4096 and value(base,x[6])==0x1401
    assert value(base,mixed+0x18)==56 and value(base,mixed+0x20)==136
    held=stop(root,'reader',cases,words,k,LOOKUP)
    for c in cases.values():
        m=memory(c['blocks'])
        assert c['registers'][:2]==[km,x[1]]
        assert value(m,km+8)==seed['lock']+1 and value(m,t+0x204,4)==cnt+1
    missed=stop(root,'miss',cases,words,k,UPL_RETURN)
    for c in cases.values():
        m=memory(c['blocks'])
        assert c['registers'][0]==5 and value(m,x[3])==0
        assert value(m,km+8)==seed['lock'] and value(m,t+0x204,4)==cnt
        assert value(m,x[2],4)==4096 and value(m,x[5],4)==1 and value(m,x[6])==0x1401
    unwound=stop(root,'unwind',cases,words,k,CALLER)
    for a,c in cases.items():
        m=memory(c['blocks'])
        assert c['registers'][0]==CANNOT_WIRE and c['registers'][24]==obj
        assert value(m,mixed+0x18)==48 and value(m,mixed+0x20)==136
        assert value(m,obj+0x88,4)==0 and value(m,obj+0x20,4)==value(base,obj+0x20,4)
        assert bytes(m[x[1]+i] for i in range(4096))==bytes(base[x[1]+i] for i in range(4096))
        compressed(root/f'{a}.json.gz',c)
    return dict(reader=held,miss=missed,unwind=unwound,seed=seed,
        thread_rw_counts=[cnt,cnt+1,cnt],map_readers=[0,1,0],upl_return=5,
        prep_return=hex(CANNOT_WIRE),entry_length=[56,48],capacity=136,wire_count=0,
        payload_unchanged=True,caller=hex(CALLER),media_submitted=False)


def run(args):
    k=KC(args.kernel);words=image(k);reports={};seed=map_seed(args.publication)
    for name in ('vm','8g'):
        cases=inputs(args.parent/name,seed)
        reports[name]=r=follow(args.output/name,cases,k,words,seed)
        print(name,r['upl_return'],r['prep_return'],r['entry_length'],flush=True)
    status='PASS_APFS_NX_UPL_MISS'
    save(args.output/'compact.json',dict(status=status,reports=reports,hardware_input=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--publication',type=Path,default=PUBLICATION)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-wire-layout')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-upl-miss')
    run(p.parse_args())
