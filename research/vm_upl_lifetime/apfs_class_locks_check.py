"""Publish the three OSMetaClass locks, then resume the IOMedia class lookup.

All three allocations use the live IOKit group. Only the typed zone and its
finite inventory are software input. Preserve the held notification lock.
"""
import argparse
import copy
from pathlib import Path

from apfs_media_service_check import (ACTORS, B, KC, LIVE, compressed, ctor,
    drive, image, load, memory, parent, save, select, value)
from apfs_service_instances_check import ALL_LOCK
from apfs_service_lookup_check import GROUP, PUBLISHED
import apfs_media_return_check as prior

ENTRY=B+0x857f614
STALLED,INSTANCES=ALL_LOCK+16,ALL_LOCK+8
PUBLISHERS=((B+0x85b9a78,ALL_LOCK),(B+0x85b9a84,STALLED),(B+0x85b9a90,INSTANCES))
VIEW=B+0x7ad6fa0
DIRECTORY=B+0xabf75b8
END=B+0x857f634


def publish(root,cases,words,k):
    helpers=copy.deepcopy(cases)
    for c in helpers.values():
        c.update(entry=B+0x85b9a60,sp=parent.SP)
        assert value(memory(c['blocks']),GROUP+0x10,4)==1
    pair=prior.stage(root/'allocate',0,helpers,words,end=B+0x85b9a94)
    for a,r in pair.items():
        assert r['strict']==[[1,B+0x802760c,VIEW,8]],r['strict']
        c=helpers[a];parent.resume(c,r)
        compressed(root/f'missing-view-{a}.json.gz',c)
        ctor.add(c,ALL_LOCK,24,0xcc)
    size=int.from_bytes(parent.section(k,VIEW+0x2c,4)[0],'little')&0xfffff8
    assert size==16,size
    inventory=parent.Inventory(k)
    inventory.next_index=parent.CLASS_LOCK_ID;inventory.next_address=B+0x1d0c0000
    inventory.zone(helpers,VIEW,size)
    rows=drive(root/'publish',helpers,words,k,B+0x85b9a94)
    assert not rows[-1]['strict'],rows[-1]
    zone=inventory.zones[VIEW]
    for a,c in helpers.items():
        cells=memory(c['blocks'])
        assert value(cells,GROUP+0x10,4)==4 and value(cells,zone['cache']+4,2)==5
        pointers=[value(cells,addr) for _,addr in PUBLISHERS]
        assert pointers==zone['pointers'][-3:][::-1]
        for ptr in pointers:
            assert value(cells,ptr,4)==0x22000000 and value(cells,ptr+4,4)==1
            assert value(cells,ptr+8)==0
        stores=[]
        for row in rows:
            path=root/'publish'/f"slice-{row['slice']:02d}"/f'{a}.json.gz'
            stores.extend((pc,addr) for op,pc,addr,n,_ in load(path)['accesses']
                          if op=='w' and ALL_LOCK<=addr<ALL_LOCK+24 and n==8)
        assert stores==list(PUBLISHERS),stores
        cases[a]['blocks']=c['blocks']
    return dict(before_view=pair['target']['instructions'],publication=rows,
                lock_count_before=1,lock_count_after=4,magazine_remaining=5)


def run(args):
    k=KC(args.kernel);words=image(k);reports=[]
    for w in (0,1):
        root=args.output/f'w{w}'
        cases={a:load(args.parent/f'w{w}'/f'{a}.json.gz') for a in ACTORS}
        assert all(c['entry']==ENTRY for c in cases.values())
        result=publish(root,cases,words,k)
        query=drive(root/'lookup',cases,words,k,B+0x8610700)
        assert query[-1]['strict']==[[1,END,DIRECTORY,8]],query[-1]
        for a,c in cases.items():
            cells=memory(c['blocks']);thread=c['architecture']['tpidr_el1']
            assert value(cells,value(cells,ALL_LOCK)+8)==value(cells,thread+0x4a0,4)!=0
            assert all(value(cells,value(cells,p)+8)==0 for p in (STALLED,INSTANCES))
            assert value(cells,value(cells,PUBLISHED)+0x18)==thread
            assert DIRECTORY not in cells
            compressed(root/f'{a}.json.gz',c)
        reports.append(dict(writable=w,lookup=query,**result))
    status='PASS_APFS_CLASS_LOCKS'
    save(args.output/'compact.json',dict(status=status,reports=reports,
        stop=hex(END),missing=hex(DIRECTORY),name='sAllClassesDict',
        lock_order=['all classes','stalled classes','instances'],hardware_input=False))
    print(status,len(reports),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-service-instances')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-class-locks')
    run(p.parse_args())
