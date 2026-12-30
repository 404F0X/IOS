"""Read the kmem_init publication and run the normal descriptor range query.

This is a conditional final-store component in task_init. It starts after
the temporary task map would have been released. No earlier task creation
success, map release, kmem_init return or hardware mapper choice is assumed
by the suspended callers. Import only kernel_map and its actual page shift.
"""
import argparse
import copy
from pathlib import Path

import apfs_nx_mapper_lock_check as prior
from apfs_nx_descriptor_check import BACKING
from apfs_nx_task_check import (ACTORS,B,KC,KERNEL_TASK,LIVE,add_words,
    compressed,load,memory,parent,save,select,stop,value)

KERNEL_MAP=B+0x7ad2798
WRITER=B+0x80591dc
AFTER_STORE=B+0x8059200
ENTRY=B+0x86645ec
QUERY=B+0x80e2a64
RANGE_RETURN=B+0x8664690
RESERVE=B+0x866399c
PUBLICATION=Path('../recovered-artifacts/runs/vfs-zone-submap/own-vfs-kmem-init-real-kernel-map-publication.json.gz')


def image(k):
    return add_words(k,prior.image(k),[(0x80591dc,0x8059200),(0x80e2a64,0x80e2c24),
        (0x80cc578,0x80cc5e8)])


def snapshot(path):
    raw=load(path)
    assert int(raw['stop']['pc'],0)==B+0x8733f0c and raw['stop']['error']==0
    overlay={int(p,0):v for p,v in raw['image_overlay'].items()}
    undefined=set(raw['uninitialized'])
    def read(p,n):
        assert all(p+i in overlay and p+i not in undefined for i in range(n)),hex(p)
        return value(overlay,p,n)
    p=read(KERNEL_MAP,8)
    assert p and read(p+0x34,2)==14
    return dict(kernel_map=hex(p),shift=read(p+0x34,2),bounds=[hex(read(p+o,8)) for o in (32,40)],
        stopped_after_global_store=raw['stop']['pc'],publication=str(path),
        initializer_returned=False,imported_map_bytes=10)


def follow(root,cases,k,words,task_root,seed):
    vm_map=int(seed['kernel_map'],0)
    helpers=copy.deepcopy(cases)
    for a,c in helpers.items():
        pending=load(task_root/f'publish-{a}.json.gz')
        t=memory(pending['blocks']);m=memory(c['blocks'])
        task=value(m,KERNEL_TASK)
        assert value(t,KERNEL_TASK)==task==c['registers'][8] and c['entry']==ENTRY
        assert pending['registers'][19]+0x790==KERNEL_TASK
        assert value(m,c['registers'][19]+0x70)==task
        for addr,n,v in ((KERNEL_MAP,8,vm_map),(vm_map+0x34,2,seed['shift']),
                (task+0x28,8,value(t,task+0x28))):
            assert all(addr+i not in m for i in range(n))
            c['blocks'].append(dict(address=addr,data=v.to_bytes(n,'little').hex()))
        c.update(entry=WRITER);c['registers'][19]=pending['registers'][19]
        c['kernel_map_input']=seed
    publication=stop(root,'publication',helpers,words,k,AFTER_STORE)
    for a,c in cases.items():
        produced=helpers[a]
        assert value(memory(produced['blocks']),task+0x28)==vm_map
        c['blocks']=produced['blocks']
        c['task_map_component']=dict(**seed,actual_store=hex(B+0x80591fc),
            condition='task_init final store reached; temporary map release remains upstream',
            pointer_abi='canonical identities in existing APFS software CPU profile')
    called=stop(root,'query',cases,words,k,QUERY)
    for c in cases.values():
        assert c['registers'][:4]==[vm_map,BACKING,4096,c['sp']+56]
        assert c['registers'][30]==RANGE_RETURN
    checked=stop(root,'span',cases,words,k,RANGE_RETURN)
    page=1<<seed['shift']
    span=((BACKING+4096+page-1)&-page)-(BACKING&-page)
    for c in cases.values():
        assert c['registers'][0]==0 and value(memory(c['blocks']),c['sp']+56)==span==16384
    sized=stop(root,'reserve',cases,words,k,RESERVE)
    for a,c in cases.items():
        x=c['registers'];obj=x[19];m=memory(c['blocks'])
        assert x[0]==obj and x[30]==B+0x8664760
        assert value(m,obj+0x50)==4096 and value(m,obj+0x98,4)==1
        assert value(m,obj+0x78)==BACKING and value(m,obj+0x80)==4096
        assert value(m,obj+0x70)==task and value(m,obj+0x68,4)==1
        assert value(m,obj+0x90)==0
        compressed(root/f'{a}.json.gz',c)
    return dict(publication=publication,query=called,span=checked,reserve=sized,
        descriptor=hex(obj),task=hex(task),map=seed,requested=4096,rounded=span,pages=1,
        allocation_arguments=[hex(x[0]),x[1],hex(x[2])],stop=hex(RESERVE),
        task_init_returned=False,descriptor_returned=False)


def run(args):
    k=KC(args.kernel);words=image(k);reports={};seed=snapshot(args.publication)
    for name in ('vm','8g'):
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        reports[name]=r=follow(args.output/name,cases,k,words,args.task/name,seed)
        print(name,r['allocation_arguments'],r['rounded'],flush=True)
    status='PASS_APFS_NX_MAP_RANGE'
    save(args.output/'compact.json',dict(status=status,reports=reports,hardware_input=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-mapper-lock')
    p.add_argument('--task',type=Path,default=LIVE/'apfs-nx-task')
    p.add_argument('--publication',type=Path,default=PUBLICATION)
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-map-range')
    run(p.parse_args())
