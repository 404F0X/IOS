"""Complete obj_mem_mgr_init with the registered read-only hw.memsize tree."""
import argparse
from pathlib import Path

import apfs_nx_cache_setup_check as setup
import apfs_nx_globals_check as glob
import apfs_sysctl_memsize_check as query
from apfs_device_buffers_check import APFS_BYTES,GROUP
from apfs_sysctl_oids_check import (ACTORS,B,KC,LIVE,LOCK,MAX_MEM,add_words,
    compressed,drive,load,memory,parent,save,select,value)

PUBLISH=B+0xa7f0210
AFTER_FLAGS=B+0xa7f0188
TIME=B+0x848e0d4


def image(k):
    return add_words(k,query.image(k),[(0xa7effb4,0xa7f0258),
        (0x8701348,0x87013f8),(0x848e0d4,0x848e124)])


def init(root,cases,k,words,total,budget):
    # The second lookup uses its own request, name conversion, allocation,
    # and output slot. The tree and data-heap state carry over from the first.
    again=drive(root/'memsize',cases,words,k,glob.AFTER_QUERY)
    assert not again[-1]['strict'],again[-1]
    for a,c in cases.items():
        m=memory(c['blocks']);sp=c['sp']
        assert c['registers'][0]==0 and value(m,LOCK+8,4)==0x420000
        assert value(m,sp+0x28)==8 and value(m,sp+0x30)==value(m,MAX_MEM)==total
        compressed(root/f'memsize-{a}.json.gz',c)
    flags=drive(root/'flags',cases,words,k,AFTER_FLAGS,stack_pcs=(B+0xa7f00d8,))
    assert not flags[-1]['strict'],flags[-1]
    for c in cases.values():
        m=memory(c['blocks']);x=c['registers']
        assert x[20]==budget and value(m,x[19]+0x28)==total
        assert value(m,c['sp']+0x3c,4)==x[8]==0
        assert parent.section(k,B+0x79942c7,17)[0]==b'apfs_obj_mem_mgr\0'
    mutex=drive(root/'mutex',cases,words,k,TIME)
    assert not mutex[-1]['strict'],mutex[-1]
    for c in cases.values():
        m=memory(c['blocks']);x=c['registers'];obj=x[19]
        assert value(m,obj+0x30)==budget and value(m,obj,4)==0
        assert value(m,obj+8,4)==0x22000000 and value(m,obj+16)==0
        group=value(m,GROUP-8)
        assert value(m,obj+12,4)==value(m,group+4,4)
        assert value(m,group+0x10,4)==27
        assert x[0]==c['sp']+0x40 and value(m,glob.SLOT)==0
        c['architecture']['cntvctss_el0']+=24
    clock=drive(root/'clock',cases,words,k,PUBLISH,stack_pcs=(B+0x848e118,B+0x848e11c))
    assert not clock[-1]['strict'],clock[-1]
    for a,c in cases.items():
        m=memory(c['blocks']);x=c['registers'];s=c['sp']
        assert x[8]==0 and x[21]==glob.SLOT and value(m,glob.SLOT)==0
        assert value(m,s+0x40)==value(m,x[19]+0x1a0)==1 and value(m,s+0x48,4)==3
        compressed(root/f'before-publish-{a}.json.gz',c)
    publish=drive(root/'publish',cases,words,k,glob.BACK)
    assert not publish[-1]['strict'],publish[-1]
    for a,c in cases.items():
        m=memory(c['blocks']);x=c['registers']
        assert value(m,glob.SLOT)==obj and x[0]==0
        assert value(m,obj+0x28)==total and value(m,obj+0x30)==budget
        assert value(m,APFS_BYTES)==0x568+32768+4096+glob.SIZE
        compressed(root/f'{a}.json.gz',c)
    return dict(query=again,flags=flags,mutex=mutex,clock=clock,publish=publish,
                memory=total,budget=budget,object=hex(obj),slot=hex(glob.SLOT),
                time_seconds=1,mutex_count=27,errno=0)


def run(args,lib):
    k=KC(args.kernel);words=image(k)
    reports={}
    for name,requested,expected in [('vm',2500,(2500,1024)),('8g',36864,(10064,4096))]:
        root=args.output/name
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        total=value(memory(cases['target']['blocks']),MAX_MEM)
        cache=setup.setup(root/'cache',cases,k,lib.apfs_nx_plan_cache,requested,expected,2)
        start=glob.singleton(root,cases,words,k)
        storage=glob.allocate(root,cases,words,k)
        manager=init(root,cases,k,words,total,lib.apfs_nx_manager_budget(total))
        reports[name]=dict(cache=cache,start=start,storage=storage,manager=manager)
        print(name,expected,manager['budget'],manager['object'],flush=True)
    status='PASS_APFS_NX_MANAGER'
    save(args.output/'compact.json',dict(status=status,reports=reports,
        stop=hex(glob.BACK),hardware_input=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-sysctl-memsize')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-manager')
    with setup.library() as lib:run(p.parse_args(),lib)
