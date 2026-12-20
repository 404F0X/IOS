"""Consume the nx_mount sysctl request, preserving the missing live OID tree.

An explicit empty root gives a normal ENOENT and exercises the caller's
diagnostic and fallback. No memory size for a physical iPad is assumed.
"""
import argparse
from pathlib import Path

import apfs_device_log_check as log
from apfs_device_context_check import PROCESS
from apfs_nx_mount_check import (ACTORS,B,KC,LIVE,SYSCTL,add_words,
    compressed,drive,load,memory,parent,save,select,value)

LOCK=B+0xabf4f78
ROOT=B+0x7ad5588
BACK=B+0xa7eb6b0
OVERRIDE=B+0x8701348


def image(k):
    return add_words(k,log.image(k),[(0x8477470,0x8477664),(0x84768f0,0x8476b44),
        (0x8090af4,0x8090b88),(0x802dcbc,0x802de40),(0x802e72c,0x802e8ac),
        (0xa7eb6b0,0xa7eb738),(0xa7eb7c4,0xa7eb7ec)])


def run(args):
    k=KC(args.kernel);words=image(k);root=args.output
    cases={a:load(args.parent/f'capacity-{a}.json.gz') for a in ACTORS}
    assert all(c['entry']==SYSCTL for c in cases.values())
    start=drive(root/'byname',cases,words,k,BACK)
    assert start[-1]['strict']==[[1,B+0x802dcd0,LOCK+10,2]],start[-1]
    for a,c in cases.items():
        compressed(root/f'missing-lock-{a}.json.gz',c)
        cells=memory(c['blocks']);x=c['registers']
        assert x[0]==LOCK and value(cells,x[6])==PROCESS
        assert [value(cells,x[4]+4*j,4) for j in range(2)]==[0,3]
        # Same unlocked single-CPU rwlock shape used by the APFS device.
        assert not any(LOCK+j in cells for j in range(16))
        parent.dictionary.replace(c,LOCK,16,0x4200000000000033000000)
        c['sysctl_lock_profile']='software unlocked rwlock with no waiters'
    locked=drive(root/'locked',cases,words,k,BACK)
    assert locked[-1]['strict']==[[1,B+0x847696c,ROOT,8]],locked[-1]
    for a,c in cases.items():
        compressed(root/f'missing-tree-{a}.json.gz',c)
        assert value(memory(c['blocks']),LOCK+8,4)==0x420001
        parent.dictionary.replace(c,ROOT,8,0)
        c['sysctl_root_profile']='explicit empty sysctl__children'
    empty=drive(root/'empty',cases,words,k,BACK)
    assert not empty[-1]['strict'],empty[-1]
    for a,c in cases.items():
        cells=memory(c['blocks']);sp=c['sp']
        assert c['registers'][0]==2 and value(cells,LOCK+8,4)==0x420000
        assert value(cells,sp+0xd0)==0 and value(cells,sp+0xc8)==8
        c['architecture']['cntvctss_el0']+=24
        compressed(root/f'enoent-{a}.json.gz',c)
    fallback=drive(root/'fallback',cases,words,k,OVERRIDE,
        stack_pcs=(B+0xa7eb6d4,B+0xa7eb6f4,B+0xa7eb7d4))
    assert not fallback[-1]['strict'],fallback[-1]
    for a,c in cases.items():
        x=c['registers'];cells=memory(c['blocks']);sp=c['sp']
        assert value(cells,sp+0xd0)==512<<20 and x[26]==2500
        assert x[:3]==[B+0x7991651,sp+0xc4,4] and value(cells,x[1],4)==0
        assert parent.section(k,x[0],20)[0]==b'apfs_obj_cache_size\0'
        last=log.message(c).splitlines()[-1]
        assert last=='[    1.000002]: nx_mount:1121: could not get memsize.  defaulting to 512 megs.',last
        compressed(root/f'{a}.json.gz',c)
    status='PASS_APFS_NX_MEMSIZE'
    save(root/'compact.json',dict(status=status,start=start,locked=locked,
         empty=empty,fallback=fallback,message=last,initial_cache=2500,
         hardware_input=False,stop=hex(OVERRIDE)))
    print(status,last,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-options')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-memsize')
    run(p.parse_args())
