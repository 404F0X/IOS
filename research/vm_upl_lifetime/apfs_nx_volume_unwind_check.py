"""Follow the failed IOMedia eligibility lookup into APFS volume cleanup.

Keep the exhausted per-CPU symbol magazine as one branch. A second run
receives four free 32-byte elements before the lookup. The registry,
lookup result, APFS flags, errno and all deallocation results are outputs.
"""
import argparse
import copy
from pathlib import Path

import apfs_device_log_check as log
import apfs_nx_volume_log_check as prior
from apfs_nx_volume_log_check import (ACTORS,B,KC,LIVE,NEXT,add_words,
    compressed,load,memory,parent,read,save,select,stop,value)
from apfs_nx_resolve_check import replenish
from apfs_nx_volume_enter_check import APFS_BYTES,ARGS,FREE_VIEW,variable_view

ELIGIBILITY=B+0xa72e110
LOOKUP=B+0xa71d880
RETURN=B+0xa72e210
REJECTED=B+0xa7815a0
DIAG=B+0xa781a58
RELEASE=B+0xa7754b0
DECREMENTED=B+0xa781a90
FREED=B+0xa781aac
CLEANUP=B+0xa77989c
UNMOUNT=B+0xa7c84d8
SYMBOL_ZONE=B+0xab7e880
ZONE=B+0xab7f540


def image(k):
    return add_words(k,prior.image(k),[(0xa781580,0xa7815d4),(0xa781a04,0xa781ac0),(0xa72e110,0xa72e220),
        (0xa7754b0,0xa775568),(0x85ed578,0x85ed584),(0xa77989c,0xa77997c),
        (0xa7c84d8,0xa7c8998),(0xa71bcac,0xa71be30),(0xa780680,0xa7806bc)])


def follow(root,cases,k,words):
    first=cases['target'];m=memory(first['blocks']);sp=first['sp']
    vol=first['registers'][23];nx=value(m,vol+0xd0);device=value(m,nx+0xc8)
    vp=value(m,device);dev=value(m,value(m,vp+0x78)+0x18,4)
    assert first['entry']==NEXT and value(m,vol+0x120)==0x20
    assert value(m,sp+0xc8)==vol and value(m,sp+0xd0)==nx
    assert not value(m,vol+0x2170) and not value(m,nx+0x240) and not value(m,vol+0x380)
    assert value(m,nx+0x24c,4)==1 and value(m,ARGS+8,2)==2
    before=value(m,APFS_BYTES);cache=value(m,ZONE+0x40);freed=value(m,cache+0x10)
    symbols=value(m,SYMBOL_ZONE+0x40)
    assert value(m,cache+4,2)==7 and not value(m,cache+6,2) and not value(m,freed)
    assert value(m,SYMBOL_ZONE+0x34,2)==32 and not value(m,symbols+4,2)
    prefixes={a:log.message(c) for a,c in cases.items()}
    stages={}
    stages['eligibility']=stop(root,'eligibility',cases,words,k,ELIGIBILITY)
    for c in cases.values():
        assert c['registers'][0]==vol and c['registers'][30]==REJECTED
    stages['device']=stop(root,'device',cases,words,k,LOOKUP)
    for c in cases.values():
        assert c['registers'][:4]==[dev,0,0,0] and dev==0x1000000
    empty=copy.deepcopy(cases)
    stages['empty']=stop(root,'empty',empty,words,k,RETURN,[1,B+0x8089118,B+0xab3e180,8])
    for c in empty.values():assert c['registers'][0]==SYMBOL_ZONE
    for c in cases.values():replenish(c,631,32,B+0x1e180000,4)
    stages['lookup']=stop(root,'lookup',cases,words,k,RETURN)
    for c in cases.values():assert c['registers'][0]==0
    stages['rejected']=stop(root,'rejected',cases,words,k,REJECTED)
    for c in cases.values():
        assert c['registers'][0]==1 and c['sp']==sp
    stages['diagnostics']=stop(root,'diagnostics',cases,words,k,DIAG)
    for a,c in cases.items():
        cur=memory(c['blocks']);msg=log.message(c)
        assert c['registers'][27]==1 and value(cur,vol+0x120)==0x20
        assert msg.startswith(prefixes[a])
        lines=msg[len(prefixes[a]):].splitlines()
        assert len(lines)==2 and lines[0].endswith(
            'apfs_vfsop_mount:2842: disk0s1s1 apfs_iokit_mount_eligibility not eligible, err: 1')
        assert lines[1].endswith('apfs_vfsop_mount:2897: apfs_vfsop_mount failed, err: 1')
    stages['flags']=stop(root,'flags',cases,words,k,RELEASE)
    for c in cases.values():
        cur=memory(c['blocks'])
        assert value(cur,vol+0x120)==0x800 and not value(cur,vol+0x1f60)
        assert c['registers'][0]==nx and value(cur,nx+0x24c,4)==1
    stages['decremented']=stop(root,'decremented',cases,words,k,DECREMENTED)
    for c in cases.values():
        cur=memory(c['blocks'])
        assert not value(cur,nx+0x24c,4) and not value(cur,nx+0x1d0)
        assert c['registers'][19]==ARGS and c['registers'][28]==APFS_BYTES
        assert value(cur,APFS_BYTES)==before
        variable_view(c,k,FREE_VIEW)
    stages['freed']=stop(root,'freed',cases,words,k,FREED)
    for c in cases.values():
        cur=memory(c['blocks'])
        assert value(cur,APFS_BYTES)==before-0x144 and value(cur,freed)==ARGS
        assert value(cur,cache+6,2)==1 and value(cur,cache+4,2)==7
        assert not any(read(cur,ARGS,384))
    stages['cleanup']=stop(root,'cleanup',cases,words,k,CLEANUP)
    for c in cases.values():
        assert c['registers'][:3]==[nx,vol,0] and c['registers'][30]==B+0xa781abc
    stages['unmount']=stop(root,'unmount',cases,words,k,UNMOUNT)
    for a,c in cases.items():
        assert c['registers'][0]==vol and c['registers'][30]==B+0xa779910
        compressed(root/f'{a}.json.gz',c)
    return dict(stages=stages,volume=hex(vol),container=hex(nx),device=hex(dev),
        eligibility_errno=1,volume_flags=[0x20,0x800],mount_count=[1,0],diagnostics=lines,
        argument_bytes=0x144,slot_bytes=384,accounting=[before,before-0x144],
        vfs_returned=False,stop=hex(UNMOUNT))


def run(args):
    k=KC(args.kernel);words=image(k);reports={}
    for name in ('vm','8g'):
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        reports[name]=r=follow(args.output/name,cases,k,words)
        print(name,r['volume_flags'],r['mount_count'],r['accounting'],flush=True)
    status='PASS_APFS_NX_VOLUME_UNWIND'
    save(args.output/'compact.json',dict(status=status,reports=reports,hardware_input=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-volume-log')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-volume-unwind')
    run(p.parse_args())
