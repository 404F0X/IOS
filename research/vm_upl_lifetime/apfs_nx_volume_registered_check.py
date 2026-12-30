"""Run the registered-device failure branch through the nx_unmount call.

The registration produced by the path lookup is live throughout. In
particular do not replace that list with the independently initialized
empty list used by the earlier, isolated VFS return test.
"""
import argparse
from pathlib import Path

import apfs_device_log_check as diagnostic
import apfs_nx_volume_enter_check as enter
import apfs_nx_volume_log_check as log
import apfs_nx_volume_lookup_check as prior
import apfs_nx_volume_release_check as release
import apfs_nx_volume_unwind_check as unwind
import apfs_nx_volume_vfs_return_check as tail
from apfs_nx_volume_lookup_check import (ACTORS,B,ENTRY,KC,LIVE,LOCK,add_words,
    compressed,load,memory,parent,read,save,select,stop,value)
from apfs_nx_resolve_check import replenish

CHECK=B+0xa7cc358
IO_STATE=B+0xabf7fe0
BSD_STATE=B+0xab9a2b8
NX_UNMOUNT=B+0xa7edb24


def image(k):
    return add_words(k,prior.image(k),[(0xa7cc358,0xa7cc3c8),
        (0x86f203c,0x86f2054),(0x8468284,0x8468294)])


def follow(root,cases,processes,k,words):
    first=cases['target'];m=memory(first['blocks']);s=first['sp']
    nx=first['registers'][0];node=value(m,LOCK+16);lock=value(m,LOCK)
    vp=value(m,node+16);spec=value(m,vp+0x78)
    assert first['entry']==ENTRY and value(m,node+8)==nx and value(m,node+24,4)==0x6000001
    assert value(m,spec+16)&1 and value(m,nx+0x24c,4)==1
    for c in cases.values():stamp=enter.calendar(c)
    stages={}
    stages['mounted']=stop(root,'mounted',cases,words,k,enter.MOUNTING)
    for a,c in cases.items():
        cur=memory(c['blocks']);vol=c['registers'][0];ref=value(cur,vol+0x18)
        assert value(cur,s+0xc8)==vol and value(cur,vol+0x148)==stamp
        assert value(cur,ref)==value(m,ref)+(1<<40) and value(cur,vol+0x120)==0x20
        log.join(c,processes[a])
        # The earlier volume-only path had one more free symbol. The
        # new upstream lookup has already consumed that element.
        assert not value(cur,value(cur,unwind.SYMBOL_ZONE+0x40)+4,2)
        replenish(c,631,32,B+0x1e180000,4)
    stages['media']=stop(root,'media',cases,words,k,log.MEDIA)
    for c in cases.values():assert c['registers'][0]==value(m,spec+0x18,4)
    stages['absent']=stop(root,'absent',cases,words,k,log.NEXT)
    for c in cases.values():
        assert not value(memory(c['blocks']),vol+0x2170)
        assert diagnostic.message(c).endswith('disk0s1s1 fs iokit node was not found\n')
    stages['rejected']=stop(root,'rejected',cases,words,k,unwind.REJECTED)
    for c in cases.values():assert c['registers'][0]==1
    stages['rollback']=stop(root,'rollback',cases,words,k,unwind.DECREMENTED)
    for c in cases.values():
        cur=memory(c['blocks'])
        assert not value(cur,nx+0x24c,4) and value(cur,vol+0x120)==0x800
        assert value(cur,node+24,4)==0x6000001 and c['registers'][27]==1
        assert diagnostic.message(c).endswith('apfs_vfsop_mount failed, err: 1\n')
        enter.variable_view(c,k,enter.FREE_VIEW)
    stages['unmount']=stop(root,'unmount',cases,words,k,unwind.UNMOUNT)
    for c in cases.values():
        cur=memory(c['blocks'])
        assert not any(read(cur,enter.ARGS,384)) and c['registers'][0]==vol
        assert value(cur,enter.APFS_BYTES)==value(m,enter.APFS_BYTES)-324
    summary=release.follow(root,cases,k,words)
    stages.update(summary['stages'])
    stages['published'],zone=tail.publish(root,cases,k,words)
    stages['match']=stop(root,'match',cases,words,k,tail.LOOKUP)
    for c in cases.values():
        assert c['registers'][0]==0 and value(memory(c['blocks']),LOCK+16)==node
    stages['listed']=stop(root,'listed',cases,words,k,tail.LIST)
    for c in cases.values():
        cur=memory(c['blocks'])
        assert c['registers'][0]==nx and value(cur,ref)==value(m,ref)
        assert value(cur,node+24,4)==0x6000001 and value(cur,LOCK)==lock
        assert value(cur,tail.META+0x24,4)==1
        assert value(cur,value(cur,zone['cache']+16))==zone['pointers'][-1]
    stages['last']=stop(root,'last',cases,words,k,CHECK)
    for c in cases.values():
        cur=memory(c['blocks'])
        assert c['registers'][0]==nx and c['registers'][19]==node
        assert value(cur,node+24,4)==0x46000000 and value(cur,LOCK+16)==node
        assert not value(cur,lock+8) and value(cur,node+8)==nx
    stages['io-state']=stop(root,'io-state',cases,words,k,NX_UNMOUNT,[1,B+0x86f2044,IO_STATE,4])
    for c in cases.values():
        assert IO_STATE not in memory(c['blocks'])
        parent.dictionary.replace(c,IO_STATE,4,0)
    stages['bsd-state']=stop(root,'bsd-state',cases,words,k,NX_UNMOUNT,[1,B+0x846828c,BSD_STATE,4])
    for c in cases.values():
        assert BSD_STATE not in memory(c['blocks'])
        parent.dictionary.replace(c,BSD_STATE,4,0)
        c['shutdown_input']=dict(io_state=0,bsd_state=0,origin='explicit ordinary non-shutdown case')
    stages['container']=stop(root,'container',cases,words,k,NX_UNMOUNT)
    for a,c in cases.items():
        cur=memory(c['blocks'])
        assert c['registers'][0]==nx and c['registers'][30]==B+0xa71bdec
        assert value(cur,LOCK+16)==node and value(cur,node+24,4)==0x46000000
        assert value(cur,ref)==value(m,ref) and not value(cur,vol+0x148)
        assert value(cur,spec+16)&1 and value(cur,node+16)==vp
        compressed(root/f'{a}.json.gz',c)
    return dict(stages=stages,container=hex(nx),node=hex(node),volume=hex(vol),
        flags=[0x6000001,0x46000000],volume_reference_restored=True,eligibility_errno=1,
        device_still_marked=True,shutdown_input=[0,0],stop=hex(NX_UNMOUNT),vfs_returned=False)


def run(args):
    k=KC(args.kernel);words=image(k);reports={}
    for name in ('vm','8g'):
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        processes={a:load(args.process/name/f'ready-{a}.json.gz') for a in ACTORS}
        reports[name]=r=follow(args.output/name,cases,processes,k,words)
        print(name,r['flags'],r['stop'],flush=True)
    status='PASS_APFS_NX_VOLUME_REGISTERED'
    save(args.output/'compact.json',dict(status=status,reports=reports,hardware_input=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-volume-lookup')
    p.add_argument('--process',type=Path,default=LIVE/'apfs-nx-volume-log')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-volume-registered')
    run(p.parse_args())
