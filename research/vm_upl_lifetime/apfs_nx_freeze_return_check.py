"""Return the failed synchronize ioctl through the transaction-freeze caller.

Keep the missing late-published global_waitqs read, then use the existing
empty software queue fixture for the transaction event. Inspect the emitted
APFS diagnostic and the actual return to nx_mount.
"""
import argparse
from pathlib import Path

import apfs_device_log_check as log
import apfs_nx_biodone_check as prior
import vnode_wakeup_input as waitq
from apfs_media_return_check import stage
from apfs_nx_biodone_check import (ACTORS,B,KC,LIVE,add_words,compressed,load,
    memory,parent,save,select,stop,value)
from apfs_nx_mapper_lock_check import WAKE_HASH
from apfs_nx_second_window_check import TX_RETURN

UNLOCKED=B+0xa80f594
CLEAR=B+0xa80fd3c
WAKE=B+0x8471450
RESUMED=B+0xa80fd84
FAILED=B+0xa7eda48
LOG=B+0xa737ec4
RETURN=B+0xa7ed9b4
KERN_NOT_WAITING=48


def image(k):
    return add_words(k,prior.image(k),waitq.SPANS+[(0xa80c8c4,0xa80ca6c),
        (0xa80f014,0xa80f1f0),(0xa80f4fc,0xa80f694),(0xa80fd3c,0xa80fdc8),
        (0x8471450,0x8471460),(0xa7eda48,0xa7eda88),(0xa737ec4,0xa737ef0),
        (0x80374a4,0x80375a8)])


def wait_input(root,cases,words,tx):
    # Do not auto-admit the compiled pre-startup __DATA_CONST pointer.
    folder=root/'waitq'
    pair=stage(folder,0,cases,words,end=RESUMED)
    r=pair['target']
    assert r['strict']==[[1,B+0x8047c74,WAKE_HASH,8]]
    rows=[dict(slice=0,words=r['instructions'],stop=hex(r['stop']),strict=r['strict'])]
    save(folder/'checks.json',dict(rows=rows,new_words=r['instructions']))
    for a,c in cases.items():
        parent.resume(c,pair[a])
        assert c['registers'][0]==tx and WAKE_HASH not in memory(c['blocks'])
        compressed(root/f'waitq-{a}.json.gz',c)
        waitq.inventory(c,tx,RESUMED)
        profile=c['vnode_wakeup_input'];slot=int(profile['queue'],0)
        assert int(profile['event'],0)==tx and profile['count']==64
        assert slot==waitq.TABLE+24*(waitq.event_hash(tx)&63)
        cur=memory(c['blocks'])
        assert value(cur,slot,4)==1 and value(cur,slot+4,4)==0x100 and not value(cur,slot+8,16)
    return rows,slot


def follow(root,cases,k,words):
    first=cases['target'];nx,tx=first['registers'][19:21];m=memory(first['blocks'])
    assert value(m,nx+0xd8)==tx and value(m,tx+0x10)==424
    device=value(m,nx+0xc8);name=value(m,device+0x560)
    prefixes={a:log.message(c) for a,c in cases.items()}
    stages={}
    for c in cases.values():
        assert c['entry']==TX_RETURN and c['registers'][0]==13
        assert value(memory(c['blocks']),tx+0x18,4)==12
    for label,end,flags,arg in [('unlock',UNLOCKED,12,13),('clear',CLEAR,8,tx),('wake',WAKE,0,tx)]:
        stages[label]=stop(root,label,cases,words,k,end)
        for c in cases.values():
            cur=memory(c['blocks'])
            assert c['registers'][0]==arg and value(cur,tx+0x18,4)==flags
            assert value(cur,tx+8)==0 and value(cur,tx+0x10)==424
    stages['waitq'],slot=wait_input(root,cases,words,tx)
    stages['resumed']=stop(root,'resumed',cases,words,k,RESUMED)
    for c in cases.values():
        cur=memory(c['blocks'])
        assert c['registers'][0]==KERN_NOT_WAITING and value(cur,slot+8,16)==0
        assert value(cur,slot+4,4)==0x01010100
    stages['error']=stop(root,'error',cases,words,k,FAILED)
    for c in cases.values():
        assert c['registers'][0]==13 and c['registers'][20]==nx
    stages['log']=stop(root,'log',cases,words,k,LOG)
    for c in cases.values():
        cur=memory(c['blocks'])
        assert c['registers'][0]==B+0x79924ca
        assert [value(cur,c['sp']+i) for i in (0,8,16,24)]==[B+0x799250c,929,name,13]
    stages['returned']=stop(root,'returned',cases,words,k,RETURN)
    for a,c in cases.items():
        cur=memory(c['blocks']);message=log.message(c)
        assert message.startswith(prefixes[a])
        line=message[len(prefixes[a]):]
        assert line.endswith('nx_mount_initiate_free_space_trims:929: disk0s1 failed to freeze transactions before issuing TRIMs: 13\n'),repr(line)
        assert c['registers'][24]==nx and value(cur,nx+0xd8)==tx
        assert value(cur,tx+0x10)==424 and value(cur,tx+0x18,4)==0
        compressed(root/f'{a}.json.gz',c)
    return dict(stages=stages,transaction=424,flags=[12,8,0],event=hex(tx),queue=hex(slot),
        missing_runtime_table=hex(WAKE_HASH),queue_entries=64,waiters=0,wake_return=KERN_NOT_WAITING,
        synchronize_errno=13,freeze_errno=13,diagnostic=line,returned_to=hex(RETURN),
        trim_issued=False,transaction_committed=False)


def run(args):
    k=KC(args.kernel);words=image(k);reports={}
    for name in ('vm','8g'):
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        reports[name]=r=follow(args.output/name,cases,k,words)
        print(name,r['flags'],r['diagnostic'].strip(),flush=True)
    status='PASS_APFS_NX_FREEZE_RETURN'
    save(args.output/'compact.json',dict(status=status,reports=reports,hardware_input=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-second-window')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-freeze-return')
    run(p.parse_args())
