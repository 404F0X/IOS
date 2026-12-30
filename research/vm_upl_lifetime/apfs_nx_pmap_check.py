"""Ordinary task ledger handoff and nascent 64-bit pmap.

An independent component enters the ledger store with the four preserved
inputs already present after the faults counter was allocated. The machine
task fields are separate, not reported as executed here. A second
component runs the zone construction block from pmap_init. Stop at ASID
allocation, before a page-table root, address space or task map exists.
"""
import argparse
import copy
from pathlib import Path

import apfs_nx_ledger_check as ledger
import apfs_nx_counter_check as counter
from apfs_nx_task_check import (ACTORS,B,KC,KERNEL_TASK,LIVE,RESERVED,
    ZONE_CREATE,add_words,compressed,load,memory,parent,save,select,
    single_slot,stop,value)

ATTACH=B+0x8059380
OPTIONS=B+0x8143de0
CREATE=B+0x8142144
ZONE_READ=B+0x81421a4
ZONE_INIT=B+0x8143d4c
PUBLISHED=B+0x8143d70
ZONE_PTR=B+0x79d87e8
NAME=B+0x7059033
INDEX=14
ZONE=B+0xab60f40+INDEX*192
STATS=counter.SLAB+64
CACHE=B+0x1c900e00
PMAP=B+0x1dc60000+0x40
ASID=B+0x813c42c


def image(k):
    return add_words(k,counter.image(k),[(0x8059380,0x80593ec),
        (0x8143d4c,0x8143d70),(0x8143de0,0x8143e4c),(0x8142144,0x8142214)])


def enter(c):
    m=memory(c['blocks']);x=c['registers']
    assert c['entry']==counter.END and x[19]==value(m,KERNEL_TASK)
    assert value(m,x[19]+0x360)==counter.COUNTER_PAGE
    assert x[23]==ledger.SLOT and (x[24],x[26])==(0,1)
    assert value(m,ledger.SLOT+8,4)==1 and not value(m,x[19]+0x308)
    c.update(entry=ATTACH,task_ledger_component=dict(
        entry=hex(ATTACH),source=hex(counter.END),live_inputs=['x19','x23','w24','w26'],
        faults_counter_present=True,intervening_machine_task_block_executed=False))


def zone_input(c,k,seed):
    m=memory(c['blocks'])
    assert c['entry']==ZONE_READ and all(ZONE+i not in m for i in range(192))
    raw=bytes(seed[ZONE+i] for i in range(192))
    assert not value(seed,ZONE)
    c['blocks'].append(dict(address=ZONE,data=raw.hex()))
    assert value(m,counter.PERM+0xa8,4)==0x4000-64
    for address,n in ((ZONE_PTR,8),(NAME,5),(B+0x79d69a8+INDEX*4,4)):
        assert all(address+i not in m for i in range(n))
        parent.declare(c,k,address,n)
    assert parent.section(k,NAME,5)[0]==b'pmap\0'
    c['entry']=ZONE_INIT


def follow(root,cases,k,words,seed):
    for c in cases.values():enter(c)
    call=stop(root,'call',cases,words,k,OPTIONS)
    for c in cases.values():
        m=memory(c['blocks']);x=c['registers']
        assert x[:3]==[ledger.SLOT,0,1] and x[30]==B+0x80593ec
        assert value(m,x[19]+0x308)==ledger.SLOT and not value(m,x[19]+0x28)
    retain=stop(root,'retain',cases,words,k,CREATE)
    for c in cases.values():
        assert value(memory(c['blocks']),ledger.SLOT+8,4)==2
        assert c['registers'][:4]==[ledger.SLOT,0,1,c['sp']+12]
    # A late-read-only zone pointer is populated during pmap_init. Stop
    # before the generic immutable-data reader can import its cold zero.
    pending=stop(root,'zone-read',cases,words,k,ZONE_READ)
    helpers=copy.deepcopy(cases)
    for c in helpers.values():zone_input(c,k,seed)
    args=stop(root,'request',helpers,words,k,ZONE_CREATE)
    for h in helpers.values():
        assert h['registers'][:5]==[NAME,192,0x2000000,INDEX,0]
    pub=stop(root,'zone',helpers,words,k,PUBLISHED)
    for a,c in cases.items():
        c['blocks']=helpers[a]['blocks'];m=memory(c['blocks'])
        assert value(m,ZONE_PTR)==ZONE and value(m,ZONE)==ZONE and value(m,ZONE+8)==STATS
        assert value(m,counter.PERM+0xa8,4)==0x4000-96
        single_slot(c,ZONE,CACHE,PMAP,INDEX,192)
        for addr in (B+0x700e780,B+0x700ec60):
            if addr not in m:parent.declare(c,k,addr,16)
        c['pmap_zone_input']='reserved zone 14 default and a detached free 192-byte element'
    init=stop(root,'initial',cases,words,k,ASID)
    for a,c in cases.items():
        m=memory(c['blocks']);t=value(m,KERNEL_TASK)
        assert c['registers'][0]==PMAP and c['registers'][19]==PMAP
        assert not value(m,CACHE+4,2) and not value(m,CACHE+64)
        assert value(m,PMAP+0x28)==value(m,t+0x308)==ledger.SLOT
        assert value(m,ledger.SLOT+8,4)==2 and not value(m,t+0x28)
        assert value(m,PMAP+0x20)==B+0x79d85b0 and value(m,PMAP+0x95,1)==1
        for dest,src in ((0x70,0x700e780),(0x10,0x700ec60)):
            assert value(m,PMAP+dest,16)==value(m,B+src,16)
        compressed(root/f'{a}.json.gz',c)
    return dict(caller=call,retained=retain,pending=pending,zone_args=args,publication=pub,
        initialized_prefix=init,zone_id=INDEX,size=192,task=hex(t),pmap=hex(PMAP),
        ledger=hex(ledger.SLOT),ledger_refs=[1,2],flags=1,size_argument=0,
        normal_new_map=True,task_map_installed=False,asid_allocated=False)


def run(args):
    k=KC(args.kernel);words=image(k);seed=memory(load(args.reserved)['blocks']);reports={}
    for name in ('vm','8g'):
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        reports[name]=r=follow(args.output/name,cases,k,words,seed)
        print(name,r['pmap'],r['ledger_refs'],hex(ASID),flush=True)
    status='PASS_APFS_NX_PMAP_PREFIX'
    save(args.output/'compact.json',dict(status=status,reports=reports,stop=hex(ASID),
        hardware_input=False,separate_ledger_store_component=True))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-counter')
    p.add_argument('--reserved',type=Path,default=RESERVED)
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-pmap')
    run(p.parse_args())
