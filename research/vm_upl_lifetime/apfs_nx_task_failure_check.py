"""Finish the resource-shortage return for the inherited thread control."""
import argparse
from pathlib import Path

import apfs_nx_counter_check as counter
import apfs_nx_pmap_unwind_check as prior
from apfs_nx_pmap_unwind_check import (ACTORS,B,KC,LIVE,PMAP,TASK_CLEANUP,
    add_words,compressed,ledger,load,memory,save,select,stop,value)

COUNTER_RETURN=B+0x805964c
TEMPLATE_DROP=B+0x8028d08
LEDGER_RETURN=B+0x8059654
RETURN=B+0x8059194


def image(k):
    return add_words(k,prior.image(k),[(0x805963c,0x805965c),(0x8059e74,0x8059eac),
        (0x808d3a8,0x808d430),(0x802952c,0x8029580),(0x8028d08,0x8028d80)])


def follow(root,cases,k,words):
    for c in cases.values():
        m=memory(c['blocks']);x=c['registers']
        assert c['entry']==TASK_CLEANUP and x[23]==ledger.SLOT
        assert value(m,x[19]+0x360)==counter.COUNTER_PAGE and value(m,x[19]+0x308)==x[23]
        assert value(m,ledger.SLOT+8,4)==1 and value(m,ledger.ARENA+8,4)==2
        assert not value(m,counter.CACHE+6,2) and not value(m,ledger.CACHE+6,2)
    released=stop(root,'counter',cases,words,k,COUNTER_RETURN)
    for c in cases.values():
        m=memory(c['blocks'])
        assert value(m,counter.CACHE+6,2)==1 and value(m,counter.CACHE+128)==counter.COUNTER_PAGE
        stats=value(m,counter.VIEW+8)
        assert value(m,stats)==value(m,stats+8)==8
    freed=stop(root,'ledger',cases,words,k,TEMPLATE_DROP)
    for c in cases.values():
        m=memory(c['blocks'])
        assert c['registers'][0]==ledger.ARENA and value(m,ledger.SLOT,2072)==0
        assert value(m,ledger.CACHE+6,2)==1 and value(m,ledger.CACHE+128)==ledger.SLOT
        assert value(m,ledger.STATS)==value(m,ledger.STATS+8)==2072
    drop=stop(root,'template',cases,words,k,LEDGER_RETURN)
    for c in cases.values():
        m=memory(c['blocks'])
        assert value(m,ledger.ARENA+8,4)==1 and not value(m,ledger.ARENA+24)
    returned=stop(root,'returned',cases,words,k,RETURN)
    for a,c in cases.items():
        m=memory(c['blocks'])
        assert c['registers'][0]==6
        assert value(m,PMAP,192)==0 and value(m,ledger.SLOT,2072)==0
        assert value(m,counter.COUNTER_PAGE)==0
        compressed(root/f'{a}.json.gz',c)
    return dict(counter=released,ledger=freed,template=drop,returned=returned,
        returned_counter_bytes=8,returned_ledger_bytes=2072,template_refs=[2,1],
        status_code=6,stop=hex(RETURN),task_init_success=False)


def run(args):
    k=KC(args.kernel);words=image(k);reports={}
    for name in ('vm','8g'):
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        reports[name]=r=follow(args.output/name,cases,k,words)
        print(name,r['template_refs'],r['status_code'],r['stop'],flush=True)
    status='PASS_APFS_NX_TASK_FAILURE'
    save(args.output/'compact.json',dict(status=status,reports=reports,
        hardware_input=False,scope='machine-task fields separate; inherited nonpreemptible caller'))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-pmap-unwind')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-task-failure')
    run(p.parse_args())
