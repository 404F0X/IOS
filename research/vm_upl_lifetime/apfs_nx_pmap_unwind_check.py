"""Follow the inherited page-allocation failure back to the task caller."""
import argparse
from pathlib import Path

import apfs_nx_asid_check as asid
from apfs_nx_asid_check import (ACTORS,B,KC,LAST,LIVE,LOCK,MAP_PTR,PAGE_RETURN,
    PMAP,add_words,compressed,ledger,load,memory,parent,save,select,stop,value)
from apfs_nx_pmap_check import CACHE,STATS,ZONE

FREE_ID=B+0x813c380
RETURN_ID=B+0x81422c0
FREE_OBJECT=B+0x808838c
INTERNAL_RETURN=B+0x8143e24
TASK_RETURN=B+0x80593ec
TASK_CLEANUP=B+0x805963c


def image(k):
    return add_words(k,asid.image(k),[(0x81422a0,0x8142330),(0x813c380,0x813c42c),
        (0x80294dc,0x8029528),(0x80593ec,0x80593f0),(0x808838c,0x8088518),
        (0x7fc0c00,0x7fc0c80),(0x7fc0cfc,0x7fc0d28)])


def follow(root,cases,k,words):
    previous={}
    for a,c in cases.items():
        assert c['entry']==PAGE_RETURN and c['registers'][0]==6
        m=memory(c['blocks']);previous[a]=m
        assert value(m,PMAP+0x90,2)==1 and value(m,ledger.SLOT+8,4)==2
        assert value(m,value(m,MAP_PTR),256)==(1<<2048)-4
    dispatch=stop(root,'free-id',cases,words,k,FREE_ID)
    for c in cases.values():
        m=memory(c['blocks']);x=c['registers']
        ops=value(m,value(m,PMAP+0x20)+8)
        assert x[0]==PMAP and x[30]==RETURN_ID and value(m,ops+8)==FREE_ID
    released=stop(root,'released',cases,words,k,RETURN_ID)
    for a,c in cases.items():
        m=memory(c['blocks'])
        assert value(m,PMAP+0x90,2)==0 and value(m,LOCK)==0
        assert value(m,LAST,2)==1 and value(m,value(m,MAP_PTR),256)==(1<<2048)-2
        tid=c['architecture']['tpidr_el1']
        assert value(m,tid+0x1a8,4)==value(previous[a],tid+0x1a8,4)
    zero=stop(root,'zeroed',cases,words,k,FREE_OBJECT)
    for c in cases.values():
        assert c['registers'][:4]==[ZONE,STATS,PMAP,192]
        assert value(memory(c['blocks']),PMAP,192)==0
    returned=stop(root,'returned',cases,words,k,INTERNAL_RETURN)
    for a,c in cases.items():
        m=memory(c['blocks'])
        assert c['registers'][0]==0 and value(m,c['sp']+12,4)==6
        assert value(m,ledger.SLOT+8,4)==2
        assert value(m,CACHE+6,2)==1 and value(m,CACHE+128)==PMAP
    dropped=stop(root,'drop-reference',cases,words,k,TASK_RETURN)
    for c in cases.values():
        assert c['registers'][0]==0 and value(memory(c['blocks']),ledger.SLOT+8,4)==1
    cleanup=stop(root,'cleanup',cases,words,k,TASK_CLEANUP)
    for a,c in cases.items():
        assert c['registers'][23]==ledger.SLOT
        compressed(root/f'{a}.json.gz',c)
    return dict(dispatch=dispatch,release=released,zero=zero,returned=returned,
        drop=dropped,caller=cleanup,ledger_refs=[2,1],id_returned=1,free_ids=2047,
        last_id_hint=1,cleared_pmap_bytes=192,internal_error=6,null_pmap=True,
        stop=hex(TASK_CLEANUP),counter_cleanup_executed=False)


def run(args):
    k=KC(args.kernel);words=image(k);reports={}
    for name in ('vm','8g'):
        cases={a:load(args.parent/name/f'inherited-return-{a}.json.gz') for a in ACTORS}
        reports[name]=r=follow(args.output/name,cases,k,words)
        print(name,r['ledger_refs'],r['free_ids'],r['stop'],flush=True)
    status='PASS_APFS_NX_PMAP_UNWIND'
    save(args.output/'compact.json',dict(status=status,reports=reports,
        hardware_input=False,scope='inherited nonpreemptible software caller only'))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-asid')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-pmap-unwind')
    run(p.parse_args())
