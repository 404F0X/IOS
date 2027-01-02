"""Feed each pmap its own archived software 2048-ASID bootstrap bitmap.

The boot component supplied the bitmap, its size and pmap lock-group data.
No hardware capacity, CPU feature register or page-allocation result enters
this run. Keep the original request at the first missing CPU input.
"""
import argparse
import copy
from pathlib import Path

import apfs_nx_pmap_check as prior
from apfs_nx_pmap_check import (ACTORS,ASID,B,KC,LIVE,PMAP,add_words,compressed,
    ledger,load,memory,parent,save,select,stop,value)

BOOT=LIVE.parent/'pmap-bootstrap-asid'
MAX_IDS=B+0x79d87b4
MAP_PTR=B+0x79d87d0
LAST=B+0xabea838
LOCK=B+0xab81938
LOCK_OPTIONS=B+0x79d1cc0
GROUP=B+0xab81948
RETURN=B+0x8142214
PAGE_ALLOC=B+0x814cde8
CPU_STATE=B+0x814ce2c
PAGE_RETURN=B+0x81422a0


def image(k):
    return add_words(k,prior.image(k),[(0x813c42c,0x813c5c0),(0x8142214,0x81422a0),
        (0x814cde8,0x814ce54),(0x814cff0,0x814d010)])


def bootstrap(folder,a):
    path=(folder if a=='target' else folder/'C-v1')/f'source-X24-ASIDs-2048-{a}.json.gz'
    frame=load(path);m=memory(frame['blocks']);ptr=value(m,MAP_PTR)
    assert value(m,MAX_IDS,4)==2048 and value(m,ptr,256)==(1<<2048)-2
    return m,ptr


def follow(root,cases,k,words,seeds):
    depths={}
    for a,c in cases.items():
        m=memory(c['blocks']);seed,ptr=seeds[a]
        assert c['entry']==ASID and c['registers'][0]==PMAP and c['registers'][30]==RETURN
        depths[a]=value(m,c['architecture']['tpidr_el1']+0x1a8,4)
        for p,n in ((MAX_IDS,4),(MAP_PTR,8),(ptr,256),(LOCK_OPTIONS,4),(GROUP,24)):
            assert not any(p+i in m for i in range(n)),hex(p)
            c['blocks'].append(dict(address=p,data=bytes(seed[p+i] for i in range(n)).hex()))
        for p,n in ((LOCK,8),(LAST,2)):
            assert not any(p+i in m for i in range(n))
            assert parent.declare(c,k,p,n)==bytes(n)
        c['asid_profile']='bootstrap software control with 2048 IDs; no prior user pmap allocation'
    allocated=stop(root,'allocated',cases,words,k,RETURN)
    for a,c in cases.items():
        m=memory(c['blocks']);seed,ptr=seeds[a]
        assert c['registers'][0]==1 and c['registers'][19]==PMAP
        assert value(m,LAST,2)==value(m,PMAP+0x90,2)==1
        assert value(m,ptr,256)==value(seed,ptr,256)^2
        assert value(m,LOCK)==0 and value(m,c['architecture']['tpidr_el1']+0x1a8,4)==depths[a]
    page=stop(root,'page-request',cases,words,k,PAGE_ALLOC)
    for a,c in cases.items():
        m=memory(c['blocks']);seed,ptr=seeds[a]
        assert c['registers'][:2]==[c['sp']+0x28,4] and c['registers'][30]==B+0x81422a0
        assert value(m,c['sp']+0x28)==0 and value(m,GROUP+20,4)==value(seed,GROUP+20,4)+1
        assert not value(m,PMAP) and value(m,PMAP+0x28)==ledger.SLOT
        assert value(m,ledger.SLOT+8,4)==2
        assert depths[a]==3 and value(m,B+0x7a92e04,4)==16
    inherited=copy.deepcopy(cases)
    rejected=stop(root,'inherited-return',inherited,words,k,PAGE_RETURN)
    for a,c in inherited.items():
        assert c['registers'][0]==6
        m=memory(c['blocks'])
        assert value(m,c['sp']+0x28)==0 and not value(m,PMAP)
    for c in cases.values():
        parent.dictionary.replace(c,c['architecture']['tpidr_el1']+0x1a8,4,0)
        c['page_request_control']='separate preemptible caller, no DAIF supplied'
    gate=stop(root,'interrupt-state',cases,words,k,CPU_STATE)
    for a,c in cases.items():
        assert 'daif' not in c['architecture']
        assert c['registers'][20]==4 and c['registers'][19]==c['sp']+0x98
        compressed(root/f'{a}.json.gz',c)
    return dict(allocated=allocated,page_request=page,gate=gate,capacity=2048,
        inherited_return=rejected,inherited_preemption=3,inherited_page_result=6,
        separate_preemptible_control=True,
        before_available=2047,after_available=2046,selected_id=1,bitmap=hex(ptr),
        flags=4,stop=hex(CPU_STATE),missing_input='DAIF',root_page_supplied=False)


def run(args):
    k=KC(args.kernel);words=image(k);reports={}
    seeds={a:bootstrap(args.bootstrap,a) for a in ACTORS}
    for name in ('vm','8g'):
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        reports[name]=r=follow(args.output/name,cases,k,words,seeds)
        print(name,r['selected_id'],r['after_available'],r['stop'],flush=True)
    status='PASS_APFS_NX_ASID'
    save(args.output/'compact.json',dict(status=status,reports=reports,hardware_input=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-pmap')
    p.add_argument('--bootstrap',type=Path,default=BOOT)
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-asid')
    run(p.parse_args())
