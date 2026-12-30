"""Resolve the disk caller's unchanged UPL request on a resident test map.

Reuse the ordinary one-page object shape of acquisition_check.py. The live
IOKit request here has external page info (0x1401) and a 4 KiB transfer.
Publish only a software input map entry and its backing, never a UPL.
"""
import argparse
from pathlib import Path

import apfs_nx_upl_miss_check as prior
from apfs_nx_upl_miss_check import (ACTORS,B,KC,KERNEL_MAP,LIVE,LOOKUP,PUBLICATION,
    REQUEST,add_words,compressed,field,load,map_seed,memory,parent,save,select,stop,value)

ENTRY,OBJECT,PAGE=B+0x1e600000,B+0x1e604000,B+0x1e608000
IOPL=B+0x80fbb78
LOCK_OBJECT=B+0x80e9f58
REFS=7
PAGE_BYTES=0x4000


def image(k):
    return add_words(k,prior.image(k),[(0x80fb0a4,0x80fbb78),(0x80e9f58,0x80e9fe4),
        (0x802dc10,0x802dcbc)])


def backing(c,seed):
    x=c['registers'];km=seed['address'];va=x[1]
    assert c['entry']==REQUEST and x[0]==km and va%PAGE_BYTES==0
    m=memory(c['blocks'])
    assert value(m,x[2],4)==4096 and value(m,x[6])==0x1401
    assert all(p not in m for p in (ENTRY,OBJECT,PAGE,km+0x38))
    # Keep the published map, shift, pmap and reader lock. Replace the empty
    # tree with a single explicit ordinary mapping in this separate case.
    for p,n,v in ((km+8,8,seed['lock']),(km+0x10,8,ENTRY),(km+0x18,8,ENTRY),
            (km+0x30,4,1),(km+0x38,8,ENTRY+0x20),(B+0xab5d048,8,0)):
        field(c,p,n,v,'single-entry software mapping, no special object lock')
    for p,n in ((ENTRY,0x60),(OBJECT,0x100),(PAGE,0x30)):
        parent.ctor.add(c,p,n)
    packed=(OBJECT>>6)&0xffffffff
    for p,n,v in ((ENTRY,8,km+0x10),(ENTRY+8,8,km+0x10),
            (ENTRY+0x10,8,va),(ENTRY+0x18,8,va+PAGE_BYTES),
            (ENTRY+0x38,8,packed<<32),(ENTRY+0x48,4,0x100),
            (OBJECT,4,0x80000000),(OBJECT+0x18,8,PAGE_BYTES),(OBJECT+0x20,8,PAGE),
            (OBJECT+0x28,4,REFS),(OBJECT+0x2c,4,1),(OBJECT+0x70,4,2),
            (OBJECT+0x7c,4,0x8000),(PAGE+8,4,packed),(PAGE+12,4,packed),
            (PAGE+0x20,4,packed),(PAGE+0x24,4,0x20000)):
        parent.dictionary.replace(c,p,n,v)
    c['resident_profile']=dict(source='acquisition_check.py:18-46 adapted ordinary resident case',
        map_lock=seed['source'],entry=hex(ENTRY),va=hex(va),page_bytes=PAGE_BYTES,
        object=hex(OBJECT),page=hex(PAGE),object_offset=0,initial_references=REFS,
        kernel_map_insertion_executed=False,physical_mapping_admitted=False)


def follow(root,cases,k,words,seed):
    for c in cases.values():
        backing(c,seed)
    first=cases['target'];x=first['registers'];km=x[0];t=first['architecture']['tpidr_el1']
    base=memory(first['blocks']);cnt=value(base,t+0x204,4)
    found=stop(root,'found',cases,words,k,LOCK_OBJECT)
    for c in cases.values():
        m=memory(c['blocks'])
        assert c['registers'][0]==OBJECT and c['registers'][21]==va_from(c)
        assert value(m,km+8)==seed['lock']+1 and value(m,t+0x204,4)==cnt+1
        assert value(m,OBJECT+0x28,4)==REFS and value(m,x[6])==0
    requested=stop(root,'object',cases,words,k,IOPL)
    for a,c in cases.items():
        m=memory(c['blocks']);y=c['registers']
        assert y[:8]==[OBJECT,0,4096,x[3],x[4],x[5],0x1401,3]
        assert y[30]==B+0x80fbb60
        assert value(m,OBJECT+0x28,4)==REFS+1 and value(m,OBJECT+0x7c,4)==0x108000
        assert value(m,OBJECT+0x10)==0 and value(m,km+8)==seed['lock']
        assert value(m,t+0x204,4)==cnt and value(m,x[3])==0 and value(m,x[5],4)==1
        compressed(root/f'{a}.json.gz',c)
    return dict(found=found,requested=requested,profile=first['resident_profile'],
        arguments=[hex(i) for i in y[:8]],stop=hex(IOPL),object_refs=[REFS,REFS+1],
        true_share=True,map_reader_released=True,object_lock_released=True,
        upl_published=False,original_flag_value='0x1401',returned_memory_type=0)


def va_from(c):
    return int(c['resident_profile']['va'],0)


def run(args):
    k=KC(args.kernel);words=image(k);reports={};seed=map_seed(args.publication)
    for name in ('vm','8g'):
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        reports[name]=r=follow(args.output/name,cases,k,words,seed)
        print(name,r['stop'],r['arguments'],flush=True)
    status='PASS_APFS_NX_UPL_RESIDENT'
    save(args.output/'compact.json',dict(status=status,reports=reports,hardware_input=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--publication',type=Path,default=PUBLICATION)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-wire-layout')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-upl-resident')
    run(p.parse_args())
