"""Exercise the preemptible pmap page request with the archived VM queue.

Two explicit IRQ controls at the original MRS. The available-page case
uses the prior real vm_page_release_startup output for an ordinary one-page
software inventory. Stop at the physical-page query before it returns.
"""
import argparse
import copy
from pathlib import Path

import apfs_nx_asid_check as asid
from apfs_nx_asid_check import (ACTORS,B,CPU_STATE,KC,LIVE,PAGE_RETURN,PMAP,
    add_words,compressed,load,memory,parent,save,select,stop,value)

GRAB=B+0x810c2f0
QUERY=B+0x8726ff8
PAGE=B+0x18200000
HEAD=B+0xab5de40
FREE=B+0xaba0fa4
ARCHIVE=LIVE.parent/'pmap-ptd-page-allocation'
FIELDS=[(PAGE,64),(HEAD,8),(FREE,4)]+[(B+a,n) for a,n in
    ((0x79d88e0,8),(0xab81af0,8),(0x79d68f8,8),(0xab60ef0,4),
     (0xab481a0,8),(0xab48198,4),(0xab5dc14,4),(0xab81e48,8),
     (0xab9a420,4),(0xab5dbe4,4))]


def image(k):
    return add_words(k,asid.image(k),[(0x814ce2c,0x814ce80),(0x810c2f0,0x810c62c)])


def copy_queue(c,seed):
    m=memory(c['blocks'])
    assert c['entry']==GRAB and c['registers'][0]==0
    t=c['architecture']['tpidr_el1']
    assert not value(m,t+0x198) and not value(m,t+0x1a8,4) and value(m,t+0xc0,2)&4
    assert value(seed,FREE,4)==1 and (value(seed,PAGE+36,4)>>16)&15==3
    for addr,n in FIELDS:
        assert all(addr+i not in m for i in range(n)),hex(addr)
        c['blocks'].append(dict(address=addr,data=bytes(seed[addr+i] for i in range(n)).hex()))
    c['page_queue_input']='common saved vm_page_release_startup output, one software page'


def follow(root,cases,k,words,seed,expected):
    for c in cases.values():
        assert c['entry']==CPU_STATE and 'daif' not in c['architecture']
    masked=copy.deepcopy(cases)
    for c in masked.values():c['architecture']['daif']=0x80
    declined=stop(root,'irq-masked',masked,words,k,PAGE_RETURN)
    for c in masked.values():
        assert c['registers'][0]==6 and value(memory(c['blocks']),c['sp']+40)==0
    for c in cases.values():c['architecture']['daif']=0
    request=stop(root,'vm-request',cases,words,k,GRAB)
    for c in cases.values():copy_queue(c,seed)
    grab=stop(root,'dequeue',cases,words,k,QUERY)
    for a,c in cases.items():
        m=memory(c['blocks']);x=c['registers']
        assert x[0]==value(seed,PAGE+48,4)<<14 and x[1]==c['sp']+46
        assert x[27]==PAGE and x[30]==B+0x810c62c and not value(m,x[1],1)
        assert not value(m,FREE,4) and not value(m,PAGE) and (value(m,PAGE+36,4)>>16)&15==4
        packed=(HEAD-B)>>6
        assert value(m,HEAD)==packed|(packed<<32)
        for p,n in ((HEAD,8),(FREE,4),(PAGE,64)):
            assert value(m,p,n)==value(expected,p,n),hex(p)
        assert not value(m,PMAP)
        compressed(root/f'{a}.json.gz',c)
    return dict(masked=declined,request=request,dequeue=grab,masked_result=6,
        preemption_depth=0,enabled_daif=0,free_count=[1,0],queue_states=[3,4],
        software_page_pa=hex(x[0]),descriptor_bytes=64,matching_queue_bytes=76,
        physical_query_returned=False,root_page_installed=False,stop=hex(QUERY))


def run(args):
    k=KC(args.kernel);words=image(k);reports={}
    release=load(args.inventory/'release-target.json.gz')
    assert release['status']==0 and not release['strict']
    seed=memory(release['blocks'])
    old=load(args.inventory/'C-v2/same-exhausted-PTD-source-page-release-and-dequeue-C.json.gz')
    expected=memory(old['blocks'])
    for name in ('vm','8g'):
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        reports[name]=r=follow(args.output/name,cases,k,words,seed,expected)
        print(name,r['free_count'],r['queue_states'],r['software_page_pa'],r['stop'],flush=True)
    status='PASS_APFS_NX_PAGE_GRAB'
    save(args.output/'compact.json',dict(status=status,reports=reports,hardware_input=False,
        scope='separate preemptible software caller with explicit DAIF and VM queue'))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-asid')
    p.add_argument('--inventory',type=Path,default=ARCHIVE)
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-page-grab')
    run(p.parse_args())
