"""Resume nx_mount's singleton check, typed storage, and second size request."""
import argparse
import copy
from pathlib import Path

from apfs_device_buffers_check import APFS_BYTES
from apfs_nx_cache_setup_check import (ACTORS,B,GLOBAL_INIT,KC,LIVE,add_words,
    compressed,drive,load,memory,parent,save,select,value)
from apfs_nx_memsize_check import SYSCTL,image as sysctl_image

SLOT=B+0xae14dc0
VIEW=B+0x7f6f170
SIZE=0x1b0
BACK=B+0xa7eb8fc
AFTER_QUERY=B+0xa7f0088
ERROR_LOG=B+0xa737ec4


def image(k):
    words=parent.image(k)
    for dst,src in zip(words,sysctl_image(k)):dst.update(src)
    return add_words(k,words,[(0xa7effb4,0xa7f00d8)])


def singleton(root,cases,words,k):
    missing=drive(root/'slot',cases,words,k,BACK)
    assert missing[-1]['strict']==[[1,B+0xa7effe0,SLOT,8]],missing[-1]
    ready=copy.deepcopy(cases)
    for a,c in ready.items():
        compressed(root/f'missing-slot-{a}.json.gz',cases[a])
        parent.dictionary.replace(c,SLOT,8,B+0x1d400000)
        c['nx_global']='software instance already present, no fields consumed'
    warm=drive(root/'present',ready,words,k,BACK)
    assert not warm[-1]['strict'],warm[-1]
    for a,c in ready.items():
        assert c['registers'][0]==0 and c['sp']==cases[a]['sp']+0x90
        assert value(memory(c['blocks']),APFS_BYTES)==value(memory(cases[a]['blocks']),APFS_BYTES)
        compressed(root/f'present-{a}.json.gz',c)
    for c in cases.values():
        parent.dictionary.replace(c,SLOT,8,0)
        c['nx_global']='software instance initially absent'
        raw=parent.declare(c,k,VIEW+0x28,8)
        assert int.from_bytes(raw[4:],'little')&0xfffff8==SIZE
    start=drive(root/'view',cases,words,k,SYSCTL)
    assert start[-1]['strict']==[[1,B+0x802711c,VIEW,8]],start[-1]
    for a,c in cases.items():compressed(root/f'missing-view-{a}.json.gz',c)
    return dict(missing=missing,present=warm,view=start)


def allocate(root,cases,words,k):
    inventory=parent.Inventory(k)
    inventory.next_index=parent.NX_GLOBAL_ID
    inventory.next_address=B+0x1d400000
    previous=value(memory(cases['target']['blocks']),APFS_BYTES)
    inventory.zone(cases,VIEW,SIZE)
    zone=inventory.zones[VIEW]
    obj=zone['pointers'][-1]
    rows=drive(root/'storage',cases,words,k,SYSCTL)
    assert not rows[-1]['strict'],rows[-1]
    for a,c in cases.items():
        cells=memory(c['blocks']);x=c['registers'];sp=c['sp']
        assert x[19]==obj and x[30]==AFTER_QUERY
        assert x[:5]==[B+0x7994269,sp+0x30,sp+0x28,0,0]
        assert value(cells,sp+0x28)==8 and value(cells,sp+0x30)==0
        assert value(cells,SLOT)==0 and value(cells,APFS_BYTES)==previous+SIZE
        assert value(cells,zone['stats'])==SIZE and value(cells,zone['cache']+4,2)==7
        assert not any(cells[obj+i] for i in range(SIZE))
        compressed(root/f'query-{a}.json.gz',c)
    return dict(rows=rows,object=hex(obj),bytes=SIZE,zone=zone['index'],
                before=previous,after=previous+SIZE,published=False)


def run(args):
    root=args.output;k=KC(args.kernel);words=image(k)
    cases={a:load(args.parent/f'{a}.json.gz') for a in ACTORS}
    assert all(c['entry']==GLOBAL_INIT for c in cases.values())
    start=singleton(root,cases,words,k)
    storage=allocate(root,cases,words,k)
    query=drive(root/'query',cases,words,k,ERROR_LOG,stack_pcs=(B+0xa7f009c,))
    assert not query[-1]['strict'],query[-1]
    for a,c in cases.items():
        cells=memory(c['blocks']);x=c['registers'];sp=c['sp']
        assert x[20]==2 and x[30]==B+0xa7f00b0
        assert value(cells,sp+16)==2 and value(cells,SLOT)==0
        assert value(cells,sp+8)==0x1b4a
        compressed(root/f'error-{a}.json.gz',c)
    status='PASS_APFS_NX_GLOBALS'
    save(root/'compact.json',dict(status=status,start=start,storage=storage,
        query=query,errno=2,stop=hex(ERROR_LOG),hardware_input=False))
    print(status,storage['object'],storage['bytes'],hex(ERROR_LOG),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-cache-setup')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-globals')
    run(p.parse_args())
