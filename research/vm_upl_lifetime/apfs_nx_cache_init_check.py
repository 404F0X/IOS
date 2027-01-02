"""Build the per-container cache and its variable-length pointer table."""
import argparse
from pathlib import Path

from apfs_device_buffers_check import APFS_BYTES,GROUP,ZONE_BASE
from apfs_device_locks_check import TAG
from apfs_nx_globals_check import BACK,SLOT
from apfs_nx_manager_check import (ACTORS,B,KC,LIVE,TIME,add_words,
    compressed,drive,load,memory,parent,save,select,value)

VIEW=B+0x7f6eef0
POINTERS=B+0x7f71de0
SIZE=0x510
ARRAY=B+0x85ed560
INITIALIZE=B+0xa7eb99c


def image(k):
    return add_words(k,parent.image(k),[(0xa7eb8fc,0xa7eba6c)])


def object_cache(root,cases,k,words):
    for c in cases.values():
        assert c['entry']==BACK and c['registers'][0]==0
        raw=parent.declare(c,k,VIEW+0x28,8)
        assert int.from_bytes(raw[4:],'little')&0xfffff8==SIZE
    start=drive(root/'type',cases,words,k,ARRAY)
    assert start[-1]['strict']==[[1,B+0x802711c,VIEW,8]],start[-1]
    previous=value(memory(cases['target']['blocks']),APFS_BYTES)
    for a,c in cases.items():compressed(root/f'missing-view-{a}.json.gz',c)
    inv=parent.Inventory(k);inv.next_index=parent.NX_CACHE_ID
    inv.next_address=B+0x1d440000;inv.zone(cases,VIEW,SIZE)
    stock=inv.zones[VIEW];obj=stock['pointers'][-1]
    rows=drive(root/'locks',cases,words,k,ARRAY)
    assert not rows[-1]['strict'],rows[-1]
    for a,c in cases.items():
        m=memory(c['blocks']);x=c['registers'];group=value(m,GROUP)
        assert x[25]==obj and x[0]==POINTERS and x[1]==x[21]*8
        assert x[30]==INITIALIZE and value(m,APFS_BYTES)==previous+SIZE
        assert value(m,stock['stats'])==SIZE and value(m,stock['cache']+4,2)==7
        assert value(m,SLOT) and value(m,SLOT)!=obj
        for lock in (obj,obj+0xf0):
            assert value(m,lock)==value(m,TAG) and value(m,lock+8)==0x420000
        assert value(m,obj+0x170,4)==0x22000000
        assert value(m,obj+0x174,4)==value(m,group+4,4)
        assert [value(m,group+i,4) for i in (16,20)]==[28,22]
        compressed(root/f'array-request-{a}.json.gz',c)
    return dict(view=start,rows=rows,object=hex(obj),bytes=SIZE,
                mutex_count=28,rw_count=22,previous_bytes=previous)


def array(root,cases,k,words,view=POINTERS,back=INITIALIZE,stock_address=B+0x1d480000):
    size=cases['target']['registers'][1]
    assert size in (2048,8192,32768) and cases['target']['registers'][0]==view
    descriptor=drive(root/'descriptor',cases,words,k,back)
    assert descriptor[-1]['strict']==[[1,B+0x8026c88,view+0x48,4]],descriptor[-1]
    for a,c in cases.items():
        compressed(root/f'missing-descriptor-{a}.json.gz',c)
        raw=parent.declare(c,k,view,8)
        assert int.from_bytes(raw[4:],'little')==8
        assert int.from_bytes(parent.declare(c,k,view+0x48,4),'little')==0xe4
        # Isolated variable view, no private accounting, ordinary heap
        # selected for this software run. See kalloc.c:620-640.
        m=memory(c['blocks']);base=value(m,parent.HEAP+0x16,2)
        parent.dictionary.replace(c,view+8,8,0)
        parent.dictionary.replace(c,view+0x20,2,base)
        c['hash_table_heap']='software variable pointer array on existing default heap'
    request=drive(root/'zone',cases,words,k,back)
    z=cases['target']['registers'][0]
    index,rem=divmod(z-ZONE_BASE,0xc0)
    assert not rem and index==base+parent.ordinary_sizes().index(size),(hex(z),request[-1])
    assert request[-1]['strict']==[[1,B+0x8088ee4,z+0x40,8]],request[-1]
    for a,c in cases.items():compressed(root/f'missing-zone-{a}.json.gz',c)
    inv=parent.Inventory(k);inv.next_index=index;inv.next_address=stock_address
    # A 32 KiB element spans two of the 16 KiB software pages.
    inv.zone(cases,None,size)
    stock=inv.zones[size]
    for c in cases.values():
        m=memory(c['blocks'])
        parent.dictionary.replace(c,B+0x79d69a8+index*4,4,value(m,parent.HEAP+0x10,1)<<8)
    allocate=drive(root/'allocate',cases,words,k,back)
    assert not allocate[-1]['strict'],allocate[-1]
    for a,c in cases.items():
        assert c['registers'][0]==stock['pointers'][-1]
        assert value(memory(c['blocks']),stock['cache']+4,2)==7
        compressed(root/f'array-{a}.json.gz',c)
    return dict(bytes=size,zone=index,descriptor=descriptor,request=request,allocate=allocate)


def initialize(root,cases,k,words):
    x=cases['target']['registers'];base=x[0];count=x[21];limit=x[26];obj=x[25]
    previous=value(memory(cases['target']['blocks']),APFS_BYTES)
    rows=drive(root/'initialize',cases,words,k,TIME)
    assert not rows[-1]['strict'],rows[-1]
    for a,c in cases.items():
        m=memory(c['blocks'])
        assert value(m,obj+0x2b8)==base and value(m,APFS_BYTES)==previous+count*8
        assert [value(m,obj+i,4) for i in (0x298,0x29c,0x2a0,0x2b0,0x2b4)]==[
            4096,128,limit,count,count-1]
        assert not any(m[base+j] for j in range(count*8))
        written=[]
        for row in rows:
            frame=load(root/'initialize'/f"slice-{row['slice']:02d}"/f'{a}.json.gz')
            written.extend((addr,n,d) for op,pc,addr,n,d in frame['accesses']
                           if op=='w' and pc in (B+0xa7eba04,B+0xa7eba10))
        assert written==[(base+j*8,8,'00'*8) for j in range(count)]
        compressed(root/f'{a}.json.gz',c)
    return dict(rows=rows,buckets=count,mask=count-1,objects=limit,
                array=hex(base),ordered_pointer_stores=count,stop=hex(TIME))


def run(args):
    k=KC(args.kernel);words=image(k);reports={}
    for name in ('vm','8g'):
        root=args.output/name
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        cache=object_cache(root,cases,k,words)
        table=array(root,cases,k,words)
        result=initialize(root,cases,k,words)
        reports[name]=dict(cache=cache,table=table,initialize=result)
        print(name,result['buckets'],result['objects'],result['stop'],flush=True)
    status='PASS_APFS_NX_CACHE_INIT'
    save(args.output/'compact.json',dict(status=status,reports=reports,hardware_input=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-manager')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-cache-init')
    run(p.parse_args())
