"""Allocate a real external-list UPL for the one-page software resident case.

The delay-work type, variable UPL view and page-list size use the retained
KC declarations. The software zone stock and single page array are explicit.
No prepared header, allocator return, bitmap or physical I/O result is input.
"""
import argparse
from pathlib import Path

import apfs_nx_upl_resident_check as prior
from apfs_nx_upl_resident_check import (ACTORS,B,IOPL,KC,LIVE,OBJECT,PAGE,
    add_words,compressed,field,load,memory,parent,save,select,stop,value)
from apfs_nx_resolve_check import replenish
from apfs_nx_descriptor_prepare_check import LAYOUT

WORK_VIEW=B+0x7ad7d60
UPL_VIEW=B+0x7aeb180
CREATE=B+0x80fabb4
CREATED=B+0x80fbd88
PUBLISHED=B+0x80fbe14
WORK_BASE=B+0x1de80000
DATA_BASE=B+0x1dec0000
WORK_INDEX=689


def image(k):
    return add_words(k,prior.image(k),[(0x80fbb78,0x80fd628),(0x80fabb4,0x80fae00),
        (0x80275fc,0x802764c),(0x8026c54,0x8026e40)])


def page_array_input(path,c):
    """Identify the test page using the same software row as the buffer."""
    m=memory(load(path)['blocks'])
    rows=value(m,B+0x7ad6478)
    pa,va,pages=value(m,rows),value(m,rows+8),value(m,rows+16,4)
    address=int(c['resident_profile']['va'],0)
    assert va<=address<va+pages*0x4000 and not (address|pa|va)&0x3fff
    assert c['wire_input']['geometry']['software_va']==va
    return dict(source=str(path),row_va=hex(va),row_pa=hex(pa),row_pages=pages,
                software_ppn=(pa+address-va)>>14)


def inventory(cases,k,row):
    raw,_=parent.section(k,WORK_VIEW+0x2c,4)
    requested=int.from_bytes(raw,'little')&0xfffff8
    size=(requested+15)&-16
    assert requested==520 and size==528
    inv=parent.Inventory(k);inv.next_index=WORK_INDEX;inv.next_address=WORK_BASE
    for c in cases.values():
        assert WORK_VIEW not in memory(c['blocks'])
        parent.declare(c,k,WORK_VIEW+0x2c,4)
    inv.zone(cases,WORK_VIEW,size)
    z=inv.zones[WORK_VIEW];zone=z['zone'];cache=z['cache']
    count,pad=divmod(0x4000,size)
    # One-page magazines store the first element after the leading padding.
    # Use that layout for the transient work context, which is freed in-call.
    for c in cases.values():
        for p,n,v in ((zone+0x36,2,pad),(zone+0x38,2,1),(zone+0x3a,2,count)):
            parent.dictionary.replace(c,p,n,v)
        for j,p in enumerate(z['pointers']):
            block=next(row for row in c['blocks'] if row['address']==p)
            assert len(block['data'])==size*2 and bytes.fromhex(block['data'])==bytes(size)
            block['address']+=pad
            parent.dictionary.replace(c,cache+0x40+j*8,8,p+pad)
        m=memory(c['blocks'])
        data_index=value(m,B+0x7ad5e76,2)
        data_zone=B+0xab60f40+data_index*192
        data_cache=value(m,data_zone+0x40)
        assert value(m,data_zone+0x34,2)==16 and not value(m,data_cache+4,2)
        replenish(c,data_index,16,DATA_BASE,1)
        for addr,n in ((B+0xab35440,4),(B+0xab5dbd0,4),(B+0xab5daf0,4),
                (UPL_VIEW+0x48,4),(UPL_VIEW+8,8),(UPL_VIEW+0x20,2)):
            assert addr not in m
            parent.declare(c,k,addr,n)
        for p,n,v in ((B+0x79d68f8,8,PAGE),(B+0x79d88e0,8,PAGE),
                (B+0xab81af0,8,PAGE+0x30),(B+0xab81af8,4,row['software_ppn'])):
            field(c,p,n,v,'single resident array using archived software row page number')
        c['iopl_fixture']=dict(work_view=hex(WORK_VIEW),work_index=WORK_INDEX,
            requested=requested,element=size,work_pad=pad,work_cache=cache,
            work=z['pointers'][-1]+pad,bitmap_cache=data_cache,bitmap=DATA_BASE,
            upl_view='compiled declaration on existing software heap',
            single_page_array=hex(PAGE),software_first_page=row['software_ppn'],row=row,
            storage_io_performed=False)
    return next(iter(cases.values()))['iopl_fixture']


def follow(root,cases,k,words,row):
    profile=inventory(cases,k,row);work=profile['work']
    first=cases['target'];x=first['registers'];out=x[3];info=x[4]
    assert first['entry']==IOPL and x[0]==OBJECT and x[2]==4096 and x[6:8]==[0x1401,3]
    context=stop(root,'context',cases,words,k,CREATE)
    for c in cases.values():
        m=memory(c['blocks'])
        assert c['registers'][:3]==[2,0x200,0x4000]
        assert value(m,work+0x200)==c['architecture']['tpidr_el1']
        assert value(m,profile['work_cache']+4,2)==7 and value(m,out)==0
        # Same cold first-use VM lock group as object_initialize_check.py.
        for p in (B+0xab410d8,B+0xab410e4):
            assert p not in m
            assert parent.declare(c,k,p,4)==bytes(4)
    created=stop(root,'created',cases,words,k,CREATED)
    for c in cases.values():
        m=memory(c['blocks']);up=c['registers'][0]
        assert up and value(m,up+0x88)==DATA_BASE and value(m,DATA_BASE)==0
        assert value(m,up+0x18,4)==0x300 and value(m,out)==0
        assert value(m,B+0xab410e4,4)==1 and value(m,up,4)==0x22000000
    published=stop(root,'published',cases,words,k,PUBLISHED)
    for a,c in cases.items():
        m=memory(c['blocks'])
        assert c['registers'][0]==OBJECT and value(m,out)==up
        assert value(m,up+0x38)==OBJECT and value(m,up+0x20)==0
        assert value(m,up+0x28,4)==4096 and value(m,profile['bitmap_cache']+4,2)==0
        assert not value(m,info+4,4)&16
        compressed(root/f'{a}.json.gz',c)
    return dict(context=context,created=created,published=published,profile=profile,
        upl=hex(up),bitmap=hex(DATA_BASE),flags=hex(value(m,up+0x18,4)),
        external_info=hex(info),original_size=4096,rounded_size=16384,
        object_lock_pending=hex(PUBLISHED),iopl_returned=False)


def run(args):
    k=KC(args.kernel);words=image(k);reports={}
    for name in ('vm','8g'):
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        row=page_array_input(args.layout,cases['target'])
        reports[name]=r=follow(args.output/name,cases,k,words,row)
        print(name,r['upl'],r['flags'],r['original_size'],flush=True)
    status='PASS_APFS_NX_IOPL'
    save(args.output/'compact.json',dict(status=status,reports=reports,hardware_input=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--layout',type=Path,default=LAYOUT)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-upl-resident')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-iopl')
    run(p.parse_args())
