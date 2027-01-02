"""Normal scalable task-fault counter allocation in the saved task frame.

Construct the per-CPU zone and its counter view from actual startup declarations.
The single-CPU permanent slab and one detached free counter are finite software
inventory. Stop before the call at 8059350.
"""
import argparse
import copy
from pathlib import Path

import apfs_nx_ledger_check as ledger
from apfs_nx_ledger_check import (ACTORS, B, KC, LIVE, add_words, compressed,
    load, memory, parent, save, select, stop, value)

ENTRY, END = B+0x8059310, B+0x8059350
ZONE_START, VIEW_START = B+0x8731918, B+0x87325a4
PERM_START, PERM_END = B+0x8731b84, B+0x8731bac
ZONE_SPEC, VIEW_SPEC = B+0xac16678, B+0xac145a0
VIEW, ZONE_GLOBAL = B+0x79c8490, B+0x7a65c58
PERM = B+0xab610c0
SLAB, COUNTER_PAGE, CACHE = B+0x1de00000, B+0x1de10000, B+0x1c902700
STACK, RETURN = 0x9fb0000, 0x9fb3ff0


def image(k):
    return add_words(k,ledger.image(k),[(0x8059310,0x8059350),
        (0x8731918,0x8731958),(0x8731b84,0x8731bac),
        (0x87325a4,0x87326c8),(0x8085140,0x808534c)])


def declarations(k,fixes):
    assert fixes[ZONE_SPEC]['target']==ZONE_GLOBAL
    assert fixes[VIEW_SPEC]['target']==VIEW
    assert fixes[VIEW_SPEC+8]['target']==ZONE_GLOBAL
    zone=parent.section(k,ZONE_SPEC,48)[0]
    assert int.from_bytes(zone[16:24],'little')==8
    flags=int.from_bytes(zone[24:32],'little')
    assert flags==0x8000000011000000
    assert zone[32:34]==b'\xff\xff' and not int.from_bytes(zone[40:48],'little')
    assert int.from_bytes(parent.section(k,VIEW_SPEC+16,8)[0],'little')==8
    for record,callback,arg in ((B+0xac70a88,ZONE_START,ZONE_SPEC),
                                 (B+0xac6f660,VIEW_START,VIEW_SPEC)):
        assert fixes[record+8]['target']==callback and fixes[record+16]['target']==arg
    return dict(percpu_zone_spec=hex(ZONE_SPEC),percpu_global=hex(ZONE_GLOBAL),
        requested_size=8,zone_flags=hex(flags),counter_view_spec=hex(VIEW_SPEC),
        counter_view=hex(VIEW),zone_startup_record=hex(B+0xac70a88),
        view_startup_record=hex(B+0xac6f660),declaration_and_startup_links_checked=True)


def missing(c, address, n, raw):
    """Admit only missing bytes, preserving all inherited writes."""
    cells=memory(c['blocks']);j=0
    while j<n:
        if address+j in cells:
            assert cells[address+j]==raw[j],(hex(address+j),cells[address+j],raw[j])
            j+=1;continue
        a=j
        while j<n and address+j not in cells:j+=1
        c['blocks'].append(dict(address=address+a,data=raw[a:j].hex()))


def declare(c,k,address,n):
    raw=parent.section(k,address,n)[0]
    missing(c,address,n,raw)
    return raw


def component(c,k,seed,fixes):
    c.update(entry=PERM_START,sp=STACK+0x3f00)
    parent.ctor.add(c,STACK,0x4000,0xcc)
    # Same reserved-zone defaults already used by proc and ledger producers.
    missing(c,PERM,192,bytes(seed[PERM+j] for j in range(192)))
    for a,n in ((B+0xac167b8+2*32,32),(B+0x79d69a8+2*4,4)):
        declare(c,k,a,n)
    assert not value(memory(c['blocks']),PERM)
    c['counter_component']='isolated normal zone/view startup; existing APFS caller retained'


def span(root,label,cases,k,words,end):
    # Preserve strict dependency results while bringing up the component.
    from apfs_nx_object_check import drive
    rows=drive(root/label,cases,words,k,end)
    for actor,c in cases.items():compressed(root/f'{label}-{actor}.json.gz',c)
    assert not rows[-1]['strict'],(label,rows[-1])
    return rows


def permanent_stock(c):
    m=memory(c['blocks']);pva=(SLAB>>14)&0xffffffff
    assert value(m,PERM)==PERM and value(m,PERM+0x34,2)==1
    assert not value(m,PERM+0x9c,4) and not value(m,PERM+0xa8,4)
    parent.ctor.add(c,SLAB,0x4000)
    meta=value(m,B+0x79d3b18)+pva*16
    previous=(PERM+0x9c-(B+0xab28000-4))//4
    # zalloc.c:183-261, 899-1008, 7347-7396; permanent pages use
    # zm_bump and byte counts. Page/VA counts are unscaled for per-CPU zones.
    metadata=2|(1<<12)|(previous<<96)
    for a,n,v in ((meta,16,metadata),(PERM+0x9c,4,pva),
                  (PERM+0xa8,4,0x4000),(PERM+0xac,4,0x4000),
                  (PERM+0x88,4,1),(PERM+0x8c,4,1),(PERM+0x94,4,1)):
        parent.dictionary.replace(c,a,n,v)
    c['counter_permanent_stock']='one zeroed 16-KiB permanent-percpu slab, CPU ordinal zero'


def spec(c,k,fixes,address,n):
    raw=bytearray(parent.section(k,address,n)[0])
    for a,r in fixes.items():
        if address<=a<address+n:
            raw[a-address:a-address+8]=r['target'].to_bytes(8,'little')
    missing(c,address,n,raw)


def counter_stock(c,zone):
    m=memory(c['blocks'])
    assert value(m,zone)==zone and value(m,zone+0x34,2)==8
    offset=value(m,zone+0x36,2)
    slot=COUNTER_PAGE+offset
    assert offset<=0x4000-8 and not offset%8
    assert not value(m,zone+0x40) and CACHE not in m and slot not in m
    parent.ctor.add(c,CACHE,0xc0);parent.ctor.add(c,slot,8)
    for a,n,v in ((CACHE+4,2,1),(CACHE+8,8,CACHE+64),
                  (CACHE+16,8,CACHE+128),(CACHE+64,8,slot),(zone+64,8,CACHE)):
        parent.dictionary.replace(c,a,n,v)
    meta=value(m,B+0x79d3b18)+((COUNTER_PAGE>>14)&0xffffffff)*16
    parent.dictionary.replace(c,meta,16,39|(1<<12))
    parent.dictionary.replace(c,B+0x79d3ab8,8,max(value(m,B+0x79d3ab8),COUNTER_PAGE+0x4000))
    c['counter_stock']='one clean detached 8-byte per-CPU free object on produced dynamic zone 39'
    return slot,offset


def follow(root,cases,k,words,seed,fixes):
    helpers=copy.deepcopy(cases)
    for c in helpers.values():
        assert c['entry']==ENTRY and c['registers'][8]==VIEW
        component(c,k,seed,fixes)
    permanent=span(root,'permanent-zone',helpers,k,words,PERM_END)
    for c in helpers.values():
        permanent_stock(c)
        m=memory(c['blocks']);zid=value(m,B+0xab60f06,2)
        assert zid==39
        zone=B+0xab60f40+zid*192
        for a,n in ((zone,192),(B+0x79d69a8+zid*4,4),(ZONE_GLOBAL,8)):
            declare(c,k,a,n)
        spec(c,k,fixes,ZONE_SPEC,48)
        c.update(entry=ZONE_START);c['registers'][0]=ZONE_SPEC;c['registers'][30]=RETURN
    created=span(root,'counter-zone',helpers,k,words,RETURN)
    for c in helpers.values():
        m=memory(c['blocks']);assert value(m,ZONE_GLOBAL)==zone and value(m,zone)==zone
        assert value(m,zone+0x34,2)==8
        spec(c,k,fixes,VIEW_SPEC,24)
        spec(c,k,fixes,VIEW,32)
        declare(c,k,B+0x79d6980,4)
        c.update(entry=VIEW_START);c['registers'][0]=VIEW_SPEC;c['registers'][30]=RETURN
    viewed=span(root,'counter-view',helpers,k,words,RETURN)
    for a,c in cases.items():
        h=helpers[a];m=memory(h['blocks'])
        assert value(m,VIEW)==zone and value(m,VIEW+8)==SLAB+32
        assert value(m,zone+8)==SLAB and value(m,zone+0x18)==VIEW
        assert value(m,PERM+0xa8,4)==0x4000-64
        assert value(m,B+0x79d6980,4)==2
        c['blocks']=h['blocks'];slot,offset=counter_stock(c,zone)
    allocated=span(root,'counter-allocated',cases,k,words,END)
    for a,c in cases.items():
        m=memory(c['blocks']);t=c['registers'][19]
        assert t==value(m,ledger.KERNEL_TASK)
        instance=c['registers'][23]
        assert value(m,instance+16)==value(m,B+0xab56950)
        assert c['entry']==END and value(m,t+0x360)==slot
        assert not value(m,slot) and not value(m,CACHE+4,2) and not value(m,CACHE+64)
        assert value(m,VIEW+8)==SLAB+32 and value(m,SLAB+32)==8
        assert value(m,SLAB)==0
        assert value(m,PERM+0xa8,4)==0x4000-64
        assert not value(m,t+0x308) and not value(m,t+0x28)
        compressed(root/f'{a}.json.gz',c)
    return dict(permanent=permanent,created=created,viewed=viewed,allocated=allocated,
        zone=hex(zone),zone_id=39,counter_view=hex(VIEW),view_stats=hex(SLAB+32),
        raw_zone_stats=hex(SLAB),task=hex(t),ledger=hex(c['registers'][23]),
        counter=hex(slot),page=hex(COUNTER_PAGE),element_offset=offset,task_offset='0x360',
        counter_value=0,view_allocated_bytes=8,raw_zone_allocated_bytes=0,
        zero_value_source='clean zeroed free inventory consumed by actual allocator',
        permanent_bytes_consumed=64,free_counter_elements=0,stop=hex(END))


def run(args):
    k=KC(args.kernel);words=image(k);fixes=parent.limits.fixups(k)
    declaration_proof=declarations(k,fixes)
    seed=memory(load(ledger.task.RESERVED)['blocks'])
    reports={}
    for sample in ('vm','8g'):
        cases={a:load(args.parent/sample/f'{a}.json.gz') for a in ACTORS}
        reports[sample]=follow(args.output/sample,cases,k,words,seed,fixes)
    status='PASS_APFS_NX_COUNTER'
    save(args.output/'compact.json',dict(status=status,reports=reports,
        declarations=declaration_proof,
        software_inputs=['isolated normal zone/view startup from existing reserved-zone defaults',
            'one zeroed 16-KiB permanent-percpu slab and its ordinary queue/accounting metadata',
            'one clean detached free 8-byte counter; CPU ordinal zero, inherited software architecture profile'],
        public_sources=['osfmk/kern/counter_common.c:36,78-82',
            'osfmk/kern/zalloc.c:150-151,7347-7396,9761-9800,10456-10464'],
        stop=hex(END),hardware_input=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-ledger')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-counter')
    run(p.parse_args())
