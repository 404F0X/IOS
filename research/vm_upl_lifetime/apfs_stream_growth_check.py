"""Use actual cached kalloc for the APFS 24-to-64-byte named-stream buffer."""
import argparse
import copy
import json
from pathlib import Path

import apfs_named_stream_check as named
import apfs_query_check as query
import apfs_name_select_check as select
import apfs_outer_lookup_check as outer
from apfs_hash_setup_check import ACTORS, B, KC, LIVE
from apfs_name_select_check import THREAD, ctor, load, memory, put, save, value
from vnode_ops_initialize_check import section

ENTRY, END = named.ENTRY,named.RETURN
HEAP = B+0x7ad5e60
ALLOC_ZONE = query.free.ZBASE+103*0xc0
OLD_ZONE = query.free.ZBASE+101*0xc0
CACHE, STATS, SLOTS, NEW_DATA = [B+i for i in (0x18a00000,0x18a10000,0x18a20000,0x18a30000)]
OLD_CACHE, OLD_STATS, OLD_SLOTS, META_ROOT = [B+i for i in (0x18a40000,0x18a50000,0x18a60000,0x18b00000)]
SPANS = named.SPANS+[(0x8026c54,0x8026e1c),(0x8088eb0,0x8089050),
                    (0x7fc6720,0x7fc67f0)]


def ensure(c,address,n,fill=0):
    """Supply absent bytes without replacing an existing caller's state."""
    cells = memory(c['blocks'])
    i = 0
    while i<n:
        if address+i in cells:
            i+=1
            continue
        start = i
        while i<n and address+i not in cells:
            i+=1
        ctor.add(c,address+start,i-start,fill)


def declaration(c,k,address,n):
    cells = memory(c['blocks'])
    raw,proof = section(k,address,n)
    if all(address+i in cells for i in range(n)):
        assert bytes(cells[address+i] for i in range(n))==raw
        return
    assert all(address+i not in cells for i in range(n))
    c['blocks'].append(dict(address=address,data=raw.hex(),source=proof))


def set_missing(c,address,n,v):
    cells = memory(c['blocks'])
    if all(address+i in cells for i in range(n)):
        assert value(cells,address,n)==v,(hex(address),value(cells,address,n),v)
    else:
        assert all(address+i not in cells for i in range(n))
        ctor.add(c,address,n)
        put(c,address,v,n)


def inventory(k,c):
    """Add two finite zone inventories while preserving existing CPU/map/heap."""
    x = c['registers']
    assert c['entry']==ENTRY and x[1:3]==[8,0x20] and x[4]==40
    table = x[0]
    cells = memory(c['blocks'])
    old,capacity = value(cells,table+16),value(cells,table+6,2)
    assert capacity==24 and value(cells,table,2)==1
    assert bytes(cells[x[3]+j] for j in range(40))
    return stock_growth(k,c,old,capacity)


def stock_growth(k,c,old,capacity):
    """Provide the growth zone independently of the later table contents."""
    cells = memory(c['blocks'])
    ensure(c,old+capacity,8,0xcc)
    declaration(c,k,HEAP,8)
    declaration(c,k,HEAP+0x10,1)
    set_missing(c,HEAP+0x14,2,0)
    set_missing(c,HEAP+0x16,2,100)
    cpu = value(cells,THREAD+0x1a0)
    ensure(c,cpu,0x48)
    assert value(memory(c['blocks']),cpu,2)==0
    if B+0x79d3b18 in cells:
        root = value(cells,B+0x79d3b18)
    else:
        root = META_ROOT
        set_missing(c,B+0x79d3b18,8,root)
    low,high = B+0x79d3ab0,B+0x79d3ab8
    if low in cells:
        put(c,low,min(value(cells,low),old))
        put(c,high,max(value(cells,high),old+32))
    else:
        set_missing(c,low,8,old&~0x3fff)
        set_missing(c,high,8,(old&~0x3fff)+0x4000)
    set_missing(c,B+0x79d67b8,2,8)
    meta = root+((old>>14)&0xffffffff)*16
    set_missing(c,meta,2,101)
    set_missing(c,query.free.SEC+101*4,4,0x200)
    if named.release.IO_BYTES not in cells:
        set_missing(c,named.release.IO_BYTES,8,capacity)
    for a,n in [(ALLOC_ZONE,0xc0),(CACHE,0x40),(STATS,16),(SLOTS,8),(NEW_DATA,64)]:
        assert all(a+j not in memory(c['blocks']) for j in range(n)),hex(a)
        ctor.add(c,a,n)
    inherited = memory(c['blocks'])
    if OLD_ZONE in inherited:
        assert value(inherited,OLD_ZONE)==OLD_ZONE
        assert value(inherited,OLD_ZONE+0x34,2)==32
        old_cache = value(inherited,OLD_ZONE+0x40)
        old_stats = value(inherited,OLD_ZONE+8)
        assert old_cache and old_stats
        free_slots = value(inherited,old_cache+0x10)
        assert free_slots
        old_count = value(inherited,old_cache+6,2)
        assert old_count<value(inherited,B+0x79d67b8,2)
        assert all(free_slots+8*old_count+i in inherited for i in range(8))
    else:
        old_cache,old_stats,free_slots,old_count = OLD_CACHE,OLD_STATS,OLD_SLOTS,0
        for a,n in [(OLD_ZONE,0xc0),(old_cache,0x20),(old_stats,16),
                    (free_slots,64),(free_slots+0x100,64)]:
            assert a not in memory(c['blocks'])
            ctor.add(c,a,n)
        for a,n,v in [(OLD_ZONE,8,OLD_ZONE),(OLD_ZONE+8,8,old_stats),(OLD_ZONE+0x34,2,32),
                      (OLD_ZONE+0x40,8,old_cache),(OLD_ZONE+0x30,4,1<<27),
                      (old_cache+8,8,free_slots+0x100),(old_cache+0x10,8,free_slots)]:
            put(c,a,v,n)
    for z,size,cache,stats,slots in [(ALLOC_ZONE,64,CACHE,STATS,SLOTS)]:
        for a,n,v in [(z,8,z),(z+8,8,stats),(z+0x34,2,size),(z+0x40,8,cache),
                      (z+0x30,4,((1<<32)+size-1)//size),(cache+8,8,slots+0x100),
                      (cache+0x10,8,slots)]:
            put(c,a,v,n)
    put(c,CACHE+4,1,2)
    put(c,CACHE+8,SLOTS)
    put(c,SLOTS,NEW_DATA)
    c.update(native_zone_inventory=False,explicit_heap_start=100,
             growth_old_cache=old_cache,growth_old_stats=old_stats,
             growth_old_slot=free_slots+8*old_count,
             growth_input='CPU0 retained, 64-byte allocated slot, 32-byte old slab, existing metadata root retained')
    return old


def stage(out,name,cases,words,lib,missing=None):
    return outer.stage(out,name,cases,words,lib,named.reference,
                       missing[0] if missing else END,
                       missing=missing[1:] if missing else None,
                       private_end=min(c['sp'] for c in cases.values()))


def seed_existing_zone(c):
    """A consumed name-string slot leaves live stats and an existing magazine."""
    cells = memory(c['blocks'])
    source = c['registers'][3]
    payload = bytes(cells[source+j] for j in range(40))
    c['registers'][3] = c['sp']+0x100
    put(c,c['registers'][3],int.from_bytes(payload,'little'),40)
    cache,stats,slots = [B+i for i in (0x18c00000,0x18c10000,0x18c20000)]
    for a,n in [(OLD_ZONE,0xc0),(cache,0x20),(stats,16),(slots,64),(slots+0x100,64)]:
        ctor.add(c,a,n)
    for a,n,v in [(OLD_ZONE,8,OLD_ZONE),(OLD_ZONE+8,8,stats),(OLD_ZONE+0x34,2,32),
                  (OLD_ZONE+0x40,8,cache),(OLD_ZONE+0x30,4,1<<27),
                  (cache+8,8,slots+0x100),(cache+0x10,8,slots),(cache+6,2,2),
                  (stats,8,32),(stats+8,8,64),(slots,8,B+0x18c30000),
                  (slots+8,8,B+0x18c30020)]:
        put(c,a,v,n)
    c['preexisting_zone101']='one allocation, two frees, retained live magazine, stack source'


def check(c,row,before,old):
    m = memory(row['blocks'])
    source,table = c['registers'][3],c['registers'][0]
    cache,stats,slot = [c[n] for n in ('growth_old_cache','growth_old_stats','growth_old_slot')]
    assert value(m,table+16)==NEW_DATA
    assert [value(m,table+i,2) for i in (0,2,4,6)]==[2,4,64,64]
    assert bytes(m[NEW_DATA+j] for j in range(24))==bytes(before[old+j] for j in range(24))
    assert bytes(m[NEW_DATA+24+j] for j in range(40))==bytes(before[source+j] for j in range(40))
    assert not any(m[old+j] for j in range(32))
    assert value(m,slot)==old and value(m,cache+6,2)==value(before,cache+6,2)+1
    assert value(m,stats)==value(before,stats)
    assert value(m,stats+8)==value(before,stats+8)+32
    assert value(m,CACHE+4,2)==0 and value(m,STATS)==64
    assert value(m,named.release.IO_BYTES)==value(before,named.release.IO_BYTES)+40
    assert value(m,named.release.data.ACCOUNT)==value(before,named.release.data.ACCOUNT)+40
    assert value(m,THREAD+0x1a8,4)==value(before,THREAD+0x1a8,4)


def run(args):
    out = args.output
    out.mkdir(parents=True,exist_ok=True)
    k = KC(args.kernel)
    lib = named.build(out)
    words = select.source(k,out,SPANS)
    cases = {a:named.inputs(args,a) for a in ACTORS}
    stage(out,'request',copy.deepcopy(cases),words,lib,(B+0x8026c78,HEAP+0x14,2))
    for name,inherited in [('cached',False),('existing-zone',True)]:
        inputs = copy.deepcopy(cases)
        if inherited:
            for c in inputs.values():
                seed_existing_zone(c)
        old = {a:inventory(k,c) for a,c in inputs.items()}
        baseline = {a:memory(c['blocks']) for a,c in inputs.items()}
        pair,_ = stage(out,name,inputs,words,lib)
        for a,row in pair.items():
            check(inputs[a],row,baseline[a],old[a])
    # Stage receipts are small JSON files, while actor frames are compressed.
    rows = [json.loads((out/name/'checks.json').read_text()) for name in ('request','cached','existing-zone')]
    save(out/'checks.json',dict(stop=hex(END),old_bytes=24,old_zeroed=32,new_bytes=64,
                                allocation_zone=103,old_zone=101,native_zone_inventory=False,
                                words=sum(r['words'] for r in rows),accesses=sum(r['accesses'] for r in rows)))


if __name__=='__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-outer-name/name-append')
    p.add_argument('--stream',type=Path,default=LIVE/'apfs-xfield-append/request')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-stream-growth')
    run(p.parse_args())
