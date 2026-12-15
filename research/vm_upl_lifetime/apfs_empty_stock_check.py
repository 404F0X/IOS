"""Allocate an empty vnode from a stocked zone and derive its ID from nanouptime."""
import argparse
from pathlib import Path

import apfs_empty_vnode_check as empty
import apfs_name_select_check as select
import apfs_outer_lookup_check as outer
from apfs_hash_setup_check import ACTORS, B, KC, LIVE
from apfs_name_select_check import THREAD, ctor, load, memory, put, save, value
from apfs_query_decode_check import declare
from vnode_mount_handoff_check import VP

BASE = B+0x19000000
LOCAL, STATS, ITEMS, DEAD_OPS = BASE,BASE+0x100,BASE+0x200,BASE+0x1000
SIZE, HZ, OFFSET = 256,24000000,24
SPANS = empty.SPANS+[(0x7fc6720,0x7fc67f0),(0x81a3dd4,0x81a3f54),(0x81a4a8c,0x81a4ab0)]


def inputs(args,a,k,ticks):
    c = load(args.parent/f'{a}-input.json.gz')
    m = memory(c['blocks'])
    assert c['entry']==empty.ENTRY and value(m,empty.HANDLE)==empty.ZONE
    assert value(m,empty.ZONE+0x40)==0 and value(m,THREAD+0x1a8,4)==0
    assert value(m,empty.vr.CPU,2)==0 and value(m,empty.SP+0x38)==0
    for address,n in [(LOCAL,64),(STATS,16),(ITEMS,8),(VP,SIZE),(B+0xab41c30,4),
                      (B+0xab41c3c,4),(B+0xab28000,4),(B+0xab86b70,8)]:
        ctor.add(c,address,n)
    for address,n,v in [(empty.HANDLE+8,8,STATS),(empty.ZONE,8,empty.ZONE),
                        (empty.ZONE+8,8,STATS),(empty.ZONE+0x34,2,SIZE),(empty.ZONE+0x40,8,LOCAL),
                        (LOCAL+4,2,1),(LOCAL+8,8,ITEMS),(ITEMS,8,VP),(B+0xab41c30,4,9),
                        (B+0xab28000,4,HZ),(empty.vr.CPU+0x50,8,OFFSET),(B+0xab86b70,8,DEAD_OPS)]:
        put(c,address,v,n)
    declare(c,k,B+0xaba4794,4)
    c['architecture']['cntvctss_el0'] = ticks
    c.update(explicit_zone=dict(handle=hex(empty.HANDLE),zone=hex(empty.ZONE),cache=hex(LOCAL),
                                stats=hex(STATS),bytes=SIZE),
             explicit_timebase=dict(hz=HZ,offset=OFFSET),explicit_dead_ops=hex(DEAD_OPS),
             explicit_lock_group=9)
    return c


def run(args):
    out = args.output
    out.mkdir(parents=True,exist_ok=True)
    lib = empty.build(out)
    k = KC(args.kernel)
    words = select.source(k,out,SPANS)
    rows = []
    for name,ticks in [('before',HZ-OFFSET-1),('after',HZ+1)]:
        cases = {a:inputs(args,a,k,ticks) for a in ACTORS}
        pair,m = outer.stage(out,name,cases,words,lib,empty.reference,ctor.PRE)
        assert pair['target']['frame']['x'][0]==pair['C']['result']['value']==0
        assert pair['C']['result']['returned'] and pair['target']['frame']['sp']==empty.SP
        assert value(m,empty.SP+0x38)==VP and value(m,VP+0x70,4)==8
        assert value(m,VP+0x58,2)==0x10 and value(m,VP+0x54,4)==0x800
        assert value(m,VP+0x64,4)==1 and value(m,VP+0x5b,1)==0
        assert value(m,VP+8)==0 and value(m,VP+0x18)==0xdeadb
        assert value(m,VP+0x38)==VP+0x30 and value(m,VP+0xd0)==DEAD_OPS
        assert value(m,VP+0xd8)==value(m,VP+0xe0)==0
        assert value(m,THREAD+0x1a8,4)==value(m,B+0xabec9f8)==0
        assert value(m,B+0xab41c3c,4)==1 and value(m,B+0xab9a3f0)==1
        assert value(m,STATS)==SIZE and value(m,LOCAL+4,2)==value(m,ITEMS)==0
        ns = (ticks+OFFSET)*1000000000//HZ
        vid = value(m,VP+0x74,4)
        assert vid==ns%1000000000
        rows.append(dict(ticks=ticks,vid=vid,iocount=1,references=0))
    save(out/'checks.json',dict(cases=rows,zone_bytes=SIZE,frequency=HZ,offset=OFFSET,
                                stop=hex(ctor.PRE),native_inventory=False))


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel',type=Path,default=select.KERNEL)
    parser.add_argument('--parent',type=Path,default=LIVE/'apfs-empty-vnode/native-refill')
    parser.add_argument('--output',type=Path,default=LIVE/'apfs-empty-stock')
    run(parser.parse_args())
