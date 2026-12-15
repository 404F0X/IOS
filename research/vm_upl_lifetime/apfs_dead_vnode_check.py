"""Reissue vnode_create_empty after ENOENT or a last put of a recycled VBAD."""
import argparse
import ctypes as C
from pathlib import Path

import apfs_empty_vnode_check as empty
import apfs_inode_miss_check as miss
import apfs_mounted_put_check as mounted
import apfs_name_select_check as select
import apfs_outer_lookup_check as outer
import apfs_source_create_check as source
import apfs_vnode_recycle_check as recycle
from apfs_hash_setup_check import ACTORS, B, Bus, KC, LIVE, Result, U
from apfs_name_select_check import SOURCE, THREAD, ctor, load, memory, put, value
from apfs_query_decode_check import declare
from apfs_query_publish_check import resume
from vnode_mount_handoff_check import MP, VP

SP = mounted.SP
SPANS = empty.SPANS+mounted.SPANS+recycle.SPANS+[
    (0x81a3b6c,0x81a3bc0),(0x81a3a18,0x81a3a28),(0x81a0ee4,0x81a1000),
    (0x819e8d8,0x819e904),(0x819e96c,0x819ea2c)]


def from_miss(parent,a,k):
    c = resume(parent,a,ctor.END,SP)
    # The old miss only imported the globals used by vnode_put. Import the
    # rest of this actor's original one-node pool, never the old vnode bytes.
    pool = load(Path(c['stock_vnode']['origin'])/f'{a}.json.gz')
    old,m = memory(pool['blocks']),memory(c['blocks'])
    for addr,n in ((B+0xaba0e84,4),(B+0xab86a20,4),(B+0xab86a24,4),
                   (B+0xab86a28,8),(B+0xab86aa8,8),(B+0xaba4794,4),(B+0xab86b70,8)):
        assert all(addr+i not in m for i in range(n))
        ctor.add(c,addr,n)
        put(c,addr,value(old,addr,n),n)
    assert value(m,SOURCE+0xd0)==value(old,B+0xab86b70)
    ctor.add(c,mounted.DEAD_LOW,4)
    declare(c,k,recycle.REUSES,8)
    c.update(dead_list_input='single vnode from ENOENT, low water 0 for desiredvnodes=1')
    return c


def last_put(args,words,lib):
    cases = {a:resume(args.parent,a,ctor.PRE,SP) for a in ACTORS}
    for a,c in cases.items():
        if a=='C':
            saved = load(args.pressure/'C-input.json.gz')['registers']
            c['registers'][19:30] = saved[19:30]
        m = memory(c['blocks'])
        assert value(m,miss.DEAD)==value(m,miss.DEAD_COUNT)==0 and value(m,SOURCE+0xb4,4)==0
        ctor.add(c,miss.DEAD+8,8)
        put(c,miss.DEAD+8,miss.DEAD)
        ctor.add(c,B+0xab86ad0,4)
        c.update(dead_list_input='empty TAILQ tail and zero waiters; explicit put of returned VBAD')
    lib.apfs_vnode_put_locked_reference.argtypes = [
        C.POINTER(Bus),C.POINTER(U),U,C.c_uint,C.POINTER(Result)]
    m = mounted.release(args.output,cases,words,source.lookup_library(args.output),lib,
                        'last-put',SOURCE)
    assert value(m,mounted.FREE_LIST)==VP and value(m,mounted.FREE_COUNT)==1
    assert value(m,SOURCE+0x64,4)==value(m,SOURCE+0xb4,4)==value(m,SOURCE+8)==0
    return cases


def create(args,words,lib,name,cases):
    for c in cases.values():
        c.update(entry=empty.ENTRY,explicit_call='A708DF4 after last put')
        c['registers'][30] = ctor.END
    before = memory(cases['target']['blocks'])
    assert value(before,miss.DEAD)==SOURCE and value(before,miss.DEAD+8)==SOURCE+0x10
    assert value(before,miss.DEAD_COUNT)==1 and value(before,SOURCE+0x50,4)&2
    pair,m = outer.stage(args.output,name,cases,words,lib,empty.reference,ctor.PRE,
                         private_end=SP,retired_stack=mounted.RETIRED,
                         stack_pcs=tuple(B+p for p in (0x81a3664,0x81a3668,0x81a3698,
                                                       0x81a0f10,0x81a4878,0x81a487c,0x81a3f74)))
    t = pair['target']
    assert t['frame']['sp']==SP and t['frame']['x'][0]==pair['C']['result']['value']==0
    assert pair['C']['result']['returned'] and value(m,recycle.SLOT)==SOURCE
    assert B+0x819e980 in t['trace'] and B+0x81a0ffc in t['trace']
    assert B+0x819edf0 not in t['trace'] and B+0x8088eb0 not in t['trace']
    assert value(m,miss.DEAD_COUNT)==value(m,miss.DEAD)==value(m,miss.LIST_LOCK)==0
    assert value(m,miss.DEAD+8)==miss.DEAD and value(m,SOURCE+0x18)==0xdeadb
    assert not value(m,SOURCE+0x50,4)&2 and value(m,SOURCE+0x70,2)==8
    assert value(m,SOURCE+0x74,4)==value(before,SOURCE+0x74,4)
    assert value(m,SOURCE+0x64,4)==1 and value(m,SOURCE+0xb4,4)==value(m,SOURCE+8)==0
    assert value(m,recycle.REUSES)==value(before,recycle.REUSES)+1
    assert value(m,B+0xab9a3f0)==value(before,B+0xab9a3f0) and value(m,THREAD+0x1a8,4)==0
    if name=='mixed':
        mounted.check_queue(m,[VP])
        assert value(m,MP+0x40)==VP and value(m,VP+0xe0)==ctor.NODE


def run(args):
    args.output.mkdir(parents=True,exist_ok=True)
    k = KC(args.kernel)
    words = select.source(k,args.output,SPANS)
    lib = empty.build(args.output)
    if 'miss' in args.cases:
        create(args,words,lib,'miss',{a:from_miss(args.miss,a,k) for a in ACTORS})
    if 'mixed' in args.cases:
        create(args,words,lib,'mixed',last_put(args,words,lib))


if __name__=='__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--miss',type=Path,default=LIVE/'apfs-inode-miss/return')
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-vnode-recycle/ordinary')
    p.add_argument('--pressure',type=Path,default=LIVE/'apfs-vnode-pressure/local')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-dead-vnode')
    p.add_argument('--cases',nargs='+',choices=('miss','mixed'),default=('miss','mixed'))
    run(p.parse_args())
