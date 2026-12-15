"""Replay vnode_create_empty at the vnode limit with both APFS nodes on the LRU."""
import argparse
import ctypes as C
from pathlib import Path

import apfs_empty_vnode_check as empty
import apfs_mounted_put_check as mounted
import apfs_name_select_check as select
import apfs_outer_lookup_check as outer
import apfs_query_hit_check as hit
import apfs_vnode_reuse_check as reuse
import vnode_wakeup_input as wake
from apfs_name_handoff_check import produced_bytes
from apfs_hash_setup_check import ACTORS, B, Bus, KC, LIVE, Result, U
from apfs_name_select_check import SOURCE, THREAD, ctor, memory, put, save, value
from apfs_query_publish_check import resume

SP = mounted.SP
RAGE, ATTEMPTS, CALLS = B+0xab86a48,B+0xab86a30,B+0xab86a28
ASYNC, ASYNC_COUNT, CLEANING = B+0xab86a68,B+0xab86b08,B+0xab9a3f8
WAIT, FSYNC, BACKOFF = B+0x80442f0,B+0xa74df50,B+0x7ff83d8
WANTED, FSYNC_DESC = B+0xab86ad0,B+0xab37db0
VPS = (SOURCE,hit.VP)
SPANS = empty.SPANS+mounted.SPANS+hit.VID_SPANS+[
    (0x81a37c8,0x81a37f4),(0x81a38e4,0x81a39a8),(0x81a3a04,0x81a3a34),
    (0x81a3bc0,0x81a3be4),(0x81a3c50,0x81a3c60),(0x81a0ee4,0x81a105c),
    (0x81a10d0,0x81a10f4),(0x81a11c4,0x81a1258),(0x819eb48,0x819ec04),
    (0x819ec44,0x819ecd8),(0x819edd0,0x819edf0),(0x819f814,0x819f870),
    (0x819f928,0x819f950),(0x819f96c,0x819fac4),(0x87195b8,0x8719660),
    (0x87049e4,0x8704a8c),(0x81a3a34,0x81a3ad4)]+wake.SPANS
CASES = ('original','busy-head','both-busy','local','local-dirty')


def initial(parent,actor):
    c = resume(parent,actor,ctor.END,mounted.SP)
    m = memory(c['blocks'])
    mounted.check_queue(m,VPS)
    mounted.check_mount(m,dict.fromkeys(VPS,0))
    assert value(m,B+0xab9a3f0)==value(m,B+0xaba0e84,4)==2
    assert value(m,CALLS)==2 and not value(m,hit.MP+0x70,4)&0x1000
    proc = value(m,value(m,THREAD+0x3e0)+0x18)
    for addr,n in [(proc+0x454,4),(RAGE,16),(ATTEMPTS,8),(ASYNC,16),
                   (ASYNC_COUNT,8),(CLEANING,8)]:
        ctor.add(c,addr,n)
    for queue in (RAGE,ASYNC):
        put(c,queue+8,queue)
    c.update(pressure_input='empty rage/async lists, zero attempts and cleanups, ordinary process')
    return c


def supply_fsync(c,actor,ops):
    # Each actor consumes its own ordinal writer. v_op and its slots
    # already come from the registration carried by the mounted vnode.
    path = (ops/'C' if actor=='C' else ops)/f'ordinals-{actor}.json.gz'
    writer = B+0x8198400
    block = produced_bytes(path,FSYNC_DESC,4,writer,writer)
    ctor.add(c,FSYNC_DESC,4)
    put(c,FSYNC_DESC,int.from_bytes(bytes.fromhex(block['data']),'little'),4)
    for addr in (B+0x7ad6114,B+0x7ad6108):
        ctor.add(c,addr,4)
    c.update(fsync_ordinal=block,explicit_policy_lists='empty static and dynamic lists')


def check_case(args,name,lib,words):
    cases = {a:initial(args.parent,a) for a in ACTORS}
    busy = {'busy-head':1,'both-busy':2}.get(name,0)
    for index,vp in enumerate(VPS[:busy]):
        m = reuse.acquire(args.output,cases,words,lib,f'{name}-get-{index}',vp)
        mounted.check_queue(m,VPS)
        assert value(m,vp+0x64,4)==1
    end = BACKOFF if busy==2 else FSYNC if name=='local' else WAIT
    for actor,c in cases.items():
        m = memory(c['blocks'])
        if end==WAIT:
            wake.inventory(c)
            ctor.add(c,WANTED,8)
            ctor.add(c,B+0xab28004,4)
            put(c,B+0xab28004,value(m,B+0xab28000,4)//1000000,4)
        if end==FSYNC:
            supply_fsync(c,actor,args.ops)
        if name.startswith('local'):
            put(c,hit.MP+0x70,value(m,hit.MP+0x70,4)|0x1000,4)
        if name=='local-dirty':
            put(c,SOURCE+0x54,value(m,SOURCE+0x54,4)|0x04000000,4)
        c.update(entry=empty.ENTRY,sp=SP,explicit_call='A708DF4',pressure_case=name)
        c['registers'][30] = ctor.END
    pair,m = outer.stage(args.output,name,cases,words,lib,empty.reference,end,
                         private_end=SP,retired_stack=mounted.RETIRED,pending=True,
                         stack_pcs=(B+0x81a0f10,B+0x81a10ec,B+0x81a3a2c,
                                    B+0x81a3a78,B+0x81a3a7c,B+0x819f9ac,
                                    B+0x819faa0,B+0x819faa4))
    assert not pair['C']['result']['returned'] and value(m,SP+0x38)==0
    assert value(m,CALLS)==3+busy and value(m,ATTEMPTS)==min(busy+1,2)
    assert value(m,B+0xab9a3f0)==2
    assert value(m,mounted.miss.LIST_LOCK)==(THREAD if end==WAIT else 0)
    assert value(m,mounted.FREE_COUNT)==int(busy==0)
    assert value(m,mounted.FREE_LIST)==(hit.VP if not busy else 0)
    assert value(m,mounted.FREE_LIST+8)==(hit.VP+0x10 if not busy else mounted.FREE_LIST)
    if not busy:
        assert value(m,hit.VP+0x18)==mounted.FREE_LIST and value(m,hit.VP+0x10)==0
    for i,vp in enumerate(VPS):
        assert value(m,vp+0x64,4)==int(i<busy)
        if i<busy:
            assert value(m,vp+0x18)==0xdeadb and value(m,vp+0xb4,4)==1
            assert value(m,vp+8)==0
    if end==WAIT:
        vp = VPS[busy]
        assert value(m,ASYNC)==vp and value(m,ASYNC+8)==vp+0x10
        assert value(m,vp+0x18)==ASYNC and value(m,vp+0x10)==0
        assert value(m,vp+0x50,4)&4 and value(m,ASYNC_COUNT)==1
        assert value(m,mounted.REUSABLE)==2-busy
        assert value(m,vp+0xb4,4)==1 and value(m,vp+8)==0
        assert value(m,THREAD+0x1a8,4)==1 and value(m,SP-0x64,4)==1
        assert value(m,WANTED,4)==value(m,WANTED+4,4)==1
        assert value(m,SP-0x80)==value(m,SP-0x78,4)==1
        queue = int(cases['target']['vnode_wakeup_input']['queue'],16)
        assert value(m,queue+6,2)==0x0101
        assert pair['target']['pending'][-1]['arguments'][:4]==[WANTED,1,10000,1000]
    else:
        assert value(m,ASYNC)==value(m,ASYNC_COUNT)==0
        assert value(m,mounted.REUSABLE)==value(m,mounted.FREE_COUNT)
        assert value(m,THREAD+0x1a8,4)==0
    if end==FSYNC:
        assert value(m,CLEANING)==1 and value(m,SOURCE+0x68)==THREAD
        assert value(m,SOURCE+0x58,2)&6==4 and value(m,SOURCE+8)==0
        assert value(m,SOURCE+0xb4,4)==2 and value(m,SOURCE+0x18)==0xdeadb
        block = pair['target']['pending'][-1]['arguments'][0]
        assert [value(m,block+i*8) for i in range(4)]==[
            FSYNC_DESC,SOURCE,1,value(m,THREAD+0x3e0)]
        assert value(m,FSYNC_DESC,4)==25 and value(m,value(m,SOURCE+0xd0)+25*8)==FSYNC
    return dict(name=name,stop=hex(end),attempts=value(m,ATTEMPTS),
                free=value(m,mounted.FREE_COUNT),asynchronous=value(m,ASYNC_COUNT))


def run(args):
    args.output.mkdir(parents=True,exist_ok=True)
    words = select.source(KC(args.kernel),args.output,SPANS)
    lib = empty.build(args.output)
    lib.vnode_getwithvid_reference.argtypes = [C.POINTER(Bus),U,U,U,C.c_uint,C.POINTER(Result)]
    rows = [check_case(args,name,lib,words) for name in args.cases]
    save(args.output/'checks.json',dict(origin=str(args.parent),rows=rows))


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel',type=Path,default=select.KERNEL)
    parser.add_argument('--parent',type=Path,default=LIVE/'apfs-vnode-reuse/24-put')
    parser.add_argument('--ops',type=Path,default=LIVE.parent/'vfs-vnode-ops-initialize')
    parser.add_argument('--output',type=Path,default=LIVE/'apfs-vnode-pressure')
    parser.add_argument('--cases',nargs='+',choices=CASES,default=CASES)
    run(parser.parse_args())
