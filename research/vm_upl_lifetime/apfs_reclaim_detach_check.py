"""Release the removed inode gate and continue to vnode_clearfsnode."""
import argparse
from pathlib import Path

import apfs_fsync_check as fsync
import apfs_inode_miss_check as miss
import apfs_name_select_check as select
import apfs_outer_lookup_check as outer
import apfs_query_register_check as register
import apfs_reclaim_check as reclaim
import apfs_reclaim_unlink_check as unlink
import apfs_release_check as release
import apfs_source_create_check as source
from apfs_hash_setup_check import ACTORS, B, GLOBAL, KC, LIVE
from apfs_name_select_check import INODE, SOURCE, THREAD, ctor, load, memory, value
from apfs_query_publish_check import resume

SP = unlink.SP-0x50
END = B+0xa79dab8
SPANS = miss.FREE_CODE+[
    (0xa79c2d4,0xa79c314),(0x802e900,0x802e934),(0x802e72c,0x802e8e0),
    (0xa746e98,0xa746e9c),(0xa746f28,0xa746f8c),(0x81a9290,0x81a9354),
    (0x802ca00,0x802cba0),(0x81d10bc,0x81d10c8),(0x815b5a0,0x815b5ac)]
STACK = tuple(B+pc for pc in (0xa79c2f0,0xa79c2f4,0xa79c2f8))


def free_input(parent,actor,supplied):
    c = load(parent/f'{actor}-input.json.gz')
    old = load(parent/f'{actor}.json.gz')
    assert old['status']==4 and old['stop']==miss.FREE
    c.update(entry=miss.FREE,blocks=old['blocks'],sp=SP,boundaries=[])
    m = memory(c['blocks'])
    if actor=='target':
        f = old['frame']
        assert f['sp']==SP
        c.update(registers=f['x'],initial_q=f['q'],initial_nzcv=f['nzcv']<<28)
    else:
        x = c['registers']
        call = old['result']['pending']
        x[:2] = call['arguments'][:2]
        index = (source.bucket(m)-value(m,GLOBAL+0xd48))//8
        count = value(m,GLOBAL+0xd08,4)
        x[19:22] = [x[20],GLOBAL,index%count if count else index]
        x[23] = value(m,unlink.SP+0x5c,4)
        x[26:29] = [0,0,0]
        x[29:31] = [SP+0x40,call['return_pc']]
    assert c['registers'][:2]==[miss.FREE_VIEW,miss.GATE]
    assert c['registers'][19:22]==[INODE,GLOBAL,13]
    if supplied:
        miss.supply_gate_return(c,m,allocated=64)
    return c


def check_rest(m,head):
    stream = value(m,head)
    assert value(m,stream+0x10)==0 and value(m,stream+0x18)==head
    assert stream==ctor.NODE and value(m,stream+0x20)==register.VP
    assert value(m,stream+0x30)==miss.GATE+0x100
    assert value(m,miss.GATE+0x100)==0 and value(m,miss.GATE+0x110,4)==0x60001
    assert value(m,miss.GATE,32)==0 and value(m,miss.FREE_SLOTS)==miss.GATE
    assert value(m,register.LOCAL+6,2)==1
    assert value(m,register.STATS)==64 and value(m,register.STATS+8)==32


def gate(args,lib,words,supplied):
    cases = {a:free_input(args.parent,a,supplied) for a in ACTORS}
    name = 'gate' if supplied else 'inherited'
    end = miss.POST if supplied else B+0x85eced4
    pair,m = outer.stage(args.output,name,cases,words,lib,release.reference,end,
                         private_end=reclaim.SP,retired_stack=(reclaim.SP,ctor.STACK+0x4000),
                         missing=None if supplied else (miss.FREE_VIEW,8))
    if supplied:
        check_rest(m,source.bucket(m))
        assert pair['target']['frame']['sp']==SP and pair['C']['result']['returned']
        assert value(m,THREAD+0x204,4)==2 and value(m,SOURCE+0xe0)==INODE


def detach(args,lib,words):
    cases = {a:resume(args.output/'gate',a,miss.POST,SP) for a in ACTORS}
    before = memory(cases['C']['blocks'])
    pair,m = outer.stage(args.output,'detach',cases,words,lib,source.lookup_reference,END,
                         private_end=reclaim.SP,retired_stack=(reclaim.SP,ctor.STACK+0x4000),
                         stack_pcs=STACK,pending=True)
    check_rest(m,source.bucket(before))
    assert pair['target']['frame']['sp']==unlink.SP
    assert pair['C']['result']['pending']['arguments'][0]==INODE
    assert value(m,register.data.ACCOUNT)==value(before,register.data.ACCOUNT)-32
    assert value(m,SOURCE+0x58,2)==0x4004 and value(m,SOURCE+0xe0)==0
    assert value(m,INODE+0x20)==SOURCE and value(m,SOURCE+0xb4,4)==2
    assert value(m,THREAD+0x204,4)==value(m,THREAD+0x1a8,4)==0
    assert value(m,fsync.LOCK+8,4)==0x420000 and value(m,SOURCE+8)==0


def run(args):
    args.output.mkdir(parents=True,exist_ok=True)
    words = select.source(KC(args.kernel),args.output,SPANS)
    if 'gate' in args.cases or 'inherited' in args.cases:
        lib = release.build(args.output)
        for name in ('inherited','gate'):
            if name in args.cases:
                gate(args,lib,words,name=='gate')
    if 'detach' in args.cases:
        detach(args,source.lookup_library(args.output),words)


if __name__=='__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-reclaim-unlink/unlink')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-reclaim-detach')
    p.add_argument('--cases',nargs='+',choices=('inherited','gate','detach'),
                   default=('inherited','gate','detach'))
    run(p.parse_args())
