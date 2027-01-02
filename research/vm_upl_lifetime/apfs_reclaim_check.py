"""Resume vclean's VNOP_RECLAIM on the same ordinary vnode and mount."""
import argparse
import ctypes as C
from pathlib import Path

import apfs_fsync_check as fsync
import apfs_name_select_check as select
import apfs_outer_lookup_check as outer
from apfs_hash_setup_check import ACTORS, B, Bus, KC, LIVE, Result, U
from apfs_name_handoff_check import produced_bytes
from apfs_name_select_check import INODE, SOURCE, THREAD, ctor, load, memory, prepare, put, value

SP = fsync.SP
START,DESC,END = B+0x819fc04,B+0xab37c70,B+0xa79c3a8
SPANS = [(0x819fc04,0x819fc0c),(0x819fd10,0x819fd4c),(0xa746534,0xa746640),
         (0xa746678,0xa746698),(0x81d0fb0,0x81d0fd0),(0x81cff4c,0x81cff58),
         (0x81d10b0,0x81d10bc),(0x815b5a0,0x815b5ac),(0x802dcbc,0x802dd54)]


def initial(args,actor):
    c = load(args.parent/f'{actor}-input.json.gz')
    old = load(args.parent/f'{actor}.json.gz')
    assert old['stop']==START and old['status']==0
    c.update(blocks=old['blocks'],entry=START,sp=SP,boundaries=[])
    m = memory(c['blocks'])
    if actor=='target':
        f = old['frame']
        assert f['sp']==SP
        c.update(registers=f['x'],initial_q=f['q'],initial_nzcv=f['nzcv']<<28)
    else:
        # VNOP_FSYNC's still-live argument slots before reuse by VNOP_RECLAIM.
        c['registers'][20] = value(m,SP+0x28)
        c['registers'][22] = value(m,SP+0x38)
    assert c['registers'][20]==SOURCE and c['registers'][22]==value(m,THREAD+0x3e0)
    path = (args.ops/'C' if actor=='C' else args.ops)/f'ordinals-{actor}.json.gz'
    desc = produced_bytes(path,DESC,4,B+0x8198400,B+0x8198400)
    ctor.add(c,DESC,4)
    put(c,DESC,int.from_bytes(bytes.fromhex(desc['data']),'little'),4)
    c.update(reclaim_ordinal=desc)
    return c


def reference(lib,c):
    def component(bus):
        r = Result()
        x = c['registers']
        status = lib.apfs_reclaim_reference(C.byref(bus),x[20],x[22],SP,7,C.byref(r))
        assert status==r.status
        return r
    return prepare.reference(lib,c,component=component)


def run(args):
    out = args.output
    out.mkdir(parents=True,exist_ok=True)
    lib = fsync.source.lookup_library(out)
    lib.apfs_reclaim_reference.argtypes = [C.POINTER(Bus),U,U,U,C.c_uint,C.POINTER(Result)]
    words = select.source(KC(args.kernel),out,SPANS)
    cases = {a:initial(args,a) for a in ACTORS}
    spills = tuple(B+pc for pc in (0xa746568,0xa746588,0xa746638,0xa746684,0xa746688,0xa74668c))
    pair,m = outer.stage(out,'ordinary',cases,words,lib,reference,END,pending=True,
                         private_end=SP,retired_stack=(SP,ctor.STACK+0x4000),stack_pcs=spills)
    t = pair['target']
    assert value(m,DESC,4)==42 and value(m,value(m,SOURCE+0xd0)+42*8)==B+0xa746534
    assert [value(m,SP+offset) for offset in (0x20,0x28,0x30)]==[DESC,SOURCE,value(m,THREAD+0x3e0)]
    assert t['frame']['x'][0]==INODE and t['frame']['sp']==SP-0xf0
    assert value(m,INODE+0x20)==SOURCE and value(m,SOURCE+0xe0)==INODE
    assert value(m,SOURCE+0x78)==0 and value(m,fsync.LOCK+8,4)&0xffff==1


if __name__=='__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'vnode-object-reap/stocked')
    p.add_argument('--ops',type=Path,default=LIVE.parent/'vfs-vnode-ops-initialize')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-reclaim')
    run(p.parse_args())
