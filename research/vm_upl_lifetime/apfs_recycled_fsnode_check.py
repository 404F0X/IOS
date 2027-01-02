"""Use the just-returned vnode and fsnode without refilling the zone."""
import argparse
import ctypes as C
from pathlib import Path

import apfs_hash_setup_check as setup
import apfs_name_select_check as select
import apfs_outer_lookup_check as outer
import apfs_query_hit_check as hit
import apfs_vnode_recycle_check as recycle
import apfs_vnode_reuse_check as reuse
from apfs_hash_setup_check import ACTORS, B, Bus, KC, LIVE, Result, U
from apfs_name_select_check import INODE, SOURCE, THREAD, ctor, memory, value
from apfs_query_publish_check import resume
from vnode_mount_handoff_check import MP, VP

SP = recycle.pressure.SP
RETIRED = (SP,ctor.STACK+0x4000)
CHARGE = B+0xae14de0
SPANS = hit.VID_SPANS+[(0xa708e00,0xa708eec),(0x808de20,0x808de34),
    (0x8088eb0,0x8089050),(0x802d334,0x802d3b4),(0x802bbfc,0x802bc50),
    (0x7fc6720,0x7fc67f0),(0x7fc68c0,0x7fc6924)]


def inputs(parent):
    return {a:resume(parent,a,ctor.PRE,SP) for a in ACTORS}


def probe(args,words,lib,old):
    cases = inputs(args.parent)
    for c in cases.values():
        m = memory(c['blocks'])
        vp = value(m,recycle.SLOT)
        assert vp==SOURCE and value(m,vp+0x70,2)==8
        c.update(entry=reuse.GET,explicit_call='vnode_getwithvid on returned VBAD')
        c['registers'][:2] = [vp,(value(m,vp+0x74,4)-int(old))&0xffffffff]
        c['registers'][30] = ctor.END
    name = 'old-vid' if old else 'current-vid'
    pair,m = outer.stage(args.output,name,cases,words,lib,reuse.get_reference,ctor.END,
                         private_end=SP,retired_stack=RETIRED)
    t = pair['target']
    assert t['frame']['x'][0]==pair['C']['result']['value']==2
    assert B+0x819dfe4 in t['trace'] and B+0x819e0c4 not in t['trace']
    assert value(m,SOURCE+0x64,4)==1 and value(m,SOURCE+8)==0 and value(m,THREAD+0x1a8,4)==0


def allocate(args,words):
    cases = inputs(args.parent)
    before = memory(cases['target']['blocks'])
    pool = cases['target']['fsnode_inventory']
    cache,stats,size = pool['cache'],pool['stats'],pool['slot_size']
    alloc,freed = value(before,cache+8),value(before,cache+0x10)
    assert value(before,cache+4,2)==0 and value(before,cache+6,2)==1
    assert value(before,freed)==INODE and value(before,alloc)==0
    assert value(before,INODE,size)==0 and value(before,SP+0x28)==0
    pair,m = outer.stage(args.output,'reallocated',cases,words,setup.build(args.output),
                         ctor.cached_reference,ctor.END,private_end=SP,retired_stack=RETIRED)
    t = pair['target']
    assert B+0x8088fdc in t['trace'] and t['frame']['sp']==SP
    assert value(m,cache+8)==freed and value(m,cache+0x10)==alloc
    assert value(m,cache+4,4)==value(m,freed)==value(m,alloc)==0
    assert value(m,stats)==value(before,stats)+size==3*size and value(m,stats+8)==size
    assert value(m,CHARGE)==value(before,CHARGE)+0x1a8
    assert value(m,SP+0x28)==pair['C']['result']['fsnode']==t['frame']['x'][26]==INODE
    assert value(m,INODE,4)==0x1a80103 and value(m,INODE+0x98)==1<<44
    group = value(m,B+0xae14cf0)
    assert value(m,group+0x14,4)==7 and value(m,group+0x10,4)==2
    assert value(m,recycle.SLOT)==SOURCE and value(m,SOURCE+0xe0)==value(m,INODE+0x20)==0
    assert value(m,MP+0x40)==VP and value(m,VP+0xe0)==ctor.NODE
    assert value(m,ctor.NODE,size)==value(before,ctor.NODE,size)
    assert value(m,THREAD+0x1a8,4)==0


def run(args):
    args.output.mkdir(parents=True,exist_ok=True)
    words = select.source(KC(args.kernel),args.output,SPANS)
    if 'probe' in args.cases:
        lib = recycle.empty.build(args.output)
        lib.vnode_getwithvid_reference.argtypes = [C.POINTER(Bus),U,U,U,C.c_uint,C.POINTER(Result)]
        for old in (True,False):
            probe(args,words,lib,old)
    if 'allocate' in args.cases:
        allocate(args,words)


if __name__=='__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-vnode-recycle/ordinary')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-recycled-fsnode')
    p.add_argument('--cases',nargs='+',choices=('probe','allocate'),default=('probe','allocate'))
    run(p.parse_args())
