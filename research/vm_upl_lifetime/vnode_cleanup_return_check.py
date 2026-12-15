"""Finish vclean with the remaining named stream still on the mount."""
import argparse
from pathlib import Path

import apfs_name_select_check as select
import apfs_outer_lookup_check as outer
import vnode_cleanup_check as cleanup
import vnode_identity_purge_check as purge
from apfs_hash_setup_check import ACTORS, B, KC, LIVE
from apfs_name_select_check import SOURCE, THREAD, ctor, memory, put, value
from apfs_query_publish_check import resume
from vnode_mount_handoff_check import MP, VP

SP = purge.SP
END = B+0x819edf0
SPANS = [(0x819fd6c,0x819fe04),(0x81a03e8,0x81a06d4),
         (0x802ca00,0x802cba0),(0x819e1b4,0x819e214),(0x819e278,0x819e290)]


def initial(parent,actor):
    c = resume(parent,actor,purge.END,SP)
    m = memory(c['blocks'])
    if actor=='C':
        # The caller of vclean used BL at 819EDEC. Its private saved LR
        # predates the first fsync checkpoint.
        vp = value(m,SP+0x28)
        x = c['registers']
        x[19:23] = [vp+0x58,vp,c['architecture']['tpidr_el1'],value(m,SP+0x30)]
        x[29] = SP+0x90
        put(c,SP+0x98,END)
    assert c['registers'][20:22]==[SOURCE,THREAD]
    assert value(m,MP+0x10,4)==2 and value(m,MP+0x40)==VP and value(m,VP+0x20)==SOURCE
    assert value(m,SOURCE+0x28)==VP+0x20 and value(m,MP+0x48)==SOURCE+0x20
    assert value(m,SOURCE+0xb4,4)==2 and value(m,SOURCE+0x58,2)==0x4004
    return c


def run(args):
    out = args.output
    out.mkdir(parents=True,exist_ok=True)
    cases = {a:initial(args.parent,a) for a in ACTORS}
    words = select.source(KC(args.kernel),out,SPANS)
    spills = tuple(B+pc for pc in (0x81a03f0,0x81a03f4,0x81a03f8))
    pair,m = outer.stage(out,'ordinary',cases,words,cleanup.build(out),cleanup.reference,END,
                         private_end=SP+0xa0,retired_stack=(SP+0xa0,ctor.STACK+0x4000),
                         stack_pcs=spills+(B+0x819fdd0,))
    t = pair['target']
    assert t['frame']['sp']==SP+0xa0 and pair['C']['result']['returned']
    assert t['frame']['x'][19]==SOURCE and B+0x819e278 in t['trace']
    assert value(m,MP+0x10,4)==1 and value(m,MP+0x40)==VP and value(m,MP+0x48)==VP+0x20
    assert value(m,VP+0x20)==0 and value(m,VP+0x28)==MP+0x40 and value(m,VP+0xd8)==MP
    assert value(m,SOURCE+0x20,16)==0 and value(m,SOURCE+0xb4,4)==1
    assert value(m,SOURCE+0x58,2)==0x14 and value(m,SOURCE+0xd8)==B+0xabeca18
    assert value(m,SOURCE+0xd0)==value(m,B+0xab86b70) and value(m,SOURCE+0xe0)==0
    assert value(m,SOURCE+0x72,2)==0 and value(m,SOURCE+0x70,2)==1
    assert value(m,SOURCE+8)==value(m,THREAD+0x4a0,4) and value(m,THREAD+0x1a8,4)==0
    assert value(m,MP+0x20)==0 and value(m,VP+0xe0)==ctor.NODE


if __name__=='__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'vnode-identity-purge/ordinary')
    p.add_argument('--output',type=Path,default=LIVE/'vnode-cleanup-return')
    run(p.parse_args())
