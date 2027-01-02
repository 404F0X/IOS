"""Replay reclaim -> process_vp -> vnode_create_empty on the mixed APFS mount."""
import argparse
import ctypes as C
from pathlib import Path

import apfs_empty_vnode_check as empty
import apfs_name_select_check as select
import apfs_outer_lookup_check as outer
import apfs_query_hit_check as hit
import apfs_vnode_pressure_check as pressure
import vnode_cleanup_return_check as cleanup
import vnode_wakeup_input as wake
from apfs_hash_setup_check import ACTORS, B, Bus, KC, LIVE, Result, U
from apfs_name_select_check import SOURCE, THREAD, ctor, memory, prepare, put, value
from apfs_query_decode_check import declare
from apfs_query_publish_check import resume
from vnode_mount_handoff_check import MP, VP

SP = cleanup.SP+0xa0
CREATE_SP = SP+0x130
SLOT = pressure.SP+0x38
REUSES = B+0xab86af0
COUNT_PC, WAITQ_PC, END = B+0x81a3cd0,B+0x8047c74,B+0xa708e00
CASES = {'inherited':COUNT_PC,'ordinary':END,'wrap':END,'waiter':WAITQ_PC,'empty-waitq':END}
MISSING = {COUNT_PC:(REUSES,8),WAITQ_PC:(B+0x79d3a60,8)}
SPANS = hit.VID_SPANS+wake.SPANS+[
    (0x819edf0,0x819ee00),(0x819f05c,0x819f1c8),(0x81a105c,0x81a10b0),
    (0x81a0fd8,0x81a0ff4),(0x81a3a28,0x81a3a2c),(0x81a3cc0,0x81a3d28),
    (0x8707ef4,0x8707f08),(0x8707f70,0x8707f7c),(0x81a4870,0x81a4884),
    (0x81a3f54,0x81a3f7c),(0x819e1b4,0x819e214),(0x819e260,0x819e290),
    (0x81a3ef8,0x81a3f54),(0x81a4a8c,0x81a4ab0),(0xa708dfc,0xa708e00)]


def reference(lib,c):
    def component(bus):
        r = Result()
        lib.apfs_vnode_recycle_reference(C.byref(bus),(U*31)(*c['registers']),c['sp'],7,C.byref(r))
        return r
    return prepare.reference(lib,c,component=component)


def initial(parent,actor):
    c = resume(parent,actor,cleanup.END,SP)
    m = memory(c['blocks'])
    vp = value(m,cleanup.SP+0x28)
    assert vp==SOURCE and value(m,vp+0x70,2)==1 and value(m,vp+0x58,2)==0x14
    assert value(m,vp+0x68)==THREAD and value(m,vp+0xb4,4)==1
    assert value(m,vp+8)==value(m,THREAD+0x4a0,4) and value(m,vp+0x64,4)==0
    # C did not spill private frames. Rebuild their live fields from the
    # local pressure call ABI and compare those inputs with real target spills.
    regs = {19:vp,20:1,22:vp+0x58,24:value(m,vp+0x70,2),26:1}
    spills = [(SP+0x58,value(m,B+0xabed448,4),8),(SP+0x78,value(m,vp+0x18),8),
              (SP+0x90,1,8),(SP+0x98,vp,8),(SP+0xa8,B+0x81a105c,8),
              (SP+0xf0,c['architecture']['tpidr_el1'],8),(SP+0x128,B+0x81a3a28,8),
              (CREATE_SP+0x4c,1,4),(CREATE_SP+0x50,0,8),(CREATE_SP+0x68,SLOT,8)]
    for i,v in regs.items():
        if actor=='C':
            c['registers'][i] = v
        else:
            assert c['registers'][i]==v
    for address,v,n in spills:
        if actor=='C':
            put(c,address,v,n)
        else:
            assert value(m,address,n)==v
    return c


def run(args):
    out = args.output
    out.mkdir(parents=True,exist_ok=True)
    k = KC(args.kernel)
    words = select.source(k,out,SPANS)
    lib = empty.build(out)
    lib.apfs_vnode_recycle_reference.argtypes = [
        C.POINTER(Bus),C.POINTER(U),U,C.c_uint,C.POINTER(Result)]
    for name in args.cases:
        end = CASES[name]
        cases = {a:initial(args.parent,a) for a in ACTORS}
        for c in cases.values():
            if end==END:
                declare(c,k,REUSES,8)
            if name=='wrap':
                put(c,SOURCE+0x74,0xffffffff,4)
            if name in ('waiter','empty-waitq'):
                put(c,SOURCE+0x58,0x1c,2)
            if name=='empty-waitq':
                wake.inventory(c,SOURCE+0x58,B+0x819f180)
        before = memory(cases['target']['blocks'])
        pair,m = outer.stage(out,name,cases,words,lib,reference,end,
                             missing=MISSING.get(end),
                             private_end=pressure.SP,retired_stack=(pressure.SP,ctor.STACK+0x4000),
                             stack_pcs=(B+0x81a4878,B+0x81a487c,B+0x81a3f74))
        t = pair['target']
        assert value(m,SOURCE+0x74,4)==(value(before,SOURCE+0x74,4)+1)&0xffffffff
        assert value(m,SOURCE+0x70,2)==8 and value(m,SOURCE+0x58,2)==0x10
        assert value(m,SOURCE+0x68)==0 and value(m,SOURCE+0x18)==0xdeadb
        assert value(m,MP+0x10,4)==1 and value(m,MP+0x40)==VP and value(m,MP+0x48)==VP+0x20
        assert value(m,VP+0xd8)==MP and value(m,VP+0xe0)==ctor.NODE
        assert value(m,B+0xab9a3f0)==2 and value(m,pressure.mounted.FREE_COUNT)==1
        assert value(m,pressure.mounted.FREE_LIST)==VP and value(m,THREAD+0x1a8,4)==0
        assert value(m,pressure.mounted.miss.LIST_LOCK)==0
        assert bool(pair['C']['result']['returned'])==(end==END)
        if end!=END:
            assert value(m,SLOT)==0 and value(m,SOURCE+0x64,4)==0
            assert value(m,SOURCE+8)==value(m,THREAD+0x4a0,4) and value(m,SOURCE+0xb4,4)==1
            if end==WAITQ_PC:
                assert t['strict_before_frame']['x'][:3]==[SOURCE+0x58,0,0]
            continue
        if name=='empty-waitq':
            queue = int(cases['target']['vnode_wakeup_input']['queue'],16)
            assert B+0x819f180 in t['trace'] and value(m,queue+6,2)==0x0101
        assert t['frame']['sp']==pressure.SP and t['frame']['x'][0]==pair['C']['result']['value']==0
        assert value(m,REUSES)==value(before,REUSES)+1 and value(m,SLOT)==SOURCE
        assert value(m,SOURCE+0x64,4)==1 and value(m,SOURCE+0xb4,4)==0 and value(m,SOURCE+8)==0
        assert value(m,SOURCE+0x54,4)==0x800 and value(m,SOURCE+0xd8,16)==0
        assert value(m,SOURCE+0xd0)==value(m,B+0xab86b70)


if __name__=='__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'vnode-cleanup-return/ordinary')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-vnode-recycle')
    p.add_argument('--cases',nargs='+',choices=CASES,default=list(CASES))
    run(p.parse_args())
