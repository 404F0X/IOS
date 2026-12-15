"""Register a competing fsnode, then acquire the original ResourceFork at the tail."""
import argparse
import ctypes as C
from pathlib import Path

import apfs_hash_lookup_check as lookup
import apfs_hash_publish_check as publish
import apfs_name_select_check as select
import apfs_outer_lookup_check as outer
import apfs_query_hit_check as hit
import apfs_query_register_check as register
from apfs_hash_setup_check import ACTORS, B, Bus, GLOBAL, KC, LIVE, Result, U
from apfs_name_select_check import THREAD, ctor, load, memory, prepare, put, save, value
from apfs_query_hit_check import CANDIDATE, NAME, NODE, SP, VP, VOLUME, data, output, resume
from apfs_vnode_return_check import reference as return_reference

GATE = B+0x18f10000
SPANS = hit.SPANS+publish.SPANS+lookup.SPANS+register.SPANS
FINISH = B+0xa79c0d8


def candidate(args,a,mode):
    c = resume(args.parent,a,ctor.END,SP)
    m = memory(c['blocks'])
    assert value(m,CANDIDATE+0x18)==value(m,CANDIDATE+0x30)==0
    name = NAME
    if mode=='object':
        put(c,CANDIDATE+8,value(m,NODE+8)+(1<<32))
    elif mode=='volume':
        put(c,CANDIDATE+0x28,value(m,NODE+0x28,4)+16,4)
    else:
        assert mode=='unnamed'
        name = 0
    # The first call consumed slot 0. Restock that magazine with a distinct
    # gate and retain its live bytes-allocated counter and the first gate.
    assert value(m,register.LOCAL+4,2)==value(m,register.SLOTS)==0
    assert value(m,register.STATS)==32 and value(m,publish.GATE)==0
    ctor.add(c,GATE,32)
    put(c,register.LOCAL+4,1,2)
    put(c,register.SLOTS,GATE)
    c['registers'][:3] = [VOLUME,CANDIDATE,name]
    c.update(entry=B+0xa79be30,restocked_gate=GATE,comparison=mode)
    return c


def links(m):
    slot = value(m,GLOBAL+0xd48)+13*8
    assert value(m,slot)==CANDIDATE and value(m,CANDIDATE+0x18)==slot
    assert value(m,CANDIDATE+0x10)==NODE and value(m,NODE+0x18)==CANDIDATE+0x10
    assert value(m,NODE+0x10)==0 and value(m,NODE+0x2c,4)==8
    assert value(m,NODE+0x30)==publish.GATE and value(m,CANDIDATE+0x30)==GATE
    assert value(m,register.STATS)==64 and value(m,data.ACCOUNT)==568
    assert value(m,register.LOCAL+4,2)==value(m,register.SLOTS)==0
    assert value(m,THREAD+0x204,4)==value(m,THREAD+0x1a8,4)==0


def insert(args,words,cache,mode):
    out = args.output
    cases = {a:candidate(args,a,mode) for a in ACTORS}
    pair,m = outer.stage(out,'insert',cases,words,cache,publish.reference,ctor.END)
    assert pair['target']['frame']['x'][0]==pair['C']['result']['value']==0
    assert pair['target']['frame']['sp']==SP and pair['C']['result']['returned']
    links(m)
    flags = 0 if mode=='unnamed' else 8
    assert value(m,CANDIDATE+0x2c,4)==flags|2 and value(m,GATE)==THREAD
    cases = {a:resume(out/'insert',a,ctor.END,SP) for a in ACTORS}
    for c in cases.values():
        c['registers'][0] = CANDIDATE
        c.update(entry=FINISH)
    pair,m = outer.stage(out,'finish',cases,words,cache,publish.reference,ctor.END)
    assert pair['target']['frame']['x'][0]==pair['C']['result']['value']==2
    assert value(m,CANDIDATE+0x2c,4)==flags and value(m,GATE)==0
    links(m)


def read_tail(args,words,cache,lib):
    out = args.output
    cases = {a:resume(out/'finish',a,ctor.END,SP) for a in ACTORS}
    for a,c in cases.items():
        caller = load(args.caller/f'{a}-input.json.gz')
        assert c['registers'][19:]==caller['registers'][19:]
        c['registers'][:6] = caller['registers'][:6]
        c.update(entry=hit.START,sp=caller['sp'])
    _,m = outer.stage(out,'entry',cases,words,lib,prepare.reference,outer.SELECT)
    assert value(m,output.OUTPUT)==0
    hit.select_source(args,words,lib,'source')
    cases = hit.query_cases(args,'source')
    pair,m = outer.stage(out,'tail',cases,words,cache,outer.query_reference,hit.HIT)
    assert pair['target']['frame']['x'][0]==pair['C']['result']['value']==VP
    assert data.read_access(pair['C'],0xa79ba20)==CANDIDATE
    assert data.read_access(pair['C'],0xa79bac0)==NODE
    assert value(m,VP+0xb4,4)==1 and value(m,VP+0x64,4)==3 and value(m,VP+0x5b,1)==2
    links(m)
    cases = {a:resume(out/'tail',a,hit.HIT,SP) for a in ACTORS}
    pair,m = outer.stage(out,'return',cases,words,lib,return_reference,ctor.END)
    for a in ACTORS:
        frame = pair[a]['frame']
        assert frame['x'][0]==0 and frame['sp']==SP+0xa0
        assert frame['x'][19:]==load(args.caller/f'{a}-input.json.gz')['registers'][19:]
    assert value(m,output.OUTPUT)==VP and value(m,VP+0xe0)==NODE
    links(m)
    save(out/'checks.json',dict(bucket=13,head=hex(CANDIDATE),tail=hex(NODE),output=hex(VP),
         iocount=3,hold=1,gate_bytes=64,apfs_bytes=568,explicit_head=True,restocked_gate=True))


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel',type=Path,default=select.KERNEL)
    parser.add_argument('--parent',type=Path,default=LIVE/'apfs-query-hit/duplicate')
    parser.add_argument('--caller',type=Path,default=LIVE/'apfs-vnode-return/outer-save')
    parser.add_argument('--output',type=Path,default=LIVE/'apfs-query-chain')
    args = parser.parse_args()
    args.output.mkdir(parents=True,exist_ok=True)
    words = select.source(KC(args.kernel),args.output,SPANS)
    lib = select.build(args.output)
    lib.apfs_vnode_return_reference.argtypes = [
        C.POINTER(Bus),U,C.POINTER(U),C.POINTER(U),C.c_uint,C.POINTER(prepare.Result)]
    cache = lookup.build(args.output)
    cache.apfs_outer_lookup_reference.argtypes = [
        C.POINTER(Bus),C.POINTER(U),U,C.c_uint,C.POINTER(Result)]
    for mode in ('object','volume','unnamed'):
        sample = argparse.Namespace(**vars(args))
        sample.output = args.output/mode
        insert(sample,words,cache,mode)
        read_tail(sample,words,cache,lib)
