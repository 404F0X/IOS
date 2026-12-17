"""Register the sized resource node and hand the vnode to its original caller."""
import argparse
import copy
import ctypes as C
from pathlib import Path

import apfs_hash_lookup_check as lookup
import apfs_hash_publish_check as publish
import apfs_name_select_check as select
import apfs_outer_lookup_check as outer
import apfs_source_release_check as source
import apfs_vnode_output_check as output
from apfs_hash_setup_check import ACTORS, B, Bus, GLOBAL, KC, LIVE, Result, U
from apfs_name_select_check import INODE, THREAD, ctor, load, memory, prepare, put, save, value
from apfs_query_check import free
from apfs_query_decode_check import declare
from apfs_query_stream_check import HASH, INNER, NODE, RETIRED, VP, data, resume, stage

HASH_SP = INNER-0x70
VIEW = B+0x7f6d970
ZONE = free.ZBASE+203*0xc0
STATS, LOCAL, SLOTS = B+0x18d00000,B+0x18d00100,B+0x18d00200
ALLOCATED, OUTPUT, CLEANUP = B+0xa79bed8,B+0xa709528,B+0xa70980c
SPANS = lookup.SPANS+publish.SPANS+output.SPANS[4:]+source.SPANS+[
    (0xa79ba28,0xa79bad0),(0x8027124,0x802716c),
    (0x8088eb0,0x8089050),(0x7fc6720,0x7fc67f0)]


def gate_address(c):
    return publish.GATE+0x100 if c.get('shared_source') else publish.GATE


def check_source_chain(cells,previous):
    assert value(cells,INODE+0x18)==previous and value(cells,INODE+0x10)==0
    assert value(cells,INODE+0x2c,4)==0 and value(cells,INODE+0x30)==publish.GATE
    assert value(cells,publish.GATE)==0 and value(cells,publish.GATE+0x10,4)==0x60001


def bucket(args,k,a):
    c = resume(args.parent,a,HASH,HASH_SP)
    x = c['registers']
    if a=='C':
        x[8] = x[0]
        x[19:22] = [x[28],value(memory(c['blocks']),INNER+0x80),x[20]]
        x[24],x[29],x[30] = GLOBAL,INNER-0x10,publish.RETURN
    assert x[8]==13 and x[19:22]==[NODE,c.get('resource_name',prepare.NAME),prepare.VOLUME]
    if c.get('shared_source'):
        cells = memory(c['blocks'])
        assert VIEW+0x28 in cells
        slot = value(cells,GLOBAL+0xd48)+8*x[8]
        assert value(cells,slot)==INODE
        check_source_chain(cells,slot)
    else:
        declare(c,k,VIEW+0x28,4)
    return c


def inventory(c):
    if c.get('shared_source'):
        cells = memory(c['blocks'])
        assert value(cells,VIEW)==ZONE and value(cells,VIEW+8)==STATS
        assert value(cells,ZONE)==ZONE and value(cells,ZONE+8)==STATS
        assert value(cells,ZONE+0x34,2)==32 and value(cells,ZONE+0x40)==LOCAL
        assert value(cells,STATS)==32 and value(cells,STATS+0x1c,4)==1
        assert value(cells,LOCAL+4,2)==value(cells,SLOTS)==0
        assert value(cells,LOCAL+8)==SLOTS
        ctor.add(c,gate_address(c),32)
        put(c,SLOTS,gate_address(c))
        put(c,LOCAL+4,1,2)
        c.update(gate_zone_index=203,native_zone_inventory=False,
                 explicit_gate_refill=gate_address(c))
        return
    for addr,n in [(VIEW,16),(ZONE,0xc0),(STATS,32),(LOCAL,64),(SLOTS,64),(publish.GATE,32)]:
        ctor.add(c,addr,n)
    for addr,n,v in [(VIEW,8,ZONE),(VIEW+8,8,STATS),(ZONE,8,ZONE),(ZONE+8,8,STATS),
                     (ZONE+0x34,2,32),(ZONE+0x40,8,LOCAL),(STATS+0x1c,4,1),
                     (LOCAL+4,2,1),(LOCAL+8,8,SLOTS),(SLOTS,8,publish.GATE)]:
        put(c,addr,v,n)
    c.update(gate_zone_index=203,native_zone_inventory=False)


def allocate(args,k,words,lib):
    cases = {a:bucket(args,k,a) for a in ACTORS}
    shared = bool(cases['C'].get('shared_source'))
    assert shared==bool(cases['target'].get('shared_source'))
    if not shared:
        outer.stage(args.output,'request',copy.deepcopy(cases),words,lib,publish.reference,
                    B+0x802711c,missing=(VIEW,8),private_end=INNER,retired_stack=RETIRED)
    for c in cases.values():
        inventory(c)
    pair,m = stage(args.output,'gate',cases,words,lib,publish.reference,ALLOCATED)
    assert pair['target']['frame']['x'][0]==pair['C']['result']['value']==gate_address(cases['C'])
    assert value(m,STATS)==(64 if shared else 32)
    assert value(m,LOCAL+4,2)==value(m,SLOTS)==0
    if shared:
        check_source_chain(m,value(m,GLOBAL+0xd48)+13*8)
    assert value(m,source.DEPTH,4)==3 and value(m,THREAD+0x1a8,4)==0


def register(args,words,lib):
    out = args.output
    cases = {a:resume(out/'gate',a,ALLOCATED,HASH_SP) for a in ACTORS}
    before = memory(cases['C']['blocks'])
    x = cases['C']['registers']
    x[22],x[23] = GLOBAL,x[8]%value(before,GLOBAL+0xd08,4)
    slot = value(before,GLOBAL+0xd48)+8*x[8]
    lock = value(before,value(before,GLOBAL+0xd00)+8*x[23])
    shared = bool(cases['C'].get('shared_source'))
    gate = gate_address(cases['C'])
    first = INODE if shared else 0
    assert cases['target']['registers'][23]==x[23] and value(before,slot)==first
    pair,m = stage(out,'insert',cases,words,lib,publish.reference,publish.RETURN)
    assert pair['target']['frame']['x'][0]==pair['C']['result']['value']==0
    assert value(m,slot)==NODE and value(m,NODE+0x18)==slot and value(m,NODE+0x10)==first
    assert value(m,NODE+0x30)==gate and value(m,gate)==THREAD
    if shared:
        check_source_chain(m,NODE+0x10)
        assert all(before[INODE+i]==m[INODE+i] for i in range(0x1a8) if not 0x18<=i<0x20)
    assert value(m,NODE+0x2c,4)==10 and value(m,source.DEPTH,4)==2
    assert value(m,lock+8,4)==0x420000 and value(m,data.ACCOUNT)==value(before,data.ACCOUNT)+32
    cases = {a:resume(out/'insert',a,publish.RETURN,INNER) for a in ACTORS}
    caller = load(args.parent/'C-input.json.gz')['registers']
    caller[22] = (value(m,INNER+0x3c,4)>>1)&value(m,INNER+0x4c,4)&1
    cases['C']['registers'][19:30] = caller[19:30]
    _,m = stage(out,'finish',cases,words,lib,publish.reference,publish.END)
    assert value(m,slot)==NODE and value(m,gate)==0 and value(m,NODE+0x2c,4)==8
    if shared:
        check_source_chain(m,NODE+0x10)
        assert value(m,NODE+0x10)==INODE and value(m,NODE+0x30)==gate
        assert all(before[INODE+i]==m[INODE+i] for i in range(0x1a8) if not 0x18<=i<0x20)
    assert value(m,source.DEPTH,4)==2 and value(m,lock+8,4)==0x420000


def output_reference(lib,c):
    def component(bus):
        r = Result()
        lib.apfs_output_vnode_reference(C.byref(bus),(U*31)(*c['registers']),c['sp'],7,C.byref(r))
        return r
    return prepare.reference(lib,c,component=component)


def handoff(args,words,lib):
    out = args.output
    cases = {a:resume(out/'finish',a,publish.END,INNER) for a in ACTORS}
    slot = cases['C'].get('resource_output',output.OUTPUT)
    for c in cases.values():
        x,m = c['registers'],memory(c['blocks'])
        assert x[22]==0 and x[25:29]==[INODE,VP,data.RECORD,NODE]
        temporary = value(m,INNER+0x40)
        assert value(m,temporary)==NODE and value(m,INNER+0x68)==slot
        assert value(m,slot)==0
        vnode = value(m,INNER+0x58)
        assert value(m,vnode+0xe0)==INODE
        if c.get('source_link_origin') or c.get('shared_source'):
            assert value(m,INODE+0x20)==vnode and value(m,vnode+0x72,2)==25
        else:
            assert value(m,INODE+0x20)==0
            put(c,INODE+0x20,vnode)
            c.update(source_backlink_from_caller=True)
    pair,m = stage(out,'output',cases,words,lib,output_reference,OUTPUT)
    assert pair['target']['frame']['x'][19]==pair['C']['result']['value']==NODE
    assert value(m,temporary)==0 and value(m,slot)==VP and value(m,source.DEPTH,4)==1


def release(args,k,words,lib):
    out = args.output
    cases = {a:resume(out/'output',a,OUTPUT,INNER) for a in ACTORS}
    slot = cases['C'].get('resource_output',output.OUTPUT)
    extras = source.trace_inputs(k)
    for a,c in cases.items():
        m,x = memory(c['blocks']),c['registers']
        if a=='C':
            x[19],x[24],x[26] = x[0],x[27],value(m,INNER+0x68)
        assert x[19]==NODE and x[21:27]==[0,0,0,data.RECORD,INODE,slot]
        assert all(b['address'] not in m for b in extras)
        c['blocks'].extend(extras)
    count = value(m,INODE+0x144,4)
    _,m = stage(out,'release',cases,words,lib,source.reference,CLEANUP)
    assert value(m,INODE+0x144,4)==count+1 and value(m,source.DEPTH,4)==0
    assert value(m,source.LOCK+8)==value(m,NODE+0xa8)==0x420000
    assert value(m,slot)==VP and value(m,VP+0xe0)==NODE
    if cases['C'].get('shared_source'):
        check_source_chain(m,NODE+0x10)
        assert value(m,NODE+0x10)==INODE
        assert value(m,NODE+0x30)==gate_address(cases['C'])
        assert value(m,gate_address(cases['C']))==0
    save(out/'checks.json',dict(stop=hex(CLEANUP),bucket=13,flags=[10,8],gate_bytes=value(m,STATS),
         output=hex(value(m,slot)),charged=value(m,data.ACCOUNT),thread_locks=0,
         source_backlink_from_caller=cases['C'].get('source_backlink_from_caller',False),
         shared_source=bool(cases['C'].get('shared_source')),gate=hex(gate_address(cases['C'])),
         native_zone_inventory=False))


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel',type=Path,default=select.KERNEL)
    parser.add_argument('--parent',type=Path,default=LIVE/'apfs-query-stream/size')
    parser.add_argument('--output',type=Path,default=LIVE/'apfs-query-register')
    args = parser.parse_args()
    args.output.mkdir(parents=True,exist_ok=True)
    lib = lookup.build(args.output)
    lib.apfs_output_vnode_reference.argtypes = [
        C.POINTER(Bus),C.POINTER(U),U,C.c_uint,C.POINTER(Result)]
    lib.apfs_source_inode_reference.argtypes = [
        C.POINTER(Bus),U,C.POINTER(U),U,C.c_uint,C.POINTER(Result)]
    k = KC(args.kernel)
    words = select.source(k,args.output,SPANS)
    allocate(args,k,words,lib)
    register(args,words,lib)
    handoff(args,words,lib)
    release(args,k,words,lib)
