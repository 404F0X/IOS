"""Use the live query record for both APFS links, stream insertion and UBC sizing."""
import argparse
import ctypes as C
from pathlib import Path

import apfs_name_select_check as select
import apfs_outer_lookup_check as outer
import apfs_stream_growth_check as growth
import vnode_ubc_complete_check as complete
import vnode_ubc_initialize_check as ubc
from apfs_hash_setup_check import ACTORS, B, Bus, KC, LIVE, U
from apfs_name_select_check import THREAD, ctor, load, memory, prepare, put, save, value
from apfs_query_cache_check import BASE, BUFFER, BUFFER_ZONE, FORK_BUFFER
from apfs_query_mount_check import INNER, RETIRED, SP, VP, check_caller, data
from apfs_query_publish_check import resume

LINK = B+0xa709694
HASH = B+0xa79be7c
NODE = ctor.NODE
LINK_SPANS = [(0xa70949c,0xa7094a0),(0xa709674,0xa709694),(0x81d1cc0,0x81d1ccc)]


def stage(out,name,cases,words,lib,reference,end,*,pending=False):
    return outer.stage(out,name,cases,words,lib,reference,end,pending=pending,
                       private_end=INNER,retired_stack=RETIRED)


def complete_vnode(args,k,words):
    out = args.output
    lib = ubc.build(out)
    lib.vnode_ubc_complete_reference.argtypes = [
        C.POINTER(Bus),C.POINTER(U),U,C.c_uint,C.POINTER(ubc.State),C.POINTER(U),C.POINTER(ubc.Result)]
    state = ubc.State(**load(args.mount/'C.json.gz')['state'])
    def reference(library,c):
        return complete.reference(library,c,state)
    cases = {a:complete.inputs(k,args,a,0,0,prefix=args.vnode/'vnode',stack=SP) for a in ACTORS}
    pair,m = stage(out,'return',cases,words,lib,reference,complete.RETURN)
    assert pair['target']['frame']['x'][0]==pair['C']['result']['value']==0
    assert pair['target']['frame']['sp']==INNER
    before = memory(cases['C']['blocks'])
    assert value(m,state.object+0xac,4)==value(before,state.object+0xac,4)|0x02000000
    expected = FORK_BUFFER if cases['C'].get('shared_source') else BUFFER
    assert value(m,VP+0xb8)==expected and value(m,INNER+0xa0)==VP
    check_caller(m)


def link_input(args,a):
    c = resume(args.output/'return',a,complete.RETURN,INNER)
    # vnode_initialize used a function ABI. Recover only the caller's
    # callee-saves, leaving X0 and all memory from the live XNU return.
    parent = args.vnode/'params'
    params = load(parent/f'{a}.json.gz')
    if a=='target':
        saved = params['frame']['x']
    else:
        saved = load(parent/'C-input.json.gz')['registers']
        saved[26] = params['result']['node']+0xa0
    x = c['registers']
    x[19:30] = saved[19:30]
    assert x[22]==ctor.SP+0x38 and x[26:29]==[NODE+0xa0,data.RECORD,NODE]
    assert value(memory(c['blocks']),x[22])==VP
    c.update(caller_source=str(parent),callee_saves='APFS parameters at A709498')
    return c


def link(args,words,lib):
    cases = {a:link_input(args,a) for a in ACTORS}
    pair,m = stage(args.output,'link',cases,words,lib,prepare.reference,LINK)
    assert pair['target']['frame']['x'][26]==pair['C']['result']['value']==VP
    assert value(m,INNER+0xa0)==value(m,ctor.SP+0x38)==0
    assert value(m,NODE+0x20)==VP and value(m,VP+0x72,2)==25
    check_caller(m)


def extract(args,words,lib):
    cases = {a:resume(args.output/'link',a,LINK,INNER) for a in ACTORS}
    for a,c in cases.items():
        if a=='C':
            c['registers'][26] = c['registers'][0]
        assert c['registers'][26:29]==[VP,data.RECORD,NODE]
    pair,m = stage(args.output,'stream',cases,words,lib,prepare.reference,growth.ENTRY,pending=True)
    expected = [NODE+0x148,8,0x20,INNER+0xc8,40]
    assert pair['target']['frame']['x'][:5]==pair['C']['result']['pending']['arguments'][:5]==expected
    assert bytes(m[INNER+0xc0+j] for j in range(48))==data.STREAM
    assert bytes(m[data.RECORD+47+j] for j in range(48))==data.STREAM
    check_caller(m)


def append_input(args,a,k):
    c = load(args.output/'stream'/f'{a}-input.json.gz')
    result = load(args.output/'stream'/f'{a}.json.gz')
    c.update(entry=growth.ENTRY,blocks=result['blocks'],sp=INNER)
    if a=='target':
        f = result['frame']
        assert f['sp']==INNER
        c.update(registers=f['x'],initial_q=f['q'],initial_nzcv=f['nzcv']<<28)
    else:
        call = result['result']['pending']
        x = c['registers']
        x[:5] = call['arguments'][:5]
        x[30] = call['return_pc']
    # Reuse the same 32-byte zone already charged by the vnode name.
    # Supply its free-side geometry and the existing IO allocations.
    assert BUFFER_ZONE==growth.OLD_ZONE
    put(c,BUFFER_ZONE+0x30,1<<27,4)
    io = growth.named.release.IO_BYTES
    if c.get('stocked_query'):
        assert value(memory(c['blocks']),io)==1024+16+24
        charges = []
    elif c.get('name_zone_inventory'):
        assert value(memory(c['blocks']),io)==24
        charges = [1024,16]
    else:
        ctor.add(c,io,8)
        charges = [1024,16,24]
    if charges:
        put(c,io,value(memory(c['blocks']),io)+sum(charges))
    c.update(explicit_io_charges=charges,explicit_zone101_reciprocal=1<<27)
    c['old_name'] = growth.inventory(k,c)
    return c


def append(args,k):
    out = args.output/'append'
    out.mkdir(exist_ok=True)
    cases = {a:append_input(args,a,k) for a in ACTORS}
    words = select.source(k,out,growth.SPANS)
    pair,m = stage(args.output,'append',cases,words,growth.named.build(out),
                   growth.named.reference,growth.END)
    for a,c in cases.items():
        growth.check(c,pair[a],memory(c['blocks']),c['old_name'])
    assert pair['target']['frame']['x'][0]==pair['C']['result']['value']==0
    before = memory(cases['C']['blocks'])
    assert value(m,BASE+0x1000)==value(before,BASE+0x1000)
    assert value(m,BASE+0x1008)==32
    assert value(m,data.ACCOUNT)==1623+cases['C'].get('mount_charge',0)
    assert value(m,growth.named.release.IO_BYTES)==1104
    assert bytes(m[growth.NEW_DATA+24+i] for i in range(40))==data.STREAM[8:]
    check_caller(m)


def size(args,words,lib):
    cases = {a:resume(args.output/'append',a,growth.END,INNER) for a in ACTORS}
    for c in cases.values():
        assert c['registers'][26:29]==[VP,data.RECORD,NODE]
        listeners = value(memory(c['blocks']),VP+0x90)
        if c.get('stock_vnode'):
            assert listeners==0
        else:
            assert listeners==0xcccccccccccccccc
            put(c,VP+0x90,0)
        c.update(empty_listener_list=True)
    pair,m = stage(args.output,'size',cases,words,lib,prepare.reference,HASH)
    expected_size = int.from_bytes(data.STREAM[8:16],'little')
    assert value(m,NODE+0x40)==int.from_bytes(data.STREAM[:8],'little')
    assert all(value(m,addr)==expected_size for addr in (NODE+0xe0,NODE+0xf8,value(m,VP+0x78)+0x20))
    assert pair['target']['frame']['x'][8]==pair['C']['result']['value']==13
    expected = FORK_BUFFER if cases['C'].get('shared_source') else BUFFER
    assert value(m,VP+0xb8)==expected and value(m,NODE+0x20)==VP
    check_caller(m)
    save(args.output/'checks.json',dict(stop=hex(HASH),stream_id=hex(value(m,NODE+0x40)),
         bytes=expected_size,bucket=13,xfields=value(m,NODE+0x148,2),charged=value(m,data.ACCOUNT),
         thread_locks=value(m,THREAD+0x204,4),native_zone_inventory=False,empty_listener_list=True))


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel',type=Path,default=select.KERNEL)
    parser.add_argument('--parent',type=Path,default=LIVE/'apfs-query-cache')
    parser.add_argument('--mount',type=Path,default=LIVE/'apfs-query-mount/queue')
    parser.add_argument('--vnode',type=Path,default=LIVE/'apfs-query-vnode')
    parser.add_argument('--output',type=Path,default=LIVE/'apfs-query-stream')
    args = parser.parse_args()
    args.output.mkdir(parents=True,exist_ok=True)
    k = KC(args.kernel)
    words = select.source(k,args.output,complete.SPANS+LINK_SPANS+data.DATA)
    complete_vnode(args,k,words)
    lib = select.build(args.output)
    link(args,words,lib)
    extract(args,words,lib)
    append(args,k)
    size(args,words,lib)
