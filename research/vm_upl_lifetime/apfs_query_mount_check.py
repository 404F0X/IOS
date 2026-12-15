"""Connect the decoded ResourceFork's vnode to its UBC, VM object and mount queue."""
import argparse
from pathlib import Path

import apfs_name_select_check as select
import apfs_outer_lookup_check as outer
import apfs_query_decode_check as decode
import vnode_mount_handoff_check as mount
import vnode_ubc_initialize_check as ubc
from apfs_hash_setup_check import ACTORS, B, KC, LIVE
from apfs_name_select_check import INODE, SCRATCH, THREAD, ctor, load, memory, prepare, put, save, value
from apfs_outer_key_check import FP, INNER
from apfs_query_vnode_check import EXPECTED, data
from vnode_mount_handoff_check import MP, VP
from vnode_ubc_initialize_check import UBC, PAGER, OBJECT

SP = INNER-0xf0
RETIRED = (INNER,ctor.SP-0x60)
STRING = B+0x8189944


def check_caller(cells):
    decode.check_record(cells,data.RECORD,slot=FP-0x68)
    assert value(cells,THREAD+0x204,4)==2
    assert value(cells,INODE+0xac,4)==value(cells,ctor.NODE+0xac,4)==value(cells,THREAD+0x4a0,4)
    assert value(cells,MP+0x8f8)==prepare.VOLUME
    assert value(cells,VP+0xe0)==ctor.NODE and value(cells,VP+0x70,2)==1


def objects(args,k,lib):
    cases = {a:ubc.start(args.parent,a,None,stack=SP) for a in ACTORS}
    declarations = ubc.declarations(k)
    # Both constructors use the same immutable lock type literal.
    for c in cases.values():
        held = memory(c['blocks'])
        for block in declarations:
            if block['address'] in held:
                assert block['address']==B+0x700da10
                assert value(held,block['address'])==int.from_bytes(bytes.fromhex(block['data']),'little')
    declarations = [b for b in declarations if b['address']!=B+0x700da10]
    words = select.source(k,args.output,ubc.SPANS)
    state = ubc.State()
    def reference(library,c):
        return ubc.reference(library,c,state)
    results = {}
    for stage in ubc.STAGES:
        name,_,_,_,_,pc,missing,width = stage
        if results:
            for a,c in cases.items():
                ubc.resume(c,results[a],stage,declarations,a,stack=SP)
        results,m = outer.stage(args.output,name,cases,words,lib,reference,B+pc,
                                missing=(B+missing,width),private_end=INNER,
                                stack_pcs=ubc.STACK_PCS,retired_stack=RETIRED)
        assert state.stack==SP and state.vnode==VP and state.filesize==0
        check_caller(m)
    assert results['C']['result']['ubc_returned'] and results['target']['frame']['sp']==SP
    assert value(m,VP+0x78)==UBC and value(m,UBC+0x10)==value(m,PAGER+0x18)==VP
    assert value(m,UBC)==value(m,OBJECT+0x50)==PAGER
    assert value(m,UBC+8)==value(m,PAGER+0x10)==value(m,OBJECT+0x68)==OBJECT
    assert value(m,UBC+0x28,4)==7 and value(m,UBC+0x20)==value(m,OBJECT+0x18)==0
    assert value(m,OBJECT+0x70,4)==2
    refs = [int.from_bytes(bytes.fromhex(d),'little') for op,_,a,n,d in results['target']['accesses']
            if op=='w' and a==PAGER+4 and n==4]
    assert refs==[2,1]


def mount_storage(args,actor,old):
    # Project just this actor's initialized mount. Its earlier setup did
    # not touch the APFS private pointer established by the lookup caller.
    source = args.mount/f'{actor}.json.gz'
    produced = load(source)
    assert produced['stop']==mount.mount.BOUNDARY and not produced['status']
    assert not any(a<MP+0x900 and a+n>MP+0x8f8 for _,_,a,n,_ in produced['accesses'])
    block, = [b for b in produced['blocks'] if b['address']==MP]
    current, = [b for b in old['blocks'] if b['address']==MP+0x8f8]
    assert len(current['data'])==16
    joined = dict(blocks=[b for b in old['blocks'] if b is not current]+[dict(block,source=str(source))])
    put(joined,MP+0x8f8,int.from_bytes(bytes.fromhex(current['data']),'little'))
    return joined


def enqueue(args,k,lib,*,folder=None,mounted=None):
    folder = folder or args.output/'object'
    cases = {a:load(folder/f'{a}-input.json.gz') for a in ACTORS}
    results = {a:load(folder/f'{a}.json.gz') for a in ACTORS}
    if mounted is None:
        mounted = {a:mount_storage(args,a,results[a]) for a in ACTORS}
    else:
        for a,c in cases.items():
            c.update(mounted[a])
    target,own = mount.resume_inputs(args.parent,cases,results,mounted)
    state = ubc.State(**results['C']['state'])
    def reference(library,c):
        return ubc.reference(library,c,state)
    dest = args.output/'queue'
    dest.mkdir(exist_ok=True)
    words,decoded = select.source(k,dest,mount.TAIL)
    extra,ops,receipt = mount.associate.bind(k)
    words.update(extra)
    decoded.update(ops)
    save(dest/'insmntque-source.json',receipt)
    pair,m = outer.stage(args.output,'queue',dict(target=target,C=own),(words,decoded),lib,
                         reference,STRING,private_end=INNER,retired_stack=RETIRED,pending=True)
    check_caller(m)
    assert pair['target']['frame']['x'][:4]==[SCRATCH,len(EXPECTED),0,0]
    assert bytes(m[SCRATCH+i] for i in range(len(EXPECTED)+1))==EXPECTED+b'\0'
    assert value(m,INNER+0xa0)==value(m,MP+0x40)==VP and value(m,VP+0xd8)==MP
    assert value(m,VP+0x28)==MP+0x40 and value(m,MP+0x48)==VP+0x20
    assert value(m,MP+0x10,4)==value(m,VP+0xb4,4)==1
    assert value(m,MP+0x20)==0 and value(m,THREAD+0x1a8,4)==0
    save(args.output/'checks.json',dict(ubc=hex(UBC),object=hex(OBJECT),pager_refs=[2,1],
        mount_count=1,vnode_hold=1,thread_locks=2,name=EXPECTED.decode(),stop=hex(STRING),
        native_allocations=False,mount_origin=str(args.mount)))


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel',type=Path,default=select.KERNEL)
    parser.add_argument('--parent',type=Path,default=LIVE/'apfs-query-vnode/vnode')
    parser.add_argument('--mount',type=Path,default=LIVE/'vnode-mount-handoff/mount')
    parser.add_argument('--output',type=Path,default=LIVE/'apfs-query-mount')
    args = parser.parse_args()
    args.output.mkdir(parents=True,exist_ok=True)
    k = KC(args.kernel)
    lib = ubc.build(args.output)
    objects(args,k,lib)
    enqueue(args,k,lib)
