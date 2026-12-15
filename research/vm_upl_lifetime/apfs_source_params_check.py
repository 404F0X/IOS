"""Produce ordinary-file vnode parameters from a mounted APFS volume."""
import argparse
import copy
import ctypes as C
from pathlib import Path
import subprocess

import apfs_name_select_check as select
import apfs_outer_lookup_check as outer
import apfs_volume_mount_check as volume
from apfs_hash_setup_check import ACTORS, B, Bus, HERE, KC, LIVE, U
from apfs_name_select_check import INODE, SOURCE, THREAD, ctor, load, memory, prepare, put, save, value
from apfs_query_decode_check import declare
from vnode_mount_handoff_check import MP, VP

ENTRY, END = B+0xa7429bc, B+0x81a9158
SP = ctor.STACK+0x2600
FP, SLOT, CN = SP+0x1d0, SP+0x500, SP+0x300
PARAMS = FP-0xe0
NAME = b'ordinary-file.txt'
SPANS = [(0xa7429bc,0xa742ad0),(0xa742c28,0xa742c64),
         (0xa73cf88,0xa73d080),(0xa7ac278,0xa7ac2d4),(0x802dc10,0x802dcbc)]


def build(out):
    path = out/'source-params.so'
    subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',
                    str(HERE/'apfs_source_params.c'),str(HERE/'object_lock.c'),'-o',str(path)],check=True)
    lib = C.CDLL(str(path.resolve()))
    lib.apfs_source_params_reference.argtypes = [C.POINTER(Bus),C.POINTER(U),U,C.c_uint,C.POINTER(prepare.Result)]
    return lib


def reference(lib,c):
    def component(bus):
        r = prepare.Result()
        status = lib.apfs_source_params_reference(C.byref(bus),(U*31)(*c['registers']),c['sp'],7,C.byref(r))
        assert status==r.status
        return r
    return prepare.reference(lib,c,component=component)


def inputs(args,actor,k):
    mount = load(args.mount/f'{actor}.json.gz')
    query = load(LIVE/'apfs-container-replay/hit/return'/f'{actor}.json.gz')
    empty = load(args.empty/f'{actor}.json.gz')
    m = memory(mount['blocks'])
    assert value(m,volume.VOLUME+0x370)==MP and value(m,MP+0x8f8)==volume.VOLUME
    # The released inode belongs to the same owner token and CPU. Retain the
    # mount thread so its per-thread context never points into the old query.
    qm = memory(query['blocks'])
    assert value(qm,INODE+0xac,4)==value(qm,THREAD+0x204,4)==0
    assert value(qm,THREAD+0x4a0,4)==value(m,THREAD+0x4a0,4)
    assert value(qm,THREAD+0x1a0)==value(m,THREAD+0x1a0)
    blocks = copy.deepcopy([b for b in mount['blocks'] if b['address']!=ctor.STACK])
    blocks.extend(copy.deepcopy([b for b in query['blocks'] if b['address']==INODE]))
    fresh, = [b for b in empty['blocks'] if b['address']==VP]
    fresh = copy.deepcopy(fresh)
    em = memory(empty['blocks'])
    assert value(em,VP+0x38)==VP+0x30 and value(em,VP+0xd8)==value(em,VP+0xe0)==0
    fresh['address'] = SOURCE
    blocks.append(fresh)
    x = [0]*31
    x[19],x[20],x[21],x[22],x[24],x[25],x[26],x[29],x[30] = CN,volume.VOLUME,INODE,SOURCE,SLOT,value(qm,INODE+8),PARAMS,FP,ctor.END
    c = dict(blocks=blocks,entry=ENTRY,sp=SP,registers=x,initial_q=bytes(512).hex(),
             initial_nzcv=0,architecture=dict(tpidr_el1=THREAD),profile=1,
             stock_vnode=dict(origin=str(args.empty),vid=value(em,VP+0x74,4),relocated_from=VP),
             mount_origin=str(args.mount),inode_origin=str(LIVE/'apfs-container-replay/hit/return'),
             explicit_inode_backlink_clear=True,
             explicit_thread_rwlock_depth=0,
             source_abi='Existing empty vnode, caller componentname, ordinary inode without xfields.')
    ctor.add(c,ctor.STACK,0x4000)
    put(c,INODE+0x20,0)
    # The new caller owns no rwlock on entry. The mount snapshot inherited
    # depth 2 from its historical query fixture, whose locked nodes are absent.
    put(c,THREAD+0x204,0,4)
    if value(qm,INODE,4)==0:
        put(c,INODE,0x1a80103,4)
        c['explicit_ordinary_fsnode_header'] = 0x1a80103
    put(c,SOURCE+0x38,SOURCE+0x30)
    put(c,FP+0x10,SOURCE)
    put(c,CN+0x28,SP+0x400)
    put(c,CN+0x30,len(NAME),4)
    for i,byte in enumerate(NAME+b'\0'):
        put(c,SP+0x400+i,byte,1)
    declare(c,k,B+0xa742fa4,48)
    # Retain the actual ordinary APFS vector published by registration.
    registered = Path('../../vfs-vnode-pageout-registered/registered-default-pager-operation-predecessor-checkpoint.json.gz')
    published = load(registered)
    pm = memory(published['blocks'])
    vector = value(pm,B+0xae14dd8)
    selected = [b for b in published['blocks'] if b['address'] in (B+0xae14dd8,vector)]
    assert len(selected)==2
    held = memory(c['blocks'])
    assert all(b['address'] not in held for b in selected)
    c['blocks'].extend(copy.deepcopy(selected))
    c['ordinary_ops_origin'] = str(registered)
    return c


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel',type=Path,default=select.KERNEL)
    parser.add_argument('--mount',type=Path,default=LIVE/'apfs-container-mount/direct')
    parser.add_argument('--empty',type=Path,default=LIVE/'apfs-empty-stock/before')
    parser.add_argument('--output',type=Path,default=LIVE/'apfs-source-params')
    args = parser.parse_args()
    args.output.mkdir(parents=True,exist_ok=True)
    k = KC(args.kernel)
    words = select.source(k,args.output,SPANS)
    lib = build(args.output)
    for name,size in [('create',0),('cached',65539)]:
        cases = {a:inputs(args,a,k) for a in ACTORS}
        if size:
            for c in cases.values():
                put(c,INODE+0x9e,4,1)
                put(c,INODE+0xe0,size)
                c['explicit_cached_filesize'] = size
        pair,m = outer.stage(args.output,name,cases,words,lib,reference,END,
                             private_end=SP,pending=True)
        for actor,row in pair.items():
            cells = memory(row['blocks'])
            expected = [0,0x58,PARAMS,FP+0x10]
            call = row['pending'][-1] if actor=='target' else row['result']['pending']
            assert call['arguments'][:4]==expected and call['return_pc']==B+0xa742c64
            assert value(cells,PARAMS)==MP and value(cells,PARAMS+8,4)==1
            assert value(cells,PARAMS+0x20)==INODE and value(cells,PARAMS+0x28)==value(cells,B+0xae14dd8)
            assert value(cells,PARAMS+0x40)==size and value(cells,PARAMS+0x48)==CN
            assert value(cells,FP+0x10)==SOURCE and value(cells,SOURCE+0xe0)==0
            assert value(cells,INODE+0xac,4)==value(cells,THREAD+0x4a0,4)
            assert value(cells,THREAD+0x204,4)==1 and value(cells,THREAD+0x1a8,4)==0
    save(args.output/'checks.json',dict(status='PASS_ORDINARY_SOURCE_PARAMETERS',
         entry=hex(ENTRY),stop=hex(END),params=hex(PARAMS),vnode=hex(SOURCE),
         inode=hex(INODE),componentname=hex(CN),sizes=[0,65539],locks=1,explicit_backlink_clear=True))


if __name__=='__main__':
    main()
