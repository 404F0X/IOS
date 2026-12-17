"""Take APFS's constant-name ResourceFork caller through both lookup outcomes."""
import argparse
import ctypes as C
from pathlib import Path

import apfs_dead_vnode_check as dead
import apfs_empty_vnode_check as empty
import apfs_hash_lookup_check as hash_lookup
import apfs_mounted_put_check as mounted
import apfs_name_select_check as select
import apfs_outer_lookup_check as outer
import apfs_query_hit_check as hit
import apfs_shared_lookup_check as lookup_path
import apfs_shared_replay_check as shared
import apfs_vnode_return_check as returns
from apfs_hash_setup_check import ACTORS, B, Bus, KC, LIVE, Result, U
from apfs_name_select_check import INODE, SOURCE, THREAD, ctor, load, memory, prepare, put, value
from apfs_query_decode_check import declare
from apfs_query_publish_check import resume
from apfs_reclaim_unlink_check import INFO
from vnode_mount_handoff_check import MP, VP

SP = ctor.SP
WRAPPER = SP+0xa0
CALLER = WRAPPER+0x70
SLOT = CALLER+0x20
NAME = B+0x799ba38
ENTRY, BACK, END = B+0xa758170,B+0xa709aa4,B+0xa758194
SPANS = hit.SPANS+dead.SPANS+lookup_path.name.SPANS+[
    (0xa758170,0xa758194),(0xa709a0c,0xa709b0c),(0xa7cc3c8,0xa7cc41c),
    (0x8026c84,0x8026e40),(0x7fc6720,0x7fc67f0)]


def reference(lib,c,*,continuous=False):
    x,sp = (U*31)(*c['registers']),U(c['sp'])
    def component(bus):
        r = prepare.Result()
        if continuous and c.get('construct_resource_name'):
            lib.apfs_resource_name_reference(C.byref(bus),x,C.byref(sp),7,C.byref(r))
        elif continuous:
            lib.apfs_resource_lookup_reference(C.byref(bus),x,C.byref(sp),7,C.byref(r))
        else:
            lib.apfs_resource_call_reference(C.byref(bus),c['entry'],x,C.byref(sp),7,C.byref(r))
        return r
    g = prepare.reference(lib,c,component=component)
    g['frame'] = dict(x=list(x),sp=sp.value,pc=g['stop'])
    return g


def put_empty(args,k,words,cache,lib):
    cases = {a:resume(args.parent,a,ctor.PRE,SP) for a in ACTORS}
    for c in cases.values():
        m = memory(c['blocks'])
        assert value(m,SP+0x38)==VP and value(m,VP+0x70,2)==8
        assert value(m,VP+0x64,4)==1 and value(m,MP+0x40)==SOURCE
        assert value(m,mounted.miss.DEAD)==value(m,mounted.miss.DEAD_COUNT)==0
        ctor.add(c,mounted.miss.DEAD+8,8)
        put(c,mounted.miss.DEAD+8,mounted.miss.DEAD)
        ctor.add(c,B+0xab86ad0,4)
        ctor.add(c,mounted.DEAD_LOW,4)
        declare(c,k,dead.recycle.REUSES,8)
        c.update(dead_list_input='last put of second empty vnode, no waiters, low water 0')
    lib.apfs_vnode_put_locked_reference.argtypes = [
        C.POINTER(Bus),C.POINTER(U),U,C.c_uint,C.POINTER(Result)]
    m = mounted.release(args.output,cases,words,cache,lib,'put',VP)
    assert value(m,mounted.miss.DEAD)==VP and value(m,mounted.miss.DEAD_COUNT)==1
    assert value(m,VP+0x64,4)==value(m,VP+0xb4,4)==0


def lookup(args,k,words,lib,cache,found):
    root = args.output/('hit' if found else 'miss')
    parent = args.hit if found else args.output/'put'
    initial_sp = WRAPPER if found else mounted.SP
    cases = {a:resume(parent,a,ctor.END,initial_sp) for a in ACTORS}
    for c in cases.values():
        m = memory(c['blocks'])
        node = value(m,SOURCE+0xe0)
        assert node==INODE and value(m,node+0x20)==SOURCE
        assert value(m,MP+0x10,4)==1+found
        # Explicit interior entry. The caller itself computes X1 and X2.
        c.update(entry=ENTRY,sp=CALLER,resource_entry=ENTRY)
        c['registers'][19] = node
        declare(c,k,NAME-8,8)
    pair,m = outer.stage(root,'wrapper',cases,words,lib,reference,hit.START,private_end=SP)
    for a,c in cases.items():
        f = pair[a]['frame']
        assert f['sp']==WRAPPER and f['x'][:6]==[SOURCE,NAME,SLOT,0,0,0]
        assert f['x'][19:]==pair['target']['frame']['x'][19:]
        assert f['x'][30]==BACK and value(m,SLOT)==0
        c = resume(root/'wrapper',a,hit.START,WRAPPER)
        cases[a] = c
        c.update(resource_name=f['x'][1],resource_output=f['x'][2])
    pair,m = outer.stage(root,'entry',cases,words,lib,prepare.reference,outer.SELECT)
    for a in ACTORS:
        c = resume(root/'entry',a,outer.SELECT,SP)
        cases[a] = c
        x = c['registers']
        if a=='C':
            x[19:22] = [x[2],x[5],x[3]]
            x[23:25] = [x[1],x[26]]
            x[0],x[29] = x[24],SP+0x90
        assert x[23]==NAME and x[19]==SLOT and x[0]==x[24]==SOURCE
    pair,m = outer.stage(root,'source',cases,words,lib,prepare.reference,outer.QUERY)
    for a,c in cases.items():
        outer.advance(c,a,pair[a])
        assert c['registers'][22]==INODE and c['registers'][26]==value(m,INODE+8)
    end = hit.HIT if found else outer.EMPTY
    pair,m = outer.stage(root,'lookup',cases,words,cache,outer.query_reference,end)
    assert value(m,THREAD+0x204,4)==0 and value(m,SLOT)==0
    if found:
        assert value(m,VP+0x64,4)==2
        cases = {a:resume(root/'lookup',a,hit.HIT,SP) for a in ACTORS}
        pair,m = outer.stage(root,'outer',cases,words,lib,returns.reference,BACK)
        assert value(m,SLOT)==VP
    else:
        assert value(m,mounted.miss.DEAD)==VP and value(m,SP+0x38)==0


def reissue(args,words,lib):
    parent = args.output/'miss/lookup'
    cases = {a:empty.inputs(parent,a) for a in ACTORS}
    pair,m = outer.stage(args.output,'empty',cases,words,lib,empty.reference,ctor.PRE)
    f = pair['target']['frame']
    assert f['x'][23]==NAME and f['x'][19]==SLOT and f['sp']==SP
    assert value(m,SP+0x38)==VP and value(m,VP+0x74,4)==1041
    assert value(m,mounted.miss.DEAD_COUNT)==0 and value(m,dead.recycle.REUSES)==1
    assert B+0x819e980 in pair['target']['trace'] and B+0x8088eb0 not in pair['target']['trace']
    assert value(m,VP+0x64,4)==1 and value(m,VP+0xb4,4)==0 and value(m,VP+8)==0


def finish(root,parent,words,lib):
    for name in ('inherited','flags-8'):
        cases = {a:resume(parent,a,BACK,WRAPPER) for a in ACTORS}
        for a,c in cases.items():
            assert c['registers'][19]==SLOT and c['registers'][20]==INODE
            assert value(memory(c['blocks']),SLOT)==VP
            if name=='flags-8':
                ctor.add(c,INFO+0x108,8)
                put(c,prepare.VOLUME+0xc0,INFO)
                put(c,INFO+0x108,8)
                c.update(explicit_volume_field=dict(address=INFO+0x108,bits=8))
        end = END if name=='flags-8' else B+0xa7cc3dc
        pair,m = outer.stage(root,name,cases,words,lib,reference,end,private_end=WRAPPER,
                             missing=(0x108,8) if end!=END else None)
        if end==END:
            for a,row in pair.items():
                f = row['frame']
                initial = load(root/'wrapper'/f'{a}-input.json.gz')
                assert f['sp']==CALLER and f['x'][0]==0
                assert f['x'][19:30]==initial['registers'][19:30] and f['x'][30]==END
            assert value(m,SLOT)==VP and value(m,VP+0xe0)==ctor.NODE


def continuous_name(args,root,words,lib,execute):
    cases = {a:load(args.output/'miss/wrapper'/f'{a}-input.json.gz') for a in ACTORS}
    name = lookup_path.name
    for c in cases.values():
        name.stock_stream_node(c)
        name.descriptor_inventory(c)
        name.name_inventory(c)
        c.update(construct_resource_name=True)
    inner = SP-0x210
    spills = tuple(B+p for p in range(0xa709058,0xa7090b4,4))
    pair,m = outer.stage(root,'constructed',cases,words,lib,execute,B+0xa7090b4,
                         private_end=SP,stack_pcs=spills)
    previous = load(args.output/'name/inner-call/target.json.gz')
    prior = memory(previous['blocks'])
    for row in pair.values():
        f = row['frame']
        assert f['sp']==inner and f['x'][0]==1024
        assert f['x'][19:]==previous['frame']['x'][19:]
        cells = memory(row['blocks'])
        assert value(cells,inner+0x80)==NAME
        assert value(cells,SP-0x60,0x60)==value(prior,SP-0x60,0x60)
    for address,n in [(VP,lookup_path.stock.SIZE),(ctor.NODE,0x1b0),(name.NAME_DESC,16),
                      (name.NAME_DATA,24),(hit.data.ACCOUNT,8),(inner+0x80,8),(SP,0xa0)]:
        assert value(m,address,n)==value(prior,address,n)
    assert value(m,SP+0x28)==ctor.NODE and value(m,SP+0x38)==VP and value(m,SLOT)==0
    assert value(m,mounted.miss.DEAD_COUNT)==0


def continuous(args,words):
    root = args.output/'continuous'
    root.mkdir(parents=True,exist_ok=True)
    lib = hash_lookup.build(root,extra_units=('apfs_vnode_prepare','apfs_resource_lookup','ubc_setsize',
        'apfs_empty_vnode','apfs_fsnode_initialize','apfs_xfield_append','vnode_reference','vnode_wakeup'))
    lib.apfs_resource_lookup_reference.argtypes = [
        C.POINTER(Bus),C.POINTER(U),C.POINTER(U),C.c_uint,C.POINTER(prepare.Result)]
    lib.apfs_resource_name_reference.argtypes = lib.apfs_resource_lookup_reference.argtypes
    def execute(library,c):
        return reference(library,c,continuous=True)
    if 'construct' in args.cases:
        continuous_name(args,root,words,lib,execute)
    if 'continuous' not in args.cases:
        return
    for name in ('repeat','absent','miss'):
        if name=='repeat':
            cases = {a:resume(args.output/'miss/flags-8',a,END,CALLER) for a in ACTORS}
        elif name=='absent':
            cases = {a:resume(args.absent,a,ctor.END,WRAPPER) for a in ACTORS}
        else:
            cases = {a:load(args.output/'miss/wrapper'/f'{a}-input.json.gz') for a in ACTORS}
        for c in cases.values():
            c.update(entry=ENTRY,sp=CALLER)
            c['registers'][19] = value(memory(c['blocks']),SOURCE+0xe0)
        before = memory(cases['target']['blocks'])
        end = outer.EMPTY if name=='miss' else END
        pair,m = outer.stage(root,name,cases,words,lib,execute,end,private_end=SP)
        t,g = pair['target'],pair['C']
        assert t['frame']['x'][19:]==g['frame']['x'][19:]
        assert t['frame']['sp']==g['frame']['sp']==(SP if name=='miss' else CALLER)
        assert value(m,hit.data.ACCOUNT)==value(before,hit.data.ACCOUNT)
        assert value(m,THREAD+0x204,4)==value(m,THREAD+0x1a8,4)==0
        assert bool(g['result']['returned'])==(name!='miss')
        if name=='miss':
            assert value(m,SLOT)==0 and value(m,mounted.miss.DEAD)==VP
            assert t['frame']['x'][0]==g['frame']['x'][0]==g['result']['value']==0
            assert g['frame']['x'][23]==NAME and g['frame']['x'][19]==SLOT
        elif name=='absent':
            assert t['frame']['x'][0]==g['result']['value']==93 and value(m,SLOT)==0
            assert outer.QUERY not in t['trace']
        else:
            assert t['frame']['x'][0]==g['result']['value']==0 and value(m,SLOT)==VP
            assert value(before,VP+0x64,4)==1 and value(m,VP+0x64,4)==2
            assert value(m,VP+0x74,4)==value(before,VP+0x74,4)==1041
            assert value(m,VP+0xe0)==ctor.NODE and value(m,ctor.NODE+0x20)==VP
            assert value(m,VP+0x78)==value(before,VP+0x78)
            assert value(m,MP+0x10,4)==2 and outer.EMPTY not in t['trace']


def run(args):
    args.output.mkdir(parents=True,exist_ok=True)
    k = KC(args.kernel)
    words = select.source(k,args.output,SPANS)
    if set(args.cases).intersection(('hit','put','miss','return')):
        lib,cache = shared.libraries(args.output)
        lib.apfs_resource_call_reference.argtypes = lib.apfs_vnode_return_reference.argtypes
    if 'hit' in args.cases:
        lookup(args,k,words,lib,cache,True)
        finish(args.output/'hit',args.output/'hit/outer',words,lib)
    if 'put' in args.cases or 'empty' in args.cases:
        allocator = empty.build(args.output)
    if 'put' in args.cases:
        put_empty(args,k,words,cache,allocator)
    if 'miss' in args.cases:
        lookup(args,k,words,lib,cache,False)
    if 'empty' in args.cases:
        reissue(args,words,allocator)
    if 'name' in args.cases:
        lookup_path.name.run(lookup_path.stage_args(args,'empty','name',
                             constructor=LIVE.parent/'apfs-fsnode-initialize'))
        lookup_path.key.run(lookup_path.stage_args(args,'name/inner-call','key'))
        lookup_path.read_tree(args)
        lookup_path.read_record(args)
    if 'mount' in args.cases:
        args.source_map = lookup_path.vnode.fmt.SOURCE_MAP
        args.ops = LIVE.parent/'vfs-vnode-ops-initialize'
        lookup_path.create_resource(args,caller=args.output/'miss/entry')
    if 'return' in args.cases:
        finish(args.output/'miss',args.output/'resource/unwind/outer',words,lib)
    if 'continuous' in args.cases or 'construct' in args.cases:
        continuous(args,words)


if __name__=='__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-mixed-leaf/present/stream/empty')
    p.add_argument('--hit',type=Path,default=LIVE/'apfs-mixed-resource/resource/unwind/outer')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-resource-caller')
    p.add_argument('--absent',type=Path,default=LIVE/'apfs-mixed-leaf/first/absent-return')
    stages = ('hit','put','miss','empty','name','mount','return','continuous','construct')
    p.add_argument('--cases',nargs='+',default=stages,choices=stages)
    run(p.parse_args())
