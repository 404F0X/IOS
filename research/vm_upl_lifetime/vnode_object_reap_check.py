"""Last external VM object reference after vnode pager deallocation."""
import argparse
import ctypes as C
from pathlib import Path

import apfs_fsync_check as fsync
import apfs_name_select_check as select
import apfs_outer_lookup_check as outer
import context_free_check as free
import vnode_cache_return_check as cache
import vnode_cleanup_check as cleanup
from apfs_hash_setup_check import ACTORS, B, Bus, KC, LIVE, Result, U
from apfs_name_select_check import SOURCE, THREAD, ctor, load, memory, put, value
from apfs_query_mount_check import supply_release_zones

SP = fsync.SP-0x30
ENTRY,END = B+0x80e7f84,B+0x819fc04
REAPS = B+0xab5cfbc
SPANS = cache.SPANS+[
    (0x80e7f84,0x80e7fd4),(0x80e807c,0x80e80b8),(0x80e8170,0x80e818c),
    (0x80e81b4,0x80e8224),(0x80e8318,0x80e838c),(0x80e8e20,0x80e8ea8),
    (0x80e8f3c,0x80e8f44),(0x80e8fd4,0x80e8fe4),(0x80e9090,0x80e90b0),
    (0x80e7bf8,0x80e7c84),(0x80e7cf0,0x80e7d0c),
    (0x80e7da8,0x80e7dac),(0x80e7e4c,0x80e7f1c),(0x80ebd40,0x80ebd54),
    (0x802dc10,0x802dcbc),(0x802e72c,0x802e8ac),(0x802d490,0x802d500),
    (0x802b7f4,0x802b838)]


def resume(parent,actor,stocked):
    c = load(parent/f'{actor}-input.json.gz')
    old = load(parent/f'{actor}.json.gz')
    assert old['stop']==ENTRY and old['status']==4
    c.update(blocks=old['blocks'],entry=ENTRY,sp=SP,boundaries=[])
    if actor=='target':
        frame = old['frame']
        assert frame['sp']==SP
        c.update(registers=frame['x'],initial_q=frame['q'],initial_nzcv=frame['nzcv']<<28)
    else:
        call = old['result']['pending']
        c['registers'][0] = call['arguments'][0]
        c['registers'][30] = call['return_pc']
        # vclean BL ubc_destroy_named -> tail vm_object_destroy.
        put(c,SP+0x28,END)
    if stocked:
        ctor.add(c,REAPS,4)
        c.update(explicit_reap_counter=0)
        supply_release_zones(c,object_ptr=c['registers'][0])
    return c


def raw(c,*words):
    return free.zva_original(c,*words,end=c['return_sentinel'])


def reference(lib,c):
    def component(bus,cpu):
        r = Result()
        x = c['registers']
        status = lib.vnode_object_deallocate_reference(C.byref(bus),x[0],SP,x[30],
                                                       C.byref(cpu),C.byref(r))
        assert status==r.status
        return r
    locks = ((B+0x802dc28,0xd538d094),(B+0x802e840,0xd538d080))
    g = free.zva_reference(lib,c,component=component,tpidr_sites=locks)
    assert not g['errors'] and not g['calls'],(g['errors'],g['calls'])
    g.update(status=g['result']['status'],stop=g['result']['stop'],Device=[])
    return g


def one(args,lib,words,name):
    stocked = name=='stocked'
    cases = {a:resume(args.parent,a,stocked) for a in ACTORS}
    c = cases['target']
    obj = c['registers'][0]
    before = memory(c['blocks'])
    assert value(before,obj+0x28,4)==1 and value(before,obj+0x50)==0
    end = END if stocked else B+0x80e7c18
    pair,m = outer.stage(args.output,name,cases,words,lib,reference,end,
                         missing=None if stocked else (REAPS,4),original=raw,
                         private_end=fsync.SP,retired_stack=(fsync.SP,ctor.STACK+0x4000))
    assert value(m,SOURCE+0x78)==0 and value(m,SOURCE+0xb4,4)==2
    if not stocked:
        assert value(m,obj+0x28,4)==1
        assert value(m,obj+0x7c,4)==(value(before,obj+0x7c,4)&~0x4000)|0x200000
        assert value(m,THREAD+0x204,4)==1
        return
    t = pair['target']
    assert t['frame']['sp']==fsync.SP and t['frame']['x'][0]==pair['C']['result']['value']==0
    assert pair['C']['result']['returned'] and value(m,REAPS,4)==1
    assert value(before,B+0xab410e8,4)==2 and value(m,B+0xab410e8,4)==1
    assert value(m,THREAD+0x204,4)==value(m,THREAD+0x1a8,4)==0
    assert value(m,obj,256)==0
    for row in c['explicit_release_zones']:
        assert value(m,row['stats']+8)==row['size']
        assert value(m,row['cache']+6,2)==1 and value(m,row['slots'])==row['storage']
    for other in c['ubc_inventory']:
        a,n = other['storage'],other['size']
        assert value(before,a,n)==value(m,a,n)
    writes = {pc-B:int.from_bytes(bytes.fromhex(d),'little') for op,pc,addr,n,d in t['accesses']
              if op=='w' and obj<=addr<obj+256}
    assert writes[0x80e7c78]==0 and writes[0x802d4e0]==0xdddddead
    assert writes[0x80e7e60]==1 and writes[0x80e7e68]==0


def run(args):
    args.output.mkdir(parents=True,exist_ok=True)
    lib = cleanup.build(args.output)
    lib.vnode_object_deallocate_reference.argtypes = [
        C.POINTER(Bus),U,U,U,C.POINTER(free.CPUProfile),C.POINTER(Result)]
    words = select.source(KC(args.kernel),args.output,SPANS)
    for name in args.cases:
        one(args,lib,words,name)


if __name__=='__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'vnode-cache-return/stocked')
    p.add_argument('--output',type=Path,default=LIVE/'vnode-object-reap')
    p.add_argument('--cases',nargs='+',choices=('as-is','stocked'),default=('as-is','stocked'))
    run(p.parse_args())
