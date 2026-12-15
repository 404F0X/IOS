"""Exercise XNU reference sampling on the linked vnodes left by vnode_put."""
import argparse
import ctypes as C
from pathlib import Path

import apfs_mounted_put_check as mounted
import apfs_name_select_check as select
import apfs_outer_lookup_check as outer
import apfs_query_hit_check as hit
import apfs_source_create_check as source
from apfs_hash_setup_check import ACTORS, B, Bus, KC, LIVE, Result, U
from apfs_name_select_check import SOURCE, ctor, memory, prepare, put, save, value
from apfs_query_publish_check import resume

GET = B+0x81a6320


def get_reference(lib,c):
    def component(bus):
        r = Result()
        x = c['registers']
        status = lib.vnode_getwithvid_reference(C.byref(bus),x[0],x[1],x[30],7,C.byref(r))
        assert r.status==status
        return r
    return prepare.reference(lib,c,component=component)


def acquire(out,cases,words,lib,name,vp):
    for c in cases.values():
        m = memory(c['blocks'])
        c.update(entry=GET,sp=mounted.SP)
        c['registers'][:2] = [vp,value(m,vp+0x74,4)]
        c['registers'][30] = ctor.END
    pair,m = outer.stage(out,name,cases,words,lib,get_reference,ctor.END,
                         private_end=mounted.SP,retired_stack=mounted.RETIRED)
    f = pair['target']['frame']
    assert f['sp']==mounted.SP and f['x'][0]==pair['C']['result']['value']==0
    assert f['x'][19:31]==cases['C']['registers'][19:31] and pair['C']['result']['returned']
    for a,c in cases.items():
        c.update(blocks=pair[a]['blocks'])
        if a=='target':
            c.update(registers=f['x'],initial_q=f['q'],initial_nzcv=f['nzcv']<<28)
        else:
            c['registers'][0] = pair[a]['result']['value']
    return m


def run(args):
    out = args.output/'dirty-tail' if args.dirty_tail else args.output
    out.mkdir(parents=True,exist_ok=True)
    cases = {a:resume(args.parent,a,ctor.END,mounted.SP) for a in ACTORS}
    words = select.source(KC(args.kernel),out,mounted.SPANS+hit.VID_SPANS)
    lookup = source.lookup_library(out)
    lookup.vnode_getwithvid_reference.argtypes = [C.POINTER(Bus),U,U,U,C.c_uint,C.POINTER(Result)]
    locked = mounted.empty.build(out)
    locked.apfs_vnode_put_locked_reference.argtypes = [
        C.POINTER(Bus),C.POINTER(U),U,C.c_uint,C.POINTER(Result)]
    queue = [hit.VP,SOURCE]
    counts = {hit.VP:0,SOURCE:0}
    before = memory(cases['C']['blocks'])
    mounted.check_queue(before,queue)
    vp = SOURCE if args.dirty_tail else hit.VP
    threshold = 6 if args.dirty_tail else 25
    assert value(before,vp+0x5b,1)==1
    if args.dirty_tail:
        # Explicit VISDIRTY control. Both actors keep their original queue,
        # VID and reference counter. No page writeback is simulated here.
        for c in cases.values():
            flags = value(memory(c['blocks']),vp+0x54,4)
            put(c,vp+0x54,flags|0x04000000,4)
            c.update(explicit_visdirty=True)
    # Never seed the hit byte. Each call follows the prior return on its
    # own actor, including both intrusive links and all four counters.
    history = []
    for index in range(1,threshold):
        name = f'{index:02d}'
        m = acquire(out,cases,words,lookup,name+'-get',vp)
        counts[vp] += 1
        sampled = index+1==threshold
        if sampled:
            queue.remove(vp)
        mounted.check_queue(m,queue)
        mounted.check_mount(m,counts)
        hits = value(m,vp+0x5b,1)
        assert hits==(0 if sampled else index+1)
        free_before = value(m,mounted.FREE_COUNT)
        m = mounted.release(out,cases,words,lookup,locked,name+'-put',vp)
        counts[vp] -= 1
        if sampled:
            queue.append(vp)
        mounted.check_queue(m,queue)
        mounted.check_mount(m,counts)
        assert value(m,vp+0x5b,1)==hits
        history.append(dict(cycle=index,hits=hits,free_at_get=free_before,
                            free_at_put=value(m,mounted.FREE_COUNT)))
    save(out/'checks.json',dict(history=history,queue=[hex(vp) for vp in queue],
         origin=str(args.parent),explicit_calls=True,seeded_reference_counter=False))


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel',type=Path,default=select.KERNEL)
    parser.add_argument('--parent',type=Path,default=LIVE/'apfs-mounted-put/ordinary-last')
    parser.add_argument('--output',type=Path,default=LIVE/'apfs-vnode-reuse')
    parser.add_argument('--dirty-tail',action='store_true',help='set VISDIRTY on the ordinary tail vnode')
    run(parser.parse_args())
