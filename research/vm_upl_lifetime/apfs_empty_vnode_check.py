"""Empty-vnode request through actual list admission and native zalloc."""
import argparse
import ctypes as C
from pathlib import Path
import subprocess

import apfs_name_select_check as select
import vnode_reference_check as vr
from apfs_hash_setup_check import ACTORS, B, Bus, HERE, KC, LIVE, Result, U
from apfs_name_select_check import (
    THREAD, ctor, compressed, load, memory, prepare, prior, put, save, value,
)

SP = ctor.SP
ENTRY = B+0xa708df4
HANDLE,ZONE = B+0x18500000,B+0xab60f40+200*0xc0
PROCESS = B+0x18400000
SPANS = [(0xa708df4,0xa708e00),(0x81a9138,0x81a9158),(0x81a350c,0x81a354c),
         (0x81a3610,0x81a37c8),(0x81a3b60,0x81a3b6c),(0x81a3d28,0x81a3dd4),
         (0x81a4a10,0x81a4a1c),(0x802fb84,0x802fbd0),(0x8090af4,0x8090b88),
         (0x8088eb0,0x8089050)]


def build(out):
    path = out/'empty.so'
    units = ['apfs_empty_vnode','vnode_reference','vnode_getwithvid','page_release','delayed_queue',
             'delayed_work','vnode_wakeup','../typed_heap/iomalloc_allocator']
    subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',
                    *[str(HERE/(n+'.c')) for n in units],'-o',str(path)],check=True)
    lib = C.CDLL(str(path.resolve()))
    lib.apfs_empty_vnode_reference.argtypes = [
        C.POINTER(Bus),C.POINTER(U),U,C.c_uint,C.POINTER(Result)]
    return lib


def reference(lib,c):
    def component(bus):
        r = Result()
        lib.apfs_empty_vnode_reference(C.byref(bus),(U*31)(*c['registers']),c['sp'],7,C.byref(r))
        return r
    return prepare.reference(lib,c,component=component)


def inputs(parent,a):
    c = load(parent/f'{a}-input.json.gz')
    old = load(parent/f'{a}.json.gz')
    assert old['stop']==ENTRY and not old['status']
    if a=='target':
        f = old['frame']
        assert f['sp']==SP
        c.update(registers=f['x'],initial_q=f['q'],initial_nzcv=f['nzcv']<<28)
    c.update(entry=ENTRY,blocks=old['blocks'],sp=SP,return_sentinel=B+0xa708e00,
             native_vnode_allocator=False)
    assert value(memory(c['blocks']),SP+0x38)==0
    return c


def inventory(k,c):
    source = vr.pager_input(k,vr.fresh())
    excluded = (vr.STACK,vr.VNODE,vr.THREAD)
    current = memory(c['blocks'])
    for block in source['blocks']:
        if block['address'] in excluded:
            continue
        assert all(block['address']+j not in current for j in range(len(block['data'])//2))
        c['blocks'].append(block)
    put(c,THREAD+0x3e0,vr.TRO)
    put(c,THREAD+0x1a0,vr.CPU)
    put(c,vr.TRO,THREAD)
    put(c,vr.TRO+0x18,PROCESS)
    ctor.add(c,PROCESS,0x500)
    for address,n,v in [
        (B+0xabec9f8,8,0),(B+0xab86a28,8,0),
        (B+0xaba0e84,4,1),(B+0xab86a20,4,1),(B+0xab86a24,4,1),
        (B+0xab9a3f0,8,0),(B+0xab86b00,8,0),(B+0xab86aa8,8,0),(B+0xab86a58,8,0),
    ]:
        ctor.add(c,address,n)
        put(c,address,v,n)
    c['empty_pool_input'] = dict(desired=1,target=1,maximum=1,count=0,
        free_head=0,explicit_process=hex(PROCESS),native_zone_inventory=False)


def stage(out,name,cases,words,lib,expected):
    folder = out/name
    folder.mkdir(parents=True,exist_ok=True)
    for a,c in cases.items():
        c['name'] = name
        compressed(folder/f'{a}-input.json.gz',c)
    t = prior.raw(cases['target'],*words)
    compressed(folder/'target.json.gz',t)
    g = reference(lib,cases['C'])
    compressed(folder/'C.json.gz',g)
    print(name,t['instructions'],hex(t['stop']),hex(g['stop']),t['strict'],g['strict'],flush=True)
    cells,count = select.compare_memory(t,g,(ctor.STACK,SP))
    assert t['strict']==g['strict']==[expected]
    assert t['stop']==g['stop']==expected[1]
    assert value(cells,SP+0x38)==0
    save(folder/'checks.json',dict(words=t['instructions'],accesses=count,
        stop=hex(t['stop']),strict=t['strict'],pending=g['result']['pending']))
    return cells


def run(args):
    out = args.output
    out.mkdir(parents=True,exist_ok=True)
    k = KC(args.kernel)
    words = select.source(k,out,SPANS)
    lib = build(out)
    cases = {a:inputs(args.parent,a) for a in ACTORS}
    stage(out,'retained',cases,words,lib,[1,B+0x8090b14,B+0x79d3ac0,8])
    for c in cases.values():
        inventory(k,c)
    cells = stage(out,'under-capacity',cases,words,lib,[1,B+0x81a3dc4,B+0x7a67140,8])
    assert value(cells,B+0xab9a3f0)==1 and value(cells,B+0xab86a28)==1
    assert value(cells,B+0xabec9f8)==value(cells,THREAD+0x1a8,4)==0
    for c in cases.values():
        for a,n in [(B+0x7a67140,8),(HANDLE,16),(ZONE,0xc0)]:
            ctor.add(c,a,n)
        put(c,B+0x7a67140,HANDLE)
        put(c,HANDLE,ZONE)
        c['explicit_zone'] = dict(handle=hex(HANDLE),zone=hex(ZONE),cache=0,stats=0)
    cells = stage(out,'native-refill',cases,words,lib,[4,B+0x8089564,B+0x8089564,0])
    assert value(cells,B+0xabec9f8)==0 and value(cells,THREAD+0x1a8,4)==1
    save(out/'checks.json',dict(empty_slot=0,allocator=hex(B+0x8089564),
        requested_flags=hex(0x8004),count=1,list_lock=0,allocator_preemption_depth=1,
        explicit_zone=True,returned=False))


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel',type=Path,default=select.KERNEL)
    parser.add_argument('--parent',type=Path,default=LIVE/'apfs-outer-lookup/resource')
    parser.add_argument('--output',type=Path,default=LIVE/'apfs-empty-vnode')
    run(parser.parse_args())
