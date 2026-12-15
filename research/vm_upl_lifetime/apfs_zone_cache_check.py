"""Actual zalloc cache consumption and zero scanning on same-side vnode inputs."""
import argparse
import ctypes as C
from pathlib import Path
import subprocess

import apfs_empty_vnode_check as empty
import apfs_name_select_check as select
from apfs_hash_setup_check import ACTORS, B, Bus, HERE, KC, LIVE, U
from apfs_name_select_check import (
    THREAD, ctor, compressed, load, memory, prepare, prior, put, save, value,
)

CACHE, STATS, SLOTS, FREE_SLOTS, BUFFER = [
    B+n for n in (0x18800000,0x18810000,0x18820000,0x18830000,0x18840000)]
ZONE = empty.ZONE
SIZE = 0x1220
ENTRY = B+0x8088eb0
SPANS = [(0x8088eb0,0x8089050),(0x7fc6720,0x7fc67f0)]


class Result(C.Structure):
    _fields_ = [(key,U) for key in
        'value value2 stop missing width reads writes actions heap zone stats size flags thread cache'.split()
    ]+[('pending',prepare.Call),('status',C.c_uint),('returned',C.c_uint)]


def build(out):
    so = out/'zone.so'
    subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',
                    str(HERE/'../typed_heap/iomalloc_allocator.c'),'-o',str(so)],check=True)
    lib = C.CDLL(str(so.resolve()))
    configure(lib)
    return lib


def configure(lib):
    lib.iomalloc_zone_cache_reference.argtypes = [
        C.POINTER(Bus),U,C.POINTER(U),U,prepare.Invoke,C.c_void_p,C.POINTER(Result)]


def reference(lib,c):
    def component(bus):
        r = Result()
        lib.iomalloc_zone_cache_reference(C.byref(bus),ENTRY,(U*4)(*c['registers'][:4]),
                                         ctor.END,prepare.Invoke(),None,C.byref(r))
        return r
    return prepare.reference(lib,c,component=component)


def inputs(parent,a,flags,swapped=False):
    c = load(parent/f'{a}-input.json.gz')
    c.update(entry=ENTRY,sp=ctor.SP,registers=[0]*30+[ctor.END],return_sentinel=ctor.END)
    c['registers'][:3] = [ZONE,STATS,flags]
    put(c,THREAD+0x1a8,0,4)
    cpu = value(memory(c['blocks']),THREAD+0x1a0)
    assert value(memory(c['blocks']),cpu,2)==0
    for addr,n in [(CACHE,0x40),(STATS,16),(SLOTS,16),(FREE_SLOTS,16),(BUFFER,SIZE)]:
        ctor.add(c,addr,n)
    put(c,ZONE+0x34,SIZE,2)
    put(c,ZONE+0x40,CACHE)
    put(c,CACHE+4,0 if swapped else 1,2)
    put(c,CACHE+6,1 if swapped else 0,2)
    put(c,CACHE+8,SLOTS)
    put(c,CACHE+0x10,FREE_SLOTS)
    put(c,FREE_SLOTS if swapped else SLOTS,BUFFER)
    c.update(explicit_inventory=True,swapped=swapped,zone_bytes=SIZE)
    return c


def run(args):
    out = args.output
    out.mkdir(parents=True,exist_ok=True)
    words = select.source(KC(args.kernel),out,SPANS)
    lib = build(out)
    rows = []
    for name,flags,swapped,dirty in [
        ('checked-0',0,False,False),('checked-8004',0x8004,False,False),
        ('swap-free',0x8004,True,False),('dirty-tail',0,False,True)]:
        folder = out/name
        folder.mkdir(exist_ok=True)
        cases = {a:inputs(args.parent,a,flags,swapped) for a in ACTORS}
        for a,c in cases.items():
            c['name'] = name
            if dirty:put(c,BUFFER+SIZE-1,1,1)
            compressed(folder/f'{a}-input.json.gz',c)
        t = prior.raw(cases['target'],*words)
        compressed(folder/'target.json.gz',t)
        g = reference(lib,cases['C'])
        compressed(folder/'C.json.gz',g)
        print(name,t['instructions'],hex(t['stop']),hex(g['stop']),t['strict'],g['strict'],flush=True)
        cells,count = select.compare_memory(t,g,(ctor.STACK,ctor.SP))
        assert value(cells,THREAD+0x1a8,4)==0
        assert value(cells,STATS)==SIZE
        assert value(cells,CACHE+4,2)==value(cells,CACHE+6,2)==0
        assert value(cells,FREE_SLOTS if swapped else SLOTS)==0
        if dirty:
            assert t['strict']==[[4,B+0x8732c68,B+0x8732c68,0]]
            assert not g['result']['returned']
        else:
            assert not t['status'] and g['result']['returned']
            assert t['frame']['x'][:2]==[g['result']['value'],g['result']['value2']]==[BUFFER,SIZE]
            assert t['stop']==g['stop']==ctor.END
        row = dict(name=name,words=t['instructions'],accesses=count,stop=hex(t['stop']),
                   checked_bytes=SIZE,free_to_alloc_swap=swapped,dirty_tail=dirty)
        save(folder/'checks.json',row)
        rows.append(row)
    save(out/'checks.json',dict(stages=rows,words=sum(r['words'] for r in rows),
                               accesses=sum(r['accesses'] for r in rows)))


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel',type=Path,default=select.KERNEL)
    parser.add_argument('--parent',type=Path,default=LIVE/'apfs-empty-vnode/native-refill')
    parser.add_argument('--output',type=Path,default=LIVE/'apfs-zone-cache')
    run(parser.parse_args())
