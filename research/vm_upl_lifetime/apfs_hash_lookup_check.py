"""Resume fsnode registration with the lock vector produced by APFS startup."""
import argparse
import ctypes as C
from pathlib import Path
import subprocess

import apfs_resource_data_check as resource
from apfs_hash_setup_check import ACTORS, B, Bus, GLOBAL, HERE, KC, LIVE, LOCKS, Result, U
from apfs_name_select_check import (
    THREAD, WSP, ctor, prepare, prior, compressed, load, save, memory, value,
)
from vnode_mount_handoff_check import MOUNT_STACK
from vnode_ops_initialize_check import section
import apfs_name_select_check as select

ENTRY = B+0xa79be74
SPANS = [(0xa79be74,0xa79bed8),(0x802dc10,0x802dcbc),(0xa79b9e4,0xa79ba28),
         (0xa79bad0,0xa79baf0),(0x85eccdc,0x85eccf8),(0x8027108,0x8027124)]


def build(out,*,extra_units=(),libraries=()):
    path = out/'lookup.so'
    units = ['apfs_hash_lookup','vnode_getwithvid','object_lock','object_unlock','abort_finish','abort_range',
             'error_completion','mount_initialize','page_release','delayed_queue','delayed_work',
             '../vm_bootstrap/macho_query',
             '../typed_heap/iomalloc_type',
             '../typed_heap/iomalloc_allocator',*extra_units]
    subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',
                    *[str(HERE/(s+'.c')) for s in units],*map(str,libraries),'-o',str(path)],check=True)
    lib = C.CDLL(str(path.resolve()))
    lib.apfs_hash_lookup_reference.argtypes = [C.POINTER(Bus),C.POINTER(U),C.c_uint,C.POINTER(Result)]
    lib.apfs_hash_publish_reference.argtypes = [C.POINTER(Bus),U,C.POINTER(U),C.c_uint,C.POINTER(Result)]
    return lib


def attach_buckets(c,folder,actor):
    setup = load(folder/f'{actor}.json.gz')
    assert setup['stop']==B+0xa7160a4 and not setup['status']
    state = memory(setup['blocks'])
    table = value(state,GLOBAL+0xd48)
    vector = value(state,GLOBAL+0xd00)
    addresses = {GLOBAL+0xd00,GLOBAL+0xd40,table,vector}
    for index in range(value(state,GLOBAL+0xd08,4)):
        addresses.add(value(state,vector+index*8))
    # Preserve this actor's current APFS accounting and live thread. Only
    # newly initialized lookup dependencies enter the registration image.
    live = memory(c['blocks'])
    for block in setup['blocks']:
        if block['address'] in addresses:
            assert not any(block['address']+i in live for i in range(len(block['data'])//2))
            c['blocks'].append(block)


def inputs(k,args,actor):
    c = load(args.parent/f'{actor}-input.json.gz')
    old = load(args.parent/f'{actor}.json.gz')
    assert old['strict']==[[1,ENTRY,GLOBAL+0xd44,4]]
    c.update(entry=ENTRY,blocks=old['blocks'],sp=WSP-0x70,return_sentinel=ctor.END)
    attach_buckets(c,args.setup,actor)
    _,early = resource.source_case(args.source,actor)
    early_cells = memory(early['blocks'])
    c['blocks'].append(dict(address=ctor.NODE,data=bytes(early_cells[ctor.NODE+i] for i in range(4)).hex()))
    data,proof = section(k,B+0x7f6d998,4)
    c['blocks'].append(dict(address=B+0x7f6d998,data=data.hex(),source=proof))
    if actor=='target':
        f = old['strict_before_frame']
        assert f['sp']==c['sp']
        c.update(registers=f['x'],initial_q=f['q'],initial_nzcv=f['nzcv']<<28)
    else:
        x = c['registers']
        x[8] = (resource.read_access(old,0xa79be68)+resource.read_access(old,0xa79be5c))&0xffffffff
        x[19],x[20],x[21] = x[28],resource.read_access(old,0xa7098ec),x[20]
        x[24],x[29],x[30] = GLOBAL,WSP-0x10,B+0xa7098f4
    return c


def run(args):
    out = args.output
    out.mkdir(parents=True,exist_ok=True)
    k = KC(args.kernel)
    lib = build(out)
    words,decoded = select.source(k,out,SPANS)
    cases = {a:inputs(k,args,a) for a in ACTORS}
    for a,c in cases.items():
        compressed(out/f'{a}-input.json.gz',c)
    t = prior.raw(cases['target'],words,decoded)
    compressed(out/'target.json.gz',t)
    c = cases['C']
    def component(bus):
        r = Result()
        lib.apfs_hash_lookup_reference(C.byref(bus),(U*31)(*c['registers']),7,C.byref(r))
        return r
    g = prepare.reference(lib,c,component=component)
    compressed(out/'C.json.gz',g)
    print(hex(t['stop']),hex(g['stop']),t['strict'],g['strict'])
    cells,count = select.compare_memory(t,g,(MOUNT_STACK,WSP))
    assert t['strict']==[[1,B+0x802711c,B+0x7f6d970,8]]
    before = memory(c['blocks'])
    bucket = c['registers'][8]&value(cells,GLOBAL+0xd44,4)
    index = bucket%value(cells,GLOBAL+0xd08,4)
    lock = value(cells,value(cells,GLOBAL+0xd00)+8*index)
    assert lock==LOCKS+16*index and resource.read_access(t,0xa79be9c)==lock
    slot = value(cells,GLOBAL+0xd48)+bucket*8
    assert ['r',B+0xa79ba20,slot,8,bytes(8).hex()] in t['accesses']
    assert value(cells,lock+8)!=value(before,lock+8)
    assert value(cells,THREAD+0x204,4)==value(before,THREAD+0x204,4)+1
    row = dict(words=t['instructions'],accesses=count,bucket=bucket,lock_index=index,
               lock=hex(lock),empty=True,registration_pending=True,strict=t['strict'])
    save(out/'checks.json',row)
    print(row)


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel',type=Path,default=select.KERNEL)
    parser.add_argument('--parent',type=Path,default=LIVE/'apfs-xfield-append/publish')
    parser.add_argument('--source',type=Path,default=LIVE.parent/'apfs-vnode-prepare')
    parser.add_argument('--setup',type=Path,default=LIVE/'apfs-hash-setup')
    parser.add_argument('--output',type=Path,default=LIVE/'apfs-hash-lookup')
    run(parser.parse_args())
