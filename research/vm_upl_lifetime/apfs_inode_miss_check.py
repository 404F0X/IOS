"""Return the reserved empty vnode and detach the APFS placeholder on ENOENT."""
import argparse
import ctypes as C
from pathlib import Path

import apfs_empty_vnode_check as empty
import apfs_name_select_check as select
import apfs_outer_lookup_check as outer
import apfs_query_register_check as register
import apfs_release_check as release
import apfs_source_create_check as source
from apfs_hash_setup_check import ACTORS, B, Bus, KC, LIVE, Result, U
from apfs_name_select_check import SOURCE, THREAD, ctor, load, memory, prepare, put, save, value
from apfs_query_publish_check import resume
from apfs_source_create_check import SP

LOCKED, UNLINK = B+0x819e554,B+0xa742cbc
DEAD, DEAD_COUNT, LIST_LOCK = B+0xab86a58,B+0xab86b00,B+0xabec9f8
TEMP, GATE = SP+0x68,register.publish.GATE
FREE, POST = B+0x85eced0,B+0xa79c2d4
FREE_VIEW, FREE_SLOTS = B+0x7f6d9b0,B+0x18d00300
UNLINK_CODE = source.LOOKUP_SPANS+[
    (0xa742cbc,0xa742cdc),(0xa79c178,0xa79c314),(0x8031b0c,0x8031b74),
    (0x8031c58,0x8031c6c),(0x80316f0,0x803173c),(0x803174c,0x80317f8)]
FREE_CODE = [(0x85eced0,0x85ecef4),(0x808d6a0,0x808d800),
             (0x7fc0c00,0x7fc0d28),(0x808838c,0x8088518)]
PUT_CODE = [(0x819e554,0x819e5c8),(0x819e6b0,0x819e6cc),(0x819e788,0x819e7e4),
            (0x802cc18,0x802cc84),(0x807f058,0x807f084),(0x807f114,0x807f124),
            (0x819f2d8,0x819f36c),(0x819f410,0x819f448),(0x819f690,0x819f7c4),
            (0x802fb84,0x802fbc0),(0x8090af4,0x8090b88),(0x81a1b8c,0x81a1bac),
            (0x819e1b4,0x819e214),(0x819e260,0x819e290)]


def put_input(parent,actor):
    c = load(parent/f'{actor}-input.json.gz')
    row = load(parent/f'{actor}.json.gz')
    assert row['stop']==LOCKED
    c.update(blocks=row['blocks'],entry=LOCKED,sp=SP-0x60)
    if actor=='target':
        f = row['frame']
        assert f['sp']==c['sp']
        c.update(registers=f['x'],initial_q=f['q'],initial_nzcv=f['nzcv']<<28)
    else:
        call = row['result']['pending']
        c['registers'][:2] = call['arguments'][:2]
        c['registers'][30] = call['return_pc']
    assert c['registers'][:2]==[SOURCE,0] and c['registers'][30]==B+0x81a1b8c
    # Bring in the pool and thread_ro for the empty vnode the caller used.
    pool = load(Path(c['stock_vnode']['origin'])/f'{actor}.json.gz')
    old,m = memory(pool['blocks']),memory(c['blocks'])
    assert value(m,SOURCE+0x74,4)==value(old,c['stock_vnode']['relocated_from']+0x74,4)
    assert value(m,THREAD+0x1a0)==value(old,THREAD+0x1a0)
    meta = value(m,B+0x79d3b18)
    assert meta==value(old,B+0x79d3b18)
    tro = value(old,THREAD+0x3e0)
    assert value(m,THREAD+0x3e0)==0 and value(old,tro)==THREAD
    needed = {tro&~0x3fff,meta+((tro>>14)&0xffffffff)*16,B+0x79d3ac0,B+0x79d8850,
              DEAD,DEAD_COUNT,LIST_LOCK,B+0xab9a3f0}
    additions = [b for b in pool['blocks'] if b['address'] in needed]
    assert {b['address'] for b in additions}==needed
    for b in additions:
        assert all(b['address']+i not in m for i in range(len(b['data'])//2))
    c['blocks'].extend(additions)
    put(c,THREAD+0x3e0,tro)
    assert value(old,DEAD)==value(old,DEAD_COUNT)==value(old,LIST_LOCK)==0
    ctor.add(c,DEAD+8,8)
    put(c,DEAD+8,DEAD)
    ctor.add(c,B+0xab86ad0,4)
    ctor.add(c,THREAD+0x514,1)
    c.update(dead_list_input='empty TAILQ, no waiter, no deferred thread work')
    return c


def put_reference(lib,c):
    def component(bus):
        r = Result()
        status = lib.apfs_empty_put_reference(C.byref(bus),(U*31)(*c['registers']),7,C.byref(r))
        assert r.status==status
        return r
    return prepare.reference(lib,c,component=component)


def recycle(args,k):
    cases = {a:put_input(args.parent,a) for a in ACTORS}
    dest = args.output/'recycle'
    dest.mkdir(parents=True,exist_ok=True)
    words = select.source(k,dest,PUT_CODE)
    lib = empty.build(dest)
    lib.apfs_empty_put_reference.argtypes = [C.POINTER(Bus),C.POINTER(U),C.c_uint,C.POINTER(Result)]
    pair,m = outer.stage(args.output,'recycle',cases,words,lib,put_reference,UNLINK,private_end=SP)
    f = pair['target']['frame']
    assert f['sp']==SP and f['x'][0]==pair['C']['result']['value']==0
    assert pair['C']['result']['returned'] and value(m,SP+0xec,4)==2
    assert value(m,SOURCE+0x64,4)==value(m,SOURCE+0xb4,4)==value(m,SOURCE+8)==0
    assert value(m,THREAD+0x1a8,4)==value(m,LIST_LOCK)==value(m,SOURCE+0x10)==0
    assert value(m,DEAD)==SOURCE and value(m,DEAD+8)==SOURCE+0x10
    assert value(m,SOURCE+0x18)==DEAD and value(m,SOURCE+0x50,4)&2
    assert value(m,DEAD_COUNT)==value(m,B+0xab9a3f0)==1
    assert value(m,value(m,TEMP+0x18))==TEMP and value(m,TEMP+0x30)==GATE


def bucket(m):
    index = (value(m,TEMP+8,4)+value(m,TEMP+0x28,4))&value(m,source.GLOBAL+0xd44,4)
    assert index==13
    return value(m,source.GLOBAL+0xd48)+8*index


def unlink(args,k):
    cases = {a:resume(args.output/'recycle',a,UNLINK,SP) for a in ACTORS}
    saved = load(args.parent/'C-input.json.gz')['registers']
    cases['C']['registers'][19:30] = saved[19:30]
    cases['C']['registers'][30] = UNLINK
    for c in cases.values():
        m = memory(c['blocks'])
        assert value(m,TEMP+0x18)==bucket(m) and value(m,bucket(m))==TEMP
        assert c['registers'][21:24]==[0,SOURCE,0]
    dest = args.output/'unlink'
    dest.mkdir(exist_ok=True)
    words = select.source(k,dest,UNLINK_CODE)
    lib = source.lookup_library(dest)
    pair,m = outer.stage(args.output,'unlink',cases,words,lib,source.lookup_reference,
                         FREE,private_end=SP,pending=True,
                         stack_pcs={B+0xa79c180,B+0xa79c184,B+0xa79c188})
    assert pair['target']['frame']['sp']==SP-0x50
    assert value(m,bucket(m))==value(m,TEMP+0x18)==value(m,TEMP+0x30)==0
    assert value(m,THREAD+0x204,4)==1 and value(m,register.data.ACCOUNT)==9304
    return lib,words


def free_input(parent,actor):
    c = load(parent/f'{actor}-input.json.gz')
    row = load(parent/f'{actor}.json.gz')
    assert row['stop']==FREE and row['status']==4
    c.update(entry=FREE,blocks=row['blocks'],sp=SP-0x50,boundaries=[],
             opaque_return_pac=True,unicorn_cpu_model=3,
             cpu_profile=dict(dczid_el0=4,zva_el1_allowed=True,native_observation=False))
    m = memory(c['blocks'])
    if actor=='target':
        f = row['frame']
        assert f['sp']==c['sp']
        c.update(registers=f['x'],initial_q=f['q'],initial_nzcv=f['nzcv']<<28)
    else:
        call = row['result']['pending']
        x = c['registers']
        x[:2] = call['arguments'][:2]
        x[19:22] = [TEMP,source.GLOBAL,13%value(m,source.GLOBAL+0xd08,4)]
        x[29:31] = [SP-0x10,call['return_pc']]
    x = c['registers']
    assert x[:2]==[FREE_VIEW,GATE] and x[30]==POST
    assert x[19:24]==[TEMP,source.GLOBAL,13,SOURCE,0]
    supply_gate_return(c,m,allocated=32)
    return c


def supply_gate_return(c,m,*,allocated):
    # The allocation descriptor and counts are live. Supply only the distinct
    # release descriptor, page metadata and previously unused free magazine.
    assert value(m,register.VIEW)==register.ZONE and value(m,register.VIEW+8)==register.STATS
    assert value(m,register.STATS)==allocated and value(m,register.ZONE+0x34,2)==32
    assert value(m,register.STATS+8)==value(m,register.LOCAL+6,2)==0
    assert value(m,register.LOCAL+0x10)==value(m,register.LOCAL+4,2)==0
    meta = value(m,B+0x79d3b18)+((GATE>>14)&0xffffffff)*16
    for addr,size in [(FREE_VIEW,16),(meta,2),(release.free.SEC+203*4,4),(FREE_SLOTS,64)]:
        ctor.add(c,addr,size)
    put(c,FREE_VIEW,value(m,register.VIEW))
    put(c,FREE_VIEW+8,value(m,register.VIEW+8))
    put(c,meta,203,2)
    put(c,B+0x79d3ab0,min(GATE,value(m,B+0x79d3ab0)))
    put(c,register.ZONE+0x30,1<<27,4)
    put(c,register.LOCAL+0x10,FREE_SLOTS)
    c.update(gate_release_inventory='zone 203, shared stats, empty free magazine, CPU 0')


def free_gate(args,k):
    cases = {a:free_input(args.output/'unlink',a) for a in ACTORS}
    dest = args.output/'free'
    dest.mkdir(exist_ok=True)
    words = select.source(k,dest,FREE_CODE)
    pair,m = outer.stage(args.output,'free',cases,words,release.build(dest),
                         release.reference,POST,private_end=SP)
    assert pair['C']['result']['returned'] and pair['target']['frame']['sp']==SP-0x50
    assert value(m,GATE,32)==0 and value(m,FREE_SLOTS)==GATE
    assert value(m,register.LOCAL+6,2)==1 and value(m,register.STATS)==value(m,register.STATS+8)==32
    assert value(m,register.data.ACCOUNT)==9304 and value(m,THREAD+0x204,4)==1


def finish(args,lib,words):
    cases = {a:resume(args.output/'free',a,POST,SP-0x50) for a in ACTORS}
    pair,m = outer.stage(args.output,'return',cases,words,lib,source.lookup_reference,
                         ctor.END,private_end=SP,
                         stack_pcs={B+0xa79c2f0,B+0xa79c2f4,B+0xa79c2f8})
    f = pair['target']['frame']
    assert f['sp']==source.SLOT and f['x'][0]==pair['C']['result']['value']==2
    assert f['x'][19:30]==list(range(0x110,0x11b)) and pair['C']['result']['returned']
    assert value(m,source.params.SLOT)==value(m,bucket(m))==value(m,TEMP+0x30)==0
    assert value(m,THREAD+0x204,4)==value(m,THREAD+0x1a8,4)==0
    assert value(m,register.data.ACCOUNT)==9272 and value(m,FREE_SLOTS)==GATE
    assert value(m,DEAD)==SOURCE and value(m,DEAD_COUNT)==1
    assert value(m,SOURCE+0x64,4)==value(m,SOURCE+0xb4,4)==0
    save(args.output/'checks.json',dict(errno=2,dead_vnode=hex(SOURCE),dead_count=1,
         bucket=hex(bucket(m)),bucket_empty=True,gate_returned=hex(GATE),apfs_bytes=9272,
         software_cpu=True,native_zone_inventory=False))


def run(args):
    k = KC(args.kernel)
    recycle(args,k)
    lib,words = unlink(args,k)
    free_gate(args,k)
    finish(args,lib,words)


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel',type=Path,default=select.KERNEL)
    parser.add_argument('--parent',type=Path,default=LIVE/'apfs-inode-stock/absent/put')
    parser.add_argument('--output',type=Path,default=LIVE/'apfs-inode-miss')
    run(parser.parse_args())
