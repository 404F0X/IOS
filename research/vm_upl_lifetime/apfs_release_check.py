"""APFS scratch and type-4 release through actual kfree and two zone magazines."""
import argparse
import ctypes as C
from pathlib import Path
import struct
import subprocess

import apfs_name_select_check as select
import apfs_resource_data_check as data
import context_free_check as free
from apfs_hash_setup_check import ACTORS, B, Bus, HERE, KC, LIVE, Result, U
from apfs_name_select_check import (
    THREAD, WSP, SCRATCH, ctor, compressed, load, memory, put, save, value,
)
from vnode_mount_handoff_check import MOUNT_STACK
from vnode_ops_initialize_check import section

START, END = B+0xa70980c, B+0xa709840
IO_BYTES = B+0xaba38a8
SPANS = [(0xa70980c,0xa709840),(0x85ed510,0x85ed560),(0x85ed578,0x85ed584),
         (0x80271b4,0x8027410),(0x808c2dc,0x808c3e0),(0x808838c,0x8088518),
         (0x7fc0c00,0x7fc0c78),(0x7fc0cfc,0x7fc0d28),(0xa79dab8,0xa79db04),
         (0xa79dc58,0xa79dc90),(0xa79de10,0xa79de34)]


def build(out):
    so = out/'release.so'
    subprocess.run(['gcc','-O2','-std=c11','-Wall','-Wextra','-Werror','-fPIC','-shared',
                    str(HERE/'apfs_release.c'),str(HERE/'context_free.c'),'-o',str(so)],check=True)
    lib = C.CDLL(str(so.resolve()))
    lib.apfs_release_reference.argtypes = [
        C.POINTER(Bus),U,C.POINTER(U),U,C.c_uint,C.POINTER(free.CPUProfile),C.POINTER(Result)]
    return lib


def reference(lib,c):
    def component(bus,cpu):
        r = Result()
        lib.apfs_release_reference(C.byref(bus),c['entry'],(U*31)(*c['registers']),
                                   c['sp'],7,C.byref(cpu),C.byref(r))
        return r
    g = free.zva_reference(lib,c,component=component)
    assert not g['errors'] and not g['calls']
    g.update(status=g['result']['status'],stop=g['result']['stop'],Device=[])
    return g


def inputs(parent,actor):
    c = load(parent/f'{actor}-input.json.gz')
    old = load(parent/f'{actor}.json.gz')
    assert old['stop']==START and not old['status']
    if actor=='target':
        f = old['frame']
        c.update(registers=f['x'],initial_q=f['q'],initial_nzcv=f['nzcv']<<28)
        assert f['sp']==WSP
    c.update(entry=START,sp=WSP,return_sentinel=END,blocks=old['blocks'],
             opaque_return_pac=True,unicorn_cpu_model=3,boundaries=[],
             cpu_profile=dict(dczid_el0=4,zva_el1_allowed=True,native_observation=False))
    assert c['registers'][24]==data.RECORD and value(memory(c['blocks']),WSP+0x78)==SCRATCH
    return c


def zone(c,root,i,p,size):
    # Initialize once, before stocking or allocating: add() rejects overlap
    # with live cache, counters, magazines or page metadata. The caller supplies
    # slab bounds, CPU-0 backing, heap selector and stock separately.
    index = 100+i
    z = free.ZBASE+index*0xc0
    cache = free.CACHE+i*0x100
    stats = free.STATS+i*0x100
    slots = free.SLOTS+i*0x1000
    meta = root+((p>>14)&0xffffffff)*16
    for a,n in [(meta,2),(z,0xc0),(free.SEC+index*4,4),(cache,0x20),
                (stats,16),(slots,0x40),(slots+0x100,0x40)]:
        ctor.add(c,a,n)
    put(c,meta,index,2)
    put(c,z,z)
    put(c,z+8,stats)
    put(c,z+0x30,((1<<32)+size-1)//size,4)
    put(c,z+0x34,size,2)
    put(c,z+0x40,cache)
    put(c,free.SEC+index*4,0x200,4)
    put(c,cache+8,slots+0x100)
    put(c,cache+0x10,slots)


def check_stocked_zone(cells,i,p,size,*,returned=False,allocations=1,swapped=False):
    index = 100+i
    z = free.ZBASE+index*0xc0
    cache = free.CACHE+i*0x100
    stats = free.STATS+i*0x100
    slots = free.SLOTS+i*0x1000
    allocation_slots,free_slots = (slots,slots+0x100) if swapped else (slots+0x100,slots)
    root = value(cells,B+0x79d3b18)
    assert value(cells,root+((p>>14)&0xffffffff)*16,2)==index
    assert value(cells,z)==z and value(cells,z+8)==stats
    assert value(cells,z+0x34,2)==size and value(cells,z+0x40)==cache
    assert allocations>=1
    assert value(cells,stats)==allocations*size
    assert value(cells,stats+8)==(allocations-1+int(returned))*size
    assert value(cells,cache+4,2)==0 and value(cells,cache+6,2)==int(returned)
    assert value(cells,cache+8)==allocation_slots and value(cells,cache+0x10)==free_slots
    assert value(cells,allocation_slots)==0
    assert value(cells,free_slots)==(p if returned else 0)
    assert all(p+j in cells for j in range(size))
    if returned:
        assert not any(cells[p+j] for j in range(size))


def inventory(k,c):
    cells = memory(c['blocks'])
    root = value(cells,B+0x79d3b18)
    assert value(cells,value(cells,THREAD+0x1a0),2)==0
    # The earlier query-result ABI passed a caller-owned, uncharged record.
    # This separately supplied heap record includes its exact allocation length.
    record = next(b for b in c['blocks'] if b['address']==data.RECORD)
    length = len(record['data'])//2
    assert value(cells,data.RECORD+2,2)==0
    assert length==24+value(cells,data.RECORD+0x14,2)+value(cells,data.RECORD+0x16,2)
    put(c,data.RECORD+2,length,2)
    put(c,data.ACCOUNT,value(cells,data.ACCOUNT)+length)
    for a,n,v in [(B+0x79d3ab0,8,SCRATCH),(B+0x79d3ab8,8,data.RECORD+0x4000),
                  (B+0x79d67b8,2,8),(IO_BYTES,8,1024)]:
        ctor.add(c,a,n)
        put(c,a,v,n)
    for a,n in [(B+0xa79df08,4),(B+0x7f70bb8,4),(B+0x7f70b78,8),
                (B+0x7ad5e60,8),(B+0x7ad5e70,1)]:
        raw,proof = section(k,a,n)
        assert all(a+j not in cells for j in range(n))
        c['blocks'].append(dict(address=a,data=raw.hex(),source=proof))
    raw,proof = section(k,B+0x7014838,58)
    sizes = struct.unpack('<29H',raw)
    rounded = [next(n for n in sizes if n>=req) for req in (1024,length)]
    assert rounded==[1024,80]
    ctor.add(c,data.RECORD+length,rounded[1]-length,0xcc)
    for i,p in enumerate((SCRATCH,data.RECORD)):
        zone(c,root,i,p,rounded[i])
    c.update(zone_class_table=dict(source=proof,values=sizes),native_zone_inventory=False,
             allocated_record_length=length,accounting_input='charged type4 record and 1024 IO bytes')


def run(args):
    out = args.output
    out.mkdir(parents=True,exist_ok=True)
    k = KC(args.kernel)
    words = select.source(k,out,SPANS)
    lib = build(out)
    cases = {a:inputs(args.parent,a) for a in ACTORS}
    data.stage(out,'retained',cases,words,lib,B+0x808c2ec,(B+0x79d3ab0,8),component=reference)
    folder = out/'magazines'
    folder.mkdir(exist_ok=True)
    for a,c in cases.items():
        inventory(k,c)
        c['name'] = 'magazines'
        compressed(folder/f'{a}-input.json.gz',c)
    t = free.zva_original(cases['target'],*words,end=END)
    compressed(folder/'target.json.gz',t)
    g = reference(lib,cases['C'])
    compressed(folder/'C.json.gz',g)
    print('magazines',t['instructions'],hex(t['stop']),hex(g['stop']),t['strict'],g['strict'])
    cells,count = select.compare_memory(t,g,(MOUNT_STACK,WSP))
    assert t['stop']==g['stop']==END and not t['status'] and not t['events']
    assert t['frame']['sp']==WSP and g['result']['returned']
    before = memory(cases['C']['blocks'])
    assert value(cells,THREAD+0x1a8,4)==value(before,THREAD+0x1a8,4)
    assert value(cells,IO_BYTES)==0
    assert value(cells,data.ACCOUNT)==value(before,data.ACCOUNT)-1024-cases['C']['allocated_record_length']
    for i,(p,size) in enumerate([(SCRATCH,1024),(data.RECORD,80)]):
        assert not any(cells[p+j] for j in range(size))
        assert value(cells,free.SLOTS+i*0x1000)==p
        assert value(cells,free.CACHE+i*0x100+6,2)==1
        assert value(cells,free.STATS+i*0x100+8)==size
    save(folder/'checks.json',dict(words=t['instructions'],accesses=count,stop=hex(END),
        bytes_zeroed=[1024,80],charged_bytes=[1024,cases['C']['allocated_record_length']],
        remaining_apfs_bytes=value(cells,data.ACCOUNT),magazine_counts=[1,1],
        zva=sum(e['kind']=='dc_zva' for e in t['architecture_events'])))


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel',type=Path,default=select.KERNEL)
    parser.add_argument('--parent',type=Path,default=LIVE/'apfs-source-release/release')
    parser.add_argument('--output',type=Path,default=LIVE/'apfs-release')
    run(parser.parse_args())
