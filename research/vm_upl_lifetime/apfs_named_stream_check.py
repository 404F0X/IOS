"""Append the stream behind a same-side APFS type4 name, with real data-buffer free."""
import argparse
import copy
import ctypes as C
from pathlib import Path
import subprocess

import apfs_name_select_check as select
import apfs_outer_lookup_check as outer
import apfs_release_check as release
import apfs_xfield_append_check as fields
from apfs_hash_setup_check import ACTORS, B, Bus, HERE, KC, LIVE, Result, U
from apfs_name_select_check import THREAD, ctor, compressed, load, memory, prepare, put, save, value
from vnode_ops_initialize_check import section

TABLE=ctor.NODE+0x148
SP=ctor.SP
SOURCE,NEW_DATA=B+0x18600000,B+0x18610000
ROOT=B+0x18620000
ENTRY,RETURN=B+0xa816844,B+0xa709750
SPANS=fields.SPANS+release.SPANS


def build(out):
    so=out/'named.so'
    units=['apfs_named_stream','apfs_release','context_free','../typed_heap/iomalloc_allocator']
    subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',
                    *[str(HERE/(s+'.c')) for s in units],'-o',str(so)],check=True)
    lib=C.CDLL(str(so.resolve()))
    lib.apfs_named_stream_reference.argtypes=[
        C.POINTER(Bus),U,C.POINTER(U),U,C.c_uint,C.POINTER(Result)]
    return lib


def reference(lib,c):
    def component(bus):
        r=Result()
        lib.apfs_named_stream_reference(C.byref(bus),c['entry'],(U*31)(*c['registers']),
                                        c['sp'],7,C.byref(r))
        return r
    return prepare.reference(lib,c,component=component)


def inputs(args,a):
    c=load(args.parent/f'{a}-input.json.gz')
    old=load(args.parent/f'{a}.json.gz')
    assert old['stop']==B+0xa708f28 and not old['status']
    packet=load(args.stream/f'{a}-input.json.gz')
    px=packet['registers']
    assert px[:3]==[TABLE,8,0x20] and px[4]==40
    cells=memory(packet['blocks'])
    payload=bytes(cells[px[3]+j] for j in range(40))
    c.update(entry=ENTRY,sp=SP,registers=[TABLE,8,0x20,SOURCE,40]+[0]*25+[RETURN],
             blocks=old['blocks'],return_sentinel=RETURN,
             continuation='independent append ABI consuming same-side produced tag4 table')
    ctor.add(c,SOURCE,40)
    put(c,SOURCE,int.from_bytes(payload,'little'),40)
    return c


def after_alloc(c,a,old):
    if a=='target':
        f=old['strict_before_frame']
        x=list(f['x']);cells=memory(old['blocks']);sp=f['sp']
        for j,r in enumerate((22,21,20,19,29,30)):x[r]=value(cells,sp+j*8)
        assert x[30]==B+0x85ed4a8
        for j,r in enumerate((20,19,29,30)):x[r]=value(cells,sp+0x30+j*8)
        assert x[30]==B+0xa816b38 and x[19]==64
        c.update(sp=sp+0x50,initial_q=f['q'],initial_nzcv=f['nzcv']<<28)
    else:
        call=old['result']['pending']
        assert call['arguments'][0]==64 and call['return_pc']==B+0xa816b38
        x=[0]*31
        x[19],x[20],x[22],x[23],x[24],x[26]=64,TABLE,0x20,8,SOURCE,1
        x[30]=B+0xa816b38
        c['sp']=SP-0x90
    c.update(entry=B+0xa816b38,registers=x,blocks=old['blocks'],raw_growth_storage=True)
    c['registers'][0]=NEW_DATA
    ctor.add(c,NEW_DATA,64,0xcc)


def inventory(k,c):
    cells=memory(c['blocks'])
    old=value(cells,TABLE+16)
    capacity=value(cells,TABLE+6,2)
    assert capacity==24
    ctor.add(c,old+capacity,8,0xcc)
    for a,n,v in [(B+0x79d3ab0,8,old&~0x3fff),(B+0x79d3ab8,8,(old&~0x3fff)+0x4000),
                   (B+0x79d3b18,8,ROOT),(B+0x79d67b8,2,8),(release.IO_BYTES,8,capacity)]:
        ctor.add(c,a,n)
        put(c,a,v,n)
    for a,n in [(B+0x7ad5e60,8),(B+0x7ad5e70,1)]:
        raw,proof=section(k,a,n)
        c['blocks'].append(dict(address=a,data=raw.hex(),source=proof))
    release.zone(c,ROOT,0,old,32)
    cpu=release.free.CPU
    ctor.add(c,cpu,0x48)
    put(c,THREAD+0x1a0,cpu)
    assert value(cells,THREAD+0x1a8,4)==0
    c['free_inventory']='explicit 32-byte zone for the 24-byte old name allocation, CPU0, empty magazine'
    return old


def run(args):
    out=args.output
    out.mkdir(parents=True,exist_ok=True)
    k=KC(args.kernel)
    words=select.source(k,out,SPANS)
    lib=build(out)
    cases={a:inputs(args,a) for a in ACTORS}
    def stage(name,end,missing=None):
        return outer.stage(out,name,cases,words,lib,reference,B+end,missing=missing)
    requested,_=stage('request',0x8026c78,(B+0x7ad5e74,2))
    initial={a:copy.deepcopy(c) for a,c in cases.items()}
    for a,c in cases.items():after_alloc(c,a,requested[a])
    stage('free-gap',0x808c2ec,(B+0x79d3ab0,8))
    old={}
    for a,c in cases.items():old[a]=inventory(k,c)
    result,cells=stage('released',0xa709750)
    assert all(value(cells,TABLE+i,2)==n for i,n in [(0,2),(2,4),(4,64),(6,64)])
    assert value(cells,TABLE+16)==NEW_DATA
    desc=value(cells,TABLE+8)
    assert bytes(cells[desc+j] for j in range(8))==b'\x04\x02\x17\x00\x08\x20\x28\x00'
    assert bytes(cells[NEW_DATA+j] for j in range(24))==b'com.apple.ResourceFork\0\0'
    raw=memory(initial['C']['blocks'])
    assert bytes(cells[NEW_DATA+24+j] for j in range(40))==bytes(raw[SOURCE+j] for j in range(40))
    assert value(cells,release.free.SLOTS)==old['C']
    assert value(cells,release.free.CACHE+6,2)==1
    assert not any(cells[old['C']+j] for j in range(32))
    assert value(cells,release.IO_BYTES)==0 and value(cells,release.free.STATS+8)==32
    assert value(cells,THREAD+0x1a8,4)==0
    assert value(cells,release.data.ACCOUNT)==value(raw,release.data.ACCOUNT)+40==504
    save(out/'checks.json',dict(count=2,used=64,capacity=64,account=504,old_requested=24,
        old_zeroed=32,old_name_preserved=True,old_buffer=hex(old['C']),new_buffer=hex(NEW_DATA),
        native_growth_allocation=False,native_zone_inventory=False,
        stop=hex(result['C']['stop']),entry_abi='same-side name table and caller stream bytes'))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-outer-name/name-append')
    p.add_argument('--stream',type=Path,default=LIVE/'apfs-xfield-append/request')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-named-stream')
    run(p.parse_args())
