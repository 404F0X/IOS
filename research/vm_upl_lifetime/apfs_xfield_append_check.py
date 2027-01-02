"""Attach the resource data stream to the linked VREG and publish its size."""
import argparse
import ctypes as C
from pathlib import Path
import subprocess

import apfs_resource_data_check as resource
from apfs_resource_data_check import (
    ACCOUNT, ACTORS, B, DATA, KC, LIVE, STREAM, UBC, WSP, ctor,
    load, memory, prepare, save, select, value,
)
from apfs_name_select_check import Bus, U

HERE = Path(__file__).resolve().parent
DESCRIPTORS, PAYLOAD = B+0x17c30000, B+0x17c40000
ENTRY, RETURN = B+0xa816844, B+0xa709750
SPANS = [(0xa816844,0xa816bc0), (0x85ed478,0x85ed4c4), (0x8026c54,0x8026c84),
         (0x7fc0a50,0x7fc0b2c)]


class Result(C.Structure):
    _fields_ = [('pending',prepare.Call)] + [
        (key,U) for key in 'value stop missing width reads writes actions'.split()
    ] + [('status',C.c_uint), ('returned',C.c_uint)]


def build(out):
    path = out/'xfield.so'
    subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',
                    str(HERE/'apfs_xfield_append.c'),str(HERE/'../typed_heap/iomalloc_allocator.c'),
                    '-o',str(path)],check=True)
    lib = C.CDLL(str(path.resolve()))
    lib.apfs_xfield_append_reference.argtypes = [
        C.POINTER(Bus),U,C.POINTER(U),C.c_uint,C.POINTER(Result)]
    return lib


def reference(lib,c):
    def component(bus):
        r = Result()
        lib.apfs_xfield_append_reference(C.byref(bus),c['entry'],(U*31)(*c['registers']),7,C.byref(r))
        return r
    return prepare.reference(lib,c,component=component)


def begin(args,actor):
    c = load(args.parent/f'{actor}-input.json.gz')
    old = load(args.parent/f'{actor}.json.gz')
    assert old['stop']==ENTRY
    if actor=='target':
        f = old['frame']
        x = f['x']
        c.update(initial_q=f['q'],initial_nzcv=f['nzcv']<<28,sp=f['sp'])
    else:
        call = old['result']['pending']
        x = c['registers']
        x[:5] = call['arguments'][:5]
        x[30] = call['return_pc']
    assert x[:5]==[ctor.NODE+0x148,8,0x20,WSP+0xc8,40] and x[30]==RETURN
    # The pre-key count is an explicit input at this post-free ABI. The
    # supplied result record is caller-owned and excluded from this counter.
    _,early = resource.source_case(args.source,actor)
    used = value(memory(early['blocks']),ACCOUNT)
    c.update(entry=ENTRY,registers=x,blocks=old['blocks'],return_sentinel=RETURN,
             native_allocations=False,accounting_input='same-side pre-key allocation count')
    c['blocks'].append(dict(address=ACCOUNT,data=used.to_bytes(8,'little').hex()))
    return c


def after_alloc(actor,begin_case,old,pc,address,size):
    c = dict(begin_case,entry=pc,blocks=list(old['blocks']),allocation_bytes=size)
    ctor.add(c,address,size,0xcc)
    x = [0]*31
    if actor=='target':
        f = old['strict_before_frame']
        x[:] = f['x']
        cells = memory(old['blocks'])
        # Unwind the kalloc_ext and IOMalloc private spills, in that order.
        sp = f['sp']
        for j,reg in enumerate((22,21,20,19,29,30)):
            x[reg] = value(cells,sp+j*8)
        assert x[30]==B+0x85ed4a8 and x[19]==size
        for j,reg in enumerate((20,19,29,30)):
            x[reg] = value(cells,sp+0x30+j*8)
        assert x[30]==pc
        c.update(sp=sp+0x50,initial_q=f['q'],initial_nzcv=f['nzcv']<<28)
    else:
        args = begin_case['registers']
        call = old['result']['pending']
        assert call['return_pc']==pc and call['arguments'][0]==size
        x[19],x[22],x[23] = args[4],args[2],args[1]
        if address==DESCRIPTORS:
            x[20],x[21],x[25],x[27] = args[3],args[0],size,size//4
            c['sp'] = WSP-0x60
        else:
            x[20],x[24],x[25] = args[0],args[3],size
            c['sp'] = WSP-0x90
    x[0],x[30] = address,pc
    c['registers'] = x
    return c


def caller(actor,initial,old):
    c = dict(initial,entry=RETURN,blocks=old['blocks'],return_sentinel=ctor.END)
    if actor=='target':
        f = old['frame']
        c.update(registers=f['x'],sp=f['sp'],initial_q=f['q'],initial_nzcv=f['nzcv']<<28)
    else:
        c['registers'] = list(initial['registers'])
        c['registers'][0] = old['result']['value']
    assert c['sp']==WSP and c['registers'][28]==ctor.NODE and c['registers'][0]==0
    return c


def run(args):
    out = args.output
    out.mkdir(parents=True,exist_ok=True)
    k = KC(args.kernel)
    lib = build(out)
    words = select.source(k,out,SPANS)
    initial = {a:begin(args,a) for a in ACTORS}
    start = value(memory(initial['C']['blocks']),ACCOUNT)
    missing = (B+0x7ad5e74,2)
    results,cells = resource.stage(out,'request',initial,words,lib,B+0x8026c78,missing,reference)
    for name,pc,storage,size,stop in [
        ('descriptors',B+0xa816960,DESCRIPTORS,16,B+0x8026c78),
        ('payload',B+0xa816b38,PAYLOAD,40,RETURN),
    ]:
        cases = {a:after_alloc(a,initial[a],results[a],pc,storage,size) for a in ACTORS}
        results,cells = resource.stage(out,name,cases,words,lib,stop,
                                       missing if stop!=RETURN else None,reference)
        assert value(cells,ACCOUNT)==start+(16 if storage==DESCRIPTORS else 56)
    table = ctor.NODE+0x148
    assert [value(cells,table+j,2) for j in (0,2,4,6)]==[1,4,40,40]
    assert value(cells,table+8)==DESCRIPTORS and value(cells,table+16)==PAYLOAD
    assert bytes(cells[DESCRIPTORS+j] for j in range(4))==b'\x08\x20\x28\x00'
    assert bytes(cells[PAYLOAD+j] for j in range(40))==STREAM[8:]
    assert results['C']['result']['returned']
    cases = {a:caller(a,initial[a],results[a]) for a in ACTORS}
    tail = out/'publish'
    tail.mkdir(exist_ok=True)
    words = select.source(k,tail,DATA)
    results,cells = resource.stage(out,'publish',cases,words,select.build(tail),
                                   B+0xa79be74,(B+0xae14d44,4))
    size = int.from_bytes(STREAM[8:16],'little')
    assert all(value(cells,a)==size for a in (UBC+0x20,ctor.NODE+0xe0,ctor.NODE+0xf8))
    assert value(cells,ctor.NODE+0x40)==int.from_bytes(STREAM[:8],'little')
    assert value(cells,WSP+0xb8)==0
    assert any(r[1]==B+0x81ad4e4 for r in results['target']['accesses'])
    save(out/'checks.json',dict(stream_id=hex(value(cells,ctor.NODE+0x40)),size=size,
         descriptor_count=1,capacity=4,payload_bytes=40,raw_storage_bytes=[16,40],
         accounting_delta=value(cells,ACCOUNT)-start,native_allocations=False,native_lookup=False))


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel',type=Path,default=select.KERNEL)
    parser.add_argument('--parent',type=Path,default=LIVE/'apfs-resource-data/stream/data')
    parser.add_argument('--source',type=Path,default=LIVE.parent/'apfs-vnode-prepare')
    parser.add_argument('--output',type=Path,default=LIVE/'apfs-xfield-append')
    run(parser.parse_args())
