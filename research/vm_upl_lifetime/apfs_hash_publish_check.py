"""Publish a new resource fsnode and finish its uncontended registration."""
import argparse
import ctypes as C
from pathlib import Path

import apfs_hash_lookup_check as lookup
import apfs_resource_data_check as resource
from apfs_hash_setup_check import ACTORS, B, Bus, GLOBAL, KC, LIVE, Result, U, select
from apfs_name_select_check import THREAD, WSP, ctor, load, memory, prepare, save, value

GATE = B+0x18220000
RETURN, END = B+0xa7098f4, B+0xa709984
SPANS = [
    (0xa79bed8,0xa79bff4),(0x803169c,0x80316b8),(0x80319f8,0x8031a58),
    (0x8031ab4,0x8031ac0),(0x802e900,0x802e934),(0x802e72c,0x802e8ac),
    (0xa7098f4,0xa7098f8),(0xa70997c,0xa709984),(0xa79c0d8,0xa79c178),
    (0x802dc10,0x802dcbc),(0x8031b0c,0x8031b74),(0x8031c58,0x8031c6c),
]


def inputs(args,actor):
    c = load(args.parent/f'{actor}-input.json.gz')
    old = load(args.parent/f'{actor}.json.gz')
    assert old['strict']==[[1,B+0x802711c,B+0x7f6d970,8]]
    c.update(entry=B+0xa79bed8,return_sentinel=RETURN,blocks=old['blocks'],
             storage_abi='caller-provided 32-byte storage after IOMallocTypeImpl')
    if actor=='target':
        f = old['strict_before_frame']
        x = list(f['x'])
        cells = memory(c['blocks'])
        x[29] = value(cells,f['sp'])
        x[30] = value(cells,f['sp']+8)
        assert x[30]==c['entry'] and f['sp']+16==c['sp']
        c.update(initial_q=f['q'],initial_nzcv=f['nzcv']<<28)
    else:
        x = c['registers']
        mask = resource.read_access(old,0xa79be74)
        divisor = resource.read_access(old,0xa79be80)
        x[22],x[23] = GLOBAL,(x[8]&mask)%divisor
    x[0] = GATE
    c['registers'] = x
    ctor.add(c,GATE,32,0xcc)
    _,early = resource.source_case(args.source,actor)
    cells = memory(early['blocks'])
    for offset,width in [(0x10,8),(0x2c,12)]:
        addr = ctor.NODE+offset
        c['blocks'].append(dict(address=addr,data=bytes(cells[addr+i] for i in range(width)).hex()))
    return c


def reference(lib,c):
    def component(bus):
        result = Result()
        lib.apfs_hash_publish_reference(C.byref(bus),c['entry'],(U*31)(*c['registers']),7,C.byref(result))
        return result
    return prepare.reference(lib,c,component=component)


def run(args):
    out = args.output
    out.mkdir(parents=True,exist_ok=True)
    words = select.source(KC(args.kernel),out,SPANS)
    lib = lookup.build(out)
    cases = {a:inputs(args,a) for a in ACTORS}
    before = memory(cases['C']['blocks'])
    start_depth = value(before,THREAD+0x204,4)
    index = cases['C']['registers'][23]
    lock = value(before,value(before,GLOBAL+0xd00)+8*index)
    results,cells = resource.stage(out,'insert',cases,words,lib,RETURN,component=reference)
    node = ctor.NODE
    slot = value(cells,node+0x18)
    assert results['target']['frame']['x'][0]==results['C']['result']['value']==0
    assert results['C']['result']['returned'] and results['target']['frame']['sp']==WSP
    assert value(before,slot)==0 and value(cells,slot)==node and value(cells,node+0x10)==0
    assert value(cells,node+0x30)==GATE and value(cells,GATE)==THREAD
    assert value(cells,node+0x2c,4)==10 and value(cells,lock+8,4)==0x420000
    assert value(cells,THREAD+0x204,4)==start_depth-1
    assert value(cells,resource.ACCOUNT)==value(before,resource.ACCOUNT)+32
    for a,c in cases.items():
        c.update(entry=RETURN,sp=WSP,return_sentinel=END,blocks=results[a]['blocks'])
        if a=='target':
            f = results[a]['frame']
            c.update(registers=f['x'],initial_q=f['q'],initial_nzcv=f['nzcv']<<28)
        else:
            c['registers'][0] = results[a]['result']['value']
        assert c['registers'][28]==node
    finished,cells = resource.stage(out,'finish',cases,words,lib,END,component=reference)
    assert value(cells,node+0x18)==slot and value(cells,slot)==node
    assert value(cells,GATE)==0 and value(cells,node+0x2c,4)==8
    assert value(cells,THREAD+0x204,4)==start_depth-1 and value(cells,lock+8,4)==0x420000
    assert finished['target']['frame']['sp']==WSP
    save(out/'checks.json',dict(slot=hex(slot),node=hex(node),gate=hex(GATE),flags=[10,8],
                                released=True,raw_allocation_bytes=32,stop=hex(END)))


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel',type=Path,default=select.KERNEL)
    parser.add_argument('--source',type=Path,default=LIVE.parent/'apfs-vnode-prepare')
    parser.add_argument('--parent',type=Path,default=LIVE/'apfs-hash-lookup')
    parser.add_argument('--output',type=Path,default=LIVE/'apfs-hash-publish')
    run(parser.parse_args())
