"""Join the source inode lock ABI with the registered APFS resource vnode."""
import argparse
import ctypes as C
from pathlib import Path
from types import SimpleNamespace

import apfs_hash_lookup_check as lookup
import apfs_hash_setup_check as setup
import apfs_name_select_check as select
import apfs_resource_data_check as data
from apfs_hash_setup_check import ACTORS, B, Bus, KC, LIVE, Result, U
from apfs_name_select_check import INODE, THREAD, WSP, ctor, load, memory, prepare, save, value
from apfs_vnode_output_check import OUTPUT
from vnode_mount_handoff_check import MP, VP
from vnode_ops_initialize_check import format8_members, section

LOCK = INODE+0xa0
DEPTH = THREAD+0x204
SPANS = [(0x802d334,0x802d3b4),(0xa709248,0xa709254),(0x802dc10,0x802dcbc),
         (0xa709528,0xa70953c),(0xa709578,0xa709590),(0xa7095ac,0xa7095c0),
         (0x802e900,0x802e934),(0x802e72c,0x802e8ac)]


def trace_inputs(k):
    base = B+0x7004000
    fix = format8_members(SimpleNamespace(data=k.raw,read=lambda a,n:k.raw[a-base:a-base+n]))
    got = B+0x7f64f90
    pointer = fix[got]['target']
    assert pointer==B+0xaba4430
    raw,proof = section(k,pointer,4)
    return [dict(address=got,data=pointer.to_bytes(8,'little').hex(),source=fix[got]),
            dict(address=pointer,data=raw.hex(),source=proof)]


def inputs(args,actor,extras):
    c = load(args.parent/f'{actor}-input.json.gz')
    old = load(args.parent/f'{actor}.json.gz')
    assert old['stop']==B+0xa709528 and not old['status']
    if actor=='target':
        frame = old['frame']
        saved = frame['x']
        assert frame['sp']==WSP
        c.update(initial_q=frame['q'],initial_nzcv=frame['nzcv']<<28)
    else:
        # Recover the APFS caller's callee-saved values across the hash helper.
        saved = load(args.publish/'C-input.json.gz')['registers']
        saved[19] = old['result']['value']
        saved[22] = c['registers'][22]
        saved[24] = c['registers'][27]
        saved[26] = data.read_access(old,0xa7094dc)
    assert saved[19]==ctor.NODE and saved[21:27]==[0,0,0,data.RECORD,INODE,OUTPUT]
    cells = memory(old['blocks'])
    assert value(cells,LOCK,16)==0 and value(cells,OUTPUT)==VP
    assert value(cells,DEPTH,4)==1 and value(cells,MP+0x968,2)==1
    for block in extras:
        assert all(block['address']+j not in cells for j in range(len(block['data'])//2))
    x = [0]*31
    x[:3] = [LOCK,ctor.GROUP,ctor.ATTR]
    x[30] = ctor.END
    c.update(blocks=old['blocks']+extras,entry=B+0x802d334,registers=x,sp=WSP,
             fsnode_profile=7,return_sentinel=ctor.END,
             lock_join='standalone initialization and acquisition on the post-output thread')
    return c,saved


def reference(lib,c):
    def component(bus):
        r = Result()
        lib.apfs_source_inode_reference(C.byref(bus),c['entry'],(U*31)(*c['registers']),
                                        c['sp'],7,C.byref(r))
        return r
    return prepare.reference(lib,c,component=component)


def run(args):
    out = args.output
    out.mkdir(parents=True,exist_ok=True)
    k = KC(args.kernel)
    words = select.source(k,out,SPANS)
    lib = lookup.build(out)
    lib.apfs_source_inode_reference.argtypes = [
        C.POINTER(Bus),U,C.POINTER(U),U,C.c_uint,C.POINTER(Result)]
    group = next(c for c in load(args.constructor/'inputs.json.gz')
                 if c['name']=='postallocator-explicit-caller-groups-ordinary')
    extras = [b for b in group['blocks'] if b['address'] in (ctor.GROUP,ctor.ATTR)]
    extras.extend(trace_inputs(k))
    cases,saved = {},{}
    for a in ACTORS:
        cases[a],saved[a] = inputs(args,a,extras)
    result,initial = data.stage(out,'init',cases,words,setup.build(out),ctor.END,
                                component=ctor.reference)
    assert value(initial,LOCK+8)==0x420000
    for a,c in cases.items():
        c.update(entry=B+0xa709248,registers=saved[a],blocks=result[a]['blocks'],
                 return_sentinel=B+0xa709254)
    result,held = data.stage(out,'acquire',cases,words,lib,B+0xa709254,component=reference)
    owner = value(held,THREAD+0x4a0,4)
    assert value(held,WSP+0x70)==LOCK and value(held,LOCK+12,4)==owner and owner
    assert value(held,DEPTH,4)==value(initial,DEPTH,4)+1
    for a,c in cases.items():
        c.update(entry=B+0xa709528,blocks=result[a]['blocks'],return_sentinel=B+0xa70980c)
    _,final = data.stage(out,'release',cases,words,lib,B+0xa70980c,component=reference)
    assert value(final,INODE+0x144,4)==(value(initial,INODE+0x144,4)+1)&0xffffffff
    assert value(final,LOCK,16)==value(initial,LOCK,16)
    assert value(final,MP+0x960,16)==value(initial,MP+0x960,16)
    depths = [value(m,DEPTH,4) for m in (initial,held,final)]
    assert depths==[1,2,1]
    save(out/'checks.json',dict(depths=depths,source_owner=hex(owner),source_lock=hex(LOCK),
        mount_shared=1,source_count=value(final,INODE+0x144,4),stop=hex(B+0xa70980c),
        acquired_on_output_snapshot=True))


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel',type=Path,default=select.KERNEL)
    parser.add_argument('--parent',type=Path,default=LIVE/'apfs-vnode-output/output')
    parser.add_argument('--publish',type=Path,default=LIVE/'apfs-xfield-append/publish')
    parser.add_argument('--constructor',type=Path,default=LIVE.parent/'apfs-fsnode-initialize')
    parser.add_argument('--output',type=Path,default=LIVE/'apfs-source-release')
    run(parser.parse_args())
