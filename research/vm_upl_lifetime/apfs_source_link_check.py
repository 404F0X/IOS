"""Ordinary-file inode backlink producer, retaining each stock replay Bus."""
import argparse
import ctypes as C
from pathlib import Path
import subprocess

import apfs_name_select_check as select
import apfs_outer_lookup_check as outer
from apfs_hash_setup_check import ACTORS, B, Bus, HERE, KC, LIVE, U
from apfs_name_select_check import INODE, SOURCE, THREAD, ctor, load, memory, prepare, save, value
from apfs_vnode_prepare_check import Result
from apfs_query_stream_check import INNER

ENTRY, END = B+0xa742d10, B+0xa742d58
SLOT = INNER+0x58
SPANS = [(0xa742d10,0xa742d58),(0x81d1cc0,0x81d1ccc)]
# Context shows the same X21 inode's mode-to-vtype mapping, vnode creation,
# and entry into the ordinary-file continuation. These words are evidence,
# rather than fabricated successful calls in the executable test window.
CONTEXT = [(0xa7429bc,0xa742ab4),(0xa742c30,0xa742d58)]


def build(out):
    libpath = out/'source-link.so'
    subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror',
                    '-shared','-fPIC',str(HERE/'apfs_source_link.c'),'-o',str(libpath)],check=True)
    lib = C.CDLL(str(libpath.resolve()))
    lib.apfs_source_link_reference.argtypes = [C.POINTER(Bus),C.POINTER(U),U,C.c_uint,C.POINTER(Result)]
    return lib


def reference(lib,c):
    def component(bus):
        result = Result()
        status = lib.apfs_source_link_reference(C.byref(bus),(U*31)(*c['registers']),c['sp'],7,C.byref(result))
        assert status==result.status
        return result
    return prepare.reference(lib,c,component=component)


def inputs(parent,actor):
    c = load(parent/f'{actor}-input.json.gz')
    old = load(parent/f'{actor}.json.gz')
    c['blocks'] = old['blocks']
    m = memory(c['blocks'])
    assert value(m,SOURCE+0xe0)==INODE and value(m,INODE+0x20)==0
    assert value(m,INODE+0x88,2)&0xf000==0x8000
    assert value(m,INODE+0x70,4)<2 and value(m,SLOT)==SOURCE
    assert value(m,INODE+0xac,4)==value(m,THREAD+0x4a0,4)!=0
    x = [0]*31
    x[21],x[24],x[30] = INODE,SLOT,ctor.END
    c.update(entry=ENTRY,sp=INNER,registers=x,
             source_link_abi=dict(inode=INODE,vnode_slot=SLOT,entry=ENTRY),
             provenance='Ordinary A742D10 continuation with caller-published v_data and held inode lock.',
             source_link_parent=str(parent))
    return c


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel',type=Path,default=select.KERNEL)
    parser.add_argument('--parent',type=Path,default=LIVE/'apfs-stock-replay/register/finish')
    parser.add_argument('--output',type=Path,default=LIVE/'apfs-source-link')
    args = parser.parse_args()
    args.output.mkdir(parents=True,exist_ok=True)
    k = KC(args.kernel)
    words = select.source(k,args.output,SPANS+CONTEXT)
    lib = build(args.output)
    cases = {a:inputs(args.parent,a) for a in ACTORS}
    before = {a:memory(c['blocks']) for a,c in cases.items()}
    pair,m = outer.stage(args.output,'link',cases,words,lib,reference,END,private_end=0,
                         retired_stack=(ctor.STACK,ctor.STACK+0x4000))
    changed = {}
    for actor,row in pair.items():
        cells = memory(row['blocks'])
        assert value(cells,INODE+0x20)==SOURCE and value(cells,SOURCE+0xe0)==INODE
        assert value(cells,SOURCE+0x72,2)==25
        delta = [a for a in cells if cells[a]!=before[actor][a]]
        allowed = set(range(INODE+0x20,INODE+0x28))|set(range(SOURCE+0x72,SOURCE+0x74))
        assert set(delta)<=allowed
        changed[actor] = [hex(a) for a in delta]
    save(args.output/'checks.json',dict(status='PASS_ORDINARY_SOURCE_INODE_BACKLINK',
         entry=hex(ENTRY),stop=hex(END),store=hex(B+0xa742d54),
         inode=hex(INODE),vnode=hex(SOURCE),v_data=hex(value(m,SOURCE+0xe0)),
         ordered_accesses=len(pair['C']['accesses']),changed_bytes=changed,
         preconditions=['successful vnode initialization already published v_data',
                        'inode lock held by caller','ordinary inode mode','link count below 2'],
         parent=str(args.parent)))
    print('PASS_ORDINARY_SOURCE_INODE_BACKLINK',hex(B+0xa742d54),len(pair['C']['accesses']))


if __name__=='__main__':
    main()
