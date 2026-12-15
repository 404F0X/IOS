"""Ordinary-file inode backlink producer, retaining each stock replay Bus."""
import argparse
import ctypes as C
from pathlib import Path
import subprocess

import apfs_name_select_check as select
import apfs_outer_lookup_check as outer
from apfs_hash_setup_check import ACTORS, B, Bus, HERE, KC, LIVE, U
from apfs_name_select_check import INODE, SOURCE, THREAD, ctor, load, memory, prepare, put, save, value
from apfs_vnode_prepare_check import Result
from apfs_query_stream_check import INNER

ENTRY, END = B+0xa742d10, B+0xa742d58
SLOT = INNER+0x58
SPANS = [(0xa742d10,0xa742d58),(0x81d1cc0,0x81d1ccc)]
FINISH_SPANS = [(0xa742c64,0xa742c80),(0xa742d04,0xa742d10)]+SPANS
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
    lib.apfs_source_finish_reference.argtypes = [
        C.POINTER(Bus),U,C.POINTER(U),U,C.c_uint,C.POINTER(Result)]
    return lib


def reference(lib,c):
    def component(bus):
        result = Result()
        status = lib.apfs_source_link_reference(C.byref(bus),(U*31)(*c['registers']),c['sp'],7,C.byref(result))
        assert status==result.status
        return result
    return prepare.reference(lib,c,component=component)


def finish_reference(lib,c):
    def component(bus):
        result = Result()
        status = lib.apfs_source_finish_reference(C.byref(bus),c['entry'],
                    (U*31)(*c['registers']),c['sp'],7,C.byref(result))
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


def finish_inputs(parent,actor,entry,restore,errno=0):
    c = inputs(parent,actor)
    x = c['registers']
    x[0],x[19],x[29] = errno,INNER+0xa0,INNER+0x180
    x[23],x[27],x[28] = 7,SOURCE+0x80 if restore else 0,0x12345678
    put(c,x[29]+0x10,SOURCE)
    put(c,x[29]-0xe4,0xcccccccc,4)
    put(c,x[19]+0x28,SOURCE+0x90)
    put(c,x[19]+0x30,9,4)
    put(c,x[19]+0x34,0x87654321,4)
    if entry==B+0xa742c64:
        put(c,SLOT,0)
    c.update(entry=entry,finish_abi=dict(entry=entry,errno=errno,restored_name=restore),
             provenance='APFS vnode-create return ABI with caller-owned frame and successful v_data explicit.')
    return c


def finish_case(args,words,lib,entry,label,restore):
    name = label+('-restore' if restore else '-plain')
    cases = {a:finish_inputs(args.parent,a,entry,restore) for a in ACTORS}
    pair,m = outer.stage(args.output,name,cases,words,lib,finish_reference,END,private_end=0,
                         retired_stack=(ctor.STACK,ctor.STACK+0x4000))
    for actor,row in pair.items():
        cells = memory(row['blocks'])
        x = cases[actor]['registers']
        assert value(cells,x[29]-0xe4,4)==0
        assert value(cells,SLOT)==value(cells,INODE+0x20)==SOURCE
        assert value(cells,SOURCE+0xe0)==INODE and value(cells,SOURCE+0x72,2)==25
        assert value(cells,x[19]+0x28)==(x[27] if restore else SOURCE+0x90)
        assert value(cells,x[19]+0x30,4)==(7 if restore else 9)
        assert value(cells,x[19]+0x34,4)==(0x12345678 if restore else 0x87654321)
    return dict(name=name,entry=hex(entry),accesses=len(pair['C']['accesses']))


def finish_error(args,words,lib,entry,label):
    folder = args.output/(label+'-error')
    folder.mkdir(exist_ok=True)
    cases = {a:finish_inputs(args.parent,a,entry,True,errno=5) for a in ACTORS}
    rows = {}
    for a,c in cases.items():
        c.update(return_sentinel=ctor.END)
        select.compressed(folder/f'{a}-input.json.gz',c)
        rows[a] = (select.prior.raw(c,*words) if a=='target' else finish_reference(lib,c))
        select.compressed(folder/f'{a}.json.gz',rows[a])
    # A742C80 is an interior error branch, so compare the boundary and
    # visible memory without treating it as a helper call.
    left,right = (memory(cases[a]['blocks']) for a in ACTORS)
    dead = {p for p in range(ctor.STACK,ctor.STACK+0x4000) if left[p]!=right[p]}
    for row in rows.values():
        for _,_,address,width,_ in row['accesses']:
            dead.difference_update(range(address,address+width))
    m,count = select.compare_memory(rows['target'],rows['C'],dead_bytes=dead)
    expected = [[4,B+0xa742c80,B+0xa742c80,0]]
    assert rows['target']['stop']==rows['C']['stop']==B+0xa742c80
    assert rows['target']['strict']==expected
    assert value(m,INODE+0x20)==0 and value(m,INNER+0x180-0xe4,4)==5
    save(folder/'checks.json',dict(words=rows['target']['instructions'],accesses=count,
                                  stop=hex(B+0xa742c80),strict=expected,retired_untouched=sorted(dead)))
    print(label+'-error',rows['target']['instructions'],hex(B+0xa742c80))


def finish(args,k,lib):
    words = select.source(k,args.output,FINISH_SPANS)
    checks = []
    for entry,label in [(B+0xa742c64,'initialize'),(B+0xa742d04,'create')]:
        for restore in (False,True):
            checks.append(finish_case(args,words,lib,entry,label,restore))
        finish_error(args,words,lib,entry,label)
    save(args.output/'checks.json',dict(status='PASS_SOURCE_VNODE_RETURN_CONTINUATIONS',
         cases=checks,error_stop=hex(B+0xa742c80),parent=str(args.parent),
         explicit_successful_v_data=True,explicit_caller_frame=True))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel',type=Path,default=select.KERNEL)
    parser.add_argument('--parent',type=Path,default=LIVE/'apfs-stock-replay/register/finish')
    parser.add_argument('--output',type=Path)
    parser.add_argument('--finish',action='store_true')
    args = parser.parse_args()
    if args.output is None:
        args.output = LIVE/('apfs-source-finish' if args.finish else 'apfs-source-link')
    args.output.mkdir(parents=True,exist_ok=True)
    k = KC(args.kernel)
    if args.finish:
        finish(args,k,build(args.output))
        return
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
