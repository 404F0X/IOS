"""Follow the actual outer source selection and ResourceFork cache miss."""
import argparse
import copy
import ctypes as C
from pathlib import Path

import apfs_hash_lookup_check as lookup
import apfs_name_select_check as select
import apfs_resource_data_check as data
import apfs_vnode_return_check as returns
from apfs_hash_setup_check import ACTORS, B, Bus, GLOBAL, KC, LIVE, Result, U
from apfs_name_select_check import (
    THREAD, SOURCE, INODE, ctor, compressed, load, memory, prepare, prior, put, save, value,
)
from vnode_mount_handoff_check import MP
from vnode_ops_initialize_check import section

SP = ctor.SP
NAME, VOLUME = prepare.NAME, prepare.VOLUME
SELECT, QUERY, REJECT = B+0xa708cd4, B+0xa708d90, B+0xa709020
EMPTY, READY = B+0xa708df4, B+0xa708db0
SPANS = [(0xa708cd4,0xa708db0),(0xa708f3c,0xa708f4c),(0xa709020,0xa709044),
         (0x81d0fb0,0x81d0fd8),(0x81cff4c,0x81cff58),(0x81d10b0,0x81d10bc),
         (0xa738670,0xa738798),(0x815b5a0,0x815b5ac),(0xa79bb58,0xa79bbe4),
         (0x7fc6950,0x7fc6adc),(0xa79b7b8,0xa79b850),(0xa79b8e0,0xa79b8f4),
         (0xa79b9a0,0xa79b9c8),(0xa79b9e4,0xa79ba28),(0xa79bad0,0xa79baf0),
         (0x802dcbc,0x802dd54),(0x802e72c,0x802e8e0)]


def inputs(k,args,a):
    c = load(args.outer/f'{a}-input.json.gz')
    old = load(args.outer/f'{a}.json.gz')
    assert old['stop']==SELECT and not old['status']
    if a=='target':
        frame = old['frame']
        x = frame['x']
        c.update(initial_q=frame['q'],initial_nzcv=frame['nzcv']<<28)
    else:
        x = c['registers']
        x[19:22] = [old['result']['value'],x[5],x[3]]
        x[23:25] = [x[1],x[0]]
        x[29] = SP+0x90
    assert x[0]==x[24]==SOURCE and x[23]==NAME
    c.update(entry=SELECT,registers=x,blocks=old['blocks'],sp=SP,architecture={'tpidr_el1':THREAD})
    source,_ = data.source_case(args.source,a)
    prefix = load(args.prefix/f'{a}-writeback-input.json.gz')
    for blocks,addresses in [(source['blocks'],(INODE,SOURCE,NAME,VOLUME)),(prefix['blocks'],(THREAD,))]:
        c['blocks'].extend(b for b in blocks if b['address'] in addresses)
    mount = value(memory(prefix['blocks']),SOURCE+0xd8)
    assert mount==MP
    put(c,SOURCE+0xd8,mount)
    ctor.add(c,MP+0x8f8,8)
    put(c,MP+0x8f8,VOLUME)
    c.update(mount_private='explicit mount-to-volume pointer',id_input=source['registers'][19])
    for addr,n in [(B+0x799ba38,48),(B+0x7fc6940,16)]:
        raw,proof = section(k,addr,n)
        c['blocks'].append(dict(address=addr,data=raw.hex(),source=proof))
    return c


def query_reference(lib,c):
    def component(bus):
        r = Result()
        lib.apfs_outer_lookup_reference(C.byref(bus),(U*31)(*c['registers']),SP,7,C.byref(r))
        return r
    return prepare.reference(lib,c,component=component)


def stage(out,name,cases,words,lib,reference,end,*,missing=None,private_end=SP,stack_pcs=(),
          retired_stack=None,original=prior.raw,pending=False):
    folder = out/name
    folder.mkdir(parents=True,exist_ok=True)
    for a,c in cases.items():
        c.update(name=name,return_sentinel=ctor.END if missing or pending else end)
        compressed(folder/f'{a}-input.json.gz',c)
    t = original(cases['target'],*words)
    compressed(folder/'target.json.gz',t)
    g = reference(lib,cases['C'])
    compressed(folder/'C.json.gz',g)
    print(name,t['instructions'],hex(t['stop']),hex(g['stop']),t['strict'],g['strict'])
    dead = set()
    if retired_stack:
        # Old lookup helpers spilled into the future inner workspace.
        # Only differing input bytes untouched by BOTH actors can be dead.
        left,right = (memory(cases[a]['blocks']) for a in ACTORS)
        dead = {p for p in range(*retired_stack) if left[p]!=right[p]}
        for row in (t,g):
            for _,_,addr,width,_ in row['accesses']:
                dead.difference_update(range(addr,addr+width))
    compare = select.compare if pending else select.compare_memory
    cells,count = compare(t,g,(ctor.STACK,private_end),stack_pcs=stack_pcs,dead_bytes=dead)
    assert t['stop']==g['stop']==end
    if pending:
        assert t['strict']==[[4,end,end,0]]
    else:
        assert t['strict']==([[1,end,*missing]] if missing else [])
    save(folder/'checks.json',dict(words=t['instructions'],accesses=count,stop=hex(end),
                                   strict=t['strict'],retired_untouched=sorted(dead)))
    return {'target':t,'C':g},cells


def advance(c,a,old):
    c.update(blocks=old['blocks'],entry=old['stop'])
    if a=='target':
        f = old['frame']
        assert f['sp']==SP
        c.update(registers=f['x'],initial_q=f['q'],initial_nzcv=f['nzcv']<<28)
    else:
        x = c['registers']
        x[26] = old['result']['value']
        if old['stop']==QUERY:
            x[22] = old['result']['source_inode']
            x[25] = data.read_access(old,0x81cff50)
            x[28] = SP+0x27


def run(args):
    out = args.output
    out.mkdir(parents=True,exist_ok=True)
    k = KC(args.kernel)
    words = select.source(k,out,SPANS)
    lib = select.build(out)
    lib.apfs_vnode_return_reference.argtypes = [
        C.POINTER(Bus),U,C.POINTER(U),C.POINTER(U),C.c_uint,C.POINTER(prepare.Result)]
    cache = lookup.build(out)
    cache.apfs_outer_lookup_reference.argtypes = [
        C.POINTER(Bus),C.POINTER(U),U,C.c_uint,C.POINTER(Result)]
    source = {a:inputs(k,args,a) for a in ACTORS}
    cases = copy.deepcopy(source)
    rejected,_ = stage(out,'original-flags',cases,words,lib,prepare.reference,REJECT)
    for a,c in cases.items():
        advance(c,a,rejected[a])
        assert c['registers'][26]==0x5d
    result,cells = stage(out,'original-return',cases,words,lib,returns.reference,ctor.END)
    assert all(r['frame']['x'][0]==0x5d and r['frame']['sp']==SP+0xa0 for r in result.values())
    assert value(cells,returns.output.OUTPUT)==0
    for c in source.values():
        initial = memory(c['blocks'])
        put(c,INODE+0x69,value(initial,INODE+0x69,1)&0x7f,1)
        put(c,INODE+8,c['id_input'])
        put(c,VOLUME+0x3a8,value(initial,INODE+0x28,4),4)
        c['source_abi'] = 'ordinary inode; caller object ID and matching volume ID'
    selected,cells = stage(out,'ordinary',source,words,lib,prepare.reference,QUERY)
    assert value(cells,SP+0x18)==value(cells,SP+0x30)==INODE
    for a,c in source.items():
        advance(c,a,selected[a])
        x = c['registers']
        assert [x[22],x[25],x[26],x[28]]==[INODE,VOLUME,c['id_input'],SP+0x27]
    sample,_ = stage(out,'sample',source,words,cache,query_reference,EMPTY)
    assert B+0xa79b7fc not in sample['target']['trace']
    for a,c in source.items():
        cells = memory(c['blocks'])
        name = bytes(cells[B+0x799ba38+j] for j in range(23))
        assert name==b'com.apple.ResourceFork\0'
        put(c,NAME,int.from_bytes(name,'little'),len(name))
        lookup.attach_buckets(c,args.setup,a)
    before = memory(source['C']['blocks'])
    result,cells = stage(out,'resource',source,words,cache,query_reference,EMPTY)
    table = value(cells,GLOBAL+0xd48)
    bucket, = [(addr-table)//8 for op,pc,addr,n,d in result['C']['accesses'] if pc==B+0xa79ba20]
    assert bucket==13 and value(cells,table+8*bucket)==0
    lock = data.read_access(result['C'],0xa79b824)
    assert value(cells,lock,16)==value(before,lock,16)
    assert value(cells,THREAD+0x204,4)==value(before,THREAD+0x204,4)==0
    save(out/'checks.json',dict(original_errno=0x5d,source_id=hex(source['C']['id_input']),
        sample_skips_table=True,resource_bucket=bucket,lock=hex(lock),depth=0,stop=hex(EMPTY)))


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel',type=Path,default=select.KERNEL)
    parser.add_argument('--outer',type=Path,default=LIVE/'apfs-vnode-return/outer-save')
    parser.add_argument('--source',type=Path,default=LIVE.parent/'apfs-vnode-prepare')
    parser.add_argument('--prefix',type=Path,default=LIVE/'vnode-mount-handoff/prefix')
    parser.add_argument('--setup',type=Path,default=LIVE/'apfs-hash-setup')
    parser.add_argument('--output',type=Path,default=LIVE/'apfs-outer-lookup')
    run(parser.parse_args())
