"""APFS attribute key, query-return ABI and the named VREG's resource data."""
import argparse
from pathlib import Path
import struct

import apfs_name_select_check as select
from apfs_name_select_check import (
    B, KC, WSP, FP, ctor, prepare, prior, compressed, load, save, memory, value, put,
)
from vnode_mount_handoff_check import ACTORS, MOUNT_STACK, VP
from vnode_ops_initialize_check import section
from vnode_ubc_initialize_check import LIVE, UBC

SOURCE_CASE = 'post-scratch-real-source-lock-and-metadata-allocation'
KEY, RECORD = B+0x17c10000, B+0x17c20000
ACCOUNT = B+0xae14de0
QUERY_SP = WSP-0x70
KEY_SPANS = [
    (0xa79e6dc,0xa79e73c), (0x8125fcc,0x8126044), (0x7fc68c0,0x7fc6924),
    (0x7fc0a50,0x7fc0b2c), (0xa79e7b8,0xa79e80c), (0xa79e96c,0xa79e98c),
    (0xa79e9cc,0xa79ea00), (0xa79eac8,0xa79eaf8),
]
DECIDE = [(0xa79e76c,0xa79e778), (0xa79e794,0xa79e7b8), (0xa7092b4,0xa7092d8),
          (0xa70935c,0xa70938c)]
DATA = [
    (0xa709694,0xa7096b0), (0xa709700,0xa709754), (0xa709864,0xa7098f4),
    (0x84af69c,0x84af6c0), (0x84af298,0x84af32c), (0x84af3b4,0x84af3c8),
    (0x81ad4d0,0x81ad4ec), (0x81ad548,0x81ad558), (0xa79be30,0xa79be7c),
]
STREAM = struct.pack('<6Q',0x13579,0x10003,0x14000,0,0x10003,0)
SAMPLES = {'embedded':(2,b'inline fork'), 'empty':(2,b''), 'stream':(1,STREAM)}


def read_access(old, pc):
    data, = [row[4] for row in old['accesses'] if row[0]=='r' and row[1]==B+pc]
    return int.from_bytes(bytes.fromhex(data),'little')


def source_case(parent, actor):
    c = next(row for row in load(parent/'inputs.json.gz') if row['name']==SOURCE_CASE)
    root = parent/'C' if actor=='C' else parent
    old = load(root/f'{SOURCE_CASE}-{actor}.json.gz')
    return c,old


def key_input(k, parent, actor):
    c,old = source_case(parent,actor)
    c.update(blocks=old['blocks'],entry=B+0xa79e6dc,sp=QUERY_SP,return_sentinel=ctor.END)
    if actor=='target':
        f = old['frame']
        assert f['sp']==QUERY_SP and f['x'][30]==c['entry']
        x = list(f['x'])
        c.update(initial_q=f['q'],initial_nzcv=f['nzcv']<<28)
        size = x[24]
    else:
        size = old['result']['pending']['arguments'][1]
        x = [0]*31
        x[19],x[23],x[24] = FP-0x68,size-0x19,size
        x[25],x[26],x[28] = c['registers'][19],read_access(old,0xa7092ac),size-0x18
        x[30] = c['entry']
    x[0] = KEY
    c.update(registers=x,raw_key_storage=size,native_key_allocator=False)
    ctor.add(c,KEY,size)
    data,proof = section(k,B+0xa79eb44,4)
    c['blocks'].append(dict(address=B+0xa79eb44,data=data.hex(),source=proof))
    return c


def decision_input(parent, actor, result, flags, payload):
    c,old = source_case(parent,actor)
    # Original frame contains the saved X19..X30 of the outer caller.
    # The C side retains their high-level equivalents across the helper.
    if actor=='target':
        f = result['strict_before_frame']
        x = list(f['x'])
        x[20] = 0
        c.update(initial_q=f['q'],initial_nzcv=f['nzcv']<<28)
    else:
        x = c['registers']
        x[24] = read_access(old,0xa709294)
        x[25] = read_access(old,0xa709190)
        x[28] = read_access(old,0xa709128)
    c.update(blocks=list(result['blocks']),registers=x,entry=B+0xa79e76c,sp=QUERY_SP,
             return_sentinel=B+0xa70938c,native_lookup=False,
             query_input='successful query and returned attribute record, at the post-key-free ABI')
    # Preserve the two actors' own generated key fields and variable-length name.
    cells = memory(c['blocks'])
    size = 0x18+value(cells,KEY+0x14,2)
    record = bytearray(cells[KEY+j] for j in range(size))
    struct.pack_into('<I',record,0x10,flags)
    struct.pack_into('<H',record,0x16,len(payload))
    c['blocks'].append(dict(address=RECORD,data=(record+payload).hex()))
    put(c,QUERY_SP+8,RECORD)
    return c


def data_input(parent, link, actor, decision):
    c = load(link/f'{actor}-input.json.gz')
    linked = load(link/f'{actor}.json.gz')
    outer,early = source_case(parent,actor)
    if actor=='target':
        f = linked['frame']
        x = list(f['x'])
        restored = decision['frame']['x']
        c.update(initial_q=f['q'],initial_nzcv=f['nzcv']<<28)
    else:
        x = list(c['registers'])
        x[26] = linked['result']['value']
        restored = outer['registers']
        restored[25] = read_access(early,0xa709190)
        restored[27] = decision['result']['value']
        restored[28] = read_access(early,0xa709128)
    for j in (19,20,21,25,27,28,29):
        x[j] = restored[j]
    assert x[26]==VP and x[27]==RECORD and x[28]==ctor.NODE
    c.update(entry=B+0xa709694,sp=WSP,registers=x,blocks=linked['blocks'],return_sentinel=ctor.END,
             native_lookup=False, empty_listener_list=True,
             source='same-side attribute decision plus ordinary linked VREG; disjoint fields only')
    # The APFS name-selection ABI supplied its own inode xfields. Restore
    # only fields live across that ABI; preserve the new link and held lock.
    staged = memory(decision['blocks'])
    live = memory(c['blocks'])
    for offset,width in [(0x3c,4),(0x40,8),(0x4c,4),(0x80,8)]:
        addr = WSP+offset
        assert all(live[addr+i]==0xcc for i in range(width))
        put(c,addr,value(staged,addr,width),width)
    assert value(live,VP+0x90)==0xcccccccccccccccc
    put(c,VP+0x90,0)
    for offset,width in [(0x08,8),(0x18,8),(0x28,4),(0x40,8),(0x98,8),
                         (0xe0,8),(0xf8,8),(0x148,24)]:
        addr = ctor.NODE+offset
        assert all(addr+i not in live for i in range(width))
        c['blocks'].append(dict(address=addr,data=bytes(staged[addr+i] for i in range(width)).hex()))
    for block in decision['blocks']:
        if block['address'] in (RECORD,prepare.NAME):
            c['blocks'].append(block)
    assert value(staged,WSP+0x80)==prepare.NAME
    return c


def stage(out, name, cases, words, lib, stop, strict=None, component=None):
    folder = out/name
    folder.mkdir(parents=True,exist_ok=True)
    for a,c in cases.items():
        c['name'] = name
        compressed(folder/f'{a}-input.json.gz',c)
    t = prior.raw(cases['target'],*words)
    compressed(folder/'target.json.gz',t)
    g = (component or prepare.reference)(lib,cases['C'])
    compressed(folder/'C.json.gz',g)
    print(name,t['instructions'],hex(t['stop']),hex(g['stop']),t['strict'],g['strict'],flush=True)
    compare = select.compare if stop==B+0xa816844 else select.compare_memory
    if name in ('key','decision'):
        # Compare the query helper's locals, excluding only private spills
        # and the constructor's retired LR above the outer APFS workspace.
        assert not any(ctor.SP-8 <= a < ctor.SP for _,_,a,_,_ in t['accesses']+g['accesses'])
        cells,count = select.compare_memory(t,g,(MOUNT_STACK,WSP),
                                           retired_lr=ctor.SP-8,
                                           stack_pcs={B+pc for pc in (0xa79e6e8,0xa79e76c)})
        right = memory(g['blocks'])
        assert all(cells[p]==right[p] for p in range(QUERY_SP,QUERY_SP+16))
    else:
        cells,count = compare(t,g,(MOUNT_STACK,WSP))
    assert t['stop']==g['stop']==stop
    if strict:
        assert t['strict']==[[1,stop,*strict]]
    elif stop!=B+0xa816844:
        assert not t['status']
    save(folder/'checks.json',dict(words=t['instructions'],accesses=count,stop=hex(stop),strict=t['strict']))
    return {'target':t,'C':g},cells


def run(args):
    out = args.output
    out.mkdir(parents=True,exist_ok=True)
    k = KC(args.kernel)
    lib = select.build(out)
    words = select.source(k,out,KEY_SPANS+DECIDE+DATA)
    cases = {a:key_input(k,args.parent,a) for a in ACTORS}
    key,cells = stage(out,'key',cases,words,lib,B+0xa79e804,(B+0xae14d28,8))
    assert value(cells,KEY,2)==4 and value(cells,KEY+8)==0x12345
    assert value(cells,KEY+0x14,2)==7 and bytes(cells[KEY+0x18+i] for i in range(7))==b'sample\0'
    assert value(cells,QUERY_SP)==FP-0x68
    assert value(cells,ACCOUNT)==value(memory(cases['C']['blocks']),ACCOUNT)+31
    for name,(flags,payload) in SAMPLES.items():
        folder = out/name
        cases = {a:decision_input(args.parent,a,key[a],flags,payload) for a in ACTORS}
        decision,cells = stage(folder,'decision',cases,words,lib,B+0xa70938c)
        assert decision['target']['frame']['x'][27]==decision['C']['result']['value']==RECORD
        assert bool(value(cells,ctor.NODE+0x9c,1)&0x20)==(flags==2)
        cases = {a:data_input(args.parent,args.link,a,decision[a]) for a in ACTORS}
        if flags==2:
            results,cells = stage(folder,'data',cases,words,lib,B+0xa79be74,(B+0xae14d44,4))
            assert value(cells,UBC+0x20)==len(payload)
            assert any(r[1]==B+0x81ad4e4 for r in results['target']['accesses'])==bool(payload)
        else:
            results,cells = stage(folder,'data',cases,words,lib,B+0xa816844)
            assert bytes(cells[WSP+0xc0+j] for j in range(48))==STREAM
            assert results['C']['result']['pending']['arguments'][:5]==[ctor.NODE+0x148,8,32,WSP+0xc8,40]


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel',type=Path,default=select.KERNEL)
    parser.add_argument('--parent',type=Path,default=LIVE.parent/'apfs-vnode-prepare')
    parser.add_argument('--link',type=Path,default=LIVE/'apfs-vnode-link')
    parser.add_argument('--output',type=Path,default=LIVE/'apfs-resource-data')
    run(parser.parse_args())
