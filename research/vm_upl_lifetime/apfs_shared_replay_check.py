"""Run ordinary and named APFS lookups against a single mount and inode bucket."""
import argparse
import ctypes as C
from pathlib import Path

import apfs_name_select_check as select
import apfs_outer_lookup_check as outer
import apfs_query_hit_check as hit
import apfs_query_mount_check as mount
import apfs_query_vnode_check as vnode
import apfs_source_create_check as ordinary
import apfs_source_release_check as source
import apfs_stock_replay_check as stock
from apfs_hash_setup_check import ACTORS, B, Bus, GLOBAL, KC, LIVE, Result, U
from apfs_name_select_check import INODE, SOURCE, THREAD, ctor, load, memory, prepare, put, save, value
from apfs_query_check import ROOT, WORK, data
from apfs_query_hit_check import MP, NODE, VP, VOLUME
from apfs_query_publish_check import resume

CALLER = LIVE/'apfs-vnode-return/outer-save'
FIRST = LIVE/'apfs-source-vnode/replace'
RECORD = LIVE/'apfs-query-vnode/name'
EMPTY = LIVE/'apfs-empty-stock/after'
META = B+0x79d3b18


def libraries(out):
    lib = select.build(out)
    lib.apfs_vnode_return_reference.argtypes = [
        C.POINTER(Bus),U,C.POINTER(U),C.POINTER(U),C.c_uint,C.POINTER(prepare.Result)]
    cache = ordinary.lookup_library(out)
    cache.apfs_outer_lookup_reference.argtypes = [
        C.POINTER(Bus),C.POINTER(U),U,C.c_uint,C.POINTER(Result)]
    cache.apfs_source_inode_reference.argtypes = [
        C.POINTER(Bus),U,C.POINTER(U),U,C.c_uint,C.POINTER(Result)]
    return lib,cache


def begin(args,k,*,first=FIRST,expect_absent=False):
    out = args.output/'first'
    out.mkdir(parents=True,exist_ok=True)
    q = argparse.Namespace(output=out,caller=CALLER)
    lib,cache = libraries(out)
    words = select.source(k,out,hit.SPANS+source.SPANS)
    cases = {}
    for a in ACTORS:
        c = load(CALLER/f'{a}-input.json.gz')
        previous = load(first/f'{a}.json.gz')
        origin = load(first/f'{a}-input.json.gz')
        assert previous['stop']==ctor.END and not previous['status']
        c['blocks'].extend(b for b in previous['blocks'] if b['address']!=ctor.STACK)
        template = load(LIVE/'apfs-outer-lookup/resource'/f'{a}-input.json.gz')
        c['blocks'].extend(b for b in template['blocks']
                           if b['address'] in (prepare.NAME,B+0x799ba38,B+0x7fc6940))
        m = memory(c['blocks'])
        assert value(m,ordinary.bucket(m))==INODE and value(m,INODE+0x20)==SOURCE
        charge = 9304
        if origin.get('decoded_inode'):
            charge += 424
            c.update(decoded_inode=True,fsnode_inventory=origin['fsnode_inventory'],
                     inode_origin=origin['inode_origin'])
        assert value(m,SOURCE+0x64,4)==1 and value(m,data.ACCOUNT)==charge
        c.update(architecture={'tpidr_el1':THREAD},shared_source=True,source_link_origin=str(first),
                 volume_origin=str(first),mount_charge=charge)
        cases[a] = c
    outer.stage(out,'entry',cases,words,lib,prepare.reference,outer.SELECT)
    hit.select_source(q,words,lib,'source',expect_absent=expect_absent)
    if expect_absent:
        return
    cases = hit.query_cases(q,'source')
    pair,m = outer.stage(out,'miss',cases,words,cache,outer.query_reference,outer.EMPTY)
    assert data.read_access(pair['C'],0xa79ba20)==INODE
    assert data.read_access(pair['C'],0xa79bac0)==0
    assert value(m,THREAD+0x204,4)==0
    for a,c in cases.items():
        c.update(blocks=pair[a]['blocks'],entry=B+0xa709248,sp=mount.INNER,registers=[0]*31)
        c['registers'][25] = INODE
        c['registers'][29] = mount.FP
    _,m = outer.stage(out,'acquire',cases,words,cache,source.reference,B+0xa709254,
                      private_end=mount.INNER,retired_stack=(mount.INNER,ctor.SP))
    assert value(m,THREAD+0x204,4)==1 and value(m,INODE+0xac,4)==value(m,THREAD+0x4a0,4)


def bind_record(args,a):
    # Resume at the prepared record ABI. The mounted source owns all persistent
    # state. The query contributes its frame, record, scratch and zone inventory.
    acquired = load(args.output/'first/acquire'/f'{a}.json.gz')
    c = load(RECORD/f'{a}-input.json.gz')
    empty = load(EMPTY/f'{a}.json.gz')
    assert empty['stop']==ctor.PRE and not empty['status']
    live,query,fresh = (memory(row['blocks']) for row in (acquired,c,empty))
    assert value(live,mount.INNER+0x70)==value(query,mount.INNER+0x70)==source.LOCK
    assert value(live,INODE+8)==value(query,INODE+8)==value(query,NODE+8)
    assert value(live,INODE+0x28,4)==value(query,INODE+0x28,4)
    assert value(live,VOLUME+0x20b0)==0 and value(query,VOLUME+0x20b0)==ROOT
    assert value(live,THREAD+0x204,4)==value(query,THREAD+0x204,4)==1
    assert value(fresh,ctor.SP+0x38)==value(query,ctor.SP+0x38)==VP
    assert value(live,hit.DROP_POLICY,4)==value(fresh,hit.DROP_POLICY,4)
    retained = {VOLUME,INODE,SOURCE,THREAD,data.ACCOUNT,META,value(live,GLOBAL+0xd48)}
    zone_rows = {value(query,META)+((address>>14)&0xffffffff)*16 for address in (WORK,data.KEY)}
    blocks = [b for b in acquired['blocks'] if b['address']!=ctor.STACK]
    for b in c['blocks']:
        p = b['address']
        if p==VP:
            b, = [row for row in empty['blocks'] if row['address']==VP]
        elif p in retained:
            continue
        elif p in live and p!=ctor.STACK:
            assert all(live[p+i]==byte for i,byte in enumerate(bytes.fromhex(b['data']))),hex(p)
            continue
        elif p in zone_rows:
            # Both zone indices are relative to the single live metadata base.
            b = dict(b,address=p-value(query,META)+value(live,META))
        blocks.append(b)
    c.update(blocks=blocks,shared_source=True,source_link_origin=str(FIRST),volume_origin=str(FIRST),
             mount_charge=value(live,data.ACCOUNT),prepared_record=str(RECORD),
             stock_vnode=dict(origin=str(EMPTY),vid=value(fresh,VP+0x74,4),
                              drop_policy=value(fresh,hit.DROP_POLICY,4)))
    put(c,VOLUME+0x20b0,ROOT)
    put(c,data.ACCOUNT,value(live,data.ACCOUNT)+value(query,data.ACCOUNT))
    assert len(memory(blocks))==sum(len(b['data'])//2 for b in blocks)
    return c


def construct(args,k,*,cases=None):
    root = args.output
    words = select.source(k,root,vnode.NAME+mount.mount.PREFIX)
    lib = select.build(root)
    if cases is None:
        cases = {a:bind_record(args,a) for a in ACTORS}
    _,m = vnode.construct(args,cases,words,lib)
    mount.check_caller(m)
    assert value(m,VP+0x74,4)==cases['C']['stock_vnode']['vid']
    assert value(m,SOURCE+0x64,4)==value(m,VP+0x64,4)==1


def named_hit(args,k):
    out = args.output/'hit'
    out.mkdir(exist_ok=True)
    q = argparse.Namespace(output=out,parent=args.output/'unwind/outer',caller=CALLER)
    words = select.source(k,out,hit.SPANS)
    lib,cache = libraries(out)
    hit.start(q,words,lib)
    hit.select_source(q,words,lib,'source')
    hit.hit(q,words,cache)
    hit.finish(q,words,lib)


def ordinary_hit(args,k):
    root = args.output
    cases = {}
    for a in ACTORS:
        c = resume(root/'hit/return',a,ctor.END,hit.SP+0xa0)
        ordinary.caller(c)
        put(c,ordinary.SLOT,0)
        put(c,ordinary.params.SLOT,0)
        cases[a] = c
    folder = root/'ordinary'
    folder.mkdir(exist_ok=True)
    words = select.source(k,folder,ordinary.LOOKUP_SPANS)
    pair,m = outer.stage(root,'ordinary',cases,words,ordinary.lookup_library(folder),
                         ordinary.lookup_reference,ctor.END,private_end=ordinary.SP,
                         retired_stack=(ordinary.SP,ctor.STACK+0x4000))
    f = pair['target']['frame']
    assert f['sp']==ordinary.SLOT and f['x'][0]==pair['C']['result']['value']==0
    assert f['x'][19:30]==list(range(0x110,0x11b)) and pair['C']['result']['returned']
    assert data.read_access(pair['C'],0xa79ba20)==NODE
    assert data.read_access(pair['C'],0xa79bac0)==INODE
    assert value(m,ordinary.params.SLOT)==SOURCE and value(m,hit.output.OUTPUT)==VP
    assert value(m,ordinary.bucket(m))==NODE and value(m,NODE+0x10)==INODE
    assert value(m,MP+0x40)==VP and value(m,VP+0x20)==SOURCE and value(m,MP+0x10,4)==2
    assert value(m,THREAD+0x204,4)==value(m,THREAD+0x1a8,4)==0
    assert value(m,data.ACCOUNT)==cases['C']['mount_charge']+536
    first = memory(load(root/'unwind/outer/C.json.gz')['blocks'])
    second = memory(cases['C']['blocks'])
    report = {}
    for label,vp,node,vid,size,counts in [
        ('ordinary',SOURCE,INODE,999999958,0,[1,1,2]),
        ('resource',VP,NODE,1041,65539,[1,2,2]),
    ]:
        assert value(m,vp+0xe0)==node and value(m,node+0x20)==vp
        assert value(m,vp+0xd8)==MP and value(m,vp+0x74,4)==vid
        assert value(m,vp+0x5b,1)==value(m,vp+0xb4,4)==1
        assert value(m,node+0xac,4)==value(m,value(m,node+0x30))==0
        assert [value(row,vp+0x64,4) for row in (first,second,m)]==counts
        ubc = value(m,vp+0x78)
        assert value(m,ubc+0x10)==vp and value(m,ubc+0x20)==size
        report[label] = dict(vnode=hex(vp),vid=vid,iocount=counts,ubc=hex(ubc),size=size,
                             name=hex(value(m,vp+0xb8)),gate=hex(value(m,node+0x30)))
    for field in ('ubc','name','gate'):
        assert report['ordinary'][field]!=report['resource'][field]
    save(root/'checks.json',dict(report,bucket=13,mount_count=2,apfs_bytes=value(m,data.ACCOUNT),
         query_input=cases['C']['prepared_record'],source=cases['C']['source_link_origin'],
         empty=cases['C']['stock_vnode']['origin'],native_allocations=False))


def finish(args,k,*,inner=LIVE/'apfs-outer-name/inner-call',caller=None):
    root = args.output
    stock.replay(args,'mount','vnode')
    stock.replay(args,'cache','mount/queue')
    stock.replay(args,'stream','cache','--mount',str(root/'mount/queue'),'--vnode',str(root))
    stock.replay(args,'register','stream/size')
    if caller is not None:
        stock.replay(args,'unwind','register/release','--inner',str(inner),'--outer',str(caller))
        return
    stock.replay(args,'unwind','register/release','--inner',str(inner))
    named_hit(args,k)
    ordinary_hit(args,k)


def run(args):
    k = KC(args.kernel)
    begin(args,k)
    construct(args,k)
    finish(args,k)


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel',type=Path,default=select.KERNEL)
    parser.add_argument('--source-map',type=Path,default=vnode.fmt.SOURCE_MAP)
    parser.add_argument('--ops',type=Path,default=Path('../../vfs-vnode-ops-initialize'))
    parser.add_argument('--output',type=Path,default=LIVE/'apfs-shared-replay')
    run(parser.parse_args())
