"""Connect the decoded ResourceFork's vnode to its UBC, VM object and mount queue."""
import argparse
from pathlib import Path

import apfs_name_select_check as select
import apfs_outer_lookup_check as outer
import apfs_query_decode_check as decode
import apfs_zone_cache_check as zone
import context_free_check as free
import vnode_mount_handoff_check as mount
import vnode_ubc_initialize_check as ubc
from apfs_hash_setup_check import ACTORS, B, KC, LIVE
from apfs_name_select_check import INODE, SCRATCH, SOURCE, THREAD, ctor, load, memory, prepare, put, save, value
from apfs_outer_key_check import FP, INNER
from apfs_query_vnode_check import EXPECTED, data
from vnode_mount_handoff_check import MP, VP
from vnode_ubc_initialize_check import UBC, PAGER, OBJECT

SP = INNER-0xf0
RETIRED = (INNER,ctor.SP-0x60)
STRING = B+0x8189944


def check_caller(cells):
    decode.check_record(cells,data.RECORD,slot=FP-0x68)
    assert value(cells,THREAD+0x204,4)==2
    assert value(cells,INODE+0xac,4)==value(cells,ctor.NODE+0xac,4)==value(cells,THREAD+0x4a0,4)
    assert value(cells,MP+0x8f8)==prepare.VOLUME
    assert value(cells,VP+0xe0)==ctor.NODE and value(cells,VP+0x70,2)==1


def stock_objects(c,*,storage_offset=0x1000):
    inventory = []
    slots = (0x7a852a8,0x79d6500,0x79d68a0)
    for i,(slot,stage) in enumerate(zip(slots,ubc.STAGES[1:])):
        name,_,storage,size = stage[:4]
        storage += storage_offset
        view = B+0x19200000+i*0x1000
        handle,stats,cache,items = (view+n for n in (0x100,0x200,0x300,0x400))
        cells = memory(c['blocks'])
        if B+slot in cells:
            original = next(item for item in c['ubc_inventory'] if item['name']==name)
            assert original['storage']!=storage and original['size']==size
            assert value(cells,B+slot)==view and value(cells,view)==handle
            assert value(cells,view+8)==value(cells,handle+8)==stats
            assert value(cells,handle)==handle and value(cells,handle+0x34,2)==size
            assert value(cells,handle+0x40)==cache and value(cells,cache+8)==items
            assert value(cells,stats)==size and value(cells,stats+8)==0
            assert value(cells,cache+4,2)==value(cells,items)==0
            ctor.add(c,storage,size)
            put(c,items,storage)
            put(c,cache+4,1,2)
            inventory.append(dict(name=name,storage=storage,size=size,stats=stats,
                                  cache=cache,items=items,prior_allocated=size))
            continue
        for addr,n in [(B+slot,8),(view,16),(handle,0xc0),(stats,16),
                       (cache,0x40),(items,8),(storage,size)]:
            ctor.add(c,addr,n)
        for addr,v in [(B+slot,view),(view,handle),(view+8,stats),(handle,handle),
                       (handle+8,stats),(handle+0x40,cache),(cache+8,items),(items,storage)]:
            put(c,addr,v)
        put(c,handle+0x34,size,2)
        put(c,cache+4,1,2)
        inventory.append(dict(name=name,storage=storage,size=size,stats=stats,cache=cache,items=items))
    c['ubc_inventory'] = inventory


def supply_release_zones(c,*,object_ptr=None):
    """Extend the allocation-only inventory before vclean reads either view."""
    if object_ptr is None:
        cells = memory(c['blocks'])
        ubc_ptr = value(cells,SOURCE+0x78)
        zones = [(210,0x7a852a8,ubc_ptr),(211,0x79d6500,value(cells,ubc_ptr))]
    else:
        zones = [(212,0x79d68a0,object_ptr)]
    supply_zone_rows(c,zones)


def supply_zone_rows(c,zones):
    cells = memory(c['blocks'])
    root = value(cells,B+0x79d3b18)
    low = value(cells,B+0x79d3ab0)
    rows = list(c.get('explicit_release_zones',[]))
    for index,slot,ptr in zones:
        view = value(cells,B+slot)
        old = value(cells,view)
        stats = value(cells,view+8)
        cache = value(cells,old+0x40)
        size = value(cells,old+0x34,2)
        assert value(cells,old+8)==stats and value(cells,cache+0x10)==0
        zone_ptr = free.ZBASE+index*0xc0
        meta = root+((ptr>>14)&0xffffffff)*16
        slots = view+0x500
        for addr,n in [(zone_ptr,0xc0),(meta,2),(slots,64)]:
            ctor.add(c,addr,n)
        put(c,view,zone_ptr)
        put(c,zone_ptr,zone_ptr)
        put(c,zone_ptr+8,stats)
        put(c,zone_ptr+0x30,((1<<32)+size-1)//size,4)
        put(c,zone_ptr+0x34,size,2)
        put(c,zone_ptr+0x40,cache)
        put(c,cache+0x10,slots)
        put(c,meta,index,2)
        low = min(low,ptr&~0x3fff)
        rows.append(dict(index=index,storage=ptr,size=size,zone=zone_ptr,original=old,
                         stats=stats,cache=cache,slots=slots,metadata=meta))
    put(c,B+0x79d3ab0,low)
    c.update(explicit_release_zones=rows)


def objects(args,k,lib):
    cases = {a:ubc.start(args.parent,a,None,stack=SP) for a in ACTORS}
    shared = cases['C'].get('shared_source',False)
    stocked = shared and cases['C'].get('stocked_query',False)
    if stocked:
        for c in cases.values():
            stock_objects(c)
    declarations = None
    if not shared:
        declarations = ubc.declarations(k)
        # Both constructors use the same immutable lock type literal.
        for c in cases.values():
            held = memory(c['blocks'])
            for block in declarations:
                if block['address'] in held:
                    assert block['address']==B+0x700da10
                    assert value(held,block['address'])==int.from_bytes(bytes.fromhex(block['data']),'little')
        declarations = [b for b in declarations if b['address']!=B+0x700da10]
    words = select.source(k,args.output,ubc.SPANS+zone.SPANS if stocked else ubc.SPANS)
    state = ubc.State()
    def reference(library,c):
        return ubc.reference(library,c,state,profile=15 if stocked else 7)
    results = {}
    for stage in (ubc.STAGES[-1:] if stocked else ubc.STAGES):
        name,entry,storage,_,_,pc,missing,width = stage
        if shared and storage:
            stage = (name,entry,storage+0x1000,*stage[3:])
        if shared and name=='object':
            pc,missing = 0x81a4054,None
        if results:
            for a,c in cases.items():
                ubc.resume(c,results[a],stage,declarations,a,stack=SP)
        results,m = outer.stage(args.output,name,cases,words,lib,reference,B+pc,
                                missing=(B+missing,width) if missing else None,private_end=INNER,
                                stack_pcs=ubc.STACK_PCS,retired_stack=RETIRED)
        assert state.stack==SP and state.vnode==VP and state.filesize==0
        check_caller(m)
    assert results['C']['result']['ubc_returned'] and results['target']['frame']['sp']==SP
    u,p,obj = state.ubc,state.pager,state.object
    if stocked:
        before = memory(cases['C']['blocks'])
        for item,old in zip(cases['C']['ubc_inventory'],(UBC,PAGER,OBJECT)):
            assert getattr(state,item['name'])==item['storage']
            assert value(m,item['stats'])==item.get('prior_allocated',0)+item['size']
            assert value(m,item['stats']+8)==0
            assert value(m,item['cache']+4,2)==value(m,item['items'])==0
            assert all(m[a]==before[a] for a in range(old,old+item['size']))
    if shared:
        assert value(m,SOURCE+0x78)==UBC and value(m,UBC)==PAGER and value(m,UBC+8)==OBJECT
        assert len({UBC,PAGER,OBJECT,u,p,obj})==6
    assert value(m,VP+0x78)==u and value(m,u+0x10)==value(m,p+0x18)==VP
    assert value(m,u)==value(m,obj+0x50)==p
    assert value(m,u+8)==value(m,p+0x10)==value(m,obj+0x68)==obj
    assert value(m,u+0x28,4)==7 and value(m,u+0x20)==value(m,obj+0x18)==0
    assert value(m,obj+0x70,4)==2
    refs = [int.from_bytes(bytes.fromhex(d),'little') for op,_,a,n,d in results['target']['accesses']
            if op=='w' and a==p+4 and n==4]
    assert refs==[2,1]


def mount_storage(args,actor,old):
    # Project just this actor's initialized mount. Its earlier setup did
    # not touch the APFS private pointer established by the lookup caller.
    source = args.mount/f'{actor}.json.gz'
    produced = load(source)
    assert produced['stop']==mount.mount.BOUNDARY and not produced['status']
    assert not any(a<MP+0x900 and a+n>MP+0x8f8 for _,_,a,n,_ in produced['accesses'])
    block, = [b for b in produced['blocks'] if b['address']==MP]
    current, = [b for b in old['blocks'] if b['address']==MP+0x8f8]
    assert len(current['data'])==16
    joined = dict(blocks=[b for b in old['blocks'] if b is not current]+[dict(block,source=str(source))])
    put(joined,MP+0x8f8,int.from_bytes(bytes.fromhex(current['data']),'little'))
    return joined


def enqueue(args,k,lib,*,folder=None,mounted=None):
    folder = folder or args.output/'object'
    cases = {a:load(folder/f'{a}-input.json.gz') for a in ACTORS}
    results = {a:load(folder/f'{a}.json.gz') for a in ACTORS}
    shared = cases['C'].get('shared_source',False)
    if shared:
        mounted = {a:dict(blocks=results[a]['blocks']) for a in ACTORS}
    elif mounted is None:
        mounted = {a:mount_storage(args,a,results[a]) for a in ACTORS}
    else:
        for a,c in cases.items():
            c.update(mounted[a])
    target,own = mount.resume_inputs(args.parent,cases,results,mounted)
    state = ubc.State(**results['C']['state'])
    def reference(library,c):
        return ubc.reference(library,c,state)
    dest = args.output/'queue'
    dest.mkdir(exist_ok=True)
    words,decoded = select.source(k,dest,mount.TAIL)
    extra,ops,receipt = mount.associate.bind(k)
    words.update(extra)
    decoded.update(ops)
    save(dest/'insmntque-source.json',receipt)
    pair,m = outer.stage(args.output,'queue',dict(target=target,C=own),(words,decoded),lib,
                         reference,STRING,private_end=INNER,retired_stack=RETIRED,pending=True)
    check_caller(m)
    scratch = own.get('reused_scratch',SCRATCH)
    assert pair['target']['frame']['x'][:4]==[scratch,len(EXPECTED),0,0]
    assert value(m,INNER+0x78)==scratch
    assert bytes(m[scratch+i] for i in range(len(EXPECTED)+1))==EXPECTED+b'\0'
    assert value(m,INNER+0xa0)==value(m,MP+0x40)==VP and value(m,VP+0xd8)==MP
    assert value(m,VP+0x28)==MP+0x40 and value(m,VP+0xb4,4)==1
    if shared:
        assert value(m,VP+0x20)==SOURCE and value(m,SOURCE+0x28)==VP+0x20
        assert value(m,SOURCE+0x20)==0 and value(m,MP+0x48)==SOURCE+0x20
    else:
        assert value(m,MP+0x48)==VP+0x20
    assert value(m,MP+0x10,4)==(2 if shared else 1)
    assert value(m,MP+0x20)==0 and value(m,THREAD+0x1a8,4)==0
    save(args.output/'checks.json',dict(ubc=hex(state.ubc),object=hex(state.object),pager_refs=[2,1],
        mount_count=value(m,MP+0x10,4),vnode_hold=1,thread_locks=2,name=EXPECTED.decode(),stop=hex(STRING),
        native_allocations=False,ubc_inventory=own.get('ubc_inventory'),
        mount_origin=own.get('volume_origin',str(args.mount))))


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel',type=Path,default=select.KERNEL)
    parser.add_argument('--parent',type=Path,default=LIVE/'apfs-query-vnode/vnode')
    parser.add_argument('--mount',type=Path,default=LIVE/'vnode-mount-handoff/mount')
    parser.add_argument('--output',type=Path,default=LIVE/'apfs-query-mount')
    args = parser.parse_args()
    args.output.mkdir(parents=True,exist_ok=True)
    k = KC(args.kernel)
    lib = ubc.build(args.output)
    objects(args,k,lib)
    enqueue(args,k,lib)
