"""Continue the mounted APFS source's named miss through empty vnode allocation and lookup."""
import argparse
from pathlib import Path

import apfs_empty_stock_check as stock
import apfs_empty_vnode_check as empty
import apfs_name_select_check as select
import apfs_outer_key_check as key
import apfs_outer_lookup_check as outer
import apfs_outer_name_check as name
import apfs_query_check as query
import apfs_query_decode_check as decode
import apfs_query_drop_check as drop
import apfs_query_leaf_check as leaf
import apfs_query_publish_check as publish
import apfs_query_return_check as returns
import apfs_query_vnode_check as vnode
import apfs_shared_replay_check as shared
from apfs_hash_setup_check import ACTORS, B, KC, LIVE
from apfs_name_select_check import INODE, SOURCE, THREAD, ctor, load, memory, put, save, value
from apfs_query_hit_check import MP, VP, data

MISS = LIVE/'apfs-shared-replay/first/miss'
POOL = LIVE/'apfs-empty-stock/before'


def pooled(args,a):
    c = empty.inputs(args.parent,a)
    live = memory(c['blocks'])
    assert c['shared_source'] and value(live,INODE+0x20)==SOURCE
    assert value(live,MP+0x40)==SOURCE and value(live,MP+0x10,4)==1
    assert value(live,THREAD+0x3e0)==empty.vr.TRO and value(live,THREAD+0x1a0)==empty.vr.CPU
    # Carry the depleted magazine and counters from the ordinary allocation.
    # Process, CPU and thread-ro storage already belong to the mounted caller.
    pool = load(POOL/f'{a}.json.gz')
    prior = memory(pool['blocks'])
    assert pool['stop']==ctor.PRE and not pool['status']
    assert value(prior,VP+0x74,4)==value(live,SOURCE+0x74,4)
    assert value(prior,stock.STATS)==stock.SIZE and value(prior,stock.ITEMS)==0
    assert value(prior,stock.LOCAL+4,2)==0
    required = {empty.HANDLE,empty.ZONE,stock.LOCAL,stock.STATS,stock.ITEMS}
    required.update(B+p for p in (0xabec9f8,0xab86a28,0xaba0e84,0xab86a20,0xab86a24,
        0xab9a3f0,0xab86b00,0xab86aa8,0xab86a58,0x7a67140,0xab41c30,0xab41c3c,
        0xab28000,0xab86b70,0xaba4794))
    blocks = [b for b in pool['blocks'] if b['address'] in required]
    assert {b['address'] for b in blocks}==required
    assert all(b['address'] not in live for b in blocks)
    c['blocks'].extend(blocks)
    ctor.add(c,VP,stock.SIZE)
    for address in (B+0xaba0e84,B+0xab86a20,B+0xab86a24):
        assert value(prior,address,4)==1
        put(c,address,2,4)
    put(c,stock.LOCAL+4,1,2)
    put(c,stock.ITEMS,VP)
    # Use the mounted CPU's own offset for the second nanouptime sample.
    offset = value(live,empty.vr.CPU+0x50)
    ticks = stock.HZ+25-offset
    c['architecture']['cntvctss_el0'] = ticks
    c.update(fsnode_profile=7,empty_pool_input=dict(origin=str(POOL),desired=2,target=2,
        maximum=2,count=1,restocked=hex(VP),native_zone_inventory=False),
        explicit_timebase=dict(hz=stock.HZ,offset=offset,ticks=ticks))
    return c


def allocate(args):
    out = args.output
    out.mkdir(parents=True,exist_ok=True)
    cases = {a:pooled(args,a) for a in ACTORS}
    words = select.source(KC(args.kernel),out,stock.SPANS)
    pair,m = outer.stage(out,'empty',cases,words,empty.build(out),empty.reference,ctor.PRE)
    assert pair['target']['frame']['x'][0]==pair['C']['result']['value']==0
    assert pair['target']['frame']['sp']==empty.SP and pair['C']['result']['returned']
    assert value(m,empty.SP+0x38)==VP and value(m,VP+0x70,4)==8
    assert value(m,VP+0x74,4)==1041 and value(m,VP+0x64,4)==1
    assert value(m,VP+0x38)==VP+0x30 and value(m,VP+0xd0)==stock.DEAD_OPS
    assert value(m,VP+0xd8)==value(m,VP+0xe0)==0
    assert value(m,B+0xab41c3c,4)==value(m,B+0xab9a3f0)==value(m,B+0xab86a28)==2
    assert value(m,stock.STATS)==2*stock.SIZE and value(m,stock.LOCAL+4,2)==value(m,stock.ITEMS)==0
    assert value(m,THREAD+0x1a8,4)==value(m,B+0xabec9f8)==0
    assert value(m,MP+0x40)==SOURCE and value(m,SOURCE+0x64,4)==1
    assert value(m,data.ACCOUNT)==cases['C']['mount_charge']
    save(out/'pool.json',dict(count=2,zone_bytes=2*stock.SIZE,vid=value(m,VP+0x74,4),
         ordinary_vid=value(m,SOURCE+0x74,4),explicit_inventory=True,timebase=cases['C']['explicit_timebase']))


def stage_args(args,parent,output,**extra):
    return argparse.Namespace(kernel=args.kernel,parent=args.output/parent,output=args.output/output,**extra)


def read_tree(args):
    query.run(stage_args(args,'key/query-key','query'))
    leaf.run(stage_args(args,'query/cached','leaf'))
    returns.run(stage_args(args,'leaf','return'))


def read_record(args):
    drop.run(stage_args(args,'return','drop',leaf=args.output/'leaf'))
    decode.run(stage_args(args,'drop/success','decode'))
    publish.run(stage_args(args,'decode/record','publish',key=args.output/'key'))


def resource_args(args):
    return stage_args(args,'publish/publish','resource',caller=args.output/'key/query-request',
                      source_map=args.source_map,ops=args.ops)


def create_resource(args,*,destination=None,caller=None):
    q = resource_args(args)
    if destination is not None:
        q.output = destination
    q.output.mkdir(parents=True,exist_ok=True)
    cases = {a:vnode.name_input(q,a) for a in ACTORS}
    prepare_resource_cases(args,q,cases)
    k = KC(args.kernel)
    shared.construct(q,k,cases=cases)
    shared.finish(q,k,inner=args.output/'name/inner-call',caller=caller)


def prepare_resource_cases(args,q,cases):
    for a,c in cases.items():
        if c.get('decoded_inode'):
            origin = load(Path(c['source_link_origin'])/f'{a}-input.json.gz')
            c['ubc_inventory'] = origin['ubc_inventory']
            # Earlier mixed-leaf checkpoints declared the same guard twice
            # at inode entry and at UBC creation. Retain one identical word.
            guards = [b for b in c['blocks'] if b['address']==vnode.fmt.GUARD]
            if len(guards)==2:
                assert guards[0]['data']==guards[1]['data'] and len(guards[0]['data'])==16
                c['blocks'] = [b for b in c['blocks'] if b is not guards[1]]
        m = memory(c['blocks'])
        assert value(m,data.ACCOUNT)==c['mount_charge']+1583
        assert value(m,INODE+0x20)==SOURCE and value(m,MP+0x40)==SOURCE
        assert value(m,stock.STATS)==2*stock.SIZE and value(m,empty.SP+0x38)==VP
        assert value(m,VP+0x74,4)==1041 and value(m,VP+0x64,4)==1
        assert len(m)==sum(len(b['data'])//2 for b in c['blocks'])
        origin = getattr(args,'empty',None) or args.output/'empty'
        c.update(prepared_record=str(q.parent),stock_vnode=dict(origin=str(origin),
                 vid=value(m,VP+0x74,4),drop_policy=value(m,shared.hit.DROP_POLICY,4)))


def run(args):
    source = stage_args(args,'empty','name',constructor=LIVE.parent/'apfs-fsnode-initialize')
    if getattr(args,'empty',None):
        source.parent = args.empty
    else:
        allocate(args)
    name.run(source)
    key.run(stage_args(args,'name/inner-call','key'))
    read_tree(args)
    read_record(args)
    create_resource(args)


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel',type=Path,default=select.KERNEL)
    parser.add_argument('--parent',type=Path,default=MISS)
    parser.add_argument('--empty',type=Path,help='resume from a saved empty vnode allocation')
    parser.add_argument('--source-map',type=Path,default=vnode.fmt.SOURCE_MAP)
    parser.add_argument('--ops',type=Path,default=Path('../../vfs-vnode-ops-initialize'))
    parser.add_argument('--output',type=Path,default=LIVE/'apfs-shared-stock-replay')
    run(parser.parse_args())
