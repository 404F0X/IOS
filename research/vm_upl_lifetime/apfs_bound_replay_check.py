"""Use APFS mount and ordinary source-vnode stores before the resource vnode is queued."""
import argparse
from pathlib import Path

import apfs_name_select_check as select
import apfs_outer_lookup_check as outer
import apfs_query_mount_check as mount
import apfs_source_link_check as source
import apfs_stock_replay_check as stock
import apfs_volume_mount_check as volume
from apfs_hash_setup_check import ACTORS, B, KC, LIVE
from apfs_name_select_check import INODE, SOURCE, THREAD, ctor, load, memory, put, save, value
from apfs_query_check import ROOT, data
from apfs_query_hit_check import MP, NODE, VP, VOLUME
from vnode_ubc_initialize_check import build


def join_volume(c,path,a):
    published = load(path/f'{a}.json.gz')
    assert published['stop']==volume.END and not published['status']
    mounted = memory(published['blocks'])
    current = memory(c['blocks'])
    assert value(mounted,VOLUME+0x370)==MP and value(mounted,MP+0x8f8)==VOLUME
    assert value(mounted,VOLUME+0x3a8,4)==value(current,INODE+0x28,4)
    assert value(current,MP+0x8f8)==VOLUME and value(current,VOLUME+0x20b0)==ROOT
    # The query supplied the tree after mount. All other nonzero bytes of
    # the old volume must agree with the new allocation before replacement.
    for p in range(VOLUME,VOLUME+0x22e8):
        if not VOLUME+0x20b0<=p<VOLUME+0x20b8 and current[p]:
            assert current[p]==mounted[p],hex(p)
    assert value(mounted,VOLUME+0x20b0)==0
    c['blocks'] = [b for b in c['blocks'] if b['address'] not in (VOLUME,MP+0x8f8)]
    live = memory(c['blocks'])
    # Keep the query's active thread and CPU. Import all mount storage,
    # including both typed zones and their consumed magazines.
    shared = {ctor.STACK,THREAD,value(mounted,THREAD+0x1a0),data.ACCOUNT}
    for b in published['blocks']:
        if b['address'] in shared:
            continue
        assert all(b['address']+i not in live for i in range(len(b['data'])//2))
        c['blocks'].append(b)
    put(c,VOLUME+0x20b0,value(current,VOLUME+0x20b0))
    charge = value(mounted,data.ACCOUNT)
    assert charge==0x22e8+0x150 and value(current,data.ACCOUNT)==1583
    put(c,data.ACCOUNT,value(current,data.ACCOUNT)+charge)
    c.update(volume_origin=str(path),mount_charge=charge,retained_tree=ROOT)


def bind(args,k):
    out = args.output
    out.mkdir(parents=True,exist_ok=True)
    cases = {a:source.inputs(args.object,a) for a in ACTORS}
    for a,c in cases.items():
        join_volume(c,args.mount,a)
    words = select.source(k,out,source.SPANS)
    pair,m = outer.stage(out,'link',cases,words,source.build(out),source.reference,source.END,
                         private_end=0,retired_stack=(ctor.STACK,ctor.STACK+0x4000))
    assert value(m,INODE+0x20)==SOURCE and value(m,SOURCE+0x72,2)==25
    mounted = {a:dict(blocks=pair[a]['blocks'],source_link_origin=str(out/'link'),
                      volume_origin=str(args.mount),mount_charge=cases[a]['mount_charge'])
               for a in ACTORS}
    dest = out/'mount'
    dest.mkdir(exist_ok=True)
    queue = argparse.Namespace(parent=args.object.parent.parent/'vnode',mount=args.mount,output=dest)
    mount.enqueue(queue,k,build(dest),folder=args.object,mounted=mounted)


def check(args):
    out = args.output
    for a in ACTORS:
        first = load(out/'unwind/outer'/f'{a}.json.gz')
        second = load(out/'hit/return'/f'{a}.json.gz')
        handoff = load(out/'register/output'/f'{a}.json.gz')
        lookup = load(out/'hit/hit'/f'{a}.json.gz')
        queued = load(out/'mount/queue'/f'{a}.json.gz')
        local_lock = [(op,pc-B,p,n,int.from_bytes(bytes.fromhex(raw),'little'))
                      for op,pc,p,n,raw in queued['accesses'] if B+0x81a4698<=pc<=B+0x81a46a8]
        assert local_lock==[('r',0x81a4698,MP+0x76,1,0x10),
                            ('r',0x81a46a0,VP+0x54,4,0x800),
                            ('w',0x81a46a8,VP+0x54,4,0x80800)]
        for i,row in enumerate((first,second),1):
            m = memory(row['blocks'])
            assert (row['frame']['x'][0] if a=='target' else row['result']['value'])==0
            assert value(m,VP+0x64,4)==i
            assert value(m,volume.ALT+0x60,4)==1 and value(m,volume.DEV+0x60,4)==0
            assert value(m,INODE+0x20)==SOURCE and value(m,SOURCE+0xe0)==INODE
            assert value(m,MP+0x8f8)==VOLUME and value(m,VOLUME+0x370)==MP
            assert value(m,VOLUME+0x3a8,4)==value(m,NODE+0x28,4)==0x12345678
            assert value(m,MP+0x40)==VP and value(m,VP+0xd8)==MP
            assert value(m,VP+0x54,4)==0x80800
            assert value(m,THREAD+0x204,4)==value(m,THREAD+0x1a8,4)==0
            assert value(m,data.ACCOUNT)==0x22e8+0x150+536
        for result,pc,address,expected in [(handoff,0xa709510,INODE+0x20,SOURCE),
                                            (lookup,0xa79b944,VOLUME+0x370,MP)]:
            reads = [(p,int.from_bytes(bytes.fromhex(raw),'little'))
                     for op,at,p,n,raw in result['accesses'] if op=='r' and at==B+pc]
            assert reads==[(address,expected)]
    save(out/'binding.json',dict(mount_origin=str(args.mount),source_store=hex(source.END-4),
         mount_store=hex(B+0xa781180),private_store=hex(B+0x81cff90),
         vnode_flags=hex(value(m,VP+0x54,4)),local_lock_store=hex(B+0x81a46a8),
         total_bytes=value(m,data.ACCOUNT),volume_bytes=0x22e8+0x150,resource_bytes=536,
         first_and_second_errno=0,tree_from_query=True,explicit_container=True))


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel',type=Path,default=select.KERNEL)
    parser.add_argument('--object',type=Path,default=LIVE/'apfs-stock-replay/mount/object')
    parser.add_argument('--mount',type=Path,default=LIVE/'apfs-container-mount/direct')
    parser.add_argument('--empty',type=Path,default=LIVE/'apfs-empty-stock/after')
    parser.add_argument('--parent',type=Path,default=LIVE/'apfs-query-vnode/vnode')
    parser.add_argument('--output',type=Path,default=LIVE/'apfs-container-replay')
    args = parser.parse_args()
    bind(args,KC(args.kernel))
    stock.replay_tail(args)
    check(args)
