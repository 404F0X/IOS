"""Carry the whole allocated empty vnode through vnode_initialize and two APFS reads."""
import argparse
from pathlib import Path
import subprocess
import sys

import apfs_name_select_check as select
import apfs_outer_lookup_check as outer
import apfs_query_mount_check as mount
import apfs_query_vnode_check as vnode
from apfs_hash_setup_check import ACTORS, B, HERE, KC, LIVE
from apfs_name_select_check import ctor, load, memory, prepare, save, value
from apfs_query_hit_check import DROP_POLICY, NODE, VP, output


def inputs(args,actor):
    c = load(args.parent/f'{actor}-input.json.gz')
    empty = load(args.empty/f'{actor}.json.gz')
    assert empty['stop']==ctor.PRE and not empty['status']
    source = memory(empty['blocks'])
    assert value(source,ctor.SP+0x38)==VP
    assert value(memory(c['blocks']),c['registers'][3])==VP
    original, = [b for b in c['blocks'] if b['address']==VP]
    fresh, = [b for b in empty['blocks'] if b['address']==VP]
    assert len(original['data'])==len(fresh['data'])
    original['data'] = fresh['data']
    assert DROP_POLICY not in memory(c['blocks'])
    policy = value(source,DROP_POLICY,4)
    c['blocks'].append(dict(address=DROP_POLICY,data=policy.to_bytes(4,'little').hex()))
    c.update(stock_vnode=dict(origin=str(args.empty),vid=value(source,VP+0x74,4),drop_policy=policy))
    return c


def publish(args):
    root = args.output
    words = select.source(KC(args.kernel),root,vnode.mount.PREFIX)
    cases = {a:inputs(args,a) for a in ACTORS}
    _,m = outer.stage(root,'vnode',cases,words,select.build(root),prepare.reference,
                      vnode.mount.publish.END,private_end=mount.INNER,retired_stack=mount.RETIRED)
    mount.check_caller(m)
    assert value(m,VP+0x58,2)==0 and value(m,VP+0x70,4)==1
    assert value(m,VP+0x74,4)==cases['C']['stock_vnode']['vid']
    assert value(m,VP+0x64,4)==1 and value(m,VP+0x5b,1)==0


def run(args):
    root = args.output
    root.mkdir(parents=True,exist_ok=True)
    publish(args)
    replay(args,'mount','vnode')
    replay_tail(args)


def replay(args,name,parent,*extra):
    path = HERE/f'apfs_query_{name}_check.py'
    subprocess.run([sys.executable,'-B','-u',str(path),'--kernel',str(args.kernel),
                    '--parent',str(args.output/parent),'--output',str(args.output/name),*extra],check=True)


def replay_tail(args):
    root = args.output
    replay(args,'cache','mount/queue')
    replay(args,'stream','cache','--mount',str(root/'mount/queue'),'--vnode',str(args.parent.parent))
    replay(args,'register','stream/size')
    replay(args,'unwind','register/release')
    replay(args,'hit','unwind/outer')
    for a in ACTORS:
        empty = memory(load(args.empty/f'{a}.json.gz')['blocks'])
        first = memory(load(root/'unwind/outer'/f'{a}.json.gz')['blocks'])
        second = memory(load(root/'hit/return'/f'{a}.json.gz')['blocks'])
        assert [value(m,VP+0x64,4) for m in (empty,first,second)]==[1,1,2]
        assert [value(m,VP+0x5b,1) for m in (empty,first,second)]==[0,0,1]
        assert value(empty,VP+0x74,4)==value(first,VP+0x74,4)==value(second,VP+0x74,4)
        assert value(first,output.OUTPUT)==value(second,output.OUTPUT)==VP
        assert value(second,VP+0xe0)==NODE and value(second,NODE+0x20)==VP
    save(root/'checks.json',dict(vnode=hex(VP),vid=value(second,VP+0x74,4),
         iocount=[1,1,2],references=[0,0,1],empty_source=str(args.empty),
         join='whole vnode and deallocation policy at vnode_initialize'))


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel',type=Path,default=select.KERNEL)
    parser.add_argument('--empty',type=Path,default=LIVE/'apfs-empty-stock/after')
    parser.add_argument('--parent',type=Path,default=LIVE/'apfs-query-vnode/vnode')
    parser.add_argument('--output',type=Path,default=LIVE/'apfs-stock-replay')
    run(parser.parse_args())
