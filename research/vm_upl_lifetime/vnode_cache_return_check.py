"""Replay ubc_info_free and vnode pager cache returns after vclean."""
import argparse
from pathlib import Path

import apfs_fsync_check as fsync
import apfs_name_select_check as select
import apfs_outer_lookup_check as outer
import apfs_release_check as release
import context_free_check as free
from apfs_hash_setup_check import ACTORS, B, KC, LIVE
from apfs_name_select_check import THREAD, ctor, load, memory, put, value
from apfs_resource_data_check import read_access

SP = fsync.SP-0x1b0
ENTRY = B+0x7fc0c00
SPANS = [(0x7fc0c00,0x7fc0c78),(0x7fc0cfc,0x7fc0d28),(0x808838c,0x8088518),
         (0x84af0e0,0x84af130),(0x80aad50,0x80aad90),(0x80ebd38,0x80ebd40)]


def resume(parent,actor):
    c = load(parent/f'{actor}-input.json.gz')
    old = load(parent/f'{actor}.json.gz')
    assert old['stop']==ENTRY and old['status']==4
    c.update(blocks=old['blocks'],entry=ENTRY,sp=SP,boundaries=[])
    if actor=='target':
        frame = old['frame']
        assert frame['sp']==SP
        c.update(registers=frame['x'],initial_q=frame['q'],initial_nzcv=frame['nzcv']<<28)
    else:
        call = old['result']['pending']
        ptr,size = call['arguments'][:2]
        view = read_access(old,0x84af0c8)
        m = memory(c['blocks'])
        x = c['registers']
        x[:2] = [ptr,size]
        x[19:23] = [ptr,value(m,view),value(m,view+8),size]
        x[29:31] = [SP+0x140,call['return_pc']]
        # Live spills from this actor's ubc_info_free and pager_deallocate callers.
        put(c,SP+0xe0,read_access(old,0x84aef08))
        put(c,SP+0x138,read_access(old,0x80ebcbc))
        put(c,SP+0x148,B+0x80aad50)
        put(c,SP+0x168,read_access(old,0x84afedc))
        put(c,SP+0x178,B+0x80ebd38)
    return c


def raw(c,*words):
    return free.zva_original(c,*words,end=ctor.END)


def reference(lib,c):
    result = release.reference(lib,c)
    if result['status']==4 and not result['strict']:
        result['strict'] = [[4,result['stop'],result['stop'],0]]
    return result


def one(args,lib,words,name):
    cases = {a:resume(args.parent/name,a) for a in ACTORS}
    c = cases['target']
    before = memory(c['blocks'])
    ubc = c['registers'][0]
    pager = value(before,SP+0x138)
    obj = value(before,SP+0x168)
    stocked = name=='stocked'
    end = B+0x80e7f84 if stocked else B+0x8732a50
    pair,m = outer.stage(args.output,name,cases,words,lib,reference,end,pending=True,
                         private_end=fsync.SP,retired_stack=(fsync.SP,ctor.STACK+0x4000),
                         stack_pcs=(B+0x84af0f4,),original=raw)
    pending = pair['C']['result']['pending']
    assert value(before,ubc,256) and value(m,ubc,256)==0
    assert value(m,THREAD+0x1a8,4)==0
    for item in c['ubc_inventory']:
        addr,n = item['storage'],item['size']
        assert value(m,addr,n)==value(before,addr,n)
    if not stocked:
        assert ubc<value(before,B+0x79d3ab0)
        assert pending['arguments'][:2]==[c['registers'][20],ubc]
        assert value(m,pager,32)==value(before,pager,32)
        assert value(m,c['registers'][21]+8)==0
        return
    assert pending['arguments'][0]==obj
    assert value(before,pager,32) and value(m,pager,32)==0
    rows = c['explicit_release_zones']
    assert [(r['storage'],r['size']) for r in rows]==[(ubc,256),(pager,32)]
    for row in rows:
        size,stats,cache = row['size'],row['stats'],row['cache']
        assert value(m,stats)==value(before,stats)==2*size
        assert value(before,stats+8)==0 and value(m,stats+8)==size
        assert value(before,cache+6,2)==0 and value(m,cache+6,2)==1
        assert value(m,value(m,cache+0x10))==row['storage']


def run(args):
    args.output.mkdir(parents=True,exist_ok=True)
    lib = release.build(args.output)
    words = select.source(KC(args.kernel),args.output,SPANS)
    for name in args.cases:
        one(args,lib,words,name)


if __name__=='__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'vnode-cleanup')
    p.add_argument('--output',type=Path,default=LIVE/'vnode-cache-return')
    p.add_argument('--cases',nargs='+',choices=('ordinary','stocked'),default=('ordinary','stocked'))
    run(p.parse_args())
