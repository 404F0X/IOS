"""Release a type-3 fsnode and return from the APFS VNOP_RECLAIM handler."""
import argparse
from pathlib import Path

import apfs_name_select_check as select
import apfs_outer_lookup_check as outer
import apfs_reclaim_check as reclaim
import apfs_reclaim_detach_check as detach
import apfs_reclaim_unlink_check as unlink
import apfs_release_check as release
import apfs_source_create_check as source
import apfs_workspace_release_check as workspace
import context_free_check as free
from apfs_hash_setup_check import ACTORS, B, KC, LIVE
from apfs_name_select_check import INODE, SOURCE, THREAD, ctor, load, memory, put, value
from apfs_query_decode_check import declare
from apfs_query_mount_check import supply_zone_rows
from vnode_cache_return_check import reference as release_reference

FREE = B+0x808d358
RETURN = B+0x819fd4c
SPANS = [(0xa79dab8,0xa79db04),(0xa79db98,0xa79dc58),(0xa816758,0xa8167d0),
         (0x802d490,0x802d500),(0x802b7f4,0x802b838),(0x802bc84,0x802bd14),
         (0x808d358,0x808d3a8),(0x808838c,0x8088518),(0x7fc0c00,0x7fc0c78),
         (0xa79dee8,0xa79defc),(0xa746f8c,0xa746fe4)]


def resume(parent,actor,entry,sp):
    c = load(parent/f'{actor}-input.json.gz')
    old = load(parent/f'{actor}.json.gz')
    assert old['status']==4 and old['stop']==entry
    c.update(blocks=old['blocks'],entry=entry,sp=sp,boundaries=[])
    if actor=='target':
        f = old['frame']
        assert f['sp']==sp
        c.update(registers=f['x'],initial_q=f['q'],initial_nzcv=f['nzcv']<<28)
    else:
        x = c['registers']
        call = old['result']['pending']
        x[:2] = call['arguments'][:2]
        x[30] = call['return_pc']
    return c


def destructor(args,k,words):
    cases = {a:resume(args.parent,a,detach.END,unlink.SP) for a in ACTORS}
    for c in cases.values():
        assert c['registers'][0]==INODE
        for pc,n in [(0xa79df04,4),(0x700da08,8)]:
            declare(c,k,B+pc,n)
    prefix = tuple({pc:data for pc,data in table.items() if pc!=FREE} for table in words)
    pair,m = outer.stage(args.output,'destructor',cases,prefix,release.build(args.output),
                         release_reference,FREE,pending=True,private_end=reclaim.SP,
                         retired_stack=(reclaim.SP,ctor.STACK+0x4000))
    before = memory(cases['C']['blocks'])
    group = value(before,B+0xae14cf0)
    assert value(before,B+0xae14ce8)==group
    assert value(before,group+0x14,4)==7 and value(m,group+0x14,4)==4
    assert value(before,group+0x10,4)==2 and value(m,group+0x10,4)==1
    assert value(m,INODE+0x98)&(1<<44)==0 and value(m,INODE+0x19c)==value(m,B+0x700da08)
    for offset in (0x180,0x170,0xa0):
        assert value(m,INODE+offset+8,4)==0xdddddead
    assert pair['C']['result']['pending']['arguments'][:2]==[value(m,B+0xae14d20),INODE]
    assert pair['target']['frame']['sp']==unlink.SP-0x40
    detach.check_rest(m,source.bucket(before))


def free_input(parent,actor,supplied):
    c = resume(parent,actor,FREE,unlink.SP-0x40)
    if actor=='C':
        # Record and APFS private spills from the two known BL call sites.
        fp = unlink.SP-0x10
        c['registers'][29] = fp
        put(c,fp,unlink.SP+0xe0)
        put(c,fp+8,B+0xa746f8c)
        put(c,unlink.SP+0xe8,B+0x819fd4c)
    assert c['registers'][28]==0 and c['registers'][1]==INODE
    if supplied:
        supply_zone_rows(c,[(213,0xae14d20,INODE)])
    return c


def raw(c,*words):
    return free.zva_original(c,*words,end=c['return_sentinel'])


def reference(lib,c):
    g = workspace.reference(lib,c)
    if g['status']==4 and not g['strict']:
        g['strict'] = [[4,g['stop'],g['stop'],0]]
    return g


def finish(args,lib,words,name):
    supplied = name=='returned'
    cases = {a:free_input(args.output/'destructor',a,supplied) for a in ACTORS}
    c = cases['target']
    before = memory(c['blocks'])
    end = RETURN if supplied else B+0x8732a50
    pair,m = outer.stage(args.output,name,cases,words,lib,reference,end,pending=not supplied,
                         private_end=reclaim.SP,retired_stack=(reclaim.SP,ctor.STACK+0x4000),
                         stack_pcs=(B+0xa79deec,B+0xa746f8c,B+0xa746fa8),original=raw)
    check_return(c,before,pair,m,supplied)


def check_return(c,before,pair,m,supplied):
    # The returned inode has already lost its key. Follow the original bucket.
    detach.check_rest(m,source.bucket(before))
    pool = c['fsnode_inventory']
    stats,size = pool['stats'],pool['slot_size']
    assert value(m,stats)==2*size and size==0x1b0
    assert value(m,INODE,size)==0 and value(m,ctor.NODE,size)==value(before,ctor.NODE,size)
    assert value(m,THREAD+0x1a8,4)==value(m,THREAD+0x204,4)==0
    assert value(m,SOURCE+0xe0)==0 and value(m,SOURCE+0x58,2)==0x4004
    charged = B+0xae14de0
    if not supplied:
        assert INODE<value(before,B+0x79d3ab0)
        assert value(m,stats+8)==0 and value(m,charged)==value(before,charged)
        assert pair['C']['result']['pending']['arguments'][:2]==[pool['zone'],INODE]
        return
    frame = pair['target']['frame']
    assert frame['sp']==reclaim.SP and frame['x'][0]==pair['C']['result']['value']==0
    assert pair['C']['result']['returned'] and value(m,charged)==value(before,charged)-0x1a8
    row = c['explicit_release_zones'][-1]
    assert value(m,stats+8)==size and value(m,row['slots'])==INODE
    assert value(m,pool['cache']+6,2)==1


def run(args):
    args.output.mkdir(parents=True,exist_ok=True)
    k = KC(args.kernel)
    words = select.source(k,args.output,SPANS)
    if 'destructor' in args.cases:
        destructor(args,k,words)
    if 'retained' in args.cases or 'returned' in args.cases:
        lib = workspace.build(args.output)
        for name in ('retained','returned'):
            if name in args.cases:
                finish(args,lib,words,name)


if __name__=='__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-reclaim-detach/detach')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-reclaim-record')
    p.add_argument('--cases',nargs='+',choices=('destructor','retained','returned'),
                   default=('destructor','retained','returned'))
    run(p.parse_args())
