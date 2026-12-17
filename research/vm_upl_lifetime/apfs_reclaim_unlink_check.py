"""Continue APFS VNOP_RECLAIM from its live inode gate through hash unlink."""
import argparse
from pathlib import Path

import apfs_fsync_check as fsync
import apfs_inode_miss_check as miss
import apfs_name_select_check as select
import apfs_outer_lookup_check as outer
import apfs_reclaim_check as reclaim
import apfs_source_create_check as source
import apfs_volume_handoff as handoff
from apfs_hash_setup_check import ACTORS, B, KC, LIVE
from apfs_name_select_check import INODE, SOURCE, THREAD, ctor, load, memory, put, value

SP = reclaim.SP-0xf0
INFO = B+0x19600000
CASES = ('inherited','flags-0','flags-100','flags-8','flags-1','unlink')
MEDIA = ('blocksize-512','blocksize-4096')
SPANS = [
    (0xa79c3a8,0xa79c450),(0x802dc10,0x802dcbc),(0x802e900,0x802e934),
    (0x802e72c,0x802e8ac),(0x80319f8,0x8031a58),(0x8031ab4,0x8031ac0),
    (0xa746698,0xa7466a8),(0xa746764,0xa746790),(0xa7467d4,0xa74683c),
    (0xa74685c,0xa7468a0),(0xa7cc3c8,0xa7cc41c),(0xa7468d8,0xa746900),
    (0xa746a88,0xa746ab0),(0xa746b38,0xa746b50),(0x81d10a4,0x81d10b0),
    (0xa746b94,0xa746ba4),(0xa746ca4,0xa746d2c),(0xa7ac278,0xa7ac2d4),
    (0xa746da0,0xa746e9c),(0x81d10f4,0x81d1104),
    (0xa79c178,0xa79c314),(0x8031b0c,0x8031b74),(0x8031c58,0x8031c6c),
    (0x80316f0,0x803173c),(0x803174c,0x80317f8)]
STACK = tuple(B+pc for pc in (0xa7468d8,0xa7468e0,0xa746a88,0xa746ce4,0xa746cf0,
                               0xa746e28,0xa746e4c,0xa79c180,0xa79c184,0xa79c188))


def resume(parent,actor,name,geometry=None):
    c = load(parent/f'{actor}-input.json.gz')
    row = load(parent/f'{actor}.json.gz')
    assert row['stop']==reclaim.END and row['status']==4
    c.update(entry=reclaim.END,blocks=row['blocks'],sp=SP,boundaries=[])
    m = memory(c['blocks'])
    args = reclaim.SP+0x20
    vp = value(m,args+8)
    volume = value(m,value(m,vp+0xd8)+0x8f8)
    node = value(m,vp+0xe0)
    if actor=='target':
        f = row['frame']
        assert f['sp']==SP
        c.update(registers=f['x'],initial_q=f['q'],initial_nzcv=f['nzcv']<<28)
    else:
        x = c['registers']
        call = row['result']['pending']
        x[0],x[30] = call['arguments'][0],call['return_pc']
        x[19:23] = [volume,node,args,volume]
        x[24] = int(value(m,volume+0x354,4)==0)
        x[25],x[29] = value(m,SP+0x68),SP+0xe0
    assert c['registers'][0]==node==INODE and c['registers'][30]==B+0xa746698
    assert value(m,volume+0x138)==value(m,volume+0xc0)==0
    if name=='image' or name in MEDIA:
        handoff.attach(c,actor)
        if name in MEDIA:
            from apfs_device_geometry_check import attach
            slot = value(m,value(m,volume+0x380))
            vnode = value(m,slot)
            bits = attach(c,geometry,slot,vnode,actor,name)
            c['backing_query'] = dict(actor=actor,sample=name,slot=slot,vnode=vnode,
                                      address=slot+0x4f4,value=bits)
    elif name!='inherited':
        flags = 8 if name=='unlink' else int(name.split('-')[1],16)
        ctor.add(c,INFO+0x108,8)
        put(c,volume+0xc0,INFO)
        put(c,INFO+0x108,flags)
        c.update(explicit_volume_field=dict(address=INFO+0x108,bits=flags))
    if name=='unlink':
        # Ordinary empty file has no data-stream xfield. Its comparison
        # threshold is loaded, but the subsequent comparison is skipped.
        slot = value(m,value(m,volume+0x380))
        ctor.add(c,slot+0x4f4,4)
        put(c,slot+0x4f4,4096,4)
        c.update(explicit_backing_field=dict(address=slot+0x4f4,value=4096))
    return c


def one(args,lib,words,name):
    cases = {a:resume(args.parent,a,name,getattr(args,'geometry',None)) for a in ACTORS}
    before = memory(cases['target']['blocks'])
    volume = cases['target']['registers'][22]
    slot = value(before,value(before,volume+0x380))
    gate = value(before,INODE+0x30)
    head = source.bucket(before)
    stream = value(before,head)
    assert value(before,stream+0x10)==INODE and value(before,INODE+0x18)==stream+0x10
    assert value(before,gate)==value(before,INODE+0x2c,4)==0
    end,missing = {
        'inherited':(B+0xa7cc3dc,(0x108,8)),
        'flags-0':(B+0xa7ac5c8,None),
        'flags-100':(B+0xa7e5b0c,None),
        'flags-1':(B+0xa746ce0,(slot+0x4f4,4)),
        'flags-8':(B+0xa746ce0,(slot+0x4f4,4)),
        'image':(B+0xa746ce0,(slot+0x4f4,4)),
        'unlink':(miss.FREE,None)}['unlink' if name in MEDIA else name]
    pair,m = outer.stage(args.output,name,cases,words,lib,source.lookup_reference,end,
                         private_end=reclaim.SP,retired_stack=(reclaim.SP,ctor.STACK+0x4000),
                         missing=missing,pending=missing is None,stack_pcs=STACK)
    if name=='image' or name in MEDIA:
        handoff.check_reads(pair,cases)
    if name in MEDIA:
        for actor,row in pair.items():
            query = cases[actor]['backing_query']
            reads = [(a,n,int.from_bytes(bytes.fromhex(d),'little'))
                     for op,pc,a,n,d in row['accesses'] if op=='r' and pc==B+0xa746ce0]
            assert reads==[(query['address'],4,query['value'])],(actor,reads,query)
            assert query['value']==int(name.split('-')[1])
    assert value(m,head)==stream and value(m,stream+0x18)==head
    assert value(m,INODE+0x20)==SOURCE and value(m,SOURCE+0xe0)==INODE
    assert value(m,INODE+0x2c,4)==2 and value(m,fsync.LOCK+8,4)&0xffff==1
    assert value(m,value(m,stream+0x30))==0
    if name=='unlink' or name in MEDIA:
        assert value(m,stream+0x10)==value(m,INODE+0x18)==value(m,INODE+0x30)==0
        assert value(m,gate)==0xdeadbeefdeadbeec
        assert pair['C']['result']['pending']['arguments'][:2]==[miss.FREE_VIEW,gate]
        assert pair['target']['frame']['sp']==SP-0x50
    else:
        assert value(m,gate)==THREAD and value(m,INODE+0x30)==gate
        assert value(m,stream+0x10)==INODE
    locks = 1 if name in ('inherited','flags-0') else 2
    assert value(m,THREAD+0x204,4)==locks


def run(args):
    args.output.mkdir(parents=True,exist_ok=True)
    lib = source.lookup_library(args.output)
    words = select.source(KC(args.kernel),args.output,SPANS)
    for name in args.cases:
        one(args,lib,words,name)


if __name__=='__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-reclaim/ordinary')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-reclaim-unlink')
    p.add_argument('--geometry',type=Path,default=LIVE/'apfs-device-geometry')
    p.add_argument('--cases',nargs='+',choices=CASES+('image',)+MEDIA,default=CASES)
    run(p.parse_args())
