"""Resume vclean after a real APFS fsync and follow VM pager teardown."""
import argparse
import ctypes as C
from pathlib import Path
import subprocess
from types import SimpleNamespace

import apfs_fsync_check as fsync
import apfs_name_select_check as select
import apfs_outer_lookup_check as outer
from apfs_query_mount_check import supply_release_zones
import vnode_invalidate_input as buffers
import vnode_pager_drop_input as drop
from apfs_hash_setup_check import ACTORS, B, Bus, HERE, KC, LIVE, Result, U
from apfs_name_select_check import SOURCE, THREAD, ctor, load, memory, prepare, put, save, value
from apfs_query_publish_check import resume
from apfs_resource_data_check import read_access
from vnode_mount_handoff_check import VP
from vnode_ops_initialize_check import format8_members, section

SP = fsync.SP
MSYNC, WAIT, RELEASE = B+0x84afb34,B+0x802ede0,B+0x80e7f84
SPANS = buffers.SPANS+drop.SPANS+[
    (0x819fac4,0x819fb40),(0x819fbd8,0x819fc04),(0x819fc74,0x819fc7c),
    (0x84afb34,0x84afc1c),(0x84afeb0,0x84afeec),(0x80ebc08,0x80ebd54),
    (0x802dc10,0x802dcbc),(0x802e72c,0x802e8ac),(0x80aac88,0x80aac94),
    (0x80bbac4,0x80bbc30),(0x80e9f58,0x80e9fe4),(0x80bbc8c,0x80bbd24),
    (0x80bbdf0,0x80bbe04),(0x80bc1c4,0x80bc2a8)]
STACK = tuple(B+pc for pc in (0x8185270,0x8185334,0x81854bc,0x8185510,0x8185644,
                               0x81858b0,0x8185128,0x8185540,0x84afb44,0x84afbe0))
CASES = ('ordinary','stocked','paging','activity','extra-ref','clean','dirty','stream')


def build(out):
    units = ['vnode_cleanup','vnode_invalidate','vnode_pager_drop','object_lock',
             'object_unlock','abort_finish','abort_range','error_completion',
             'page_release','delayed_queue','delayed_work','apfs_release','context_free',
             'vnode_mount_associate','vnode_reference']
    so = out/'cleanup.so'
    subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',
                    *[str(HERE/(unit+'.c')) for unit in units],'-o',str(so)],check=True)
    lib = C.CDLL(str(so.resolve()))
    lib.vnode_cleanup_reference.argtypes = [
        C.POINTER(Bus),U,C.POINTER(U),U,C.c_uint,C.POINTER(Result)]
    return lib


def reference(lib,c):
    def component(bus):
        r = Result()
        status = lib.vnode_cleanup_reference(C.byref(bus),c['entry'],(U*31)(*c['registers']),
                                              c['sp'],7,C.byref(r))
        assert status==r.status
        return r
    return prepare.reference(lib,c,component=component)


def callbacks(k):
    base = B+0x7004000
    fix = format8_members(SimpleNamespace(data=k.raw,read=lambda a,n:k.raw[a-base:a-base+n]))
    rows = []
    for addr in (B+0x79d6498,B+0x79d64a8):
        raw,proof = section(k,addr,8)
        rows.append(dict(address=addr,data=fix[addr]['target'].to_bytes(8,'little').hex(),
                         encoded=raw.hex(),source=proof,fixup=fix[addr]))
    return rows


def initial(args,a):
    c = resume(args.parent,a,fsync.RETURN,SP)
    m = memory(c['blocks'])
    x = c['registers']
    if a=='C':
        # The older C function ABI did not export vclean's private spills.
        # Reconstruct only live fields from the same actor's producer.
        old = load(args.pressure/'C.json.gz')
        saved = read_access(old,0x819f9a4)
        x[20],x[22] = value(m,SP+0x28),value(m,SP+0x38)
        x[24],x[26] = 0,x[20]+0xd8
        x[27],x[28] = read_access(old,0x819f9bc),read_access(old,0x819f9a8)
        put(c,SP+0x1c,saved,4)
        c.update(caller_state=str(args.pressure/'C.json.gz'),vclean_flags='DOCLOSE')
    assert x[20]==SOURCE and x[26]==SOURCE+0xd8 and x[28]==0
    assert value(memory(c['blocks']),SP+0x1c,4)==0xe004
    return c


def one(args,lib,words,declared,name):
    cases = {a:initial(args,a) for a in ACTORS}
    before = memory(cases['target']['blocks'])
    ubc = value(before,SOURCE+0x78)
    pager,obj = value(before,ubc),value(before,ubc+8)
    assert value(before,obj+0x50)==pager and value(before,obj+0x68)==obj
    assert value(before,pager+4,4)==1 and value(before,obj+0x74,2)==value(before,obj+0x78,4)==0
    end = {'ordinary':drop.END,'stocked':drop.END,'paging':WAIT,'activity':WAIT,'stream':ctor.END,
           'extra-ref':RELEASE}.get(name)
    for a,c in cases.items():
        if name in ('clean','dirty'):
            target = buffers.inventory(c,name=='dirty',args.ops,a)
            assert end in (None,target)
            end = target
        elif name=='stream':
            m = memory(c['blocks'])
            size = value(m,value(m,VP+0x78)+0x20)
            assert size==65539
            c.update(entry=MSYNC,explicit_call='ubc_msync on mounted ResourceFork')
            c['registers'][:5] = [VP,0,size,0,14]
            c['registers'][30] = ctor.END
        elif name in ('paging','activity'):
            offset,width = (0x74,2) if name=='paging' else (0x78,4)
            put(c,obj+offset,1,width)
            c.update(explicit_outstanding=name)
        else:
            for row in declared:
                ctor.add(c,row['address'],8)
                put(c,row['address'],int.from_bytes(bytes.fromhex(row['data']),'little'))
            c.update(pager_operations=declared)
            if name=='stocked':
                supply_release_zones(c)
            if name=='extra-ref':
                put(c,pager+4,2,4)
                c.update(explicit_additional_pager_ref=True)
    label = 'dirty-rescan' if name=='dirty' else name
    pair,m = outer.stage(args.output,label,cases,words,lib,reference,end,private_end=SP,
                         retired_stack=(SP,ctor.STACK+0x4000),stack_pcs=STACK,
                         pending=name!='stream')
    target = pair['target']
    if name=='stream':
        stream = value(m,VP+0x78)
        control = value(m,stream+8)
        assert target['frame']['x'][0]==pair['C']['result']['value']==0
        assert target['frame']['sp']==SP and pair['C']['result']['returned']
        assert value(m,control+0x74,2)==value(m,THREAD+0x204,4)==0
        assert value(m,control+0x50)==value(m,stream) and value(m,control+0x68)==control
        assert value(m,control+0x10,8)==0x420000
        assert [int.from_bytes(bytes.fromhex(d),'little') for op,pc,addr,n,d in target['accesses']
                if op=='w' and addr==control+0x74]==[1,0]
        assert B+0x80bc2a4 in target['trace']
        return
    pending = target['pending'][-1]
    if name in ('clean','dirty'):
        bp = buffers.BUFFER
        assert value(m,buffers.QUEUE)==0 and value(m,buffers.QUEUE+8)==buffers.QUEUE
        assert value(m,B+0xabec390,4)==1
        assert value(m,bp+0x48,4)==0xffffffff and value(m,bp+0x50,4)&1
        assert value(m,bp+0x4c,4)==(0x40008 if name=='dirty' else 0x40000)
        arg = pending['arguments'][0]
        if name=='dirty':
            assert value(m,SP-0x70)==buffers.DESC and value(m,SP-0x68)==bp
            assert B+0x81c5fec in target['trace'] and target['trace'].count(B+0x8185500)==2
            assert value(m,B+0xabec318)==value(m,THREAD+0x4a0,4)
            assert value(m,bp+0x50,4)&3==3 and value(m,SP-0xe0,16)==0
            assert pending['arguments'][:5]==[bp,B+0xabec310,0x11,B+0x70615f4,SP-0xe0]
        else:
            assert arg==bp and value(m,B+0xabec318)==0
        return
    assert value(m,obj+0x50)==value(m,obj+0x68)==0
    flags = value(before,obj+0x7c,4)&0xffbffbff
    if end==WAIT:
        assert value(m,obj+0x7c,4)==flags|4
        assert pending['arguments'][:4]==[obj+8,16,obj+2,0]
        assert value(m,obj+0x10,4)==0x4a0000 and value(m,THREAD+0x204,4)==1
        assert value(m,pager+4,4)==1 and value(m,SOURCE+0x78)==ubc
        return
    assert value(m,obj+0x7c,4)==flags and value(m,obj+0x10)==0x420000
    assert value(m,THREAD+0x204,4)==value(m,THREAD+0x1a8,4)==0
    if name=='extra-ref':
        assert value(m,SOURCE+0x78)==ubc and value(m,pager+4,4)==1
        assert pending['arguments'][0]==obj
    else:
        assert pending['arguments'][:2]==[ubc,0x100]
        assert value(m,pager+4,4)==value(m,SOURCE+0x78)==0
        assert value(m,SOURCE+0x58,2)==0xc004 and value(m,SOURCE+0xb4,4)==2


def run(args):
    args.output.mkdir(parents=True,exist_ok=True)
    lib = build(args.output)
    k = KC(args.kernel)
    words = select.source(k,args.output,SPANS)
    declared = callbacks(k)
    for name in args.cases:
        one(args,lib,words,declared,name)


if __name__=='__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-fsync/empty-file')
    p.add_argument('--pressure',type=Path,default=LIVE/'apfs-vnode-pressure/local')
    p.add_argument('--ops',type=Path,default=LIVE.parent/'vfs-vnode-ops-initialize')
    p.add_argument('--output',type=Path,default=LIVE/'vnode-cleanup')
    p.add_argument('--cases',nargs='+',choices=CASES,default=CASES)
    run(p.parse_args())
