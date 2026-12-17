"""Run the dispatched APFS VNOP_FSYNC on the mounted vnode under reclaim."""
import argparse
import copy
import ctypes as C
from pathlib import Path

import apfs_inode_read_check as inode
import apfs_name_select_check as select
import apfs_outer_lookup_check as outer
import apfs_source_create_check as source
import apfs_vnode_pressure_check as pressure
from apfs_hash_setup_check import ACTORS, B, Bus, KC, LIVE, Result, U
from apfs_name_select_check import INODE, SOURCE, THREAD, ctor, load, memory, prepare, save, value

SP = pressure.SP-0x2c0
LOCK = prepare.VOLUME+0x2010
RETURN, INIT, PANIC = B+0x819fac4,B+0x802d334,B+0x872d078
SPANS = [(0xa74df50,0xa74e010),(0x81d0fb0,0x81d0fd0),(0x81cff4c,0x81cff58),
         (0x815b5a0,0x815b5ac),(0x802dcbc,0x802dd54),(0x802e72c,0x802e8e0),
         (0xa7436d0,0xa7437d4),(0xa743b4c,0xa743d00),(0x81d10a4,0x81d10bc),
         (0x81979d8,0x8197a74),(0x8197b9c,0x8197bc4),(0x81d1104,0x81d1114),
         (0x802d334,0x802d3ac)]


def initial(parent,a):
    c = load(parent/f'{a}-input.json.gz')
    old = load(parent/f'{a}.json.gz')
    assert old['stop']==pressure.FSYNC and old['status']==4
    c.update(entry=pressure.FSYNC,blocks=old['blocks'],sp=SP)
    if a=='target':
        f = old['frame']
        assert f['sp']==SP
        c.update(registers=f['x'],initial_q=f['q'],initial_nzcv=f['nzcv']<<28)
    else:
        call = old['result']['pending']
        c['registers'][0],c['registers'][30] = call['arguments'][0],call['return_pc']
    assert c['registers'][0]==SP+0x20 and c['registers'][30]==RETURN
    m = memory(c['blocks'])
    assert value(m,LOCK)==value(m,LOCK+8)==0
    assert value(m,SP+0x28)==SOURCE and value(m,SOURCE+0xe0)==INODE
    return c


def reference(lib,c):
    def component(bus):
        r = Result()
        x = c['registers']
        if c['entry']==INIT:
            status = lib.apfs_inode_finish_reference(C.byref(bus),INIT,(U*31)(*x),
                                                       SP,7,C.byref(r))
        else:
            status = lib.apfs_fsync_reference(C.byref(bus),x[0],SP,x[30],7,C.byref(r))
        assert status==r.status
        return r
    return prepare.reference(lib,c,component=component)


def run(args):
    out = args.output
    out.mkdir(parents=True,exist_ok=True)
    words = select.source(KC(args.kernel),out,SPANS)
    lib = source.lookup_library(out)
    lib.apfs_fsync_reference.argtypes = [C.POINTER(Bus),U,U,U,C.c_uint,C.POINTER(Result)]
    cases = {a:initial(args.parent,a) for a in ACTORS}
    options = dict(private_end=SP,retired_stack=(SP,ctor.STACK+0x4000))
    outer.stage(out,'retained',cases,words,lib,reference,PANIC,pending=True,**options)

    # A separate software prerequisite call. Neither actor continues the
    # assertion branch. Both keep the actual argument record from vclean.
    init = copy.deepcopy(cases)
    for c in init.values():
        m = memory(c['blocks'])
        c.update(entry=INIT,explicit_init='volume lock using APFS rw group and attribute')
        c['registers'][:3] = [LOCK,value(m,B+0xae14cf0),value(m,B+0xae14ce0)]
        c['registers'][30] = ctor.END
    pair,m = outer.stage(out,'volume-rwinit',init,words,inode.build_records(out),
                         reference,ctor.END,**options)
    assert value(m,LOCK)==0x33000000 and value(m,LOCK+8)==0x420000
    assert value(m,value(m,B+0xae14cf0)+0x14,4)==7
    for a,c in cases.items():
        c.update(blocks=pair[a]['blocks'],explicit_init=init[a]['explicit_init'])
    sync(out,cases,words,lib,options)
    save(out/'checks.json',dict(origin=str(args.parent),explicit_init=hex(LOCK),
         empty_cluster=True,fsync_result=0,returned_to=hex(RETURN)))


def sync(out,cases,words,lib,options):
    pair,m = outer.stage(out,'empty-file',cases,words,lib,reference,RETURN,
                         stack_pcs=(B+0xa74370c,B+0x8197a18,B+0xa7437b0,B+0xa743ce0),
                         **options)
    f = pair['target']['frame']
    assert f['sp']==SP and f['x'][0]==pair['C']['result']['value']==0
    assert f['x'][19:31]==cases['target']['registers'][19:31]
    assert pair['C']['result']['returned']
    assert value(m,LOCK+8)==value(m,INODE+0x178)==0x420000
    assert value(m,THREAD+0x204,4)==value(m,THREAD+0x1a8,4)==0
    assert value(m,value(m,SOURCE+0x78)+0x38)==0
    assert value(m,SOURCE+0xb4,4)==2 and value(m,SOURCE+0x58,2)&4
    return pair


if __name__=='__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-vnode-pressure/local')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-fsync')
    run(p.parse_args())
