"""Run a mounted ordinary inode through vnode_initialize and back into APFS."""
import argparse
import ctypes as C
from pathlib import Path

import apfs_name_select_check as select
import apfs_hash_lookup_check as lookup
import apfs_outer_lookup_check as outer
import apfs_query_cache_check as names
import apfs_query_hit_check as hit
import apfs_query_register_check as register
import apfs_query_mount_check as object_mount
import apfs_zone_cache_check as zone
import apfs_source_link_check as link
import apfs_source_params_check as params
import vnode_mount_handoff_check as mount
import vnode_ubc_complete_check as complete
import vnode_ubc_initialize_check as ubc
from apfs_hash_setup_check import ACTORS, B, Bus, GLOBAL, KC, LIVE, Result, U
from apfs_name_select_check import INODE, SOURCE, THREAD, ctor, load, memory, prepare, put, save, value
from apfs_query_decode_check import HEAP, ZONE_START, declare
from apfs_query_publish_check import resume
from vnode_mount_handoff_check import MP

SP = params.SP
VFS_SP = SP-0xf0
RETURN = B+0xa742c64
NAME = params.NAME
PARAMS, SLOT = params.PARAMS, params.FP+0x10
BEGIN, READ_INODE = B+0xa7425cc, B+0xa79d774
AFTER_READ, DROP_INODE = B+0xa742774, B+0xa79dab8
LOOKUP_SPANS = hit.SPANS+register.SPANS+[
    (0xa7425cc,0xa7426ac),(0xa7426ac,0xa742774),(0xa79c450,0xa79c4ac),
    (0xa742d58,0xa742e50),(0xa742774,0xa7429bc),(0xa79c4ac,0xa79c508),
    (0xa7e8bb0,0xa7e8cfc),(0xa7e7bd4,0xa7e7c80),(0xa7e7cc0,0xa7e7d4c),
    (0x802bd6c,0x802bd98),(0x802c9d8,0x802ca00),(0xa816bc0,0xa816ca8),
    (0xa76ccb8,0xa76cda8)]


def lookup_library(out):
    lib = lookup.build(out)
    lib.apfs_source_lookup_reference.argtypes = [
        C.POINTER(Bus),U,C.POINTER(U),U,C.c_uint,C.POINTER(Result)]
    return lib


def lookup_reference(lib,c):
    def component(bus):
        r = Result()
        status = lib.apfs_source_lookup_reference(C.byref(bus),c['entry'],
            (U*31)(*c['registers']),c['sp'],7,C.byref(r))
        assert status==r.status
        return r
    return prepare.reference(lib,c,component=component)


def caller(c):
    m = memory(c['blocks'])
    x = [0]*31
    x[0],x[4],x[5],x[7] = prepare.VOLUME,params.CN,value(m,INODE+8),params.SLOT
    x[19:30] = list(range(0x110,0x11b))
    x[30] = ctor.END
    c.update(entry=BEGIN,registers=x,sp=SLOT)


def bucket(m):
    index = (value(m,INODE+8,4)+value(m,INODE+0x28,4))&value(m,GLOBAL+0xd44,4)
    return value(m,GLOBAL+0xd48)+8*index


def reserve(args,k,lib,words):
    cases = {}
    for a in ACTORS:
        c = load(args.parent/f'{a}-input.json.gz')
        lookup.attach_buckets(c,args.setup,a)
        declare(c,k,register.VIEW+0x28,4)
        declare(c,k,hit.DROP_POLICY,4)
        register.inventory(c)
        caller(c)
        cases[a] = c
    _,m = outer.stage(args.output,'reserve',cases,words,lib,lookup_reference,
                      READ_INODE,private_end=SP,pending=True)
    assert value(m,bucket(m))==SP+0x68 and value(m,SP+0x80)==bucket(m)
    assert value(m,SP+0x98)==register.publish.GATE and value(m,register.publish.GATE)==THREAD
    assert value(m,SP+0x94,4)==0x22 and value(m,THREAD+0x204,4)==0
    assert value(m,params.SLOT)==0 and value(m,SLOT)==SOURCE


def inode_result(args,a,links):
    c = load(args.output/'reserve'/f'{a}-input.json.gz')
    row = load(args.output/'reserve'/f'{a}.json.gz')
    call = row['pending'][-1] if a=='target' else row['result']['pending']
    assert call['target']==READ_INODE and call['return_pc']==AFTER_READ
    c.update(blocks=row['blocks'],entry=AFTER_READ,sp=SP,inode_read_boundary=hex(READ_INODE),
             supplied_link_count=links)
    m = memory(c['blocks'])
    assert value(m,INODE+0x70,4)==0 and value(m,INODE+8)==value(m,SP+0x70)
    if links:
        put(c,INODE+0x70,links,4)
    if a=='target':
        frame = row['frame']
        c.update(registers=frame['x'],initial_q=frame['q'],initial_nzcv=frame['nzcv']<<28)
    else:
        # Saved carriers from the caller prologue, including its ninth argument.
        x = c['registers']
        x[19:29] = [x[4],x[0],x[1],value(m,SLOT),x[6],x[7],x[5],PARAMS,x[3],x[2]]
        x[29] = params.FP
    c['registers'][0] = INODE
    c['registers'][30] = AFTER_READ
    return c


def after_read(args,lib,words):
    unlinked = {a:inode_result(args,a,0) for a in ACTORS}
    _,m = outer.stage(args.output,'unlinked',unlinked,words,lib,lookup_reference,
                      DROP_INODE,private_end=SP,pending=True)
    assert value(m,INODE+0x20)==value(m,SOURCE+0xe0)==0 and value(m,SLOT)==SOURCE
    linked = {a:inode_result(args,a,1) for a in ACTORS}
    _,m = outer.stage(args.output,'ordinary',linked,words,lib,lookup_reference,
                      params.ENTRY,private_end=SP,stack_pcs={B+0xa7e8bd4,B+0xa7e7c6c,B+0xa7e8be8})
    assert value(m,prepare.VOLUME+0x338)==0 and value(m,bucket(m))==SP+0x68


def parameters(args,k):
    out = args.output
    cases = {a:resume(out/'ordinary',a,params.ENTRY,SP) for a in ACTORS}
    cases['C']['registers'][21] = cases['C']['registers'][0]
    for c in cases.values():
        m = memory(c['blocks'])
        assert c['registers'][25]==value(m,SP+0x70)==value(m,INODE+8)
        assert value(m,SP+0x90,4)==value(m,INODE+0x28,4)
        assert value(m,INODE+0x70,4)==1
    dest = out/'params'
    dest.mkdir(exist_ok=True)
    words = select.source(k,dest,params.SPANS)
    outer.stage(out,'params',cases,words,params.build(dest),params.reference,
                params.END,private_end=SP,pending=True)


def entry(parent,a):
    c = load(parent/f'{a}-input.json.gz')
    result = load(parent/f'{a}.json.gz')
    assert result['stop']==B+0x81a9158
    c.update(entry=result['stop'],blocks=result['blocks'])
    if a=='target':
        f = result['frame']
        assert f['sp']==SP
        c.update(registers=f['x'],initial_q=f['q'],initial_nzcv=f['nzcv']<<28)
    else:
        call = result['result']['pending']
        x = c['registers']
        x[:4] = call['arguments'][:4]
        x[30] = call['return_pc']
        # A742C28 and A742C40 on the supplied-name path.
        x[23],x[28],x[26] = 0,0,INODE+0xa0
    x = c['registers']
    assert x[:4]==[0,0x58,PARAMS,SLOT] and x[30]==RETURN
    assert x[21]==INODE and x[24]==params.SLOT and x[26]==INODE+0xa0
    m = memory(c['blocks'])
    assert value(m,PARAMS)==MP and value(m,PARAMS+0x20)==INODE
    assert value(m,SLOT)==SOURCE and value(m,SOURCE+0xe0)==value(m,INODE+0x20)==0
    assert value(m,SOURCE+0x70,2)==8 and value(m,SOURCE+0x58,2)==0x10
    assert value(m,SOURCE+0x78)==0
    assert c['stock_vnode']['vid']==value(m,SOURCE+0x74,4)
    return c


def check_source(m):
    assert value(m,SOURCE+0xe0)==INODE and value(m,SOURCE+0x70,2)==1
    assert value(m,SOURCE+0xd0)==value(m,B+0xae14dd8)!=0
    assert value(m,INODE+0xac,4)==value(m,THREAD+0x4a0,4)!=0
    assert value(m,THREAD+0x204,4)==1 and value(m,THREAD+0x1a8,4)==0
    assert value(m,MP+0x8f8)==prepare.VOLUME and value(m,prepare.VOLUME+0x370)==MP


def initialize(args,k):
    dest = args.output/'initialize'
    dest.mkdir(exist_ok=True)
    cases = {a:entry(args.output/'params',a) for a in ACTORS}
    assert cases['target']['registers'][19:31]==cases['C']['registers'][19:31]
    words = select.source(k,dest,mount.PREFIX)
    _,m = outer.stage(args.output,'initialize',cases,words,select.build(dest),prepare.reference,
                      mount.publish.END,private_end=SP)
    check_source(m)
    assert value(m,SLOT)==value(m,INODE+0x20)==0
    assert value(m,SOURCE+0x58,2)==0


def objects(args,k,lib):
    out = args.output
    cases = {a:ubc.start(out/'initialize',a,None,stack=VFS_SP,vnode_address=SOURCE) for a in ACTORS}
    for c in cases.values():
        if B+0xab4d000 not in memory(c['blocks']):
            declare(c,k,B+0xab4d000,8)
    declarations = ubc.declarations(k)
    stocked = cases['C'].get('decoded_inode',False)
    if stocked:
        for c in cases.values():
            old = memory(c['blocks'])
            for b in declarations:
                if b['address']==B+0x700da10:
                    assert value(old,b['address'])==int.from_bytes(bytes.fromhex(b['data']),'little')
                else:
                    assert b['address'] not in old
                    c['blocks'].append(b)
            ubc.page_interval(c)
            object_mount.stock_objects(c,storage_offset=0)
    words = select.source(k,out,ubc.SPANS+zone.SPANS if stocked else ubc.SPANS)
    state = ubc.State()
    def reference(library,c):
        return ubc.reference(library,c,state,profile=15 if stocked else 7)
    pair = {}
    for step in (ubc.STAGES[-1:] if stocked else ubc.STAGES):
        name,_,_,_,_,pc,missing,width = step
        if pair:
            for a,c in cases.items():
                ubc.resume(c,pair[a],step,declarations,a,stack=VFS_SP)
        # The mount exists before vnode creation. Follow the live mount
        # flags read directly to 81A4054 instead of requiring a handoff.
        if name=='object':
            pc,missing = 0x81a4054,None
        pair,m = outer.stage(out,name,cases,words,lib,reference,B+pc,private_end=SP,
                             missing=(B+missing,width) if missing else None,stack_pcs=ubc.STACK_PCS)
        check_source(m)
        assert value(m,SLOT)==value(m,INODE+0x20)==0
    assert state.vnode==SOURCE and state.stack==VFS_SP and pair['C']['result']['ubc_returned']
    if stocked:
        for item in cases['C']['ubc_inventory']:
            assert getattr(state,item['name'])==item['storage']
            assert value(m,item['stats'])==item['size'] and value(m,item['stats']+8)==0
            assert value(m,item['cache']+4,2)==value(m,item['items'])==0
    assert value(m,SOURCE+0x78)==state.ubc and value(m,state.ubc+0x10)==SOURCE
    assert value(m,state.ubc)==value(m,state.object+0x50)==state.pager
    assert value(m,state.pager+0x18)==SOURCE and value(m,state.ubc+8)==state.object
    assert value(m,state.ubc+0x20)==value(m,PARAMS+0x40)==state.filesize


def queued(m):
    check_source(m)
    assert value(m,SLOT)==SOURCE and value(m,INODE+0x20)==0
    assert value(m,MP+0x40)==SOURCE and value(m,MP+0x48)==SOURCE+0x20
    assert value(m,SOURCE+0xd8)==MP and value(m,SOURCE+0x28)==MP+0x40
    assert value(m,SOURCE+0x54,4)&0x80000 and value(m,MP+0x10,4)==1


def enqueue(args,k,lib):
    out = args.output
    cases = {a:load(out/'object'/f'{a}-input.json.gz') for a in ACTORS}
    results = {a:load(out/'object'/f'{a}.json.gz') for a in ACTORS}
    target,own = mount.resume_inputs(out/'initialize',cases,results,results)
    state = ubc.State(**results['C']['state'])
    def reference(library,c):
        return ubc.reference(library,c,state)
    dest = out/'queue'
    dest.mkdir(exist_ok=True)
    words,decoded = select.source(k,dest,mount.TAIL)
    extra,ops,receipt = mount.associate.bind(k)
    words.update(extra)
    decoded.update(ops)
    save(dest/'insmntque-source.json',receipt)
    _,m = outer.stage(out,'queue',dict(target=target,C=own),(words,decoded),lib,reference,
                      B+0x8189944,private_end=SP,pending=True)
    queued(m)


def insert_name(args,k):
    calls = {}
    for a in ACTORS:
        c = names.cache.caller(args.output/'queue',a,name=NAME,stack=VFS_SP,
                               name_address=SP+0x400,vnode=SOURCE)
        names.add_table(c,args.table,a)
        declare(c,k,B+0x7fc6800,32)
        if not c.get('decoded_inode'):
            for address,n in [(HEAP,8),(HEAP+0x10,1)]:
                declare(c,k,address,n)
            ctor.add(c,HEAP+0x16,2)
            put(c,HEAP+0x16,ZONE_START,2)
        c.update(explicit_data_heap_start=ZONE_START)
        calls[a] = c
    names.populate(args.output/'cache',k,calls,NAME,queued)


def finish_vfs(args,k,lib):
    out = args.output
    lib.vnode_ubc_complete_reference.argtypes = [
        C.POINTER(Bus),C.POINTER(U),U,C.c_uint,C.POINTER(ubc.State),C.POINTER(U),C.POINTER(ubc.Result)]
    state = ubc.State(**load(out/'queue/C.json.gz')['state'])
    def reference(library,c):
        return complete.reference(library,c,state)
    parent = argparse.Namespace(parent=out/'cache')
    cases = {a:complete.inputs(k,parent,a,0,0,prefix=out/'initialize',stack=VFS_SP,
                               vnode=SOURCE,return_pc=RETURN) for a in ACTORS}
    dest = out/'return'
    dest.mkdir(exist_ok=True)
    words = select.source(k,dest,complete.SPANS)
    pair,m = outer.stage(out,'return',cases,words,lib,reference,RETURN,private_end=SP)
    frame = pair['target']['frame']
    assert frame['x'][0]==pair['C']['result']['value']==0 and frame['sp']==SP
    assert frame['x'][19:30]==load(out/'initialize/target-input.json.gz')['registers'][19:30]
    queued(m)
    assert value(m,SOURCE+0xb8)==names.BUFFER


def finish_apfs(args,k):
    out = args.output
    cases = {a:resume(out/'return',a,RETURN,SP) for a in ACTORS}
    saved = load(out/'initialize/C-input.json.gz')['registers']
    cases['C']['registers'][19:30] = saved[19:30]
    dest = out/'link'
    dest.mkdir(exist_ok=True)
    words = select.source(k,dest,link.FINISH_SPANS)
    pair,m = outer.stage(out,'link',cases,words,link.build(dest),link.finish_reference,
                         link.END,private_end=SP)
    check_source(m)
    assert value(m,params.SLOT)==value(m,SLOT)==value(m,INODE+0x20)==SOURCE
    assert value(m,SOURCE+0x72,2)==25 and value(m,SOURCE+0xd8)==MP
    assert value(m,SOURCE+0x74,4)==cases['C']['stock_vnode']['vid']
    assert value(m,SOURCE+0x64,4)==1 and value(m,SOURCE+0xb8)==names.BUFFER
    save(dest/'binding.json',dict(parent=str(args.parent),name=NAME.decode(),source=hex(SOURCE),
         vid=value(m,SOURCE+0x74,4),flags=hex(value(m,SOURCE+0x54,4)),inode=hex(INODE),
         slot=hex(params.SLOT),ubc=hex(value(m,SOURCE+0x78)),mount=hex(MP),inode_lock_held=True,
         raw_ubc_pager_object=not cases['C'].get('ubc_inventory'),stop=hex(pair['target']['stop'])))


def check_return(pair,m,inode_charge=0):
    frame = pair['target']['frame']
    assert frame['sp']==SLOT and frame['x'][0]==pair['C']['result']['value']==0
    assert frame['x'][19:30]==list(range(0x110,0x11b)) and pair['C']['result']['returned']
    assert value(m,params.SLOT)==SOURCE and value(m,SOURCE+0xe0)==INODE
    assert value(m,INODE+0x20)==SOURCE and value(m,bucket(m))==INODE
    assert value(m,MP+0x10,4)==1 and value(m,MP+0x40)==SOURCE
    assert value(m,THREAD+0x204,4)==value(m,THREAD+0x1a8,4)==0
    assert value(m,INODE+0xac,4)==value(m,register.publish.GATE)==0
    assert value(m,register.data.ACCOUNT)==9272+32+inode_charge


def publish_and_hit(args,lib,words):
    out = args.output
    cases = {a:resume(out/'link',a,link.END,SP) for a in ACTORS}
    decoded = cases['C'].get('decoded_inode',False)
    inode_charge = 0x1a8 if decoded else 0
    pair,m = outer.stage(out,'replace',cases,words,lib,lookup_reference,ctor.END,private_end=SP)
    check_return(pair,m,inode_charge)
    assert value(m,INODE+0x18)==bucket(m)
    assert value(m,SP+0x78)==value(m,SP+0x80)==value(m,SP+0x98)==0
    assert value(m,INODE+0x30)==register.publish.GATE and value(m,SOURCE+0x64,4)==1
    for a,c in cases.items():
        c.update(blocks=pair[a]['blocks'])
        caller(c)
        put(c,SLOT,0)
        put(c,params.SLOT,0)
    pair,m = outer.stage(out,'hit',cases,words,lib,lookup_reference,ctor.END,private_end=SP)
    check_return(pair,m,inode_charge)
    assert value(m,SOURCE+0x64,4)==2
    assert value(m,SOURCE+0x5b,1)==1 and value(m,SOURCE+0xb4,4)==1
    save(out/'checks.json',dict(bucket=hex(bucket(m)),gate=hex(register.publish.GATE),
         vid=value(m,SOURCE+0x74,4),iocount=[1,2],first_errno=0,second_errno=0,
         pending_inode_read=None if decoded else hex(READ_INODE),resume=hex(AFTER_READ),links=1,
         zero_links_stop=None if decoded else hex(DROP_INODE),inode_lock_held=False,
         decoded_inode=decoded,apfs_bytes=value(m,register.data.ACCOUNT)))


def run(args):
    k = KC(args.kernel)
    args.output.mkdir(parents=True,exist_ok=True)
    directory = args.output/'lookup'
    directory.mkdir(exist_ok=True)
    hash_lib = lookup_library(directory)
    words = select.source(k,directory,LOOKUP_SPANS)
    reserve(args,k,hash_lib,words)
    after_read(args,hash_lib,words)
    parameters(args,k)
    initialize(args,k)
    lib = ubc.build(args.output)
    objects(args,k,lib)
    enqueue(args,k,lib)
    insert_name(args,k)
    finish_vfs(args,k,lib)
    finish_apfs(args,k)
    publish_and_hit(args,hash_lib,words)


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel',type=Path,default=select.KERNEL)
    parser.add_argument('--parent',type=Path,default=LIVE/'apfs-source-params/create')
    parser.add_argument('--setup',type=Path,default=LIVE/'apfs-hash-setup')
    parser.add_argument('--table',type=Path,default=LIVE/'vfs-string-cache/table')
    parser.add_argument('--output',type=Path,default=LIVE/'apfs-source-vnode')
    run(parser.parse_args())
