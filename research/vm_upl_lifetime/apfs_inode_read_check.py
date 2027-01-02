"""Ordinary inode query on the mounted APFS caller's still-reserved hash node."""
import argparse
import ctypes as C
from functools import partial
from pathlib import Path
import struct
import subprocess

import apfs_name_select_check as select
import apfs_outer_lookup_check as outer
import apfs_query_check as query
import apfs_query_leaf_check as leaf
import apfs_query_return_check as returns
import apfs_query_drop_check as drop
import apfs_zone_cache_check as zone
import apfs_release_check as allocator
import apfs_source_create_check as source
from apfs_hash_setup_check import ACTORS, B, Bus, HERE, KC, LIVE, Result, U
from apfs_name_select_check import INODE, SOURCE, THREAD, ctor, load, memory, prepare, put, save, value
from apfs_query_decode_check import HEAP, ZONE_START, declare
from apfs_query_check import ROOT, REF
from apfs_source_create_check import SP, READ_INODE, AFTER_READ

FRAME = SP-0xb0
ITER = FRAME-0x2a0
CONTEXT = FRAME+0x38
CALLBACK = B+0xa7a0c78
REQUEST = B+0x85ed4c4
BUFFER = B+0x19300000
SEARCH = ITER-0x180
CONTINUE = B+0xa79e0a4
WALK = leaf.SPANS+[(0xa79e0a4,0xa79e0e0),(0xa7e1b68,0xa7e1c40),
                   (0xa7a0388,0xa7a03e0),(0xa7e13bc,0xa7e14fc),
                   (0xa79e400,0xa79e49c),(0xa7a0ae8,0xa7a0bdc)]
PREFIX = [(0xa79d774,0xa79d804),(0xa79df48,0xa79e0a4)]
PREFIX_STACK = (0xa79d77c,0xa79d780,0xa79d784,0xa79d788,
                0xa79d79c,0xa79d7b8,0xa79d7bc,0xa79d7c0,0xa79d7c8,0xa79d7cc,
                0xa79df88,0xa79df8c,0xa79df90,0xa79df98,0xa79df9c,0xa79dfb0,
                0xa79dfb4,0xa79dfcc,0xa79f26c,0xa79e000,0xa79e040,0xa79e048,
                0xa79e08c,0xa79e090,0xa79e094)


def request_input(parent,actor,k,guard):
    c = load(parent/f'{actor}-input.json.gz')
    row = load(parent/f'{actor}.json.gz')
    call = row['pending'][-1] if actor=='target' else row['result']['pending']
    assert call['target']==READ_INODE and call['return_pc']==AFTER_READ
    blocks = [b for b in row['blocks'] if b['address']!=INODE]
    assert len(blocks)==len(row['blocks'])-1
    c.update(entry=READ_INODE,sp=SP,blocks=blocks,origin=str(parent),old_inode_removed=True)
    if actor=='target':
        f = row['frame']
        assert f['sp']==SP
        c.update(registers=f['x'],initial_q=f['q'],initial_nzcv=f['nzcv']<<28)
    else:
        x = c['registers']
        x[19:29] = [x[4],x[0],x[1],value(memory(blocks),source.SLOT),x[6],x[7],
                    x[5],source.PARAMS,x[3],x[2]]
        x[29],x[30] = source.params.FP,AFTER_READ
        x[:4] = call['arguments'][:4]
    assert c['registers'][:4]==[prepare.VOLUME,0x12345,0,SP+0xec]
    c['blocks'].extend(guard)
    declare(c,k,B+0xa79f51c,4)
    ctor.add(c,ROOT,0x200)
    ctor.add(c,REF,8)
    put(c,prepare.VOLUME+0x20b0,ROOT)
    put(c,ROOT+0x18,REF)
    put(c,ROOT+0xe4,4096,4)
    c.update(tree_input='explicit cached tree, 4096-byte nodes, variable key length')
    return c


def request(args,k,lib):
    guard = leaf.fixture(k)[:2]
    cases = {a:request_input(args.parent,a,k,guard) for a in ACTORS}
    directory = args.output/'request'
    directory.mkdir(exist_ok=True)
    words = select.source(k,directory,PREFIX+query.SPANS)
    pair,m = outer.stage(args.output,'request',cases,words,lib,query.reference,REQUEST,
        private_end=SP,stack_pcs={B+p for p in PREFIX_STACK},pending=True)
    assert pair['target']['frame']['sp']==ITER
    assert pair['C']['result']['pending']['arguments'][0]==912
    assert value(m,ITER+0x58)==value(m,ITER+0x50)==ROOT and value(m,REF)==1<<40
    assert value(m,ITER+0x68)==CALLBACK and value(m,ITER+0x70)==CONTEXT
    assert value(m,ITER+0x78)==value(m,CONTEXT+16)==value(m,SP+0x70)==0x12345
    assert value(m,CONTEXT+8)==0 and INODE not in m
    assert value(m,FRAME)==FRAME+0x58 and value(m,FRAME+8,4)==0x200


def stage(args,name,cases,words,lib,end,stack=(),*,ref=query.reference,pending=False):
    return outer.stage(args.output,name,cases,words,lib,ref,end,private_end=SP,
                       stack_pcs={B+p for p in stack},pending=pending)


def inode_leaf(c,k):
    # A compact, variable-length root with both neighbours present. The
    # query carries an untyped lower bound; leaf keys carry the inode tag.
    for addr in (0xa7a05f4,0xa7a0600):
        declare(c,k,B+addr,4)
    ctor.add(c,leaf.CONTEXT,0x80)
    ctor.add(c,leaf.NODE,4096)
    end = leaf.NODE+4096-40
    for addr,n,v in [(ROOT+8,8,leaf.CONTEXT),(ROOT+0x24,2,13),(leaf.CONTEXT+0x24,2,13),
                     (ROOT+0xb0,8,0x33000000),(ROOT+0xba,2,0x42),(ROOT+0xc0,8,leaf.NODE),
                     (ROOT+0xc8,8,leaf.TOC),(ROOT+0xd0,8,leaf.KEYS),(ROOT+0xd8,8,end),
                     (ROOT+0x100,8,B+0xa7a3c40),(ROOT+0x30,4,4096),(leaf.NODE+0x20,2,3),
                     (leaf.NODE+0x24,4,3),(leaf.NODE+0x2a,2,leaf.KEYS-leaf.TOC),
                     (leaf.NODE+0x2c,2,24),(leaf.NODE+0x2e,2,end-3*96-leaf.KEYS-24)]:
        put(c,addr,v,n)
    for i,oid in enumerate((0x12344,0x12345,0x12346)):
        body = bytearray(0x5c)
        struct.pack_into('<QQ',body,0,2,oid)
        struct.pack_into('<Q',body,0x30,0x8000)
        struct.pack_into('<I',body,0x38,1)
        struct.pack_into('<H',body,0x50,0x81a4)
        offset = 96*(i+1)
        entry = struct.pack('<HHHH',8*i,8,offset,len(body))
        put(c,leaf.TOC+i*8,int.from_bytes(entry,'little'))
        put(c,leaf.KEYS+i*8,(3<<60)|oid)
        put(c,end-offset,int.from_bytes(body,'little'),len(body))
    c['inode_fixture'] = '3 explicit type-3 records, linked regular files, no xfields'


def scratch_input(parent,a,k):
    c = load(parent/f'{a}-input.json.gz')
    row = load(parent/f'{a}.json.gz')
    assert row['stop']==REQUEST
    c.update(entry=REQUEST,sp=ITER,blocks=row['blocks'],native_zone_inventory=False)
    for address,n in [(HEAP,8),(HEAP+0x10,1),(HEAP+0x14,2)]:
        declare(c,k,address,n)
    root = B+0x16d00000
    for addr,n,v in [(HEAP+0x16,2,ZONE_START),(B+0x79d3b18,8,root),
                     (B+0x79d3ab0,8,BUFFER),(B+0x79d3ab8,8,BUFFER+0x4000),
                     (B+0x79d67b8,2,8),(allocator.IO_BYTES,8,0)]:
        ctor.add(c,addr,n)
        put(c,addr,v,n)
    allocator.zone(c,root,11,BUFFER,1024)
    ctor.add(c,BUFFER,1024)
    put(c,query.free.CACHE+11*0x100+4,1,2)
    put(c,query.free.SLOTS+11*0x1000+0x100,BUFFER)
    if a=='target':
        f = row['frame']
        c.update(registers=f['x'],initial_q=f['q'],initial_nzcv=f['nzcv']<<28)
    else:
        x = c['registers']
        x[19:30] = [0,0x200,0,value(memory(c['blocks']),prepare.VOLUME+0xf8),
                    8,FRAME+0x68,row['result']['pending']['arguments'][0],source.PARAMS,
                    FRAME+0x58,0,ITER+0x290]
        x[0],x[30] = x[25],CONTINUE
    assert c['registers'][0]==912 and c['registers'][30]==CONTINUE
    return c


def scratch(args,k):
    directory = args.output/'scratch'
    directory.mkdir(exist_ok=True)
    spans = [(0x85ed4c4,0x85ed510),(0x8026c54,0x8026e40)]+zone.SPANS
    words = select.source(k,directory,spans)
    parent = args.request or args.output/'request'
    cases = {a:scratch_input(parent,a,k) for a in ACTORS}
    pair,m = stage(args,'scratch',cases,words,select.build(directory),CONTINUE,
                   ref=partial(prepare.reference,profile=15))
    assert pair['target']['frame']['x'][0]==pair['C']['result']['value']==BUFFER
    allocator.check_stocked_zone(m,11,BUFFER,1024)
    assert value(m,allocator.IO_BYTES)==912


def walk(args,k,lib,*,scratch_parent=None,leaf_builder=inode_leaf):
    dest = args.output/'walk'
    dest.mkdir(exist_ok=True)
    words = select.source(k,dest,WALK)
    parent = scratch_parent or args.output/'scratch'
    cases = {a:source.resume(parent,a,CONTINUE,ITER) for a in ACTORS}
    for c in cases.values():
        leaf_builder(c,k)
    pair,m = stage(args,'walk',cases,words,lib,leaf.SEARCH,
        leaf.ARG_PCS+(0xa79e0c0,0xa7e1bec,0xa7e1190,0xa7e10d0))
    assert value(m,REF)==2<<40 and value(m,THREAD+0x204,4)==1
    for a,c in cases.items():
        c.update(entry=leaf.SEARCH,sp=SEARCH,blocks=pair[a]['blocks'])
        if a=='target':
            f = pair[a]['frame']
            assert f['sp']==SEARCH
            c.update(registers=f['x'],initial_q=f['q'],initial_nzcv=f['nzcv']<<28)
        else:
            c['registers'][:5] = [ROOT,FRAME+0x68,8,SEARCH+0x44,SEARCH+0x40]
            c['registers'][30] = leaf.RETURN
        assert c['registers'][:5]==[ROOT,FRAME+0x68,8,SEARCH+0x44,SEARCH+0x40]
    pair,m = stage(args,'search',cases,words,lib,leaf.RETURN,
                   (0xa7a0354,0xa7a3cd8,0xa7d9e24,0xa7d9e3c))
    assert value(m,SEARCH+0x44,4)==1 and value(m,SEARCH+0x40,4)==0


ITEM_PCS = (0xa7d84a0,0xa7d84ac,0xa7d74d4,0xa7d7514,0xa79e464,0xa79e468,
            0xa79e46c,0xa7a0b14,0xa7a0b18,0xa7a0b98,0xa7a0ba4,0xa7a0b54)
ALLOC = B+0x808de20
DECODE = B+0xa79f87c
NEXT = B+0xa79e47c
END_SCAN = B+0xa79e588
FREE = B+0x85ed510
POST_FREE = B+0xa79e11c
FINISH = B+0xa79d804
RECORD = [(0xa7a0c78,0xa7a0d10),(0xa79f53c,0xa79f5dc),(0xa79f61c,0xa79f628),
          (0xa79f768,0xa79f774),(0xa79f7a4,0xa79f7d4),(0xa79f86c,0xa79f8d0),
          (0xa79fc3c,0xa79fc8c),(0xa79fce8,0xa79fd84)]
TAIL = [(0xa79e0e0,0xa79e128),(0xa79e588,0xa79e594),(0xa79e5cc,0xa79e654)]
FINISH_CODE = [(0xa79d804,0xa79dab0),(0x802d334,0x802d3b4),(0x802bbfc,0x802bc50),
               (0xa7e8bb0,0xa7e8cfc),(0xa7e7bd4,0xa7e7d4c),
               (0x802bd6c,0x802bd98),(0x802c9d8,0x802ca00)]


def continuation(args,folder,entry,sp):
    cases = {a:source.resume(args.output/folder,a,entry,sp) for a in ACTORS}
    return cases,cases['C']['registers']


def dispatch(args,words,lib,*,missing=False):
    cases,x = continuation(args,'search',leaf.RETURN,SEARCH)
    x[21],x[26],x[27] = ROOT+0xc0,ROOT,FRAME+0x58
    pcs = ITEM_PCS+leaf.READ_PCS+(0xa7e13d8,0xa7e13e0,0xa7e13f4,0xa7e1c18,
        0xa7e1c20,0xa79e40c,0xa79e410,0xa79e414,0xa79e418,0xa79e41c,0xa79e420)
    pair,m = stage(args,'dispatch',cases,words,lib,END_SCAN if missing else CALLBACK,pcs)
    if missing:
        assert pair['target']['frame']['x'][0]==pair['C']['result']['value']==0x80000000
        assert value(m,CONTEXT+8)==0 and INODE not in m
        return
    callback = pair['C']['result']['pending']
    assert pair['target']['frame']['x'][:5]==callback['arguments'][:5]
    assert callback['arguments'][1:4:2]==[8,0x5c] and callback['arguments'][4]==CONTEXT
    assert value(m,callback['arguments'][0])==(3<<60)|0x12345
    assert value(m,FRAME+0x60)==ROOT and value(m,ITER+0xa0,4)==1


def build_records(out):
    so = out/'inode.so'
    subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',
                    str(HERE/'apfs_inode_record.c'),str(HERE/'apfs_inode_finish.c'),
                    '-o',str(so)],check=True)
    lib = C.CDLL(str(so.resolve()))
    for fn in (lib.apfs_inode_record_reference,lib.apfs_inode_finish_reference):
        fn.argtypes = [C.POINTER(Bus),U,C.POINTER(U),U,C.c_uint,C.POINTER(Result)]
    return lib


def reference(lib,c):
    fn = lib.apfs_inode_finish_reference if c['entry']==FINISH else lib.apfs_inode_record_reference
    def component(bus):
        r = Result()
        status = fn(C.byref(bus),c['entry'],(U*31)(*c['registers']),c['sp'],7,C.byref(r))
        assert status==r.status
        return r
    return prepare.reference(lib,c,component=component)


def decode(args,k,words,lib,records):
    cases,x = continuation(args,'dispatch',CALLBACK,ITER)
    call = load(args.output/'dispatch/C.json.gz')['result']['pending']
    x[:5] = call['arguments'][:5]
    x[19:31] = [0,0x200,0,0,8,ROOT,912,BUFFER,1,x[0],ITER+0x290,call['return_pc']]
    for c in cases.values():
        for pc in (0xa7a028c,0xa7a02c4,0xa7a0310):
            declare(c,k,B+pc,4)
        ctor.stock_node(c,INODE)
    record_words = tuple({pc:v for pc,v in table.items() if pc!=ALLOC} for table in words)
    pair,_ = stage(args,'record',cases,record_words,records,ALLOC,
        (0xa7a0c94,0xa7a0cbc,0xa79f554,0xa79f558),ref=reference,pending=True)
    for a,c in cases.items():
        c.update(entry=ALLOC,sp=ITER-0xb0,blocks=pair[a]['blocks'])
        if a=='target':
            f = pair[a]['frame']
            assert f['sp']==c['sp']
            c.update(registers=f['x'],initial_q=f['q'],initial_nzcv=f['nzcv']<<28)
        else:
            x[20],x[21],x[23],x[26] = x[2],x[3],x[0],0x1a8
            x[0],x[30] = pair[a]['result']['pending']['arguments'][0],DECODE
    pair,m = stage(args,'allocate',cases,words,lib,DECODE)
    pool = cases['C']['fsnode_inventory']
    assert value(m,pool['stats'])==432 and value(m,pool['cache']+4,2)==value(m,pool['slots'])==0
    assert pair['target']['frame']['x'][0]==pair['C']['result']['value']==INODE
    decode_allocated(args,words,records)


def decode_allocated(args,words,records,*,cases=None):
    if cases is None:
        cases,_ = continuation(args,'allocate',DECODE,ITER-0xb0)
    pair,m = stage(args,'decode',cases,words,records,NEXT,
        (0xa79f584,0xa79f588,0xa7a0cc4,0xa7a0cfc),ref=reference)
    assert pair['target']['frame']['x'][0]==pair['C']['result']['value']==0
    assert value(m,CONTEXT+8)==INODE and value(m,INODE+8)==value(m,SP+0x70)
    assert value(m,INODE+0x70,4)==1 and value(m,INODE+0x88,2)==0x81a4
    assert value(m,query.data.ACCOUNT)==9304+912+424


def release(args,k,words,lib,*,missing=False,decoded_from='decode'):
    if missing:
        cases,x = continuation(args,'dispatch',END_SCAN,ITER)
        saved = load(args.output.parent/'walk/C-input.json.gz')['registers']
        x[19:30] = saved[19:30]
        x[26] = saved[0]
    else:
        cases,x = continuation(args,decoded_from,NEXT,ITER)
        caller = 'record' if decoded_from=='decode' else decoded_from
        x[19:31] = load(args.output/caller/'C-input.json.gz')['registers'][19:31]
        assert x[19:31]==cases['target']['registers'][19:31]
    expected = 9304 if missing else 9728
    pair,m = stage(args,'next',cases,words,lib,FREE,ITEM_PCS+(0xa79e0f0,),pending=True)
    assert pair['C']['result']['pending']['arguments'][:2]==[BUFFER,912]
    assert value(m,REF)==1<<40 and value(m,THREAD+0x204,4)==0
    assert value(m,query.data.ACCOUNT)==expected
    for a,c in cases.items():
        c.update(entry=FREE,blocks=pair[a]['blocks'],opaque_return_pac=True,
                 unicorn_cpu_model=3,boundaries=[],
                 cpu_profile=dict(dczid_el0=4,zva_el1_allowed=True,native_observation=False))
        if a=='target':
            f = pair[a]['frame']
            assert f['sp']==ITER
            c.update(registers=f['x'],initial_q=f['q'],initial_nzcv=f['nzcv']<<28)
        else:
            x[23],x[28] = pair[a]['result']['value'],0
            x[:2] = pair[a]['result']['pending']['arguments'][:2]
            x[30] = POST_FREE
    dest = args.output/'free'
    dest.mkdir(exist_ok=True)
    free_words = select.source(k,dest,allocator.SPANS)
    def zva(c,*code):
        return query.free.zva_original(c,*code,end=POST_FREE)
    pair,m = outer.stage(args.output,'free',cases,free_words,allocator.build(dest),
                         allocator.reference,POST_FREE,private_end=SP,original=zva)
    allocator.check_stocked_zone(m,11,BUFFER,1024,returned=True)
    assert value(m,allocator.IO_BYTES)==0 and value(m,query.data.ACCOUNT)==expected
    cases,x = continuation(args,'free',POST_FREE,ITER)
    pair,m = stage(args,'release',cases,words,lib,FINISH,(0xa79e5cc,0xa79e61c))
    assert pair['target']['frame']['x'][0]==pair['C']['result']['value']==0
    assert value(m,REF)==0 and value(m,CONTEXT+8)==(0 if missing else INODE)


def missing_record(args,k,words,lib,records):
    absent = argparse.Namespace(output=args.output/'absent')
    absent.output.mkdir(exist_ok=True)
    cases = {}
    for a in ACTORS:
        # The descent consumed the node header only. Change the two unread
        # records before the first comparison, keeping the same tree layout.
        walked = load(args.output/'walk'/f'{a}.json.gz')
        assert not any(leaf.KEYS<=addr<leaf.NODE+4096 for _,_,addr,_,_ in walked['accesses'])
        c = load(args.output/'search'/f'{a}-input.json.gz')
        for i in (1,2):
            oid = 0x12345+i
            put(c,leaf.KEYS+i*8,(3<<60)|oid)
            put(c,leaf.NODE+4096-40-96*(i+1)+8,oid)
        c['missing_object'] = 0x12345
        cases[a] = c
    _,m = stage(absent,'search',cases,words,lib,leaf.RETURN,
                (0xa7a0354,0xa7a3cd8,0xa7d9e24,0xa7d9e3c))
    assert value(m,SEARCH+0x44,4)==1 and value(m,SEARCH+0x40,4)==0
    dispatch(absent,words,lib,missing=True)
    release(absent,k,words,lib,missing=True)
    cases,x = continuation(absent,'release',FINISH,FRAME)
    x[22] = SP+0xec
    pair,m = stage(absent,'finish',cases,words,records,AFTER_READ,
        (0xa79d804,0xa79d870,0xa79d95c,0xa79d964,0xa79da98,0xa79da9c,0xa79daa0,0xa79daa4),
        ref=reference)
    assert pair['target']['frame']['x'][0]==pair['C']['result']['value']==0
    assert value(m,SP+0xec,4)==2 and value(m,CONTEXT+8)==0 and INODE not in m
    assert value(m,SOURCE+0xe0)==value(m,source.params.SLOT)==0
    save(absent.output/'checks.json',dict(errno=2,decoded=False,apfs_bytes=value(m,query.data.ACCOUNT)))
    put_empty(args,k)


def put_empty(args,k):
    absent = argparse.Namespace(output=args.output/'absent')
    cases,x = continuation(absent,'finish',AFTER_READ,SP)
    saved = load((args.request or args.output/'request')/'C-input.json.gz')['registers']
    x[19:31] = saved[19:31]
    dest = absent.output/'put'
    dest.mkdir(exist_ok=True)
    spans = [(0xa742774,0xa7427d4),(0xa79c4ac,0xa79c508),(0xa742978,0xa742984),
             (0xa742cb4,0xa742cbc),(0x81a1b24,0x81a1b8c)]
    pair,m = stage(absent,'put',cases,select.source(k,dest,spans),source.lookup_library(dest),
                   B+0x819e554,ref=source.lookup_reference,pending=True)
    assert pair['C']['result']['pending']['arguments'][:2]==[SOURCE,0]
    assert value(m,SP+0xec,4)==2 and value(m,SOURCE+0xb4,4)==1
    assert value(m,SOURCE+8)==value(m,THREAD+0x4a0,4)|0x30000000
    assert value(m,THREAD+0x1a8,4)==1 and value(m,SOURCE+0x64,4)==1
    assert value(m,value(m,SP+0x80))==SP+0x68 and value(m,SP+0x98)==source.register.publish.GATE


def finish(args,k,words,records):
    cases,x = continuation(args,'release',FINISH,FRAME)
    x[20],x[21],x[22],x[24] = prepare.VOLUME,0x12345,SP+0xec,FRAME+0x58
    for c in cases.values():
        declare(c,k,B+0x7956150,16)
        declare(c,k,B+0x700da10,8)
        ctor.add(c,B+0xae14ce0,24)
        ctor.add(c,ctor.GROUP,0x40)
        ctor.add(c,ctor.ATTR,4)
        for slot,v in [(0xae14ce0,ctor.ATTR),(0xae14ce8,ctor.GROUP),(0xae14cf0,ctor.GROUP)]:
            put(c,B+slot,v)
        c['explicit_lock_group'] = ctor.GROUP
    pcs = (0xa79d804,0xa79d80c,0xa79d82c,0xa79d834,0xa7e8bd4,0xa7e7c6c,0xa7e8be8,
           0xa79da98,0xa79da9c,0xa79daa0,0xa79daa4)
    pair,m = stage(args,'finish',cases,words,records,AFTER_READ,pcs,ref=reference)
    assert pair['target']['frame']['x'][0]==pair['C']['result']['value']==INODE
    assert pair['target']['frame']['sp']==SP and value(m,SP+0xec,4)==0
    assert value(m,INODE+0x28,4)==value(m,SP+0x90,4)==0x12345678
    assert value(m,INODE+0xb8)==value(m,INODE+0xc8)==value(m,FRAME+0x58)
    assert value(m,INODE+0xc0)==value(m,INODE+0xd0)==ROOT
    assert value(m,ctor.GROUP+0x14,4)==3 and value(m,ctor.GROUP+0x10,4)==1
    assert value(m,INODE+0x20)==value(m,SOURCE+0xe0)==0


def record_words(args,k):
    out = args.output/'dispatch'
    out.mkdir(exist_ok=True)
    return select.source(k,out,WALK+RECORD+query.SPANS+TAIL+returns.SPANS+drop.SPANS+FINISH_CODE)


def ordinary(args,k):
    cases,x = continuation(args,'finish',AFTER_READ,SP)
    saved = load((args.request or args.output/'request')/'C-input.json.gz')['registers']
    x[19:31] = saved[19:31]
    assert cases['target']['registers'][19:31]==x[19:31]
    for c in cases.values():
        c.update(decoded_inode=True,inode_origin=str(args.output/'decode'))
    directory = args.output/'lookup'
    directory.mkdir(exist_ok=True)
    lib = source.lookup_library(directory)
    words = select.source(k,directory,source.LOOKUP_SPANS)
    _,m = stage(args,'ordinary',cases,words,lib,source.params.ENTRY,
        (0xa7e8bd4,0xa7e7c6c,0xa7e8be8),ref=source.lookup_reference)
    assert value(m,source.bucket(m))==SP+0x68
    source.parameters(args,k)
    source.initialize(args,k)
    vfs = source.ubc.build(args.output)
    source.objects(args,k,vfs)
    source.enqueue(args,k,vfs)
    source.insert_name(args,k)
    source.finish_vfs(args,k,vfs)
    source.finish_apfs(args,k)
    source.publish_and_hit(args,lib,words)


def run(args):
    args.output.mkdir(parents=True,exist_ok=True)
    k = KC(args.kernel)
    lib = query.build(args.output)
    if not args.request:
        request(args,k,lib)
    scratch(args,k)
    walk(args,k,lib)
    words = record_words(args,k)
    dispatch(args,words,lib)
    records = build_records(args.output)
    decode(args,k,words,lib,records)
    release(args,k,words,lib)
    finish(args,k,words,records)
    ordinary(args,k)
    missing_record(args,k,words,lib,records)


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel',type=Path,default=select.KERNEL)
    parser.add_argument('--parent',type=Path,default=LIVE/'apfs-source-vnode/reserve')
    parser.add_argument('--table',type=Path,default=LIVE/'vfs-string-cache/table')
    parser.add_argument('--request',type=Path,help='resume at the saved IOMallocZero request')
    parser.add_argument('--output',type=Path,default=LIVE/'apfs-inode-stock')
    run(parser.parse_args())
