"""Look up the ResourceFork again in the table populated by the first call."""
import argparse
import copy
import ctypes as C
from pathlib import Path

import apfs_hash_lookup_check as lookup
import apfs_hash_publish_check as publish
import apfs_name_select_check as select
import apfs_outer_lookup_check as outer
import apfs_vnode_return_check as returns
from apfs_hash_setup_check import ACTORS, B, Bus, GLOBAL, KC, LIVE, Result, U
from apfs_name_select_check import INODE, THREAD, ctor, load, memory, prepare, put, save, value
from apfs_query_mount_check import MP, VP
from apfs_query_register_check import NODE, data, output
from apfs_query_publish_check import resume

SP, NAME, VOLUME = outer.SP, outer.NAME, outer.VOLUME
START, HIT = B+0xa708c8c, B+0xa708f4c
DROP_POLICY = B+0xabed448
VID = 0x314159
CANDIDATE = B+0x18f00000
VID_SPANS = [(0x81a6320,0x81a63c8),(0x819df64,0x819e1b4),(0x802ca00,0x802cb98),
             (0x819e840,0x819e8ac),(0x819ea2c,0x819ea60),(0x819eaa0,0x819ead8),
             (0x802fb84,0x802fbc0)]
SPANS = outer.SPANS+VID_SPANS+[
    (0xa708c8c,0xa708cd4),(0xa708f4c,0xa708f5c),(0xa708fb4,0xa708fd4),
    (0xa709008,0xa709044),(0xa79ba28,0xa79bad0),(0xa79b850,0xa79b858),
    (0xa79b8f4,0xa79b950),(0xa79b984,0xa79b9a0),(0x81d0fa4,0x81d0fb0),
    (0x81a19d8,0x81a1a0c),(0x81a1b18,0x81a1b24),(0x819e1b4,0x819e20c),
    (0x819e278,0x819e290),(0xa79be30,0xa79becc),(0xa79bfcc,0xa79bff4),
    (0x802dc10,0x802dcbc),(0x802e900,0x802e934)]


def restart(args,a):
    c = resume(args.parent,a,ctor.END,SP+0xa0)
    caller = load(args.caller/f'{a}-input.json.gz')
    x = c['registers']
    assert x[19:]==caller['registers'][19:] and x[0]==0
    x[:6] = caller['registers'][:6]
    c.update(entry=START,registers=x,repeat_call=True)
    m = memory(c['blocks'])
    assert value(m,output.OUTPUT)==VP and value(m,VP+0xe0)==NODE
    assert value(m,NODE+0x20)==VP and value(m,NODE+8)==value(m,INODE+8)
    assert value(m,value(m,GLOBAL+0xd48)+13*8)==NODE
    assert value(m,VP+0xd8)==MP
    if c.get('volume_origin'):
        assert value(m,VOLUME+0x370)==MP and value(m,MP+0x8f8)==VOLUME
    else:
        assert value(m,VOLUME+0x370)==0
        put(c,VOLUME+0x370,value(m,VP+0xd8))
        c.update(mount_backlink_from_vnode=True)
    if c.get('stock_vnode'):
        assert value(m,VP+0x74,4)==c['stock_vnode']['vid']
        assert value(m,VP+0x64,4)==1 and value(m,VP+0x5b,1)==0
        return c
    for offset,width,v in [(0x74,4,VID),(0x64,4,1),(0x5b,1,0)]:
        assert value(m,VP+offset,width)==int.from_bytes(b'\xcc'*width,'little')
        put(c,VP+offset,v,width)
    c.update(explicit_vnode_fields=dict(vid=VID,iocount=1,references=0))
    return c


def start(args,words,lib):
    cases = {a:restart(args,a) for a in ACTORS}
    pair,m = outer.stage(args.output,'entry',cases,words,lib,prepare.reference,outer.SELECT)
    assert value(m,output.OUTPUT)==0 and value(m,SP+0x28)==value(m,SP+0x38)==0
    assert pair['target']['frame']['x'][19]==pair['C']['result']['value']==output.OUTPUT


def select_source(args,words,lib,name,*,collision=False,expect_absent=False):
    cases = {a:resume(args.output/'entry',a,outer.SELECT,SP) for a in ACTORS}
    for a,c in cases.items():
        x = c['registers']
        if a=='C':
            x[19:22] = [x[0],x[5],x[3]]
            x[23:25] = [x[1],load(args.caller/'C-input.json.gz')['registers'][0]]
            x[0] = x[24]
            x[29] = SP+0x90
        if collision:
            original = value(memory(c['blocks']),INODE+8)
            put(c,INODE+8,original+(1<<32))
            c.update(collision_bit=32)
    if expect_absent:
        pair,m = outer.stage(args.output,name,cases,words,lib,prepare.reference,outer.REJECT)
        assert value(m,INODE+0x69,1)&0x80
        for a,c in cases.items():
            outer.advance(c,a,pair[a])
            assert c['registers'][26]==93
        result,m = outer.stage(args.output,'absent-return',cases,words,lib,
                               returns.reference,ctor.END)
        assert all(r['frame']['x'][0]==93 and r['frame']['sp']==SP+0xa0 for r in result.values())
        assert value(m,output.OUTPUT)==0 and value(m,data.ACCOUNT)==cases['C']['mount_charge']
        return
    pair,m = outer.stage(args.output,name,cases,words,lib,prepare.reference,outer.QUERY)
    assert pair['target']['frame']['x'][26]==pair['C']['result']['value']==value(m,INODE+8)
    assert value(m,SP+0x18)==INODE and value(m,SP+0x30)==INODE


def query_cases(args,name):
    cases = {}
    for a in ACTORS:
        c = load(args.output/name/f'{a}-input.json.gz')
        old = load(args.output/name/f'{a}.json.gz')
        assert old['stop']==outer.QUERY and not old['status']
        outer.advance(c,a,old)
        assert c['registers'][19]==output.OUTPUT and c['registers'][22]==INODE
        cases[a] = c
    return cases


def check_balanced(m,cases):
    assert value(m,VP+8)==value(m,THREAD+0x204,4)==value(m,THREAD+0x1a8,4)==0
    assert value(m,VP+0xb4,4)==1 and value(m,data.ACCOUNT)==536+cases['C'].get('mount_charge',0)
    assert value(m,value(m,VP+0x78)+0x20)==65539 and value(m,NODE+0x20)==VP
    assert value(m,value(m,NODE+0x18))==NODE and value(m,NODE+0x2c,4)==8


def collision(args,words,lib):
    cases = query_cases(args,'collision-source')
    pair,m = outer.stage(args.output,'collision',cases,words,lib,outer.query_reference,outer.EMPTY)
    assert value(m,INODE+8)==value(m,NODE+8)+(1<<32)
    assert data.read_access(pair['C'],0xa79ba20)==NODE
    assert data.read_access(pair['C'],0xa79bac0)==0
    assert value(m,VP+0x64,4)==1 and value(m,output.OUTPUT)==0
    check_balanced(m,cases)


def hit(args,words,lib):
    cases = query_cases(args,'source')
    if not cases['C'].get('stock_vnode'):
        outer.stage(args.output,'drop-input',copy.deepcopy(cases),words,lib,outer.query_reference,
                    B+0x819e1e8,missing=(DROP_POLICY,4))
        for c in cases.values():
            ctor.add(c,DROP_POLICY,4)
            put(c,DROP_POLICY,1,4)
            c.update(explicit_drop_policy=1)
    pair,m = outer.stage(args.output,'hit',cases,words,lib,outer.query_reference,HIT)
    assert pair['target']['frame']['x'][0]==pair['C']['result']['value']==VP
    assert data.read_access(pair['C'],0xa79ba20)==NODE
    assert data.read_access(pair['C'],0x81d0fa8)==value(m,VP+0x74,4)
    holds = [int.from_bytes(bytes.fromhex(v),'little') for op,_,p,_,v in pair['C']['accesses']
             if op=='w' and p==VP+0xb4]
    assert holds==[2,1] and value(m,VP+0x64,4)==2 and value(m,VP+0x5b,1)==1
    assert value(m,output.OUTPUT)==0
    check_balanced(m,cases)


def finish(args,words,lib):
    cases = {a:resume(args.output/'hit',a,HIT,SP) for a in ACTORS}
    pair,m = outer.stage(args.output,'return',cases,words,lib,returns.reference,ctor.END)
    for a in ACTORS:
        f = pair[a]['frame']
        caller = load(args.caller/f'{a}-input.json.gz')
        assert f['x'][0]==0 and f['x'][19:]==caller['registers'][19:] and f['sp']==SP+0xa0
    assert value(m,output.OUTPUT)==VP and value(m,VP+0x64,4)==2
    check_balanced(m,cases)


def duplicate(args,words,lib):
    # A second unregistered candidate has the same identity. Its X0-X2
    # are the normal registration ABI, independent of the outer read call.
    cases = {a:resume(args.output/'return',a,ctor.END,SP+0xa0) for a in ACTORS}
    for c in cases.values():
        m = memory(c['blocks'])
        ctor.add(c,CANDIDATE,0x38)
        for offset,width in [(0,1),(8,8),(0x28,4)]:
            put(c,CANDIDATE+offset,value(m,NODE+offset,width),width)
        x = c['registers']
        x[:3] = [VOLUME,CANDIDATE,NAME]
        x[30] = ctor.END
        c.update(entry=B+0xa79be30,sp=SP,explicit_candidate=True)
    pair,m = outer.stage(args.output,'duplicate',cases,words,lib,publish.reference,ctor.END)
    assert pair['target']['frame']['x'][0]==pair['C']['result']['value']==17
    assert pair['target']['frame']['x'][19:]==cases['C']['registers'][19:]
    assert pair['C']['result']['returned'] and pair['target']['frame']['sp']==SP
    assert value(m,CANDIDATE+0x18)==value(m,CANDIDATE+0x30)==0
    check_balanced(m,cases)


def vid_reference(lib,c):
    def component(bus):
        r = Result()
        lib.vnode_getwithvid_reference(C.byref(bus),*c['registers'][:2],ctor.END,7,C.byref(r))
        return r
    return prepare.reference(lib,c,component=component)


def vid_cases(args,words,lib):
    for name,refs,dirty,errno in [('stale',0,False,2),('age',24,False,0),('dirty-age',5,True,0)]:
        cases = {a:resume(args.output/'entry',a,outer.SELECT,SP) for a in ACTORS}
        for c in cases.values():
            c.update(entry=B+0x81a6320,standalone_vid=True)
            x = c['registers']
            vid = value(memory(c['blocks']),VP+0x74,4)
            x[:2] = [VP,vid+1 if name=='stale' else vid]
            x[30] = ctor.END
            put(c,VP+0x5b,refs,1)
            if dirty:
                put(c,VP+0x57,4,1)
        pair,m = outer.stage(args.output,name,cases,words,lib,vid_reference,ctor.END)
        assert pair['target']['frame']['x'][0]==pair['C']['result']['value']==errno
        assert value(m,VP+0x64,4)==(1 if errno else 2) and value(m,VP+0x5b,1)==0
        assert value(m,VP+0x18)==0xdeadb
        check_balanced(m,cases)


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel',type=Path,default=select.KERNEL)
    parser.add_argument('--parent',type=Path,default=LIVE/'apfs-query-unwind/outer')
    parser.add_argument('--caller',type=Path,default=LIVE/'apfs-vnode-return/outer-save')
    parser.add_argument('--output',type=Path,default=LIVE/'apfs-query-hit')
    args = parser.parse_args()
    args.output.mkdir(parents=True,exist_ok=True)
    words = select.source(KC(args.kernel),args.output,SPANS)
    lib = select.build(args.output)
    lib.apfs_vnode_return_reference.argtypes = [
        C.POINTER(Bus),U,C.POINTER(U),C.POINTER(U),C.c_uint,C.POINTER(prepare.Result)]
    cache = lookup.build(args.output)
    cache.apfs_outer_lookup_reference.argtypes = [
        C.POINTER(Bus),C.POINTER(U),U,C.c_uint,C.POINTER(Result)]
    cache.vnode_getwithvid_reference.argtypes = [
        C.POINTER(Bus),U,U,U,C.c_uint,C.POINTER(Result)]
    start(args,words,lib)
    select_source(args,words,lib,'collision-source',collision=True)
    collision(args,words,cache)
    select_source(args,words,lib,'source')
    hit(args,words,cache)
    finish(args,words,lib)
    duplicate(args,words,cache)
    vid_cases(args,words,cache)
    entry = load(args.output/'entry/C-input.json.gz')
    fields = [] if entry.get('volume_origin') else ['volume mount']
    if not entry.get('stock_vnode'):
        fields.extend(['v_id','v_iocount','v_references','drop policy'])
    save(args.output/'checks.json',dict(bucket=13,vnode=hex(VP),hold=[1,2,1],iocount=[1,2],
         errno=0,duplicate=17,stale_vid=2,collision_bit=32,charged=536+entry.get('mount_charge',0),
         vid=value(memory(entry['blocks']),VP+0x74,4),explicit_fields=fields))
