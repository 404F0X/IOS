"""Take APFS's constant-name ResourceFork caller through both lookup outcomes."""
import argparse
import ctypes as C
from pathlib import Path

import apfs_dead_vnode_check as dead
import apfs_empty_vnode_check as empty
import apfs_hash_lookup_check as hash_lookup
import apfs_mounted_put_check as mounted
import apfs_name_select_check as select
import apfs_outer_lookup_check as outer
import apfs_query_hit_check as hit
import apfs_shared_lookup_check as lookup_path
import apfs_shared_replay_check as shared
import apfs_vnode_return_check as returns
from apfs_hash_setup_check import ACTORS, B, Bus, KC, LIVE, Result, U
from apfs_name_select_check import INODE, SOURCE, THREAD, ctor, load, memory, prepare, put, value
from apfs_query_decode_check import declare
from apfs_query_publish_check import resume
from apfs_reclaim_unlink_check import INFO
from vnode_mount_handoff_check import MP, VP

SP = ctor.SP
WRAPPER = SP+0xa0
CALLER = WRAPPER+0x70
SLOT = CALLER+0x20
NAME = B+0x799ba38
ENTRY, BACK, END = B+0xa758170,B+0xa709aa4,B+0xa758194
SPANS = hit.SPANS+dead.SPANS+lookup_path.name.SPANS+[
    (0xa758170,0xa758194),(0xa709a0c,0xa709b0c),(0xa7cc3c8,0xa7cc41c),
    (0x8026c84,0x8026e40),(0x7fc6720,0x7fc67f0)]


def reference(lib,c,*,continuous=False):
    x,sp = (U*31)(*c['registers']),U(c['sp'])
    def component(bus):
        r = prepare.Result()
        if continuous and c.get('construct_resource_key'):
            lib.apfs_resource_key_reference(C.byref(bus),x,C.byref(sp),7,C.byref(r))
        elif continuous and c.get('construct_resource_name'):
            lib.apfs_resource_construct_reference(C.byref(bus),x,C.byref(sp),7,C.byref(r))
        elif continuous:
            lib.apfs_resource_lookup_reference(C.byref(bus),x,C.byref(sp),7,C.byref(r))
        else:
            lib.apfs_resource_call_reference(C.byref(bus),c['entry'],x,C.byref(sp),7,C.byref(r))
        return r
    g = prepare.reference(lib,c,component=component)
    g['frame'] = dict(x=list(x),sp=sp.value,pc=g['stop'])
    return g


def put_empty(args,k,words,cache,lib):
    cases = {a:resume(args.parent,a,ctor.PRE,SP) for a in ACTORS}
    for c in cases.values():
        m = memory(c['blocks'])
        assert value(m,SP+0x38)==VP and value(m,VP+0x70,2)==8
        assert value(m,VP+0x64,4)==1 and value(m,MP+0x40)==SOURCE
        assert value(m,mounted.miss.DEAD)==value(m,mounted.miss.DEAD_COUNT)==0
        ctor.add(c,mounted.miss.DEAD+8,8)
        put(c,mounted.miss.DEAD+8,mounted.miss.DEAD)
        ctor.add(c,B+0xab86ad0,4)
        ctor.add(c,mounted.DEAD_LOW,4)
        declare(c,k,dead.recycle.REUSES,8)
        c.update(dead_list_input='last put of second empty vnode, no waiters, low water 0')
    lib.apfs_vnode_put_locked_reference.argtypes = [
        C.POINTER(Bus),C.POINTER(U),U,C.c_uint,C.POINTER(Result)]
    m = mounted.release(args.output,cases,words,cache,lib,'put',VP)
    assert value(m,mounted.miss.DEAD)==VP and value(m,mounted.miss.DEAD_COUNT)==1
    assert value(m,VP+0x64,4)==value(m,VP+0xb4,4)==0


def lookup(args,k,words,lib,cache,found):
    root = args.output/('hit' if found else 'miss')
    parent = args.hit if found else args.output/'put'
    initial_sp = WRAPPER if found else mounted.SP
    cases = {a:resume(parent,a,ctor.END,initial_sp) for a in ACTORS}
    for c in cases.values():
        m = memory(c['blocks'])
        node = value(m,SOURCE+0xe0)
        assert node==INODE and value(m,node+0x20)==SOURCE
        assert value(m,MP+0x10,4)==1+found
        # Explicit interior entry. The caller itself computes X1 and X2.
        c.update(entry=ENTRY,sp=CALLER,resource_entry=ENTRY)
        c['registers'][19] = node
        declare(c,k,NAME-8,8)
    pair,m = outer.stage(root,'wrapper',cases,words,lib,reference,hit.START,private_end=SP)
    for a,c in cases.items():
        f = pair[a]['frame']
        assert f['sp']==WRAPPER and f['x'][:6]==[SOURCE,NAME,SLOT,0,0,0]
        assert f['x'][19:]==pair['target']['frame']['x'][19:]
        assert f['x'][30]==BACK and value(m,SLOT)==0
        c = resume(root/'wrapper',a,hit.START,WRAPPER)
        cases[a] = c
        c.update(resource_name=f['x'][1],resource_output=f['x'][2])
    pair,m = outer.stage(root,'entry',cases,words,lib,prepare.reference,outer.SELECT)
    for a in ACTORS:
        c = resume(root/'entry',a,outer.SELECT,SP)
        cases[a] = c
        x = c['registers']
        if a=='C':
            x[19:22] = [x[2],x[5],x[3]]
            x[23:25] = [x[1],x[26]]
            x[0],x[29] = x[24],SP+0x90
        assert x[23]==NAME and x[19]==SLOT and x[0]==x[24]==SOURCE
    pair,m = outer.stage(root,'source',cases,words,lib,prepare.reference,outer.QUERY)
    for a,c in cases.items():
        outer.advance(c,a,pair[a])
        assert c['registers'][22]==INODE and c['registers'][26]==value(m,INODE+8)
    end = hit.HIT if found else outer.EMPTY
    pair,m = outer.stage(root,'lookup',cases,words,cache,outer.query_reference,end)
    assert value(m,THREAD+0x204,4)==0 and value(m,SLOT)==0
    if found:
        assert value(m,VP+0x64,4)==2
        cases = {a:resume(root/'lookup',a,hit.HIT,SP) for a in ACTORS}
        pair,m = outer.stage(root,'outer',cases,words,lib,returns.reference,BACK)
        assert value(m,SLOT)==VP
    else:
        assert value(m,mounted.miss.DEAD)==VP and value(m,SP+0x38)==0


def reissue(args,words,lib):
    parent = args.output/'miss/lookup'
    cases = {a:empty.inputs(parent,a) for a in ACTORS}
    pair,m = outer.stage(args.output,'empty',cases,words,lib,empty.reference,ctor.PRE)
    f = pair['target']['frame']
    assert f['x'][23]==NAME and f['x'][19]==SLOT and f['sp']==SP
    assert value(m,SP+0x38)==VP and value(m,VP+0x74,4)==1041
    assert value(m,mounted.miss.DEAD_COUNT)==0 and value(m,dead.recycle.REUSES)==1
    assert B+0x819e980 in pair['target']['trace'] and B+0x8088eb0 not in pair['target']['trace']
    assert value(m,VP+0x64,4)==1 and value(m,VP+0xb4,4)==0 and value(m,VP+8)==0


def finish(root,parent,words,lib):
    for name in ('inherited','flags-8'):
        cases = {a:resume(parent,a,BACK,WRAPPER) for a in ACTORS}
        for a,c in cases.items():
            assert c['registers'][19]==SLOT and c['registers'][20]==INODE
            assert value(memory(c['blocks']),SLOT)==VP
            if name=='flags-8':
                ctor.add(c,INFO+0x108,8)
                put(c,prepare.VOLUME+0xc0,INFO)
                put(c,INFO+0x108,8)
                c.update(explicit_volume_field=dict(address=INFO+0x108,bits=8))
        end = END if name=='flags-8' else B+0xa7cc3dc
        pair,m = outer.stage(root,name,cases,words,lib,reference,end,private_end=WRAPPER,
                             missing=(0x108,8) if end!=END else None)
        if end==END:
            for a,row in pair.items():
                f = row['frame']
                initial = load(root/'wrapper'/f'{a}-input.json.gz')
                assert f['sp']==CALLER and f['x'][0]==0
                assert f['x'][19:30]==initial['registers'][19:30] and f['x'][30]==END
            assert value(m,SLOT)==VP and value(m,VP+0xe0)==ctor.NODE


def continuous_name(args,root,words,lib,execute):
    cases = {a:load(args.output/'miss/wrapper'/f'{a}-input.json.gz') for a in ACTORS}
    name = lookup_path.name
    for c in cases.values():
        name.stock_stream_node(c)
        name.descriptor_inventory(c)
        name.name_inventory(c)
        c.update(construct_resource_name=True)
    inner = SP-0x210
    spills = tuple(B+p for p in range(0xa709058,0xa7090b4,4))
    pair,m = outer.stage(root,'constructed',cases,words,lib,execute,B+0xa7090b4,
                         private_end=SP,stack_pcs=spills)
    previous = load(args.output/'name/inner-call/target.json.gz')
    prior = memory(previous['blocks'])
    for row in pair.values():
        f = row['frame']
        assert f['sp']==inner and f['x'][0]==1024
        assert f['x'][19:]==previous['frame']['x'][19:]
        cells = memory(row['blocks'])
        assert value(cells,inner+0x80)==NAME
        assert value(cells,SP-0x60,0x60)==value(prior,SP-0x60,0x60)
    for address,n in [(VP,lookup_path.stock.SIZE),(ctor.NODE,0x1b0),(name.NAME_DESC,16),
                      (name.NAME_DATA,24),(hit.data.ACCOUNT,8),(inner+0x80,8),(SP,0xa0)]:
        assert value(m,address,n)==value(prior,address,n)
    assert value(m,SP+0x28)==ctor.NODE and value(m,SP+0x38)==VP and value(m,SLOT)==0
    assert value(m,mounted.miss.DEAD_COUNT)==0


def key_spills():
    spills = {B+p for start,end in [(0xa709058,0xa7090b4),(0xa79e660,0xa79e678),
              (0xa79e7c0,0xa79e7d8)] for p in range(start,end,4)}
    spills.update(B+p for p in (0xa7090c4,0xa709184,0xa70924c,0xa709288,0xa7092ac,
                                0xa79e694,0xa79e6a8,0xa79e6e8))
    return spills


def continuous_key(args,k,root,words,lib,execute):
    key = lookup_path.key
    pointer = prepare.context_pointer(k)
    cases = {a:load(args.output/'continuous/constructed'/f'{a}-input.json.gz') for a in ACTORS}
    for c in cases.values():
        key.stock(c,k)
        key.supplement(c,[pointer])
        address = pointer['source']['target']
        if address not in memory(c['blocks']):
            ctor.add(c,address,8)
        c.update(context_source='declared ordinary caller context (zero)',construct_resource_key=True)
        declare(c,k,B+0xa79eb44,4)
    pair,m = outer.stage(root,'joined',cases,words,lib,execute,B+0xa79e804,
                         private_end=SP,stack_pcs=key_spills())
    # The older staged run is an independent oracle, never a register input.
    prior = load(args.output/'key/query-key/target.json.gz')
    oracle = memory(prior['blocks'])
    for row in pair.values():
        f = row['frame']
        assert f['sp']==key.QUERY_SP-0x80 and f['x'][0]==1
        assert f['x'][19:]==prior['frame']['x'][19:]
        cells = memory(row['blocks'])
        for address,n in [(key.QUERY_SP-0x60,0xd0),(SP-0x60,0x60),
                          (key.data.KEY,48),(ctor.NODE,0x1b0),(VP,lookup_path.stock.SIZE)]:
            assert value(cells,address,n)==value(oracle,address,n),hex(address)
        assert value(cells,key.INNER+0x78)==cases['C']['reused_scratch']
        assert value(cells,key.INNER+0x68)==SLOT
    assert value(m,key.data.KEY,2)==4 and value(m,key.data.KEY+8)==value(m,INODE+8)
    assert value(m,key.data.KEY+0x14,2)==23
    assert bytes(m[key.data.KEY+24+i] for i in range(23))==b'com.apple.ResourceFork\0'
    assert value(m,THREAD+0x204,4)==1
    assert value(m,INODE+0xac,4)==value(m,THREAD+0x4a0,4)==0x1234
    assert value(m,key.data.ACCOUNT)==value(memory(cases['C']['blocks']),key.data.ACCOUNT)+464+1024+47


def joined_reference(words,fn,*,formatter=None):
    q = lookup_path.query
    fn.argtypes = [
        C.POINTER(Bus),C.POINTER(U),C.POINTER(U),C.POINTER(q.free.CPUProfile),C.POINTER(Result)]
    tpidr = {(pc,int.from_bytes(word,'little')) for pc,word in words[0].items()
             if int.from_bytes(word,'little')&~31==0xd538d080}
    def execute(library,c):
        x,sp = (U*31)(*c['registers']),U(c['sp'])
        def component(bus,cpu):
            r = Result()
            fn(C.byref(bus),x,C.byref(sp),C.byref(cpu),C.byref(r))
            return r
        g = q.free.zva_reference(library,c,component=component,tpidr_sites=tpidr,formatter=formatter)
        assert not g['errors'] and not g['calls'],g['errors']
        if not g['strict'] and g['result']['status']:
            r = g['result']
            g['strict'].append([r['status'],r['stop'],r['missing'],r['width']])
        g.update(status=g['result']['status'],stop=g['result']['stop'],Device=[],
                 frame=dict(x=list(x),sp=sp.value,pc=g['result']['stop']))
        return g
    return execute


def tree_spills():
    return key_spills()|{B+p for p in (0xa79e834,0xa79edf0,0xa79e84c,0xa79f26c,0xa79e89c)}


def continuous_tree(args,k,root,words,lib):
    q = lookup_path.query
    cases = {a:load(root/'joined'/f'{a}-input.json.gz') for a in ACTORS}
    for a,c in cases.items():
        assert c['entry']==ENTRY and c['shared_source']
        q.inventory(c,args,a)
        for addr in (B+0xa79ee4c,B+0xa79f51c):
            if addr not in memory(c['blocks']):
                declare(c,k,addr,4)
        c.update(unicorn_cpu_model=3,opaque_return_pac=True,
                 cpu_profile=dict(dczid_el0=4,zva_el1_allowed=True,native_observation=False))
    execute = joined_reference(words,lib.apfs_resource_tree_reference)
    def zva(c,*code):
        # The ZVA executor expects a different pointer representation in the
        # earlier vnode helpers. Resume from the original key handoff instead.
        prefix = load(root/'joined/target.json.gz')
        f = prefix['frame']
        assert prefix['stop']==q.ENTRY and not prefix['strict'] and not prefix['Device']
        tail = dict(c,entry=q.ENTRY,sp=f['sp'],registers=f['x'],initial_q=f['q'],
                    initial_nzcv=f['nzcv']<<28,blocks=list(prefix['blocks']))
        qkey = lookup_path.key
        qkey.supplement(tail,c['blocks'])
        result = q.free.zva_original(tail,*code,end=q.FOUND)
        result['segments'] = [prefix['instructions'],result['instructions']]
        result['instructions'] += prefix['instructions']
        for field in ('trace','accesses','architecture_events'):
            result[field] = prefix[field]+result[field]
        return result
    pair,m = outer.stage(root,'tree',cases,words,lib,execute,q.FOUND,
                         private_end=SP,stack_pcs=tree_spills(),original=zva)
    prior = load(args.output/'query/cached/target.json.gz')
    oracle = memory(prior['blocks'])
    for row in pair.values():
        f = row['frame']
        assert f['sp']==q.SP and f['x'][0]==0 and f['x'][19:]==prior['frame']['x'][19:]
        cells = memory(row['blocks'])
        for address,n in [(q.WORK,q.SIZE),(q.SP+0x10,0xe0),(q.data.KEY,48),(q.REF,8)]:
            assert value(cells,address,n)==value(oracle,address,n),hex(address)
    assert value(m,q.WORK)==(4<<60)|value(m,INODE+8)
    assert value(m,q.SP+0x18,4)==33 and value(m,q.SP+0x1c,4)==0xee0
    assert value(m,q.REF)==1<<40 and value(m,q.SP+0x10)==q.ROOT
    assert value(m,q.STATS)==q.SIZE and value(m,q.CACHE+4,2)==0
    assert value(m,q.data.ACCOUNT)==cases['C']['mount_charge']+1535+q.SIZE


def continuous_record(args,k,root,words,lib):
    q,leaf,decode = lookup_path.query,lookup_path.leaf,lookup_path.decode
    parent = args.output.parent/'apfs-resource-key/tree'
    cases = {a:load(parent/f'{a}-input.json.gz') for a in ACTORS}
    extras = leaf.fixture(k)
    for c in cases.values():
        assert c['entry']==ENTRY and c['decoded_inode']
        lookup_path.key.supplement(c,extras)
        for pc in (0xa7a0290,0xa7a02c8,0xa7a0314):
            if B+pc not in memory(c['blocks']):
                declare(c,k,B+pc,4)
        decode.inventory(c,k)
    def original(c,*code):
        prefix = load(parent/'target.json.gz')
        assert prefix['stop']==q.FOUND and not prefix['strict'] and not prefix['Device']
        f = prefix['frame']
        tail = dict(c,entry=q.FOUND,sp=f['sp'],registers=f['x'],initial_q=f['q'],
                    initial_nzcv=f['nzcv']<<28,blocks=list(prefix['blocks']))
        lookup_path.key.supplement(tail,c['blocks'])
        result = select.prior.raw(tail,*code)
        result['segments'] = prefix['segments']+[result['instructions']]
        result['instructions'] += prefix['instructions']
        for field in ('trace','accesses','architecture_events'):
            result[field] = prefix[field]+result[field]
        return result
    stack = leaf.ARG_PCS+leaf.READ_PCS+decode.STACK_PCS+(0xa7d9e24,0xa7d9e3c,0xa7e1190)
    execute = joined_reference(words,lib.apfs_resource_record_reference)
    pair,m = outer.stage(root,'record',cases,words,lib,execute,decode.END,private_end=SP,
                         stack_pcs=tree_spills()|{B+p for p in stack},original=original)
    check_record_path(args,pair,m,cases)


def check_record_path(args,pair,m,cases):
    q,leaf,decode = lookup_path.query,lookup_path.leaf,lookup_path.decode
    prior = load(args.output/'decode/record/target.json.gz')
    oracle = memory(prior['blocks'])
    for a,row in pair.items():
        cells = memory(row['blocks'])
        f = row['frame']
        assert f['sp']==q.SP and f['x'][19:]==prior['frame']['x'][19:]
        decode.check_record(cells,f['x'][0])
        for address,n in [(q.WORK,q.SIZE),(q.SP+0x10,0xe0),(INODE+0xb8,16),(q.ROOT,0x108)]:
            assert value(cells,address,n)==value(oracle,address,n),hex(address)
        refs = [int.from_bytes(bytes.fromhex(data),'little') for op,_,addr,_,data in row['accesses']
                if op=='w' and addr==q.REF]
        assert refs==[1<<40,2<<40,1<<40,value(cells,THREAD+0x4a0,4),0],refs
        # The search frame has retired by decode, so check its live stores.
        hit = [(addr,n,int.from_bytes(bytes.fromhex(data),'little'))
               for op,pc,addr,n,data in row['accesses']
               if op=='w' and pc in (B+0xa7d9e24,B+0xa7d9e3c)]
        assert hit==[(leaf.SEARCH_SP+0x44,4,2),(leaf.SEARCH_SP+0x40,4,1)],hit
        assert value(cells,q.data.ACCOUNT)==cases[a]['mount_charge']+6270
    assert value(m,q.SP+0x1c,4)==len(leaf.STREAM_RECORD)
    assert bytes(m[q.WORK+0x340+i] for i in range(52))==leaf.STREAM_RECORD
    assert value(m,q.ROOT+0xb8,2)==value(m,q.REF)==0 and value(m,THREAD+0x204,4)==1
    assert value(m,INODE+0xc0)==q.ROOT


def continuous_publish(args,k,root,words,lib):
    p,q = lookup_path.publish,lookup_path.query
    parent = root/'record'
    cases = {a:load(parent/f'{a}-input.json.gz') for a in ACTORS}
    def stock(c):
        p.workspace.inventory(c,False)
        lower = B+0x79d3ab0
        put(c,lower,min(value(memory(c['blocks']),lower),q.data.KEY))
        for addr,n in [(B+0x7f70fc8,4),(B+0x7f70f88,8),(p.decode.HEAP,8),(p.decode.HEAP+0x10,1)]:
            if addr not in memory(c['blocks']):
                declare(c,k,addr,n)
    for c in cases.values():
        stock(c)
    def original(c,*code):
        prefix = load(parent/'target.json.gz')
        assert prefix['stop']==p.decode.END and not prefix['strict'] and not prefix['Device']
        f = prefix['frame']
        tail = dict(c,entry=prefix['stop'],sp=f['sp'],registers=f['x'],initial_q=f['q'],
                    initial_nzcv=f['nzcv']<<28,blocks=prefix['blocks'])
        # The added free-side inventory must be invisible to the recorded
        # prefix and identical to the inventory on the C bus from entry.
        before = memory(tail['blocks'])
        stock(tail)
        ready,initial = memory(tail['blocks']),memory(c['blocks'])
        changed = {a for a,v in ready.items() if before.get(a)!=v}
        assert all(ready[a]==initial[a] for a in changed)
        assert not any(addr+i in changed for _,_,addr,n,_ in prefix['accesses'] for i in range(n))
        result = q.free.zva_original(tail,*code,end=p.DECISION)
        result['segments'] = prefix['segments']+[result['instructions']]
        result['instructions'] += prefix['instructions']
        for field in ('trace','accesses','architecture_events'):
            result[field] = prefix[field]+result[field]
        return result
    execute = joined_reference(words,lib.apfs_resource_publish_reference)
    pair,m = outer.stage(root,'publish',cases,words,lib,execute,p.DECISION,
                         private_end=SP,stack_pcs=publish_spills(),original=original)
    prior = load(args.output/'publish/publish/target.json.gz')
    oracle = memory(prior['blocks'])
    for a,row in pair.items():
        f,cells = row['frame'],memory(row['blocks'])
        assert f['sp']==p.INNER and f['x'][0]==0 and f['x'][19:]==prior['frame']['x'][19:]
        p.decode.check_record(cells,f['x'][27],slot=p.FP-0x68)
        p.release.check_stocked_zone(cells,2,q.data.KEY,48,returned=True)
        assert value(cells,p.workspace.FREE_SLOTS)==q.WORK
        assert value(cells,q.WORK,q.SIZE)==value(cells,q.data.KEY,48)==0
        assert value(cells,q.data.ACCOUNT)==cases[a]['mount_charge']+1583
        for addr,n in [(ctor.NODE,0x1b0),(INODE+0xb8,16),(p.INNER+0x78,16),(SP-0x60,0x60)]:
            assert value(cells,addr,n)==value(oracle,addr,n),hex(addr)
        assert sum(e['kind']=='dc_zva' for e in row['architecture_events'])==142
    assert value(m,THREAD+0x204,4)==1 and value(m,q.REF)==0


def publish_spills():
    leaf = lookup_path.leaf
    stack = leaf.ARG_PCS+leaf.READ_PCS+lookup_path.decode.STACK_PCS+(0xa7d9e24,0xa7d9e3c,0xa7e1190,
            0xa79e940,0xa79e76c,0xa79e770,0xa7092b4,0xa7092cc)
    spills = tree_spills()|{B+pc for pc in stack}
    for pc in (0xa79e8f4,0xa79e798):
        spills.update(range(B+pc,B+pc+24,4))
    return spills


def build_continuous(root,units,*,libraries=()):
    return hash_lookup.build(root,extra_units=('apfs_vnode_prepare','apfs_resource_lookup','ubc_setsize',
        'apfs_empty_vnode','apfs_fsnode_initialize','apfs_xfield_append','vnode_reference','vnode_wakeup',*units),
        libraries=libraries)


def continuous(args,words,k,root):
    root.mkdir(parents=True,exist_ok=True)
    units = ()
    if set(args.cases)&{'tree-joined','record-joined','publish-joined'}:
        units = ('apfs_resource_tree','apfs_query','context_free')
    if 'publish-joined' in args.cases:
        units += ('apfs_resource_publish','apfs_workspace_release','apfs_release')
    lib = build_continuous(root,units)
    lib.apfs_resource_lookup_reference.argtypes = [
        C.POINTER(Bus),C.POINTER(U),C.POINTER(U),C.c_uint,C.POINTER(prepare.Result)]
    lib.apfs_resource_construct_reference.argtypes = lib.apfs_resource_lookup_reference.argtypes
    lib.apfs_resource_key_reference.argtypes = lib.apfs_resource_lookup_reference.argtypes
    def execute(library,c):
        return reference(library,c,continuous=True)
    if 'construct' in args.cases:
        continuous_name(args,root,words,lib,execute)
    if 'key-joined' in args.cases:
        continuous_key(args,k,args.output.parent/'apfs-resource-key',words,lib,execute)
    if 'tree-joined' in args.cases:
        continuous_tree(args,k,args.output.parent/'apfs-resource-key',words,lib)
    if 'record-joined' in args.cases:
        continuous_record(args,k,args.output.parent/'apfs-resource-record',words,lib)
    if 'publish-joined' in args.cases:
        continuous_publish(args,k,args.output.parent/'apfs-resource-record',words,lib)
    if 'continuous' not in args.cases:
        return
    for name in ('repeat','absent','miss'):
        if name=='repeat':
            cases = {a:resume(args.output/'miss/flags-8',a,END,CALLER) for a in ACTORS}
        elif name=='absent':
            cases = {a:resume(args.absent,a,ctor.END,WRAPPER) for a in ACTORS}
        else:
            cases = {a:load(args.output/'miss/wrapper'/f'{a}-input.json.gz') for a in ACTORS}
        for c in cases.values():
            c.update(entry=ENTRY,sp=CALLER)
            c['registers'][19] = value(memory(c['blocks']),SOURCE+0xe0)
        before = memory(cases['target']['blocks'])
        end = outer.EMPTY if name=='miss' else END
        pair,m = outer.stage(root,name,cases,words,lib,execute,end,private_end=SP)
        t,g = pair['target'],pair['C']
        assert t['frame']['x'][19:]==g['frame']['x'][19:]
        assert t['frame']['sp']==g['frame']['sp']==(SP if name=='miss' else CALLER)
        assert value(m,hit.data.ACCOUNT)==value(before,hit.data.ACCOUNT)
        assert value(m,THREAD+0x204,4)==value(m,THREAD+0x1a8,4)==0
        assert bool(g['result']['returned'])==(name!='miss')
        if name=='miss':
            assert value(m,SLOT)==0 and value(m,mounted.miss.DEAD)==VP
            assert t['frame']['x'][0]==g['frame']['x'][0]==g['result']['value']==0
            assert g['frame']['x'][23]==NAME and g['frame']['x'][19]==SLOT
        elif name=='absent':
            assert t['frame']['x'][0]==g['result']['value']==93 and value(m,SLOT)==0
            assert outer.QUERY not in t['trace']
        else:
            assert t['frame']['x'][0]==g['result']['value']==0 and value(m,SLOT)==VP
            assert value(before,VP+0x64,4)==1 and value(m,VP+0x64,4)==2
            assert value(m,VP+0x74,4)==value(before,VP+0x74,4)==1041
            assert value(m,VP+0xe0)==ctor.NODE and value(m,ctor.NODE+0x20)==VP
            assert value(m,VP+0x78)==value(before,VP+0x78)
            assert value(m,MP+0x10,4)==2 and outer.EMPTY not in t['trace']


def run(args):
    args.output.mkdir(parents=True,exist_ok=True)
    k = KC(args.kernel)
    if args.cases==['vnode-handoff']:
        vnode_handoff(args,k)
        return
    root = args.output/'continuous'
    spans = SPANS
    source_root = args.output
    records = {'record-joined','publish-joined'}
    joined = {'key-joined','tree-joined'}|records
    if set(args.cases)&joined:
        source_root = args.output.parent/('apfs-resource-record' if set(args.cases)&records else 'apfs-resource-key')
        source_root.mkdir(parents=True,exist_ok=True)
        spans = SPANS+lookup_path.key.SPANS+[(0x85ed4f4,0x85ed510),(0x8088eb0,0x8089050)]
        if set(args.cases)&(records|{'tree-joined'}):
            spans += lookup_path.query.SPANS
        if set(args.cases)&records:
            spans += lookup_path.leaf.SPANS+[(0xa7a0388,0xa7a03e0)]+lookup_path.returns.SPANS
            spans += lookup_path.drop.SPANS+lookup_path.decode.SPANS
        if 'publish-joined' in args.cases:
            spans += lookup_path.publish.SPANS
        if set(args.cases)<=joined:
            root = source_root
    words = select.source(k,source_root,spans)
    if set(args.cases).intersection(('hit','put','miss','return')):
        lib,cache = shared.libraries(args.output)
        lib.apfs_resource_call_reference.argtypes = lib.apfs_vnode_return_reference.argtypes
    if 'hit' in args.cases:
        lookup(args,k,words,lib,cache,True)
        finish(args.output/'hit',args.output/'hit/outer',words,lib)
    if 'put' in args.cases or 'empty' in args.cases:
        allocator = empty.build(args.output)
    if 'put' in args.cases:
        put_empty(args,k,words,cache,allocator)
    if 'miss' in args.cases:
        lookup(args,k,words,lib,cache,False)
    if 'empty' in args.cases:
        reissue(args,words,allocator)
    if 'name' in args.cases:
        lookup_path.name.run(lookup_path.stage_args(args,'empty','name',
                             constructor=LIVE.parent/'apfs-fsnode-initialize'))
        lookup_path.key.run(lookup_path.stage_args(args,'name/inner-call','key'))
        lookup_path.read_tree(args)
        lookup_path.read_record(args)
    if 'mount' in args.cases:
        args.source_map = lookup_path.vnode.fmt.SOURCE_MAP
        args.ops = LIVE.parent/'vfs-vnode-ops-initialize'
        lookup_path.create_resource(args,caller=args.output/'miss/entry')
    if 'return' in args.cases:
        finish(args.output/'miss',args.output/'resource/unwind/outer',words,lib)
    if set(args.cases)&(joined|{'continuous','construct'}):
        continuous(args,words,k,root)
    if 'vnode-handoff' in args.cases:
        vnode_handoff(args,k)


def vnode_handoff(args,k):
    root = args.output.parent/'apfs-resource-record'
    args.source_map = lookup_path.vnode.fmt.SOURCE_MAP
    args.ops = LIVE.parent/'vfs-vnode-ops-initialize'
    q = lookup_path.resource_args(args)
    q.parent,q.output = root/'publish',root/'constructor'
    q.output.mkdir(parents=True,exist_ok=True)
    cases = {a:resume(q.parent,a,lookup_path.publish.DECISION,lookup_path.publish.INNER)
             for a in ACTORS}
    for c in cases.values():
        x = c['registers']
        assert x[25:30]==[INODE,c['sp']+0xf0,hit.data.RECORD,ctor.NODE,lookup_path.key.FP]
    lookup_path.prepare_resource_cases(args,q,cases)
    shared.construct(q,k,cases=cases)


if __name__=='__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-mixed-leaf/present/stream/empty')
    p.add_argument('--hit',type=Path,default=LIVE/'apfs-mixed-resource/resource/unwind/outer')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-resource-caller')
    p.add_argument('--absent',type=Path,default=LIVE/'apfs-mixed-leaf/first/absent-return')
    stages = ('hit','put','miss','empty','name','mount','return','continuous','construct',
              'key-joined','tree-joined','record-joined','publish-joined','vnode-handoff')
    p.add_argument('--cases',nargs='+',default=stages,choices=stages)
    run(p.parse_args())
