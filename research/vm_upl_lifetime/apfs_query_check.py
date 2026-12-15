"""From the retained ResourceFork key through zone pop, packing and tree selection."""
import argparse
import copy
import ctypes as C
from pathlib import Path
import subprocess

import apfs_name_select_check as select
import apfs_outer_lookup_check as outer
import apfs_resource_data_check as data
import context_free_check as free
from apfs_hash_setup_check import ACTORS, B, Bus, GLOBAL, HERE, KC, LIVE, Result, U
from apfs_name_select_check import THREAD, ctor, load, memory, prepare, put, save, value
from apfs_outer_key_check import INNER, QUERY_SP
from vnode_ops_initialize_check import section

SP = QUERY_SP-0x80
ENTRY, POST, TREE, FOUND = [B+p for p in (0xa79e804,0xa79e80c,0xa79ee8c,0xa79e8a0)]
SLOT = GLOBAL+0xd28
HANDLE, STATS, CACHE, ITEMS, WORK, ROOT, REF = [
    B+p for p in (0x18600000,0x18610000,0x18620000,0x18630000,0x18640000,0x18650000,0x18660000)]
ZONE = free.ZBASE+201*0xc0
SIZE = 0x1220
SPANS = [(0xa79e804,0xa79e8a0),(0xa79e8f0,0xa79e914),(0x808de20,0x808de34),
         (0x8088eb0,0x8089050),(0x7fc6720,0x7fc67f0),(0x7fc0c00,0x7fc0c78),
         (0xa79eb64,0xa79ebb8),(0xa79ec84,0xa79ed04),(0xa79ed6c,0xa79ed74),
         (0xa79edf0,0xa79ee08),(0x7fc0a50,0x7fc0b2c),(0xa79ee8c,0xa79eeec),
         (0xa79f1c0,0xa79f1ec),(0xa79f224,0xa79f234),(0xa79f264,0xa79f274),
         (0xa79f4b8,0xa79f4d8),(0xa7cc62c,0xa7cc670),(0xa7f57bc,0xa7f5848),
         (0x80280f4,0x8028204)]


def build(out):
    so = out/'query.so'
    units = ['apfs_query','context_free','../typed_heap/iomalloc_allocator',
             'mount_initialize','page_release','delayed_queue','delayed_work',
             'object_unlock','abort_finish','abort_range','error_completion']
    subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-fPIC','-shared',
                    *[str(HERE/(s+'.c')) for s in units],'-o',str(so)],check=True)
    lib = C.CDLL(str(so.resolve()))
    lib.apfs_query_reference.argtypes = [
        C.POINTER(Bus),U,C.POINTER(U),U,C.c_uint,C.POINTER(free.CPUProfile),C.POINTER(Result)]
    return lib


def reference(lib,c):
    def component(bus,cpu=None):
        r = Result()
        lib.apfs_query_reference(C.byref(bus),c['entry'],(U*31)(*c['registers']),
                                 c['sp'],7,C.byref(cpu) if cpu else None,C.byref(r))
        return r
    if c['entry']!=POST or not c['registers'][0]:
        return prepare.reference(lib,c,component=component)
    g = free.zva_reference(lib,c,component=component)
    assert not g['errors'] and not g['calls']
    g.update(status=g['result']['status'],stop=g['result']['stop'],Device=[])
    return g


def inputs(args,a,k):
    c = load(args.parent/f'{a}-input.json.gz')
    old = load(args.parent/f'{a}.json.gz')
    if c.get('stocked_query'):
        assert old['stop']==ENTRY and not old['status'] and not old['strict']
    else:
        assert old['strict']==[[1,ENTRY,SLOT,8]]
    c.update(entry=ENTRY,sp=SP,blocks=old['blocks'])
    if a=='target':
        f = old['frame'] if c.get('stocked_query') else old['strict_before_frame']
        assert f['sp']==SP
        c.update(registers=f['x'],initial_q=f['q'],initial_nzcv=f['nzcv']<<28)
    else:
        req = load(args.parent.parent/'query-request/C.json.gz')
        x = c['registers']
        # A79E71C..720 selects the ordinary tree for this object ID.
        mask = 0xfffffffffff0000
        assert x[25]&mask!=mask
        x[19] = QUERY_SP+8
        x[22] = data.read_access(req,0xa70929c)
        x[23] = req['result']['source_inode']+0xb8
        x[24],x[25],x[28] = x[0],1,GLOBAL
        x[29],x[30] = QUERY_SP-0x10,B+0xa79e7fc
    x = c['registers']
    assert [x[j] for j in (19,20,22,24,25,28)]==[QUERY_SP+8,prepare.VOLUME,0,data.KEY,1,GLOBAL]
    for addr in (B+0xa79ee4c,B+0xa79f51c):
        if c.get('decoded_inode') and addr in memory(c['blocks']):
            continue
        raw,proof = section(k,addr,4)
        c['blocks'].append(dict(address=addr,data=raw.hex(),source=proof))
    return c


def inventory(c,args,a):
    cells = memory(c['blocks'])
    cpu = value(cells,THREAD+0x1a0)
    shared = c.get('shared_source')
    if not shared:
        actor = load(args.prefix/f'{a}-writeback-input.json.gz')
        c['blocks'].append(next(b for b in actor['blocks'] if b['address']==cpu))
    for addr,n in [(SLOT,8),(HANDLE,16),(ZONE,0xc0),(STATS,16),(CACHE,0x40),(ITEMS,16),(WORK,SIZE)]:
        ctor.add(c,addr,n)
    for addr,n,v in [(SLOT,8,HANDLE),(HANDLE,8,ZONE),(HANDLE+8,8,STATS),
                     (ZONE,8,ZONE),(ZONE+8,8,STATS),(ZONE+0x34,2,SIZE),(ZONE+0x40,8,CACHE),
                     (CACHE+4,2,1),(CACHE+8,8,ITEMS),(ITEMS,8,WORK)]:
        put(c,addr,v,n)
    c.update(zone_input='single zeroed magazine element, explicit handle, zone and stats',
             native_zone_setup=False)


def resume(c,a,old):
    c.update(entry=old['stop'],blocks=old['blocks'])
    if a=='target':
        f = old['frame']
        assert f['sp']==SP
        c.update(registers=f['x'],initial_q=f['q'],initial_nzcv=f['nzcv']<<28)
    else:
        x = c['registers']
        if old['stop']==POST:
            x[0],x[30] = old['result']['value'],POST
        elif old['stop']==TREE:
            x[21],x[27] = x[0],data.ACCOUNT
            x[:5] = [x[20],x[25],0,x[22],SP+0x10]
            x[30] = B+0xa79e868
        elif old['stop']==FOUND:
            x[25],x[26] = x[21]+0x340,old['result']['value']
    return c['registers']


def stage(out,name,cases,words,lib,end,*,missing=None,stack=(),original=select.prior.raw):
    return outer.stage(out,name,cases,words,lib,reference,end,missing=missing,private_end=INNER,
        stack_pcs={B+p for p in stack},retired_stack=(INNER,ctor.SP-0x60),original=original)


def run(args):
    out = args.output
    out.mkdir(parents=True,exist_ok=True)
    k = KC(args.kernel)
    words = select.source(k,out,SPANS)
    lib = build(out)
    cases = {a:inputs(args,a,k) for a in ACTORS}
    shared = bool(cases['C'].get('shared_source'))
    assert all(bool(c.get('shared_source'))==shared for c in cases.values())
    if not shared:
        failed = copy.deepcopy(cases)
        for c in failed.values():
            c.update(entry=POST,storage_input='explicit null return')
            c['registers'][0] = 0
            ctor.add(c,GLOBAL+0xd50,16)
        err,cells = stage(out,'no-storage',failed,words,lib,B+0xa79e73c)
        assert err['target']['frame']['x'][0]==err['C']['result']['value']==12
        assert value(cells,GLOBAL+0xd50,4)==1 and value(cells,GLOBAL+0xd58)==SIZE
    for a,c in cases.items():
        inventory(c,args,a)
    popped,cells = stage(out,'zone-pop',cases,words,lib,POST)
    assert value(cells,ITEMS)==value(cells,CACHE+4,2)==value(cells,THREAD+0x1a8,4)==0
    assert value(cells,STATS)==SIZE and value(cells,THREAD+0x204,4)==1
    for a,c in cases.items():
        x = resume(c,a,popped[a])
        assert x[0]==WORK
        c.update(unicorn_cpu_model=3,opaque_return_pac=True,
                 cpu_profile=dict(dczid_el0=4,zva_el1_allowed=True,native_observation=False))
    def zva(c,*code):
        return free.zva_original(c,*code,end=TREE)
    packed,cells = stage(out,'pack',cases,words,lib,TREE,original=zva,
                         stack=(0xa79e834,0xa79edf0,0xa79e84c))
    assert value(cells,WORK)==(4<<60)|value(cells,data.KEY+8)
    assert value(cells,WORK+8,2)==23
    assert bytes(cells[WORK+10+j] for j in range(23))==b'com.apple.ResourceFork\0'
    assert not any(cells[WORK+j] for j in range(33,SIZE))
    assert value(cells,data.ACCOUNT)==1535+cases['C'].get('mount_charge',0)+SIZE
    for a,c in cases.items():
        x = resume(c,a,packed[a])
        m = memory(c['blocks'])
        assert x[:5]==[prepare.VOLUME,1,0,0,SP+0x10]
        assert value(m,SP+0x18,4)==33 and value(m,SP+0x1c,4)==0xee0
    if not shared:
        stage(out,'uncached',cases,words,lib,B+0xa7cc660,missing=(B+0x7f64ef8,8))
    for c in cases.values():
        if c.get('decoded_inode'):
            m = memory(c['blocks'])
            assert value(m,prepare.VOLUME+0x20b0)==ROOT
            assert value(m,ROOT+0x18)==REF and value(m,REF)==0
            continue
        ctor.add(c,ROOT,0x200)
        ctor.add(c,REF,8)
        put(c,prepare.VOLUME+0x20b0,ROOT)
        put(c,ROOT+0x18,REF)
        c['tree_input'] = 'explicit cached tree with idle reference word'
    selected,cells = stage(out,'cached',cases,words,lib,FOUND,stack=(0xa79f26c,0xa79e89c))
    assert value(cells,REF)==1<<40 and value(cells,SP+0x10)==ROOT
    assert selected['target']['frame']['x'][26]==selected['C']['result']['value']==ROOT
    save(out/'checks.json',dict(zone_bytes=SIZE,packed_length=33,value_capacity=0xee0,
        charged=value(cells,data.ACCOUNT),retained_tree=hex(ROOT),stop=hex(FOUND),
        zva=sum(e['kind']=='dc_zva' for e in packed['target']['architecture_events']),
        shared_source=shared))


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel',type=Path,default=select.KERNEL)
    parser.add_argument('--parent',type=Path,default=LIVE/'apfs-outer-key/query-key')
    parser.add_argument('--prefix',type=Path,default=LIVE/'vnode-mount-handoff/prefix')
    parser.add_argument('--output',type=Path,default=LIVE/'apfs-query')
    run(parser.parse_args())
