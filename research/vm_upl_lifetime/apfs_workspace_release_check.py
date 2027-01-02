"""Return each side's ResourceFork query workspace through real cached zfree."""
import argparse
import copy
import ctypes as C
from pathlib import Path
import subprocess

import apfs_name_select_check as select
import apfs_query_check as query
import context_free_check as free
from apfs_hash_setup_check import ACTORS, B, Bus, HERE, KC, LIVE, Result, U
from apfs_name_select_check import THREAD, ctor, load, memory, put, save, value

ENTRY, END = B+0xa79e8dc,B+0xa79e73c
META_ROOT, FREE_SLOTS = B+0x18900000,B+0x18910000
SPANS = [(0xa79e8dc,0xa79e914),(0x808d358,0x808d3a8),(0x808838c,0x8088518),
         (0x7fc0c00,0x7fc0c78)]


def build(out):
    so = out/'workspace-release.so'
    subprocess.run(['gcc','-O2','-std=c11','-Wall','-Wextra','-Werror','-fPIC','-shared',
                    str(HERE/'apfs_workspace_release.c'),str(HERE/'context_free.c'),
                    '-o',str(so)],check=True)
    lib = C.CDLL(str(so.resolve()))
    lib.apfs_workspace_release_reference.argtypes = [
        C.POINTER(Bus),U,C.POINTER(U),C.c_uint,C.POINTER(free.CPUProfile),C.POINTER(Result)]
    return lib


def reference(lib,c):
    def component(bus,cpu):
        r = Result()
        lib.apfs_workspace_release_reference(C.byref(bus),c['entry'],(U*31)(*c['registers']),
                                              7,C.byref(cpu),C.byref(r))
        return r
    g = free.zva_reference(lib,c,component=component)
    assert not g['errors'] and not g['calls']
    g.update(status=g['result']['status'],stop=g['result']['stop'],Device=[])
    return g


def retained(parent,actor):
    c = load(parent/f'{actor}-input.json.gz')
    old = load(parent/f'{actor}.json.gz')
    assert old['stop']==ENTRY and not old['status'] and c['sp']==query.SP
    c.update(entry=ENTRY,blocks=old['blocks'],sp=query.SP,return_sentinel=END,
             opaque_return_pac=True,unicorn_cpu_model=3,boundaries=[],
             cpu_profile=dict(dczid_el0=4,zva_el1_allowed=True,native_observation=False),
             entry_abi='continued from the same-side outer tree release')
    if actor=='target':
        f = old['frame']
        assert f['sp']==query.SP
        c.update(registers=f['x'],initial_q=f['q'],initial_nzcv=f['nzcv']<<28)
    else:
        c['registers'][24] = old['result']['value']
    assert c['registers'][21]==query.WORK and c['registers'][24]==34
    return c


def inventory(c,swapped):
    cells = memory(c['blocks'])
    p = query.WORK
    root = value(cells,B+0x79d3b18) if c.get('shared_source') else META_ROOT
    meta = root+((p>>14)&0xffffffff)*16
    cpu = value(cells,THREAD+0x1a0)
    assert value(cells,cpu,2)==0
    reused = c.get('reused_scratch')
    if reused:
        assert value(cells,B+0x79d67b8,2)==8
        assert value(cells,B+0x79d3ab0)<=reused<value(cells,B+0x79d3ab8)
    for a,n in [(B+0x79d3b18,8),(B+0x79d3ab0,16),(B+0x79d67b8,2),
                (meta,2),(FREE_SLOTS,64)]:
        if c.get('shared_source') and a==B+0x79d3b18:
            continue
        if reused and a in (B+0x79d3ab0,B+0x79d67b8):
            continue
        ctor.add(c,a,n)
    for a,n,v in [(B+0x79d3b18,8,META_ROOT),(B+0x79d3ab0,8,p),
                  (B+0x79d3ab8,8,p+query.SIZE),(B+0x79d67b8,2,8),(meta,2,201),
                  (query.ZONE+0x30,4,((1<<32)+query.SIZE-1)//query.SIZE),
                  (query.CACHE+0x10,8,FREE_SLOTS),(query.CACHE+6,2,8 if swapped else 0)]:
        if c.get('shared_source') and a==B+0x79d3b18:
            continue
        if reused:
            if a==B+0x79d3ab0:
                v = min(v,value(cells,a))
            elif a==B+0x79d3ab8:
                v = max(v,value(cells,a))
            elif a==B+0x79d67b8:
                continue
        put(c,a,v,n)
    c.update(native_zone_inventory=False,
             supplied='zone map bounds, metadata page, reciprocal, free magazine, capacity 8',
             full_free_magazine=swapped)


def stage(out,name,cases,words,lib,missing=None,*,stack_pcs=()):
    folder = out/name
    folder.mkdir(parents=True,exist_ok=True)
    for actor,c in cases.items():
        c['return_sentinel'] = ctor.END if missing else END
        select.compressed(folder/f'{actor}-input.json.gz',c)
    t = free.zva_original(cases['target'],*words,end=ctor.END if missing else END)
    select.compressed(folder/'target.json.gz',t)
    g = reference(lib,cases['C'])
    select.compressed(folder/'C.json.gz',g)
    print(name,t['instructions'],hex(t['stop']),hex(g['stop']),t['strict'],g['strict'],flush=True)
    left,right = (memory(cases[a]['blocks']) for a in ACTORS)
    dead = {p for p in range(query.INNER,ctor.SP-0x60) if left[p]!=right[p]}
    for row in (t,g):
        for _,_,addr,width,_ in row['accesses']:
            dead.difference_update(range(addr,addr+width))
    cells,count = select.compare_memory(t,g,(ctor.STACK,query.INNER),dead_bytes=dead,stack_pcs=stack_pcs)
    if missing:
        assert t['stop']==g['stop']==missing[0]
        assert t['strict']==[[1,*missing]]
    else:
        assert t['stop']==g['stop']==END and not t['strict'] and g['result']['returned']
        assert t['frame']['sp']==query.QUERY_SP and t['frame']['x'][0]==g['result']['value']
    row = dict(words=t['instructions'],accesses=count,stop=hex(t['stop']),strict=t['strict'],
               zva=sum(e['kind']=='dc_zva' for e in t['architecture_events']))
    save(folder/'checks.json',row)
    return cells,row


def run(args):
    out = args.output
    out.mkdir(parents=True,exist_ok=True)
    lib = build(out)
    words = select.source(KC(args.kernel),out,SPANS)
    cases = {a:retained(args.parent,a) for a in ACTORS}
    success_only = cases['C'].get('shared_source',False)
    rows = []
    if not success_only:
        _,retained_row = stage(out,'retained',copy.deepcopy(cases),words,lib,
                               (B+0x80883a4,B+0x79d3b18,8))
        rows.append(retained_row)
    for name,swapped in ([('cached',False)] if success_only else [('cached',False),('swap',True)]):
        inputs = copy.deepcopy(cases)
        for c in inputs.values():
            inventory(c,swapped)
        m,row = stage(out,name,inputs,words,lib)
        before = memory(cases['C']['blocks'])
        slots = query.ITEMS if swapped else FREE_SLOTS
        assert value(m,slots)==query.WORK and value(m,query.CACHE+6,2)==1
        assert value(m,query.CACHE+4,2)==(8 if swapped else 0)
        assert value(m,query.CACHE+0x10)==slots
        assert not any(m[query.WORK+j] for j in range(query.SIZE))
        assert value(m,query.data.ACCOUNT)==value(before,query.data.ACCOUNT)-query.SIZE==cases['C'].get('mount_charge',0)+1535
        assert value(m,query.STATS)==query.SIZE and value(m,query.STATS+8)==query.SIZE
        assert value(m,THREAD+0x1a8,4)==value(before,THREAD+0x1a8,4)
        row.update(zeroed=query.SIZE,charged=value(m,query.data.ACCOUNT),stats_alloc=query.SIZE,stats_free=query.SIZE,
                   free_count=1,swapped=swapped)
        save(out/name/'checks.json',row)
        rows.append(row)
    save(out/'checks.json',dict(rows=rows,words=sum(r['words'] for r in rows),
                                accesses=sum(r['accesses'] for r in rows),entry_abi='same-side outer return',
                                native_zone_inventory=False))


if __name__=='__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-query-drop/short')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-workspace-release')
    run(p.parse_args())
