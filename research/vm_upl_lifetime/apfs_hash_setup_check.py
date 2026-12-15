"""Build APFS fsnode buckets, lock vector and locks on separate original/C Buses."""
import argparse
import ctypes as C
from pathlib import Path
import re
import subprocess
from types import SimpleNamespace

import apfs_name_select_check as select
from apfs_name_select_check import (
    B, KC, U, Bus, ctor, prepare, prior, compressed, load, save, memory, value, put,
)
from apfs_xfield_append_check import Result
from vnode_mount_handoff_check import ACTORS
from vnode_ops_initialize_check import format8_members, section
from vnode_ubc_initialize_check import LIVE

HERE = Path(__file__).resolve().parent
GLOBAL = B+0xae14000
STACK, SP = 0x9800000, 0x9800800
TABLE, VECTOR, LOCKS = B+0x18100000, B+0x18200000, B+0x18210000
END = B+0xa7160a4
LOCK, AFTER_LOCK = B+0x802d294, B+0xa71608c
SYSCTL = B+0x8477470
SETUP = [(0xa715f7c,0xa7160a4),(0xa7835e0,0xa7836dc),(0x85ed560,0x85ed578),
         (0x8026c54,0x8026c98)]
RW = [(0x802d294,0x802d334),(0x80275fc,0x8027614)]


def build(out):
    so = out/'setup.so'
    units = ['apfs_hash_setup','apfs_fsnode_initialize','../typed_heap/iomalloc_allocator']
    subprocess.run(['gcc','-std=c11','-Wall','-Wextra','-Werror','-O2','-fPIC','-shared',
                    *[str(HERE/(s+'.c')) for s in units],'-o',str(so)],check=True)
    lib = C.CDLL(str(so.resolve()))
    lib.apfs_hash_setup_reference.argtypes = [
        C.POINTER(Bus),U,C.POINTER(U),U,C.c_uint,C.POINTER(Result)]
    lib.apfs_fsnode_initialize_reference.argtypes = [
        C.POINTER(Bus),U,C.POINTER(U),U,C.c_uint,ctor.Invoke,C.c_void_p,C.POINTER(ctor.Result)]
    return lib


def reference(lib,c):
    if c['entry'] in (LOCK,B+0x802d2bc):
        return ctor.reference(lib,c)
    def component(bus):
        r = Result()
        lib.apfs_hash_setup_reference(C.byref(bus),c['entry'],(U*31)(*c['registers']),
                                      c['sp'],7,C.byref(r))
        return r
    return prepare.reference(lib,c,component=component)


def fixture(k,args):
    paths = [r['path'] for r in load(args.topology)
             if re.fullmatch(r'/Root/device-tree/cpus/cpu[0-9]+',r['path'])]
    assert set(paths)=={f'/Root/device-tree/cpus/cpu{i}' for i in range(len(paths))} and paths
    # Reuse the project's finite vnode pool, and the lock-group inputs
    # used by the APFS constructor before it initialized any fsnode.
    group = next(c for c in load(args.constructor/'inputs.json.gz')
                 if c['name']=='postallocator-explicit-caller-groups-ordinary')
    x = [0]*31
    x[23] = x[24] = GLOBAL
    x[30] = ctor.END
    c = dict(entry=B+0xa715f7c,registers=x,sp=SP,return_sentinel=END,profile=1,fsnode_profile=7,
             architecture={},initial_q=bytes(512).hex(),initial_nzcv=0,
             blocks=[b for b in group['blocks'] if b['address'] in
                     (GLOBAL+0xce0,GLOBAL+0xde0,ctor.GROUP,ctor.ATTR,B+0x700da10)],
             native_allocations=False,desiredvnodes=args.capacity,cpus=paths,
             sysctl_input='projected from 21G93 device-tree topology, explicit success ABI')
    ctor.add(c,STACK,0x1000)
    base = B+0x7004000
    fix = format8_members(SimpleNamespace(data=k.raw,read=lambda a,n:k.raw[a-base:a-base+n]))
    row = fix[B+0x7f64f40]
    pointer = row['target']
    assert pointer==B+0xaba0e84
    c['blocks'].append(dict(address=B+0x7f64f40,data=pointer.to_bytes(8,'little').hex(),source=row))
    ctor.add(c,pointer,4)
    put(c,pointer,args.capacity,4)
    for a,n in [(GLOBAL+0xd40,16),(GLOBAL+0xd00,12),(B+0x7956170,16),(B+0x797e000,8)]:
        data,proof = section(k,a,n)
        c['blocks'].append(dict(address=a,data=data.hex(),source=proof))
    return c


def advance(prev,actor,entry,sp):
    old = prev[actor]
    x = [0]*31
    if actor=='target':
        f = old['strict_before_frame'] if old['status']==1 else old['frame']
        x[:] = f['x']
        if f['pc']==B+0x8026c88:
            cells = memory(old['blocks'])
            assert f['sp']+0x30==sp
            for j,reg in enumerate((22,21,20,19,29,30)):
                x[reg] = value(cells,f['sp']+8*j)
            assert x[30]==entry
        elif entry==B+0x802d2bc:
            assert f['sp']+0x10==sp
            x[29] = sp+0x10
            x[30] = entry
        else:
            assert f['sp']==sp
    else:
        x[19] = x[23] = x[24] = x[25] = GLOBAL
    return dict(entry=entry,sp=sp,registers=x,blocks=list(old['blocks']),return_sentinel=END,
                profile=1,fsnode_profile=7,architecture={},
                initial_q=f['q'] if actor=='target' else bytes(512).hex(),
                initial_nzcv=f['nzcv']<<28 if actor=='target' else 0)


def run(args):
    out = args.output
    out.mkdir(parents=True,exist_ok=True)
    k = KC(args.kernel)
    lib = build(out)
    words = select.source(k,out,SETUP)
    rw = out/'rw'
    rw.mkdir(exist_ok=True)
    lock_words = select.source(k,rw,RW)
    rows = []

    def stage(name,cases,stop,strict=None):
        folder = out/name
        folder.mkdir(parents=True,exist_ok=True)
        spans = lock_words if cases['C']['entry'] in (LOCK,B+0x802d2bc) else words
        for a,c in cases.items():
            compressed(folder/f'{a}-input.json.gz',c)
        t = prior.raw(cases['target'],*spans)
        compressed(folder/'target.json.gz',t)
        g = reference(lib,cases['C'])
        compressed(folder/'C.json.gz',g)
        if (t['stop'],t['strict'])!=(g['stop'],g['strict']):
            print(name,hex(t['stop']),hex(g['stop']),t['strict'],g['strict'])
        compare = select.compare if stop in (SYSCTL,LOCK) else select.compare_memory
        cells,count = compare(t,g,(STACK,SP))
        assert t['stop']==g['stop']==stop, (name,hex(t['stop']))
        if strict:
            assert t['strict']==[[1,stop,*strict]]
        elif stop not in (SYSCTL,LOCK):
            assert not t['status']
        rows.append(dict(stage=name,words=t['instructions'],accesses=count,stop=hex(stop),strict=t['strict']))
        return {'target':t,'C':g},cells

    base = fixture(k,args)
    cpu_count = len(base['cpus'])
    results,cells = stage('table-request',{a:base for a in ACTORS},B+0x8026c88,(B+0x7f70758,4))
    buckets = 1<<((args.capacity//4).bit_length()-1)
    size = results['C']['result']['value']
    assert size==8*buckets and value(cells,GLOBAL+0xd40,4)==args.capacity//4
    cases = {}
    for a in ACTORS:
        c = advance(results,a,B+0xa78362c,SP-0x30)
        x = c['registers']
        if a=='C':
            x[19:23] = [GLOBAL+0xd44,size,buckets,buckets*2]
        assert x[19:23]==[GLOBAL+0xd44,size,buckets,buckets*2]
        x[0] = TABLE
        ctor.add(c,TABLE,size,0xcc)
        cases[a] = c
    results,cells = stage('table',cases,SYSCTL)
    assert value(cells,GLOBAL+0xd48)==TABLE and value(cells,GLOBAL+0xd44,4)==buckets-1
    assert value(cells,GLOBAL+0xd40,4)==buckets and not any(cells[TABLE+i] for i in range(size))
    cases = {}
    for a in ACTORS:
        c = advance(results,a,B+0xa715fe4,SP)
        c['registers'][0] = 0
        put(c,SP+0x1c,cpu_count,4)
        cases[a] = c
    results,cells = stage('vector-request',cases,B+0x8026c88,(B+0x7f709d8,4))
    locks = value(cells,GLOBAL+0xd08,4)
    assert locks==2*cpu_count and results['C']['result']['value']==locks*8
    cases = {}
    for a in ACTORS:
        c = advance(results,a,B+0xa716054,SP)
        c['registers'][0] = VECTOR
        ctor.add(c,VECTOR,locks*8,0xcc)
        cases[a] = c
    results,cells = stage('vector',cases,LOCK)
    assert value(cells,GLOBAL+0xd00)==VECTOR
    for j in range(locks):
        name = f'locks/{j:02d}'
        cases = {}
        for a in ACTORS:
            c = advance(results,a,LOCK,SP)
            if a=='C':
                call = results[a]['result']['pending']
                c['registers'][:2] = call['arguments'][:2]
                c['registers'][30] = call['return_pc']
            c['return_sentinel'] = AFTER_LOCK
            cases[a] = c
        request,cells = stage(name+'/request',cases,B+0x802760c,(B+0x7ad6fe0,8))
        address = LOCKS+16*j
        for a in ACTORS:
            c = advance(request,a,B+0x802d2bc,SP-0x20)
            if a=='C':
                c['registers'][19:21] = cases[a]['registers'][:2]
                c['registers'][30] = AFTER_LOCK
            c['registers'][0] = address
            c['return_sentinel'] = AFTER_LOCK
            ctor.add(c,address,16,0xcc)
            cases[a] = c
        initialized,cells = stage(name+'/initialize',cases,AFTER_LOCK)
        assert initialized['target']['frame']['x'][0]==initialized['C']['result']['value']==address
        for a in ACTORS:
            c = advance(initialized,a,AFTER_LOCK,SP)
            if a=='C':
                c['registers'][0] = initialized[a]['result']['value']
                c['registers'][26] = j
            cases[a] = c
        results,cells = stage(name+'/publish',cases,LOCK if j+1<locks else END)
        assert value(cells,VECTOR+8*j)==address
    assert value(cells,ctor.GROUP+0x14,4)==locks
    assert value(cells,GLOBAL+0xde0)==8*(locks+buckets)
    for a in ACTORS:
        compressed(out/f'{a}.json.gz',results[a])
    report = dict(vnode_capacity=args.capacity,buckets=buckets,cpus=cpu_count,locks=locks,
                  words=sum(r['words'] for r in rows),accesses=sum(r['accesses'] for r in rows),
                  native_allocations=False,native_sysctl=False,stages=rows)
    save(out/'checks.json',report)
    print({key:v for key,v in report.items() if key!='stages'})


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel',type=Path,default=select.KERNEL)
    parser.add_argument('--constructor',type=Path,default=LIVE.parent/'apfs-fsnode-initialize')
    parser.add_argument('--topology',type=Path,default=LIVE.parent/'device-readonly-21G93-20261210T213116Z/device-tree-topology.json')
    parser.add_argument('--capacity',type=int,default=100,help='explicit finite vnode pool from apfs_pageout/spec_check.py')
    parser.add_argument('--output',type=Path,default=LIVE/'apfs-hash-setup')
    run(parser.parse_args())
