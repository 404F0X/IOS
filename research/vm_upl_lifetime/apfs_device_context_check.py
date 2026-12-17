"""Compare VFS context allocation, current-context lookup and release to 21G93."""
import argparse
import ctypes as C
from pathlib import Path
import subprocess

import apfs_name_select_check as select
import apfs_resource_caller_check as caller
import context_free_check as free
import vnode_reference_check as vr
from apfs_hash_setup_check import ACTORS, B, Bus, HERE, KC, LIVE, Result, U
from apfs_name_select_check import THREAD, ctor, memory, put, save, value

CREATE, RELEASE, CURRENT, PROC = (B+p for p in (0x81d0c30,0x81d0db0,0x8090af4,0x80909d4))
VIEW, ZONE = B+0x7ad98e0, B+0xab60f40+200*0xc0
TRO, TRO_PAGE, CPU, META = vr.TRO, vr.TRO_PAGE, vr.CPU, vr.META
PROCESS = B+0x18400000
CONTEXT, STATS, CACHE, SLOTS, FREED = (B+p for p in
    (0x1b500000,0x1b510000,0x1b520000,0x1b530000,0x1b530100))
UNITS = ('apfs_device_context','context_free','../typed_heap/iomalloc_allocator')
SPANS = [(0x81d0c30,0x81d0c90),(0x81d0db0,0x81d0e48),
         (0x8090af4,0x8090b88),(0x80909d4,0x8090a64),(0x80275fc,0x802764c),
         (0x8088eb0,0x8089050),(0x7fc6720,0x7fc67f0),
         (0x808d6a0,0x808d800),(0x808838c,0x8088518),
         (0x7fc0c00,0x7fc0c80),(0x7fc0cfc,0x7fc0d28)]


def stock(c,k):
    """Add only this component's finite zone/threads_ro inventory to a caller."""
    def add(a,n):
        cells=memory(c['blocks'])
        if a not in cells:
            assert not any(a+j in cells for j in range(n)),hex(a)
            ctor.add(c,a,n)
            return True
        assert all(a+j in cells for j in range(n)),hex(a)
        return False
    # The caller supplies THREAD; preserve its ID and preemption depth.
    supplied=memory(c['blocks'])
    assert all(THREAD+j in supplied for j in range(0x500))
    for a,n in [(TRO_PAGE,0x4000),(CPU,0x100),(PROCESS,0x500),
                (VIEW,0x40),(ZONE,0xc0),(STATS,0x30),(CACHE,0x40),
                (SLOTS,0x40),(FREED,0x40),(CONTEXT,16),
                (B+0x79d3ac0,16),(B+0x79d8850,8),(B+0x79d3b18,8),
                (B+0x79d3ab0,16),(B+0x79d67b8,2),(B+0x79d69a8+200*4,4),
                (META+((TRO>>14)&0xffffffff)*16,16),
                (META+((CONTEXT>>14)&0xffffffff)*16,16)]:
        fresh=add(a,n)
        if not fresh:
            continue
        fields={TRO_PAGE:[(TRO,THREAD,8),(TRO+0x18,PROCESS,8)],
            VIEW:[(VIEW,ZONE,8),(VIEW+8,STATS,8),(VIEW+0x30,ZONE,8)],
            ZONE:[(ZONE,ZONE,8),(ZONE+8,STATS,8),(ZONE+0x30,0x10000000,4),
                  (ZONE+0x34,16,2),(ZONE+0x40,CACHE,8)],
            STATS:[(STATS+0x1c,1,4)],
            CACHE:[(CACHE+4,1,2),(CACHE+8,SLOTS,8),(CACHE+0x10,FREED,8)],
            SLOTS:[(SLOTS,CONTEXT,8)],
            B+0x79d3ac0:[(B+0x79d3ac0,TRO_PAGE,8),(B+0x79d3ac8,TRO_PAGE+0x4000,8)],
            B+0x79d8850:[(B+0x79d8850,0x02aaaaab,4),(B+0x79d8854,0x60,4)],
            B+0x79d3b18:[(B+0x79d3b18,META,8)],
            B+0x79d3ab0:[(B+0x79d3ab0,CONTEXT,8),(B+0x79d3ab8,CONTEXT+0x4000,8)],
            B+0x79d67b8:[(B+0x79d67b8,8,2)],
            B+0x79d69a8+200*4:[(B+0x79d69a8+200*4,0x100,4)],
            META+((TRO>>14)&0xffffffff)*16:[(META+((TRO>>14)&0xffffffff)*16,3,2)],
            META+((CONTEXT>>14)&0xffffffff)*16:[(META+((CONTEXT>>14)&0xffffffff)*16,200,2)]}
        for addr,v,width in fields.get(a,[]):put(c,addr,v,width)
    for a,v in [(THREAD+0x1a0,CPU),(THREAD+0x3e0,TRO)]:
        current=value(memory(c['blocks']),a)
        assert current in (0,v),(hex(a),hex(current))
        if not current:put(c,a,v)


def build(out):
    path=out/'context.so'
    subprocess.run(['gcc','-std=c11','-Wall','-Wextra','-Werror','-O2','-fPIC','-shared',
                    *[str(HERE/(u+'.c')) for u in UNITS],'-o',str(path)],check=True)
    return C.CDLL(str(path.resolve()))


def reference(words,lib):
    fn=lib.apfs_device_context_reference
    fn.argtypes=[C.POINTER(Bus),U,C.POINTER(U),C.POINTER(U),C.POINTER(free.CPUProfile),C.POINTER(Result)]
    sites={(pc,int.from_bytes(w,'little')) for pc,w in words[0].items()
           if int.from_bytes(w,'little')&~31==0xd538d080}
    def execute(library,c):
        x,sp=(U*31)(*c['registers']),U(c['sp'])
        def component(bus,cpu):
            r=Result();fn(C.byref(bus),c['entry'],x,C.byref(sp),C.byref(cpu),C.byref(r));return r
        g=free.zva_reference(library,c,component=component,tpidr_sites=sites)
        assert not g['calls'] and not g['errors'],g
        r=g['result']
        if r['status'] and not g['strict']:g['strict'].append([r['status'],r['stop'],r['missing'],r['width']])
        g.update(status=r['status'],stop=r['stop'],Device=[],frame=dict(x=list(x),sp=sp.value,pc=r['stop']))
        return g
    return execute


def fresh(k,entry,argument):
    x=[0x100+i for i in range(31)];x[0]=argument;x[30]=ctor.END
    c=dict(entry=entry,sp=ctor.SP,registers=x,initial_q=bytes(512).hex(),
           initial_nzcv=0x20000000,architecture=dict(tpidr_el1=THREAD),
           blocks=[],profile=1,boundaries=[],unicorn_cpu_model=3,opaque_return_pac=True,
           cpu_profile=dict(dczid_el0=4,zva_el1_allowed=True,native_observation=False))
    ctor.add(c,ctor.STACK,0x4000,0xcc);ctor.add(c,THREAD,0x800)
    put(c,THREAD+0x4a0,0x1234,4);put(c,THREAD+0x1a8,3,4)
    stock(c,k)
    return c


def run(args):
    out=args.output;out.mkdir(parents=True,exist_ok=True);k=KC(args.kernel)
    words=select.source(k,out,SPANS);lib=build(out);execute=reference(words,lib)
    rows=[]
    for name,entry,arg,cred in [('create-current',CREATE,0,0),('create-supplied',CREATE,TRO,0),
            ('create-sentinel',CREATE,0,(1<<64)-1),('current',CURRENT,0,0),
            ('process',PROC,THREAD,0),('release-null',RELEASE,0,0),
            ('release-context',RELEASE,CONTEXT,0),('release-sentinel',RELEASE,CONTEXT,(1<<64)-1)]:
        cases={a:fresh(k,entry,arg) for a in ACTORS}
        for c in cases.values():
            put(c,TRO+8,cred)
            if entry==RELEASE and arg:
                put(c,CONTEXT,THREAD);put(c,CONTEXT+8,cred)
                put(c,CACHE+4,0,2);put(c,SLOTS,0)
        pair,m=caller.outer.stage(out,name,cases,words,lib,execute,ctor.END)
        expected=CONTEXT if entry==CREATE else TRO if entry==CURRENT else PROCESS if entry==PROC else 0
        for a,row in pair.items():
            assert row['frame']['x'][0]==expected
            assert row['frame']['x'][19:]==cases[a]['registers'][19:]
            assert row['frame']['sp']==ctor.SP
        assert value(m,THREAD+0x1a8,4)==3
        if entry==CREATE:
            assert value(m,CONTEXT)==THREAD and value(m,CONTEXT+8)==cred
            assert value(m,CACHE+4,2)==0 and value(m,STATS)==16 and value(m,SLOTS)==0
        if entry==RELEASE and arg:
            assert value(m,CONTEXT,16)==0 and value(m,FREED)==CONTEXT
            assert value(m,CACHE+6,2)==1 and value(m,STATS+8)==16
        rows.append(dict(name=name,words=pair['target']['instructions'],returned=expected))
    save(out/'checks.json',dict(status='PASS_APFS_DEVICE_CONTEXT',rows=rows))
    print('PASS_APFS_DEVICE_CONTEXT',len(rows),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--output',type=Path,default=LIVE/'apfs-device-context')
    run(p.parse_args())
