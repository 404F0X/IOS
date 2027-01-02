"""Follow the boot option lookup and final nx_mount cache/hash calculation."""
import argparse
from contextlib import contextmanager
import ctypes as C
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from apfs_nx_memsize_check import (ACTORS,B,KC,LIVE,OVERRIDE,add_words,
    compressed,drive,load,log,memory,parent,save,select,value)
from apfs_name_select_check import HERE,ctor

ARG_PTR=B+0x7ad5568
BOOT=0x920000
PLAN=B+0xa7eb858
SIZED=B+0xa7eb8d0
GLOBAL_INIT=B+0xa7effb4


class Plan(C.Structure):
    _fields_=[('objects',C.c_uint32),('buckets',C.c_uint32)]


def compare(k,fn):
    words=add_words(k,({},{}),[(0xa7eb858,0xa7eb8d0)])
    reports=[]
    for count,block,flags in [(2500,4096,0),(2047,4096,0),(2048,4096,0),
            (4096,4096,0),(5032,4096,0),(5033,4096,0),(36864,4096,0),
            (36864,8192,0),(36864,16384,0),(36864,4096,1)]:
        x=[0]*31;x[20]=flags;x[26]=count;x[27]=block
        c=dict(entry=PLAN,registers=x,sp=0x9f48000,blocks=[],profile=1,
               initial_q=bytes(512).hex(),initial_nzcv=0,architecture={},
               return_sentinel=SIZED,unicorn_cpu_model=3)
        ctor.add(c,c['sp'],0x100)
        t=parent.actual(c,*words);r=fn(count,block,flags)
        assert t['stop']==SIZED and not t['strict']
        regs=t['frame']['x']
        assert (regs[26],regs[21])==(r.objects,r.buckets),(count,block,flags,regs[26],regs[21])
        reports.append(dict(requested=count,block=block,flags=flags,
                            objects=r.objects,buckets=r.buckets,words=t['instructions']))
    return reports


@contextmanager
def library():
    with TemporaryDirectory() as tmp:
        so=Path(tmp)/'plan.so'
        subprocess.run(['gcc','-std=c11','-Wall','-Wextra','-Werror','-O2','-fPIC',
            '-shared',str(HERE/'apfs_nx_cache.c'),'-o',str(so)],check=True)
        lib=C.CDLL(str(so))
        lib.apfs_nx_plan_cache.argtypes=[C.c_uint32]*3
        lib.apfs_nx_plan_cache.restype=Plan
        lib.apfs_nx_manager_budget.argtypes=[C.c_uint64]
        lib.apfs_nx_manager_budget.restype=C.c_uint64
        yield lib


def setup(root,cases,k,fn,requested,expected,tick):
    words=add_words(k,log.image(k),[(0xa7eb7ec,0xa7eb8fc),(0x8701348,0x87013f8)])
    assert all(c['entry']==OVERRIDE for c in cases.values())
    missing=drive(root/'boot-args',cases,words,k,PLAN)
    assert missing[-1]['strict']==[[1,B+0x870135c,ARG_PTR,8]],missing[-1]
    for a,c in cases.items():
        compressed(root/f'missing-args-{a}.json.gz',c)
        assert BOOT+0x6c not in memory(c['blocks'])
        parent.dictionary.replace(c,ARG_PTR,8,BOOT)
        ctor.add(c,BOOT+0x6c,1)
        c['boot_input']='empty software command line at boot_args+0x6c'
    parsed=drive(root/'empty',cases,words,k,PLAN)
    assert not parsed[-1]['strict'],parsed[-1]
    for c in cases.values():
        x=c['registers'];cells=memory(c['blocks'])
        assert x[0]==0 and value(cells,c['sp']+0xc4,4)==0
        assert (x[26],x[27],x[20])==(requested,4096,0)
        plan=fn(x[26],x[27],x[20])
        c['architecture']['cntvctss_el0']+=24
    sizing=drive(root/'sizing',cases,words,k,GLOBAL_INIT,
                 stack_pcs=(B+0xa7eb8d4,B+0xa7eb8e4))
    assert not sizing[-1]['strict'],sizing[-1]
    for a,c in cases.items():
        x=c['registers']
        assert (x[26],x[21])==(plan.objects,plan.buckets)==expected
        last=log.message(c).splitlines()[-1]
        assert last==(f'[    1.{tick:06d}]: nx_mount:1275:  initializing cache '
                      f'w/hash_size {plan.buckets} and cache size {plan.objects}'),last
        compressed(root/f'{a}.json.gz',c)
    return dict(missing=missing,parsed=parsed,sizing=sizing,message=last,
                requested=requested,objects=plan.objects,buckets=plan.buckets)


def run(args,fn):
    k=KC(args.kernel);root=args.output
    controls=compare(k,fn)
    if args.controls_only:
        print('PASS_APFS_NX_PLAN',len(controls),flush=True)
        return
    cases={a:load(args.parent/f'{a}.json.gz') for a in ACTORS}
    report=setup(root,cases,k,fn,2500,(2500,1024),3)
    status='PASS_APFS_NX_CACHE_SETUP'
    save(root/'compact.json',dict(status=status,controls=controls,**report,
        stop=hex(GLOBAL_INIT),hardware_input=False))
    print(status,report['message'],flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-memsize')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-cache-setup')
    p.add_argument('--controls-only',action='store_true')
    args=p.parse_args()
    with library() as lib:run(args,lib.apfs_nx_plan_cache)
