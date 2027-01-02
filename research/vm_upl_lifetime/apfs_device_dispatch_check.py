"""Actual VNOP_IOCTL/specfs geometry dispatch and real-frame caller unwind."""
import argparse
import ctypes as C
from functools import lru_cache
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

import apfs_device_context_check as context
import apfs_resource_caller_check as caller
from apfs_hash_setup_check import ACTORS, B, KC, LIVE, select
from apfs_name_select_check import HERE, THREAD, ctor, load, memory, put, save, value

ENTRY, DRIVER, BACK = (B+p for p in (0x81d3100, 0xa15f35c, 0x81dfd50))
SPANS = [(0x81d3100,0x81d31fc),(0x81dfc80,0x81dfdb0)]
UNITS = ('apfs_device_dispatch',)
SPEC, VECTOR, CTX, OUTPUT, VNODE = (B+p for p in
    (0x18d00000,0x18d01000,0x18d03000,0x18d04000,0x18d05000))
BLOCKSIZE, BLOCKCOUNT = 0x40046418, 0x40086419
STRATEGY,BWRITE,IOCTL=(B+o for o in (0xab31628,0xab316a8,0xab313e8))


@lru_cache(maxsize=2)
def spec_vector(k,actor):
    """Pair the initialized XNU descriptor offsets with spec_vnodeop_entries."""
    from apfs_device_limits_check import fixups
    root=LIVE.parent/'vfs-vnode-ops-initialize'
    saved=load(root/('ordinals-target.json.gz' if actor=='target' else 'C/ordinals-C.json.gz'))
    m=memory(saved['blocks']);count=value(m,B+0xab86b50,4)
    fix=fixups(k)
    desc=fix[B+0xab30740+2*8]['target']
    entries=fix[desc+8]['target']
    assert count==63 and entries==B+0x7a68440
    offsets={};methods={}
    for j in range(count):
        p=entries+16*j
        if p not in fix:
            from vnode_ops_initialize_check import section
            assert section(k,p,16)[0]==bytes(16)
            break
        key=fix[p]['target'];slot=value(m,key,4)
        assert slot<count and slot not in methods
        methods[slot]=fix[p+8]['target'];offsets[key]=slot
    assert len(methods)==36 and [offsets[key] for key in (STRATEGY,BWRITE,IOCTL)]==[1,2,15]
    vector=b''.join(methods.get(i,methods[0]).to_bytes(8,'little') for i in range(count))
    return offsets,vector


def install_spec(c,k,actor='target'):
    # Also upgrade old saved software frames that only supplied ioctl at 0.
    from apfs_device_limits_check import omit
    offsets,vector=spec_vector(k,actor)
    for key in (STRATEGY,BWRITE,IOCTL):
        omit(c,key,4)
        c['blocks'].append(dict(address=key,data=offsets[key].to_bytes(4,'little').hex()))
    omit(c,VECTOR,len(vector))
    c['blocks'].append(dict(address=VECTOR,data=vector.hex()))
    c['specfs_vector']='XNU saved ordinals, 36 built-in entries and default fill'


def stock(c,k,vnode):
    """Add the finite major-1/minor-0 VBLK and ordinary specfs routing.

    context.stock(c,k) runs first. The caller supplies the THREAD backing.
    No caller context, output buffer, or driver state is added here.
    """
    ctor.add(c,vnode,0x100)
    ctor.add(c,SPEC,0x40)
    ctor.add(c,VECTOR,0x1000)
    install_spec(c,k)
    for a,v,n in [(vnode+0x70,3,2),(vnode+0x78,SPEC,8),(vnode+0xd0,VECTOR,8),
                  (SPEC+0x18,0x1000000,4)]:
        put(c,a,v,n)
    route=B+0xab3bb78+0x38+0x18
    ctor.add(c,route,8)
    put(c,route,DRIVER)


def fixture(k,command):
    x=[0x19190000+i*0x100 for i in range(31)]
    x[:5]=[VNODE,command,OUTPUT,0,CTX]
    x[30]=ctor.END
    c=dict(entry=ENTRY,sp=ctor.SP,registers=x,initial_q=bytes(512).hex(),
           initial_nzcv=0x20000000,architecture={'tpidr_el1':THREAD},
           blocks=[],profile=1,boundaries=[],opaque_return_pac=True,unicorn_cpu_model=3,
           cpu_profile=dict(dczid_el0=4,zva_el1_allowed=True,native_observation=False))
    ctor.add(c,ctor.STACK,0x4000,0xcc)
    ctor.add(c,THREAD,0x800)
    put(c,THREAD+0x1a8,3,4)
    put(c,THREAD+0x4a0,0x1234,4)
    context.stock(c,k)
    stock(c,k,VNODE)
    ctor.add(c,CTX,0x20)
    put(c,CTX,THREAD)
    ctor.add(c,OUTPUT,8,0xcc)
    return c


def run(args):
    args.output.mkdir(parents=True,exist_ok=True)
    k=KC(args.kernel)
    words=select.source(k,args.output,SPANS+context.SPANS)
    with TemporaryDirectory() as tmp:
        so=Path(tmp)/'dispatch.so'
        units=tuple(dict.fromkeys(UNITS+context.UNITS))
        subprocess.run(['gcc','-std=c11','-Wall','-Wextra','-Werror','-O2','-fPIC','-shared',
                        *[str(HERE/(s+'.c')) for s in units],'-o',str(so)],check=True)
        lib=C.CDLL(str(so))
        enter=caller.joined_reference(words,lib.apfs_device_dispatch_reference)
        finish=caller.joined_reference(words,lib.apfs_device_dispatch_return)
        checks=[]
        for name,command in [('blocksize',BLOCKSIZE),('blockcount',BLOCKCOUNT)]:
            cases={a:fixture(k,command) for a in ACTORS}
            original={a:list(c['registers']) for a,c in cases.items()}
            pair,m=caller.outer.stage(args.output,name,cases,words,lib,enter,DRIVER)
            f=pair['target']['frame']
            for a,row in pair.items():
                live=row['frame']
                assert live['sp']==ctor.SP-0x90 and live['x'][30]==BACK
                assert live['x'][:5]==[0x1000000,command,OUTPUT,0,context.PROCESS]
                assert live['x'][19:]==f['x'][19:]
                cells=memory(row['blocks'])
                assert value(cells,ctor.SP-8)==ctor.END
                assert value(cells,ctor.SP-0x68)==B+0x81d31e8
            assert value(m,THREAD+0x1a8,4)==3 and value(m,THREAD+0x4a0,4)==0x1234
            for error in (0,6):
                resumed={}
                for a,row in pair.items():
                    live=row['frame']
                    c=dict(cases[a],entry=BACK,sp=live['sp'],registers=list(live['x']),blocks=row['blocks'])
                    c['registers'][0]=error
                    if a=='target':
                        c.update(initial_q=live['q'],initial_nzcv=live['nzcv']<<28)
                    resumed[a]=c
                returned,_=caller.outer.stage(args.output,f'{name}-return-{error}',resumed,words,lib,finish,ctor.END)
                for a,row in returned.items():
                    live=row['frame']
                    assert live['sp']==ctor.SP and live['x'][0]==error
                    assert live['x'][19:]==original[a][19:]
                assert returned['C']['result']['returned']
            checks.append(dict(command=hex(command),driver=hex(DRIVER),sp=hex(f['sp']),
                               lr=hex(f['x'][30]),live_registers='X0..4, X19..30',
                               return_statuses=[0,6],real_spilled_frames=True))
        save(args.output/'checks.json',checks)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--output',type=Path,default=LIVE/'apfs-device-dispatch')
    run(p.parse_args())
