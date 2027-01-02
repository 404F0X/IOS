"""APFS default logical block size from a real IOMedia minor-table query."""
import argparse
import ctypes as C
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from types import SimpleNamespace

import apfs_device_context_check as context
import apfs_device_dispatch_check as dispatch
import apfs_resource_caller_check as caller
import apfs_volume_mount_check as mount
from apfs_hash_setup_check import ACTORS, B, KC, LIVE, select
from apfs_name_select_check import HERE, THREAD, ctor, load, memory, put, save, value
from vnode_ops_initialize_check import format8_members

ENTRY, END, LOG = (B+p for p in (0xa6fa73c,0xa6fa780,0xa737ec4))
DEFAULT=B+0x7f64ff0
DESC, REGISTRY, TABLE, PAGE = (B+p for p in (0x18d06000,0x18d07000,0x18d08000,0x18d09000))
SPANS = context.SPANS+dispatch.SPANS+[(0xa6fa598,0xa6fa650),(0xa6fa73c,0xa6fa780),
                                    (0xa15f35c,0xa15f488)]
UNITS = tuple(dict.fromkeys(context.UNITS+dispatch.UNITS+('apfs_device_geometry',)))


def fixture(k,size,active=True):
    x=[0x19190000+i*0x100 for i in range(31)]
    x[19]=mount.SLOT;x[21]=DESC;x[30]=ctor.END
    c=dict(entry=ENTRY,sp=ctor.SP,registers=x,initial_q=bytes(512).hex(),
           initial_nzcv=0x20000000,architecture={'tpidr_el1':THREAD},
           blocks=[],profile=1,boundaries=[],opaque_return_pac=True,unicorn_cpu_model=3,
           cpu_profile=dict(dczid_el0=4,zva_el1_allowed=True,native_observation=False))
    ctor.add(c,ctor.STACK,0x4000,0xcc)
    ctor.add(c,THREAD,0x800)
    put(c,THREAD+0x1a8,3,4);put(c,THREAD+0x4a0,0x1234,4)
    context.stock(c,k)
    dispatch.stock(c,k,mount.ALT)
    for address,n,fill in [(mount.SLOT,0x568,0xcc),(DESC,16,0),(REGISTRY,16,0),
                           (TABLE,8,0),(PAGE,0x50,0),(B+0xadf6068,8,0)]:
        ctor.add(c,address,n,fill)
    for a,v,n in [(DESC,mount.ALT,8),(mount.SLOT+8,0,8),(B+0xadf6068,REGISTRY,8),
                  (REGISTRY,TABLE,8),(REGISTRY+8,1,4),(TABLE,PAGE,8),
                  (PAGE,1 if active else 0,1),(PAGE+0x20,size,8)]:
        put(c,a,v,n)
    base=B+0x7004000
    fix=format8_members(SimpleNamespace(data=k.raw,read=lambda a,n:k.raw[a-base:a-base+n]))
    row=fix[DEFAULT]
    assert row['target']==B+0xa6fa598
    c['blocks'].append(dict(address=DEFAULT,data=row['target'].to_bytes(8,'little').hex(),source=row))
    c.update(logical_block_size=size,active_minor=active,
             software_route='major 1 minor 0 VBLK; live IOMedia minor entry')
    return c


def attach(c,root,slot,vnode,actor='C',sample='blocksize-4096'):
    """Transfer the proved publication into a recipient's device wrapper."""
    assert actor in ACTORS
    assert slot==mount.SLOT and vnode==mount.ALT
    rows={a:load(Path(root)/sample/f'{a}.json.gz') for a in ACTORS}
    sizes=[]
    for a,row in rows.items():
        assert row['stop']==END and not row['status'],(a,row['stop'])
        cells=memory(row['blocks'])
        assert value(cells,mount.SLOT)==mount.ALT
        sizes.append(value(cells,mount.SLOT+0x4f4,4))
        assert sizes[-1]==value(cells,mount.SLOT+0x4f0,4)
        publication=[r for r in row['accesses'] if r[:2]==['w',B+0xa6fa778]]
        assert publication==[['w',B+0xa6fa778,mount.SLOT+0x4f4,4,
                              sizes[-1].to_bytes(4,'little').hex()]],(a,publication)
    assert sizes[0]==sizes[1]
    size=value(memory(rows[actor]['blocks']),mount.SLOT+0x4f4,4)
    cells=memory(c['blocks'])
    assert value(cells,slot)==vnode
    for offset in (0x4f4,0x4f0):
        if slot+offset not in cells:ctor.add(c,slot+offset,4)
        else:assert all(slot+offset+j in cells for j in range(4))
        put(c,slot+offset,size,4)
    return size


def run(args):
    args.output.mkdir(parents=True,exist_ok=True)
    k=KC(args.kernel);words=select.source(k,args.output,SPANS)
    with TemporaryDirectory() as tmp:
        so=Path(tmp)/'geometry.so'
        subprocess.run(['gcc','-std=c11','-Wall','-Wextra','-Werror','-O2','-fPIC','-shared',
                        *[str(HERE/(s+'.c')) for s in UNITS],'-o',str(so)],check=True)
        lib=C.CDLL(str(so));execute=caller.joined_reference(words,lib.apfs_device_geometry_reference)
        checks=[]
        for name,size,active in [('blocksize-512',512,True),('blocksize-4096',4096,True),
                                 ('inactive-minor',4096,False)]:
            cases={a:fixture(k,size,active) for a in ACTORS}
            pair,m=caller.outer.stage(args.output,name,cases,words,lib,execute,
                                     END if active else LOG,pending=not active)
            for a,row in pair.items():
                f=row['frame']
                assert f['x'][21:29]==cases[a]['registers'][21:29]
                cells=memory(row['blocks'])
                assert value(cells,mount.SLOT)==mount.ALT
                assert value(cells,mount.SLOT+0x4d8)==DEFAULT
                assert value(cells,mount.SLOT+0x4c0,1)==1
                assert value(cells,mount.SLOT+0x4b8)==0
                if active:
                    assert f['sp']==ctor.SP and f['x'][0]==size
                    assert f['x'][19:30]==cases[a]['registers'][19:30]
                    assert f['x'][30]==B+0xa6fa778
                    assert value(cells,mount.SLOT+0x4f4,4)==value(cells,mount.SLOT+0x4f0,4)==size
                    assert value(cells,context.CONTEXT,16)==0
                    assert value(cells,context.FREED)==context.CONTEXT
                    assert value(cells,context.CACHE+6,2)==1
                else:
                    assert f['sp']==ctor.SP-0x40 and f['x'][30]==B+0xa6fa62c
                    assert value(cells,mount.SLOT+0x4f4,4)==0xcccccccc
                    assert value(cells,context.CONTEXT)==THREAD
            assert value(m,THREAD+0x1a8,4)==3 and value(m,THREAD+0x4a0,4)==0x1234
            accesses=pair['target']['accesses']
            reads=[r for r in accesses if r[:2]==['r',B+0xa15f47c]]
            assert len(reads)==int(active)
            if active:assert reads[0][2:4]==[PAGE+0x20,8]
            assert not any(r[0]=='w' and PAGE<=r[2]<PAGE+0x50 for r in accesses)
            checks.append(dict(name=name,words=pair['target']['instructions'],
                               published=size if active else None,stop=hex(pair['target']['stop']),
                               context_released=active))
        # Exercise the import interface using each independently produced side.
        for sample in ('blocksize-512','blocksize-4096'):
            for a in ACTORS:
                recipient=dict(blocks=[]);ctor.add(recipient,mount.SLOT,8);put(recipient,mount.SLOT,mount.ALT)
                assert attach(recipient,args.output,mount.SLOT,mount.ALT,a,sample)==int(sample.split('-')[1])
        save(args.output/'checks.json',dict(status='PASS_APFS_DEVICE_GEOMETRY',rows=checks,
             inactive_limit='errno 9 reaches real APFS logging call before fallback publication'))
        print('PASS_APFS_DEVICE_GEOMETRY',len(checks),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--output',type=Path,default=LIVE/'apfs-device-geometry')
    run(p.parse_args())
