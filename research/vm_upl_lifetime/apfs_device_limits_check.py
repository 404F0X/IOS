"""Third APFS device callback: real frame layout and live registry boundary."""
import argparse
import ctypes as C
from functools import lru_cache
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from types import SimpleNamespace

import apfs_device_context_check as context
import apfs_device_count_check as count
import apfs_device_dispatch_check as dispatch
import apfs_device_geometry_check as geometry
import apfs_resource_caller_check as caller
import apfs_volume_mount_check as mount
from apfs_hash_setup_check import ACTORS, B, KC, LIVE, select
from apfs_name_select_check import HERE, THREAD, ctor, memory, put, save, value
from apfs_query_decode_check import declare
from apfs_query_publish_check import resume
from vnode_ops_initialize_check import format8_members

ENTRY, PLANE, GUARD, WRITABLE = (B+p for p in (0xa6fa798,0xaba4290,0xab4d000,0xa159978))
FEATURES, ISWRITABLE, SOLIDSTATE = 0x4004644c,0x4004641d,0x4004644f
SPANS=count.SPANS+[(0xa6fa150,0xa6fa1bc),(0xa6fa798,0xa6fa7e4),
                   (0xa15f758,0xa15f788),(0xa15d1ec,0xa15d398),
                   (0xa15d4a4,0xa15d4e8),(0xa15dae8,0xa15db7c),
                   (0xa15dde8,0xa15de3c),(0xa15e15c,0xa15e168),
                   (0xa159978,0xa159984)]
UNITS=count.UNITS+('apfs_device_limits',)


@lru_cache(maxsize=1)
def fixups(k):
    base=B+0x7004000
    return format8_members(SimpleNamespace(data=k.raw,read=lambda a,n:k.raw[a-base:a-base+n]))


def omit(c,address,n):
    blocks=[]
    for block in c['blocks']:
        start=block['address'];data=bytes.fromhex(block['data']);end=start+len(data)
        if end<=address or start>=address+n:blocks.append(block);continue
        if start<address:blocks.append(dict(address=start,data=data[:address-start].hex()))
        if end>address+n:blocks.append(dict(address=address+n,data=data[address+n-start:].hex()))
    c['blocks']=blocks


def inputs(parent,actor,k,sample='blockcount-4096'):
    c=resume(Path(parent)/sample,actor,ENTRY,ctor.SP)
    # The earlier two scopes did not consume the APFS caller's FP/locals.
    # Admit their real layout now from A6FA654/A6FA670, rather than treating
    # the earlier function-ABI register sentinel as an address.
    sub=int.from_bytes(k.word(B+0xa6fa654)[0],'little')
    add=int.from_bytes(k.word(B+0xa6fa670)[0],'little')
    assert sub==0xd10343ff and add==0x910303fd
    allocation=(sub>>10)&0xfff;offset=(add>>10)&0xfff
    assert allocation==0xd0 and offset==0xc0
    c['registers'][29]=c['sp']+offset
    for address,n,pc in [(c['sp']+0x68,8,B+0xa6fa67c),
                         (c['sp']+0x64,4,B+0xa6fa680),
                         (c['sp']+0x5c,8,B+0xa6fa684)]:
        put(c,address,0,n)
    c['outer_frame_layout']=dict(parent_sp=c['sp']+allocation,sp=c['sp'],fp=c['registers'][29],
        source=[[hex(B+p),k.word(B+p)[0].hex()] for p in (0xa6fa654,0xa6fa670,0xa6fa67c,0xa6fa680,0xa6fa684)],
        output_addresses=[c['sp']+offset-0x54,c['sp']+offset-0x58,c['sp']+offset-0x5c,c['sp']+0x5c])
    for address,target in [(geometry.DEFAULT+0x10,B+0xa6fa150),(B+0x7e9a218,GUARD),
                           (B+0x7e9a238,PLANE),(count.VTABLE+0x5d0,WRITABLE)]:
        row=fixups(k)[address];assert row['target']==target
        c['blocks'].append(dict(address=address,data=target.to_bytes(8,'little').hex(),source=row))
    # Canary value is an explicit software function-ABI input. The service
    # plane is a missing live registry object, not a zero-valued property.
    ctor.add(c,GUARD,8);put(c,GUARD,0x5aa55aa55aa55aa5)
    ctor.add(c,B+0xaba0e60,8)
    for address in (B+0xa15f238,B+0xa15f224,B+0xa15f244):declare(c,k,address,4)
    assert PLANE not in memory(c['blocks'])
    return c


def run(args):
    args.output.mkdir(parents=True,exist_ok=True)
    k=KC(args.kernel);words=select.source(k,args.output,SPANS)
    with TemporaryDirectory() as tmp:
        so=Path(tmp)/'limits.so'
        subprocess.run(['gcc','-std=c11','-Wall','-Wextra','-Werror','-O2','-fPIC','-shared',
                        *[str(HERE/(s+'.c')) for s in UNITS],'-o',str(so)],check=True)
        lib=C.CDLL(str(so))
        execute=caller.joined_reference(words,lib.apfs_device_limits_reference)
        direct=caller.joined_reference(words,lib.apfs_device_limits_query_reference)
        checks=[]
        for size in (512,4096):
            name=f'limits-{size}'
            cases={a:inputs(args.parent,a,k,f'blockcount-{size}') for a in ACTORS}
            pair,m=caller.outer.stage(args.output,name,cases,words,lib,execute,B+0xa15db40,missing=(PLANE,8))
            for a,row in pair.items():
                f=row['frame'];cells=memory(row['blocks']);before=memory(cases[a]['blocks'])
                assert f['sp']==ctor.SP-0x240 and f['x'][29]==ctor.SP-0x120
                assert f['x'][19:]==pair['target']['frame']['x'][19:]
                # Real default callback output pointers originate from FP/SP.
                assert f['x'][24]==mount.SLOT
                vnop_sp=ctor.SP-0x80-0x60
                assert value(cells,vnop_sp+0x30)==ctor.SP+0x6c
                assert value(cells,vnop_sp+0x38)==ctor.SP+0x68
                assert value(cells,vnop_sp+0x40)==ctor.SP+0x64
                assert value(cells,vnop_sp+0x48)==ctor.SP+0x5c
                assert value(cells,mount.SLOT+0x4f8,16)==value(before,mount.SLOT+0x4f8,16)
                assert not any(r[0]=='w' and mount.SLOT+0x4f8<=r[2]<mount.SLOT+0x508 for r in row['accesses'])
                assert value(cells,context.CONTEXT)==THREAD
            checks.append(dict(name=name,words=pair['target']['instructions'],stop=hex(B+0xa15db40),
                               missing=[hex(PLANE),8],four_fields_published=False,fp=hex(ctor.SP+0xc0)))
        for name,cmd,byte,absent in [('features-missing-plane',FEATURES,0,False),
                                    ('solidstate-missing-plane',SOLIDSTATE,0,False),
                                    ('writable-false',ISWRITABLE,0,False),
                                    ('writable-true',ISWRITABLE,1,False),
                                    ('writable-missing-byte',ISWRITABLE,0,True)]:
            cases={a:inputs(args.parent,a,k) for a in ACTORS}
            for c in cases.values():
                c.update(entry=dispatch.ENTRY)
                c['registers'][:5]=[mount.ALT,cmd,dispatch.OUTPUT,0,context.TRO]
                c['registers'][30]=ctor.END
                ctor.add(c,dispatch.OUTPUT,8,0xcc)
                if absent:omit(c,count.MEDIA+0x9d,1)
                else:put(c,count.MEDIA+0x9d,byte,1)
            missing=(count.MEDIA+0x9d,1) if absent else (PLANE,8) if cmd!=ISWRITABLE else None
            end=B+0xa15997c if absent else B+0xa15db40 if cmd==FEATURES else B+0xa15de00 if cmd==SOLIDSTATE else ctor.END
            pair,m=caller.outer.stage(args.output,name,cases,words,lib,direct,end,missing=missing)
            for a,row in pair.items():
                assert row['frame']['x'][19:]==pair['target']['frame']['x'][19:]
                if not missing:
                    assert row['frame']['sp']==ctor.SP and row['frame']['x'][0]==0
                    assert row['frame']['x'][19:]==cases[a]['registers'][19:]
                    assert value(memory(row['blocks']),dispatch.OUTPUT,4)==byte
                    assert ['w',B+0xa15e160,dispatch.OUTPUT,4,byte.to_bytes(4,'little').hex()] in row['accesses']
            checks.append(dict(name=name,command=hex(cmd),words=pair['target']['instructions'],
                               stop=hex(end),missing=missing,writable=byte if not missing else None))
        cases={a:inputs(args.parent,a,k,'zero-media') for a in ACTORS}
        pair,_=caller.outer.stage(args.output,'zero-count',cases,words,lib,execute,B+0xa6fa80c)
        assert all(row['frame']['sp']==ctor.SP for row in pair.values())
        checks.append(dict(name='zero-count',words=pair['target']['instructions'],stop=hex(B+0xa6fa80c)))
        save(args.output/'checks.json',dict(status='PASS_APFS_DEVICE_LIMITS',rows=checks,
             prior_geometry_and_count_words_reexecuted=0,
             pending_fields=['device+0x4f8','device+0x4fc','device+0x500','device+0x504'],
             live_source='gIOServicePlane at ABA4290; cold pointer fixup 7E9A238',
             public_producer='xnu-xnu-10063.141.1/iokit/Kernel/IOService.cpp:455',
             public_consumer='xnu-xnu-10063.141.1/iokit/Kernel/IORegistryEntry.cpp:520'))
        print('PASS_APFS_DEVICE_LIMITS',len(checks),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-device-count')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-device-limits')
    run(p.parse_args())
