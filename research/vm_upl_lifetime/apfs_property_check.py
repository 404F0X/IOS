"""Consume each side's published IOService plane at saved APFS property reads."""
import argparse
import ctypes as C
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

import apfs_device_count_check as count
import apfs_device_limits_check as limits
import apfs_plane_check as plane
import apfs_resource_caller_check as caller
import context_free_check as free
from apfs_hash_setup_check import ACTORS, B, Bus, KC, LIVE, Result, U, select
from apfs_name_select_check import HERE, ctor, load, memory, put, save, value
from apfs_query_decode_check import declare

FEATURES, CHARACTERISTICS, END = (B+p for p in (0xa15db40,0xa15de00,0x85c191c))
SPANS=[(0xa15db40,0xa15db7c),(0xa15de00,0xa15de3c),
       (0x85fa138,0x85fa18c),(0x85fa78c,0x85fa7a8)]
UNITS=('apfs_property',)
STACK_PCS=tuple(B+p for p in (0x85fa13c,0x85fa140,0x85fa144,0x85fa148,0x85fa790,0x85fa794))


def inputs(root,sample,actor,k):
    folder=Path(root)/sample
    c=load(folder/f'{actor}-input.json.gz')
    previous=load(folder/f'{actor}.json.gz')
    entry=CHARACTERISTICS if sample=='solidstate-missing-plane' else FEATURES
    assert previous['stop']==entry and previous['strict']==[[1,entry,limits.PLANE,8]]
    frame=previous['frame']
    c.update(entry=entry,sp=frame['sp'],registers=frame['x'],blocks=previous['blocks'])
    if actor=='target':c.update(initial_q=frame['q'],initial_nzcv=frame['nzcv']<<28)
    address,data=plane.publication(actor)
    assert len(data)==0x40 and address==plane.PLANE
    assert limits.PLANE not in memory(c['blocks'])
    ctor.add(c,limits.PLANE,8);put(c,limits.PLANE,address)
    c['blocks'].append(dict(address=address,data=data.hex()))
    for offset,target in [(0x130,B+0x85fa138),(0x118,B+0x85fa78c)]:
        slot=count.VTABLE+offset
        row=limits.fixups(k)[slot];assert row['target']==target
        c['blocks'].append(dict(address=slot,data=target.to_bytes(8,'little').hex(),source=row))
    literal=B+0x76ff5c2 if entry==CHARACTERISTICS else B+0x76fef84
    text=b'Device Characteristics' if entry==CHARACTERISTICS else b'IOStorageFeatures'
    assert declare(c,k,literal,len(text)+1)==text+b'\0'
    c.update(plane_producer=str(plane.OUT/f'{actor}.json.gz'),plane_value=address,
             property_literal=text.decode(),property_literal_address=literal,
             previous_scope=str(folder/f'{actor}.json.gz'))
    return c


def reference(lib,c):
    fn=lib.apfs_property_reference
    fn.argtypes=[C.POINTER(Bus),U,C.POINTER(U),C.POINTER(U),C.POINTER(free.CPUProfile),C.POINTER(Result)]
    x,sp=(U*31)(*c['registers']),U(c['sp'])
    def component(bus,cpu):
        r=Result();fn(C.byref(bus),c['entry'],x,C.byref(sp),C.byref(cpu),C.byref(r));return r
    g=free.zva_reference(lib,c,component=component)
    assert not g['errors'] and not g['calls'],g['errors']
    r=g['result']
    if r['status'] and not g['strict']:g['strict'].append([r['status'],r['stop'],r['missing'],r['width']])
    g.update(status=r['status'],stop=r['stop'],Device=[],frame=dict(x=list(x),sp=sp.value,pc=r['stop']))
    return g


def run(args):
    args.output.mkdir(parents=True,exist_ok=True)
    k=KC(args.kernel);words=select.source(k,args.output,SPANS)
    with TemporaryDirectory() as tmp:
        so=Path(tmp)/'property.so'
        subprocess.run(['gcc','-std=c11','-Wall','-Wextra','-Werror','-O2','-fPIC','-shared',
                        str(HERE/'apfs_property.c'),'-o',str(so)],check=True)
        lib=C.CDLL(str(so));checks=[]
        for sample in ('limits-512','limits-4096','solidstate-missing-plane'):
            cases={a:inputs(args.parent,sample,a,k) for a in ACTORS}
            pair,m=caller.outer.stage(args.output,sample,cases,words,lib,reference,END,stack_pcs=STACK_PCS)
            t=pair['target']
            assert t['instructions']==43
            assert t['trace'][15]==B+0x85fa138 and t['trace'][36]==B+0x85fa78c
            for a,row in pair.items():
                f=row['frame'];c=cases[a];cells=memory(row['blocks']);initial=memory(c['blocks'])
                assert f['sp']==c['sp']-0x60 and f['x'][29]==f['sp']+0x10
                assert f['x'][0]==c['property_literal_address'] and f['x'][19]==count.MEDIA
                assert f['x'][2]==f['x'][21]==c['plane_value'] and f['x'][3]==f['x'][20]==3
                assert f['x'][23]==count.MEDIA and f['x'][30]==B+0x85fa7a8
                live=(0,1,2,3,8,9,16,17,*range(19,31))
                assert all(f['x'][i]==t['frame']['x'][i] for i in live)
                assert value(cells,c['sp']-0x10)==c['registers'][29]
                assert value(cells,c['sp']-8)==c['entry']+0x3c
                assert value(cells,c['sp']-0x48)==B+0x85fa18c
                assert value(cells,c['plane_value'],0x40)==value(initial,c['plane_value'],0x40)
                assert value(cells,limits.mount.SLOT+0x4f8,16)==value(initial,limits.mount.SLOT+0x4f8,16)
                assert not any(r[0]=='w' and not f['sp']<=r[2]<c['sp'] for r in row['accesses'])
            assert pair['C']['result']['reads']==5 and pair['C']['result']['writes']==12
            checks.append(dict(sample=sample,words=43,segments=[15,21,7],
                               literal=cases['C']['property_literal'],stop=hex(END),
                               plane=hex(cases['C']['plane_value']),real_frames=True,
                               string_result_supplied=False))
        save(args.output/'checks.json',dict(status='PASS_APFS_PROPERTY',rows=checks,
             prior_limits_and_plane_words_reexecuted=0,
             boundary='OSSymbol string entry 85C191C; local lookup and recursive registry traversal pending'))
        print('PASS_APFS_PROPERTY',len(checks),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-device-limits')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-property')
    run(p.parse_args())
