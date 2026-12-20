"""Build the non-null nx_mount options frame and follow it to hw.memsize.

Only the caller frame and the named input bytes are projected. The device,
allocator, geometry and completed diagnostics come from the image-size run.
The original epilogue must restore X23 from the new frame, and all subsequent
calls through the container header run with that same argument.
"""
import argparse
import ctypes as C
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

import apfs_device_caller_check as caller
import apfs_device_first_block_check as first
import apfs_device_return_check as returned
import apfs_nx_mount_check as mount
from apfs_media_return_check import (ACTORS,B,HERE,KC,LIVE,compressed,ctor,limits,
    load,memory,parent,save,select,value)
from apfs_name_select_check import put

OPTIONS=B+0x1d2c0000
SAVED=B+0xa6fa670
LANES=B+0x79562b0


def options(root,args,k,words,flags):
    cases={a:load(args.caller/f'{a}-input.json.gz') for a in ACTORS}
    for c in cases.values():
        assert c['entry']==caller.CALLER and not c['registers'][1]
        c['registers'][1]=OPTIONS
        ctor.add(c,OPTIONS,10)
        put(c,OPTIONS+4,0xffffffff,4);put(c,OPTIONS+8,flags,2)
        assert parent.declare(c,k,LANES,8)==bytes.fromhex('0400000100100020')
        parent.dictionary.replace(c,caller.PLATFORM,8,caller.CPU)
        parent.dictionary.replace(c,caller.CPU+0x13,1,4)
    rows=first.drive(root,cases,words,k,SAVED,
        stack_pcs=(B+0xa7eb1f4,B+0xa6fa660))
    assert not rows[-1]['strict'],rows[-1]
    for a,c in cases.items():
        x=c['registers'];s=c['sp'];cells=memory(c['blocks'])
        assert x[23]==value(cells,s+0x98)==OPTIONS and x[30]==caller.BACK
        assert x[0]==caller.DESC and x[1]==s+0x1d8
        expected=sum((0xffff if flags&mask else 0)<<(16*i)
                     for i,mask in enumerate((4,0x100,0x1000,0x2000)))
        assert value(cells,s+0xd0+0x90,16)==expected
        assert value(cells,s+0x88)==0xffffffff and value(cells,s+0x80)==0
        compressed(root/f'{a}.json.gz',c)
    return cases,rows


def joined(args,frames):
    folder=args.parent/'log/slice-00';cases={}
    for a,frame in frames.items():
        c=load(folder/f'{a}-input.json.gz')
        parent.resume(c,load(folder/f'{a}.json.gz'))
        assert c['entry']==returned.ENTRY and c['sp']==frame['sp']
        sp=c['sp'];src=memory(frame['blocks']);old=memory(c['blocks'])
        assert value(old,sp+0x98)==0 and value(src,sp+0x98)==OPTIONS
        # The prologue saves X28..X19, FP, LR in [SP+70, SP+D0).
        # The next 0x210 bytes belong to nx_mount, before its output slot
        # receives the constructed device. No constructor locals are replaced.
        for addr,n in [(OPTIONS,10),(sp+0x70,0x60+0x210)]:
            limits.omit(c,addr,n)
            c['blocks'].append(dict(address=addr,data=bytes(src[addr+j] for j in range(n)).hex()))
        assert value(memory(c['blocks']),c['device_output'])==0
        c['caller_profile']='A7EB124, non-null option words 0 / -1 / flags 0, descriptor path null'
        cases[a]=c
    return cases


def run(args,lib):
    k=KC(args.kernel);root=args.output
    words=first.add_words(k,({},{}),[(0xa7eb034,0xa7eb12c),(0xa7eb190,0xa7eb224),
        (0xa701790,0xa70183c),(0x81664f0,0x8166500),(0xa6fa650,0xa6fa670),
        (0xa6fab24,0xa6fab4c),(0xa7eb2e8,0xa7eb35c)])
    frames,prologue=options(root/'options',args,k,words,0)
    _,vector=options(root/'lane-control',args,k,words,0x100)
    cases=joined(args,frames)
    pair,geometry=returned.compare(cases,words,lib.apfs_device_constructor_return,
                                    512,False,expected_count=13668352)
    for a,row in pair.items():
        parent.resume(cases[a],row)
        assert cases[a]['registers'][23]==OPTIONS
    io=first.image(k)
    allocation=first.allocate(root,cases,k,io,1)
    hit=first.warm(root,cases,k,io)
    checked,validation=mount.checked(root/'header',root,k)
    capacity=mount.capacity(root,checked,k,mount.image(k),short=False,options=True)
    for c in checked.values():
        assert c['registers'][23]==OPTIONS and c['registers'][28]==0
        assert parent.section(k,c['registers'][0],11)[0]==b'hw.memsize\0'
    status='PASS_APFS_NX_OPTIONS'
    save(root/'compact.json',dict(status=status,options=prologue,lane_control=vector,
         geometry=geometry,allocation=allocation,cached=hit,validation=validation,
         capacity=capacity,stop=hex(mount.SYSCTL),hardware_input=False))
    print(status,hex(mount.SYSCTL),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--caller',type=Path,default=LIVE/'apfs-device-caller/w1/caller/slice-00')
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-device-image-geometry')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-options')
    args=p.parse_args()
    with TemporaryDirectory() as tmp:
        so=Path(tmp)/'options.so'
        subprocess.run(['gcc','-std=c11','-Wall','-Wextra','-Werror','-O2','-fPIC',
            '-shared','-Wl,--no-undefined',*[str(HERE/(u+'.c')) for u in limits.UNITS],
            '-o',str(so)],check=True)
        run(args,C.CDLL(str(so)))
