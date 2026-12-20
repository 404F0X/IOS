"""Compare the hand-written APFS device stores and allocation choices to KC.

Carry the original two service-miss frames untouched. Only the named controls
change the returned properties or the device geometry.
"""
import argparse
import copy
import ctypes as C
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from apfs_media_return_check import (ACTORS,B,END as ENTRY,HERE,KC,LIVE,
    compressed,limits,load,memory,parent,save,select,value)
from apfs_name_select_check import put

READ_ONLY=B+0xa6fa960
BUFFER=B+0x85ed478
FEATURE=B+0x85ed4c4


def image(k):
    decoder=parent.Cs(parent.CS_ARCH_ARM64,parent.CS_MODE_ARM)
    words={};decoded={}
    for lo,hi in [(0xa6fa7c0,0xa6fa7f8),(0xa6fa8e4,0xa6fa930)]:
        for pc in range(B+lo,B+hi,4):
            raw=k.word(pc)[0];i=next(decoder.disasm(raw,pc))
            words[pc]=raw;decoded[pc]=(i.mnemonic,i.op_str)
    return words,decoded


def check(cases,words,fn,end,expected,missing):
    for c in cases.values():c['return_sentinel']=end
    t=parent.actual(cases['target'],*words)
    g=parent.reference(SimpleNamespace(apfs_parent_reference=fn),cases['C'])
    # A retired slot in the preceding callback differs on entry. Compare all
    # accesses, including stack reads, and reject any use of the retired slot.
    sp=cases['target']['sp'];device=cases['target']['registers'][19]
    retired=range(sp-0x70,sp-0x68)
    for row in (t,g):
        assert all(a+n<=retired.start or a>=retired.stop for _,_,a,n,_ in row['accesses'])
    cells,beats=select.compare_memory(t,g,dead_bytes=retired)
    assert parent.frames(cases,t,g)
    writes=[(pc-B,a-device,n,int.from_bytes(bytes.fromhex(raw),'little'))
            for op,pc,a,n,raw in t['accesses'] if op=='w' and device+0x4f8<=a<device+0x508]
    planned=list(zip((0xa6fa7c4,0xa6fa7c8,0xa6fa7d0,0xa6fa7d8),
                     (0x4f8,0x4fc,0x500,0x504),(4,)*4,expected))
    assert writes==(planned[:3] if missing else planned)
    if missing:
        assert t['strict']==[[1,B+0xa6fa7d4,sp+0x5c,4]]
        assert value(cells,device+0x504,4)==value(memory(cases['target']['blocks']),device+0x504,4)
    else:
        assert not t['strict'] and t['stop']==end
        assert [value(cells,device+j,4) for j in range(0x4f8,0x508,4)]==expected
    return dict(target=t,C=g),dict(words=t['instructions'],accesses=beats,
        stop=hex(t['stop']),stores=writes,strict=t['strict'])


def run(args,lib):
    words=image(KC(args.kernel));reports=[]
    for w in (0,1):
        root=args.output/f'w{w}';root.mkdir(parents=True,exist_ok=True)
        base={a:load(args.parent/f'w{w}'/f'{a}.json.gz') for a in ACTORS}
        for c in base.values():
            assert c['entry']==ENTRY and c['registers'][29]==c['sp']+0xc0
            assert c['registers'][19]==limits.mount.SLOT
        controls=[('saved',0,512),('bit4',0x10,512)]
        if w:controls+=[('equal',0,4096),('larger',0,8192),('missing-solid',0,512)]
        for name,features,block in controls:
            cases=copy.deepcopy(base);missing=name=='missing-solid'
            end=READ_ONLY if not w else FEATURE if features&16 else BUFFER
            expected=[features,w,0,0]
            if name=='bit4':expected[2:]=[0x12345678,1]
            for c in cases.values():
                if name=='bit4':
                    for offset,v in zip((0x6c,0x64,0x5c),(features,expected[2],expected[3])):
                        put(c,c['sp']+offset,v,4)
                    put(c,limits.mount.SLOT+0x4f0,527,4)
                if block!=512:put(c,limits.mount.SLOT+0x4f4,block,4)
                if missing:limits.omit(c,c['sp']+0x5c,4)
            pair,record=check(cases,words,lib.apfs_device_limits_publish,end,expected,missing)
            if not missing:
                for a,r in pair.items():
                    x=r['frame']['x'];cells=memory(r['blocks'])
                    if end==BUFFER:
                        n=max(block*4,16384)
                        assert x[0]==value(cells,x[19]+0x78,4)==n and x[20]==x[19]+0x68
                        record['request']=n
                    elif end==FEATURE:
                        assert x[0]==512 and value(cells,x[19]+0x24,4)==32
                        record['request']=x[0]
                    else:assert B+0xa6fa7e0 not in r.get('trace',[])
                    if name=='saved':
                        parent.resume(cases[a],r)
                        compressed(root/f'{a}.json.gz',cases[a])
            reports.append(dict(case=name,writable=w,**record))
    status='PASS_APFS_LIMITS_PUBLISH'
    save(args.output/'compact.json',dict(status=status,reports=reports,
        saved_frames=2,controls=len(reports)-2,hardware_input=False))
    print(status,len(reports),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-service-miss')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-limits-publish')
    args=p.parse_args()
    with TemporaryDirectory() as tmp:
        so=Path(tmp)/'publish.so'
        subprocess.run(['gcc','-std=c11','-Wall','-Wextra','-Werror','-O2','-fPIC',
            '-shared','-Wl,--no-undefined',*[str(HERE/(u+'.c')) for u in limits.UNITS],
            '-o',str(so)],check=True)
        run(args,C.CDLL(str(so)))
