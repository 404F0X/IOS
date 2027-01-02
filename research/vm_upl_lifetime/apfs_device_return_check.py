"""Compare the real APFS device publication and caller's block conversion.

The two saved inputs contain both actual dev_init diagnostics. Independent
controls vary only the logical block width or remove one required input.
"""
import argparse
import copy
import ctypes as C
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from apfs_device_caller_check import add_words
from apfs_device_log_check import SECOND as ENTRY
from apfs_media_return_check import (ACTORS,B,HERE,KC,LIVE,compressed,limits,
    load,memory,parent,save,select,value)
from apfs_name_select_check import put

ALLOC=B+0x85ed478
INCOMPATIBLE=B+0xa7eb444


def compare(cases,words,fn,block,missing,*,expected_count=8388753):
    before=cases['target'];d=before['registers'][19]
    slot=before['device_output'];sp=before['sp']
    compatible=bool(block) and max(block,4096)%block==0
    end=ALLOC if compatible else INCOMPATIBLE
    for c in cases.values():
        assert c['entry']==ENTRY and c['registers'][20]==slot
        c['return_sentinel']=end
        if block!=512:put(c,d+0x4f4,block,4)
        if missing:limits.omit(c,d+0x510,8)
    t=parent.actual(before,*words)
    g=parent.reference(SimpleNamespace(apfs_parent_reference=fn),cases['C'])
    cells,beats=select.compare_memory(t,g)
    assert parent.frames(cases,t,g)
    x=t['frame']['x']
    assert t['frame']['sp']==sp+0xd0 and x[29]-0xf8==slot
    assert x[24]==value(cells,slot)==d and x[20]==block
    assert value(cells,d+0x4f0,4)==512
    edges=[(op,pc-B,a,n) for op,pc,a,n,_ in t['accesses'] if a==slot]
    assert edges==[('w',0xa6fab28,slot,8),('r',0xa7eb2f0,slot,8)]
    result=dict(words=t['instructions'],accesses=beats,block=block,
                stop=hex(t['stop']),strict=t['strict'],publication=edges)
    if missing:
        assert t['strict']==[[1,B+0xa7eb310,d+0x510,8]]
        return None,result
    assert not t['strict'] and t['stop']==end
    count=value(memory(before['blocks']),d+0x510)
    unit=max(4096,block);total=count*block
    assert count==expected_count and x[27]==total and x[22]==unit
    writes=[(pc-B,a-d,n) for op,pc,a,n,_ in t['accesses'] if op=='w' and d<=a<d+0x568]
    if compatible:
        normalized,remainder=divmod(total,unit)
        assert x[0]==x[21]==unit and x[9]==0 and x[30]==B+0xa7eb35c
        assert value(cells,d+0x4f4,4)==unit and value(cells,d+0x510)==normalized
        assert writes==([(0xa7eb34c,0x4f4,4),(0xa7eb350,0x510,8)] if unit>block else [])
        result.update(allocation=unit,normalized_count=normalized,unrepresented_bytes=remainder)
    else:
        assert not writes and x[9]==(unit%block if block else unit)
        assert value(cells,d+0x4f4,4)==block and value(cells,d+0x510)==count
        result.update(divisibility_remainder=x[9])
    result.update(original_count=count,original_block_bytes=total,writes=writes)
    return dict(target=t,C=g),result


def run(args,lib):
    words=add_words(KC(args.kernel),({},{}),[(0xa6fab24,0xa6fab4c),
        (0xa7eb128,0xa7eb12c),(0xa7eb2e8,0xa7eb35c)])
    reports=[]
    for w in (0,1):
        root=args.output/f'w{w}';root.mkdir(parents=True,exist_ok=True)
        base={a:load(args.parent/f'w{w}'/f'{a}.json.gz') for a in ACTORS}
        samples=[('saved',512)]
        if w:samples.extend([('equal',4096),('larger',8192),('nondivisor',3000),
                             ('zero',0),('missing-count',512)])
        for name,block in samples:
            cases=copy.deepcopy(base)
            pair,r=compare(cases,words,lib.apfs_device_constructor_return,block,name=='missing-count')
            if name=='saved':
                for a,row in pair.items():
                    parent.resume(cases[a],row)
                    compressed(root/f'{a}.json.gz',cases[a])
            reports.append(dict(writable=w,case=name,**r))
    status='PASS_APFS_DEVICE_RETURN'
    save(args.output/'compact.json',dict(status=status,reports=reports,
         hardware_input=False,saved_frames=2,controls=len(reports)-2))
    print(status,len(reports),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-device-log')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-device-return')
    args=p.parse_args()
    with TemporaryDirectory() as tmp:
        so=Path(tmp)/'device-return.so'
        subprocess.run(['gcc','-std=c11','-Wall','-Wextra','-Werror','-O2','-fPIC',
            '-shared','-Wl,--no-undefined',*[str(HERE/(u+'.c')) for u in limits.UNITS],
            '-o',str(so)],check=True)
        run(args,C.CDLL(str(so)))
