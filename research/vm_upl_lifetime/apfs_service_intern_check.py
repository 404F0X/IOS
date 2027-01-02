"""Follow the first IOMedia symbol insertion in the software eight-bucket pool.

Retain the missing lock state and the later missing count separately. A
Hashed flag alone does not establish that the bucket was published. Observe
the ordered link writes, the pool lock release and the actual withCString
return to serviceMatching.
"""
import argparse
from pathlib import Path

from apfs_media_service_check import (ACTORS, B, KC, LIVE, NAME, compressed,
    drive, image, load, memory, parent, save, select, value)
from apfs_service_string_check import INSERT

POOL=parent.symbol.POOL
TABLE=parent.symbol.TABLE
LOCK,COUNT=POOL+8,POOL+0x18
END=B+0x861f5e4
OBJECT_PCS=tuple(B+i for i in (0x85c0be8,0x85c0bf0,0x85c0d6c,0x85c1b0c))


def heads(cells):
    return [value(cells,TABLE+i*8) for i in range(8)]


def run(args):
    k=KC(args.kernel);words=image(k);reports=[]
    for w in (0,1):
        root=args.output/f'w{w}'
        cases={a:load(args.parent/f'w{w}'/f'{a}.json.gz') for a in ACTORS}
        old={};objects={}
        for a,c in cases.items():
            assert c['entry']==INSERT and c['registers'][2:5]==[NAME,7,0]
            cells=memory(c['blocks']);old[a]=heads(cells)
            objects[a]=value(cells,c['registers'][1])
            assert len([p for p in old[a] if p])==2 and old[a][0]==0
            assert all(not value(cells,p) for p in old[a] if p)
            assert LOCK not in cells and COUNT not in cells
        def advance(label):
            return drive(root/label,cases,words,k,END,stack_pcs=OBJECT_PCS)
        initial=advance('initial')
        assert initial[-1]['strict']==[[1,B+0x85c0c24,LOCK,8]],initial
        for a,c in cases.items():
            cells=memory(c['blocks'])
            assert value(cells,objects[a]+0xc,4)==(8<<14)|2 and heads(cells)==old[a]
            compressed(root/f'missing-lock-{a}.json.gz',c)
            parent.dictionary.replace(c,LOCK,8,0)
        locked=advance('locked')
        assert locked[-1]['strict']==[[1,B+0x85c0dcc,COUNT,4]],locked
        for a,c in cases.items():
            cells=memory(c['blocks'])
            owner=value(cells,c['registers'][21]+0x4a0,4)
            assert value(cells,LOCK)==owner!=0 and heads(cells)==old[a]
            assert c['registers'][27]==parent.symbol.hash_index(b'IOMedia')==0
            compressed(root/f'missing-count-{a}.json.gz',c)
            # Two nonempty chains of one object each. No resize is in flight.
            parent.dictionary.replace(c,COUNT,4,sum(bool(p) for p in old[a]))
            parent.dictionary.replace(c,POOL+0x1c,1,0)
        tail=advance('publish')
        assert not tail[-1]['strict'],tail
        for a,c in cases.items():
            cells=memory(c['blocks']);obj=objects[a]
            assert c['entry']==END and c['registers'][0]==obj
            assert value(cells,LOCK)==0 and value(cells,COUNT,4)==3
            assert heads(cells)==[obj+0x18]+old[a][1:] and value(cells,obj+0x18)==0
            accesses=[]
            for row in tail:
                path=root/'publish'/f"slice-{row['slice']:02d}"/f'{a}.json.gz'
                accesses.extend(load(path)['accesses'])
            stores=[(pc,addr) for op,pc,addr,_,_ in accesses
                    if op=='w' and addr in (COUNT,obj+0x18,TABLE,LOCK)]
            assert stores==[(B+0x85c0dd4,COUNT),(B+0x85c0de0,obj+0x18),
                            (B+0x85c0dec,TABLE),(B+0x85c0e54,LOCK)],stores
            compressed(root/f'{a}.json.gz',c)
        reports.append(dict(writable=w,initial=initial,locked=locked,published=tail,
            slot=0,count_before=2,count_after=3,unlocked=True,object_returned=True))
    status='PASS_APFS_SERVICE_INTERN'
    save(args.output/'compact.json',dict(status=status,reports=reports,stop=hex(END),
        symbol='IOMedia',software_pool=True,hardware_input=False,service_returned=False))
    print(status,len(reports),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-service-string')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-service-intern')
    run(p.parse_args())
