"""Use each volume constructor's lock groups on its APFS device frame.

Only the typed attribute, group, tag and three global pointers are shared.
The input counts already include the mounted file and the volume's locks.
"""
import argparse
from pathlib import Path

from apfs_device_buffers_check import (ACTORS,B,KC,LIVE,END as ENTRY,GROUP,
    compressed,drive,image,load,memory,parent,save,select,value)

ATTR=GROUP-16
TAG=B+0x700da10
TABLE=B+0x7f64ff0
NEXT=B+0xa6fa99c


def project(c,source):
    incoming=memory(source['blocks']);current=memory(c['blocks'])
    group=value(incoming,GROUP);attr=value(incoming,ATTR)
    assert group==value(incoming,GROUP-8)
    assert [value(incoming,group+i,4) for i in (0x10,0x14)]==[24,19]
    assert value(incoming,attr,4)==0 and value(incoming,TAG)==0x33000000
    for p,n in [(ATTR,24),(group,0x40),(attr,4),(TAG,8)]:
        assert all(p+j not in current for j in range(n))
        raw=bytes(incoming[p+j] for j in range(n))
        c['blocks'].append(dict(address=p,data=raw.hex()))
    c['device_lock_source']='apfs-volume-sync/construct; software group reused per actor'
    return group


def run(args):
    k=KC(args.kernel);words=image(k);reports=[]
    fix=parent.limits.fixups(k)[TABLE+0x50]
    entry=fix['target']
    for w in (0,1):
        root=args.output/f'w{w}'
        cases={a:load(args.parent/f'w{w}'/f'{a}.json.gz') for a in ACTORS}
        groups={}
        for a,c in cases.items():
            assert c['entry']==ENTRY
            groups[a]=project(c,load(args.groups/f'{a}.json.gz'))
        init=drive(root/'initialize',cases,words,k,NEXT)
        assert not init[-1]['strict'],init[-1]
        for a,c in cases.items():
            cells=memory(c['blocks']);group=groups[a];d=c['registers'][19]
            assert value(cells,d+0x38)==value(cells,TAG)
            assert value(cells,d+0x40)==0x420000
            for p in (d+0x48,d+0x58):
                assert value(cells,p,4)==0x22000000
                assert value(cells,p+4,4)==value(cells,group+4,4) and not value(cells,p+8)
            assert [value(cells,group+i,4) for i in (0x10,0x14)]==[26,20]
            assert value(cells,d+0x4d8)==TABLE and TABLE+0x50 not in cells
        call=drive(root/'callback',cases,words,k,entry)
        assert not call[-1]['strict'],call[-1]
        assert call[0]['strict']==[[1,B+0xa6fa9a0,TABLE+0x50,8]],call[0]
        for a,c in cases.items():
            cells=memory(c['blocks']);x=c['registers']
            assert value(cells,TABLE+0x50)==c['entry']==entry
            assert x[0]==x[19] and x[1]==c['sp']+0x60 and x[30]==B+0xa6fa9b4
            compressed(root/f'{a}.json.gz',c)
        reports.append(dict(writable=w,initialize=init,callback=call))
    status='PASS_APFS_DEVICE_LOCKS'
    save(args.output/'compact.json',dict(status=status,reports=reports,stop=hex(entry),
        counts_before=[24,19],counts_after=[26,20],table=hex(TABLE),slot=0x50,hardware_input=False))
    print(status,len(reports),hex(entry),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-device-buffers')
    p.add_argument('--groups',type=Path,default=LIVE/'apfs-volume-sync'/'construct')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-device-locks')
    run(p.parse_args())
