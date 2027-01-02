"""Resolve the loaded spaceman and its three free-queue slots from nx_mount.

Both executors continue from the copy of the selected checkpoint. No new
cache contents or read results are supplied to the lookups.
"""
import argparse
from pathlib import Path

from apfs_nx_load_check import (ACTORS,B,COPIED,KC,LIVE,READ,add_words,
    compressed,load,memory,parent,save,select,stop,tree,value)

SPACEMAN=B+0xa76dd5c
QUEUES=B+0xa76de4c


def image(k):
    return add_words(k,tree.image(k),[(0xa7ec800,0xa7ec820),
        (0xa76dd1c,0xa76de4c),(0xa8036b0,0xa803740),
        (0xa8013e4,0xa8014bc),(0xa801538,0xa801544)])


def resolve(root,cases,k,words,objects):
    nodes={e['oid']:int(e['object'],16) for e in objects}
    for c in cases.values():
        m=memory(c['blocks']);nx=c['registers'][25]
        assert c['entry']==COPIED and not value(m,nx+0xe0)
        header=value(m,nx+0xc0);cache=value(m,nx+0xd0)
        oid=value(m,header+0x98);sm=nodes[oid];data=value(m,sm+0x38)
        assert value(m,header+16)==423 and value(m,sm+0x80)==8872
        queue_oids=[value(m,data+0xd0+0x28*i) for i in range(3)]
        assert queue_oids==[41578,41577,0]
        assert all(not value(m,sm+0x1b0+8*i) for i in range(3))
    first=stop(root,'manager',cases,words,k,SPACEMAN)
    for c in cases.values():
        x=c['registers'];m=memory(c['blocks'])
        assert x[0]==0 and value(m,nx+0xe0)==sm==value(m,x[29]-0x70)
        assert value(m,cache+0x188)==value(m,header+0x58)==41579
    rows=stop(root,'queues',cases,words,k,QUEUES)
    expected=[nodes[q] if q else 0 for q in queue_oids]
    for a,c in cases.items():
        m=memory(c['blocks']);x=c['registers']
        assert x[0]==0 and x[22]==sm and x[25]==data
        assert [value(m,sm+0x1b0+8*i) for i in range(3)]==expected
        assert [value(m,p) for p in (x[29]-0x60,c['sp']+0x60,x[29]-0x68)]==expected
        compressed(root/f'{a}.json.gz',c)
    trace=[]
    for stage in ('manager','queues'):
        for path in sorted((root/stage).glob('slice-*/target.json.gz')):
            trace.extend(load(path)['trace'])
    assert READ not in trace and trace.count(B+0xa8013e4)==3
    return dict(manager=first,queues=rows,spaceman_oid=oid,spaceman=hex(sm),
                queue_oids=queue_oids,queue_objects=list(map(hex,expected)),
                queue_blocks=[value(m,p+0x80) if p else None for p in expected],
                device_reads=trace.count(READ))


def run(args):
    k=KC(args.kernel);words=image(k);reports={}
    source=load(args.parent/'compact.json')
    assert source['status']=='PASS_APFS_NX_LOAD'
    for name in ('vm','8g'):
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        reports[name]=r=resolve(args.output/name,cases,k,words,source['reports'][name]['objects'])
        print(name,r['spaceman_oid'],r['queue_blocks'],flush=True)
    status='PASS_APFS_NX_QUEUES'
    save(args.output/'compact.json',dict(status=status,reports=reports,
         stop=hex(QUEUES),hardware_input=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-load')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-queues')
    run(p.parse_args())
