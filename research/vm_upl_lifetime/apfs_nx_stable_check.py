"""Record the accepted checkpoint and stop at the DeviceTree plane load."""
import argparse
from pathlib import Path

import apfs_device_log_check as log
from apfs_nx_spaceman_check import (ACTORS,B,END,KC,LIVE,add_words,
    compressed,load,memory,parent,save,select,stop,value)

SEARCHED=B+0xa7ed084
PLANE=B+0xaba4208
PATH=B+0x796551c
LOOKUP=B+0x85f53b8
FORMAT=b'%s:%d: %s checkpoint search: largest xid %lld, best xid %lld @ %d\n\0'


def image(k):
    return add_words(k,log.image(k),[(0xa7ed000,0xa7ed094),(0xa7ecee4,0xa7ecf20),
        (0xa72ef00,0xa72ef38)])


def follow(root,cases,k,words):
    for c in cases.values():
        x=c['registers'];m=memory(c['blocks']);nx=x[25]
        assert c['entry']==END and value(m,x[29]-0xd8)==value(m,x[23]+16)==423
        assert value(m,c['sp']+0xe8)==423 and x[28]==3
        assert parent.declare(c,k,B+0x7991e9f,len(FORMAT))==FORMAT
        prefix=log.message(c)
        c['architecture']['cntvctss_el0']+=24
    accepted=stop(root,'accepted',cases,words,k,SEARCHED)
    for c in cases.values():
        m=memory(c['blocks']);x=c['registers']
        assert x[22]==nx and value(m,x[19]+16)==value(m,x[23]+16)==x[21]==423
        assert not value(m,value(m,nx+0xc0)+0x38)
        line=log.message(c)[len(prefix):]
        assert line.endswith('nx_mount:1617: disk0s1 checkpoint search: largest xid 423, best xid 423 @ 3\n'),repr(line)
        parent.iterator.fix(c,k,B+0x7f64f48,PLANE)
        assert parent.declare(c,k,PATH,8)==b'/chosen\0'
    pending=stop(root,'plane',cases,words,k,LOOKUP,[1,B+0xa72ef1c,PLANE,8])
    for a,c in cases.items():
        assert c['registers'][8]==PLANE
        compressed(root/f'{a}.json.gz',c)
    return dict(accepted=accepted,pending=pending,checkpoint_log=line,slot=3,xid=423)


def run(args):
    k=KC(args.kernel);words=image(k);reports={}
    for name in ('vm','8g'):
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        reports[name]=r=follow(args.output/name,cases,k,words)
        print(name,r['checkpoint_log'].strip(),flush=True)
    status='PASS_APFS_NX_STABLE'
    save(args.output/'compact.json',dict(status=status,reports=reports,
         stop=hex(B+0xa72ef1c),hardware_input=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-spaceman')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-stable')
    run(p.parse_args())
