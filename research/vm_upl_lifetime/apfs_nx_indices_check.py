"""Carry the stable checkpoint indices into nx_mount's new transaction call."""
import argparse
from pathlib import Path

import apfs_device_log_check as log
from apfs_nx_chosen_check import (ACTORS,B,KC,LIVE,RETURN,add_words,
    compressed,load,memory,parent,save,select,stop,value)

WALKED=B+0xa7ecf5c
LOGGED=B+0xa7ecfb8
CREATE=B+0xa80c1fc
FORMAT=b'%s:%d: %s stable checkpoint indices: desc %d data %d\n\0'


def image(k):
    words=parent.image(k)
    for output,extra in zip(words,log.image(k)):output.update(extra)
    return add_words(k,words,[(0xa7ecf1c,0xa7ecfd0),(0xa7ed57c,0xa7ed598),
        (0xa7ed694,0xa7ed6a8),(0xa7f96e0,0xa7f9784),(0xa7f02f0,0xa7f0358)])


def queue(m,cache):
    at=value(m,cache+0x2d8);entries={}
    while at:
        assert at not in entries and not value(m,at+0x14,1)&32
        entries[at]=value(m,at+0x70);at=value(m,at+0x58)
    return entries


def indices(m,p):
    return [value(m,p+i,4) for i in (0x88,0x8c,0x90,0x94)]


def follow(root,cases,k,words):
    for c in cases.values():
        x=c['registers'];m=memory(c['blocks']);nx=x[22];sp=c['sp']
        assert c['entry']==RETURN and x[0]==0 and nx==value(m,sp+0xf8)
        cache=value(m,nx+0xd0);before=queue(m,cache);lock=value(m,cache+8)
        assert list(before.values())==[1,1025,41575,41576,41577,41578]
        original=x[23];work=value(m,sp+0xb8)
        assert original!=work==value(m,nx+0xc0)
        assert indices(m,original)==indices(m,work)==[2,2,4,5]
        flags=value(m,work+0x4f0)
    walked=stop(root,'cache',cases,words,k,WALKED)
    for c in cases.values():
        m=memory(c['blocks'])
        assert queue(m,cache)==before and value(m,cache+8)==lock
        assert parent.declare(c,k,B+0x7991fad,len(FORMAT))==FORMAT
        prefix=log.message(c)
        c['architecture']['cntvctss_el0']+=24
    logged=stop(root,'logged',cases,words,k,LOGGED)
    for c in cases.values():
        line=log.message(c)[len(prefix):]
        assert line.endswith('nx_mount:1644: disk0s1 stable checkpoint indices: desc 2 data 4\n'),repr(line)
    call=stop(root,'call',cases,words,k,CREATE)
    for a,c in cases.items():
        x=c['registers'];m=memory(c['blocks'])
        assert x[:3]==[nx,424,nx+0xd8] and x[30]==B+0xa7ed6a8
        assert x[21]==value(m,original+16)==423 and not value(m,nx+0xd8)
        assert [value(m,sp+i) for i in (0x70,0x68)]==[2,4]
        assert indices(m,original)==[2,2,4,5] and indices(m,work)==[0]*4
        assert value(m,work+0x4f0)==flags&~2
        compressed(root/f'{a}.json.gz',c)
    return dict(walked=walked,logged=logged,call=call,cache_blocks=list(before.values()),
                line=line,stable_indices=[2,4],working_indices=[0]*4,requested_xid=424)


def run(args):
    k=KC(args.kernel);words=image(k);reports={}
    for name in ('vm','8g'):
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        reports[name]=r=follow(args.output/name,cases,k,words)
        print(name,r['line'].strip(),flush=True)
    status='PASS_APFS_NX_INDICES'
    save(args.output/'compact.json',dict(status=status,reports=reports,
         stop=hex(CREATE),hardware_input=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-chosen')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-indices')
    run(p.parse_args())
