"""Check the real IOMedia write gate following the single-page transfer.

Keep the missing open-state load. Compare two separate store components:
the IOMedia initializer's zero and the access publication after an open.
The latter takes an explicit aggregate access value. No provider, successful
open, disk completion or hardware connection is inferred.
"""
import argparse
import copy
from pathlib import Path

import apfs_nx_iopl_return_check as prior
from apfs_nx_iopl_return_check import (ACTORS,B,BUFFER,KC,LIVE,MEDIA_WRITE,
    add_words,compressed,load,memory,parent,read,save,select,stop,value)

MEDIA=parent.count.MEDIA
ACCESS=MEDIA+0xb0
INITIAL=B+0xa159c0c
MASK=B+0xa158420
PUBLISH=B+0xa158524
NOT_OPEN=0xe00002cd
COMPLETION=B+0xa160138
COMPLETE=B+0x8661ae4
PROVIDER=B+0x86021c8


def image(k):
    return add_words(k,prior.image(k),[(0xa158fa8,0xa159178),(0xa15797c,0xa15799c),
        (0x865e84c,0x865e858),(0xa162fb0,0xa162fe0),(0xa160138,0xa160230),
        (0xa159c0c,0xa159c10),(0xa158420,0xa158424),(0xa158524,0xa158528)])


def publish(root,cases,k,words,opened):
    writers=copy.deepcopy(cases)
    for c in writers.values():
        assert ACCESS not in memory(c['blocks'])
        parent.ctor.add(c,ACCESS,4,0xcc)
        if opened:
            c['entry']=MASK;c['registers'][20]=MEDIA;c['registers'][27]=3
        else:
            c['entry']=INITIAL;c['registers'][19]=MEDIA
    mask=None
    if opened:
        mask=stop(root,'mask',writers,words,k,MASK+4)
        for c in writers.values():
            assert c['registers'][24]==3
            c['entry']=PUBLISH
    stored=stop(root,'published' if opened else 'initialized',writers,words,k,
        PUBLISH+4 if opened else INITIAL+4)
    for a,c in cases.items():
        pair=writers[a]
        c['blocks']=pair['blocks']
        assert value(memory(c['blocks']),ACCESS,4)==(3 if opened else 0)
        c['media_access_case']=dict(store=hex(PUBLISH if opened else INITIAL),
            condition='aggregate 3, provider/client work assumed upstream' if opened
                else 'fresh initialization reached its zero store',
            open_sequence_replayed=False)
    return dict(mask=mask,store=stored)


def follow(root,cases,k,words):
    first=cases['target'];x=first['registers'];m=memory(first['blocks'])
    desc=x[3];va=value(m,BUFFER+0x68);payload=read(m,va,4096)
    assert first['entry']==MEDIA_WRITE and x[0]==MEDIA and x[2]==65550*4096
    assert value(m,MEDIA+0x9d,1)==1 and value(m,desc+0x88,4)==1
    assert value(m,MEDIA+0xa8)-x[2]>=value(m,desc+0x50)==4096
    assert ACCESS not in m
    missing=stop(root,'access',cases,words,k,PROVIDER,[1,B+0xa158fec,ACCESS,4])
    closed=copy.deepcopy(cases)
    cold=publish(root,closed,k,words,False)
    rejected=stop(root,'rejected',closed,words,k,COMPLETION)
    for c in closed.values():
        assert c['registers'][:4]==[BUFFER,0,NOT_OPEN,0]
    cleanup=stop(root,'cleanup',closed,words,k,COMPLETE)
    for a,c in closed.items():
        assert c['registers'][:2]==[desc,0] and c['registers'][30]==B+0xa160208
        assert value(memory(c['blocks']),desc+0x88,4)==1
        compressed(root/f'closed-{a}.json.gz',c)
    opened=publish(root,cases,k,words,True)
    accepted=stop(root,'provider',cases,words,k,PROVIDER)
    for c in cases.values():
        y=c['registers']
        assert y[0]==MEDIA and y[19:24]==[x[5],x[4],desc,MEDIA,x[2]+value(m,MEDIA+0xa0)]
        assert y[30]==B+0xa15911c
    registry=value(m,MEDIA+0x10)
    waiting=stop(root,'generation',cases,words,k,B+0xa15911c,[1,B+0x86021e0,registry+16,4])
    for a,c in cases.items():
        assert read(memory(c['blocks']),va,4096)==payload
        compressed(root/f'{a}.json.gz',c)
    return dict(access=missing,cold=cold,rejected=rejected,cleanup=cleanup,opened=opened,
        accepted=accepted,generation=waiting,state_missing=hex(ACCESS),
        closed_result=hex(NOT_OPEN),closed_transferred=0,cleanup_call=hex(COMPLETE),
        provider_query=hex(PROVIDER),generation_address=hex(registry+16),
        offset=x[2],requested=4096,actual_provider_supplied=False,storage_io_performed=False)


def run(args):
    k=KC(args.kernel);words=image(k);reports={}
    for name in ('vm','8g'):
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        reports[name]=r=follow(args.output/name,cases,k,words)
        print(name,r['closed_result'],r['cleanup_call'],r['generation_address'],flush=True)
    status='PASS_APFS_NX_MEDIA_WRITE'
    save(args.output/'compact.json',dict(status=status,reports=reports,hardware_input=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-iopl-return')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-media-write')
    run(p.parse_args())
