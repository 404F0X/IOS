"""Finish nx_mount from its post-TRIM diagnostic to its saved ABI return.

Use the two pre-existing reaper objects, the cached APSB and the live
transaction. Only the defrag allocation receives new software stock. The
return address is the original component harness sentinel, not a VFS caller.
"""
import argparse
from pathlib import Path

import apfs_nx_omap_check as omap
import apfs_query_drop_check as drop
from apfs_device_caller_check import ctor
from apfs_nx_biodone_check import (ACTORS,B,KC,LIVE,ZONE,add_words,compressed,
    load,memory,parent,read,save,select,stop,value)
from apfs_nx_freeze_return_check import RETURN
from apfs_nx_indices_check import queue
from apfs_nx_object_check import provision
from apfs_nx_transaction_check import COUNTERS

REAPER=B+0xa76ff28
LIST=B+0xa76ffd4
DEFRAG=B+0xa70fe0c
VIEW=B+0x7f6bd70
READY=B+0xa7ed9c4
SCAN=B+0xa7eae20
VOLUME=B+0xa7eaebc
SCANNED=B+0xa7ed730
EPILOGUE=B+0xa7eb648
GROUP=B+0xae14ce8


def image(k):
    return add_words(k,omap.image(k),drop.SPANS+[(0xa7ed9b4,0xa7ed9f4),
        (0xa76ff00,0xa770000),(0xa76ebc4,0xa76ec54),(0xa7f57bc,0xa7f5848),
        (0xa70fe0c,0xa70feb4),(0xa7ed704,0xa7ed770),(0xa7eae20,0xa7eaf60),
        (0x85ed510,0x85ed560),(0x802bbfc,0x802bc50),(0xa7eb648,0xa7eb684)])


def cached(m,obj,oid,block,raw):
    assert value(m,obj+0x70)==oid and value(m,obj+0x80)==block
    body=value(m,obj+0xc0)
    assert value(m,body+8)==oid and value(m,body+16)==423
    assert len(raw)==4096 and read(m,body,4096)==raw
    return body


def reaper(root,cases,k,words,blocks,nx):
    m=memory(cases['target']['blocks']);cache=value(m,nx+0xd0)
    objects={oid:p for p,oid in queue(m,cache).items()}
    obj=objects[1025];entry=objects[41575]
    assert obj==value(m,nx+0xf0)
    payload=cached(m,obj,1025,8870,blocks[8870])
    cached(m,entry,41575,8871,blocks[8871])
    assert not value(m,payload+0x58) and value(m,payload+0x30)==41575
    refs=[value(m,p+0x18) for p in (obj,entry)]
    before=[value(m,p) for p in refs]
    held=stop(root,'retained',cases,words,k,REAPER)
    for c in cases.values():
        cur=memory(c['blocks'])
        assert c['registers'][0]==0 and value(cur,c['sp']+0x28)==obj
        assert value(cur,refs[0])==before[0]+(1<<40)
    lookup=stop(root,'lookup',cases,words,k,omap.LOOKUP)
    for c in cases.values():
        assert c['registers'][:8]==[cache,0x80000000,41575,B+0x7f6ab40,0,4096,0,0]
    found=stop(root,'found',cases,words,k,LIST)
    for c in cases.values():
        cur=memory(c['blocks'])
        assert c['registers'][0]==0 and value(cur,c['sp']+0x20)==entry
        assert value(cur,refs[1])==before[1]+(1<<40)
    released=stop(root,'released',cases,words,k,DEFRAG)
    for c in cases.values():
        cur=memory(c['blocks'])
        assert c['registers'][0]==nx and not value(cur,nx+0x368)
        assert [value(cur,p) for p in refs]==before
        cached(cur,obj,1025,8870,blocks[8870])
        cached(cur,entry,41575,8871,blocks[8871])
        assert VIEW not in cur
        declaration=parent.declare(c,k,VIEW+40,8)
        assert int.from_bytes(declaration[4:],'little')&0xfffff8==56
    return dict(retained=held,lookup=lookup,found=found,released=released,
        oids=[1025,41575],blocks=[8870,8871],reference_words_restored=True)


def defrag(root,cases,k,words,nx):
    m=memory(cases['target']['blocks']);group=value(m,GROUP)
    typename=parent.limits.fixups(k)[VIEW+16]['target']
    expected=b'site.nx_fx_defrag_state_t\0'
    assert parent.section(k,typename,len(expected))[0]==expected
    need=stop(root,'missing-zone',cases,words,k,READY,[1,B+0x802711c,VIEW,8])
    stock=provision(cases,k,667,0x1e080000,56,VIEW)
    ready=stop(root,'ready',cases,words,k,READY)
    obj=stock['pointers'][-1]
    for c in cases.values():
        cur=memory(c['blocks'])
        assert c['registers'][0]==0 and value(cur,nx+0x368)==obj
        assert value(cur,stock['cache']+4,2)==7 and value(cur,group+16,4)==value(m,group+16,4)+1
        assert value(cur,COUNTERS[0])==value(m,COUNTERS[0])+56
        assert value(cur,obj+0x10,16)==value(cur,obj+0x30,2)==0
    return dict(missing=need,ready=ready,zone=stock['index'],object=hex(obj),size=56)


def follow(root,cases,k,words,blocks):
    first=cases['target'];m=memory(first['blocks']);nx=first['registers'][24]
    sp=first['sp'];out=value(m,sp+0x80);lr=value(m,sp+0x208)
    header=value(m,nx+0xc0);cache=value(m,nx+0xd0);tx=value(m,nx+0xd8)
    original=first['registers'][19];temporary=first['registers'][23]
    assert len({header,original,temporary})==3 and value(m,sp+0x58)==4096
    assert lr==ctor.END and out==sp+0x220 and not value(m,out)
    assert value(m,tx+0x10)==424 and not value(m,tx+0x18,4)
    assert value(m,header+0xb4,4)==14
    assert [value(m,header+0xb8+i*8) for i in range(14)]==[1026]+[0]*13
    assert not value(m,nx+0x12b,1) and not value(m,header+0x4e0)
    magazine=value(m,ZONE+0x40);slots=value(m,magazine+16)
    start=value(m,magazine+6,2);charge=value(m,COUNTERS[0])
    for c in cases.values():
        assert c['entry']==RETURN and c['registers'][24]==nx and c['sp']==sp
    objects=reaper(root,cases,k,words,blocks,nx)
    allocated=defrag(root,cases,k,words,nx)
    scan=stop(root,'scan',cases,words,k,SCAN)
    for c in cases.values():
        cur=memory(c['blocks'])
        assert c['registers'][0]==nx and value(cur,COUNTERS[0])==charge+56-4096
        assert value(cur,magazine+6,2)==start+1 and value(cur,slots+8*start)==temporary
        assert read(cur,temporary,4096)==bytes(4096) and not value(cur,out)
    lookup=stop(root,'volume',cases,words,k,omap.LOOKUP)
    for c in cases.values():
        assert c['registers'][:8]==[cache,0,1026,B+0x7f6ad40,0,4096,0,0]
    found=stop(root,'apsb',cases,words,k,VOLUME)
    for c in cases.values():
        cur=memory(c['blocks']);volume=value(cur,c['sp']+0x38)
        assert c['registers'][0]==0
        body=cached(cur,volume,1026,65537,blocks[65537])
        assert not value(cur,body+0x38,1)&16
        ref=value(cur,volume+0x18)
        assert value(cur,ref)==value(m,ref)+(1<<40)
    scanned=stop(root,'scanned',cases,words,k,SCANNED)
    for c in cases.values():
        cur=memory(c['blocks'])
        assert value(cur,ref)==value(m,ref) and not value(cur,out)
    published=stop(root,'published',cases,words,k,EPILOGUE)
    for c in cases.values():
        cur=memory(c['blocks'])
        assert c['registers'][28]==0 and value(cur,out)==nx
        assert value(cur,magazine+6,2)==start+2 and value(cur,slots+8*(start+1))==original
        assert read(cur,original,4096)==bytes(4096) and value(cur,COUNTERS[0])==charge+56-8192
    returned=stop(root,'returned',cases,words,k,lr)
    for a,c in cases.items():
        cur=memory(c['blocks']);x=c['registers']
        assert x[0]==0 and c['sp']==sp+0x210 and value(cur,out)==nx
        for i,reg in enumerate((28,26,24,22,20,29)):
            p=sp+0x1b0+16*i
            assert x[reg]==value(m,p) and x[reg+1 if reg==29 else reg-1]==value(m,p+8)
        assert value(cur,nx+0xc0)==header and read(cur,header,4096)==read(m,header,4096)
        assert value(cur,nx+0xd8)==tx and value(cur,tx+0x10)==424 and not value(cur,tx+0x18,4)
        assert value(cur,nx+0x368)==int(allocated['object'],0)
        cached(cur,volume,1026,65537,blocks[65537])
        compressed(root/f'{a}.json.gz',c)
    return dict(objects=objects,defrag=allocated,scan=scan,lookup=lookup,found=found,
        scanned=scanned,published=published,returned=returned,container=hex(nx),output=hex(out),
        sector=65537,oid=1026,volume=hex(volume),volume_slots=14,matched_archived_bytes=12288,
        released_temporary_bytes=8192,apfs_bytes_delta=56-8192,transaction=424,checkpoint=423,
        error=0,caller_sp=hex(sp+0x210),harness_return=hex(lr),native_mount=False)


def run(args):
    k=KC(args.kernel);words=image(k);reports={}
    blocks={p:(args.live/('apfs-restore-volume' if p==65537 else 'apfs-nx-ephemeral')/
               f'{p}.block').read_bytes() for p in (8870,8871,65537)}
    for name in ('vm','8g'):
        cases={a:load(args.live/'apfs-nx-freeze-return'/name/f'{a}.json.gz') for a in ACTORS}
        reports[name]=r=follow(args.output/name,cases,k,words,blocks)
        print(name,r['container'],r['output'],r['error'],r['apfs_bytes_delta'],flush=True)
    status='PASS_APFS_NX_MOUNT_RETURN'
    save(args.output/'compact.json',dict(status=status,reports=reports,hardware_input=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--live',type=Path,default=LIVE)
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-mount-return')
    run(p.parse_args())
