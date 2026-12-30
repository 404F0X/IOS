"""Resume the device-list cleanup with one available recirculation magazine.

The primary run keeps the strict empty-depot boundary. This sibling starts
before the final map releases, with one explicit spare magazine and space
for the header of the old free magazine. There is no allocation result
override and no write to zc_magazine_zone.
"""
import argparse
from pathlib import Path

import apfs_nx_volume_drain_check as prior
from apfs_nx_cache_handoff_check import SECOND_VIEW
from apfs_nx_volume_drain_check import (ACTORS,APFS_BYTES,B,CALLER,KC,LIVE,LOCK,
    MAGAZINE,ZONE_BASE,add_words,array_view,compressed,free_view,load,memory,
    parent,read,save,select,slots,stop,value)

ZONE=ZONE_BASE+655*0xc0
FULL=B+0x1e190000
EMPTY=FULL+0x80
AUX=B+0x7f71f20
CLOSE=B+0x81a9740


def image(k):
    return add_words(k,prior.image(k),[(0xa76d230,0xa76d308),(0xa703c9c,0xa703ca4),
        (0xa703ca4,0xa703d34),(0xa703acc,0xa703bfc),(0x81d1bf8,0x81d1cc0),
        (0xa71be38,0xa71bf78)])


def provision(c):
    m=memory(c['blocks']);cc=value(m,ZONE+64)
    assert MAGAZINE not in m and not value(m,ZONE+0x48,24)
    assert len(slots(m,655,False))==8 and len(slots(m,655))==7
    # The original stock held contiguous slot arrays. A depot insertion
    # needs a 16-byte header before the free array, separate from the
    # last two active allocation slots. Copy those free slots unchanged.
    assert value(m,cc+16)==value(m,cc+8)+64
    assert all(FULL+i not in m for i in range(256))
    parent.ctor.add(c,FULL,256)
    for p,n,v in ((FULL+16,64,value(m,value(m,cc+16),64)),(cc+16,8,FULL+16),
                  (ZONE+0x4c,4,1),(ZONE+0x50,8,EMPTY),(ZONE+0x58,8,ZONE+0x50)):
        parent.dictionary.replace(c,p,n,v)
    c['recirculation_stock']=dict(empty=hex(EMPTY),free_header=hex(FULL),
        origin='single explicit empty magazine in z_recirc; same old free slots')


def follow(root,cases,k,words,name,baseline):
    first=cases['target'];m=memory(first['blocks']);node=value(m,LOCK+16)
    nx=value(m,node+8);vp=value(m,node+16);spec=value(m,vp+0x78)
    cache=value(m,nx+0xd0);aux=value(m,cache+0x360);small=value(m,nx+0x1c0)
    cc=value(m,ZONE+64);prior_m=memory(baseline['blocks'])
    assert first['entry']==B+0x85eced4 and first['registers'][0]==B+0x7f6f330
    assert baseline['entry']==B+0x80887c4 and not value(m,vp+0x64,4)
    assert value(m,vp+0xb0,4)==value(m,vp+0x60,4)==1
    stages={};freed={}
    for c in cases.values():provision(c)
    stages['replaced']=stop(root,'replaced',cases,words,k,B+0x80884ec)
    for c in cases.values():
        cur=memory(c['blocks'])
        assert c['registers'][0]==cc and MAGAZINE not in cur
        assert slots(cur,655,False)==slots(prior_m,655,False)
        assert slots(cur,655)==[] and value(cur,cc+16)==EMPTY+16
        assert value(cur,ZONE+0x48,4)==1 and not value(cur,ZONE+0x4c,4)
        assert value(cur,ZONE+0x50)==value(cur,ZONE+0x58)==FULL
        assert [value(cur,FULL+16+i*8) for i in range(8)]==slots(prior_m,655)
        assert value(cur,APFS_BYTES)==value(prior_m,APFS_BYTES)

    def view(label,src,dst,n,index,expected=None):
        stages[label]=stop(root,label,cases,words,k,CALLER,[1,B+0x85eced4,B+dst,8])
        for c in cases.values():
            x=c['registers'];cur=memory(c['blocks'])
            assert x[0]==B+dst and x[1]==freed.setdefault(index,x[1])
            if expected is not None:assert x[1]==expected
            free_view(c,k,cur,B+src,B+dst,n)
        return freed[index]

    def dispatch(label,kind,n,target):
        key=(kind&0xffff)-1;entry=B+0xa7f06d8+4*key
        stages[label]=stop(root,label,cases,words,k,CALLER,[1,B+0xa7f0554,entry,4])
        for c in cases.values():
            x=c['registers']
            assert x[1:3]==[kind,n] and x[16:18]==[key,B+0xa7f06d8]
            data=parent.declare(c,k,entry,4)
            assert 0xa7f0558+int.from_bytes(data,'little',signed=True)==target
        return cases['target']['registers'][0]

    extent=view('extent',0x7f6e6f0,0x7f6f870,1328,687)
    sm=dispatch('sm-case',0x80000005,1072,0xa7f05b4)
    assert value(m,sm+0x420)==extent and value(m,extent+8)==sm
    view('spaceman',0x7f6f5b0,0x7f6f2f0,1072,682,sm)
    if name=='8g':
        volume=dispatch('volume-case',0xd,8936,0xa7f05f4)
        view('volume',0x7f6f630,0x7f6f370,8936,684,volume)
    view('record',0x7f6b970,0x7f6b9b0,72,678,small)
    assert dispatch('nx-case',0x80000001,1192,0xa7f0580)==nx
    view('container',0x7f6f570,0x7f6f2b0,1192,676,nx)
    stages['aux']=stop(root,'aux',cases,words,k,CALLER,[1,B+0x8027364,AUX+0x48,4])
    for c in cases.values():
        assert c['registers'][:3]==[AUX+1,aux,2048]
        array_view(c,k,memory(c['blocks']),SECOND_VIEW,AUX)
    view('cache',0x7f6eef0,0x7f6f0b0,1296,674,cache)
    stages['returned']=stop(root,'returned',cases,words,k,CALLER)
    for c in cases.values():
        cur=memory(c['blocks'])
        for index,p in freed.items():
            size=value(cur,ZONE_BASE+index*0xc0+0x34,2)
            assert slots(cur,index)==slots(m,index)+[p] and not any(read(cur,p,size))
        assert not any(read(cur,aux,2048)) and value(cur,APFS_BYTES)==432
        assert value(cur,LOCK+16)==node and value(cur,node+24,4)==0x46000000
        assert c['registers'][19]==node and value(cur,spec+16)&1
        assert slots(cur,655)[0]==baseline['registers'][2]
        assert MAGAZINE not in cur
    stages['close']=stop(root,'close',cases,words,k,CLOSE)
    for a,c in cases.items():
        cur=memory(c['blocks'])
        assert c['registers'][:2]==[vp,3] and c['registers'][30]==B+0xa71be5c
        assert not value(cur,spec+16)&1
        assert [value(cur,vp+i,4) for i in (0x60,0x64,0xb0)]==[1,1,1]
        compressed(root/f'{a}.json.gz',c)
    return dict(stages=stages,explicit_empty_magazines=1,container_return=hex(CALLER),
        zone_objects={str(i):hex(p) for i,p in freed.items()},container=hex(nx),
        cache=hex(cache),remaining_apfs_bytes=432,vnode=hex(vp),node=hex(node),
        mounted_on=False,close_mode=3,stop=hex(CLOSE),vfs_returned=False)


def run(args):
    k=KC(args.kernel);words=image(k);reports={}
    for name in ('vm','8g'):
        base=args.parent/name
        cases={a:load(base/'magazine'/'slice-00'/f'{a}-input.json.gz') for a in ACTORS}
        reports[name]=r=follow(args.output/name,cases,k,words,name,load(base/'target.json.gz'))
        print(name,r['container_return'],r['stop'],flush=True)
    status='PASS_APFS_NX_VOLUME_RECIRCULATE'
    save(args.output/'compact.json',dict(status=status,reports=reports,hardware_input=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-volume-drain')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-volume-recirculate')
    run(p.parse_args())
