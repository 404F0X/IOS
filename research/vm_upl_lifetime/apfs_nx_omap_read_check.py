"""Load physical OMAP, process cached reaper state and request volume OID 1026."""
import argparse
from pathlib import Path

import apfs_nx_load_check as objects
from apfs_nx_omap_check import (ACTORS,B,KC,LIVE,READ,add_words,compressed,
    load,memory,parent,save,select,stop,value)

BLOCK=4096
LOADED=B+0xa76e1f4
REAPER=B+0xa76e264
LIST=B+0xa76e4c0
VOLUME=B+0xa76e82c


def image(k):
    return add_words(k,objects.image(k),[(0xa76e140,0xa76e830),
        (0xa76ebc4,0xa76ec54),(0xa7fb348,0xa7fb440),(0xa7fb7a0,0xa7fb9f0)])


def warm(c,dev,block,raw):
    m=memory(c['blocks']);addr=value(m,dev+0x68)
    assert len(raw)%BLOCK==0 and 0<len(raw)<=value(m,dev+0x78,4)
    assert value(m,dev+0x80)==0
    parent.limits.omit(c,addr,len(raw))
    c['blocks'].append(dict(address=addr,data=raw.hex()))
    parent.dictionary.replace(c,dev+0x70,8,block)
    parent.dictionary.replace(c,dev+0x7c,4,len(raw))


def follow(root,cases,k,words,raw):
    for c in cases.values():
        m=memory(c['blocks']);x=c['registers'];dev=x[0];buf=x[3];obj=x[19];nx=x[27]
        assert c['entry']==READ and x[1:6]==[65539,1,buf,0,1]
        assert value(m,nx+0xc8)==dev and value(m,obj+0x38)==buf
        assert not value(m,nx+0xf0)
        warm(c,dev,65539,raw)
    loaded=stop(root,'loaded',cases,words,k,LOADED)
    for c in cases.values():
        m=memory(c['blocks']);x=c['registers']
        assert x[0]==0 and value(m,x[29]-0x80)==obj and value(m,obj+0xc0)==buf
        assert bytes(m[buf+i] for i in range(BLOCK))==raw[:BLOCK]
        assert [value(m,buf+i) for i in (8,16,48)]==[65539,423,65540]
    reaper=stop(root,'reaper',cases,words,k,REAPER)
    for c in cases.values():
        m=memory(c['blocks']);x=c['registers'];r=value(m,nx+0xf0)
        assert x[0]==0 and value(m,x[29]-0x78)==r
        assert value(m,r+0x70)==1025 and value(m,r+0x80)==8870
    listing=stop(root,'list',cases,words,k,LIST)
    for c in cases.values():
        m=memory(c['blocks']);x=c['registers'];entry=x[26]
        assert x[21]==0 and value(m,entry+0x70)==41575 and value(m,entry+0x80)==8871
        assert value(m,x[27]+0x30)==41575 and value(m,x[22]+0x34,4)==0xffffffff
    volume=stop(root,'volume',cases,words,k,VOLUME)
    for a,c in cases.items():
        m=memory(c['blocks']);x=c['registers']
        assert x[:6]==[value(m,nx+0xd0),0,1026,B+0x7f6ad40,0,BLOCK]
        assert value(m,value(m,nx+0xc0)+0xb8)==x[2]
        compressed(root/f'{a}.json.gz',c)
    reads=0
    for stage in ('loaded','reaper','list','volume'):
        for path in sorted((root/stage).glob('slice-*/target.json.gz')):
            reads+=load(path)['trace'].count(READ)
    assert reads==1
    return dict(loaded=loaded,reaper=reaper,listing=listing,volume=volume,
                omap=hex(obj),block=65539,tree=65540,reaper_block=8870,
                list_block=8871,device_reads=reads,volume_oid=1026)


def run(args):
    k=KC(args.kernel);words=image(k);reports={}
    raw=b''.join((args.source/f'{p}.block').read_bytes() for p in (65539,65540))
    assert len(raw)==2*BLOCK
    for name in ('vm','8g'):
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        reports[name]=r=follow(args.output/name,cases,k,words,raw)
        print(name,r['block'],r['device_reads'],r['volume_oid'],flush=True)
    status='PASS_APFS_NX_OMAP_READ'
    save(args.output/'compact.json',dict(status=status,reports=reports,
         stop=hex(VOLUME),hardware_input=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-omap')
    p.add_argument('--source',type=Path,default=LIVE/'apfs-restore-volume')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-omap-read')
    run(p.parse_args())
