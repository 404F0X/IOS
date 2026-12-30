"""Recover the VFS mount-source to APFS container path and volume index.

The mode-2 component already holds a cached volume and device. Use their
names as a consistency check against the original parser. The statfs source
string and absence of a VFS mount-table hit are explicit inputs.
"""
import argparse
import copy
from pathlib import Path

import apfs_nx_volume_enter_check as prior
from apfs_nx_volume_enter_check import (ACTORS,B,KC,LIVE,MODE,MP,add_words,
    compressed,load,memory,parent,read,save,select,stop,value)

CALLER=B+0xa780830
PARSE=B+0xa7836dc
LOOKUP=B+0xa71c278
SOURCE=MP+0x84+0x460
CALLBACK=B+0xa7831c0


def image(k):
    return add_words(k,prior.image(k),[(0xa780830,0xa780864),(0xa7822ac,0xa782368),
        (0xa7836dc,0xa783800),(0xa79cb14,0xa79cb9c),(0x7fc68c0,0x7fc6940),
        (0x7fc6950,0x7fc6adc),
        (0x7fc0a50,0x7fc0c00),(0x8125fcc,0x8126044)])


def extract(c,k):
    m=memory(c['blocks']);sp=c['sp']
    assert c['entry']==MODE and c['registers'][24]==MP+0x84
    assert c['registers'][26]==1 and value(m,sp+0x8c,4)==0
    nx=value(m,sp+16);header=value(m,nx+0xc0);cache=value(m,nx+0xd0)
    oid=value(m,header+0xb8)
    vol=value(m,value(m,cache+0x2b8)+(oid&value(m,cache+0x2b4,4))*8)
    assert value(m,vol+0x70)==oid==1026
    device=value(m,nx+0xc8)
    assert value(m,device)==c['registers'][22]
    prefix=parent.section(k,B+0x798cacd,6)[0]
    assert prefix==b'/dev/\0'
    source=prefix[:-1]+read(m,vol+0x21f0,32).split(b'\0')[0]
    path=prefix[:-1]+read(m,value(m,device+0x560),8).split(b'\0')[0]
    assert source==b'/dev/disk0s1s1' and path==b'/dev/disk0s1'
    return source,path,header,oid


def probe(root,cases,k,words,label,src,path,expected):
    sp=cases['target']['sp'];index=sp+0x8c
    for c in cases.values():
        m=memory(c['blocks'])
        assert not any(MP+0x4c0+j in m for j in range(192))
        data=bytes(0x24)+src+b'\0'
        c['blocks'].append(dict(address=MP+0x4c0,data=data.ljust(192,b'\0').hex()))
        c['entry']=CALLER
        c['mount_source_input']=dict(path=src.decode(),mount_table_hit=False,
            origin='explicit statfs input from cached disk label' if label=='volume' else 'synthetic control')
    entered=stop(root,label+'-entry',cases,words,k,PARSE)
    for c in cases.values():
        assert c['registers'][:4]==[SOURCE,sp-0xd0,128,index]
        assert c['registers'][30]==B+0xa782314
    rows=stop(root,label,cases,words,k,LOOKUP)
    for a,c in cases.items():
        cur=memory(c['blocks']);x=c['registers']
        assert x[:7]==[sp-0xd0,0,sp+0xa0,0,sp+0xdc,CALLBACK,index]
        assert read(cur,x[0],len(path)+1)==path+b'\0' and value(cur,index,4)==expected
        assert x[30]==B+0xa782334
        if label=='volume':compressed(root/f'{a}.json.gz',c)
    # Slot zero is also the initial local value. Check the real store, not
    # just the final bytes, then compare with a distinct multi-digit suffix.
    stores=[op for row in rows for op in load(root/label/f"slice-{row['slice']:02d}"/'target.json.gz')['accesses']
            if op[0]=='w' and op[2]==index]
    assert stores==[['w',B+0xa7837e8,index,4,expected.to_bytes(4,'little').hex()]],stores
    return dict(entry=entered,parsed=rows,source=src.decode(),path=path.decode(),
        slot=expected,writer=hex(stores[0][1]))


def follow(root,cases,k,words):
    source,path,header,oid=extract(cases['target'],k)
    controls=copy.deepcopy(cases)
    result=probe(root,cases,k,words,'volume',source,path,0)
    for c in cases.values():
        m=memory(c['blocks']);slot=value(m,c['registers'][6],4)
        assert value(m,header+0xb8+slot*8)==oid
    control=probe(root,controls,k,words,'control',b'snapshot@'+source+b'2',path,11)
    return dict(volume=result,control=control,selected_oid=oid,lookup_executed=False)


def run(args):
    k=KC(args.kernel);words=image(k);reports={}
    for name in ('vm','8g'):
        cases={a:load(args.parent/name/f'mode-{a}.json.gz') for a in ACTORS}
        reports[name]=r=follow(args.output/name,cases,k,words)
        print(name,r['volume']['path'],r['volume']['slot'],r['control']['slot'],flush=True)
    status='PASS_APFS_NX_VOLUME_PATH'
    save(args.output/'compact.json',dict(status=status,reports=reports,hardware_input=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-volume-enter')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-volume-path')
    run(p.parse_args())
