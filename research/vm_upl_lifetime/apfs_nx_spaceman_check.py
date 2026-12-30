"""Register the two spaceman ranges after the volume pass on the live NX tree."""
import argparse
from pathlib import Path

import apfs_nx_range_insert_check as ranges
from apfs_nx_range_insert_check import (ACTORS,B,KC,LIVE,add_words,
    compressed,load,memory,parent,save,select,stop,value)

ENTRY=B+0xa7ec820
REGISTER=B+0xa77092c
END=B+0xa7ed000


def image(k):
    return add_words(k,ranges.image(k),[(0xa7ec820,0xa7ec824),
        (0xa7ec854,0xa7ec85c),(0xa7ec91c,0xa7ec9c4),
        (0xa8036b0,0xa803740)])


def follow(root,cases,k,words):
    for c in cases.values():
        x=c['registers'];m=memory(c['blocks']);nx=x[25]
        assert c['entry']==ENTRY and x[0]==0 and not value(m,nx+0x12c,1)
        sm=value(m,nx+0xe0);data=value(m,sm+0xc0)
        tree=value(m,nx+0x118);buf=value(m,tree+0x38)
        assert value(m,sm+0x80)==8872
        expected=ranges.leaf(m,buf)
        assert expected==[[0,1],[8866,5648],[14676,60]]
        ref=value(m,sm+0x18);before=value(m,ref)
    steps={};new=[]
    for label,after,at,size,width in [('bitmap',B+0xa7ec980,0xa8,0xa4,4),
                                      ('pool',B+0xa7ec9b4,0xb0,0x98,8)]:
        steps[label+'_request']=stop(root,label+'-request',cases,words,k,REGISTER)
        for c in cases.values():
            x=c['registers'];m=memory(c['blocks'])
            start=value(m,data+at);count=value(m,data+size,width)
            assert not count>>(8*width-1) and x[:5]==[nx,start,count,0,0]
            assert x[20]==sm and x[30]==after and value(m,ref)>before
        new.append([start,count]);expected=sorted(expected+[[start,count]])
        steps[label]=stop(root,label,cases,words,k,after)
        for c in cases.values():
            m=memory(c['blocks'])
            assert c['registers'][0]==0 and value(m,nx+0x118)==tree
            assert ranges.leaf(m,buf)==expected
            assert value(m,buf+4056+24)==len(expected)
            assert value(m,buf+46,2)==3424-24*len(expected)
    steps['release']=stop(root,'release',cases,words,k,END)
    for a,c in cases.items():
        m=memory(c['blocks'])
        assert value(m,ref)==before and value(m,nx+0xe0)==sm
        assert ranges.leaf(m,buf)==expected
        compressed(root/f'{a}.json.gz',c)
    return dict(steps=steps,tree=hex(tree),buffer=hex(buf),spaceman=hex(sm),
                added=new,entries=expected,free_bytes=value(m,buf+46,2),
                reference_restored=True)


def run(args):
    k=KC(args.kernel);words=image(k);reports={}
    for name in ('vm','8g'):
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        reports[name]=r=follow(args.output/name,cases,k,words)
        print(name,r['added'],r['entries'],r['free_bytes'],flush=True)
    status='PASS_APFS_NX_SPACEMAN'
    save(args.output/'compact.json',dict(status=status,reports=reports,
         stop=hex(END),hardware_input=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-volume-map')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-spaceman')
    run(p.parse_args())
