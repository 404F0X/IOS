"""Build the transient range tree used while adopting a checkpoint."""
import argparse
from pathlib import Path

import apfs_nx_object_check as obj
from apfs_nx_checkpoint_check import (ACTORS,B,KC,LIVE,RANGES,add_words,
    compressed,load,memory,parent,save,select,stop,value)

NEW=B+0xa7e1c40
TEMPLATE=B+0x7f6aae0
REQUEST=B+0xa7f46c8
ZONE=B+0xae14d30
NODE=B+0xa7d7edc
ROOT=B+0xa7d7680


def image(k):
    return add_words(k,obj.image(k),[(0xa770ac0,0xa770bb8),(0xa70eae8,0xa70ebc0),
        (0xa7e1c40,0xa7e1df4),(0xa7d7fa0,0xa7d8014),(0xa7ddb84,0xa7ddc88),
        (0xa7f46c8,0xa7f4a38),(0xa7f520c,0xa7f5254),(0xa7f4ba8,0xa7f4d2c),
        (0xa7d7edc,0xa7d7fa0),(0xa7d7680,0xa7d7edc)])


def begin(root,cases,k,words):
    for c in cases.values():
        m=memory(c['blocks']);x=c['registers'];nx=x[0];cache=value(m,nx+0xd0)
        assert c['entry']==RANGES and x[1:4]==[0,1,1] and value(m,nx+0x118)==0
    create=stop(root,'create',cases,words,k,NEW)
    for c in cases.values():
        m=memory(c['blocks']);x=c['registers']
        assert x[:8]==[nx,0x88000000,0,10,4096,8,16,B+0xa7701c8]
        assert value(m,c['sp']+16)==nx+0x118
        parent.declare(c,k,B+0x7956298,16)
        for offset in (0,8,32):parent.declare(c,k,TEMPLATE+offset,8)
        for offset in (16,24,40):parent.iterator.fix(c,k,TEMPLATE+offset)
    call=stop(root,'request',cases,words,k,REQUEST)
    for c in cases.values():
        m=memory(c['blocks']);x=c['registers'];desc=x[3]
        assert x[0]==cache and x[1:3]==[0x88000004,0] and x[5:8]==[4096,0,0]
        assert [value(m,desc+i,4) for i in (0,4,8,12)]==[2,10,4096,0x110]
        assert value(m,desc+16)==NODE and value(m,desc+24)==ROOT
        assert value(m,desc+40)==B+0xa7d70b4
        assert value(m,x[4]+0x10,4)==8 and value(m,x[4]+0x14,4)==16
    allocate=stop(root,'allocate',cases,words,k,obj.CREATE)
    for c in cases.values():
        x=c['registers']
        assert x[:4]==[cache,0x110,2,4096]
        raw=parent.declare(c,k,obj.TYPE_JUMP+4,4)
        assert B+0xa7f5200+int.from_bytes(raw,'little',signed=True)==B+0xa7f520c
    missing=stop(root,'zone',cases,words,k,obj.RETURN,[1,B+0xa7f5214,ZONE,8])
    stock=obj.provision(cases,k,parent.NX_BTREE_ID,0x1d700000,0x110)
    for c in cases.values():parent.dictionary.replace(c,ZONE,8,stock['zone'])
    allocated=stop(root,'node',cases,words,k,obj.RETURN)
    for c in cases.values():
        m=memory(c['blocks']);tree=c['registers'][0]
        assert tree==stock['pointers'][-1] and value(m,tree)==cache
        assert value(m,nx+0x118)==0
    init=stop(root,'initialize',cases,words,k,NODE)
    for a,c in cases.items():
        m=memory(c['blocks']);x=c['registers']
        assert x[0]==value(m,tree+0x38) and x[1]==4096
        compressed(root/f'{a}.json.gz',c)
    return dict(create=create,request=call,allocate=allocate,missing=missing,
                allocated=allocated,init=init,nx=hex(nx),cache=hex(cache),tree=hex(tree),
                node_buffer=hex(x[0]),key_bytes=8,value_bytes=16)


def run(args):
    k=KC(args.kernel);words=image(k);reports={}
    for name in ('vm','8g'):
        root=args.output/name
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        reports[name]=result=begin(root,cases,k,words)
        print(name,result['tree'],result['node_buffer'],flush=True)
    status='PASS_APFS_NX_RANGES'
    save(args.output/'compact.json',dict(status=status,reports=reports,
         stop=hex(NODE),hardware_input=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-checkpoint')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-ranges')
    run(p.parse_args())
