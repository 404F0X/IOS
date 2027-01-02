"""Initialize a fresh fixed-key range root and follow its publication."""
import argparse
from pathlib import Path

import apfs_nx_ranges_check as ranges
from apfs_nx_ranges_check import (ACTORS,B,KC,LIVE,NODE,ROOT,add_words,
    compressed,load,memory,parent,save,select,stop,value)

INITIALIZED=B+0xa7f4be4
PUBLISHED=B+0xa7ddc54
INSERT=B+0xa7d8530


def image(k):
    return add_words(k,ranges.image(k),[(0xa7f5884,0xa7f58c8),
        (0xa7f02f0,0xa7f0358),(0xa7f9444,0xa7f94cc)])


def build(root,cases,k,words):
    for c in cases.values():
        m=memory(c['blocks']);x=c['registers'];tree=x[25];buf=x[0];cache=x[19]
        assert c['entry']==NODE and x[1]==4096
        nx=value(m,cache+0x180)
        assert value(m,nx+0x118)==0 and value(m,tree+0x38)==buf
        assert value(m,cache+0x188)==41579 and value(m,cache+0x190)==1025
        assert [value(m,buf+i) for i in (8,16)]==[1024,0]
        assert [value(m,buf+i,4) for i in (24,28)]==[0x88000002,10]
    disk=stop(root,'header',cases,words,k,ROOT)
    for c in cases.values():
        x=c['registers'];m=memory(c['blocks'])
        assert x[0]==tree and x[30]==INITIALIZED
        assert [value(m,buf+i,2) for i in (32,34,40,42,44,46)]==[7,0,0,576,0,3424]
        assert value(m,buf+36,4)==0 and value(m,buf+48)==0xffff0000ffff
        assert [value(m,buf+4096-40+i,4) for i in (0,4,8,12)]==[0x28,4096,8,16]
        parent.declare(c,k,B+0x7956288,16)
    live=stop(root,'live',cases,words,k,INITIALIZED)
    for c in cases.values():
        assert c['registers'][0]==0
    published=stop(root,'published',cases,words,k,PUBLISHED)
    for c in cases.values():
        m=memory(c['blocks'])
        assert c['registers'][0]==0 and value(m,c['sp']+0x58)==tree
        assert value(m,nx+0x118)==0
    insert=stop(root,'insert',cases,words,k,INSERT)
    for a,c in cases.items():
        m=memory(c['blocks']);x=c['registers']
        assert value(m,nx+0x118)==tree and x[:2]==[tree,0]
        assert x[3]==8 and x[5:7]==[16,0]
        assert value(m,x[2])==value(m,x[4])==0 and value(m,x[4]+8)==1
        compressed(root/f'{a}.json.gz',c)
    return dict(header=disk,live=live,published=published,insert=insert,
                object=hex(tree),nx=hex(nx),buffer=hex(buf),object_id=1024,
                toc_bytes=576,free_bytes=3424,first_range=[0,1])


def run(args):
    k=KC(args.kernel);words=image(k);reports={}
    for name in ('vm','8g'):
        root=args.output/name
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        reports[name]=result=build(root,cases,k,words)
        print(name,result['object'],result['first_range'],flush=True)
    status='PASS_APFS_NX_RANGE_ROOT'
    save(args.output/'compact.json',dict(status=status,reports=reports,
         stop=hex(INSERT),hardware_input=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-ranges')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-range-root')
    run(p.parse_args())
