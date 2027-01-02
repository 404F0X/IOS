"""Continue DKIOCISVIRTUAL from the linked device and select the NX header."""
import argparse
from pathlib import Path

import apfs_nx_gc_check as gc
from apfs_nx_gc_check import (ACTORS,B,KC,LIVE,IOCTL,QUERY,add_words,
    compressed,drive,load,memory,parent,save,select,stop,value)

FLAGS=B+0xae14db8
COPY=B+0xa7ec2d4
NAME=B+0x8125fcc


def image(k):
    return add_words(k,gc.image(k),[(0xa72f38c,0xa72f4c0),(0xa7eaf60,0xa7eb034),
        (0xa159810,0xa159ae0),(0xa71db48,0xa71dbd8)])


def media(root,cases,k,words):
    c=cases['target'];x=c['registers'];obj=x[22];dev=x[24]
    assert c['entry']==IOCTL and x[1]==0x40046448
    dispatch=stop(root,'ioctl',cases,words,k,QUERY,[1,B+0xa15d388,B+0xa15f228,4])
    for c in cases.values():
        raw=parent.declare(c,k,B+0xa15f228,4)
        assert B+0xa15d38c+int.from_bytes(raw,'little',signed=True)==B+0xa15d398
        assert c['registers'][16]==0
    rows=drive(root/'virtual',cases,words,k,QUERY,stack_pcs=(B+0xa15e0c8,))
    assert not rows[-1]['strict'],rows[-1]
    for a,c in cases.items():
        m=memory(c['blocks']);x=c['registers'];out=value(m,c['sp']+0xc0,4)
        assert value(m,dev+8)==obj and value(m,obj+0xc8)==dev
        assert x[0]==out==0
        trace=load(root/'virtual'/'slice-00'/f'{a}.json.gz')
        assert ['w',B+0xa15e0c8,c['sp']+0xc0,4,'00000000'] in trace['accesses']
        compressed(root/f'query-{a}.json.gz',c)
    policy=stop(root,'policy',cases,words,k,COPY,[1,B+0xa7eaf74,FLAGS,4])
    for c in cases.values():parent.dictionary.replace(c,FLAGS,4,0)
    ready=stop(root,'ready',cases,words,k,COPY)
    return dict(dispatch=dispatch,ioctl=rows,output=out,policy=policy,flags_input=0,ready=ready)


def transfer(root,cases,k,words,source):
    for c in cases.values():
        x=c['registers'];obj=x[22];cache=x[25];src=x[19];m=memory(c['blocks'])
        dst=value(m,obj+0xc0)
        assert src!=dst and value(m,src+16)==423 and value(m,dst+16)==1
        assert bytes(m[src+i] for i in range(4096))==source
        assert x[27]==4096 and value(m,cache+0x180)==0
    rows=stop(root,'copy',cases,words,k,NAME)
    for a,c in cases.items():
        m=memory(c['blocks']);x=c['registers']
        assert bytes(m[dst+i] for i in range(4096))==source
        assert bytes(m[src+i] for i in range(4096))==source
        assert value(m,cache+0x180)==obj and value(m,cache+0x188)==value(m,dst+0x58)
        assert x[26]==dst and x[:3]==[cache+0x198,value(m,x[24]+0x560),255]
        compressed(root/f'{a}.json.gz',c)
    return dict(rows=rows,src=hex(src),dst=hex(dst),object=hex(obj),
                bytes_compared=len(source),initial_xid=1,final_xid=value(m,dst+16),
                next_oid=value(m,cache+0x188),name_source=hex(x[1]))


def run(args):
    k=KC(args.kernel);words=image(k);reports={}
    source=(args.image/'21G101-NXSB.bin').read_bytes()
    for name in ('vm','8g'):
        root=args.output/name
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        path=media(root,cases,k,words)
        result=transfer(root,cases,k,words,source)
        reports[name]=dict(media=path,transfer=result)
        print(name,result['final_xid'],result['next_oid'],flush=True)
    status='PASS_APFS_NX_MEDIA'
    save(args.output/'compact.json',dict(status=status,reports=reports,
         stop=hex(NAME),hardware_input=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-gc')
    p.add_argument('--image',type=Path,default=LIVE/'apfs-volume-image')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-media')
    run(p.parse_args())
