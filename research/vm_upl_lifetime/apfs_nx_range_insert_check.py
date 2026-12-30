"""Insert the superblock and both flat checkpoint rings into the APFS range tree."""
import argparse
from pathlib import Path

from apfs_nx_range_root_check import (ACTORS,B,INSERT,KC,LIVE,add_words,
    compressed,load,memory,parent,save,select,stop,value)

FIRST=B+0xa7ec660
DESC=B+0xa7ec6b4
DATA=B+0xa7ec6d4
CHECK=B+0xa7ea178


def image(k):
    words=parent.image(k)
    decoder=parent.Cs(parent.CS_ARCH_ARM64,parent.CS_MODE_ARM)
    decoder.skipdata=True
    for lo,hi in [(0xa7d7000,0xa7e2000),(0xa7f0000,0xa7fa000)]:
        raw,proof=parent.section(k,B+lo,hi-lo)
        assert proof['section']=='__text'
        for i in decoder.disasm(raw,B+lo):
            if i.id and len(i.bytes)==4:
                words[0][i.address]=bytes(i.bytes)
                words[1][i.address]=(i.mnemonic,i.op_str)
    return add_words(k,words,[(0xa7701c8,0xa770200),(0xa7706b4,0xa770bb8),
        (0xa70eae8,0xa70ebc0),(0xa7ec660,0xa7ec6d8),(0xa7ec74c,0xa7ec758)])


def leaf(m,buf):
    assert value(m,buf+32,4)==7 and value(m,buf+42,2)==576
    count=value(m,buf+36,4);toc=buf+56;keys=toc+576;tail=buf+4056
    assert count<=576//4
    entries=[]
    for i in range(count):
        offset=value(m,toc+4*i,2);distance=value(m,toc+4*i+2,2)
        key=value(m,keys+offset);v=tail-distance
        assert value(m,v)==key
        entries.append([key,value(m,v+8)])
    return entries


def insert(root,cases,k,words):
    for c in cases.values():
        x=c['registers'];m=memory(c['blocks']);tree=x[0];buf=value(m,tree+0x38)
        assert c['entry']==INSERT and not leaf(m,buf)
        assert value(m,tree+0x108)==buf+4056
    rows={};expected=[]
    for label,end,key,count in [('first',FIRST,0,1),('descriptor',DESC,14676,60),
                                ('data',DATA,8866,5648)]:
        rows[label]=stop(root,label,cases,words,k,end)
        expected.append([key,count]);expected.sort()
        for a,c in cases.items():
            m=memory(c['blocks']);x=c['registers']
            assert x[0]==0 and value(m,x[25]+0x118)==tree
            assert leaf(m,buf)==expected
            assert value(m,buf+4056+24)==len(expected)
            assert value(m,buf+46,2)==3424-24*len(expected)
    rows['check']=stop(root,'check',cases,words,k,CHECK)
    for a,c in cases.items():
        m=memory(c['blocks']);x=c['registers']
        assert x[:2]==[x[25],x[23]] and value(m,x[1]+16)==423
        compressed(root/f'{a}.json.gz',c)
    return dict(rows=rows,root=hex(tree),node=hex(buf),entries=expected,
                free_bytes=value(m,buf+46,2),xid=value(m,x[1]+16))


def run(args):
    k=KC(args.kernel);words=image(k);reports={}
    for name in ('vm','8g'):
        root=args.output/name
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        reports[name]=result=insert(root,cases,k,words)
        print(name,result['entries'],result['free_bytes'],flush=True)
    status='PASS_APFS_NX_RANGE_INSERT'
    save(args.output/'compact.json',dict(status=status,reports=reports,
         stop=hex(CHECK),hardware_input=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-range-root')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-range-insert')
    run(p.parse_args())
