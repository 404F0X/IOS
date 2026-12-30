"""Initialize the next APFS transaction and transfer the two stable indices."""
import argparse
from pathlib import Path

from apfs_nx_indices_check import (ACTORS,B,CREATE,KC,LIVE,add_words,
    compressed,load,memory,parent,save,select,stop,value)
from apfs_nx_object_check import provision
from apfs_nx_resolve_check import replenish

VIEW=B+0x7f6f8f0
NODE=B+0x7f6f970
RETURN=B+0xa7ed6a8
END=B+0xa7ed8ac
COUNTERS=(B+0xae14de0,B+0xaba38a8)


def image(k):
    return add_words(k,parent.image(k),[(0xa80c1fc,0xa80c51c),
        (0x802bbfc,0x802bc50),(0xa7ed6a8,0xa7ed704),(0xa7ed770,0xa7ed778),
        (0xa7ed86c,0xa7ed8ac)])


def inventory(cases,k):
    for c in cases.values():
        for addr,size in ((VIEW,232),(NODE,144)):
            raw=parent.declare(c,k,addr+0x28,8)
            assert int.from_bytes(raw[4:],'little')&0xfffff8==size
    tx=provision(cases,k,parent.NX_TRANSACTION_ID,0x1da80000,232,VIEW)
    item=provision(cases,k,parent.NX_TRANSACTION_NODE_ID,0x1dac0000,144,NODE)
    index=parent.DATA_BASE+parent.ordinary_sizes().index(4096)
    for c in cases.values():
        replenish(c,index,4096,B+0x1db00000,6)
        m=memory(c['blocks']);cache=value(m,B+0xab60f40+index*0xc0+0x40)
        assert value(m,cache+4,2)==8
        slots=value(m,cache+8)
        buffers=[value(m,slots+i*8) for i in reversed(range(8))]
    return tx['pointers'][-1],item['pointers'][:-5:-1],buffers


def chain(m,tx):
    link=tx+0x40;items=[];pages=[]
    while value(m,link):
        p=value(m,link)
        assert p not in items and value(m,p+8)==link
        items.append(p);link=p
        pages.extend((value(m,p+0x38),value(m,p+0x40)))
        assert not value(m,p+0x78,24)
    assert value(m,tx+0x48)==link
    assert not value(m,tx+0x50) and value(m,tx+0x58)==tx+0x50
    return items,pages


def follow(root,cases,k,words):
    for c in cases.values():
        x=c['registers'];m=memory(c['blocks']);nx=x[0];header=value(m,nx+0xc0)
        assert c['entry']==CREATE and x[:3]==[nx,424,nx+0xd8] and not value(m,nx+0xd8)
        size=value(m,header+0x24,4);group=value(m,B+0xae14ce8)
        assert size==4096 and not value(m,nx+0x12b,1)
        before=[value(m,p) for p in COUNTERS];mutex=value(m,group+16,4)
        geometry=[value(m,header+i,4)&0x7fffffff for i in (0x68,0x6c,0x80,0x84)]
    tx,nodes,buffers=inventory(cases,k)
    returned=stop(root,'returned',cases,words,k,RETURN)
    for c in cases.values():
        m=memory(c['blocks'])
        assert c['registers'][0]==0 and value(m,nx+0xd8)==tx and value(m,tx+16)==424
        assert value(m,tx+0x24,4)==(size-40)//40==101
        words32=[value(m,tx+i,4) for i in range(0x28,0x40,4)]
        assert words32==geometry+geometry[:2]==[60,5648,4,9,60,5648]
        assert chain(m,tx)==(nodes,buffers) and len(set(buffers))==8
        assert value(m,group+16,4)==mutex+1
        delta=[value(m,p)-n for p,n in zip(COUNTERS,before)]
        assert delta==[232+len(nodes)*144+len(buffers)*size,len(buffers)*size],delta
    published=stop(root,'published',cases,words,k,END)
    for a,c in cases.items():
        m=memory(c['blocks']);x=c['registers']
        assert x[24]==nx and x[25]==424 and x[21]==423
        assert [value(m,tx+i,4) for i in (0x38,0x3c)]==[2,4]
        assert not value(m,header+0x88,16)
        compressed(root/f'{a}.json.gz',c)
    return dict(returned=returned,published=published,transaction=hex(tx),xid=424,
                nodes=list(map(hex,nodes)),buffers=list(map(hex,buffers)),
                counters_delta=delta,geometry=geometry,capacity=101,stable_indices=[2,4])


def run(args):
    k=KC(args.kernel);words=image(k);reports={}
    for name in ('vm','8g'):
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        reports[name]=r=follow(args.output/name,cases,k,words)
        print(name,r['xid'],r['counters_delta'],r['stable_indices'],flush=True)
    status='PASS_APFS_NX_TRANSACTION'
    save(args.output/'compact.json',dict(status=status,reports=reports,
         stop=hex(END),hardware_input=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-indices')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-transaction')
    run(p.parse_args())
