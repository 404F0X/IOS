"""Resolve virtual volume OID 1026 via the physical OMAP root-leaf read."""
import argparse
from pathlib import Path

import apfs_nx_omap_read_check as prior
import apfs_nx_object_check as obj
from apfs_nx_omap_read_check import (ACTORS,B,BLOCK,KC,LIVE,READ,VOLUME,
    add_words,compressed,load,memory,parent,save,select,stop,value)

VIEW=B+0x7f6f630
TEMPLATE=B+0x7f6ad40
OMAP_LOOKUP=B+0xa7fbfbc


def image(k):
    return add_words(k,prior.image(k),[(0xa7fb144,0xa7fb348),
        (0xa7fb5a4,0xa7fb7a0),(0xa7fbfbc,0xa7fc2ac)])


def replenish(c,index,size,base,count=4):
    # Append free slots without replacing any live pages, existing
    # magazine entries or zone statistics. The allocator still executes.
    m=memory(c['blocks'])
    zone=B+0xab60f40+index*0xc0
    cache=value(m,zone+0x40);slots=value(m,cache+8)
    used=value(m,cache+4,2)
    assert value(m,zone+0x34,2)==size and 0<count<=8-used
    meta=value(m,B+0x79d3b18)
    for i in range(count):
        ptr=base+i*0x4000
        slot=slots+8*(used+i)
        assert ptr not in m and not value(m,slot)
        parent.ctor.add(c,ptr,size)
        parent.dictionary.replace(c,slot,8,ptr)
        parent.dictionary.replace(c,meta+((ptr>>14)&0xffffffff)*16,16,index)
    parent.dictionary.replace(c,cache+4,2,used+count)
    parent.dictionary.replace(c,B+0x79d3ab8,8,max(base+count*0x4000,value(m,B+0x79d3ab8)))
    c.setdefault('nx_extra_slots',[]).append(dict(index=index,size=size,base=hex(base),count=count))


def begin(root,cases,k,words):
    for c in cases.values():
        x=c['registers'];m=memory(c['blocks']);cache=x[0]
        assert c['entry']==VOLUME and x[1:6]==[0,1026,TEMPLATE,0,BLOCK]
        for off in range(0,48,8):
            addr=TEMPLATE+off
            if addr in parent.limits.fixups(k):parent.iterator.fix(c,k,addr)
            else:parent.declare(c,k,addr,8)
        parent.declare(c,k,obj.TYPE_JUMP+12*4,4)
        raw=parent.declare(c,k,VIEW+0x28,8)
        assert int.from_bytes(raw[4:],'little')&0xfffff8==0x22e8
        replenish(c,parent.NX_DATA_ID,BLOCK,B+0x1d880000)
        replenish(c,parent.NX_REF_ID,8,B+0x1d8c0000)
    request=stop(root,'request',cases,words,k,obj.CREATE)
    for c in cases.values():
        assert c['registers'][:4]==[cache,0x22e8,13,BLOCK]
    zone=stop(root,'zone',cases,words,k,OMAP_LOOKUP,[1,B+0x802711c,VIEW,8])
    obj.provision(cases,k,parent.NX_VOLUME_ID,0x1d900000,0x22e8,VIEW)
    lookup=stop(root,'lookup',cases,words,k,OMAP_LOOKUP)
    tree=stop(root,'tree',cases,words,k,READ)
    for a,c in cases.items():
        m=memory(c['blocks']);x=c['registers']
        assert x[1:6]==[65540,1,x[3],0,1] and x[3]
        assert value(m,x[0]+0x70)==65539 and value(m,x[0]+0x7c,4)==2*BLOCK
        compressed(root/f'{a}.json.gz',c)
    return dict(request=request,zone=zone,lookup=lookup,tree=tree,block=x[1],buffer=hex(x[3]))


def run(args):
    k=KC(args.kernel);words=image(k);reports={}
    for name in ('vm','8g'):
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        reports[name]=r=begin(args.output/name,cases,k,words)
        print(name,r['block'],r['buffer'],flush=True)
    status='PASS_APFS_NX_RESOLVE'
    save(args.output/'compact.json',dict(status=status,reports=reports,
         stop=hex(READ),hardware_input=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-omap-read')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-resolve')
    run(p.parse_args())
