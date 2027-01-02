"""Reconstruct the APFS device-list miss and vnode_open entry.

The list starts empty via the same four-lock initializer used in cleanup,
now invoked before lookup. The ready-state fragment is separate. Preserve
the absence of these globals and of nameidata stock before supplying them.
"""
import argparse
import copy
from pathlib import Path

import apfs_nx_volume_vfs_return_check as prior
from apfs_nx_volume_path_check import CALLBACK,LOOKUP
from apfs_nx_volume_vfs_return_check import (ACTORS,B,KC,LIVE,LOCK,add_words,
    compressed,initialize,load,memory,parent,read,save,select,stop,value)

NODE_VIEW=B+0x7f6c230
LINKED=B+0xa71c45c
READY=B+0xae1498c
COUNT=B+0xae14990
OPEN=B+0x81a9618
OPEN_INNER=B+0x81cb5ac
ND_VIEW=B+0x7ad8ce0
ATTR_VIEW=B+0x7ad97a0


def image(k):
    return add_words(k,prior.image(k),[(0xa71c278,0xa71c4a8),(0xa71c5e4,0xa71c618),
        (0xa715e50,0xa715ed8),(0xa716120,0xa71612c),(0x81cf17c,0x81cf184),
        (0x85eccdc,0x85eccf8),(0x81a9618,0x81a9740)])


def stock(cases,k,view,index,base,request,slot,paired):
    # The matching free-site view has the same flags and requested size.
    for c in cases.values():
        m=memory(c['blocks'])
        for ptr in ((view,view+0x40) if paired else (view,)):
            assert not any(ptr+i in m for i in range(0x30))
            raw=parent.declare(c,k,ptr+0x28,8)
            assert int.from_bytes(raw[:4],'little')==0x64 and int.from_bytes(raw[4:],'little')==request
    inv=parent.Inventory(k);inv.next_index=index;inv.next_address=B+base
    inv.zone(cases,view,slot)
    row=inv.zones[view]
    for c in cases.values():
        if paired:
            parent.dictionary.replace(c,view+0x40,8,row['zone'])
            parent.dictionary.replace(c,view+0x48,8,row['stats'])
        c.setdefault('registration_stock',[]).append(dict(zone=index,request=request,slot=slot))
    return row


def ready(root,cases,k,words):
    helpers=copy.deepcopy(cases)
    for c in helpers.values():
        m=memory(c['blocks'])
        assert READY not in m and COUNT not in m
        parent.ctor.add(c,READY,1,0xcc)
        parent.ctor.add(c,COUNT,4)
        c['entry']=B+0xa716120;c['registers'][21]=B+0xae14000
    rows=stop(root,'ready',helpers,words,k,B+0xa715eb0)
    for a,c in cases.items():
        c['blocks']=helpers[a]['blocks'];cur=memory(c['blocks'])
        assert value(cur,READY,1)==1 and value(cur,COUNT,4)==1
        c['ready_input']='separate successful initialization tail and initial zero counter'
    return rows


def follow(root,cases,k,words):
    first=cases['target'];path=first['registers'][0];s=first['sp']-0x530
    assert first['entry']==LOOKUP and read(memory(first['blocks']),path,13)==b'/dev/disk0s1\0'
    stages={}
    stages['lock']=stop(root,'lock',cases,words,k,LINKED,[1,B+0xa71c308,LOCK,8])
    stages['initialized'],locks=initialize(root,cases,k,words)
    stages['allocate']=stop(root,'allocate',cases,words,k,B+0x85eccdc)
    for c in cases.values():
        assert c['registers'][0]==NODE_VIEW and c['registers'][25]==0 and not value(memory(c['blocks']),LOCK+16)
    stock_node=stock(cases,k,NODE_VIEW,669,0x1e200000,96,96,False)
    node=stock_node['pointers'][-1]
    stages['linked']=stop(root,'linked',cases,words,k,LINKED)
    for c in cases.values():
        cur=memory(c['blocks']);x=c['registers']
        assert c['sp']==s and x[25]==node and x[22]==node+0x20
        assert value(cur,LOCK+16)==node and not value(cur,node,24)
        assert value(cur,node+24,4)==0x40000000 and read(cur,node+32,13)==b'/dev/disk0s1\0'
        assert value(cur,s+0x40)==CALLBACK and not value(cur,locks[1]+8)
    stages['cold']=stop(root,'cold',cases,words,k,OPEN,[1,B+0xa715e88,READY,1])
    stages['ready']=ready(root,cases,k,words)
    stages['open']=stop(root,'open',cases,words,k,OPEN)
    for c in cases.values():
        cur=memory(c['blocks']);x=c['registers']
        assert x[:5]==[path,0x13,0,0,s+0xb0] and x[5]==value(cur,s+0x50)
        assert x[30]==B+0xa71c608 and not value(cur,s+0xb0) and value(cur,COUNT,4)==2
    stages['nameidata']=stop(root,'nameidata',cases,words,k,OPEN_INNER,[1,B+0x802760c,ND_VIEW,8])
    nd=stock(cases,k,ND_VIEW,662,0x1e240000,408,416,True)
    va=stock(cases,k,ATTR_VIEW,663,0x1e280000,456,464,True)
    stages['inner']=stop(root,'inner',cases,words,k,OPEN_INNER)
    for a,c in cases.items():
        cur=memory(c['blocks']);x=c['registers']
        assert x[:4]==[nd['pointers'][-1],c['sp']+12,va['pointers'][-1],0]
        assert value(cur,x[0])==path and value(cur,x[1],4)==0x13
        assert value(cur,x[0]+0x158)==value(cur,s+0x50) and value(cur,x[0]+0x160)==x[0]
        assert x[30]==B+0x81a96ec and value(cur,x[0]+0x28)==0
        compressed(root/f'{a}.json.gz',c)
    return dict(stages=stages,device_path='/dev/disk0s1',node=hex(node),flags=0x40000000,
        nameidata_slot=416,attribute_slot=464,open_mode=0x13,device_opened=False,
        inner_entry=hex(OPEN_INNER))


def run(args):
    k=KC(args.kernel);words=image(k);reports={}
    for name in ('vm','8g'):
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        reports[name]=r=follow(args.output/name,cases,k,words)
        print(name,r['node'],r['inner_entry'],flush=True)
    status='PASS_APFS_NX_VOLUME_REGISTER'
    save(args.output/'compact.json',dict(status=status,reports=reports,hardware_input=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-volume-path')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-volume-register')
    run(p.parse_args())
