"""Resolve /chosen through XNU's registry methods using the J717AP name tree.

The existing makePlane snapshot has no imported nodes. Project root-child
links and the chosen property *keys* only. Property values are intentionally
unmapped so a read of an unmodelled payload remains a strict stop.
"""
import argparse
import struct
from pathlib import Path

from apfs_nx_stable_check import (ACTORS,B,KC,LIVE,LOOKUP,PATH,PLANE,
    add_words,compressed,load,memory,parent,save,select,stop,value)
from apfs_service_symbol_check import SYMBOL_ZONE

ROOT=B+0xabf7c18
BASE=B+0x1dc00000
ENTRY_VT=B+0x7a9bdf0
SYMBOL_VT=B+0x7a92ad0
DICT_VT=B+0x7a912d0
GOT=B+0xa72ef38
PROPERTY=B+0xa72ef74
RETURN=B+0xa7ecf1c
SPARE=BASE+0x20000
TEMPLATE=Path('../recovered-artifacts/firmware/DeviceTree.j717ap.im4p.payload')
PUBLISHED=LIVE.parent/'ane-driver-device-tree/published-plane.json.gz'


def image(k):
    return add_words(k,parent.image(k),[(0xa72ef00,0xa72f0b4)])


def hierarchy(path):
    raw=path.read_bytes();children=[];keys=[]
    def walk(at,level):
        n,below=struct.unpack_from('<II',raw,at);at+=8
        names=[];name=None
        for _ in range(n):
            key=raw[at:at+32].split(b'\0')[0]
            size=struct.unpack_from('<I',raw,at+32)[0]&0x7fffffff
            at+=36
            if key==b'name':name=raw[at:at+size].split(b'\0')[0]
            names.append(key)
            at=(at+size+3)&~3
        if level==0:assert name==b'device-tree'
        if level==1:
            children.append(name)
            if name==b'chosen':keys.extend(names)
        for _ in range(below):at=walk(at,level+1)
        return at
    assert walk(0,0)==len(raw) and children.count(b'chosen')==1
    return children,keys


class Projection:
    def __init__(self,source):
        self.saved={int(r['address'],16):bytes.fromhex(r['data_hex']) for r in source['memory']}
        self.rows={};self.cursor=BASE
        self.plane=int.from_bytes(self.saved[PLANE][:8],'little')
        self.root=int.from_bytes(self.saved[ROOT][:8],'little')
        for p in (ROOT,PLANE,self.root,self.plane):
            self.rows[p]=bytearray(self.saved[p])
        # The APFS Bus stores vtable identities as plain KC addresses.
        self.write(self.root,0,ENTRY_VT)
        self.write(self.plane,0,B+0x7a93d68)
        self.child_key=self.read(self.plane,0x20)
        self.name_key=self.read(self.plane,0x28)
        for off in range(0x10,0x38,8):
            sym=self.read(self.plane,off)
            self.rows[sym]=bytearray(self.saved[sym])
            self.write(sym,0,SYMBOL_VT)
            addr=self.read(sym,0x10)&0xffffffffffff
            self.write(sym,0x10,addr);self.rows[addr]=self.saved[addr]
        assert self.rows[self.read(self.child_key,0x10)]==b'IODeviceTreeChildLinks\0'
        assert self.rows[self.read(self.name_key,0x10)]==b'IODeviceTreeName\0'

    def write(self,p,offset,v,n=8):
        assert offset+n<=len(self.rows[p])
        self.rows[p][offset:offset+n]=v.to_bytes(n,'little')

    def read(self,p,offset):
        return int.from_bytes(self.rows[p][offset:offset+8],'little')

    def allocate(self,size):
        p=self.cursor;self.cursor+=(size+31)&~31
        self.rows[p]=bytearray(size)
        return p

    def symbol(self,name):
        p=self.allocate(32);text=self.allocate((len(name)+32)&~31)
        self.rows[text][:len(name)]=name
        self.write(p,0,SYMBOL_VT);self.write(p,8,0x10002,4)
        self.write(p,12,((len(name)+1)<<14)|3,4);self.write(p,16,text)
        return p

    def collection(self,entries,table):
        n=len(entries);p=self.allocate(40);data=self.allocate(n*len(entries[0])*8)
        self.write(p,0,table);self.write(p,8,0x10001,4)
        for off in (20,24,28):self.write(p,off,n,4)
        self.write(p,32,data)
        for i,record in enumerate(entries):
            for j,component in enumerate(record):self.write(data,8*(i*len(record)+j),component)
        return p

    def entry(self):
        p=self.allocate(40);exp=self.allocate(32);lock=self.allocate(40)
        self.write(p,0,ENTRY_VT);self.write(p,8,0x10002,4)
        self.write(p,16,exp);self.write(exp,0,lock)
        return p

    def install(self,children,keys):
        top=self.entry()
        self.write(self.root,24,self.collection([(self.child_key,
                   self.collection([(top,)],parent.AVTABLE))],DICT_VT))
        entries=[]
        for name in children:
            p=self.entry();entries.append((p,))
            self.write(p,24,self.collection([(self.name_key,self.symbol(name))],DICT_VT))
            if name==b'chosen':self.chosen=p
        self.write(top,24,self.collection([(self.child_key,
                   self.collection(entries,parent.AVTABLE))],DICT_VT))
        properties=[(self.symbol(key),BASE+0x100000+32*i) for i,key in enumerate(keys)]
        self.write(self.chosen,32,self.collection(properties,DICT_VT))

    def supply(self,c,k):
        m=memory(c['blocks'])
        for address,data in self.rows.items():
            assert all(address+i not in m for i in range(len(data)))
            c['blocks'].append(dict(address=address,data=data.hex()))
        # Only actual image methods are admitted as dispatch targets.
        for table,fields in [(ENTRY_VT,(0x20,0x28,0x98,0x108,0x118,0x148,0x190,0x1e8)),
                             (SYMBOL_VT,(0x20,0x28,0xa8))]:
            for field in fields:
                if table+field not in m:parent.iterator.fix(c,k,table+field)
        c['registry_projection']='J717AP root children and chosen keys on the saved makePlane identity'


def supply_spare(c,m):
    # The inherited SMR magazine already holds eight retired symbols. Give
    # the zone depot one empty magazine, leaving the active pair untouched.
    zone=value(m,SYMBOL_ZONE);cache=value(m,zone+0x40)
    assert value(m,cache+6,2)==value(m,B+0x79d67b8,2)==8
    full=value(m,cache+0x10)-16
    assert not any(value(m,zone+o) for o in (0x48,0x50,0x58))
    assert not any(SPARE+i in m for i in range(80))
    parent.ctor.add(c,SPARE,80)
    for off,n,v in [(0x4c,4,1),(0x50,8,SPARE),(0x58,8,zone+0x50)]:
        parent.dictionary.replace(c,zone+off,n,v)
    c['symbol_depot_input']='one empty eight-slot magazine'
    return zone,cache,full,bytes(m[full+16+i] for i in range(64))


def follow(root,cases,k,words,projection):
    for c in cases.values():
        assert c['entry']==B+0xa72ef1c and c['registers'][8]==PLANE
        projection.supply(c,k)
        parent.declare(c,k,B+0x7fc6940,16)  # strcmp lane indices in __text
    call=stop(root,'call',cases,words,k,LOOKUP)
    for c in cases.values():
        assert c['registers'][:5]==[PATH,projection.plane,0,0,0]
    lookup=stop(root,'path',cases,words,k,GOT)
    inventory={}
    for a,c in cases.items():
        m=memory(c['blocks'])
        assert c['registers'][0]==projection.chosen and value(m,projection.chosen+8,4)==0x10003
        parent.declare(c,k,B+0x7965540,32)
        inventory[a]=supply_spare(c,m)
    query=stop(root,'property',cases,words,k,PROPERTY)
    for a,c in cases.items():
        assert c['registers'][0]==0
        zone,cache,full,original=inventory[a];m=memory(c['blocks'])
        assert value(m,zone+0x48)==1 and value(m,zone+0x50)==full
        assert bytes(m[full+16+i] for i in range(64))==original
        assert value(m,cache+0x10)==SPARE+16 and value(m,cache+6,2)==1
        assert value(m,SPARE+16)
    returned=stop(root,'return',cases,words,k,RETURN)
    for a,c in cases.items():
        m=memory(c['blocks'])
        assert c['registers'][0]==0 and value(m,projection.chosen+8,4)==0x10002
        compressed(root/f'{a}.json.gz',c)
    return dict(call=call,path=lookup,query=query,returned=returned,node=hex(projection.chosen),
                chosen_retained_and_released=True)


def run(args):
    children,keys=hierarchy(args.template)
    assert b'hibernate-unlock' not in keys
    k=KC(args.kernel);words=image(k);reports={}
    projection=Projection(load(args.published));projection.install(children,keys)
    for name in ('vm','8g'):
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        reports[name]=r=follow(args.output/name,cases,k,words,projection)
        print(name,r['node'],len(children),len(keys),flush=True)
    status='PASS_APFS_NX_CHOSEN'
    save(args.output/'compact.json',dict(status=status,reports=reports,
         template=args.template.name,root_children=len(children),chosen_keys=len(keys),
         plane_source=args.published.name,stop=hex(RETURN),hardware_input=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-stable')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-chosen')
    p.add_argument('--published',type=Path,default=PUBLISHED)
    p.add_argument('--template',type=Path,default=TEMPLATE)
    run(p.parse_args())
