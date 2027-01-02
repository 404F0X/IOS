"""Finish APFS's VFS error return from the container UUID lookup.

Use the actual OSString meta-class publication on a finite object zone.
Run the four-lock/list constructor on a separate stack when the device
list is first needed. Preserve the waiting caller and return to the LR of
the component frame established by apfs_nx_volume_enter_check.
"""
import argparse
import copy
from pathlib import Path
from uuid import UUID

import apfs_nx_volume_release_check as prior
from apfs_nx_volume_release_check import (ACTORS,B,KC,LIVE,META,UUID_STRING,
    add_words,compressed,load,memory,parent,read,save,select,stop,value)
from apfs_nx_volume_enter_check import APFS_BYTES,ctor

ZONE_PTR=B+0x7a929e8
CLASS_END=B+0x85bf248
LOOKUP=B+0xa72dc24
DROP=B+0xa7f2f14
DROPPED=B+0xa779910
LIST=B+0xa71bcac
LOCK=B+0xae14950
INIT_END=B+0xa72e7e4
CLEANED=B+0xa781abc
HELP=0x9fd0000


def image(k):
    return add_words(k,prior.image(k),[(0x85bf224,0x85bf248),(0x81d0da0,0x81d0db0),
        (0xa72e7ac,0xa72e7e4),(0x85edda0,0x85ede14),(0xa71bf18,0xa71bf54)])


def publish(root,cases,k,words):
    helpers=copy.deepcopy(cases)
    for c in helpers.values():
        m=memory(c['blocks'])
        assert c['entry']==B+0x85bf80c and c['registers'][0]==META
        assert META not in m and ZONE_PTR not in m and META+0x24 not in m
        assert value(m,B+0xaba1978)==META and value(m,B+0xaba198c,4)>0
        ctor.add(c,META,8,0xcc);ctor.add(c,ZONE_PTR,8,0xcc)
    # A distinct 32-byte element class serves the 24-byte OSString.
    inv=parent.Inventory(k);inv.next_index=668;inv.next_address=B+0x1e1c0000
    inv.zone(helpers,None,32)
    zone=inv.zones[32]
    for c in helpers.values():
        c['entry']=B+0x85bf224
        c['registers'][0]=zone['zone'];c['registers'][19]=META
    rows=stop(root,'published',helpers,words,k,CLASS_END)
    for a,c in cases.items():
        c['blocks']=helpers[a]['blocks'];m=memory(c['blocks'])
        assert value(m,META)==B+0x7a92a00 and value(m,ZONE_PTR)==zone['zone']
        # One live derived class contributes a reference in this projection.
        parent.dictionary.replace(c,META+0x24,4,1)
        c['string_input']=dict(zone_index=668,element_bytes=32,base_count=1,
            origin='finite software magazine and active OSSymbol subclass; actual vptr/zone stores')
    return rows,zone


def initialize(root,cases,k,words):
    first=cases['target'];m=memory(first['blocks'])
    zone=value(m,B+0x7ad6fa0);cache=value(m,zone+0x40)
    count=value(m,cache+4,2);slots=value(m,cache+8)
    group=value(m,B+0xaba20b8);group_count=value(m,group+16,4)
    assert count>=4 and value(m,zone+0x34,2)==16
    locks=[value(m,slots+8*(count-j-1)) for j in range(4)]
    helpers=copy.deepcopy(cases)
    for c in helpers.values():
        previous=memory(c['blocks'])
        for addr,size in [(HELP,0x4000),(LOCK,32),(LOCK+0x28,16)]:
            assert not any(addr+i in previous for i in range(size))
            ctor.add(c,addr,size,0xcc)
        c.update(entry=B+0xa72e7ac,sp=HELP+0x3f00)
    rows=stop(root,'initialized',helpers,words,k,INIT_END)
    for a,c in cases.items():
        c['blocks']=helpers[a]['blocks']
        parent.limits.omit(c,HELP,0x4000)
        cur=memory(c['blocks'])
        assert [value(cur,LOCK+off) for off in (0x28,0,0x30,8)]==locks
        assert not value(cur,LOCK+16,16)
        assert value(cur,cache+4,2)==count-4 and value(cur,group+16,4)==group_count+4
        for lock in locks:
            assert value(cur,lock,4)==0x22000000 and not value(cur,lock+8)
        c['device_list_input']=dict(locks=[hex(i) for i in locks],empty_on_init=True,
            origin='isolated APFS initializer with four IOLockAlloc calls on the inherited zone')
    return rows,locks


def follow(root,cases,k,words):
    first=cases['target'];m=memory(first['blocks']);x=first['registers']
    nx=x[21];vol=x[23];ref=value(m,vol+0x18);held=value(m,ref)
    uuid=UUID(bytes=read(m,value(m,nx+0xc0)+0x48,16))
    assert value(m,vol+0xd0)==nx and value(m,vol+0x120)==0x200
    assert held==(1<<40)+(1<<38)
    stages={}
    stages['published'],zone=publish(root,cases,k,words)
    stages['string']=stop(root,'string',cases,words,k,UUID_STRING)
    for c in cases.values():
        cur=memory(c['blocks']);obj=c['registers'][0]
        assert obj==zone['pointers'][-1] and value(cur,obj)==B+0x7a92c40
        assert value(cur,obj+0x10)==c['sp'] and value(cur,META+0x24,4)==2
        assert read(cur,c['sp'],37)==str(uuid).upper().encode()+b'\0'
    stages['matched']=stop(root,'matched',cases,words,k,LOOKUP)
    for c in cases.values():
        assert c['registers'][0]==0 and value(memory(c['blocks']),ref)==held
    stages['drop']=stop(root,'drop',cases,words,k,DROP)
    for c in cases.values():
        cur=memory(c['blocks'])
        assert c['registers'][0]==vol and c['registers'][30]==DROPPED
        assert value(cur,META+0x24,4)==1 and value(cur,ref)==held
        assert value(cur,value(cur,zone['cache']+16))==obj and not any(read(cur,obj,32))
    stages['dropped']=stop(root,'dropped',cases,words,k,DROPPED)
    for c in cases.values():
        cur=memory(c['blocks'])
        assert value(cur,ref)==held-(1<<40) and not value(cur,vol+0x148)
        assert value(cur,vol+0x120)==0x200 and not value(cur,vol+0x3a8,4)
    stages['list']=stop(root,'list',cases,words,k,LIST)
    for c in cases.values():
        assert c['registers'][0]==nx and c['registers'][30]==CLEANED
    stages['lock']=stop(root,'lock',cases,words,k,CLEANED,[1,B+0xa71bd24,LOCK,8])
    for c in cases.values():
        assert read(memory(c['blocks']),c['sp']+16,13)==b'/dev/disk0s1\0'
    stages['initialized'],locks=initialize(root,cases,k,words)
    stages['cleaned']=stop(root,'cleaned',cases,words,k,CLEANED)
    saved={}
    for a,c in cases.items():
        cur=memory(c['blocks']);sp=c['sp']
        assert c['registers'][27]==1 and not value(cur,LOCK+16)
        assert not value(cur,locks[1]+8) and not value(cur,nx+0x24c,4)
        saved[a]=[value(cur,sp+0x810+off) for off in
            (0x48,0x40,0x38,0x30,0x28,0x20,0x18,0x10,8,0,0x50,0x58)]
        assert saved[a][-1]==ctor.END
    stages['returned']=stop(root,'returned',cases,words,k,ctor.END)
    for a,c in cases.items():
        cur=memory(c['blocks'])
        assert c['registers'][0]==1 and c['registers'][19:31]==saved[a] and c['sp']==sp+0x870
        assert value(cur,ref)==1<<38 and value(cur,APFS_BYTES)==value(m,APFS_BYTES)
        compressed(root/f'{a}.json.gz',c)
    return dict(stages=stages,volume=hex(vol),container=hex(nx),uuid=str(uuid),
        io_class='AppleAPFSContainer',string=hex(obj),service_found=False,
        ref_before=hex(held),ref_after=hex(held-(1<<40)),device_path='/dev/disk0s1',
        vfs_component_returned=True,errno=1,return_pc=hex(ctor.END),mount_installed=False)


def run(args):
    k=KC(args.kernel);words=image(k);reports={}
    for name in ('vm','8g'):
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        reports[name]=r=follow(args.output/name,cases,k,words)
        print(name,r['ref_after'],r['return_pc'],r['errno'],flush=True)
    status='PASS_APFS_NX_VOLUME_VFS_RETURN'
    save(args.output/'compact.json',dict(status=status,reports=reports,hardware_input=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-volume-release')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-volume-vfs-return')
    run(p.parse_args())
