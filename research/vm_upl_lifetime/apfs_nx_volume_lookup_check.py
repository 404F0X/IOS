"""Connect the container registration caller to the cached-volume entry ABI.

Two joins are explicit. An existing block vnode stands for a successful
vn_open resolution. Its use and write references come from vnode_ref_ext. The previous independent nx_mount run supplies its
observed return value and output pointer. The caller, vnode_get/put pair,
IOMedia match, callback validation, list publication and returns execute.
"""
import argparse
import copy
from pathlib import Path

import apfs_nx_volume_register_check as prior
from apfs_nx_volume_enter_check import ENTRY,RETURN,SELECT,ctor
from apfs_nx_volume_register_check import (ACTORS,B,CALLBACK,KC,LIVE,LOCK,OPEN_INNER,
    add_words,compressed,load,memory,parent,read,save,select,stop,value)
from apfs_nx_volume_vfs_return_check import HELP

GET=B+0x81a50d4
REF=B+0x81a4c3c
OPEN_RESULT=B+0x81a96ec
OPENED=B+0xa71c608
DEVICE=B+0xa71d880
MATCHED=B+0xa71c4a4
MOUNT=B+0xa7eb034
MOUNTED=B+0xa71c95c
CHECKED=B+0xa71cb98
PUT=B+0x81a1b24
LEVEL=B+0xabed448
RELEASED=B+0xa71cf44
PUBLISH=B+0xa71cfbc
PUBLISHED=B+0xa716ad0
NAME_RETURN=B+0xa782334


def image(k):
    return add_words(k,prior.image(k),[(0xa71c690,0xa71c6a4),(0xa71c7c8,0xa71c7e0),
        (0xa71c94c,0xa71c99c),(0xa71cb74,0xa71cbbc),(0xa71cf0c,0xa71d0e0),
        (0xa71d808,0xa71d844),(0xa716ad0,0xa716c40),(0xa7831c0,0xa783274),
        (0xa782334,0xa782368),(0x81d1b30,0x81d1bf8),(0x81a1b24,0x81a1bfc),
        (0x81a50d4,0x81a5178),(0x81a4c3c,0x81a4edc),(0x819df64,0x819e840)])


def acquire(root,cases,k,words,vp):
    helpers=copy.deepcopy(cases)
    for c in helpers.values():
        m=memory(c['blocks'])
        assert c['entry']==OPEN_INNER and value(m,vp+0x60,8)==0
        assert not any(HELP+j in m for j in range(0x4000))
        assert not value(m,vp+0xb0,4)
        ctor.add(c,HELP,0x4000)
        c.update(entry=GET,sp=HELP+0x3f00)
        c['registers'][0]=vp;c['registers'][30]=ctor.END
    rows={'get':stop(root,'get',helpers,words,k,ctor.END)}
    # vn_open_auth_finish takes a use reference while the I/O count
    # is held. Pass the retained fmode from the vnode_open stack.
    for a,h in helpers.items():
        cur=memory(h['blocks']);mode=value(cur,cases[a]['registers'][1],4)
        assert mode==0x13 and not h['registers'][0]
        assert [value(cur,vp+i,4) for i in (0x60,0x64,0xb0)]==[0,1,0]
        h['entry']=REF;h['registers'][:3]=[vp,mode,0];h['registers'][30]=ctor.END
    rows['ref']=stop(root,'ref',helpers,words,k,ctor.END)
    for a,c in cases.items():
        h=helpers[a];cur=memory(h['blocks'])
        assert not h['registers'][0]
        assert [value(cur,vp+i,4) for i in (0x60,0x64,0xb0)]==[1,1,1]
        c['blocks']=h['blocks'];parent.limits.omit(c,HELP,0x4000)
        nd=c['registers'][0]
        assert not value(cur,nd+0x28) and c['registers'][30]==OPEN_RESULT
        parent.dictionary.replace(c,nd+0x28,8,vp)
        c['registers'][0]=0;c['entry']=OPEN_RESULT
        c['vn_open_input']=dict(result=0,vnode=hex(vp),mode=0x13,
            origin='external path resolution; real vnode_get and vnode_ref_ext helper frames')
    return rows


def join(c,source,s,nx):
    m=memory(c['blocks']);resume=memory(source['blocks'])
    assert c['entry']==MOUNT and c['registers'][:3]==[s+0x90,s+0x60,s+0x88]
    assert c['registers'][30]==MOUNTED and not value(m,s+0x88)
    assert source['entry']==ctor.END and source['registers'][0]==0
    ptr=value(resume,source['sp']+16)
    assert ptr==nx and read(m,nx,0x100)==read(resume,ptr,0x100)
    parent.dictionary.replace(c,s+0x88,8,ptr)
    c['entry']=MOUNTED;c['registers'][0]=source['registers'][0]
    c['nx_mount_input']=dict(origin='separate nx_mount component return on same profile and actor',
        output=hex(ptr),source_slot=hex(source['sp']+16),caller_slot=hex(s+0x88))


def follow(root,cases,sources,entries,k,words):
    first=cases['target'];m=memory(first['blocks']);s=first['sp']+0x60
    vfs=s+0x530+0xd0;nx=value(m,vfs+16);vp=value(m,value(m,nx+0xc8))
    spec=value(m,vp+0x78);flags=value(m,spec+0x10);node=value(m,LOCK+16)
    nd,_,attr=first['registers'][:3]
    assert not flags&1 and value(m,node+0x18,4)==0x40000000 and not value(m,node+8)
    assert value(m,s+0x40)==CALLBACK and value(m,s+0x48)==vfs+0x8c
    stages=acquire(root,cases,k,words,vp)
    stages['opened']=stop(root,'opened',cases,words,k,OPENED)
    for c in cases.values():
        cur=memory(c['blocks'])
        assert c['registers'][0]==0 and c['sp']==s and value(cur,s+0xb0)==vp
        assert not any(read(cur,nd,416)) and not any(read(cur,attr,464))
        for idx,ptr in ((662,nd),(663,attr)):
            cache=value(cur,B+0xab60f40+idx*0xc0+0x40)
            assert value(cur,cache+6,2)==1 and value(cur,value(cur,cache+16))==ptr
    stages['device']=stop(root,'device',cases,words,k,DEVICE)
    for c in cases.values():
        assert c['registers'][:4]==[value(m,spec+0x18,4),0,0,0] and c['registers'][30]==MATCHED
    stages['matched']=stop(root,'matched',cases,words,k,MATCHED)
    for c in cases.values():assert c['registers'][0]==0
    stages['mount']=stop(root,'mount',cases,words,k,MOUNT)
    for a,c in cases.items():
        cur=memory(c['blocks'])
        assert value(cur,s+0x90)==vp and value(cur,s+0xa0)==s+0x530
        assert read(cur,value(cur,s+0xa0),13)==b'/dev/disk0s1\0'
        join(c,sources[a],s,nx)
    stages['callback']=stop(root,'callback',cases,words,k,CALLBACK)
    for c in cases.values():
        assert c['registers'][:2]==[nx,vfs+0x8c] and c['registers'][30]==CHECKED
        assert value(memory(c['blocks']),vfs+0x8c,4)==0
    stages['checked']=stop(root,'checked',cases,words,k,CHECKED)
    for c in cases.values():assert c['registers'][0]==0
    stages['put']=stop(root,'put',cases,words,k,PUT)
    for c in cases.values():
        cur=memory(c['blocks'])
        assert c['registers'][0]==vp and value(cur,spec+0x10)==flags|1
        assert value(cur,vp+0x64,4)==1
    stages['level']=stop(root,'level',cases,words,k,RELEASED,[1,B+0x819e1e8,LEVEL,4])
    for c in cases.values():
        assert LEVEL not in memory(c['blocks'])
        parent.declare(c,k,LEVEL,4)
    stages['released']=stop(root,'released',cases,words,k,RELEASED)
    for c in cases.values():
        cur=memory(c['blocks'])
        assert c['registers'][0]==0 and not value(cur,vp+0x64,4) and value(cur,vp+0x60,4)==value(cur,vp+0xb0,4)==1
    stages['publish']=stop(root,'publish',cases,words,k,PUBLISH)
    for c in cases.values():
        cur=memory(c['blocks']);x=c['registers']
        assert x[25:27]==[node,nx] and x[10]==vp and not value(cur,node+8,16)
    stages['published']=stop(root,'published',cases,words,k,PUBLISHED)
    for c in cases.values():
        cur=memory(c['blocks'])
        assert value(cur,node+8)==nx and value(cur,node+16)==vp and value(cur,node+24,4)==0x6000001
        assert c['registers'][:3]==[node+32,nx,1]
    stages['returned']=stop(root,'returned',cases,words,k,NAME_RETURN)
    for c in cases.values():
        assert c['registers'][0]==nx and c['sp']==s+0x530
    stages['selected']=stop(root,'selected',cases,words,k,SELECT)
    for c in cases.values():
        cur=memory(c['blocks'])
        assert c['registers'][0]==nx and c['sp']==vfs and not value(cur,vfs+0xdc,4)
        assert value(cur,LOCK+16)==node and not value(cur,value(cur,LOCK)+8)
    stages['entry']=stop(root,'entry',cases,words,k,ENTRY)
    for a,c in cases.items():
        baseline=entries[a];x=c['registers'];cur=memory(c['blocks'])
        assert x[:4]==baseline['registers'][:4]==[nx,1026,0,vfs+0xc8]
        assert x[30]==baseline['registers'][30]==RETURN and c['sp']==baseline['sp']==vfs
        assert x[24:27]==baseline['registers'][24:27]==[1026,nx,1]
        assert value(cur,nx+0x24c,4)==1 and value(cur,LOCK+16)==node
        compressed(root/f'{a}.json.gz',c)
    return dict(stages=stages,container=hex(nx),node=hex(node),vnode=hex(vp),
        io_count=[0,1,0],use_count=[0,1],write_count=[0,1],registration_flags=[0x40000000,0x6000001],
        open_resolution_external=True,container_return_external=True,
        entry_arguments_equal=True,whole_memory_equal_claimed=False,
        old_rollback_with_new_registration_replayed=False)


def run(args):
    k=KC(args.kernel);words=image(k);reports={}
    for name in ('vm','8g'):
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        sources={a:load(args.mount/name/f'{a}.json.gz') for a in ACTORS}
        entries={a:load(args.baseline/name/f'entry-{a}.json.gz') for a in ACTORS}
        reports[name]=r=follow(args.output/name,cases,sources,entries,k,words)
        print(name,r['node'],r['container'],r['io_count'],flush=True)
    status='PASS_APFS_NX_VOLUME_LOOKUP'
    save(args.output/'compact.json',dict(status=status,reports=reports,hardware_input=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-volume-register')
    p.add_argument('--mount',type=Path,default=LIVE/'apfs-nx-mount-return')
    p.add_argument('--baseline',type=Path,default=LIVE/'apfs-nx-volume-enter')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-volume-lookup')
    run(p.parse_args())
