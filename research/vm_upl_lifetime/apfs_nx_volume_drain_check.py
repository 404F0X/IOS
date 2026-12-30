"""Drain each APFS object-cache layout to its first zone-magazine request."""
import argparse
from pathlib import Path

import apfs_nx_volume_detach_check as prior
from apfs_nx_cache_init_check import POINTERS
from apfs_nx_volume_detach_check import (ACTORS,APFS_BYTES,B,CACHE_CLOSE,KC,LIVE,
    LOCK,ZONE_BASE,add_words,compressed,free_view,load,memory,parent,read,save,
    select,slots,stop,value)

CALLER=B+0xa71bdec
FREE_ARRAY=B+0x7f71ed0
MAGAZINE=B+0x79d3b90
# Dispatch tables in __TEXT_EXEC. The first set describes object frees,
# the second looks up the descriptor before final release.
OBJECT={0x11:(0x80000011,224,0x7f6f3b0,680,0xa7f0614),
        0x12:(0x80000012,200,0x7f6f3f0,681,0xa7f0634),
        0xd:(0xd,8936,0x7f6f370,684,0xa7f05f4),
        0xb:(0x4000000b,312,0x7f6f330,683,0xa7f05d4)}
DESCRIPTOR={1:0xa7f0788,0xb:0xa7f0810,0xd:0xa7f0880}
# These are expectations for strict reads, never an input to the dispatcher.
ORDER={'vm':('free11','descD','descB','free12','desc1','array','freeD','freeB'),
       '8g':('descB','free12','free11','descD','desc1','array','freeB')}


def image(k):
    return add_words(k,prior.image(k),[(0x848e0d4,0x848e124),(0xa7cb56c,0xa7cb8f0),
        (0x8156724,0x815674c),(0xa7fb348,0xa7fb37c),(0xa7ffa58,0xa7ffc58),
        (0xa7cedfc,0xa7cee74)])


def array_view(c,k,m,source=POINTERS,dest=FREE_ARRAY):
    # Same eight-byte pointer type as the original allocation. Carry
    # across its software heap selection and private-stats setting.
    fixes=parent.limits.fixups(k)
    for off in (16,64):
        assert fixes[dest+off]['target']==fixes[source+off]['target']
    for off,n in ((0,8),(0x48,4)):
        assert parent.declare(c,k,dest+off,n)==read(m,source+off,n)
    for off,n in ((8,8),(0x20,2)):
        assert all(dest+off+i not in m for i in range(n))
        parent.dictionary.replace(c,dest+off,n,value(m,source+off,n))


def follow(root,cases,k,words,name):
    first=cases['target'];m=memory(first['blocks']);cache=first['registers'][0]
    assert first['entry']==CACHE_CLOSE and first['registers'][30]==CALLER
    old=value(m,APFS_BYTES);node=value(m,LOCK+16)
    table=value(m,cache+0x2b8);size={'vm':8192,'8g':32768}[name]
    stages={};objects={};order=[]
    for label in ORDER[name]:
        if label=='array':
            stages[label]=stop(root,label,cases,words,k,CALLER,[1,B+0x8027364,FREE_ARRAY+0x48,4])
            for c in cases.values():
                x=c['registers']
                assert x[:3]==[FREE_ARRAY+1,table,size]
                array_view(c,k,memory(c['blocks']))
            continue
        ident=int(label[4:],16)
        release=label.startswith('free')
        if release:
            kind,length,view,index,target=OBJECT[ident]
            pc,base,rel=0xa7f0554,0xa7f06d8,0xa7f0558
        else:
            pc,base,rel,target=0xa7f0778,0xa7f08c8,0xa7f077c,DESCRIPTOR[ident]
        address=B+base+4*(ident-1)
        stages[label]=stop(root,label,cases,words,k,CALLER,[1,B+pc,address,4])
        for c in cases.values():
            x=c['registers']
            assert x[16:18]==[ident-1,B+base]
            raw=parent.declare(c,k,address,4)
            assert rel+int.from_bytes(raw,'little',signed=True)==target
            if release:
                assert x[1:3]==[kind,length]
                assert x[0]==objects.setdefault(ident,x[0])
        if release:
            order.append(ident)
            site=label+'-view'
            stages[site]=stop(root,site,cases,words,k,CALLER,[1,B+0x85eced4,B+view,8])
            for c in cases.values():
                assert c['registers'][:2]==[B+view,objects[ident]]
                free_view(c,k,memory(c['blocks']),B+view+0x2c0,B+view,length)
    stages['magazine']=stop(root,'magazine',cases,words,k,CALLER,[1,B+0x80887c4,MAGAZINE,8])
    for a,c in cases.items():
        cur=memory(c['blocks']);x=c['registers']
        assert MAGAZINE not in cur and x[0]==ZONE_BASE+655*0xc0
        assert x[1]==value(cur,x[0]+64) and x[3]==4096
        assert len(slots(cur,655,False))==len(slots(cur,655))==8
        assert value(cur,LOCK+16)==node and value(cur,node+24,4)==0x46000000
        manager=value(m,B+0xae14dc0)
        for off in (0,8,16):
            assert value(m,manager+0x58+off)==value(m,cache+0x3a8+off)>0
            assert not value(cur,manager+0x58+off)
        returned={}
        for ident,p in objects.items():
            kind,length,_,index,_=OBJECT[ident]
            before=slots(m,index);after=slots(cur,index)
            assert after[:len(before)]==before
            released=after[len(before):]
            # A table entry and compiler view are supplied once per type.
            # Both object maps use the same view on subsequent calls.
            assert released[0]==p and len(set(released))==len(released)
            for obj in released:
                assert value(m,obj+0x24,4)==kind and value(m,obj+0x2c,4)==length
                assert not any(read(cur,obj,length))
            returned[hex(ident)]=list(map(hex,released))
        assert not any(read(cur,table,size))
        delta=old-value(cur,APFS_BYTES)
        assert delta=={'vm':62180,'8g':70828}[name],delta
        compressed(root/f'{a}.json.gz',c)
    return dict(stages=stages,cache=hex(cache),table=hex(table),table_size=size,
        typed_objects=returned,first_free_per_type=list(map(hex,order)),
        released_apfs_bytes=delta,next_buffer=hex(x[2]),stop=hex(B+0x80887c4),
        missing_runtime_zone=hex(MAGAZINE),vfs_returned=False)


def run(args):
    k=KC(args.kernel);words=image(k);reports={}
    for name in ('vm','8g'):
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        reports[name]=r=follow(args.output/name,cases,k,words,name)
        print(name,r['first_free_per_type'],r['released_apfs_bytes'],flush=True)
    status='PASS_APFS_NX_VOLUME_DRAIN'
    save(args.output/'compact.json',dict(status=status,reports=reports,hardware_input=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-volume-detach')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-volume-drain')
    run(p.parse_args())
