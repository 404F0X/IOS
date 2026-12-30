"""Follow the first type-1 APFS object allocation from the live mount frame.

The three detached magazines are explicit software inputs. The allocator,
both levels of accounting, the lock handoff, and the return execute on
each side independently. No object pointer is supplied to the caller.
"""
import argparse
from pathlib import Path

from apfs_device_buffers_check import GROUP
from apfs_nx_cache_handoff_check import (ACTORS,APFS_BYTES,B,CREATE,KC,LIVE,
    add_words,compressed,drive,load,memory,parent,save,select,value)
from apfs_nx_globals_check import SLOT

DATA_ZONE=B+0xae14d10
DATA_SIZE=B+0x7f6a300
TYPE_JUMP=B+0xa7f5744
OBJ_VIEW=B+0x7f6f570
REF_VIEW=B+0x7ad6ca0
RETURN=B+0xa7f4a38
RETAINED=B+0xa7f4ba8


def image(k):
    return add_words(k,parent.image(k),[(0xa7f4d60,0xa7f4e3c),
        (0xa7f5180,0xa7f520c),(0xa7f5254,0xa7f5274),
        (0xa7f53a0,0xa7f53e0),(0xa7f5474,0xa7f5490),
        (0xa7f5590,0xa7f5700),(0xa7f0288,0xa7f0358),
        (0xa6fdda0,0xa6fddec),(0xa79ca18,0xa79ca98),
        (0xa7f58c8,0xa7f5988),(0xa7f4a38,0xa7f4ba8),
        (0xa7f57bc,0xa7f5848)])


def provision(cases,k,index,address,size,view=None):
    inv=parent.Inventory(k)
    inv.next_index=index;inv.next_address=B+address
    inv.zone(cases,view,size)
    stock=inv.zones[view or size]
    for c in cases.values():
        c.setdefault('nx_software_zones',[]).append(dict(index=index,size=size,
            view=hex(view) if view else 'APFS zone 0'))
    return stock


def stop(root,label,cases,words,k,end,missing=None):
    rows=drive(root/label,cases,words,k,end)
    assert rows[-1]['strict']==([missing] if missing else []),(label,rows[-1])
    for a,c in cases.items():compressed(root/f'{label}-{a}.json.gz',c)
    return rows


def create(root,cases,k,words):
    header=cases['target'];cache=header['registers'][0];sp=header['sp']
    initial=memory(header['blocks']);manager=value(initial,SLOT)
    prior=value(initial,APFS_BYTES);owner=value(initial,cache+8)
    for c in cases.values():
        assert c['entry']==CREATE and c['registers'][:6]==[cache,0x4a8,1,4096,0x80000000,0]
        assert c['registers'][30]==RETURN
    stages={}
    stages['zone']=stop(root,'missing-zone',cases,words,k,RETURN,
        [1,B+0xa79ca44,DATA_ZONE,8])
    for c in cases.values():
        m=memory(c['blocks'])
        assert value(m,DATA_SIZE)==c['registers'][19]==4096
        assert value(m,cache+8)==0x420000 and value(m,APFS_BYTES)==prior
        jump=parent.declare(c,k,TYPE_JUMP,4)
        assert B+0xa7f5200+int.from_bytes(jump,'little',signed=True)==B+0xa7f5254
        for view,size in ((OBJ_VIEW,0x4a8),(REF_VIEW,8)):
            raw=parent.declare(c,k,view+0x28,8)
            assert int.from_bytes(raw[4:],'little')&0xfffff8==size
    data=provision(cases,k,parent.NX_DATA_ID,0x1d540000,4096)
    for c in cases.values():parent.dictionary.replace(c,DATA_ZONE,8,data['zone'])
    stages['data']=stop(root,'missing-object',cases,words,k,RETURN,
        [1,B+0x802711c,OBJ_VIEW,8])
    buf=data['pointers'][-1]
    for c in cases.values():
        m=memory(c['blocks'])
        assert value(m,APFS_BYTES)==prior+4096 and value(m,c['sp']+0x80)==buf
        assert not any(m[buf+j] for j in range(4096))
        for base in (cache+0x3a8,manager+0x58):
            assert [value(m,base+p) for p in (0xe8,0xf0,0x100)]==[4096,4096,1]
    obj=provision(cases,k,parent.NX_OBJECT_ID,0x1d580000,0x4a8,OBJ_VIEW)
    stages['object']=stop(root,'missing-reference',cases,words,k,RETURN,
        [1,B+0x802760c,REF_VIEW,8])
    ptr=obj['pointers'][-1]
    for c in cases.values():
        m=memory(c['blocks'])
        assert c['registers'][27]==ptr and value(m,APFS_BYTES)==prior+4096+0x4a8
    ref=provision(cases,k,parent.NX_REF_ID,0x1d5c0000,8,REF_VIEW)
    state=ref['pointers'][-1]
    stages['return']=stop(root,'allocated',cases,words,k,RETURN)
    for c in cases.values():
        m=memory(c['blocks']);x=c['registers']
        assert x[0]==ptr and c['sp']==sp and value(m,cache+8)==owner
        assert value(m,ptr)==cache and value(m,ptr+0x38)==buf
        assert value(m,ptr+0x18)==state and value(m,state)==1<<38
        assert [value(m,ptr+i,4) for i in (0x24,0x2c,0x30)]==[1,0x4a8,4096]
        assert value(m,ptr+0x58)==value(m,ptr+0x68)==0xdeadbeef
        assert value(m,ptr+0xa0,4)==0xffffffff
        assert value(m,ptr+0xb8)==0x420000 and value(m,value(m,GROUP)+20,4)==23
        assert value(m,cache+0x2a8,4)==value(m,cache+0x37c,4)==1
        for stock in (data,obj,ref):assert value(m,stock['cache']+4,2)==7
    stages['retain']=drive(root/'retain',cases,words,k,RETAINED)
    assert not stages['retain'][-1]['strict'],stages['retain'][-1]
    for a,c in cases.items():
        m=memory(c['blocks'])
        assert c['registers'][25]==ptr and value(m,state)==(1<<38)|(1<<40)
        assert value(m,ptr+0x70)==value(m,ptr+0x78)==1
        assert value(m,buf+8)==value(m,buf+16)==1
        assert value(m,buf+24,4)==value(m,ptr+0x24,4)==0x80000001
        assert value(m,buf+28,4)==0 and value(m,cache+0x180)==0
        compressed(root/f'{a}.json.gz',c)
    return dict(stages=stages,object=hex(ptr),data=hex(buf),reference=hex(state),
        cache=hex(cache),type=1,oid=1,initial_xid=1,bytes=4096,object_bytes=0x4a8,
        rw_count=23,apfs_bytes_before=prior,apfs_bytes_after=value(m,APFS_BYTES))


def run(args):
    k=KC(args.kernel);words=image(k);reports={}
    for name in ('vm','8g'):
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        r=reports[name]=create(args.output/name,cases,k,words)
        print(name,r['object'],r['data'],r['apfs_bytes_after'],flush=True)
    status='PASS_APFS_NX_OBJECT'
    save(args.output/'compact.json',dict(status=status,reports=reports,
         stop=hex(RETAINED),hardware_input=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-cache-handoff')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-object')
    run(p.parse_args())
