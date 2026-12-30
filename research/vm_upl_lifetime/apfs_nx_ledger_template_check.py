"""Build the task ledger from KC SFI registrations and init_task_ledgers.

The table and LUT start at capacity one. Only the two typed allocation
interfaces and the matching variable frees have software heap semantics.
All entry selection, aliases, resizing, copying and callbacks execute in
the original component. Stop before publishing a zone or template pointer.
"""
import argparse
from pathlib import Path

from apfs_nx_task_check import (B,KC,LIVE,ZONE_CREATE,add_words,compressed,
    load,memory,parent,save,select,value)
from apfs_media_features_check import immutable

SFI_REGISTER=B+0x873090c
SFI=B+0xab56280
INIT=B+0x805ad8c
INDEX=B+0x7a65488
PUBLISH=B+0xab56950
ARENA=B+0x1df00000
END=B+0x805b7a0
TYPED=B+0x80275fc
ARRAY=B+0x8026c54
FREE=B+0x80271b4
STACK=0x9fd0000


def machine(k):
    return add_words(k,({},{}),[(0x873090c,0x8730978),(0x805ad8c,0x805b7c0),
        (0x80289a0,0x8028ac8),(0x8028e68,0x802922c),(0x802a2fc,0x802a63c),
        (0x7fc68c0,0x7fc6940),(0x7fc0a50,0x7fc0c00),(0x8125fcc,0x8126044),
        (0x8125b88,0x8125bc0),(0x815ab30,0x815ab98)])


def register(k,words,caller):
    fixes=parent.limits.fixups(k)
    records=sorted((p,fixes[p+8]['target']) for p,r in fixes.items() if r['target']==SFI_REGISTER)
    assert len(records)==16
    thread=caller['architecture']['tpidr_el1']
    owner=value(memory(caller['blocks']),thread+0x4a0,4)
    c=dict(profile=1,architecture=dict(tpidr_el1=thread,daif=0x80),blocks=[],
        registers=[0]*31,initial_q='00'*512,initial_nzcv=0,sp=STACK+0x3f00,
        return_sentinel=END,entry=SFI_REGISTER)
    parent.ctor.add(c,STACK,0x4000,0xcc)
    c['blocks'].append(dict(address=thread+0x4a0,data=owner.to_bytes(4,'little').hex()))
    parent.declare(c,k,SFI,17*96)
    count=0;names={}
    for record,arg in records:
        raw=bytearray(parent.section(k,arg,32)[0])
        i=int.from_bytes(raw[:4],'little')
        assert 1<=i<=16 and i not in names
        for offset in (8,16,24):
            raw[offset:offset+8]=fixes[arg+offset]['target'].to_bytes(8,'little')
        c['blocks'].append(dict(address=arg,data=raw.hex()))
        c.update(entry=SFI_REGISTER)
        c['registers'][0]=arg;c['registers'][30]=END
        r=parent.actual(c,*words)
        assert r['stop']==END and not r['strict'],r['strict']
        count+=r['instructions'];parent.resume(c,r)
        name=value(memory(c['blocks']),SFI+i*96+88)
        assert name==fixes[arg+24]['target']
        names[i]=hex(name)
    return c,dict(records=len(records),instructions=count,ledger_names=names,
        continuation='opaque KC identity; only the ledger name is consumed')


def heap(k,c,live,events):
    x=c['registers'];pc=c['entry'];lr=x[30]
    if pc==FREE:
        ptr=x[1];n=x[2]
        assert live.pop(ptr)==n,(hex(ptr),n)
        parent.limits.omit(c,ptr,n)
        op='free'
    else:
        if pc==TYPED:
            assert x[0] in (B+0x7ad6ce0,B+0x7ad6e20)
            # The callback descriptor has an exact 24-byte requested size.
            n=int.from_bytes(parent.section(k,x[0]+44,4)[0],'little')&0xffffff
            assert n in (64,24),n
        else:
            assert pc==ARRAY and x[2:4]==[4,0],list(map(hex,x[:4]))
            n=x[1]
        assert 0<n<=0x4000
        ptr=ARENA+len(events)*0x4000
        live[ptr]=n;parent.ctor.add(c,ptr,n)
        x[0]=ptr;op='allocate'
    events.append(dict(op=op,address=hex(ptr),bytes=n,callsite=hex(lr-4)))
    c['entry']=lr


def create(k,caller,out):
    words=machine(k)
    c,sfi=register(k,words,caller)
    for addr,n in ((INDEX,0x140),(B+0xab40054,20),(PUBLISH,8),(B+0x7fc6800,32)):
        parent.declare(c,k,addr,n)
    c.update(entry=INIT,return_sentinel=ZONE_CREATE)
    c['registers'][30]=END
    events=[];live={};steps=0
    for _ in range(160):
        r=parent.actual(c,*words)
        steps+=r['instructions'];parent.resume(c,r)
        if not r['strict']:
            assert c['entry']==ZONE_CREATE
            break
        if c['entry'] in (TYPED,ARRAY,FREE):
            heap(k,c,live,events)
        else:
            assert immutable({'target':c},k,r['strict']),r['strict']
    else:raise RuntimeError('ledger bootstrap did not reach zone_create_ext')
    m=memory(c['blocks']);x=c['registers'];t=x[24]
    assert t==ARENA and value(m,t)==x[0] and x[0]==B+0x7050973
    assert value(m,t+0x20)==0 and not value(m,t+0x28,1) and not value(m,PUBLISH)
    assert x[1]==value(m,t+0x2a,2)+24 and x[3:5]==[0xffff,0]
    entries=value(m,t+48);lut=value(m,t+56);cnt=value(m,t+44,2);cap=value(m,t+46,2)
    assert live[entries]==cap*112 and live[lut]==cap*6
    rows=[];pos=0
    for i in range(cnt):
        p=entries+112*i
        text=lambda a:bytes(m[a+j] for j in range(32)).split(b'\0')[0].decode()
        width=value(m,p+100,2);idx=value(m,p+102,2)
        assert width in (16,48) and idx*16==pos and value(m,lut+idx*2,2)==i
        rows.append(dict(key=text(p),group=text(p+32),units=text(p+64),
            flags=value(m,p+96,4),size=width,offset=pos,callback=hex(value(m,p+104))))
        pos+=width
    assert pos+24==x[1] and len(live)==6
    c['ledger_allocations']=[[p,n] for p,n in live.items()]
    compressed(out/'zone-entry.json.gz',c)
    result=dict(status='PASS_APFS_NX_LEDGER_TEMPLATE',sfi=sfi,steps=steps,
        count=cnt,capacity=cap,bytes=pos,request=x[1],events=events,entries=rows,
        allocation='detached typed ABI, fresh zeroed objects; single CPU with IRQ masked',
        stop=hex(c['entry']),hardware_input=False)
    save(out/'compact.json',result)
    print(result['status'],cnt,cap,pos,x[1],len(events),steps,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-task/vm/publish-target.json.gz')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-ledger-template')
    args=p.parse_args();args.output.mkdir(parents=True,exist_ok=True)
    create(KC(args.kernel),load(args.parent),args.output)
