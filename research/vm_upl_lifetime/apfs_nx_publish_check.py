"""Execute the NX descriptor initializers and publish the first cached nx_t.

The newly initialized in-memory NXSB and the validated block from the
restore image have distinct addresses and transaction numbers at this point.
"""
import argparse
from pathlib import Path

from apfs_nx_cache_handoff_check import DESCRIPTOR
from apfs_nx_object_check import (ACTORS,APFS_BYTES,B,GROUP,KC,LIVE,RETAINED,
    add_words,compressed,drive,load,memory,parent,provision,save,select,stop,value)

KEYBAG=B+0x7f6b970
IN_MEMORY=B+0xa7f4bcc
LINK=B+0xa7f4c04
RETURN=B+0xa7ebc1c
REGISTER=B+0x8188c40


def image(k):
    return add_words(k,parent.image(k),[(0xa7f4ba8,0xa7f4c48),
        (0xa7f4cac,0xa7f4d18),(0xa7f489c,0xa7f48c0),(0xa7f5884,0xa7f58c8),
        (0xa7f02f0,0xa7f0358),(0xa76d300,0xa76d5e4),(0xa703bfc,0xa703c9c),
        (0xa7ebc1c,0xa7ebc20),(0xa7ec058,0xa7ec080)])


def initialize(root,cases,k,words):
    for c in cases.values():
        assert c['entry']==RETAINED and c['registers'][22]==DESCRIPTOR
        m=memory(c['blocks']);obj=c['registers'][25];cache=c['registers'][19]
        buf=value(m,obj+0x38);arg=value(m,c['sp']+0x68)
        assert value(m,buf+0x20,4)==0 and value(m,buf+16)==1
        assert value(m,obj)==cache and value(m,arg+8)==1708544
        assert value(m,arg+0x40,16)==value(m,arg+0x50,16)==0
        device=value(m,arg+0x18);prior=value(m,APFS_BYTES)
    disk=stop(root,'header',cases,words,k,IN_MEMORY)
    for c in cases.values():
        m=memory(c['blocks'])
        assert c['registers'][0]==0 and value(m,DESCRIPTOR+0x10)==B+0xa76d540
        assert value(m,buf+0x20,4)==int.from_bytes(b'NXSB','little')
        assert value(m,buf+0x24,4)==4096 and value(m,buf+0x28)==1708544
        assert value(m,buf+0x40)==2 and value(m,buf+0x58)==1024
        assert value(m,buf+0x60)==1 and value(m,buf+0x48,16)==0
        raw=parent.declare(c,k,KEYBAG+0x28,8)
        assert int.from_bytes(raw[4:],'little')&0xfffff8==0x48
    missing=stop(root,'missing-view',cases,words,k,LINK,[1,B+0x802711c,KEYBAG,8])
    for c in cases.values():
        m=memory(c['blocks']);group=value(m,GROUP)
        assert value(m,DESCRIPTOR+0x18)==B+0xa76d300
        assert [value(m,obj+j) for j in (0xc0,0xc8,0xd0)]==[buf,device,cache]
        assert [value(m,obj+j,4) for j in (0x140,0x144,0x148)]==[512,8,1]
        assert value(m,obj+0x14c,1)==0 and value(m,obj+0x132,1)==1
        assert value(m,group+0x10,4)==35
    stock=provision(cases,k,parent.NX_KEYBAG_ID,0x1d600000,0x48,KEYBAG)
    aux=stock['pointers'][-1]
    tail=stop(root,'initialized',cases,words,k,LINK)
    for c in cases.values():
        m=memory(c['blocks']);group=value(m,GROUP)
        assert c['registers'][0]==0 and value(m,APFS_BYTES)==prior+0x48
        assert value(m,obj+0x1c0)==aux and value(m,aux+0x28)==obj
        assert value(m,aux+0x20)==B+0xa703d34
        assert value(m,aux+16,16)==value(m,aux+0x30,24)==0
        for off in (0x1d8,0x208):
            assert value(m,obj+off)==0 and value(m,obj+off+8)==obj+off
        for off in (0x150,0x170,0x1b0,0x1c8,0x1f8,0x328,0x348,0x3e8,0x490):
            assert value(m,obj+off,4)==0x22000000
        assert [value(m,group+i,4) for i in (16,20)]==[38,25]
    return dict(header=disk,missing=missing,initialized=tail,object=hex(obj),
                buffer=hex(buf),cache=hex(cache),device=hex(device),auxiliary=hex(aux),
                sector_size=512,sectors_per_block=8,blocks=1708544,locks=[38,25])


def publish(root,cases,k,words):
    c=cases['target'];m=memory(c['blocks']);cache=c['registers'][19];obj=c['registers'][25]
    out=value(m,c['sp']+0x100);bucket=value(m,cache+0x2b8)+8
    assert value(m,bucket)==value(m,out)==value(m,cache+0x2d8)==0
    assert value(m,cache+0x2e0)==cache+0x2d8
    rows=stop(root,'published',cases,words,k,RETURN)
    for c in cases.values():
        m=memory(c['blocks']);x=c['registers'];media=x[19];buf=value(m,obj+0x38)
        assert x[0]==0 and x[25]==cache and value(m,cache+8)==0x420000
        assert out==c['sp']+0xf8 and value(m,out)==value(m,bucket)==obj
        assert value(m,obj+0x48)==0 and value(m,obj+0x50)==bucket
        assert value(m,cache+0x2d8)==obj and value(m,cache+0x2e0)==obj+0x58
        assert value(m,obj+0x58)==0 and value(m,obj+0x60)==cache+0x2d8
        assert value(m,obj+0x10)==0x80000041 and value(m,cache+0x180)==0
        assert media!=buf and value(m,media+16)==423 and value(m,buf+16)==1
        assert value(m,media+0x20)==value(m,buf+0x20)
        assert value(m,media+0x28)==value(m,buf+0x28)
    handoff=drive(root/'handoff',cases,words,k,REGISTER)
    assert not handoff[-1]['strict'],handoff[-1]
    for a,c in cases.items():
        x=c['registers']
        assert x[:2]==[B+0xa7f16b4,obj] and x[22]==obj and x[30]==B+0xa7ec080
        compressed(root/f'{a}.json.gz',c)
    return dict(rows=rows,handoff=handoff,output=hex(out),bucket=1,
                disk_header=hex(media),disk_xid=423,temporary_xid=1,
                cache_unlocked=True,callback=hex(B+0xa7f16b4))


def run(args):
    k=KC(args.kernel);words=image(k);reports={}
    for name in ('vm','8g'):
        root=args.output/name
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        state=initialize(root,cases,k,words)
        ready=publish(root,cases,k,words)
        reports[name]=dict(initialize=state,publish=ready)
        print(name,state['object'],ready['bucket'],ready['disk_xid'],flush=True)
    status='PASS_APFS_NX_PUBLISH'
    save(args.output/'compact.json',dict(status=status,reports=reports,
         stop=hex(REGISTER),hardware_input=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-object')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-publish')
    run(p.parse_args())
