"""Follow the APFS cache registration into XNU and back to nx_mount."""
import argparse
import copy
from pathlib import Path

import apfs_media_service_check as svc
from apfs_nx_publish_check import (ACTORS,B,KC,LIVE,REGISTER,add_words,
    compressed,drive,load,memory,parent,save,select,stop,value)

OWNER=B+0xabec328
TABLE=B+0xab825d0
RETURN=B+0xa7ec080
IOCTL=B+0x81d3100
QUERY=B+0xa7ec21c


def image(k):
    return add_words(k,svc.image(k),[(0x8188c40,0x8188e70),(0x81cf17c,0x81cf184),
        (0xa7ec080,0xa7ec094),(0xa7ec1c8,0xa7ec228),(0xa7ec268,0xa7ec318)])


def register(root,cases,k,words):
    callback,obj=cases['target']['registers'][:2]
    assert callback==B+0xa7f16b4
    for c in cases.values():
        assert c['entry']==REGISTER and c['registers'][:2]==[callback,obj]
    owner=stop(root,'owner',cases,words,k,RETURN,[1,B+0x8188c74,OWNER,8])
    for c in cases.values():parent.dictionary.replace(c,OWNER,8,0)
    table=stop(root,'table',cases,words,k,RETURN,[1,B+0x8188c88,TABLE,8])
    for c in cases.values():
        assert value(memory(c['blocks']),OWNER)!=0
        parent.dictionary.replace(c,TABLE,16*16,0)
    full=copy.deepcopy(cases)
    for c in full.values():
        for i in range(16):
            parent.dictionary.replace(c,TABLE+16*i,8,callback)
            parent.dictionary.replace(c,TABLE+16*i+8,8,obj)
    controls=stop(root,'full',full,words,k,RETURN)
    for c in full.values():
        m=memory(c['blocks'])
        assert c['registers'][0]==12 and value(m,OWNER)==0
        assert all(value(m,TABLE+16*i)==callback and value(m,TABLE+16*i+8)==obj
                   for i in range(16))
    success=stop(root,'first',cases,words,k,RETURN)
    for c in cases.values():
        m=memory(c['blocks'])
        assert c['registers'][0]==0 and value(m,OWNER)==0
        assert value(m,TABLE)==callback and value(m,TABLE+8)==obj
        assert value(m,TABLE+16,240)==0
    return dict(owner=owner,table=table,full=controls,first=success,
                callback=hex(callback),object=hex(obj),full_errno=12,slot=0)


def attach(root,cases,k,words):
    x=cases['target']['registers'];obj=x[22];opts=x[23];dev=x[24]
    missing=stop(root,'optional',cases,words,k,IOCTL,[1,B+0xa7ec08c,opts+0x18,8])
    for c in cases.values():parent.dictionary.replace(c,opts+0x18,8,0)
    call=stop(root,'call',cases,words,k,IOCTL)
    for a,c in cases.items():
        x=c['registers'];m=memory(c['blocks'])
        assert value(m,obj+0x240)==0 and value(m,dev+8)==obj
        assert x[:4]==[value(m,dev),0x40046448,c['sp']+0xc0,0] and x[30]==QUERY
        compressed(root/f'{a}.json.gz',c)
    return dict(missing=missing,call=call,device=hex(dev),vnode=hex(x[0]),
                optional_service=0,command=hex(x[1]))


def run(args):
    k=KC(args.kernel);words=image(k);reports={}
    for name in ('vm','8g'):
        root=args.output/name
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        gc=register(root,cases,k,words)
        io=attach(root,cases,k,words)
        reports[name]=dict(register=gc,attach=io)
        print(name,gc['slot'],gc['full_errno'],io['command'],flush=True)
    status='PASS_APFS_NX_GC'
    save(args.output/'compact.json',dict(status=status,reports=reports,
         stop=hex(IOCTL),hardware_input=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-publish')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-gc')
    run(p.parse_args())
