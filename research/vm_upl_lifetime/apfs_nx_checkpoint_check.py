"""Return the scanned slot to nx_mount and re-read its actual NXSB."""
import argparse
from pathlib import Path

import apfs_nx_header_check as header
import apfs_nx_scan_check as scan
from apfs_nx_scan_check import (ACTORS,B,BACK,BS,FILE,KC,LIVE,READ,add_words,
    compressed,load,memory,parent,save,select,stop,value)

COMPARE=B+0xa7e9f5c
RANGES=B+0xa770ac0


def image(k):
    return add_words(k,scan.image(k),header.SPANS+[
        (0xa7ec444,0xa7ec660),(0xa7e9f5c,0xa7ea178)])


def read(root,cases,k,words,ring,choice):
    for c in cases.values():
        m=memory(c['blocks']);x=c['registers'];sp=c['sp']
        assert c['entry']==BACK and x[0]==choice['status']==0
        nx=x[19];scratch=x[23];obj=x[25];dev=value(m,obj+0xc8)
        base=value(m,nx+0x70);slot=value(m,sp+0xe4,4);xid=value(m,sp+0xe8)
        assert slot==choice['slot'] and xid==choice['xid']
        assert base+slot==choice['physical_block'] and value(m,sp+0x78)==0xffffffff
    request=stop(root,'request',cases,words,k,READ)
    raw=ring[slot*BS:(slot+1)*BS]
    for c in cases.values():
        x=c['registers'];m=memory(c['blocks'])
        assert x[:6]==[dev,base+slot,1,scratch,0,1] and x[30]==B+0xa7ec4f0
        assert x[28]==slot and value(m,dev+0x38)==0x33000000
        # The last scanner window covered slots 56..59. Load the window
        # containing the requested slot, keeping the same two allocations.
        first=slot//4*4;ptr=value(m,dev+0x68)
        assert value(m,dev+0x78,4)==4*BS
        parent.limits.omit(c,ptr,4*BS)
        c['blocks'].append(dict(address=ptr,data=ring[first*BS:(first+4)*BS].hex()))
        parent.dictionary.replace(c,dev+0x70,8,base+first)
        parent.dictionary.replace(c,dev+0x7c,4,4*BS)
    copy=stop(root,'reread',cases,words,k,header.ENTRY)
    for c in cases.values():
        x=c['registers'];m=memory(c['blocks'])
        assert x[:3]==[scratch,BS,1] and x[30]==B+0xa7ec55c
        assert bytes(m[scratch+j] for j in range(BS))==raw
        assert [i for i in range(8,BS) if m[nx+i]!=raw[i]]==[984]
    valid=stop(root,'valid',cases,words,k,COMPARE)
    for c in cases.values():
        x=c['registers']
        assert x[:2]==[nx,scratch] and x[3]==0 and x[30]==B+0xa7ec5b4
    compare=stop(root,'compatible',cases,words,k,RANGES)
    for a,c in cases.items():
        m=memory(c['blocks']);x=c['registers']
        assert x[:4]==[obj,0,1,1] and x[30]==B+0xa7ec660
        assert x[28]==(value(m,scratch+0x88,4)+value(m,scratch+0x8c,4)-1)%value(m,nx+0x68,4)
        assert value(m,scratch+0x10)==xid and value(m,obj+0x118)==0
        compressed(root/f'{a}.json.gz',c)
    return dict(request=request,copy=copy,valid=valid,compare=compare,
                slot=slot,block=base+slot,xid=xid,bytes_compared=BS,
                block_zero=hex(nx),scratch=hex(scratch),changed_payload_bytes=[984])


def run(args):
    k=KC(args.kernel);words=image(k);reports={}
    ring=(args.ring/FILE).read_bytes()
    choice=load(args.selector/'compact.json')['sample']
    for name in ('vm','8g'):
        root=args.output/name
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        reports[name]=result=read(root,cases,k,words,ring,choice)
        print(name,result['block'],result['scratch'],flush=True)
    status='PASS_APFS_NX_CHECKPOINT'
    save(args.output/'compact.json',dict(status=status,reports=reports,
         stop=hex(RANGES),hardware_input=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-scan')
    p.add_argument('--ring',type=Path,default=LIVE/'apfs-nx-ring')
    p.add_argument('--selector',type=Path,default=LIVE/'apfs-nx-select')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-checkpoint')
    run(p.parse_args())
