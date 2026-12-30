"""Check the real post-NXSB capacity decision with two different media sizes."""
import argparse
from pathlib import Path

import apfs_nx_header_check as header
import apfs_object_sum_check as checksum
from apfs_device_first_block_check import (ACTORS,B,KC,LIVE,add_words,
    compressed,drive,load,memory,parent,save,select,value)

DIAGNOSTIC=B+0xa737ec4
OPTIONS_READ=B+0xa7eb614
SYSCTL=B+0x8477470


def image(k):
    return add_words(k,({},{}),[(0xa7eb3a4,0xa7eb3d4),(0xa7eb520,0xa7eb568),
        (0xa7eb5fc,0xa7eb624),(0xa7eb684,0xa7eb6b0)])


def checked(root,source,k):
    cases={a:load(source/f'hit-{a}.json.gz') for a in ACTORS}
    return validate(root,cases,k)


def validate(root,cases,k):
    _,cases,prefix=header.prefix(root,cases,k)
    _,cases,body=checksum.advance(root/'object-sum',cases,k)
    _,cases,tail=header.fields(root,cases,k)
    return cases,dict(prefix=prefix,checksum=body,fields=tail)


def capacity(root,cases,k,words,*,short,options=False):
    for c in cases.values():
        x=c['registers'];cells=memory(c['blocks'])
        assert c['entry']==header.RETURN and x[0]==0 and x[26]==0
        block=value(cells,x[19]+0x24,4)
        required=block*value(cells,x[19]+0x28)
        available=x[27]
        assert block==4096 and required==6998196224
        assert available==(4295041536 if short else required)
        assert bool(x[23])==options
    end=DIAGNOSTIC if short else SYSCTL
    rows=drive(root/'capacity',cases,words,k,end,stack_pcs=(B+0xa7eb544,))
    for a,c in cases.items():
        x=c['registers'];cells=memory(c['blocks']);sp=c['sp']
        if short:
            assert not rows[-1]['strict'] and c['entry']==DIAGNOSTIC
            assert x[0]==B+0x79913a2 and x[30]==B+0xa7eb568
            assert [value(cells,sp+8*i) for i in range(5)]==[B+0x799121c,781,0,required,available]
        elif not options:
            assert rows[-1]['strict']==[[1,OPTIONS_READ,8,2]],rows[-1]
            assert x[23]==0 and x[27]==4096
        else:
            assert not rows[-1]['strict'] and c['entry']==SYSCTL
            assert x[:5]==[B+0x7994269,sp+0xd0,sp+0xc8,0,0]
            assert value(cells,sp+0xc8)==8 and value(cells,sp+0xd0)==0
        compressed(root/f'capacity-{a}.json.gz',c)
    return dict(required=required,available=available,rows=rows)


def run(args):
    k=KC(args.kernel);words=image(k);root=args.output
    short={a:load(args.small/f'{a}.json.gz') for a in ACTORS}
    report=capacity(root/'short',short,k,words,short=True)
    full,validation=checked(root/'matched',args.parent,k)
    exact=capacity(root/'matched',full,k,words,short=False)
    status='PASS_APFS_NX_MOUNT_CAPACITY'
    save(root/'compact.json',dict(status=status,short=report,matched=exact,
        validation=validation,hardware_input=False))
    print(status,report['available'],exact['available'],flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--small',type=Path,default=LIVE/'apfs-nx-header/w1')
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-device-image-geometry')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-mount')
    run(p.parse_args())
