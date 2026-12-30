"""Start the alternate VA branch at allocbuf, before a data slot is owned."""
import argparse
from pathlib import Path

import apfs_nx_bwrite_check as bwrite
import apfs_nx_dk_check as dk
import apfs_nx_recycle_check as recycle
import apfs_nx_spec_check as spec
import apfs_nx_wire_layout_check as layout
from apfs_nx_recycle_check import (ACTORS,ALLOC,B,BUFFER,INDEX,KC,LIVE,MISSES,
    OUTPUT,READY,STATS,compressed,load,memory,parent,replenish,save,select,stop,value)


def follow(root,cases,k,images,g):
    va=g['software_va']
    pages={}
    for a,c in cases.items():
        m=memory(c['blocks']);x=c['registers']
        assert c['entry']==ALLOC and x[:2]==[BUFFER,4096]
        assert MISSES not in m and not value(m,BUFFER+0x68) and va not in m
        assert value(m,STATS)==value(m,STATS+8)==4096
        parent.ctor.add(c,MISSES,8)
        replenish(c,INDEX,4096,va,1)
        c['bio_profile']='one empty 4 KiB zone slot at the archived software public-row VA'
    ready=stop(root,'ready',cases,images[0],k,READY)
    for a,c in cases.items():
        m=memory(c['blocks']);x=c['registers'];source=x[25]
        assert x[0]==BUFFER and value(m,BUFFER+0x68)==va
        assert value(m,BUFFER+0x58,4)==value(m,BUFFER+0x5c,4)==4096
        assert value(m,MISSES)==1 and value(m,STATS)==8192
        assert source==value(m,x[19]+0x68) and source!=va
        assert value(m,source+8)==65550 and value(m,source+16)==419
        pages[a]=bytes(m[source+i] for i in range(4096))
        assert not any(m[va+i] for i in range(4096))
    output=stop(root,'output',cases,images[0],k,OUTPUT)
    for a,c in cases.items():
        m=memory(c['blocks']);x=c['registers']
        assert x[0]==BUFFER and x[30]==B+0xa6f8ea0
        assert value(m,BUFFER+0x80)&0xffffffffffff==(B+0xa6f8fa8)&0xffffffffffff
        assert bytes(m[va+i] for i in range(4096))==pages[a]
    written=bwrite.follow(root,cases,k,images[1])
    dispatched=spec.follow(root,cases,k,images[2])
    bounds=stop(root,'range',cases,images[3],k,dk.RANGE)
    for a,c in cases.items():
        m=memory(c['blocks']);x=c['registers']
        assert x[19]==BUFFER and x[21]==524400*512==65550*4096 and x[22]==4096
        assert value(m,BUFFER+0x68)==va and bytes(m[va+i] for i in range(4096))==pages[a]
        compressed(root/f'{a}.json.gz',c)
    return dict(ready=ready,output=output,written=written,dispatched=dispatched,
        bounds=bounds,zone=INDEX,storage=hex(va),copied_bytes=4096,offset=x[21],geometry=g)


def run(args):
    k=KC(args.kernel);g=layout.geometry(args.layout);reports={}
    images=[module.image(k) for module in (recycle,bwrite,spec,dk)]
    for name in ('vm','8g'):
        cases={a:load(args.parent/name/f'attach-{a}.json.gz') for a in ACTORS}
        reports[name]=r=follow(args.output/name,cases,k,images,g)
        print(name,r['zone'],r['storage'],r['offset'],flush=True)
    status='PASS_APFS_NX_DYNAMIC_BUFFER'
    save(args.output/'compact.json',dict(status=status,reports=reports,hardware_input=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-recycle')
    p.add_argument('--layout',type=Path,default=layout.prepare.LAYOUT)
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-dynamic-buffer')
    run(p.parse_args())
