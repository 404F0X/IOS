"""Run spaceman_metazone_init on the attached single-device spaceman."""
import argparse
from pathlib import Path

import apfs_device_log_check as log
from apfs_nx_range_insert_check import image as base_image
from apfs_nx_transaction_check import (ACTORS,B,COUNTERS,END,KC,LIVE,
    add_words,compressed,load,memory,parent,replenish,save,select,stop,value)

LOGGED=B+0xa76b2b4
SETUP=B+0xa7cf214
FORMAT=(b'%s:%d: %s metazone for device %d of size %llu blocks '
        b'(encrypted: %lld-%lld unencrypted: %lld-%lld)\n\0')


def image(k):
    words=base_image(k)
    for output,extra in zip(words,log.image(k)):output.update(extra)
    return add_words(k,words,[(0xa7ed8ac,0xa7ed8b4),(0xa76a96c,0xa76b3a8),
        (0xa8036b0,0xa803740),(0x802bd6c,0x802bdf4)])


def follow(root,cases,k,words):
    index=parent.DATA_BASE+parent.ordinary_sizes().index(4096)
    for c in cases.values():
        x=c['registers'];m=memory(c['blocks']);nx=x[24]
        assert c['entry']==END and not value(m,nx+0x137,1)
        sm=value(m,nx+0xe0);data=value(m,sm+0xc0);chunk=value(m,sm+0x3d0)
        assert value(m,data+0x90,4)&1 and value(m,data+0x150,4)==1
        assert value(m,data+0x20,4)==4096 and not value(m,data+0x60)
        total=value(m,data+0x30);width=value(m,data+0x24,4)
        assert (total,width)==(1708544,32768)
        count=(total+width-1)//width
        before=[value(m,chunk+4*i,4) for i in range(count)]
        counters=[value(m,p) for p in COUNTERS]
        assert not value(m,sm+0x400)
        replenish(c,index,4096,B+0x1db40000,1)
        assert parent.declare(c,k,B+0x7972551,23)==b'spaceman_metazone_init\0'
        assert parent.declare(c,k,B+0x79725b2,len(FORMAT))==FORMAT
        prefix=log.message(c)
        c['architecture']['cntvctss_el0']+=24
    logged=stop(root,'logged',cases,words,k,LOGGED)
    for c in cases.values():
        m=memory(c['blocks'])
        table=value(m,sm+0x400)
        assert value(m,sm+0x3fa,2)==256 and not value(m,sm+0x3fc,4)
        assert table==B+0x1db40000 and not any(m[table+i] for i in range(4096))
        assert [value(m,p)-n for p,n in zip(COUNTERS,counters)]==[4096,4096]
        # A76B120 tests bytes >> 0x22. Between 6 and 16 GiB the
        # constant 512 MiB branch precedes the larger-device fractions.
        assert 6<<30 <= total*4096 < 1<<34
        blocks=min(512<<20,total*4096//4)//4096
        start=total-blocks;middle=start+blocks//2
        assert [value(m,sm+i) for i in (0x1f0,0x1f8,0x200,0x210,0x218,0x220)]==[
                start,middle,start,middle,total,middle]
        after=[value(m,chunk+4*i,4) for i in range(count)]
        changed=[i for i in range(count) if before[i]!=after[i]]
        assert changed==list(range(start//width,count))==[48,49,50,51,52]
        assert all(after[i]==before[i]|0x4000000 for i in changed)
        line=log.message(c)[len(prefix):]
        expected=(f'spaceman_metazone_init:173: disk0s1 metazone for device 0 of size {blocks} blocks '
                  f'(encrypted: {start}-{middle} unencrypted: {middle}-{total})\n')
        assert line.endswith(expected),repr(line)
    followup=stop(root,'setup',cases,words,k,SETUP)
    for a,c in cases.items():
        m=memory(c['blocks'])
        assert c['registers'][:2]==[nx,sm] and value(m,sm+0x250,1)==1
        assert not value(m,sm+0x2b8,1)
        zones=[]
        for i in range(4):
            slot=sm+0x2c0+i*32
            assert value(m,slot+0x10)==data+0x158+i*0x88 and value(m,slot+0x19,1)==1
            zones.append(hex(value(m,slot+0x10)))
        compressed(root/f'{a}.json.gz',c)
    return dict(logged=logged,followup=followup,table=hex(table),blocks=blocks,
                boundaries=[start,middle,total],changed_chunks=changed,zones=zones,line=line)


def run(args):
    k=KC(args.kernel);words=image(k);reports={}
    for name in ('vm','8g'):
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        reports[name]=r=follow(args.output/name,cases,k,words)
        print(name,r['line'].strip(),r['changed_chunks'],flush=True)
    status='PASS_APFS_NX_METAZONE'
    save(args.output/'compact.json',dict(status=status,reports=reports,
         stop=hex(SETUP),hardware_input=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-transaction')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-metazone')
    run(p.parse_args())
