"""Build spaceman's per-device allocation table and return to nx_mount."""
import argparse
from pathlib import Path

from apfs_nx_metazone_check import (ACTORS,B,COUNTERS,KC,LIVE,SETUP,
    add_words,base_image,compressed,load,memory,parent,replenish,save,select,stop,value)
from apfs_nx_object_check import provision

VIEW=B+0x7f6e6f0
RETURN=B+0xa7ed8b4
TRIM=B+0xa7eda24
MINIMUM=0x7f1c1eab9c580


def image(k):
    return add_words(k,base_image(k),[(0xa7cec94,0xa7cedfc),(0xa7cf214,0xa7cf368),
        (0xa76b014,0xa76b064),(0xa7ed8b4,0xa7ed8ec),(0xa7ed988,0xa7ed9b4),
        (0x802bbfc,0x802bc50),(0x802c9d8,0x802ca84)])


def follow(root,cases,k,words):
    for c in cases.values():
        x=c['registers'];m=memory(c['blocks']);nx,sm=x[:2]
        assert c['entry']==SETUP and value(m,nx+0xe0)==sm
        data=value(m,sm+0xc0);ref=value(m,sm+0x18)
        header=value(m,nx+0xc0);previous=value(m,header+0x568)
        assert value(m,sm+0x420,16)==0 and not value(m,data+0x60)
        capacity=min(value(m,data+0x30)>>18,0xff80)+128
        assert capacity==134
        before=[value(m,p) for p in COUNTERS];group=value(m,B+0xae14ce8)
        mutex=value(m,group+16,4);held=value(m,ref)
        raw=parent.declare(c,k,VIEW+0x28,8)
        assert int.from_bytes(raw[4:],'little')&0xfffff8==0x530
    stock=provision(cases,k,parent.NX_SM_TABLE_ID,0x1db80000,0x530,VIEW)
    size=capacity*24;sizes=parent.ordinary_sizes();index=sizes.index(4096)
    assert sizes[index-1]<size<=sizes[index]
    for c in cases.values():replenish(c,parent.DATA_BASE+index,4096,B+0x1db60000,1)
    returned=stop(root,'returned',cases,words,k,RETURN)
    for c in cases.values():
        m=memory(c['blocks']);table=value(m,sm+0x420);array=value(m,table+0x20)
        assert table==stock['pointers'][-1] and not value(m,sm+0x428)
        assert [value(m,table+i) for i in (0,8)]==[nx,sm] and array==B+0x1db60000
        assert value(m,table+0x28,4)==capacity<<8 and value(m,table+0x2c,2)==1
        for i in range(capacity):
            expected=i+1 if 0<i<capacity-1 else 0
            assert value(m,array+24*i,24)==expected
        assert value(m,group+16,4)==mutex+1
        delta=[value(m,p)-n for p,n in zip(COUNTERS,before)]
        assert delta==[0x530+size,size] and c['registers'][0]==0
        assert not value(m,sm+0xd0) and value(m,ref)<held
    call=stop(root,'trims',cases,words,k,TRIM)
    for a,c in cases.items():
        m=memory(c['blocks'])
        assert c['registers'][0]==nx and c['registers'][30]==B+0xa7ed9b4
        assert value(m,header+0x568)==max(previous,MINIMUM)
        compressed(root/f'{a}.json.gz',c)
    return dict(returned=returned,call=call,object=hex(table),array=hex(array),
                capacity=capacity,free_head=1,free_tail=capacity-1,
                delta=delta,previous=hex(previous),updated=hex(value(m,header+0x568)))


def run(args):
    k=KC(args.kernel);words=image(k);reports={}
    for name in ('vm','8g'):
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        reports[name]=r=follow(args.output/name,cases,k,words)
        print(name,r['capacity'],r['delta'],r['updated'],flush=True)
    status='PASS_APFS_NX_SM_TABLE'
    save(args.output/'compact.json',dict(status=status,reports=reports,
         stop=hex(TRIM),hardware_input=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-metazone')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-sm-table')
    run(p.parse_args())
