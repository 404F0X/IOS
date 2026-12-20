"""Build the first sorted class directory and exercise a detached class miss.

The producer is the cold postModLoad block on a separate stack. Its empty
directory is an explicit pre-registration profile. No class or service match
is supplied, and the missing live directory checkpoint remains available.
"""
import argparse
import copy
from pathlib import Path

from apfs_media_service_check import (ACTORS, B, KC, LIVE, compressed, ctor,
    drive, image as service_image, load, memory, parent, save, select, value)
from apfs_class_locks_check import ALL_LOCK, DIRECTORY, END as ENTRY, INSTANCES
from apfs_service_lookup_check import PUBLISHED

BOOTSTRAP=B+0xab3dccc
ZONE=B+0xab60f40+610*0xc0
CREATED=B+0x857ea48
DONE=B+0x8610700


def image(k):
    words,decoded=service_image(k)
    decoder=parent.Cs(parent.CS_ARCH_ARM64,parent.CS_MODE_ARM)
    decoder.skipdata=True
    for start,end in ((0x84e57b0,0x84e7000),(0xa71db48,0xa71dbd8)):
        raw,_=parent.section(k,B+start,end-start)
        for i in decoder.disasm(raw,B+start):
            if len(i.bytes)==4:
                words[i.address]=bytes(i.bytes);decoded[i.address]=(i.mnemonic,i.op_str)
    return words,decoded


def construct(root,cases,words,k):
    helpers=copy.deepcopy(cases)
    for c in helpers.values():
        assert BOOTSTRAP not in memory(c['blocks'])
        c.update(entry=B+0x857e988,sp=parent.SP)
        assert parent.declare(c,k,BOOTSTRAP,4)==b'\x01\0\0\0'
        ctor.add(c,DIRECTORY,8,0xcc)
    request=drive(root/'request',helpers,words,k,CREATED)
    assert request[-1]['strict']==[[1,B+0x8088ee4,ZONE+0x40,8]],request[-1]
    for a,c in helpers.items():
        assert c['registers'][0]==ZONE and value(memory(c['blocks']),BOOTSTRAP,4)==2
        compressed(root/f'missing-zone-{a}.json.gz',c)
    sizes=parent.ordinary_sizes()
    index=(ZONE-(B+0xab60f40))//0xc0
    for c in helpers.values():
        slot=index-value(memory(c['blocks']),parent.HEAP+0x16,2)
        assert slot==10 and sizes[slot-1]<40*16<=sizes[slot]
    size=sizes[slot]
    inventory=parent.Inventory(k)
    inventory.next_index=index;inventory.next_address=B+0x1d100000
    inventory.zone(helpers,None,size)
    finish=drive(root/'finish',helpers,words,k,CREATED)
    assert not finish[-1]['strict'],finish[-1]
    for a,c in helpers.items():
        cells=memory(c['blocks']);d=value(cells,DIRECTORY)
        assert d==c['registers'][19] and value(cells,d)==B+0x7a912d0
        assert value(cells,d+0x10,4)&2 and value(cells,d+0x14,4)==0
        assert value(cells,d+0x18,4)==value(cells,d+0x1c,4)==size//16
        assert value(cells,d+0x20)==inventory.zones[size]['pointers'][-1]
        stores=[]
        for row in finish:
            path=root/'finish'/f"slice-{row['slice']:02d}"/f'{a}.json.gz'
            stores.extend(x for x in load(path)['accesses'] if x[0]=='w' and x[2]==DIRECTORY)
        assert stores==[['w',B+0x857ea10,DIRECTORY,8,d.to_bytes(8,'little').hex()]]
        # The cold bootstrap enum belongs to the producer, not the suspended
        # class lookup. Only the created objects and actual heap state persist.
        parent.limits.omit(c,BOOTSTRAP,4)
        cases[a]['blocks']=c['blocks']
        cases[a]['class_directory_profile']='newly constructed, sorted, before first registration'
        compressed(root/f'created-{a}.json.gz',cases[a])
    return request,finish


def run(args):
    k=KC(args.kernel);words=image(k);reports=[]
    for w in (0,1):
        root=args.output/f'w{w}'
        cases={a:load(args.parent/f'w{w}'/f'{a}.json.gz') for a in ACTORS}
        assert all(c['entry']==ENTRY for c in cases.values())
        request,finish=construct(root,cases,words,k)
        miss=drive(root/'unregistered',cases,words,k,DONE)
        assert not miss[-1]['strict'],miss[-1]
        for a,c in cases.items():
            cells=memory(c['blocks'])
            assert c['entry']==DONE and value(cells,value(cells,ALL_LOCK)+8)==0
            assert value(cells,value(cells,INSTANCES)+8)==0
            assert value(cells,value(cells,PUBLISHED)+0x20,4)==1
            assert value(cells,c['sp']+0x10)==0
            compressed(root/f'{a}.json.gz',c)
        reports.append(dict(writable=w,request=request,finish=finish,miss=miss))
    status='PASS_APFS_CLASS_DIRECTORY'
    save(args.output/'compact.json',dict(status=status,reports=reports,requested=40,
        capacity=48,entries=0,sorted=True,class_lock_released=True,stop=hex(DONE),
        profile='empty class directory before registration',hardware_input=False))
    print(status,len(reports),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-class-locks')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-class-directory')
    run(p.parse_args())
