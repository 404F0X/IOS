"""Resume the newly built empty directory case through the APFS callback.

Both the service result and the output words must come from the ordinary
lookup, release and return instructions. The boot-time dictionary here has
no registrations. The live device registry remains a separate input.
"""
import argparse
import copy
from pathlib import Path

from apfs_media_service_check import (ACTORS, B, KC, LIVE, OUTPUT_PCS, RETURN,
    compressed, ctor, drive, load, memory, parent, save, select, value)
from apfs_class_directory_check import DONE as ENTRY, image
from apfs_service_lookup_check import PUBLISHED
from apfs_service_intern_check import COUNT, LOCK
from apfs_service_device_check import dictionary

COMPAT=B+0xaba2448
LITERAL=B+0x70a36c9
SERVICE_RETURN=B+0xa71da3c
RELEASE_RETURN=B+0xa6fa400
FREE_VIEW=B+0x7aef500


def compatibility_key(root,cases,words,k):
    helpers=copy.deepcopy(cases)
    literal=b'IOCompatibilityMatch\0'
    assert parent.section(k,LITERAL,len(literal))[0]==literal
    for c in helpers.values():
        ctor.add(c,COMPAT,8,0xcc)
        c.update(entry=B+0x861a5b0,sp=parent.SP)
    rows=drive(root,helpers,words,k,B+0x861a5c4)
    assert not rows[-1]['strict'],rows[-1]
    for a,c in helpers.items():
        cells=memory(c['blocks']);obj=value(cells,COMPAT)
        assert value(cells,obj+0x10)==LITERAL and not value(cells,LOCK)
        assert value(cells,COUNT,4)==value(memory(cases[a]['blocks']),COUNT,4)+1
        cases[a]['blocks']=c['blocks']
    return rows


def returned_objects(before,after):
    old=memory(before['blocks']);new=memory(after['blocks'])
    outer=before['registers'][19];inner=dictionary(old,outer)['IOPropertyMatch']
    numbers=dictionary(old,inner)
    expected={32:[numbers['BSD Major'],numbers['BSD Minor'],
                  value(old,inner+0x20),value(old,outer+0x20)],48:[inner,outer]}
    assert len(set(expected[32]+expected[48]))==6
    for size,objects in expected.items():
        slot=parent.ordinary_sizes().index(size)+value(old,parent.HEAP+0x16,2)
        zone=B+0xab60f40+slot*0xc0
        cache=value(old,zone+0x40);freed=value(old,cache+0x10)
        first=value(old,cache+6,2);last=value(new,cache+6,2)
        assert last-first==len(objects)
        assert [value(new,freed+8*j) for j in range(first,last)]==objects


def run(args):
    k=KC(args.kernel);words=image(k);reports=[]
    for w in (0,1):
        root=args.output/f'w{w}'
        cases={a:load(args.parent/f'w{w}'/f'{a}.json.gz') for a in ACTORS}
        assert all(c['entry']==ENTRY for c in cases.values())
        initial=drive(root/'initial',cases,words,k,SERVICE_RETURN)
        assert initial[-1]['strict']==[[1,B+0x8610740,COMPAT,8]],initial[-1]
        for a,c in cases.items():compressed(root/f'missing-compat-{a}.json.gz',c)
        key=compatibility_key(root/'key',cases,words,k)
        lookup=drive(root/'lookup',cases,words,k,SERVICE_RETURN)
        assert not lookup[-1]['strict'],lookup[-1]
        for a,c in cases.items():
            cells=memory(c['blocks']);lock=value(cells,PUBLISHED)
            assert not c['registers'][0] and not value(cells,lock+8)
            assert not value(cells,lock+0x18) and not value(cells,lock+0x20,4)
            compressed(root/f'no-service-{a}.json.gz',c)
        prefix=drive(root/'cleanup',cases,words,k,RELEASE_RETURN)
        assert prefix[-1]['strict']==[[1,B+0x8027364,FREE_VIEW+0x48,4]],prefix[-1]
        for a,c in cases.items():
            assert c['registers'][11]==FREE_VIEW and c['registers'][0]==FREE_VIEW+1
            compressed(root/f'missing-free-view-{a}.json.gz',c)
            # The free site at 858981C has its own array descriptor, adjacent
            # to the allocation descriptor. Retain the no-private-stats profile.
            flags=int.from_bytes(parent.declare(c,k,FREE_VIEW+0x48,4),'little')
            assert not flags&0x8008
            assert FREE_VIEW+8 not in memory(c['blocks'])
            ctor.add(c,FREE_VIEW+8,8)
            c['dictionary_free_profile']='generic heap statistics'
        cleanup=drive(root/'free',cases,words,k,RELEASE_RETURN)
        assert not cleanup[-1]['strict'],cleanup[-1]
        for a,c in cases.items():
            assert c['registers'][0]==0
            returned_objects(load(root/f'no-service-{a}.json.gz'),c)
            compressed(root/f'released-{a}.json.gz',c)
        ret=drive(root/'return',cases,words,k,RETURN,stack_pcs=OUTPUT_PCS)
        assert not ret[-1]['strict'],ret[-1]
        for a,c in cases.items():
            assert c['entry']==RETURN and c['registers'][0]==0
            cells=memory(c['blocks']);sp=c['sp']
            assert [value(cells,sp+p,4) for p in (0x6c,0x68,0x64,0x5c)]==[0,w,0,0]
            compressed(root/f'{a}.json.gz',c)
        reports.append(dict(writable=w,initial=initial,key=key,lookup=lookup,
            release_prefix=prefix,cleanup=cleanup,callback=ret,outputs=[0,w,0,0]))
    status='PASS_APFS_SERVICE_MISS'
    save(args.output/'compact.json',dict(status=status,reports=reports,
        profile='empty class directory',service_result=0,notification_released=True,
        freed=dict(dictionaries=2,entry_arrays=2,numbers=2),
        stop=hex(RETURN),hardware_input=False))
    print(status,len(reports),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-class-directory')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-service-miss')
    run(p.parse_args())
