"""Drive copyMatchingService to the first unproduced live registry input.

The old object graph lacks both gNotificationLock and the IOKit lock group.
Save those stops independently. In the software profile, the target allocator
and initializer create and publish the recursive lock on their own stack.
"""
import argparse
import copy
from pathlib import Path

from apfs_media_service_check import (ACTORS, B, KC, LIVE, compressed,
    ctor, drive, image, load, memory, parent, save, select, value)
from apfs_service_device_check import END as ENTRY, dictionary
from apfs_name_select_check import put

PUBLISHED=B+0xabf7c78
GROUP_GLOBAL=B+0xaba20b8
GROUP=B+0x1d080000
VIEW=B+0x7ae54a0
LOOKUP=B+0x8610550
RESOURCES=B+0xaba3d20


def notification(root,cases,words,k):
    helpers=copy.deepcopy(cases)
    for c in helpers.values():
        assert PUBLISHED not in memory(c['blocks'])
        c.update(entry=B+0x861ac8c,sp=parent.SP)
    def advance(name):
        return drive(root/name,helpers,words,k,B+0x861ac98)
    initial=advance('allocator')
    assert initial[-1]['strict']==[[1,B+0x85edf38,GROUP_GLOBAL,8]],initial[-1]
    for a,c in helpers.items():
        compressed(root/f'missing-group-{a}.json.gz',c)
        # Static software lck_grp, group ID 1 and initially no owned mutex.
        # Only the exact fields accessed by this constructor are supplied.
        ctor.add(c,GROUP_GLOBAL,8);put(c,GROUP_GLOBAL,GROUP)
        ctor.add(c,GROUP+4,4);put(c,GROUP+4,1,4)
        ctor.add(c,GROUP+0x10,4)
        parent.declare(c,k,VIEW+0x28,8)
        c['lock_group_profile']='software static group 1 with zero initial mutex count'
    request=advance('typed-request')
    assert request[-1]['strict']==[[1,B+0x802711c,VIEW,8]],request[-1]
    for a,c in helpers.items():
        compressed(root/f'missing-lock-zone-{a}.json.gz',c)
        ctor.add(c,PUBLISHED,8,0xcc)
    size=value(memory(helpers['target']['blocks']),VIEW+0x2c,4)&0xfffff8
    assert size==40,size
    inventory=parent.Inventory(k)
    # The data heap reserves all 22 consecutive IDs starting at 720.
    inventory.next_index=750;inventory.next_address=B+0x1d084000
    inventory.zone(helpers,VIEW,(size+15)&~15)
    publish=advance('publish')
    assert not publish[-1]['strict'],publish[-1]
    for a,c in helpers.items():
        cells=memory(c['blocks']);lock=value(cells,PUBLISHED)
        assert lock==inventory.zones[VIEW]['pointers'][-1]
        assert value(cells,lock,4)==0x22000000 and value(cells,lock+4,4)==1
        assert value(cells,lock+8)==0 and value(cells,lock+0x10)==GROUP
        assert value(cells,lock+0x18)==0 and value(cells,lock+0x20,4)==0
        assert value(cells,GROUP+0x10,4)==1
        cases[a]['blocks']=c['blocks']
        cases[a]['lock_group_profile']=c['lock_group_profile']
    return dict(initial=initial,request=request,publish=publish)


def run(args):
    k=KC(args.kernel);words=image(k);reports=[]
    for w in (0,1):
        root=args.output/f'w{w}'
        cases={a:load(args.parent/f'w{w}'/f'{a}.json.gz') for a in ACTORS}
        criteria={a:c['registers'][0] for a,c in cases.items()}
        assert all(c['entry']==ENTRY for c in cases.values())
        first=drive(root/'initial',cases,words,k,LOOKUP)
        assert first[-1]['strict']==[[1,B+0x861ed40,PUBLISHED,8]],first[-1]
        for a,c in cases.items():compressed(root/f'missing-notification-{a}.json.gz',c)
        producer=notification(root,cases,words,k)
        acquire=drive(root/'acquire',cases,words,k,LOOKUP)
        assert not acquire[-1]['strict'],acquire[-1]
        for a,c in cases.items():
            assert c['registers'][:3]==[criteria[a],4,1]
            cells=memory(c['blocks']);lock=value(cells,PUBLISHED);thread=c['architecture']['tpidr_el1']
            assert value(cells,lock+8,4)==value(cells,thread+0x4a0,4)
            assert value(cells,lock+0x18)==thread and value(cells,lock+0x20,4)==1
        lookup=drive(root/'lookup',cases,words,k,B+0x861ed94)
        assert lookup[-1]['strict']==[[1,B+0x86105bc,RESOURCES,8]],lookup[-1]
        for a,c in cases.items():
            cells=memory(c['blocks'])
            assert c['registers'][22]==dictionary(cells,criteria[a])['IOProviderClass']
            assert RESOURCES not in cells
            compressed(root/f'{a}.json.gz',c)
        reports.append(dict(writable=w,initial=first,notification=producer,
            acquire=acquire,lookup=lookup,recursive_depth=1,provider_object_read=True))
    status='PASS_APFS_SERVICE_LOOKUP_PREFIX'
    save(args.output/'compact.json',dict(status=status,reports=reports,
         entry=hex(ENTRY),stop=hex(B+0x86105bc),missing=hex(RESOURCES),
         name='gIOResourcesKey',service_returned=False,hardware_input=False))
    print(status,len(reports),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-service-device')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-service-lookup')
    run(p.parse_args())
