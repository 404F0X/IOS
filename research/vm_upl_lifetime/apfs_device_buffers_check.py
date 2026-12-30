"""Continue the published APFS geometry to the first device-lock input.

The original geometry fixture began after the device allocation. Recover X25
from the skipped address producer, using an isolated APFS accounting baseline.
The data heap uses the original request, existing header and a detached cache.
"""
import argparse
import copy
from pathlib import Path

from apfs_media_service_check import (ACTORS,B,KC,LIVE,compressed,ctor,drive,
    load,memory,parent,save,select,value)
from apfs_limits_publish_check import BUFFER,READ_ONLY
from apfs_service_string_check import HEAP

IO_BYTES=B+0xaba38a8
APFS_BYTES=B+0xae14de0
GROUP=B+0xae14cf0
END=B+0xa6fa968
ZONE_BASE=B+0xab60f40


def image(k):
    words,decoded=parent.image(k)
    decoder=parent.Cs(parent.CS_ARCH_ARM64,parent.CS_MODE_ARM)
    for lo,hi in [(0xa6fa6a0,0xa6fa6b0),(0xa6fa90c,0xa6fa9c4)]:
        for pc in range(B+lo,B+hi,4):
            raw=k.word(pc)[0];i=next(decoder.disasm(raw,pc))
            words[pc]=raw;decoded[pc]=(i.mnemonic,i.op_str)
    return words,decoded


def account(root,cases,words,k):
    helpers=copy.deepcopy(cases)
    for c in helpers.values():
        assert APFS_BYTES not in memory(c['blocks'])
        c.update(entry=B+0xa6fa6a0,sp=parent.SP)
    prefix=drive(root/'counter-address',helpers,words,k,B+0xa6fa6b0)
    assert prefix[-1]['strict']==[[1,B+0xa6fa6ac,APFS_BYTES,8]],prefix[-1]
    for c in helpers.values():
        assert c['registers'][25]==APFS_BYTES and c['registers'][8]==0x568
        ctor.add(c,APFS_BYTES,8)
    init=drive(root/'device-account',helpers,words,k,B+0xa6fa6b0)
    assert not init[-1]['strict'],init[-1]
    for a,c in helpers.items():
        assert value(memory(c['blocks']),APFS_BYTES)==0x568
        cases[a]['registers'][25]=c['registers'][25]
        cases[a]['blocks']=c['blocks']
        cases[a]['device_accounting']='isolated device size, no path allocation'
    return dict(prefix=prefix,init=init)


def allocate(root,cases,words,k):
    inventory=parent.Inventory(k)
    sizes=parent.ordinary_sizes()
    first=drive(root/'request',cases,words,k,READ_ONLY)
    for a,c in cases.items():
        cells=memory(c['blocks'])
        base=value(cells,HEAP+0x16,2);zone=c['registers'][0]
        index,rem=divmod(zone-ZONE_BASE,0xc0)
        assert base==parent.DATA_BASE and not rem and index-base==19,(hex(zone),first[-1])
        assert first[-1]['strict']==[[1,B+0x8088ee4,zone+0x40,8]],first[-1]
        compressed(root/f'missing-buffer-zone-{a}.json.gz',c)
    size=sizes[index-base];assert size==16384
    inventory.next_index=index;inventory.next_address=B+0x1d140000
    inventory.zone(cases,None,size)
    for c in cases.values():
        heap_id=value(memory(c['blocks']),HEAP+0x10,1)
        parent.dictionary.replace(c,B+0x79d69a8+index*4,4,heap_id<<8)
    prefix=drive(root/'io-alloc',cases,words,k,READ_ONLY)
    assert prefix[-1]['strict']==[[1,B+0x85ed4b4,IO_BYTES,8]],prefix[-1]
    for a,c in cases.items():
        compressed(root/f'missing-io-count-{a}.json.gz',c)
        assert c['registers'][0]==inventory.zones[size]['pointers'][-1]
        ctor.add(c,IO_BYTES,8)
        c['io_accounting']='isolated buffer allocations, baseline zero'
    tail=drive(root/'buffers',cases,words,k,READ_ONLY)
    assert not tail[-1]['strict'],tail[-1]
    for a,c in cases.items():
        cells=memory(c['blocks']);device=c['registers'][19]
        buffers=[value(cells,device+o) for o in (0x68,0x90)]
        assert buffers==inventory.zones[size]['pointers'][-1:-3:-1]
        assert [value(cells,device+o,4) for o in (0x78,0xa0)]==[size,size]
        assert value(cells,IO_BYTES)==2*size and value(cells,APFS_BYTES)==0x568+2*size
        assert value(cells,inventory.zones[size]['cache']+4,2)==6
    return dict(request=first,io_alloc=prefix,tail=tail,bytes=2*size)


def run(args):
    k=KC(args.kernel);words=image(k);reports=[]
    for w in (0,1):
        root=args.output/f'w{w}'
        cases={a:load(args.parent/f'w{w}'/f'{a}.json.gz') for a in ACTORS}
        assert all(c['entry']==(BUFFER if w else READ_ONLY) for c in cases.values())
        ledger=account(root,cases,words,k)
        buffers=allocate(root,cases,words,k) if w else None
        lock=drive(root/'lock',cases,words,k,B+0xa6fa99c)
        assert lock[-1]['strict']==[[1,END,GROUP,8]],lock[-1]
        for a,c in cases.items():
            assert c['registers'][0]==c['registers'][19]+0x38
            if not w:
                cells=memory(c['blocks'])
                assert value(cells,APFS_BYTES)==0x568 and IO_BYTES not in cells
            compressed(root/f'{a}.json.gz',c)
        reports.append(dict(writable=w,accounting=ledger,buffers=buffers,lock=lock))
    status='PASS_APFS_DEVICE_BUFFERS'
    save(args.output/'compact.json',dict(status=status,reports=reports,
        stop=hex(END),missing=hex(GROUP),hardware_input=False))
    print(status,len(reports),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-limits-publish')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-device-buffers')
    run(p.parse_args())
