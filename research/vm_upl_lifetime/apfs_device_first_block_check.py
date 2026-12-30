"""Follow the first APFS container block read from the real A7EB124 caller.

Keep both empty-cache paths. In a separate warm-cache control, place the
offline 21G101 restore image's first block in the existing writable buffer.
The original code must select the buffer and copy all 4096 bytes itself.
"""
import argparse
import copy
from pathlib import Path
import sys

from apfs_device_buffers_check import (ACTORS,APFS_BYTES,B,HEAP,IO_BYTES,KC,
    LIVE,ZONE_BASE,compressed,ctor,drive,load,memory,parent,save,select,value)
from apfs_device_caller_check import add_words
from apfs_device_return_check import ALLOC
from apfs_name_select_check import put

TABLE=B+0x7f64ff0
READ=B+0xa6fa140
REQUEST=B+0xa6f9db4
HEADER=B+0xa70ebc0
UNIT=4096


def image(k):
    return add_words(k,parent.image(k),[(0xa7eb35c,0xa7eb3a4),(0xa6fa140,0xa6fa150),
        (0xa6f9674,0xa6f9a6c),(0xa6f9b48,0xa6f9df8),(0x81d10a4,0x81d10b0)])


def allocate(root,cases,k,words,w):
    initial=drive(root/'request',cases,words,k,READ)
    zone=cases['target']['registers'][0]
    index,rem=divmod(zone-ZONE_BASE,0xc0)
    assert not rem and index==parent.DATA_BASE+15 and parent.ordinary_sizes()[index-parent.DATA_BASE]==UNIT
    assert initial[-1]['strict']==[[1,B+0x8088ee4,zone+0x40,8]],initial[-1]
    for a,c in cases.items():
        assert c['registers'][0]==zone and value(memory(c['blocks']),HEAP+0x16,2)==parent.DATA_BASE
        compressed(root/f'missing-zone-{a}.json.gz',c)
    inv=parent.Inventory(k)
    inv.next_index=index;inv.next_address=B+0x1d240000
    inv.zone(cases,None,UNIT)
    stock=inv.zones[UNIT]
    for c in cases.values():
        heap_id=value(memory(c['blocks']),HEAP+0x10,1)
        parent.dictionary.replace(c,B+0x79d69a8+index*4,4,heap_id<<8)
    alloc=drive(root/'allocate',cases,words,k,READ)
    if not w:
        assert alloc[-1]['strict']==[[1,B+0x85ed4b4,IO_BYTES,8]],alloc[-1]
        for a,c in cases.items():
            compressed(root/f'missing-counter-{a}.json.gz',c)
            ctor.add(c,IO_BYTES,8)
            c['io_accounting']='first IOMallocData in this device sample, initial count zero'
        alloc+=drive(root/'account',cases,words,k,READ)
    assert not alloc[-1]['strict'],alloc[-1]
    assert any(r.get('constant')==hex(TABLE+0x18) for r in alloc)
    for a,c in cases.items():
        x=c['registers'];cells=memory(c['blocks']);d=x[24];dst=stock['pointers'][-1]
        assert value(cells,stock['cache']+4,2)==7
        assert value(cells,IO_BYTES)==UNIT+w*32768 and value(cells,APFS_BYTES)==0x568+UNIT+w*32768
        assert value(cells,d+0x4d8)==TABLE and value(cells,TABLE+0x18)==READ
        assert x[:6]==[d,0,1,dst,0,1] and x[19]==dst and x[30]==B+0xa7eb390
        assert not any(cells[dst+i] for i in range(UNIT))
        assert not any(value(cells,d+off,4) for off in (0x7c,0xa4))
        compressed(root/f'read-{a}.json.gz',c)
    return dict(initial=initial,allocate=alloc,zone=index,destination=hex(dst))


def restore_block():
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'recovery'))
    from apfs_system_volume import check_object,OUT,uint
    volume=load(OUT/'volume.json')
    block=(OUT/'21G101-NXSB.bin').read_bytes()
    check_object(block)
    first=volume['objects'][0]
    assert volume['build']=='21G101' and first['paddr']==0 and first['kind']==1
    assert block[32:36]==b'NXSB' and uint(block,36,4)==UNIT
    assert uint(block,0)==int(first['checksum'],16) and uint(block,16)==first['xid']
    return block,dict(member=volume['member'],sector=volume['partition_sector'],
                      blocks=uint(block,40),xid=uint(block,16))


def warm(root,cases,k,words):
    block,source=restore_block()
    for c in cases.values():
        cells=memory(c['blocks']);d=c['registers'][0];cache=value(cells,d+0x68)
        assert cache and value(cells,d+0x78,4)==0x4000
        assert value(cells,d+0x70)==value(cells,d+0x80)==0
        assert not any(cells[cache+i] for i in range(UNIT))
        parent.limits.omit(c,cache,UNIT)
        c['blocks'].append(dict(address=cache,data=block.hex()))
        put(c,d+0x7c,UNIT,4)
        c['first_block_profile']='independent cache hit, first 4096 bytes of restore partition'
    hit=drive(root/'hit',cases,words,k,HEADER)
    assert not hit[-1]['strict'],hit[-1]
    for a,c in cases.items():
        x=c['registers'];cells=memory(c['blocks']);dst=x[19]
        assert x[:3]==[dst,UNIT,0] and x[30]==B+0xa7eb3a4
        assert bytes(cells[dst+i] for i in range(UNIT))==block
        assert value(cells,x[24]+0x38)==0x33000000
        compressed(root/f'hit-{a}.json.gz',c)
    return dict(hit=hit,source=source,copied=len(block))


def run(args):
    k=KC(args.kernel);words=image(k);reports=[]
    for w in (0,1):
        root=args.output/f'w{w}'
        cases={a:load(args.parent/f'w{w}'/f'{a}.json.gz') for a in ACTORS}
        assert all(c['entry']==ALLOC and c['registers'][0]==UNIT for c in cases.values())
        alloc=allocate(root,cases,k,words,w)
        alternative=copy.deepcopy(cases) if w else None
        cold=drive(root/'cold',cases,words,k,REQUEST)
        assert not cold[-1]['strict'],cold[-1]
        for a,c in cases.items():
            x=c['registers'];cells=memory(c['blocks'])
            assert x[0]==x[19] and x[1:4]==[0,UNIT,0] and x[5:7]==[16,0]
            assert x[23]==x[28]==8 and x[27]==0
            assert value(cells,x[0]+0x38)==0x33000000 and value(cells,x[0]+0x48,4)==0x22000000
            compressed(root/f'cold-{a}.json.gz',c)
        cached=warm(root,alternative,k,words) if w else None
        reports.append(dict(writable=w,allocation=alloc,cold=cold,cached=cached))
    status='PASS_APFS_DEVICE_FIRST_BLOCK'
    save(args.output/'compact.json',dict(status=status,reports=reports,hardware_input=False))
    print(status,len(reports),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-device-return')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-device-first-block')
    run(p.parse_args())
