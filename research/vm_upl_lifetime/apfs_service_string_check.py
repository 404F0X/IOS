"""Materialize the IOMedia class string on the existing software symbol.

Preserve the data-heap header boundary. The alternate data-heap profile uses
the first size class from the KC and a separate magazine from the symbol zone.
"""
import argparse
from pathlib import Path

from apfs_media_service_check import (ACTORS, B, KC, LIVE, NAME, compressed,
    drive, image, load, memory, parent, save, select, value)
from apfs_service_symbol_check import RESUME

HEAP=parent.DATA_HEAP
INSERT=B+0x85c0bac


def data_heap(cases,k):
    size=parent.ordinary_sizes()[0]
    assert size==16
    inventory=parent.Inventory(k)
    inventory.next_index=parent.DATA_BASE;inventory.next_address=B+0x1d040000
    inventory.zone(cases,None,size)
    zone=inventory.zones[size]
    for c in cases.values():
        assert HEAP+0x14 not in memory(c['blocks'])
        assert parent.declare(c,k,HEAP+0x10,1)==b'\x02'
        assert value(memory(c['blocks']),B+0x79d69a8+zone['index']*4,4)==0x200
        parent.dictionary.replace(c,HEAP,8,zone['stats'])
        parent.dictionary.replace(c,HEAP+0x14,2,0)
        parent.dictionary.replace(c,HEAP+0x16,2,zone['index'])
        c['heap_profile']=f"software data heap, hash 0, first size class at zone {zone['index']}"
    return zone


def run(args):
    k=KC(args.kernel);words=image(k);reports=[]
    for w in (0,1):
        root=args.output/f'w{w}'
        cases={a:load(args.parent/f'w{w}'/f'{a}.json.gz') for a in ACTORS}
        initial={a:c['registers'][0] for a,c in cases.items()}
        for c in cases.values():
            assert c['entry']==RESUME and c['registers'][19:22]==[NAME,7,8]
        request=drive(root/'request',cases,words,k,INSERT,stack_pcs=(B+0x85c1a1c,))
        assert request[-1]['strict']==[[1,B+0x8026c78,HEAP+0x14,2]],request
        for a,c in cases.items():
            assert c['registers'][0:3]==[HEAP,8,4]
            compressed(root/f'missing-heap-{a}.json.gz',c)
        zone=data_heap(cases,k)
        tail=drive(root/'copy',cases,words,k,INSERT)
        print('string',w,tail[-1],flush=True)
        assert not tail[-1]['strict'],tail
        for a,c in cases.items():
            cells=memory(c['blocks']);x=c['registers'];obj=initial[a]
            assert c['entry']==INSERT and x[:5]==[parent.symbol.POOL,c['sp']+0x28,NAME,7,0]
            assert value(cells,x[1])==obj and value(cells,obj+0xc,4)==8<<14
            address=value(cells,obj+0x10)
            assert address==zone['pointers'][-1] and address!=NAME
            assert bytes(cells[address+i] for i in range(8))==b'IOMedia\0'
            assert value(cells,zone['cache']+4,2)==7
            compressed(root/f'{a}.json.gz',c)
        reports.append(dict(writable=w,request=request,copy=tail,allocated_bytes=16,
            requested_bytes=8,characters=7,terminator=0,magazine_remaining=7))
    status='PASS_APFS_SERVICE_STRING'
    save(args.output/'compact.json',dict(status=status,reports=reports,stop=hex(INSERT),
        data_heap='software inventory',class_string='IOMedia',
        symbol_inserted=False,service_returned=False,hardware_input=False))
    print(status,len(reports),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-service-symbol')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-service-string')
    run(p.parse_args())
