"""Follow the EARLY_BOOT software branch into OSSymbol allocation.

Use the actual zone allocator with a detached 32-byte magazine and the
previous CPU/heap state. Keep the first missing class counter separate from
the two-live-symbol profile. The return at 85C1A18 is a new OSSymbol object,
before the string has been allocated or interned.
"""
import argparse
from pathlib import Path

from apfs_media_service_check import (ACTORS, B, EARLY_BOOT, KC, LIVE, META,
    PHASE, SYMBOL_ZONE, compressed, drive, image, load, memory, parent, save,
    select, value)

ENTRY,COUNT,RESUME=B+0x85bfea0,META+0x24,B+0x85c1a18
VTABLE=B+0x7a92ad0


def stock(cases,k):
    # The metaclass constructor passes sizeof(OSSymbol) in W3.
    raw=k.word(B+0x85c03bc)[0]
    assert int.from_bytes(raw,'little')==0x52800403
    size=(int.from_bytes(raw,'little')>>5)&0xffff
    inventory=parent.Inventory(k)
    inventory.next_index=711;inventory.next_address=B+0x1d020000
    inventory.zone(cases,None,size)
    stock=inventory.zones[size]
    for c in cases.values():
        cells=memory(c['blocks'])
        assert c['entry']==ENTRY and value(cells,PHASE,4)==EARLY_BOOT
        assert SYMBOL_ZONE not in cells and COUNT not in cells
        parent.dictionary.replace(c,SYMBOL_ZONE,8,stock['zone'])
        c['symbol_allocator']='software zone with eight clean 32-byte elements'
    return stock


def run(args):
    k=KC(args.kernel);words=image(k);reports=[]
    for w in (0,1):
        root=args.output/f'w{w}'
        cases={a:load(args.parent/f'w{w}'/f'early-{a}.json.gz') for a in ACTORS}
        stock_info=stock(cases,k)
        allocated=drive(root/'allocate',cases,words,k,RESUME)
        print('allocate',w,allocated[-1],flush=True)
        assert allocated[-1]['strict']==[[1,B+0x85bfee0,COUNT,4]]
        for a,c in cases.items():
            compressed(root/f'missing-count-{a}.json.gz',c)
            cells=memory(c['blocks']);obj=c['registers'][0]
            assert obj==stock_info['pointers'][-1]
            assert value(cells,stock_info['cache']+4,2)==7
            assert value(cells,obj)==VTABLE and value(cells,obj+8,4)==1
            live=list(parent.symbol.OBJECTS.values())
            assert len(live)==2 and all(value(cells,p)==VTABLE and value(cells,p+8,4)>0 for p in live)
            parent.dictionary.replace(c,COUNT,4,len(live))
            c['class_count_source']='two previously constructed cached symbols in the software profile'
        tail=drive(root/'return',cases,words,k,RESUME)
        assert not tail[-1]['strict'],tail
        for a,c in cases.items():
            cells=memory(c['blocks']);obj=c['registers'][0]
            assert c['entry']==RESUME and obj==stock_info['pointers'][-1]
            assert value(cells,COUNT,4)==3 and value(cells,obj+0xc,20)==0
            assert value(cells,stock_info['cache']+4,2)==7
            compressed(root/f'{a}.json.gz',c)
        reports.append(dict(writable=w,allocation=allocated,constructor_return=tail,
            magazine_remaining=7,instances=3,object_bytes=32,reference_count=1))
    status='PASS_APFS_SERVICE_SYMBOL_ALLOCATION'
    save(args.output/'compact.json',dict(status=status,reports=reports,
         allocator='software single-CPU zone',entry=hex(ENTRY),stop=hex(RESUME),
         string_initialized=False,service_returned=False,hardware_input=False))
    print(status,len(reports),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-media-service')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-service-symbol')
    run(p.parse_args())
