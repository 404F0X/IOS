"""Follow the EARLY_BOOT software branch into OSSymbol allocation.

Use the actual zone allocator with a detached 32-byte magazine and the
previous CPU/heap state. Keep the first missing class counter separate from
the two-live-symbol profile. The return at 85C1A18 is a new OSSymbol object,
before the string has been allocated or interned.
"""
import argparse
import copy
from pathlib import Path

from apfs_media_service_check import (ACTORS, B, EARLY_BOOT, KC, LIVE, META,
    PHASE, SYMBOL_ZONE, compressed, drive, image, load, memory, parent, save,
    select, value)

ENTRY,COUNT,RESUME=B+0x85bfea0,META+0x24,B+0x85c1a18
VTABLE=B+0x7a92ad0
NCPUS=B+0x79d3b78
SMR_DOMAIN=B+0xab3e180
SMR_FREE=B+0x85c0794


def enable_smr(root,cases,k,words,stock):
    # Run the zone configuration without reinitializing the live symbol pool.
    helpers=copy.deepcopy(cases)
    decoder=parent.Cs(parent.CS_ARCH_ARM64,parent.CS_MODE_ARM)
    for pc in range(B+0x80903bc,B+0x809048c,4):
        raw=k.word(pc)[0];i=next(decoder.disasm(raw,pc))
        words[0][pc]=raw;words[1][pc]=(i.mnemonic,i.op_str)
    for c in helpers.values():
        c.update(entry=B+0x85c03e0,sp=parent.SP)
    before=drive(root/'smr-input',helpers,words,k,B+0x85c0408)
    assert before[-1]['strict']==[[1,B+0x8090420,NCPUS,4]],before[-1]
    for a,c in helpers.items():
        compressed(root/f'missing-cpu-count-{a}.json.gz',c)
        parent.dictionary.replace(c,NCPUS,4,1)
    after=drive(root/'smr-enable',helpers,words,k,B+0x85c0408)
    assert not after[-1]['strict'],after[-1]
    for a,c in helpers.items():
        cells=memory(c['blocks']);zone=stock['zone'];cache=stock['cache']
        assert value(cells,cache+0x30)==SMR_DOMAIN and value(cells,cache+0x38)==SMR_FREE
        assert value(cells,zone+0x3c,4)&0x80
        thread=c['architecture']['tpidr_el1']
        assert value(cells,thread+0x1a8,4)==value(memory(cases[a]['blocks']),thread+0x1a8,4)
        cases[a]['blocks']=c['blocks']
        cases[a]['symbol_smr']='zone_enable_smr on the existing single-CPU profile'
    return dict(request=before,enable=after)


def stock(cases,k):
    # The metaclass constructor passes sizeof(OSSymbol) in W3.
    raw=k.word(B+0x85c03bc)[0]
    assert int.from_bytes(raw,'little')==0x52800403
    size=(int.from_bytes(raw,'little')>>5)&0xffff
    inventory=parent.Inventory(k)
    inventory.next_index=parent.SYMBOL_ID;inventory.next_address=B+0x1d020000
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
        smr=enable_smr(root,cases,k,words,stock_info)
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
        reports.append(dict(writable=w,smr=smr,allocation=allocated,constructor_return=tail,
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
