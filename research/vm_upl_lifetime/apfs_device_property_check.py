"""Run the next ordinary storage-property callback from the device lock frames.

Follow VNOP_IOCTL, specfs, the original driver dispatch and registry lookup.
The software registry contains no controller characteristic. The result is
the reported property for this input, not a property of a physical device.
"""
import argparse
from pathlib import Path

from apfs_media_return_check import (ACTORS,B,KC,LIVE,compressed,dispatch,
    load,memory,parent,save,select,value)
from apfs_media_service_check import drive
from apfs_device_buffers_check import image as device_image
from apfs_service_string_check import HEAP
from apfs_service_symbol_check import SMR_DOMAIN,SMR_FREE,SYMBOL_ZONE
from apfs_name_select_check import ctor,put

ENTRY=B+0xa6f866c
SLOT=B+0xa15f260
CMD=0x40046456
PROPERTY=B+0xa15deec
BACK=B+0xa6fa9b4
END=B+0xa6fa9c4
DRIVER_PCS=tuple(B+p for p in (0xa15df34,0xa15e0c8,0xa6f8684,0xa6f8704,0xa6f8708,0xa6fa9b4))
DISABLED=B+0xab2e278
ZONE_BASE=B+0xab60f40
PAGE=B+0x1d180000
BITMAP_BASE=B+0x1d190000
BITMAP=BITMAP_BASE+0x1000
BITMAP_GLOBAL=B+0x79d3ae0


def data_zone(root,cases,k):
    sizes=parent.ordinary_sizes()
    for a,c in cases.items():
        cells=memory(c['blocks']);zone=c['registers'][0]
        index,rem=divmod(zone-ZONE_BASE,0xc0)
        base=value(cells,HEAP+0x16,2)
        assert not rem and index==base+1 and base==parent.DATA_BASE
        assert sizes[index-base-1]<len(b'Controller Characteristics\0')<=sizes[index-base]
        compressed(root/f'missing-data-zone-{a}.json.gz',c)
    inventory=parent.Inventory(k)
    inventory.next_index=index;inventory.next_address=B+0x1d1c0000
    inventory.zone(cases,None,sizes[index-base])
    for c in cases.values():
        heap_id=value(memory(c['blocks']),HEAP+0x10,1)
        parent.dictionary.replace(c,B+0x79d69a8+index*4,4,heap_id<<8)


def refill_page(c):
    """Model one partial page, leaving the live allocation and free lists intact."""
    cells=memory(c['blocks']);zone=value(cells,SYMBOL_ZONE)
    cache=value(cells,zone+0x40);index=(zone-ZONE_BASE)//0xc0
    assert value(cells,cache+0x30)==SMR_DOMAIN and value(cells,cache+0x38)==SMR_FREE
    assert value(cells,cache+4,2)==0 and value(cells,cache+6,2)==4
    assert value(cells,zone+0x34,2)==32 and value(cells,B+0x79d67b8,2)==8
    assert value(cells,B+0x79d3ab0)<=PAGE<PAGE+0x4000<=value(cells,B+0x79d3ab8)
    pva=(PAGE>>14)&0xffffffff
    meta=value(cells,B+0x79d3b18)+pva*16
    for addr,n in ((DISABLED,1),(BITMAP_GLOBAL,8),(BITMAP,64),(PAGE,0x4000),(meta,16)):
        assert all(addr+i not in cells for i in range(n))
        ctor.add(c,addr,n)
    # z_pageq_partial uses a packed link back to the zone's list head.
    put(c,zone+0x9c,pva,4)
    put(c,zone+0xa8,511,4);put(c,zone+0xac,512,4)
    put(c,meta,0x1000|index,2);put(c,meta+2,32,2)
    put(c,meta+4,(3<<28)|((BITMAP-BITMAP_BASE)//8),4)
    put(c,meta+12,(zone+0x9c-(B+0xab28000))//4+1,4)
    put(c,BITMAP_GLOBAL,BITMAP_BASE)
    for j in range(8):put(c,BITMAP+j*8,(1<<64)-1-(j==0))
    c['symbol_refill']='software partial 16 KiB page, slot 0 occupied, caching enabled'
    return zone,cache,meta


def import_symbols(root,cases,words,k):
    nodes={a:refill_page(c) for a,c in cases.items()}
    rows=drive(root/'import',cases,words,k,B+0x80894ac)
    assert not rows[-1]['strict'],rows[-1]
    for a,c in cases.items():
        cells=memory(c['blocks']);zone,cache,meta=nodes[a]
        assert value(cells,zone+0xa8,4)==503 and value(cells,meta+2,2)==9*32
        assert value(cells,BITMAP)==(1<<64)-(1<<9)
        assert value(cells,cache+4,2)==8 and value(cells,cache+6,2)==4
        slots=value(cells,cache+8);freed=value(cells,cache+0x10)
        assert [value(cells,slots+8*i) for i in range(8)]==[PAGE+32*i for i in range(1,9)]
        old=memory(load(root/f'missing-refill-{a}.json.gz')['blocks'])
        assert all(value(cells,freed+j)==value(old,freed+j) for j in range(0,32,8))
        compressed(root/f'imported-{a}.json.gz',c)
    return rows


def image(k):
    words,decoded=device_image(k)
    decoder=parent.Cs(parent.CS_ARCH_ARM64,parent.CS_MODE_ARM)
    for lo,hi in dispatch.SPANS+dispatch.context.SPANS+[(0xa6f866c,0xa6f8790)]:
        for pc in range(B+lo,B+hi,4):
            raw=k.word(pc)[0];i=next(decoder.disasm(raw,pc))
            words[pc]=raw;decoded[pc]=(i.mnemonic,i.op_str)
    return words,decoded


def run(args):
    k=KC(args.kernel);words=image(k);reports=[]
    literal=b'Controller Characteristics\0'
    assert parent.section(k,B+0x76ffb1e,len(literal))[0]==literal
    for w in (0,1):
        root=args.output/f'w{w}'
        cases={a:load(args.parent/f'w{w}'/f'{a}.json.gz') for a in ACTORS}
        assert all(c['entry']==ENTRY for c in cases.values())
        sp=cases['target']['sp'];d=cases['target']['registers'][19]
        start=drive(root/'context',cases,words,k,dispatch.ENTRY,stack_pcs=DRIVER_PCS)
        assert not start[-1]['strict'],start[-1]
        for a,c in cases.items():
            cells=memory(c['blocks']);x=c['registers']
            assert x[:5]==[value(cells,d),CMD,sp-0x34,0,dispatch.context.CONTEXT]
            assert x[30]==B+0xa6f86bc and x[21]==sp+0x60
            compressed(root/f'vnop-{a}.json.gz',c)
        route=drive(root/'route',cases,words,k,PROPERTY)
        assert route[-1]['strict']==[[1,B+0xa15d388,SLOT,4]],route[-1]
        for a,c in cases.items():
            assert c['registers'][16]==14
            raw=parent.declare(c,k,SLOT,4)
            assert int.from_bytes(raw,'little',signed=True)+B+0xa15d38c==B+0xa15ded0
        plane=drive(root/'plane',cases,words,k,PROPERTY)
        assert not plane[-1]['strict'],plane[-1]
        for a,c in cases.items():
            cells=memory(c['blocks'])
            assert c['registers'][2]==value(cells,B+0xaba4290)
            assert c['registers'][19]==sp-0x34
        name=drive(root/'registry',cases,words,k,BACK,stack_pcs=DRIVER_PCS)
        assert name[-1]['strict']==[[1,B+0x8088ee4,ZONE_BASE+(parent.DATA_BASE+1)*0xc0+0x40,8]],name[-1]
        data_zone(root,cases,k)
        empty=drive(root/'empty',cases,words,k,BACK,stack_pcs=DRIVER_PCS)
        assert empty[-1]['strict']==[[1,B+0x8089ec8,DISABLED,1]],empty[-1]
        for a,c in cases.items():compressed(root/f'missing-refill-{a}.json.gz',c)
        imported=import_symbols(root,cases,words,k)
        query=drive(root/'refill',cases,words,k,BACK,stack_pcs=DRIVER_PCS)
        assert not query[-1]['strict'],query[-1]
        for a,c in cases.items():
            assert not c['registers'][0] and c['sp']==sp and c['registers'][19]==d
            cells=memory(c['blocks'])
            assert value(cells,sp+0x60,4)==0 and value(cells,dispatch.context.CACHE+6,2)==1
            stores=[]
            for row in query:
                path=root/'refill'/f"slice-{row['slice']:02d}"/f'{a}.json.gz'
                stores.extend(x for x in load(path)['accesses'] if x[0]=='w' and x[1] in (B+0xa15df34,B+0xa6f8708))
            assert stores==[['w',B+0xa15df34,sp-0x34,4,'00000000'],['w',B+0xa6f8708,sp+0x60,4,'00000000']]
            compressed(root/f'callback-{a}.json.gz',c)
        publish=drive(root/'publish',cases,words,k,END,stack_pcs=DRIVER_PCS)
        assert not publish[-1]['strict'],publish[-1]
        for a,c in cases.items():
            assert value(memory(c['blocks']),d+0x508,4)==0
            compressed(root/f'{a}.json.gz',c)
        reports.append(dict(writable=w,context=start,route=route,plane=plane,
            registry=name,empty=empty,imported=imported,refill=query,publish=publish))
    status='PASS_APFS_DEVICE_PROPERTY'
    save(args.output/'compact.json',dict(status=status,reports=reports,
        entry=hex(ENTRY),stop=hex(END),ioctl=hex(CMD),device_field=0x508,
        controller_property_present=False,hardware_input=False))
    print(status,len(reports),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-device-locks')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-device-property')
    run(p.parse_args())
