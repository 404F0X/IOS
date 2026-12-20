"""Resume the same-side serviceMatching frames at the withCString return.

Construct the dictionary and provider symbol via actual KC blocks, including
the collision with IOMedia in the software symbol pool. The earlier APFS
dictionary profile uses the generic heap, with no dedicated dictionary zone.
"""
import argparse
import copy
from pathlib import Path

from apfs_media_service_check import (ACTORS, B, KC, LIVE, NAME, compressed,
    ctor, drive, image, load, memory, parent, save, select, value)
from apfs_service_intern_check import COUNT, END as ENTRY, LOCK, TABLE
import apfs_media_return_check as prior

DICT_META=B+0xaba1720
KEY=B+0xaba2758
LITERAL=B+0x70a965d
END=B+0xa71d8c0
ZONE=B+0xab60f40+601*0xc0


def publish_meta(root,cases,words):
    helpers=copy.deepcopy(cases)
    for c in helpers.values():
        assert c['registers'][0]==DICT_META
        assert value(memory(c['blocks']),B+0x7a91428)==0
        ctor.add(c,DICT_META,8,0xcc)
        c.update(entry=B+0x858a2e4,sp=parent.SP)
        c['registers'][19]=DICT_META
    pair=prior.stage(root,0,helpers,words,end=B+0x858a300)
    for a,r in pair.items():
        assert not r['strict'] and r['stop']==B+0x858a300
        assert value(memory(r['blocks']),DICT_META)==B+0x7a91440
        assert len(r['accesses'])==1 and r['accesses'][0][:4]==['w',B+0x858a2fc,DICT_META,8]
        cases[a]['blocks']=r['blocks']
    return pair['target']['instructions']


def publish_key(root,cases,words,k):
    helpers=copy.deepcopy(cases)
    for c in helpers.values():
        ctor.add(c,KEY,8,0xcc)
        c.update(entry=B+0x861a2e4,sp=parent.SP)
    rows=drive(root,helpers,words,k,B+0x861a2f8)
    assert not rows[-1]['strict'],rows[-1]
    for a,c in helpers.items():
        cells=memory(c['blocks']);key=value(cells,KEY);symbol=cases[a]['registers'][21]
        assert value(cells,key+0x10)==LITERAL and key!=symbol
        assert value(cells,COUNT,4)==4 and not value(cells,LOCK)
        assert value(cells,TABLE)==key+0x18 and value(cells,key+0x18)==symbol+0x18
        assert value(cells,symbol+0x18)==0
        cases[a]['blocks']=c['blocks']
    return rows


def run(args):
    k=KC(args.kernel);words=image(k);reports=[]
    assert parent.section(k,LITERAL,16)[0]==b'IOProviderClass\0'
    for w in (0,1):
        root=args.output/f'w{w}'
        cases={a:load(args.parent/f'w{w}'/f'{a}.json.gz') for a in ACTORS}
        original={a:c['registers'][0] for a,c in cases.items()}
        for a,c in cases.items():
            assert c['entry']==ENTRY and value(memory(c['blocks']),TABLE)==original[a]+0x18
        first=drive(root/'retain',cases,words,k,END)
        assert first[-1]['strict']==[[1,B+0x861f6ac,DICT_META,8]],first[-1]
        for a,c in cases.items():
            assert c['registers'][21]==original[a]
            compressed(root/f'missing-meta-{a}.json.gz',c)
        count=publish_meta(root/'metaclass',cases,words)
        request=drive(root/'make-dictionary',cases,words,k,END)
        assert request[-1]['strict']==[[1,B+0x8088ee4,ZONE+0x40,8]],request[-1]
        for a,c in cases.items():
            assert c['registers'][0]==ZONE
            compressed(root/f'missing-magazine-{a}.json.gz',c)
        # Capacity two needs two 16-byte entries. The existing software
        # default heap has classes 600 and 602 but no inventory at 601 yet.
        size=parent.ordinary_sizes()[1]
        assert size==32
        inventory=parent.Inventory(k)
        inventory.next_index=601;inventory.next_address=B+0x1d060000
        inventory.zone(cases,None,size)
        table=drive(root/'initialize',cases,words,k,END)
        assert table[-1]['strict']==[[1,B+0x861f600,KEY,8]],table[-1]
        allocated={a:c['registers'][20] for a,c in cases.items()}
        for a,c in cases.items():
            cells=memory(c['blocks']);d=allocated[a]
            assert value(cells,d)==B+0x7a912d0 and value(cells,d+0x14,4)==0
            assert value(cells,d+0x18,4)>=2
            compressed(root/f'missing-key-{a}.json.gz',c)
        key=publish_key(root/'provider-class',cases,words,k)
        tail=drive(root/'set-object',cases,words,k,END)
        assert not tail[-1]['strict'],tail[-1]
        for a,c in cases.items():
            cells=memory(c['blocks']);d=allocated[a];data=value(cells,d+0x20)
            assert c['entry']==END and c['registers'][0]==d
            assert value(cells,d+0x14,4)==1
            assert value(cells,data)==value(cells,KEY)
            assert value(cells,data+8)==original[a]
            addr=value(cells,original[a]+0x10)
            assert bytes(cells[addr+i] for i in range(8))==b'IOMedia\0' and addr!=NAME
            compressed(root/f'{a}.json.gz',c)
        reports.append(dict(writable=w,retain=first,metaclass_words=count,request=request,dictionary=table,
            key=key,publish=tail,bucket_zero_chain=['IOProviderClass','IOMedia']))
    status='PASS_APFS_SERVICE_DICTIONARY'
    save(args.output/'compact.json',dict(status=status,reports=reports,stop=hex(END),
        matching={'IOProviderClass':'IOMedia'},class_dictionary_returned=True,
        device_service_selected=False,hardware_input=False))
    print(status,len(reports),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-service-intern')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-service-dictionary')
    run(p.parse_args())
