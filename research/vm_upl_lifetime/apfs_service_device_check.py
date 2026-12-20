"""APFS adds the device-number criteria to the returned service dictionary.

Use the ordinary generic-heap class profile, with a separate missing OSNumber
zone boundary. Build gIOPropertyMatchKey using its actual initialization path
on the existing symbol pool. Stop before resolving any hardware service.
"""
import argparse
import copy
from pathlib import Path

import apfs_media_return_check as prior
from apfs_media_service_check import (ACTORS, B, KC, LIVE, compressed,
    ctor, drive, image, load, memory, parent, save, select, value)
from apfs_service_dictionary_check import END as ENTRY

META=B+0xaba1878
SUPER=B+0xaba40e8
ZONE=B+0x7a921b0
MATCH_KEY=B+0xaba4378
END=B+0x861ed24


def number_class(root,cases,words):
    helpers=copy.deepcopy(cases)
    for c in helpers.values():
        assert c['registers'][0]==META
        ctor.add(c,META,8,0xcc)
        c.update(entry=B+0x85b7b18,sp=parent.SP)
        c['registers'][19]=META
    pair=prior.stage(root,0,helpers,words,end=B+0x85b7b34)
    for a,r in pair.items():
        assert not r['strict'] and r['stop']==B+0x85b7b34
        assert value(memory(r['blocks']),META)==B+0x7a921c8
        assert len(r['accesses'])==1 and r['accesses'][0][:4]==['w',B+0x85b7b30,META,8]
        cases[a]['blocks']=r['blocks']
    return pair['target']['instructions']


def dictionary(cells,obj):
    n=value(cells,obj+0x14,4);entries=value(cells,obj+0x20)
    assert value(cells,obj)==B+0x7a912d0 and n==2 and value(cells,obj+0x18,4)==2
    result={}
    for i in range(n):
        key=value(cells,entries+i*16);address=value(cells,key+0x10)
        length=value(cells,key+0xc,4)>>14
        text=bytes(cells[address+j] for j in range(length))
        assert text.endswith(b'\0')
        label=text[:-1].decode()
        assert label not in result
        result[label]=value(cells,entries+i*16+8)
    return result


def publish(root,cases,words,k):
    helpers=copy.deepcopy(cases)
    for c in helpers.values():
        ctor.add(c,MATCH_KEY,8,0xcc)
        c.update(entry=B+0x861a320,sp=parent.SP)
    rows=drive(root,helpers,words,k,B+0x861a334)
    assert not rows[-1]['strict'],rows[-1]
    for a,c in helpers.items():
        cells=memory(c['blocks']);obj=value(cells,MATCH_KEY)
        assert value(cells,obj+0x10)==B+0x70a3501
        cases[a]['blocks']=c['blocks']
    return rows


def run(args):
    k=KC(args.kernel);words=image(k);reports=[]
    assert parent.section(k,B+0x70a3501,16)[0]==b'IOPropertyMatch\0'
    for w in (0,1):
        root=args.output/f'w{w}'
        cases={a:load(args.parent/f'w{w}'/f'{a}.json.gz') for a in ACTORS}
        outer={a:c['registers'][0] for a,c in cases.items()}
        for c in cases.values():
            assert c['entry']==ENTRY and c['registers'][24]==0x1000000
        def advance(label):
            return drive(root/label,cases,words,k,END)
        request=advance('request')
        assert request[-1]['strict']==[[1,B+0x85b7e70,META,8]],request[-1]
        for a,c in cases.items():
            assert c['registers'][20:22]==[32,1]
            compressed(root/f'missing-meta-{a}.json.gz',c)
        count=number_class(root/'metaclass',cases,words)
        zone=advance('zone')
        assert zone[-1]['strict']==[[1,B+0x85b7584,ZONE,8]],zone[-1]
        for a,c in cases.items():
            compressed(root/f'missing-zone-{a}.json.gz',c)
            # The software profile has no class-specific zone. The existing
            # generic heap allocates 24-byte OSNumbers from size class 32.
            cells=memory(c['blocks'])
            assert all(x not in cells for x in (ZONE,META+0x10,META+0x24))
            assert value(cells,SUPER+0x24,4)>0
            for p,n,v in [(ZONE,8,0),(META+0x10,8,SUPER),(META+0x24,4,0)]:
                parent.dictionary.replace(c,p,n,v)
            c['number_profile']='generic heap, no previous OSNumbers, existing OSObject superclass'
        numbers=advance('numbers')
        assert numbers[-1]['strict']==[[1,B+0xa71d9dc,MATCH_KEY,8]],numbers[-1]
        for a,c in cases.items():
            cells=memory(c['blocks']);d=c['registers'][23]
            obj=dictionary(cells,d)
            assert set(obj)=={'BSD Major','BSD Minor'},obj
            for key,expected in [('BSD Major',1),('BSD Minor',0)]:
                number=obj[key]
                assert value(cells,number)==B+0x7a920d8
                assert value(cells,number+0xc,4)==32 and value(cells,number+0x10)==expected
            assert value(cells,META+0x24,4)==2
            compressed(root/f'missing-property-{a}.json.gz',c)
        key=publish(root/'property-key',cases,words,k)
        tail=advance('attach')
        assert not tail[-1]['strict'],tail[-1]
        for a,c in cases.items():
            assert c['entry']==END and c['registers'][0]==outer[a]
            cells=memory(c['blocks']);outer_map=dictionary(cells,outer[a])
            assert set(outer_map)=={'IOProviderClass','IOPropertyMatch'}
            assert outer_map['IOPropertyMatch']==c['registers'][23]
            assert set(dictionary(cells,outer_map['IOPropertyMatch']))=={'BSD Major','BSD Minor'}
            compressed(root/f'{a}.json.gz',c)
        reports.append(dict(writable=w,request=request,metaclass_words=count,
            zone=zone,numbers=numbers,key=key,attach=tail))
    status='PASS_APFS_SERVICE_DEVICE_CRITERIA'
    save(args.output/'compact.json',dict(status=status,reports=reports,stop=hex(END),
         matching={'IOProviderClass':'IOMedia','IOPropertyMatch':{'BSD Major':1,'BSD Minor':0}},
         device_number=0x1000000,device_service_selected=False,hardware_input=False))
    print(status,len(reports),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-service-dictionary')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-service-device')
    run(p.parse_args())
