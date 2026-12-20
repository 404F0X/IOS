"""Select ordinary class matching with the existing IOMedia symbol.

Construct the distinct IOResources key and use the OSSymbol superclass
store from an isolated constructor. Preserve the live instance counters,
derived vptr and held notification lock throughout the consumer path.
"""
import argparse
import copy
from pathlib import Path

from apfs_media_service_check import (ACTORS, B, KC, LIVE, META, compressed,
    ctor, drive, image, load, memory, parent, save, select, value)
from apfs_service_lookup_check import PUBLISHED, RESOURCES
from apfs_service_device_check import dictionary
import apfs_media_return_check as prior

ENTRY=B+0x86105bc
STRING_META=B+0xaba1990
ALL_LOCK=B+0xaba1668
APPLY=B+0x857f5e8


def resource_key(root,cases,words,k):
    helpers=copy.deepcopy(cases)
    for c in helpers.values():
        ctor.add(c,RESOURCES,8,0xcc)
        c.update(entry=B+0x861a524,sp=parent.SP)
    rows=drive(root,helpers,words,k,B+0x861a538)
    assert not rows[-1]['strict'],rows[-1]
    for a,c in helpers.items():
        cells=memory(c['blocks']);obj=value(cells,RESOURCES)
        assert value(cells,obj+0x10)==B+0x70a33cf
        assert obj!=cases[a]['registers'][22]
        cases[a]['blocks']=c['blocks']
    return rows


def lineage(root,cases,words):
    # This is a historical constructor slice. The live class must not be
    # reinitialized. Only its missing superclass word may cross the boundary.
    helpers=copy.deepcopy(cases)
    for c in helpers.values():
        parent.limits.omit(c,META,0x28)
        ctor.add(c,META,0x28,0xcc)
        c.update(entry=B+0x85c03a4,sp=parent.SP)
    pair=prior.stage(root,0,helpers,words,end=B+0x857d8bc)
    for a,r in pair.items():
        assert not r['strict'] and r['stop']==B+0x857d8bc
        writes=[x for x in r['accesses'] if x[:4]==['w',B+0x857d8b8,META+0x10,8]]
        assert len(writes)==1 and int.from_bytes(bytes.fromhex(writes[0][4]),'little')==STRING_META
        assert META+0x10 not in memory(cases[a]['blocks'])
        cases[a]['blocks'].append(dict(address=META+0x10,data=writes[0][4]))
    return pair['target']['instructions']


def run(args):
    k=KC(args.kernel);words=image(k);reports=[]
    assert parent.section(k,B+0x70a33cf,12)[0]==b'IOResources\0'
    for w in (0,1):
        root=args.output/f'w{w}'
        cases={a:load(args.parent/f'w{w}'/f'{a}.json.gz') for a in ACTORS}
        assert all(c['entry']==ENTRY for c in cases.values())
        symbols={a:c['registers'][22] for a,c in cases.items()}
        criteria={a:c['registers'][20] for a,c in cases.items()}
        key=resource_key(root/'resources',cases,words,k)
        select_class=drive(root/'select',cases,words,k,APPLY)
        assert select_class[-1]['strict']==[[1,B+0x861069c,META+0x10,8]],select_class[-1]
        for a,c in cases.items():compressed(root/f'missing-super-{a}.json.gz',c)
        producer=lineage(root/'constructor',cases,words)
        apply=drive(root/'apply',cases,words,k,APPLY)
        assert not apply[-1]['strict'],apply[-1]
        for a,c in cases.items():
            cells=memory(c['blocks']);x=c['registers'];ctx=x[2]
            assert x[:3]==[symbols[a],B+0x8611490,c['sp']+8]
            assert value(cells,ctx)==criteria[a]
            assert dictionary(cells,criteria[a])['IOProviderClass']==symbols[a]
            assert value(cells,ctx+0x10,4)==0x11 and value(cells,ctx+0x14,4)==4
            assert value(cells,value(cells,PUBLISHED)+0x20,4)==1
        first=drive(root/'instances',cases,words,k,B+0x8610700)
        assert first[-1]['strict']==[[1,B+0x857f614,ALL_LOCK,8]],first[-1]
        for a,c in cases.items():compressed(root/f'{a}.json.gz',c)
        reports.append(dict(writable=w,key=key,select=select_class,lineage_words=producer,
                            class_dispatch=apply,instances=first))
    status='PASS_APFS_SERVICE_CLASS_DISPATCH'
    save(args.output/'compact.json',dict(status=status,reports=reports,class_name='IOMedia',
         stop=hex(B+0x857f614),missing=hex(ALL_LOCK),name='sAllClassesLock',
         instances_enumerated=False,hardware_input=False))
    print(status,len(reports),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-service-lookup')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-service-instances')
    run(p.parse_args())
