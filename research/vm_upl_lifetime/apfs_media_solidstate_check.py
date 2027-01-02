"""Continue both software media through the real DKIOCISSOLIDSTATE query.

The second cached OSSymbol comes from its own initializer. The existing
IOStorageFeatures entry and the registry parent edge remain live. Expose
missing runtime inputs before trying a separate finite software profile.
"""
import argparse
import copy
from pathlib import Path

import apfs_media_return_check as prior
from apfs_media_return_check import (ACTORS, B, KC, LIVE, compressed, ctor,
    load, media, memory, parent, save, select, value)
from apfs_name_select_check import put
from apfs_media_writable_check import NEXT

KEY='Device Characteristics'
LITERAL=B+0x76ff5c2
END=B+0xa6fa348
PARENT_TABLE=parent.PARENT+0x18
SYM=parent.symbol
SLOT=SYM.TABLE+8*SYM.hash_index(KEY.encode())


def attach_symbol(c,k,actor):
    obj=SYM.OBJECTS[KEY]
    produced=load(LIVE/'apfs-symbol'/'objects'/'characteristics'/'hashed'/f'{actor}.json.gz')
    cells=memory(produced['blocks'])
    assert value(cells,obj+0x10)==LITERAL and value(cells,obj+8,4)==1
    before=memory(c['blocks'])
    assert value(before,SLOT)==0 and obj not in before
    c['blocks'].append(dict(address=obj,data=bytes(cells[obj+j] for j in range(32)).hex()))
    put(c,SLOT,obj+0x18)
    # Include the complete load window around the KC literal.
    raw=parent.declare(c,k,LITERAL&~31,32)
    assert raw[LITERAL&31:].startswith(KEY.encode()+b'\0')
    c.update(property_literal=KEY,property_literal_address=LITERAL,
             symbol_producer=f'apfs-symbol/objects/characteristics/hashed/{actor}.json.gz')


def query(root,cases,words,k):
    rows=[]
    for index in range(24):
        pair=prior.stage(root,index,cases,words,end=END,stack_pcs=(B+0xa15de4c,B+0xa15decc))
        t=pair['target']
        row=dict(slice=index,words=t['instructions'],stop=hex(t['stop']),strict=t['strict'])
        rows.append(row)
        for a,r in pair.items():parent.resume(cases[a],r)
        if not t['strict']:
            assert t['stop']==END
            break
        proof=media.immutable(cases,k,t['strict'])
        if proof is None:break
        row['constant']=proof['address']
    else:raise RuntimeError('solid-state query exceeded finite scope')
    save(root/'checks.json',dict(rows=rows,new_words=sum(r['words'] for r in rows)))
    return rows


def new_table(root,cases,words):
    # Use the same live heap, on the separate dictionary-construction stack.
    # Keep the interrupted iterator frame, including its actual scratch state.
    build=copy.deepcopy(cases);counts=[]
    for index,entry in enumerate((B+0x8589d3c,B+0x8588eec)):
        for a,c in build.items():
            c.update(entry=entry,sp=parent.SP)
            c['registers'][30]=ctor.END
            if index:c['registers'][:2]=[objects[a],0]
        pair=prior.stage(root,index,build,words,end=ctor.END)
        counts.append(pair['target']['instructions'])
        for a,r in pair.items():
            assert not r['strict'] and r['stop']==ctor.END,r['strict']
            parent.resume(build[a],r)
        if not index:
            objects={a:r['frame']['x'][0] for a,r in pair.items()}
            assert objects['target']==objects['C']!=0
    for a,c in cases.items():
        assert build[a]['registers'][0]==1
        c['blocks']=build[a]['blocks'];cells=memory(c['blocks'])
        assert value(cells,objects[a])==B+0x7a912d0
        assert value(cells,objects[a]+0x14,4)==0
        assert PARENT_TABLE not in cells
        ctor.add(c,PARENT_TABLE,8);put(c,PARENT_TABLE,objects[a])
        c['parent_registry_source']='software association with newly initialized empty dictionary'
    return counts


def check_output(root,rows,tail,cases,w,s):
    assert tail[-1]['strict']==[] and tail[-1]['stop']==hex(END)
    for a,c in cases.items():
        assert c['sp']==s and c['registers'][0]==0 and c['registers'][30]==END
        cells=memory(c['blocks'])
        assert [value(cells,s+i,4) for i in (0x24,0x28,0x2c)]==[0,w,0]
        assert value(cells,SYM.OBJECTS[KEY]+8,4)==1
        assert value(cells,parent.PARENT+8,4)==0x10002
        accesses=[]
        for label,group in [(f'w{w}',rows),(f'w{w}-empty',tail)]:
            for row in group:
                path=root/label/f"slice-{row['slice']:02d}"/f'{a}.json.gz'
                accesses.extend(load(path)['accesses'])
        local=[x for x in accesses if x[2]<s+0x30 and x[2]+x[3]>s+0x24]
        assert local==[['w',B+0xa15de4c,s+0x24,4,'00000000']]
        assert sum(op=='r' and addr==SLOT for op,_,addr,*_ in accesses)==2
        assert any(op=='r' and pc==B+0x85f7970 and addr==PARENT_TABLE
                   for op,pc,addr,*_ in accesses)


def run(args):
    k=KC(args.kernel);words=prior.image(k)
    reports=[]
    for w in (0,1):
        cases={a:load(args.parent/f'w{w}-{a}.json.gz') for a in ACTORS}
        s=cases['target']['sp']
        for a,c in cases.items():
            assert c['entry']==NEXT and c['registers'][1:3]==[0x4004644f,s+0x24]
            assert value(memory(c['blocks']),s+0x28,4)==w
            attach_symbol(c,k,a)
        rows=query(args.output/f'w{w}',cases,words,k)
        assert rows[-1]['strict']==[[1,B+0x85f7970,PARENT_TABLE,8]],rows[-1]
        for a,c in cases.items():
            assert value(memory(c['blocks']),s+0x28,4)==w
            compressed(args.output/f'w{w}-{a}.json.gz',c)
        counts=new_table(args.output/f'w{w}-dictionary',cases,words)
        tail=query(args.output/f'w{w}-empty',cases,words,k)
        check_output(args.output,rows,tail,cases,w,s)
        for a,c in cases.items():
            compressed(args.output/f'w{w}-empty-{a}.json.gz',c)
        reports.append(dict(writable=w,query=rows,table_words=counts,continuation=tail,
            errno=0,solid_state_output=0,feature_word=0,symbol_reference_count=1))
    status='PASS_APFS_MEDIA_SOLIDSTATE'
    save(args.output/'compact.json',dict(status=status,reports=reports,
        missing_registry_table=hex(PARENT_TABLE),key=KEY,source='software empty parent registry',
        command='DKIOCISSOLIDSTATE',next_pc=hex(END),hardware_input=False))
    print(status,[r['writable'] for r in reports],flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-media-writable')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-media-solidstate')
    run(p.parse_args())
