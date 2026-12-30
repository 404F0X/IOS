"""Hypothesis: native OSBoolean::initialize creates both software singleton
objects through real typed allocation, publishes their pointers and assigns
value bytes. Their same-side publications let the saved empty-dictionary
IOMedia consumer complete its comparisons and return normally. The software
ABI is post-metaclass-constructor state (Boolean count0, real OSObject super,
existing live-super count1), fresh NULL singleton slots, and one detached
single-CPU typed zone with a finite clean magazine. No physical media value,
singleton pointer, virtual return, or allocation return is provided.
"""
import argparse
import copy
import ctypes as C
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from types import SimpleNamespace

import apfs_media_features_check as media
from apfs_media_features_check import parent,trans,ACTORS,B,KC,LIVE,HERE,ctor,load,memory,save,value,limits,declare,section,compressed,select
from apfs_name_select_check import put

INITIALIZE,ENTRY,END=(B+x for x in (0x8583c80,0xa15dbec,0xa6fa1b8))
TRUE,FALSE,META,SUPER,VIEW=(B+x for x in (0xabf75c8,0xabf75d0,0xaba16a8,0xaba40e8,0x7ae48e0))
STACK,SP=0x9f00000,0x9f01000


def reference(lib,c):
    return parent.reference(SimpleNamespace(apfs_parent_reference=lib.apfs_boolean_reference),c)


def stage(root,index,cases,words,end):
    folder=root/f'slice-{index:02d}';folder.mkdir(parents=True,exist_ok=True)
    for c in cases.values():c.update(name=f'boolean-{root.name}-{index:02d}',return_sentinel=end)
    same=(folder/'target.json.gz').exists() and all(load(folder/f'{a}-input.json.gz')==c for a,c in cases.items())
    if same and (folder/'checks.json').exists():return {a:load(folder/f'{a}.json.gz') for a in ACTORS}
    for a,c in cases.items():compressed(folder/f'{a}-input.json.gz',c)
    if same:target=load(folder/'target.json.gz')
    else:target=parent.actual(cases['target'],*words);compressed(folder/'target.json.gz',target)
    translation=folder/'apfs_boolean_translation.inc';translation.write_text(trans.source(*words,target['trace']))
    save(folder/'source.json',[[pc,words[0][pc].hex(),*words[1][pc]] for pc in sorted(set(target['trace']))])
    with TemporaryDirectory() as tmp:
        so=Path(tmp)/'boolean.so'
        subprocess.run(['gcc','-std=c11','-Wall','-Wextra','-Werror','-Wno-unused-function','-O2','-fPIC','-shared',
                        '-DAPFS_BOOLEAN_TRANSLATION="'+str(translation.resolve())+'"',
                        str(HERE/'apfs_boolean.c'),'-o',str(so)],check=True)
        result=reference(C.CDLL(str(so)),cases['C']);compressed(folder/'C.json.gz',result)
    _,beats=select.compare_memory(target,result,(ctor.STACK,SP+0x100),stack_pcs=tuple(B+x for x in
        (0xa15db8c,0xa15dbf8,0xa15dc00,0xa15dc50,0xa15dc58,0xa15dca8,0xa15dcb0,0xa15dd04,0xa15e0c8)))
    assert parent.frames(cases,target,result)
    save(folder/'checks.json',dict(status='PASS',words=target['instructions'],stop=hex(target['stop']),
                                  strict=target['strict'],visible_accesses=beats,active_registers_and_SP=True))
    print(root.name,index,target['instructions'],hex(target['stop']-B),target['strict'],flush=True)
    return {'target':target,'C':result}


def drive(root,cases,words,k,end):
    rows=[]
    for i in range(32):
        pair=stage(root,i,cases,words,end);target=pair['target']
        row=dict(slice=i,words=target['instructions'],stop=hex(target['stop']),strict=target['strict']);rows.append(row)
        for a,result in pair.items():parent.resume(cases[a],result)
        if not target['strict']:
            assert target['stop']==end;return pair,rows,None
        admitted=media.immutable(cases,k,target['strict'])
        if admitted is None:return pair,rows,target['strict'][0]
        row['admitted']=admitted
    raise RuntimeError('finite normal singleton scope exhausted')


def stock(cases,k):
    inventory=parent.Inventory(k);inventory.next_index=parent.BOOLEAN_ID;inventory.next_address=B+0x1d000000
    for c in cases.values():
        ctor.add(c,STACK,0x2000,0xcc)
        # Known post-OSMetaClass-constructor fields, from actual constructor
        # arguments at8583EF8..3F0C and the public zero instance-count writer.
        assert all(TRUE+j not in memory(c['blocks']) for j in range(16))
        parent.dictionary.replace(c,TRUE,16,0)
        for a,n,v in [(META+0x10,8,SUPER),(META+0x20,4,16),(META+0x24,4,0),(SUPER+0x24,4,1)]:
            assert all(a+j not in memory(c['blocks']) for j in range(n)),hex(a)
            parent.dictionary.replace(c,a,n,v)
        declare(c,k,VIEW+0x2c,4)
        assert value(memory(c['blocks']),VIEW+0x2c,4)&0xfffff0==16
        c.update(boolean_software_ABI='post-class-constructor Boolean count0/super OSObject; existing super live-count1; NULL outputs',
                 boolean_allocator_ABI='detached single-CPU typed zone and finite clean magazine; actual allocator executes')
    inventory.zone(cases,VIEW,16)
    return inventory


def checkpoint(root,actor='C'):
    root=Path(root);assert actor in ACTORS
    index=load(root/'checks.json')['consumer'][-1]['slice'];folder=root/'consumer'/f'slice-{index:02d}'
    c=load(folder/f'{actor}-input.json.gz');parent.resume(c,load(folder/f'{actor}.json.gz'))
    return c


def publication(root,actor='C'):
    root=Path(root);assert actor in ACTORS
    index=load(root/'checks.json')['producer'][-1]['slice'];folder=root/'producer'/f'slice-{index:02d}'
    cells=memory(load(folder/f'{actor}.json.gz')['blocks'])
    pointers=[value(cells,slot) for slot in (TRUE,FALSE)]
    return dict(true=pointers[0],false=pointers[1],blocks=[dict(address=a,data=bytes(cells[a+j] for j in range(n)).hex(),
                source=str(folder/f'{actor}.json.gz')) for a,n in [(TRUE,16),*[(p,16) for p in pointers]]])


def run(args):
    args.output.mkdir(parents=True,exist_ok=True)
    save(args.output/'experiment.json',dict(hypothesis=__doc__,
         sources=['xnu-xnu-10063.141.1/libkern/c++/OSBoolean.cpp:47-82',
                  'KC8583C80..8583EE0 native OSBoolean::initialize',
                  'KC8583EF8..8583F0C real class name, OSObject super and size16 constructor arguments'],
         boundaries=['post-metaclass constructor ABI and existing super count1','finite normal typed-zone/cache/slab inventory',
                     'existing explicit empty-parent-property graph and cached symbol pool']))
    k=KC(args.kernel);words=parent.image(k)
    save(args.output/'metaclass-ABI-source.json',[[pc,words[0][pc].hex(),*words[1][pc]]
         for pc in range(B+0x8583ef8,B+0x8583f10,4)])
    cases={a:media.checkpoint(args.parent,a) for a in ACTORS}
    for c in cases.values():assert c['entry']==ENTRY
    inventory=stock(cases,k);pending=copy.deepcopy(cases)
    for c in cases.values():c.update(entry=INITIALIZE,sp=SP);c['registers'][30]=ctor.END
    pair,producer,missing=drive(args.output/'producer',cases,words,k,ctor.END)
    assert missing is None,missing
    z=inventory.zones[VIEW];made={}
    for a,row in pair.items():
        cells=memory(row['blocks']);t,f=value(cells,TRUE),value(cells,FALSE);made[a]=(t,f)
        assert t!=f and t in z['pointers'] and f in z['pointers']
        assert value(cells,t)==value(cells,f)==B+0x7a90df8
        assert value(cells,t+8,4)==value(cells,f+8,4)==1
        assert value(cells,t+0xc,1)==1 and value(cells,f+0xc,1)==0
        assert value(cells,META+0x24,4)==value(cells,SUPER+0x24,4)==2
        assert value(cells,z['cache']+4,2)==6 and value(cells,z['stats'])==32
        assert row['frame']['sp']==SP and row['frame']['x'][19:30]==pending[a]['registers'][19:30]
        assert row['frame']['x'][30]==ctor.END
        # Rejoin the real suspended consumer frame with same-side producer RAM.
        cases[a]=copy.deepcopy(pending[a]);cases[a]['blocks']=row['blocks']
    assert made['target']==made['C']
    pair,consumer,missing=drive(args.output/'consumer',cases,words,k,END)
    cells=memory(pair['target']['blocks']);output=pending['target']['registers'][19]
    if missing is None:
        assert pair['target']['frame']['x'][0]==0 and value(cells,output,4)==0
        # The actual media route tail-popped its 0x50 frame before entering
        # media-info. Retained frames are 0x130 media-info, 0x30 spec and0x60
        # VNOP; X29 and LR come from these real upstream saves.
        caller_frames={}
        for a,row in pair.items():
            start=pending[a]['sp'];m=memory(pending[a]['blocks'])
            for fp,next_fp in [(0x120,0x150),(0x150,0x1b0)]:assert value(m,start+fp)==start+next_fp
            assert [value(m,start+off) for off in (0x128,0x158,0x1b8)]==[B+0x81dfd50,B+0x81d31e8,END]
            offsets={19:0x1a8,20:0x1a0,21:0x198,22:0x190,23:0xf8,24:0xf0,
                     25:0xe8,26:0xe0,27:0xd8,28:0xd0,29:0x1b0,30:0x1b8}
            expected={i:value(m,start+offset) for i,offset in offsets.items()}
            assert row['frame']['sp']==start+0x1c0
            assert all(row['frame']['x'][i]==v for i,v in expected.items())
            caller_frames[a]=dict(sp=hex(start+0x1c0),saved_registers={str(i):hex(v) for i,v in expected.items()})
        save(args.output/'caller-frames.json',caller_frames)
    save(args.output/'checks.json',dict(status='PASS_APFS_BOOLEAN',producer=producer,consumer=consumer,
         producer_words=sum(r['words'] for r in producer),consumer_words=sum(r['words'] for r in consumer),
         true=hex(made['target'][0]),false=hex(made['target'][1]),true_slot=hex(TRUE),false_slot=hex(FALSE),
         output=hex(output),feature_word=value(cells,output,4),stop=hex(pair['target']['stop']),boundary=missing,
         errno=pair['target']['frame']['x'][0] if missing is None else None,
         existing_chain_words_reexecuted=0,hardware_values_supplied=False,
         software_ABI=cases['target']['boolean_software_ABI'],allocator_ABI=cases['target']['boolean_allocator_ABI']))
    print('PASS_APFS_BOOLEAN',sum(r['words'] for r in producer),sum(r['words'] for r in consumer),
          hex(pair['target']['stop']-B),missing,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-media-features')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-boolean')
    run(p.parse_args())
