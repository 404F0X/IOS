"""Follow a completed ordinary APFS write descriptor through prepare/wireVirtual.

Distinguish the inherited task's unbound kernel stack from a serialized
component running off its thread's saved stack. Keep both the static buffer
test and the ordinary dynamic UPL request as explicit software layout cases.
"""
import argparse
import copy
import struct
from pathlib import Path

import apfs_nx_map_range_check as prior
from apfs_nx_map_range_check import (ACTORS,B,BACKING,KC,KERNEL_MAP,KERNEL_TASK,
    LIVE,add_words,compressed,load,memory,parent,save,select,stop,value)
from apfs_media_service_check import drive

RETURN=B+0xa15cef4
PREPARE=B+0x8661f90
WIRE=B+0x8662170
TAG=B+0x8110f9c
STATIC=B+0x866278c
TRANSLATE=B+0x814519c
REQUEST=B+0x80fb0a4
PMAP=B+0xab81820
LAYOUT=LIVE.parent/'arm-vm-layout/collection-adjust-checkpoint.json.gz'
OFFSETS=LIVE.parent/'arm-vm-image-offsets/cold-Aux-real-image-headers-target.json.gz'
PUBLISHED=prior.PUBLICATION.parents[1]/'vm-bootstrap-kernel-map/publication-raw-check.json'
STACK=B+0x1de40000
STACK_SIZE=0x4000
LOW,HIGH=B+0x7a9aa30,B+0x7a9aa38


def image(k):
    return add_words(k,prior.image(k),[(0x865e858,0x865e868),(0x8661f90,0x8662858),
        (0x8110f9c,0x8111068)])


def field(c,p,n,v,label):
    m=memory(c['blocks'])
    assert all(p+i not in m for i in range(n)),(hex(p),label)
    c['blocks'].append(dict(address=p,data=v.to_bytes(n,'little').hex(),source=label))


def layout(k,args):
    # The older fileset kmod text globals are assigned only for __kmod_info
    # (OSKext.cpp:1113..1126). This kernel image has no such section.
    from rebind_21g93 import commands
    sections=set()
    for cmd,p,_ in commands(k.raw,k.members['com.apple.kernel']['header']):
        if cmd!=0x19:continue
        for j in range(struct.unpack_from('<I',k.raw,p+64)[0]):
            section,seg=struct.unpack_from('<16s16s',k.raw,p+72+j*80)
            sections.add((seg.rstrip(b'\0'),section.rstrip(b'\0')))
    assert (b'__PRELINK_INFO',b'__kmod_info') not in sections
    published=load(args.published)
    assert published['full_frame_ram_ordered_effects_equal']
    assert int(published['pmap'],0)==PMAP
    frame=memory(load(args.layout)['blocks'])
    offsets=memory(load(args.offsets)['blocks'])
    return dict(kernel_map=int(published['kernel_map'],0),pmap=PMAP,
        text=value(offsets,B+0x7a92d38),top=value(frame,B+0x79d9220),
        low=value(frame,LOW),high=value(frame,HIGH),physmap=value(frame,B+0x7a65690),
        source=[str(p) for p in (args.published,args.layout,args.offsets)])


def follow(root,cases,k,words,seed):
    first=cases['target'];obj=first['registers'][0]
    initial=memory(first['blocks'])
    mixed=value(initial,obj+0x90);data=value(initial,mixed+0x10)
    kernel_map=value(initial,KERNEL_MAP)
    assert first['entry']==RETURN and kernel_map==seed['kernel_map']
    assert value(initial,obj+0x78)==BACKING and value(initial,obj+0x80)==4096
    assert value(initial,obj+0x70)==value(initial,KERNEL_TASK)
    assert value(initial,mixed+0x18)==48 and value(initial,mixed+0x20)==136
    prepare=stop(root,'prepare',cases,words,k,PREPARE)
    for c in cases.values():
        assert c['registers'][:2]==[obj,0] and c['registers'][30]==B+0xa15cfdc
    wire=stop(root,'wire',cases,words,k,WIRE)
    for c in cases.values():
        assert c['registers'][:2]==[obj,0] and c['registers'][30]==B+0x8662014
        field(c,kernel_map+0x40,8,PMAP,'published kernel_pmap_store, canonical software identity')
    tag=stop(root,'tag',cases,words,k,TAG)
    for c in cases.values():
        assert c['registers'][24]==2 and c['registers'][26]==0x1401
        assert value(memory(c['blocks']),data+0x2d,1)>>6==1
        field(c,B+0x7a8cb00,8,STACK_SIZE,'stack_init default, thread_ro_initialize_check.py')
    pending=copy.deepcopy(cases)
    unbound=stop(root,'unbound-stack',pending,words,k,STATIC,[1,B+0x8110fc4,STACK_SIZE-16,8])
    for c in cases.values():
        thread=c['architecture']['tpidr_el1']
        assert value(memory(c['blocks']),thread+0xe8)==0
        parent.dictionary.replace(c,thread+0xe8,8,STACK)
        field(c,STACK+STACK_SIZE-16,8,0,'no allocation_name on separate software thread stack')
        assert not STACK<=c['sp']<STACK+STACK_SIZE
        for p in (B+0x7a91c28,B+0x7a91c30):
            assert parent.declare(c,k,p,8)==bytes(8)
        field(c,B+0x7a92d38,8,seed['text'],'arm_vm_init vm_kernel_stext')
        field(c,B+0x79d9220,8,seed['top'],'arm_vm_init vm_kernel_top')
        c['wire_input']=dict(published_layout=seed,thread_saved_stack=hex(STACK),
            current_sp='inherited software caller, outside saved stack',allocation_name=None)
    rows=stop(root,'classify',cases,words,k,STATIC)
    for a,c in cases.items():
        m=memory(c['blocks']);x=c['registers']
        assert x[22]==kernel_map and x[27]==BACKING
        assert value(m,mixed+0x18)==56 and value(m,obj+0x88,4)==0
        assert value(m,c['sp']+0x3c,4)==3
        compressed(root/f'{a}.json.gz',c)
    return dict(prepare=prepare,wire=wire,tag=tag,unbound=unbound,classify=rows,
        obj=hex(obj),data=hex(data),entry=hex(STATIC))


def run(args):
    k=KC(args.kernel);words=image(k);reports={};seed=layout(k,args)
    for name in ('vm','8g'):
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        reports[name]=r=follow(args.output/name,cases,k,words,seed)
        print(name,r['entry'],flush=True)
    status='PASS_APFS_NX_DESCRIPTOR_CLASSIFY'
    save(args.output/'compact.json',dict(status=status,reports=reports,hardware_input=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-descriptor-finish')
    p.add_argument('--published',type=Path,default=PUBLISHED)
    p.add_argument('--layout',type=Path,default=LAYOUT)
    p.add_argument('--offsets',type=Path,default=OFFSETS)
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-descriptor-prepare')
    run(p.parse_args())
