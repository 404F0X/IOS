"""Classify two APFS buffer locations against one archived arm_vm layout.

Continue the original data pointer first. The other branch enters with a
slot allocated and filled by the kernel at the first out-of-static-range
VA from the archived software public row, before buf_dataptr. This is a test
of virtual range handling, not an imported physical mapping or completed I/O.
"""
import argparse
from pathlib import Path

import apfs_nx_descriptor_prepare_check as prepare
import apfs_nx_descriptor_finish_check as finish
import apfs_nx_descriptor_check as descriptor
from apfs_nx_descriptor_prepare_check import (ACTORS,B,BACKING,HIGH,KC,KERNEL_MAP,
    KERNEL_TASK,LIVE,LOW,PMAP,REQUEST,RETURN,STACK,STACK_SIZE,STATIC,TRANSLATE,
    WIRE,compressed,field,load,memory,parent,save,select,stop,value)
from apfs_nx_mapper_check import CACHED_SYSTEM,SYSTEM
from apfs_nx_dk_check import BUFFER,RANGE

PAGE_MASK=B+0xaba2ab8


def image(k):
    full=prepare.image(k)
    for a,b in zip(full,finish.image(k)):
        a.update(b)
    return full


def geometry(path):
    frame=memory(load(path)['blocks'])
    rows=value(frame,B+0x7ad6478)
    assert value(frame,value(frame,B+0x7ad6470),4)==2
    assert value(frame,B+0x7ad6468,1)==1
    va=value(frame,rows+8)
    pages=value(frame,rows+16,4)
    assert va>value(frame,HIGH)>BACKING>=value(frame,LOW)
    assert value(frame,PAGE_MASK)==0x3fff and pages==256 and va&0x3fff==0
    return dict(low=value(frame,LOW),high=value(frame,HIGH),mask=value(frame,PAGE_MASK),
        software_va=va,row_pages=pages,source=str(path),physical_mapping_admitted=False)


def bounds(c,g):
    for p,label in ((LOW,'low'),(HIGH,'high'),(PAGE_MASK,'mask')):
        field(c,p,8,g[label],'archived arm_vm layout '+label)


def static_path(root,cases,k,words,g):
    for c in cases.values():
        assert c['entry']==STATIC and c['registers'][27]==BACKING
        bounds(c,g)
    translated=stop(root,'static',cases,words,k,TRANSLATE)
    for c in cases.values():
        x=c['registers'];m=memory(c['blocks'])
        assert x[:2]==[PMAP,BACKING] and x[30]==B+0x8662808
        assert value(m,c['sp']+0x7c,4)==16384 and value(m,c['sp']+0x80)==0
        assert value(m,x[19]+0x88,4)==0
    return translated


def dynamic_inputs(args,profile,actor,k,g):
    def read(rel):
        return load(args.live/('apfs-'+rel[0])/profile/rel[1])
    c=read(('nx-dynamic-buffer',f'{actor}.json.gz'))
    old=read(('nx-descriptor-prepare',f'{actor}.json.gz'))
    assert c['entry']==RANGE and c['registers'][19]==BUFFER
    m=memory(c['blocks']);ref=memory(old['blocks']);task=value(ref,KERNEL_TASK)
    va=g['software_va']
    assert value(m,BUFFER+0x68)==va and value(m,BUFFER+0x5c,4)==4096
    assert bytes(m[va+i] for i in range(4096))==bytes(ref[BACKING+i] for i in range(4096))
    # Only specific external inputs. The allocator returns, instance fields,
    # virtual range, X0 and all later call frames must be produced anew.
    km=value(ref,KERNEL_MAP)
    assert value(ref,task+0x28)==km and value(ref,km+0x40)==PMAP
    assert value(ref,SYSTEM)==value(ref,CACHED_SYSTEM)==0
    for addr,n in ((KERNEL_TASK,8),(task+0x28,8),(KERNEL_MAP,8),(km+0x34,2),
            (km+0x40,8),(SYSTEM,8),(CACHED_SYSTEM,8),(B+0x7a8cb00,8),
            (B+0x7a91c28,8),(B+0x7a91c30,8),(B+0x7a92d38,8),(B+0x79d9220,8),
            (STACK+STACK_SIZE-16,8)):
        field(c,addr,n,value(ref,addr,n),'published software input from descriptor-prepare')
    t=c['architecture']['tpidr_el1']
    assert value(m,t+0xe8)==0 and value(ref,t+0xe8)==STACK
    parent.dictionary.replace(c,t+0xe8,8,STACK)
    bounds(c,g)
    c['wire_input']=dict(old['wire_input'],geometry=g,source_payload='nx-dynamic-buffer: allocbuf and APFS copy',
        software_buffer=hex(va),mapper='publisher already completed before request')
    return c


def follow(args,root,k,words,g,seeds):
    static={a:load(args.live/'apfs-nx-descriptor-prepare'/root.name/f'{a}.json.gz') for a in ACTORS}
    translated=static_path(root,static,k,words,g)
    cases={a:dynamic_inputs(args,root.name,a,k,g) for a in ACTORS}
    for c in cases.values():
        descriptor.attach_seed(c,seeds[0])
        finish.attach(c,seeds[1])
    stock=descriptor.inventory(cases,k)
    mixed=finish.stock(cases,k)
    for c in cases.values():
        finish.variable_declaration(c,k)
    built=stop(root,'built',cases,words,k,RETURN)
    va=g['software_va'];obj=int(stock['expected_lifo_address'],0)
    for c in cases.values():
        x=c['registers'];m=memory(c['blocks'])
        assert x[0]==obj and value(m,obj+0x78)==va and value(m,obj+0x80)==4096
        assert value(m,obj+0x90)==int(mixed['pointers'][-1],0)
        assert value(m,obj+0x50)==4096 and value(m,obj+0x98,4)==1
    request=stop(root,'request',cases,words,k,REQUEST)
    for a,c in cases.items():
        x=c['registers'];m=memory(c['blocks']);sp=c['sp']
        entries=value(m,obj+0x90);data=value(m,entries+0x10)
        assert x[:8]==[value(m,KERNEL_MAP),va,sp+0x7c,sp+0x80,data+48,sp+0x78,sp+0xb8,3]
        assert x[30]==B+0x8662858 and x[19]==obj
        assert [value(m,x[i],4) for i in (2,5,6)]==[4096,1,0x1401]
        assert value(m,x[3])==0 and value(m,entries+0x18)==56
        assert value(m,obj+0x88,4)==0 and value(m,data+0x2d,1)>>6==1
        ref=memory(static[a]['blocks'])
        assert bytes(m[va+i] for i in range(4096))==bytes(ref[BACKING+i] for i in range(4096))
        compressed(root/f'{a}.json.gz',c)
    return dict(static=translated,built=built,request=request,static_va=hex(BACKING),
        static_lookup=hex(TRANSLATE),static_span=16384,dynamic_va=hex(va),upl_request=hex(REQUEST),
        page_info_count=1,flags='0x1401',io_size=4096,tag=3,wire_count=0,
        rows_source=g,physical_translation_returned=False,upl_returned=False)


def run(args):
    k=KC(args.kernel);words=image(k);reports={};g=geometry(args.layout)
    seeds=(load(args.live/'apfs-nx-descriptor/seed.json'),load(args.live/'apfs-nx-descriptor-finish/seed.json'))
    for name in ('vm','8g'):
        reports[name]=r=follow(args,args.output/name,k,words,g,seeds)
        print(name,r['static_lookup'],r['upl_request'],r['flags'],flush=True)
    status='PASS_APFS_NX_WIRE_LAYOUT'
    save(args.output/'compact.json',dict(status=status,reports=reports,hardware_input=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--live',type=Path,default=LIVE)
    p.add_argument('--layout',type=Path,default=prepare.LAYOUT)
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-wire-layout')
    run(p.parse_args())
