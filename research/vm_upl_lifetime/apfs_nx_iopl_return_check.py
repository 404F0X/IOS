"""Carry the external page list back through prepare into IOMedia::write.

A single resident test page is used. Retain the real reference decrement,
work-context disposal, bitmap and external page_info stores on both actors.
Trace selection and object disposal statistics use first-use KC declarations.
The media call is a boundary; no hardware request is submitted.
"""
import argparse
from pathlib import Path

import apfs_nx_iopl_check as prior
from apfs_nx_iopl_check import (ACTORS,B,DATA_BASE,KC,LIVE,OBJECT,PAGE,
    PUBLISHED,add_words,compressed,load,memory,parent,save,select,stop,value)
from apfs_nx_dk_check import BUFFER
from apfs_nx_upl_miss_check import CALLER,UPL_RETURN

IOPL_RETURN=B+0x80fbb60
MEDIA_WRITE=B+0xa158fa8
COUNTER=B+0xab5cfe0
TRACE_FILTER=B+0xab34e2c


def image(k):
    return add_words(k,prior.image(k),[(0x810b0b0,0x810b388),(0x80e7f84,0x80e8418),
        (0x8662858,0x8662ae4),(0x8662b1c,0x8662cfc),(0x841bca0,0x841bd7c),
        (0xa160058,0xa160138),(0x8181b60,0x8181b70),(0x8181bb4,0x8181bc0)])


def read(m,p,n):
    return bytes(m[p+i] for i in range(n))


def follow(root,cases,k,words):
    first=cases['target'];x=first['registers'];before=memory(first['blocks'])
    assert first['entry']==PUBLISHED and x[0]==OBJECT and x[24]==0x1401
    up=x[25];out=x[26];info=value(before,first['sp']+0x68)
    profile=first['iopl_fixture'];work=profile['work'];cache=profile['work_cache']
    ppn=value(before,B+0xab81af8,4)
    assert ppn==profile['software_first_page']
    va=value(before,BUFFER+0x68);payload=read(before,va,4096)
    assert value(before,out)==up and value(before,up+0x88)==DATA_BASE
    assert value(before,info,4)==0 and value(before,DATA_BASE)==0
    assert value(before,cache+6,2)==0 and value(before,work+0x200)==first['architecture']['tpidr_el1']
    filled=stop(root,'filled',cases,words,k,IOPL_RETURN)
    for c in cases.values():
        m=memory(c['blocks'])
        assert c['registers'][0]==0 and value(m,out)==up
        assert value(m,up+0x18,4)==0x10300 and value(m,up+0x28,4)==4096
        assert value(m,up+0x58,4)==value(m,info,4)==ppn and value(m,DATA_BASE)==1
        assert value(m,OBJECT+0x28,4)==8 and value(m,OBJECT+0x78,4)==1
        assert value(m,PAGE+0x2c,4)==1 and value(m,OBJECT+0x10)==0
        assert value(m,cache+4,2)==7 and value(m,cache+6,2)==1
        assert value(m,value(m,cache+16))==work and read(m,work,528)==bytes(528)
        assert COUNTER not in m and parent.declare(c,k,COUNTER,8)==bytes(8)
    released=stop(root,'released',cases,words,k,UPL_RETURN)
    for c in cases.values():
        m=memory(c['blocks'])
        assert c['registers'][0]==0 and value(m,OBJECT+0x28,4)==7 and value(m,COUNTER)==1
        assert value(m,out)==up and value(m,info,4)==ppn
        assert TRACE_FILTER not in m and parent.declare(c,k,TRACE_FILTER,4)==bytes(4)
        c['iopl_return_profile']=dict(vm_disposal_counter='initial zero',trace_filter='cold off')
    prepared=stop(root,'prepared',cases,words,k,CALLER)
    for c in cases.values():
        m=memory(c['blocks']);obj=c['registers'][24]
        mixed=value(m,obj+0x90);data=value(m,mixed+0x10)
        assert c['registers'][0]==0 and value(m,obj+0x88,4)==1
        assert value(m,obj+0x9c,4)==ppn and value(m,obj+0x20,4)==0x8112
        assert value(m,mixed+0x18)==96 and value(m,mixed+0x20)==136
        assert info==data+48 and value(m,data+56)==up
        assert read(m,data+64,32)==bytes(32) and value(m,BUFFER+0xc0)==0
    dispatched=stop(root,'dispatch',cases,words,k,MEDIA_WRITE)
    for a,c in cases.items():
        x=c['registers'];m=memory(c['blocks']);sp=c['sp']
        assert x[0]==parent.count.MEDIA and x[2:6]==[65550*4096,obj,sp+48,sp+16]
        assert x[30]==B+0xa15d19c and value(m,BUFFER+0xc0)==obj
        assert value(m,sp+16)==BUFFER and value(m,sp+24)==B+0xa160138 and value(m,sp+32)==0
        assert value(m,sp+72)==BUFFER+0xf8 and read(m,va,4096)==payload
        assert value(m,obj+0x50)==4096 and value(m,obj+0x78)==va
        compressed(root/f'{a}.json.gz',c)
    return dict(filled=filled,released=released,prepared=prepared,dispatch=dispatched,
        upl=hex(up),descriptor=hex(obj),work=hex(work),context_returned_zero_bytes=528,
        external_info=hex(info),software_ppn=hex(ppn),bitmap=1,object_refs=[8,7],
        flags='0x10300',wire_count=1,mixed_length=96,transfer_size=4096,
        media_args=[hex(i) for i in x[:6]],offset=x[2],callback=hex(value(m,sp+24)),
        media_entry=hex(MEDIA_WRITE),media_returned=False,hardware_request=False)


def run(args):
    k=KC(args.kernel);words=image(k);reports={}
    for name in ('vm','8g'):
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        reports[name]=r=follow(args.output/name,cases,k,words)
        print(name,r['wire_count'],r['mixed_length'],r['media_entry'],r['offset'],flush=True)
    status='PASS_APFS_NX_IOPL_RETURN'
    save(args.output/'compact.json',dict(status=status,reports=reports,hardware_input=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-iopl')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-iopl-return')
    run(p.parse_args())
