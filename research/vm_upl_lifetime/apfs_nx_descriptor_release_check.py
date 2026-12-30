"""Unwind the IOMedia callback's original descriptor ownership and error.

Run the actual destructor chain using only KC class fixups and the same type
zone for the matching allocation/free views. Continue the real IOLog call
with the inherited clock and cold software logging policy, then route the
original error and residual count to buf_biodone.
"""
import argparse
from pathlib import Path

import apfs_nx_iopl_complete_check as prior
from apfs_nx_iopl_complete_check import (ACTORS,B,BUFFER,KC,LIVE,NOT_OPEN,RESERVED,
    RETURN,add_words,compressed,load,memory,parent,read,save,select,stop,value)
from apfs_nx_descriptor_check import META,BASE_META,ROOT_META,OBJECT_BYTES
from apfs_nx_descriptor_finish_check import META as MIXED_META

FREE=B+0x7ae6860
RELEASED=B+0xa160230
LOG=B+0x85ed788
POST_LOG=B+0xa16029c
BIODONE=B+0x81837a4
ERROR_TABLE=B+0x7a96928
VTABLE=B+0x7e9d628


def image(k):
    return add_words(k,prior.image(k),[(0x86660a8,0x8666174),(0x865f2ec,0x865f448),
        (0x8664bd8,0x8664be8),(0x8665428,0x8665558),(0xa160230,0xa160370),
        (0x8181ca4,0x8181cc4),(0x8181d7c,0x8181d88),
        (0x8037294,0x803730c),(0x849786c,0x8497994),(0x8036178,0x8036f18),
        (0x84971a4,0x8497514),(0x849531c,0x84954c0),(0x812df04,0x812dfa0),
        (0x812e540,0x812e898),(0x812e974,0x812fa8c)])


def seed(c,k):
    m=memory(c['blocks']);obj=c['registers'][23]
    assert c['entry']==RETURN and c['registers'][20:22]==[NOT_OPEN,0]
    mixed=value(m,obj+0x90);data=value(m,mixed+0x10);reserved=value(m,obj+0x10)
    assert value(m,obj+0x88,4)==0 and value(m,mixed+0x18)==48
    fixes=parent.limits.fixups(k)
    assert fixes[FREE+16]['target']==fixes[RESERVED+16]['target']
    assert parent.section(k,FREE+40,8)[0]==parent.section(k,RESERVED+40,8)[0]
    assert value(m,value(m,RESERVED)+52,2)==96 and FREE not in m
    for i in (0,8):
        parent.dictionary.replace(c,FREE+i,8,value(m,RESERVED+i))
    for base in (value(m,obj),value(m,mixed)):
        for offset in (8,0x28,0x38,0x50,0x58,0x70):
            if base+offset not in m:
                parent.iterator.fix(c,k,base+offset)
    c['release_input']=dict(typed_zone='same class name, size, flags and software zone as reservation',
        alloc_view=hex(RESERVED),free_view=hex(FREE),descriptor=hex(obj),mixed=hex(mixed),
        data=hex(data),reserved=hex(reserved))
    return obj,mixed,data,reserved


def verify_frees(before,m,ptrs):
    rows=[]
    table=value(before,B+0x79d3b18)
    for p in ptrs:
        z=value(before,table+((p>>14)&0xffffffff)*16,2)&0x3ff
        zone=B+0xab60f40+z*192;cache=value(before,zone+0x40)
        size=value(before,zone+52,2);start=value(before,cache+6,2);last=value(m,cache+6,2)
        assert read(m,p,size)==bytes(size)
        assert p in [value(m,value(m,cache+16)+8*j) for j in range(start,last)]
        rows.append(dict(pointer=hex(p),size=size,zone=z,free_before=start,free_after=last))
    assert [r['size'] for r in rows]==[192,48,192,96]
    return rows


def error_table(c,k):
    # stringFromReturn searches the KC's array of (IOReturn, name). Bind
    # each immutable code and resolved pointer up to the first matching code.
    for i in range(64):
        p=ERROR_TABLE+i*16
        raw=parent.declare(c,k,p,4)
        label=parent.iterator.fix(c,k,p+8)
        if int.from_bytes(raw,'little')==NOT_OPEN:
            assert parent.section(k,label,19)[0]==b'device is not open\0'
            return label
    raise ValueError('missing kIOReturnNotOpen entry')


def follow(root,cases,k,words):
    for c in cases.values():
        ptrs=seed(c,k)
    before=memory(cases['target']['blocks'])
    released=stop(root,'release',cases,words,k,RELEASED)
    for c in cases.values():
        m=memory(c['blocks']);frees=verify_frees(before,m,ptrs)
        assert value(m,OBJECT_BYTES)==value(before,OBJECT_BYTES)-176-40
        assert [value(m,p+0x24,4) for p in (META,BASE_META,MIXED_META)]==[0,0,0]
        assert value(m,ROOT_META+0x24,4)==value(before,ROOT_META+0x24,4)-2
        assert c['registers'][20:22]==[NOT_OPEN,0]
        label=error_table(c,k)
    logged=stop(root,'log',cases,words,k,LOG)
    for c in cases.values():
        m=memory(c['blocks']);x=c['registers']
        assert x[30]==POST_LOG and value(m,c['sp']+8)==label
        assert parent.section(k,x[0],9)[0]==b'%s: %s.\n\0'
        assert B+0x7ad54c2 not in m
        mode=parent.declare(c,k,B+0x7ad54c2,1)
        assert mode==bytes(1)
        c['logging_input']='cold logging policy byte, existing clock and original caller varargs'
    log_sp=cases['target']['sp']
    returned=stop(root,'logged',cases,words,k,POST_LOG)
    for c in cases.values():
        assert c['sp']==log_sp and c['registers'][19:22]==[BUFFER,NOT_OPEN,0]
        parent.declare(c,k,B+0x85ff104,4)
    recorded=stop(root,'result',cases,words,k,BIODONE)
    for a,c in cases.items():
        m=memory(c['blocks'])
        assert c['registers'][0]==BUFFER and value(m,BUFFER+0x60,4)==4096
        assert value(m,BUFFER+0x54,4)==13 and value(m,BUFFER+0x4c,4)&0x80000
        compressed(root/f'{a}.json.gz',c)
    return dict(released=released,log=logged,logged=returned,recorded=recorded,frees=frees,
        osobject_bytes_delta=-216,root_class_delta=-2,callback_status=hex(NOT_OPEN),
        reason='device is not open',log_entry=hex(LOG),log_returned_to=hex(POST_LOG),
        residual=4096,error=13,error_flag=True,biodone=hex(BIODONE),biodone_returned=False)


def run(args):
    k=KC(args.kernel);words=image(k);reports={}
    for name in ('vm','8g'):
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        reports[name]=r=follow(args.output/name,cases,k,words)
        print(name,r['osobject_bytes_delta'],r['residual'],r['error'],r['biodone'],flush=True)
    status='PASS_APFS_NX_DESCRIPTOR_RELEASE'
    save(args.output/'compact.json',dict(status=status,reports=reports,hardware_input=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-iopl-complete')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-descriptor-release')
    run(p.parse_args())
