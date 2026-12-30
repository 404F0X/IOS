"""Publish the four original OIDs used to resolve hw.memsize by name.

Only these startup entries are in scope. Apply each early registration to
empty software list heads and pass its published lists to the XNU read path.
"""
import argparse
import copy
from pathlib import Path

from apfs_nx_memsize_check import (ACTORS,B,KC,LIVE,LOCK,ROOT,SYSCTL,add_words,
    compressed,drive,load,memory,parent,save,select,value)
from apfs_name_select_check import ctor

ENTRY=B+0x8737184
SYS=B+0x7a80ec8
SYS_LIST=B+0x7a80ec0
NAME2OID=B+0x7a7f798
HW=B+0x7a81290
HW_LIST=B+0x7ad3d70
MEMSIZE=B+0x7a81cf0
MAX_MEM=B+0xaba2ac0
STACK=0x9f60000
INIT=((0xac7a700,0,SYS,0,'sysctl'),(0xac7a820,0,HW,6,'hw'),
      (0xac79f20,1,NAME2OID,3,'name2oid'),(0xac7ab50,1,MEMSIZE,24,'memsize'))


def descriptors(c,k):
    fixes=parent.limits.fixups(k)
    cells=memory(c['blocks'])
    assert c['entry']==SYSCTL and all(p not in cells for p in (ROOT,SYS_LIST,HW_LIST,LOCK,MAX_MEM))
    for p in (ROOT,SYS_LIST,HW_LIST):ctor.add(c,p,8)
    for site,rank,oid,number,name in INIT:
        pos=site-0x7004000
        assert int.from_bytes(k.raw[pos:pos+8],'little')==15+(rank<<32)
        assert fixes[B+site+8]['target']==ENTRY and fixes[B+site+16]['target']==oid
        assert all(oid+j not in cells for j in range(80))
        raw=parent.declare(c,k,oid,80)
        assert int.from_bytes(raw[16:20],'little')==number and raw[72:]==(1).to_bytes(8,'little')
        for off in (0,24,40,48,56,64):
            if oid+off in fixes:parent.iterator.fix(c,k,oid+off)
        ptr=fixes[oid+40]['target']
        assert parent.section(k,ptr,len(name)+1)[0]==name.encode()+b'\0'
    c['sysctl_scope']=[name for *_,name in INIT]


def register(root,cases,k):
    helpers=copy.deepcopy(cases)
    words=add_words(k,({},{}),[(0x8737184,0x87371a4),(0x8475e48,0x8475fc8)])
    for c in helpers.values():
        descriptors(c,k)
        ctor.add(c,STACK-0x400,0x400,0xcc)
    report=[]
    for site,rank,oid,number,name in INIT:
        for c in helpers.values():
            c.update(entry=ENTRY,sp=STACK)
            c['registers'][0]=oid;c['registers'][30]=ctor.END
        rows=drive(root/name,helpers,words,k,ctor.END)
        assert not rows[-1]['strict'],rows[-1]
        for c in helpers.values():
            assert c['sp']==STACK
            cells=memory(c['blocks'])
            link=SYS+8 if oid==HW else value(cells,oid)
            assert value(cells,link)==oid and value(cells,oid+8)==0
        report.append(dict(site=hex(B+site),rank=rank,oid=hex(oid),name=name,number=number,rows=rows))
    for a,c in helpers.items():
        cells=memory(c['blocks'])
        assert [value(cells,p) for p in (ROOT,SYS+8,SYS_LIST,HW_LIST)]==[SYS,HW,NAME2OID,MEMSIZE]
        assert value(cells,MEMSIZE+24)==MAX_MEM
        assert value(cells,NAME2OID+48)==B+0x84756a8 and value(cells,MEMSIZE+48)==B+0x847661c
        parent.limits.omit(c,STACK-0x400,0x400)
        out=cases[a];out['blocks']=c['blocks'];out['sysctl_scope']=c['sysctl_scope']
        parent.dictionary.replace(out,LOCK,16,0x4200000000000033000000)
        out['sysctl_lock_profile']='uncontended software geometry lock'
        compressed(root/f'{a}.json.gz',out)
    return report


def run(args):
    root=args.output;k=KC(args.kernel)
    cases={a:load(args.parent/f'capacity-{a}.json.gz') for a in ACTORS}
    report=register(root,cases,k)
    status='PASS_APFS_SYSCTL_OIDS'
    save(root/'compact.json',dict(status=status,registrations=report,
        entry=hex(SYSCTL),hardware_input=False))
    print(status,[r['name'] for r in report],flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-buf-volume')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-sysctl-oids')
    run(p.parse_args())
