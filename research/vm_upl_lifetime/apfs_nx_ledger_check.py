"""Resume the normal zone publisher and task_create_internal ledger call.

Run the two target frames and scalar-C frames with the newly built template.
The reserved-zone control starts with no recycled dynamic zones. Supply one
free ledger element only after the zone is published by init_task_ledgers.
"""
import argparse
import copy
from pathlib import Path

import apfs_nx_task_check as task
from apfs_nx_task_check import (ACTORS,B,KC,KERNEL_TASK,LIVE,TASK_CREATE,
    add_words,compressed,load,memory,parent,save,select,stop,value)
from apfs_nx_ledger_template_check import ARENA,INDEX,PUBLISH,ZONE_CREATE,END

SLOT=B+0x1dc50000+0x698
CACHE=B+0x1c902600
ZONE_ID=38
ZONE=B+0xab60f40+ZONE_ID*192
STATS=B+0xac167b8+ZONE_ID*32
COUNT=B+0xabc58d0
INSTANTIATE=B+0x80292fc
COUNTER=B+0x8059310
COUNTER_ZONE=B+0x79c8490


def image(k):
    return add_words(k,task.image(k),[(0x805b78c,0x805b7a0),(0x805927c,0x8059324),
        (0x80292fc,0x80294dc)])


def mount(c,k,template):
    assert c['entry']==B+0x80592ec and template['entry']==ZONE_CREATE
    m=memory(c['blocks']);t=memory(template['blocks'])
    assert value(m,B+0xab60f06,2)==ZONE_ID
    for addr,n in ((B+0xabe4438,88),(ZONE,192),(STATS,32),(B+0x79d69a8+ZONE_ID*4,4),(COUNT,4)):
        assert not any(addr+j in m for j in range(n))
        raw=parent.declare(c,k,addr,n)
        expected=2 if addr==B+0x79d69a8+ZONE_ID*4 else 0
        assert int.from_bytes(raw,'little')==expected,(hex(addr),raw.hex())
    for addr,n in [*template['ledger_allocations'],(INDEX,0x140),(PUBLISH,8)]:
        assert not any(addr+j in m for j in range(n))
        c['blocks'].append(dict(address=addr,data=bytes(t[addr+j] for j in range(n)).hex()))
    # Only the suspended zone_create_ext call's registers enter this helper.
    # Its stack below SP is scratch. Stop before the caller restores its frame.
    c.update(entry=ZONE_CREATE,registers=template['registers'].copy(),
             initial_nzcv=template['initial_nzcv'],initial_q=template['initial_q'])
    c['ledger_component']='KC template, empty destroyed-zone bitmap and KC initial ledger counter'


def provision(c):
    m=memory(c['blocks'])
    assert value(m,PUBLISH)==ARENA and value(m,ARENA+32)==ZONE and value(m,ARENA+40,1)==1
    assert value(m,ZONE)==ZONE and value(m,ZONE+8)==STATS
    assert value(m,B+0xab60f06,2)==ZONE_ID+1
    n=value(m,ZONE+0x34,2)
    assert n==2072
    task.single_slot(c,ZONE,CACHE,SLOT,ZONE_ID,n)
    c['ledger_stock']='one zeroed detached free object, dynamic zone 38'
    return n


def follow(root,cases,k,words,template):
    for c in cases.values():
        assert c['entry']==TASK_CREATE
    # The unmodified caller reaches the template dependency after initializing
    # the task refcount. Keep its saved PC live while running the producer.
    boundary=stop(root,'pending',cases,words,k,INSTANTIATE,[1,B+0x80592ec,PUBLISH,8])
    helpers=copy.deepcopy(cases)
    for c in helpers.values():
        assert value(memory(c['blocks']),c['registers'][19]+16,4)==2
        mount(c,k,template)
    pub=stop(root,'published',helpers,words,k,END)
    for a,c in cases.items():
        c['blocks']=helpers[a]['blocks']
        size=provision(c)
    entered=stop(root,'enter',cases,words,k,INSTANTIATE)
    for c in cases.values():
        assert c['registers'][:2]==[ARENA,0] and c['registers'][30]==B+0x80592f8
    made=stop(root,'ledger',cases,words,k,COUNTER)
    for a,c in cases.items():
        m=memory(c['blocks']);x=c['registers'];t=value(m,KERNEL_TASK)
        assert x[19]==t and x[23]==SLOT and x[8]==COUNTER_ZONE
        assert value(m,SLOT+16)==ARENA and value(m,ARENA+8,4)==2
        assert value(m,SLOT)==0 and value(m,COUNT,4)==1 and value(m,SLOT+8,4)==1
        assert value(m,SLOT+12,4)==2048 and value(m,ARENA+24)==0
        assert not value(m,CACHE+4,2) and not value(m,CACHE+64)
        assert not value(m,t+0x308) and not value(m,t+0x28)
        assert COUNTER_ZONE not in m
        compressed(root/f'{a}.json.gz',c)
    return dict(boundary=boundary,publisher=pub,enter=entered,instance=made,
        template=hex(ARENA),zone=hex(ZONE),size=size,stats=hex(STATS),ledger=hex(SLOT),
        ref_count=2,ledger_id_input='isolated component counter initialized from KC',
        ledger_bytes=2072,entries=62,task_ledger_installed=False,task_map_installed=False)


def run(args):
    k=KC(args.kernel);words=image(k);reports={}
    template=load(args.template/'zone-entry.json.gz')
    for name in ('vm','8g'):
        cases={a:load(args.parent/name/f'publish-{a}.json.gz') for a in ACTORS}
        reports[name]=r=follow(args.output/name,cases,k,words,template)
        print(name,r['size'],r['zone'],r['ledger'],flush=True)
    status='PASS_APFS_NX_LEDGER'
    save(args.output/'compact.json',dict(status=status,reports=reports,
         stop=hex(COUNTER),hardware_input=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-task')
    p.add_argument('--template',type=Path,default=LIVE/'apfs-nx-ledger-template')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-ledger')
    run(p.parse_args())
