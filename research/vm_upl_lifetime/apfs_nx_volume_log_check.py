"""Run the APFS mount log against a named, referenced process-zero fixture.

Keep the earlier sparse VFS proc's missing fields separately. The task_init
slot feeds two bsd_init fragments. Only their named proc, size, zone tag
and global pointer enter the independent kernel-thread configuration.
"""
import argparse
import copy
from pathlib import Path

import apfs_device_log_check as log
import apfs_nx_volume_enter_check as prior
from apfs_device_context_check import PROCESS,TRO
from apfs_media_return_check import stage
from apfs_media_service_check import MATCH,NAME
from apfs_nx_task_check import KERNPROC,KERNEL_TASK,PROC_SIZE,SLOT,TOTAL_SIZE
from apfs_nx_volume_enter_check import (ACTORS,B,KC,LIVE,MOUNTING,add_words,
    compressed,load,memory,parent,read,save,select,stop,value)

NAMED=B+0x8415a98
READY=B+0x8415c40
SELF=B+0xa79d0bc
FOUND=B+0x845bac0
NAMES=B+0xa79d0d0
LOG=B+0xa737e40
RETURN=B+0xa781490
MEDIA=B+0xa72e04c
DICTIONARY=B+0xa71d8c0
LOOKUP=B+0xa71da3c
RELEASED=B+0xa72e074
NEXT=B+0xa781580
KNAME=b'kernel_task\0'


def image(k):
    return add_words(k,prior.image(k),[(0x8415a70,0x8415a98),(0x8415c24,0x8415c40),(0x8125fcc,0x8126044),
        (0x7fc68c0,0x7fc6940),(0x7fc0a50,0x7fc1000),(0xa79d05c,0xa79d13c),
        (0x845b2ac,0x845b31c),(0x8090af4,0x8090b88),(0x845bbbc,0x845bc14),
        (0x845ba84,0x845bba0),(0x8459b04,0x8459ffc),(0xa737e40,0xa737ef0),
        (0xa781490,0xa7815a0),(0xa72e04c,0xa72e110),(0xa71d880,0xa71db48),(0xa71db48,0xa71dbd8),
        (0x80374a4,0x80375a8),(0x8037294,0x803730c),(0x849786c,0x8497994),
        (0x8036178,0x8036f18),(0x84971a4,0x8497514),(0x849531c,0x84954c0),
        (0x812df04,0x812dfa0),(0x812e540,0x812e898),(0x812e974,0x812fa8c),
        (0x808534c,0x808657c)])


def initialize(root,helpers,k,words):
    for c in helpers.values():
        m=memory(c['blocks'])
        assert value(m,KERNPROC)==SLOT and value(m,KERNEL_TASK)==SLOT+value(m,PROC_SIZE)
        assert not value(m,SLOT+0x464) and not value(m,SLOT+0x56c,50)
        c['entry']=B+0x8415a70
        c['registers'][20]=SLOT
        c['registers'][22]=KERNPROC-0x100
    named=stop(root,'named',helpers,words,k,NAMED)
    for c in helpers.values():
        m=memory(c['blocks'])
        assert read(m,SLOT+0x56c,17)==KNAME.ljust(17,b'\0')
        assert read(m,SLOT+0x57d,33)==KNAME.ljust(33,b'\0')
        assert c['registers'][0]==len(KNAME)-1 and not value(m,SLOT+0x464)
        c['entry']=B+0x8415c24
    ready=stop(root,'ready',helpers,words,k,READY)
    for c in helpers.values():
        m=memory(c['blocks'])
        assert value(m,SLOT+0x464,4)==0x140 and value(m,SLOT+0x468,4)==1
    return dict(named=named,ready=ready)


def inherited(root,cases,helpers,k,words):
    # kernproc is published during startup. Preserve the first unavailable
    # read before the general immutable-constant resolver sees this slot.
    folder=root/'kernproc'
    pair=stage(folder,0,cases,words,end=SELF)
    r=pair['target']
    assert r['strict']==[[1,B+0x845b2c4,KERNPROC,8]]
    rows=[dict(slice=0,words=r['instructions'],stop=hex(r['stop']),strict=r['strict'])]
    save(folder/'checks.json',dict(rows=rows,new_words=r['instructions']))
    for a,c in cases.items():
        parent.resume(c,pair[a])
        assert c['registers'][8]==PROCESS and KERNPROC not in memory(c['blocks'])
        compressed(root/f'kernproc-{a}.json.gz',c)
        proc=value(memory(helpers[a]['blocks']),KERNPROC)
        parent.dictionary.replace(c,KERNPROC,8,proc)
    missing=stop(root,'sparse',cases,words,k,SELF,[1,B+0x7fc68d0,PROCESS+0x570,8])
    return dict(kernproc=rows,sparse=missing)


def join(c,helper):
    m=memory(c['blocks']);p=memory(helper['blocks'])
    assert c['entry']==MOUNTING and value(m,TRO+0x18)==PROCESS
    assert value(m,KERNEL_TASK)==value(p,KERNEL_TASK)==SLOT+1856
    assert value(m,B+0x79d3b18)==value(p,B+0x79d3b18)
    meta=value(m,B+0x79d3b18)+((SLOT>>14)&0xffffffff)*16
    assert value(p,meta,2)==24 and value(p,TOTAL_SIZE)==3488
    assert value(m,B+0x79d3ab0)<=SLOT and SLOT+3488<=value(m,B+0x79d3ab8)
    for addr,n in [(KERNPROC,8),(TOTAL_SIZE,8),(meta,16),(SLOT,value(p,PROC_SIZE))]:
        assert not any(addr+i in m for i in range(n))
        c['blocks'].append(dict(address=addr,data=read(p,addr,n).hex()))
    parent.dictionary.replace(c,TRO+0x18,8,SLOT)
    c['log_process_input']=dict(original=hex(PROCESS),projected=hex(SLOT),
        origin='task_init allocation + two bsd_init fragments; explicit current process for logging')


def follow(root,cases,helpers,k,words):
    stages=initialize(root,helpers,k,words)
    stages.update(inherited(root,copy.deepcopy(cases),helpers,k,words))
    first=cases['target'];vol=first['registers'][0];sp=first['sp'];m=memory(first['blocks'])
    thread=first['architecture']['tpidr_el1'];count=thread+0x754
    before=value(m,count,4);name=value(m,vol+0xd8)
    disk=read(m,vol+0x21f0,32).split(b'\0')[0].decode()
    title=read(m,name,256).split(b'\0')[0].decode()
    assert disk=='disk0s1s1' and title=='DawnG21G101.J717J718J720J721OS'
    prefixes={a:log.message(c) for a,c in cases.items()}
    for a,c in cases.items():join(c,helpers[a])
    stages['self']=stop(root,'self',cases,words,k,SELF)
    for c in cases.values():
        cur=memory(c['blocks'])
        assert c['registers'][21:23]==[0,0] and read(cur,c['sp']+0x70,12)==KNAME
        assert value(cur,SLOT+0x464,4)==0x140 and value(cur,count,4)==before
    stages['found']=stop(root,'found',cases,words,k,FOUND)
    for c in cases.values():
        cur=memory(c['blocks'])
        assert c['registers'][0]==SLOT and value(cur,SLOT+0x464,4)==0x240
        assert value(cur,count,4)==before+1
    stages['names']=stop(root,'names',cases,words,k,NAMES)
    for c in cases.values():
        cur=memory(c['blocks'])
        assert read(cur,c['sp']+0x50,12)==read(cur,c['sp']+0x70,12)==KNAME
        assert value(cur,SLOT+0x464,4)==0x140 and value(cur,count,4)==before
    stages['format']=stop(root,'format',cases,words,k,LOG)
    for c in cases.values():
        cur=memory(c['blocks']);s=c['sp']
        assert value(cur,s+8)==3091 and value(cur,s+0x10)==vol+0x21f0
        assert value(cur,s+0x20)==name and c['registers'][30]==B+0xa79d108
    stages['logged']=stop(root,'logged',cases,words,k,RETURN)
    for a,c in cases.items():
        message=log.message(c)
        assert message.startswith(prefixes[a]) and c['sp']==sp
        line=message[len(prefixes[a]):]
        assert line.endswith(f'apfs_log_op_with_proc:3091: {disk} mounting volume {title}, '
                             'requested by: kernel_task (pid 0); parent: kernel_task (pid 0)\n')
        assert value(memory(c['blocks']),vol+0x2170)==0
    stages['media']=stop(root,'media',cases,words,k,MEDIA)
    for c in cases.values():
        assert c['registers'][0]==0x1000000 and c['registers'][30]==B+0xa781550
    stages['match']=stop(root,'match',cases,words,k,MATCH)
    for c in cases.values():
        assert c['registers'][:2]==[NAME,0] and c['registers'][24]==0x1000000
        assert parent.section(k,NAME,8)[0]==b'IOMedia\0'
    stages['dictionary']=stop(root,'dictionary',cases,words,k,DICTIONARY)
    for c in cases.values():
        dictionary=c['registers'][0]
        assert dictionary and value(memory(c['blocks']),dictionary)
    stages['lookup']=stop(root,'lookup',cases,words,k,LOOKUP)
    for c in cases.values():
        assert c['registers'][0]==0 and c['registers'][19]==dictionary
    stages['released']=stop(root,'released',cases,words,k,RELEASED)
    for c in cases.values():
        assert c['registers'][0]==0 and not value(memory(c['blocks']),c['sp']+0xf,1)
    stages['missing']=stop(root,'missing',cases,words,k,NEXT)
    for a,c in cases.items():
        msg=log.message(c)
        assert msg.startswith(prefixes[a]+line) and c['sp']==sp
        assert msg.endswith(f'apfs_vfsop_mount:2833: {disk} fs iokit node was not found\n')
        assert not value(memory(c['blocks']),vol+0x2170)
        compressed(root/f'{a}.json.gz',c)
    return dict(stages=stages,volume=hex(vol),name=title,bsd_name=disk,
        proc=hex(SLOT),proc_ref=[0x140,0x240,0x140],thread_ref=[before,before+1,before],
        lines=msg[len(prefixes[a]):].splitlines(),media_service_found=False,vfs_returned=False)


def run(args):
    k=KC(args.kernel);words=image(k);reports={}
    for name in ('vm','8g'):
        cases={a:load(args.parent/name/f'{a}.json.gz') for a in ACTORS}
        helpers={a:load(args.task/name/f'publish-{a}.json.gz') for a in ACTORS}
        reports[name]=r=follow(args.output/name,cases,helpers,k,words)
        print(name,*r['lines'],sep='\n',flush=True)
    status='PASS_APFS_NX_VOLUME_LOG'
    save(args.output/'compact.json',dict(status=status,reports=reports,hardware_input=False))
    print(status,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-volume-enter')
    p.add_argument('--task',type=Path,default=LIVE/'apfs-nx-task')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-volume-log')
    run(p.parse_args())
