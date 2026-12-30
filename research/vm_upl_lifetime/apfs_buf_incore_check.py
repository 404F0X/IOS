"""Consume one idle completed BLK_META buffer using the actual buf_getblk.

The cache is explicit local software state. Actual allocbuf/KHEAP_VFS_BIO
instructions produce its storage before loading the offline restore block.
See public XNU vfs_bio.c:3074,3146,3592 and bremfree_locked at 2040.
"""
import argparse
import copy
import ctypes as C
from pathlib import Path
import subprocess
from types import SimpleNamespace

import apfs_device_first_block_check as first
from apfs_buf_getblk_check import (ACTORS,B,KC,LIVE,add_words,compressed,ctor,
    load,memory,parent,save,select,value,BUCKETS,HASH,MASK,MUTEX)
from apfs_name_select_check import HERE,put
from apfs_parent_translate import source

ENTRY,END=B+0x8186d48,B+0xa6f9c28
BUFFER,DATA=B+0x1d300000,B+0x1d258000
QUEUE=B+0xabec370                 # bufqueues[BQ_META], BQ_META == 4
BUSY=B+0xabec390
INCORE=B+0xab826f8
OUTPUT=LIVE/'apfs-buf-incore'


def image(k):
    return add_words(k,({},{}),[(0x8186d48,0x81876ac),
        (0x8182e50,0x8182f94),(0x802ca00,0x802cc00)])


def inputs(cases):
    for c in cases.values():
        assert c['entry']==ENTRY
        x=c['registers'];cells=memory(c['blocks']);vp=x[0]
        assert x[20]==vp and x[21]==0 and x[28]==0x10
        assert value(cells,MASK)==63 and value(cells,HASH)==BUCKETS
        assert value(cells,MUTEX+8)==0
        bucket=BUCKETS+((vp>>8)&63)*8
        assert value(cells,bucket)==0
        for address,n in ((BUFFER,0x150),(QUEUE,16),
                          (BUSY,4),(INCORE,8)):
            assert not any(address+j in cells for j in range(n)),hex(address)
            ctor.add(c,address,n)
        # A one-element LIST hash and a one-element TAILQ metadata free list.
        for address,n,v in ((bucket,8,BUFFER),(BUFFER+8,8,bucket),
            (QUEUE,8,BUFFER),(QUEUE+8,8,BUFFER+0x20),
            (BUFFER+0x28,8,QUEUE),(BUFFER+0x30,4,1),
            (BUFFER+0x48,4,4),(BUFFER+0x4c,4,0x101),
            (BUFFER+0x88,8,vp)):
            put(c,address,v,n)
        # Native bgetvp stores use vp+0x80 as v_cleanblkhd and buf+0x10/18
        # as LIST_ENTRY next/prev; brelvp_locked validates this exact backlink.
        assert value(cells,vp+0x80)==value(cells,vp+0x88)==0
        put(c,vp+0x80,BUFFER);put(c,BUFFER+0x18,vp+0x80)
        c.update(buf_profile='one idle B_META|B_READ buffer; BQ_META, vnode clean list',
                 software_cache=True,hardware_input=False,
                 buffer_return_supplied=False)
    return cases


def stage(root,index,cases,words,end=END):
    folder=root/f'slice-{index:02d}';folder.mkdir(parents=True,exist_ok=True)
    for a,c in cases.items():
        c.update(name=f'buf-incore-{index}',return_sentinel=end)
        compressed(folder/f'{a}-input.json.gz',c)
    t=parent.actual(cases['target'],*words)
    compressed(folder/'target.json.gz',t)
    translation=folder/'apfs_buf_incore_translation.inc'
    translation.write_text(source(*words,t['trace']))
    save(folder/'source.json',[[pc,words[0][pc].hex(),*words[1][pc]]
         for pc in sorted(set(t['trace']))])
    so=folder/'apfs_buf_incore.so'
    subprocess.run(['gcc','-std=c11','-Wall','-Wextra','-Werror',
        '-Wno-unused-function','-O2','-fPIC','-shared',
        '-DAPFS_BUF_INCORE_TRANSLATION="'+str(translation.resolve())+'"',
        str(HERE/'apfs_buf_incore.c'),'-o',str(so)],check=True)
    lib=C.CDLL(str(so.resolve()))
    g=parent.reference(SimpleNamespace(apfs_parent_reference=
        lib.apfs_buf_incore_reference),cases['C'])
    compressed(folder/'C.json.gz',g)
    _,beats=select.compare_memory(t,g)
    assert parent.frames(cases,t,g)
    report=dict(words=t['instructions'],accesses=beats,stop=hex(t['stop']),
        strict=t['strict'],all_memory_and_active_registers=True)
    save(folder/'checks.json',report)
    return dict(target=t,C=g),report


def lookup(root,cases,k):
    words=image(k);block,provenance=first.restore_block()
    cases=inputs(cases);root.mkdir(parents=True,exist_ok=True)
    from apfs_buf_store_check import produce
    storage=produce(root/'store',cases,k)
    for c in cases.values():
        m=memory(c['blocks']);assert value(m,BUFFER+0x68)==DATA
        parent.limits.omit(c,DATA,len(block))
        c['blocks'].append(dict(address=DATA,data=block.hex()))
        put(c,BUFFER+0x4c,value(m,BUFFER+0x4c,4)|0x20000,4)
        c['buf_profile']='idle completed zone-backed metadata buffer with offline block zero'
    initial=copy.deepcopy(cases)
    rows=[];accesses=[]
    for index in range(12):
        pair,r=stage(root,index,cases,words);rows.append(r)
        t=pair['target'];accesses.extend(t['accesses'])
        for a,row in pair.items():parent.resume(cases[a],row)
        if not t['strict']:
            assert t['stop']==END
            break
        # Only KC immutable data can fill subsequent ordinary dependencies.
        from apfs_media_return_check import media
        proof=media.immutable(cases,k,t['strict'])
        if proof is None:
            save(root/'blocked.json',dict(rows=rows))
            raise RuntimeError(('unprovided ordinary input',t['strict']))
        r['constant']=proof
    else:raise RuntimeError('finite buf_getblk scope exhausted')
    for a,c in cases.items():
        m=memory(c['blocks']);before=memory(initial[a]['blocks'])
        thread=c['architecture']['tpidr_el1']
        assert c['entry']==END and c['registers'][0]==BUFFER
        assert c['sp']==initial[a]['sp']+0x120
        assert value(m,BUFFER+0x4c,4)==0x8030101
        assert value(m,BUFFER+0x50,4)==1
        assert value(m,BUFFER+0x48,4)==0xffffffff
        assert value(m,BUFFER+0x30,4)==value(m,BUFFER+0x20)==0
        assert value(m,QUEUE)==0 and value(m,QUEUE+8)==QUEUE
        assert value(m,BUSY,4)==value(m,INCORE)==1
        assert value(m,MUTEX+8)==0
        assert value(m,thread+0x1a8,4)==value(before,thread+0x1a8,4)
        assert bytes(m[DATA+j] for j in range(len(block)))==block
        vp=value(m,BUFFER+0x88)
        assert value(m,vp+0x80)==BUFFER and value(m,vp+0x88)==0
        assert value(m,BUFFER+0x10)==0 and value(m,BUFFER+0x18)==vp+0x80
        compressed(root/f'{a}.json.gz',c)
    assert any(pc==B+0x8186ddc and address==BUCKETS+((initial['target']['registers'][0]>>8)&63)*8
        and int.from_bytes(bytes.fromhex(data),'little')==BUFFER
        for op,pc,address,n,data in accesses if op=='r')
    assert any(pc==B+0x8182f20 and address==BUFFER+0x48
        for op,pc,address,n,data in accesses if op=='w')
    status='PASS_APFS_BUF_INCORE'
    save(root/'compact.json',dict(status=status,rows=rows,
        words=sum(r['words'] for r in rows),accesses=sum(r['accesses'] for r in rows),
        stop=hex(END),buffer=hex(BUFFER),data=hex(DATA),bytes=len(block),
        flags_before=hex(0x8020101),flags_after=hex(0x8030101),BL_BUSY=1,
        metadata_free_queue_empty=True,busy_count=1,incore_count=1,
        mutex_owner=0,preemption_restored=True,source=provenance,
        hardware_input=False,buffer_return_supplied=False,storage=storage,
        vnode_clean_list='one buffer, valid next/prev/head links'))
    print(status,sum(r['words'] for r in rows),flush=True)
    return cases


def run(args):
    cases={a:load(args.parent/'empty'/'slice-00'/f'{a}-input.json.gz') for a in ACTORS}
    lookup(args.output,cases,KC(args.kernel))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-buf-getblk/w1')
    p.add_argument('--output',type=Path,default=OUTPUT)
    run(p.parse_args())
