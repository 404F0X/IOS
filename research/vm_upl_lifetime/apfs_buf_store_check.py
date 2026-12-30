"""Produce the metadata storage with real allocbuf and KHEAP_VFS_BIO calls."""
import copy
from pathlib import Path

from apfs_buf_incore_check import (ACTORS,B,BUFFER,ctor,compressed,load,memory,
    parent,put,save,stage,value,add_words)

ALLOC=B+0x8182538
HEAP=B+0x7a66ef0
STATS=B+0x1d320000
INDEX=parent.DATA_BASE+15
ZONE=B+0xab60f40+INDEX*0xc0
STACK=0x9f30000


def produce(root,cases,k):
    """Allocate from the existing 4 KiB magazine, retaining caller frames."""
    root=Path(root);root.mkdir(parents=True,exist_ok=True)
    words=add_words(k,parent.image(k),[(0x8182538,0x8182904)])
    helpers=copy.deepcopy(cases)
    before={}
    for a,c in helpers.items():
        m=memory(c['blocks']);cache=value(m,ZONE+0x40)
        assert value(m,cache+4,2)==7
        assert value(m,BUFFER+0x68)==value(m,BUFFER+0x58,4)==value(m,BUFFER+0x5c,4)==0
        assert value(m,BUFFER+0x4c,4)==0x101
        # Actual KHEAP_VFS_BIO immutable heap ID/hash; explicit boot-initialized
        # data-zone base and isolated accounting view, sharing existing stock.
        for offset,n in ((0x10,1),(0x14,4)):
            parent.limits.omit(c,HEAP+offset,n)
            parent.declare(c,k,HEAP+offset,n)
        parent.dictionary.replace(c,HEAP,8,STATS)
        parent.dictionary.replace(c,HEAP+0x16,2,parent.DATA_BASE)
        assert value(memory(c['blocks']),HEAP+0x10,1)==2
        assert not any(STATS+j in m for j in range(0x30))
        ctor.add(c,STATS,0x30);put(c,STATS+0x1c,1,4)
        ctor.add(c,STACK-0x1000,0x2000,0xcc)
        before[a]=dict(cache=cache,thread_flags=value(m,c['architecture']['tpidr_el1']+0xc0,2))
        c.update(entry=ALLOC,sp=STACK,storage_producer='allocbuf -> KHEAP_VFS_BIO')
        c['registers'][:2]=[BUFFER,4096];c['registers'][30]=ctor.END
    rows=[]
    for index in range(16):
        pair,r=stage(root,index,helpers,words,ctor.END);rows.append(r)
        t=pair['target']
        for a,row in pair.items():parent.resume(helpers[a],row)
        if not t['strict']:
            assert t['stop']==ctor.END
            break
        from apfs_media_return_check import media
        proof=media.immutable(helpers,k,t['strict'])
        if proof is None:
            save(root/'blocked.json',dict(rows=rows))
            raise RuntimeError(('metadata allocation missing input',t['strict']))
        r['constant']=proof
    else:raise RuntimeError('finite allocbuf scope exhausted')
    pointers=set()
    for a,c in helpers.items():
        m=memory(c['blocks']);data=value(m,BUFFER+0x68)
        assert c['registers'][0]==0 and c['sp']==STACK
        assert value(m,BUFFER+0x58,4)==value(m,BUFFER+0x5c,4)==4096
        assert value(m,BUFFER+0x4c,4)==0x8000101
        assert value(m,before[a]['cache']+4,2)==6
        assert value(m,c['architecture']['tpidr_el1']+0xc0,2)==before[a]['thread_flags']
        assert data==B+0x1d258000
        # The existing stock includes ordinary zone-page metadata and heap-ID
        # declarations. Retain them for kheap_free's later reverse lookup.
        meta=value(m,B+0x79d3b18)+((data>>14)&0xffffffff)*16
        assert value(m,meta,2)==INDEX
        assert value(m,B+0x79d69a8+INDEX*4,4)>>8&0xff==2
        compressed(root/f'{a}.json.gz',c)
        cases[a]['blocks']=c['blocks']
        cases[a].update(storage_producer='actual allocbuf/KHEAP_VFS_BIO',
            metadata_heap=HEAP,metadata_stats=STATS,metadata_data=data)
        pointers.add(data)
    assert len(pointers)==1
    report=dict(rows=rows,words=sum(r['words']for r in rows),
        accesses=sum(r['accesses']for r in rows),heap=hex(HEAP),heap_id=2,
        zone_start=parent.DATA_BASE,zone=INDEX,stats=hex(STATS),data=hex(pointers.pop()),
        magazine_before=7,magazine_after=6,B_ZALLOC=True,
        zone_metadata_retained=True)
    save(root/'compact.json',dict(status='PASS_APFS_BUF_STORE',**report))
    return report
