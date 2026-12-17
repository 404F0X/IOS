"""Hypothesis: a real normally allocated/initialized empty OSDictionary makes
the local IORegistryEntry lookup return NULL through its native count check;
the recursive wrapper then needs the IORegistryIterator allocation zone.
KC supplies metadata and vtable fixups; clean magazine elements and allocator
inventory are explicit detached inputs. Property-table association is a stated
publication input. No property, parent-link, or hardware result is supplied.
"""
import argparse
import ctypes as C
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory
from types import SimpleNamespace

import apfs_symbol_check as symbol
from apfs_symbol_check import count, limits, caller, original
from apfs_hash_setup_check import ACTORS, B, KC, LIVE, select
from apfs_name_select_check import HERE, THREAD, ctor, load, memory, put, save, value
from apfs_query_decode_check import declare

ENTRY=B+0x85fa910
DICT,DATA,CACHE,STATS,SLOTS=(B+p for p in (0x18d40000,0x18d41000,0x18d42000,0x18d43000,0x18d44000))
HEAP,VIEW=B+0x7a93b10,B+0x7aef4b0
PSTACK,PSP=0x9c00000,0x9c01000
ZONE_START=320
SPANS=[(0x8589d3c,0x8589de0),(0x8588eec,0x8588fa4),
       (0x8026c54,0x8026e1c),(0x8088eb0,0x8089050),(0x7fc6720,0x7fc67f0),
       (0x85fa910,0x85fa990),(0x8587dcc,0x8587e80),
       (0x85fa7e0,0x85fa81c),(0x8580b2c,0x8580b5c),
       (0x85bfc34,0x85bfc84),(0x8580774,0x8580824),
       (0x85fa18c,0x85fa1e8),(0x8027108,0x8027120)]
UNITS=('apfs_dictionary','../typed_heap/iomalloc_allocator')


def reference(lib,c):
    fn=lib.apfs_dictionary_reference
    return symbol.reference(SimpleNamespace(apfs_symbol_reference=fn,apfs_symbol_object_reference=fn),c)


def base(parent,sample,actor):
    folder=Path(parent)/sample;c=load(folder/f'{actor}-input.json.gz');row=load(folder/f'{actor}.json.gz')
    assert row['stop']==ENTRY and row['strict']==[[1,ENTRY,count.MEDIA+0x20,8]]
    f=row['frame'];c.update(entry=ENTRY,sp=f['sp'],registers=list(f['x']),blocks=row['blocks'])
    if actor=='target':c.update(initial_q=f['q'],initial_nzcv=f['nzcv']<<28)
    return c


def replace(c,a,n,v=0):
    limits.omit(c,a,n);ctor.add(c,a,n);put(c,a,v,n)


def allocator(c,k):
    # Runtime heap/magazine geometry is isolated from the inherited path.
    # Normal kernel heap ID 3 and typed entry-view flags come from this KC.
    declare(c,k,B+0x7a91428,8)
    assert value(memory(c['blocks']),B+0x7a91428)==0
    for a,n in [(HEAP+0x10,1),(HEAP+0x14,2),(VIEW+0x48,4),(VIEW+8,8),(VIEW+0x20,2)]:
        limits.omit(c,a,n);declare(c,k,a,n)
    assert value(memory(c['blocks']),HEAP+0x10,1)==3
    assert value(memory(c['blocks']),VIEW+8)==0 and value(memory(c['blocks']),VIEW+0x20,2)==0
    replace(c,HEAP,8,STATS);replace(c,HEAP+0x16,2,ZONE_START)
    ctor.add(c,STATS,0x20);put(c,STATS+0x1c,1,4)
    declare(c,k,B+0x7014838,58)
    sizes=struct.unpack('<29H',bytes(memory(c['blocks'])[B+0x7014838+j] for j in range(58)))
    # Actual kalloc_ext chooses index2 for40 bytes and index0 for0 bytes.
    assert sizes[2]==48 and sizes[0]==16
    for i,address,size in [(2,DICT,48),(0,DATA,16)]:
        zone=B+0xab60f40+(ZONE_START+i)*0xc0;cache=CACHE+i*0x100;slots=SLOTS+i*0x100
        ctor.add(c,zone,0xc0);ctor.add(c,cache,0x40);ctor.add(c,slots,8);ctor.add(c,address,size)
        for a,n,v in [(zone,8,zone),(zone+8,8,STATS),(zone+0x34,2,size),
                      (zone+0x40,8,cache),(cache+4,2,1),(cache+8,8,slots),(slots,8,address)]:put(c,a,v,n)
    for a,n,v in [(B+0xaba1744,4,1),(B+0xaba38c0,8,0),(B+0xaba38b8,8,0)]:replace(c,a,n,v)
    ctor.add(c,PSTACK,0x2000,0xcc)
    c.update(allocator_inventory='explicit detached single-CPU nonempty clean magazines, existing instance count1',
             native_allocator_producer=False)


def produced(args,k,words,lib):
    cases={a:base(args.parent,'table-512',a) for a in ACTORS}
    for c in cases.values():
        allocator(c,k);c.update(entry=B+0x8589d3c,sp=PSP)
        c['registers'][30]=ctor.END
    rows={}
    for name,entry in [('constructor',B+0x8589d3c),('initializer',B+0x8588eec)]:
        for c in cases.values():
            c['entry']=entry
            if name=='initializer':c['registers'][0]=DICT;c['registers'][1]=0;c['registers'][30]=ctor.END
        pair,m=caller.outer.stage(args.output/'objects',name,cases,words,lib,reference,ctor.END,
                                  private_end=PSP+0x100,original=original)
        for a,row in pair.items():
            f=row['frame'];assert f['sp']==PSP and f['x'][19:]==cases[a]['registers'][19:]
            assert f['x'][0]==(DICT if name=='constructor' else 1)
            cases[a].update(blocks=row['blocks'],registers=f['x'],sp=f['sp'])
            if a=='target':cases[a].update(initial_q=f['q'],initial_nzcv=f['nzcv']<<28)
        rows[name]=pair['target']['instructions']
    assert value(m,DICT)==B+0x7a912d0 and value(m,DICT+8,4)==1
    assert value(m,DICT+0xc,4)==0 and value(m,DICT+0x14,4)==0
    assert value(m,DICT+0x18,4)==value(m,DICT+0x1c,4)==1 and value(m,DICT+0x20)==DATA
    assert value(m,STATS)==64 and value(m,SLOTS)==value(m,SLOTS+0x200)==0
    assert value(m,THREAD+0x1a8,4)==3
    return pair,rows


def attach(c,k,row,actor):
    cells=memory(row['blocks'])
    for address,n in [(DICT,48),(DATA,16)]:
        c['blocks'].append(dict(address=address,data=bytes(cells[address+j] for j in range(n)).hex(),
                                source=f'objects/initializer/{actor}.json.gz'))
    # Associate this normally constructed empty table with this detached entry.
    replace(c,count.MEDIA+0x20,8,DICT)
    f=limits.fixups(k)
    for address,target in [(B+0x7a912d0+0x128,B+0x8587dcc),
                           (B+0x7a92ad0+0x28,B+0x8580b2c),
                           (B+0x7a92ad0+0x50,B+0x85bfc48),
                           (B+0x7a92ad0+0x58,B+0x85bfc34)]:
        proof=f[address];assert proof['target']==target
        limits.omit(c,address,8);c['blocks'].append(dict(address=address,data=target.to_bytes(8,'little').hex(),source=proof))
    # Actual immutable size0x50 selects the typed iterator allocator.
    declare(c,k,B+0x7ae56cc,4);assert value(memory(c['blocks']),B+0x7ae56cc,4)==0x50
    limits.omit(c,B+0x7ae56a0,8)
    c['dictionary_publication']='explicit media+0x20 association of same-side normally produced empty table'
    c['iterator_zone']='missing runtime view->kt_zv.zv_zone; no default or allocator return'


def run(args):
    args.output.mkdir(parents=True,exist_ok=True)
    save(args.output/'experiment.json',dict(hypothesis=__doc__,
         xnu_sources=['libkern/c++/OSDictionary.cpp:84,503','iokit/Kernel/IORegistryEntry.cpp:520'],
         boundaries=['detached allocator inventory','property table association','runtime iterator zone']))
    k=KC(args.kernel);words=select.source(k,args.output,SPANS)
    with TemporaryDirectory() as tmp:
        so=Path(tmp)/'dictionary.so'
        subprocess.run(['gcc','-std=c11','-Wall','-Wextra','-Werror','-O2','-fPIC','-shared',
                        *[str(HERE/(u+'.c')) for u in UNITS],'-o',str(so)],check=True)
        lib=C.CDLL(str(so));objects,producer_words=produced(args,k,words,lib);checks=[]
        for sample in ['table-512','table-4096','table-characteristics']:
            cases={a:base(args.parent,sample,a) for a in ACTORS}
            for a,c in cases.items():attach(c,k,objects[a],a)
            pc,missing=B+0x802711c,(B+0x7ae56a0,8)
            pair,m=caller.outer.stage(args.output,sample,cases,words,lib,reference,pc,missing=missing,original=original)
            for a,row in pair.items():
                cells=memory(row['blocks']);f=row['frame'];x=f['x']
                assert x[:8]==pair['target']['frame']['x'][:8]
                assert x[19:]==pair['target']['frame']['x'][19:]
                assert f['sp']==cases[a]['sp']+0x40 and x[24]==0 and x[21]!=0
                assert x[23]==count.MEDIA and x[20]==3 and x[30]==B+0x85fa1e8
                assert value(cells,symbol.LOCK+8)==value(cells,symbol.LOCK+0x18)==value(cells,symbol.LOCK+0x20,4)==0
                assert value(cells,symbol.OBJECTS[cases[a]['property_literal']]+8,4)==1
                assert value(cells,DICT+0x14,4)==0 and value(cells,DICT+0x20)==DATA
                assert not any(pc==B+0x8587e30 for _,pc,*_ in row['accesses'])
                assert value(cells,limits.mount.SLOT+0x4f8,16)==value(memory(cases[a]['blocks']),limits.mount.SLOT+0x4f8,16)
            checks.append(dict(sample=sample,words=pair['target']['instructions'],stop=hex(pc),
                               missing=[hex(missing[0]),8],local_property=None,lock_released=True,
                               symbol_references=1,parent_links_read=False))
        save(args.output/'checks.json',dict(status='PASS_APFS_DICTIONARY',rows=checks,producer_words=producer_words,
             old_symbol_words_reexecuted=0,allocation_returns_supplied=False,property_results_supplied=False,
             pending='native runtime IORegistryIterator typed-view zone at7ae56a0; then iterator initialization/parent edges',
             external_inputs='detached clean allocator magazines and property-table association'))
        print('PASS_APFS_DICTIONARY',len(checks),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-symbol')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-dictionary')
    run(p.parse_args())
