"""Hypothesis: the real typed allocation and IORegistryIterator constructor
can consume an explicit clean0x50 magazine element, initialize the root/plane,
and perform the actual parent-key dictionary lookup under real shared locks.
A detached entry with an explicitly associated empty registry dictionary has
no parent set; the iterator should then release its root, free its actual zone
element and return the ordinary absent-property device result. Zone inventory,
entry reference ownership and registry-table association are explicit inputs;
physical media properties and parent lookup returns are never supplied.
"""
import argparse
import ctypes as C
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from types import FunctionType, SimpleNamespace

import apfs_dictionary_check as dictionary
from apfs_dictionary_check import symbol, count, limits, caller, original
from apfs_hash_setup_check import ACTORS, B, KC, LIVE, select
from apfs_name_select_check import HERE, THREAD, ctor, load, memory, put, save, value
from apfs_query_decode_check import declare

ENTRY=B+0x802711c
VIEW=B+0x7ae56a0
INDEX=350
ZONE=B+0xab60f40+INDEX*0xc0
CACHE,STATS,SLOTS,ITER,FREED=(B+p for p in (0x18d51000,0x18d52000,0x18d53000,0x18d54000,0x18d55000))
REGDICT,REGDATA=(B+p for p in (0x18d56000,0x18d57000))
REGLOCK=B+0xaba21a0
BACK=B+0x81dfd50
SPANS=[(0x802711c,0x802716c),(0x8088eb0,0x8089050),(0x7fc6720,0x7fc67f0),
       (0x85fa1e8,0x85fa354),(0x8580768,0x8580774),
       (0x8580b2c,0x8580b8c),(0x85808c4,0x8580954),
       (0x85f772c,0x85f77a4),(0x85f78a4,0x85f78b8),(0x85f78b8,0x85f79ac),
       (0x85f7a44,0x85f7a50),(0x85f7aa4,0x85f7aac),(0x85f7aec,0x85f7bfc),
       (0x85f7544,0x85f7568),(0x85f75c8,0x85f75d4),(0x85f7618,0x85f7630),
       (0x85f7bfc,0x85f7c44),(0x85f7c6c,0x85f7d88),
       (0x802dcbc,0x802dd3c),(0x802e72c,0x802e810),(0x802e810,0x802e840),(0x802e864,0x802e884),
       (0x8587dcc,0x8587e80),(0x8580774,0x8580824),
       (0x857ee4c,0x857ee90),(0x857eee8,0x857eefc),(0x85812a4,0x858131c),
       (0x808d6a0,0x808d800),(0x808838c,0x8088518),(0x7fc0c00,0x7fc0c80),(0x7fc0cfc,0x7fc0d28),
       (0xa15db7c,0xa15db94),(0xa15de3c,0xa15de54),(0x857da14,0x857da2c),(0x857da68,0x857da7c),
       (0xa15f124,0xa15f12c),(0xa15d318,0xa15d354),
       (0x81dfd50,0x81dfda4),(0x81d31e8,0x81d31fc),
       (0x8589d3c,0x8589de0),(0x8588eec,0x8588fa4),(0x8026c54,0x8026e1c)]
UNITS=('apfs_iterator','apfs_dictionary','apfs_device_dispatch','apfs_device_context','context_free','../typed_heap/iomalloc_allocator')


def reference(lib,c):
    if c.get('registry_dictionary_component'):
        return dictionary.reference(lib,c)
    fn=lib.apfs_iterator_reference
    return symbol.reference(SimpleNamespace(apfs_symbol_reference=fn,apfs_symbol_object_reference=fn),c)


def base(parent,sample,actor):
    folder=Path(parent)/sample;c=load(folder/f'{actor}-input.json.gz');row=load(folder/f'{actor}.json.gz')
    assert row['stop']==ENTRY and row['strict']==[[1,ENTRY,VIEW,8]]
    f=row['frame'];c.update(entry=ENTRY,sp=f['sp'],registers=list(f['x']),blocks=row['blocks'])
    if actor=='target':c.update(initial_q=f['q'],initial_nzcv=f['nzcv']<<28)
    return c


def advance(c,row,actor):
    f=row['frame'];c.update(entry=row['stop'],sp=f['sp'],registers=list(f['x']),blocks=row['blocks'])
    if actor=='target':c.update(initial_q=f['q'],initial_nzcv=f['nzcv']<<28)


def fix(c,k,address,expected=None):
    row=limits.fixups(k)[address]
    if expected is not None:assert row['target']==expected,(hex(address),row)
    limits.omit(c,address,8);c['blocks'].append(dict(address=address,data=row['target'].to_bytes(8,'little').hex(),source=row))
    return row['target']


def inventory(c,k):
    # Class size is immutable image metadata. Native boot zone creation and
    # magazine filling are separate producers, represented by this inventory.
    dictionary.replace(c,VIEW,8,ZONE);dictionary.replace(c,VIEW+8,8,STATS)
    ctor.add(c,ZONE,0xc0);ctor.add(c,STATS,0x20);ctor.add(c,CACHE,0x40)
    ctor.add(c,SLOTS,8);ctor.add(c,FREED,0x40);ctor.add(c,ITER,0x50)
    for a,n,v in [(ZONE,8,ZONE),(ZONE+8,8,STATS),(ZONE+0x30,4,0x3333334),
                  (ZONE+0x34,2,0x50),(ZONE+0x40,8,CACHE),(STATS+0x1c,4,1),
                  (CACHE+4,2,1),(CACHE+8,8,SLOTS),(CACHE+0x10,8,FREED),(SLOTS,8,ITER)]:put(c,a,v,n)
    dictionary.replace(c,B+0xaba21ec,4,1);dictionary.replace(c,B+0xaba38c0,8,0)
    # This retained external IOMedia identity already has one owning reference.
    dictionary.replace(c,count.MEDIA+8,4,1)
    limits.omit(c,count.MEDIA+0x18,8)
    for offset,target in [(0x68,0x8580768),(0x88,0x85f7b14),(0x98,0x85f772c),
                          (0x90,0x85f78b8),(0x80,0x85f7b54),(0xb8,0x85f7544),
                          (0x28,0x8580b2c),(0x50,0x85808c4),(0x58,0x8580774),
                          (0x70,0x85f7c8c),(0x78,0x85f7bfc),(0x38,0x85f7d58),(8,0x85f7d68)]:fix(c,k,B+0x7a93e88+offset,B+target)
    for offset,target in [(0x20,0x8580b5c),(0x48,0x85808f4),(0x28,0x8580b2c),
                          (0x50,0x85808c4),(0x58,0x8580774)]:fix(c,k,count.VTABLE+offset,B+target)
    # A detached uncontended registry rwlock; the actual CASA/CASL paths run.
    dictionary.replace(c,REGLOCK,0x10)
    c.update(iterator_inventory='explicit detached0x50 typed zone and clean magazine',
             media_ownership='explicit live object reference1; real retain/release follows',
             registry_lock='explicit uncontended lock with no sleepable accounting flag',
             parent_table='missing')


def free_inventory(c,k):
    # Extend the existing explicit slab metadata inventory for this same element.
    cells=memory(c['blocks']);meta=value(cells,B+0x79d3b18)
    page=meta+((ITER>>14)&0xffffffff)*16
    dictionary.replace(c,page,16,INDEX)
    dictionary.replace(c,B+0x79d69a8+INDEX*4,4,0x100)
    low=value(cells,B+0x79d3ab0);high=value(cells,B+0x79d3ab8)
    dictionary.replace(c,B+0x79d3ab0,8,min(low,ITER&~0x3fff))
    dictionary.replace(c,B+0x79d3ab8,8,max(high,(ITER&~0x3fff)+0x4000))
    declare(c,k,VIEW+0x2c,4)
    assert value(memory(c['blocks']),VIEW+0x2c,4)&0xffffff==0x50
    target=fix(c,k,B+0x7e9a1a8,B+0x7ad45a0)
    fix(c,k,target,B+0xaba1720)
    c['free_inventory']='explicit matching slab ownership/security and available freed magazine'


def stage(root,name,cases,words,lib,end,missing):
    folder=root/name
    # Continue after successful new slices; a later failure does not repeat them.
    for c in cases.values():c.update(name=name,return_sentinel=ctor.END if missing else end)
    if (folder/'checks.json').exists() and all(load(folder/f'{a}-input.json.gz')==c for a,c in cases.items()):
        pair={a:load(folder/f'{a}.json.gz') for a in ACTORS}
        return pair,memory(pair['target']['blocks'])
    return caller.outer.stage(root,name,cases,words,lib,reference,end,missing=missing,original=original)


def registry_objects(args,k,words,lib):
    # Reuse the existing proven allocator-inventory builder with new addresses.
    # A distinct real dictionary is constructed for the registry links, rather
    # than sharing the property table's identity or copying object bytes.
    stock=FunctionType(dictionary.allocator.__code__,dict(dictionary.allocator.__globals__,
        DICT=REGDICT,DATA=REGDATA,CACHE=B+0x18d58000,STATS=B+0x18d59000,
        SLOTS=B+0x18d5a000,PSTACK=0x9d00000,PSP=0x9d01000,ZONE_START=400))
    cases={a:base(args.parent,'table-512',a) for a in ACTORS}
    for c in cases.values():
        stock(c,k);c.update(entry=B+0x8589d3c,sp=0x9d01000,registry_dictionary_component=True)
        c['registers'][30]=ctor.END
    for name,entry in [('constructor',B+0x8589d3c),('initializer',B+0x8588eec)]:
        for c in cases.values():
            c['entry']=entry
            if name=='initializer':c['registers'][0]=REGDICT;c['registers'][1]=0;c['registers'][30]=ctor.END
        folder=args.output/'registry-object'/name
        if (folder/'checks.json').exists() and all(load(folder/f'{a}-input.json.gz')==dict(c,name=name,return_sentinel=ctor.END) for a,c in cases.items()):
            pair={a:load(folder/f'{a}.json.gz') for a in ACTORS}
        else:
            pair,_=caller.outer.stage(args.output/'registry-object',name,cases,words,lib,reference,ctor.END,
                                      private_end=0x9d01100,original=original)
        for a,row in pair.items():
            cells=memory(row['blocks'])
            assert row['frame']['x'][0]==(REGDICT if name=='constructor' else 1)
            assert row['frame']['x'][19:]==cases[a]['registers'][19:] and row['frame']['sp']==0x9d01000
            advance(cases[a],row,a)
    for row in pair.values():
        cells=memory(row['blocks'])
        assert value(cells,REGDICT)==B+0x7a912d0 and value(cells,REGDICT+8,4)==1
        assert value(cells,REGDICT+0x14,4)==0 and value(cells,REGDICT+0x20)==REGDATA
    return pair


def run(args):
    args.output.mkdir(parents=True,exist_ok=True)
    save(args.output/'experiment.json',dict(hypothesis=__doc__,
         sources=['IORegistryEntry.cpp:2343,2380,2478,2518','actual format8 class vtables and size0x50'],
         boundaries=['runtime typed zone/cache/slab inventory','live IOMedia ownership','registry dictionary association']))
    k=KC(args.kernel);words=select.source(k,args.output,SPANS);checks=[]
    with TemporaryDirectory() as tmp:
        so=Path(tmp)/'iterator.so'
        subprocess.run(['gcc','-std=c11','-Wall','-Wextra','-Werror','-O2','-fPIC','-shared',
                        *[str(HERE/(u+'.c')) for u in UNITS],'-o',str(so)],check=True)
        lib=C.CDLL(str(so));registry=registry_objects(args,k,words,lib)
        for sample in ['table-512','table-4096','table-characteristics']:
            cases={a:base(args.parent,sample,a) for a in ACTORS}
            for c in cases.values():inventory(c,k)
            stages=[]
            for name,end,missing in [('object',B+0x85f78d0,None),
                                     ('parent-table-missing',B+0x85f7970,(count.MEDIA+0x18,8)),
                                     ('no-parent',B+0x85fa314,None),('return',BACK,None)]:
                if name=='no-parent':
                    for a,c in cases.items():
                        cells=memory(registry[a]['blocks'])
                        for address,n in [(REGDICT,48),(REGDATA,16)]:
                            c['blocks'].append(dict(address=address,data=bytes(cells[address+j] for j in range(n)).hex(),
                                source=f'registry-object/initializer/{a}.json.gz'))
                        dictionary.replace(c,count.MEDIA+0x18,8,REGDICT)
                        c['parent_table']='explicit association of the distinct same-side normally produced empty registry dictionary'
                if name=='return':
                    for c in cases.values():free_inventory(c,k)
                pair,m=stage(args.output/sample,name,cases,words,lib,end,missing)
                for a,row in pair.items():
                    x=row['frame']['x'];assert x[19:]==pair['target']['frame']['x'][19:]
                    assert row['frame']['sp']==pair['target']['frame']['sp']
                    if name=='object':
                        assert value(m,ITER)==B+0x7a93e88 and value(m,ITER+8,4)==1
                        assert value(m,ITER+0x28)==ITER+0x10 and value(m,ITER+0x30)==count.MEDIA
                        assert value(m,ITER+0x18)==count.MEDIA and value(m,ITER+0x48,4)==3
                        assert value(m,count.MEDIA+8,4)==2 and value(m,STATS)==0x50 and value(m,SLOTS)==0
                    if name=='no-parent':
                        assert x[24]==0 and value(m,REGLOCK+8,4)==0 and value(m,ITER+0x18)==0
                    if name=='return':
                        assert x[0]==0 and value(m,count.MEDIA+8,4)==1 and value(m,ITER,0x50)==0
                        assert value(m,FREED)==ITER and value(m,CACHE+6,2)==1 and value(m,STATS+8)==0x50
                        assert value(m,B+0xaba21ec,4)==1 and value(m,B+0xaba38c0)==0
                    advance(cases[a],row,a)
                stages.append(dict(name=name,words=pair['target']['instructions'],stop=hex(end),strict=pair['target']['strict']))
            # The retained VNOP frame contains the original device-query caller.
            ends={a:value(memory(c['blocks']),c['sp']+0x88) for a,c in cases.items()}
            assert len(set(ends.values()))==1
            end=ends['target'];expected_sp={a:c['sp']+0x90 for a,c in cases.items()}
            pair,m=stage(args.output/sample,'vnop-return',cases,words,lib,end,None)
            for a,row in pair.items():
                assert row['frame']['x'][0]==0 and row['frame']['sp']==expected_sp[a]
                assert row['frame']['x'][19:]==pair['target']['frame']['x'][19:]
            stages.append(dict(name='vnop-return',words=pair['target']['instructions'],stop=hex(end),strict=[]))
            checks.append(dict(sample=sample,stages=stages,driver_result=0,parent_property=None,iterator_freed=True,
                               device_query_return=hex(end)))
        save(args.output/'checks.json',dict(status='PASS_APFS_ITERATOR',rows=checks,old_dictionary_words_reexecuted=0,
             external_inputs='typed allocator/slab inventories; live media ownership; detached lock and registry-table association',
             hardware_properties_supplied=False,parent_results_supplied=False,driver_returned_to=hex(BACK)))
        print('PASS_APFS_ITERATOR',len(checks),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-dictionary')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-iterator')
    run(p.parse_args())
