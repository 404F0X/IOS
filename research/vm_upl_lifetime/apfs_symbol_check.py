"""Hypothesis: actual constructed/initialized OSSymbols in an explicit cached
pool can satisfy the native hash/compare/retain path, then expose the first
missing registry-property-table input without supplying any call return.
Native SMR inventory, cached-pool publication and registry locks are separate
inputs; absent inputs must stop at their actual read before a property result.
"""
import argparse
import ctypes as C
import inspect
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

import apfs_device_count_check as count
import apfs_device_limits_check as limits
import apfs_property_check as prop
import apfs_resource_caller_check as caller
import object_lock_check as oracle
from apfs_hash_setup_check import ACTORS, B, Bus, KC, LIVE, Result, U, select
from apfs_name_select_check import HERE, THREAD, ctor, load, memory, put, save, value
from apfs_query_decode_check import declare
from mmu_runtime_device_mapper_check import Read, Write, Action, compressed
from mmu_runtime_device_chain_check import plain

ENTRY=B+0x85c191c
POOL,SMR=B+0xabf7878,B+0xab3e188
TABLE,SLOTS,EXTENSION,LOCK=(B+p for p in (0x18d34000,0x18d35000,0x18d36000,0x18d37000))
PSTACK,PSP=0x9b00000,0x9b01000
OBJECTS={'IOStorageFeatures':B+0x18d30000,'Device Characteristics':B+0x18d31000}
SPANS=[(0x85c191c,0x85c1990),(0x7fc6820,0x7fc68c0),(0x85c0828,0x85c0930),
       (0x85c0994,0x85c0af4),(0x7fc0a50,0x7fc0b2c),(0x8125b54,0x8125b88),
       (0x85fa7a8,0x85fa7e0),(0x85fa8ac,0x85fa914),
       (0x85bfeb0,0x85bfef0),(0x85c18a4,0x85c18d8),(0x85c0bf0,0x85c0c14)]
UNITS=('apfs_symbol',)


def original(c,words,decoded):
    # Record the barrier while Unicorn executes its actual instruction.
    source=inspect.getsource(oracle.original).replace('for _ in range(500):','for _ in range(20000):')
    source=source.replace("        elif op=='paciza':", "        elif op=='dmb':\n            events.append(dict(kind=11,pc=pc,operand=word,value=0));machine.emu_start(pc,0,count=1)\n        elif op=='paciza':")
    ns=dict(vars(oracle));exec(compile(source,__file__+':actual-symbol-CPU','exec'),ns)
    return ns['original'](c,words,decoded)


def reference(lib,c):
    cells=memory(c['blocks']);accesses=[];strict=[];events=[];errors=[]
    @Read
    def read(_,pc,a,n,out):
        if any(a+j not in cells for j in range(n)):strict.append([1,pc,a,n]);return 0
        data=bytes(cells[a+j] for j in range(n));out[0]=int.from_bytes(data,'little')
        accesses.append(['r',pc,a,n,data.hex()]);return 1
    @Write
    def write(_,pc,a,n,v):
        if any(a+j not in cells for j in range(n)):strict.append([2,pc,a,n]);return 0
        data=v.to_bytes(n,'little');cells.update(enumerate(data,a));accesses.append(['w',pc,a,n,data.hex()]);return 1
    @Action
    def action(_,kind,pc,operand,out):
        if kind==8:out[0]=c['architecture']['tpidr_el1']
        elif kind==11:out[0]=0
        else:errors.append([kind,pc,operand]);return 0
        events.append(dict(kind=kind,pc=pc,operand=operand,value=out[0]));return 1
    bus=Bus(None,read,read,write,action);x=(U*31)(*c['registers']);sp=U(c['sp']);r=Result()
    fn=lib.apfs_symbol_object_reference if c.get('object_component') else lib.apfs_symbol_reference
    fn.argtypes=[C.POINTER(Bus),U,C.POINTER(U),C.POINTER(U),C.c_void_p,C.POINTER(Result)]
    fn(C.byref(bus),c['entry'],x,C.byref(sp),None,C.byref(r))
    assert not errors,errors
    if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
    return dict(status=r.status,stop=r.stop,result=plain(r),strict=strict,architecture_events=events,
                accesses=accesses,Device=[],frame=dict(x=list(x),sp=sp.value,pc=r.stop),
                blocks=[dict(address=p['address'],data=bytes(cells[p['address']+j] for j in range(len(bytes.fromhex(p['data'])))).hex()) for p in c['blocks']])


def base(parent,sample,actor):
    folder=Path(parent)/sample;c=load(folder/f'{actor}-input.json.gz');row=load(folder/f'{actor}.json.gz')
    assert row['stop']==ENTRY and not row['strict']
    f=row['frame'];c.update(entry=ENTRY,sp=f['sp'],registers=list(f['x']),blocks=row['blocks'])
    if actor=='target':c.update(initial_q=f['q'],initial_nzcv=f['nzcv']<<28)
    return c


def literal(c,k):
    address=c['property_literal_address'];text=c['property_literal'].encode()
    start=address&~15;end=(address+len(text)+16)&~15
    declare(c,k,start,end-start);declare(c,k,B+0x7fc6800,32)


def symbols(args,k,words,lib):
    output={}
    for text,sample in [('IOStorageFeatures','limits-512'),('Device Characteristics','solidstate-missing-plane')]:
        tag='features' if text=='IOStorageFeatures' else 'characteristics';root=args.output/'objects'/tag
        address=OBJECTS[text];cases={a:base(args.parent,sample,a) for a in ACTORS}
        for c in cases.values():
            c.update(entry=B+0x85bfeb0,sp=PSP,object_component=True)
            c['registers'][0]=address
            ctor.add(c,PSTACK,0x2000,0xcc);ctor.add(c,address,0x20)
            ctor.add(c,B+0xaba198c,4);put(c,B+0xaba198c,1,4)
        for name,entry,end in [('constructor',B+0x85bfeb0,B+0x85bfef0),
                               ('string',B+0x85c18a4,B+0x85c18d8),
                               ('hashed',B+0x85c0bf0,B+0x85c0c14)]:
            for c in cases.values():
                c['entry']=entry
                if name=='string':
                    c['registers'][0]=address;c['registers'][19]=c['property_literal_address']
                    c['registers'][22]=len(text)+1
                elif name=='hashed':c['registers'][19]=PSP+0x28;c['registers'][21]=0
            pair,m=caller.outer.stage(root,name,cases,words,lib,reference,end,original=original)
            for a,row in pair.items():
                cases[a].update(blocks=row['blocks'],registers=row['frame']['x'],sp=row['frame']['sp'])
                if a=='target':cases[a].update(initial_q=row['frame']['q'],initial_nzcv=row['frame']['nzcv']<<28)
        assert value(m,address)==B+0x7a92ad0 and value(m,address+8,4)==1
        assert value(m,address+0xc,4)==((len(text)+1)<<14)|3
        assert value(m,address+0x10)==cases['C']['property_literal_address'] and value(m,address+0x18)==0
        output[text]={a:dict(address=address,data=bytes(memory(row['blocks'])[address+j] for j in range(0x20))) for a,row in pair.items()}
    return output


def hash_index(text):
    h=0
    for byte in text:
        h=(h+byte)&0xffffffff;h=(h+(h<<10))&0xffffffff;h^=h>>6
    h=(h+(h<<3))&0xffffffff;h^=h>>11;h=(h+(h<<15))&0xffffffff
    return h&7


def inputs(args,k,produced,sample,actor,level):
    c=base(args.parent,sample,actor);literal(c,k)
    # Expose the inherited IOMedia backing's unproduced registry fields.
    limits.omit(c,count.MEDIA+0x10,8);limits.omit(c,count.MEDIA+0x20,8)
    row=limits.fixups(k)[count.VTABLE+0x108];assert row['target']==B+0x85fa8ac
    c['blocks'].append(dict(address=count.VTABLE+0x108,data=row['target'].to_bytes(8,'little').hex(),source=row))
    if level>=1:
        ctor.add(c,SMR,16);put(c,SMR,2);put(c,SMR+8,SLOTS);ctor.add(c,SLOTS,128)
    if level>=2:
        obj=produced[c['property_literal']][actor]
        c['blocks'].append(dict(address=obj['address'],data=obj['data'].hex()))
        ctor.add(c,POOL+0x10,8);put(c,POOL+0x10,(61<<48)|(TABLE&0xffffffffffff))
        ctor.add(c,TABLE,64)
        put(c,TABLE+8*hash_index(c['property_literal'].encode()),obj['address']+0x18)
        c['symbol_producer']=str(args.output/'objects'/('features' if c['property_literal']=='IOStorageFeatures' else 'characteristics')/'hashed'/f'{actor}.json.gz')
    if level>=3:
        ctor.add(c,count.MEDIA+0x10,8);put(c,count.MEDIA+0x10,EXTENSION)
        ctor.add(c,EXTENSION,8);put(c,EXTENSION,LOCK);ctor.add(c,LOCK,0x28)
    c.update(symbol_inventory_level=level,external_inputs=dict(
        smr='explicit single-CPU epoch and reader slot' if level>=1 else 'missing',
        pool='explicit cached hash inventory with actual produced symbols' if level>=2 else 'missing',
        registry_lock='explicit detached uncontended extension/lock' if level>=3 else 'missing',
        registry_property_table='missing'))
    return c


def run(args):
    args.output.mkdir(parents=True,exist_ok=True)
    save(args.output/'experiment.json',dict(hypothesis=__doc__,
         producer='explicit clean 32-byte postallocation ABI; actual constructor, no-copy initializer and Hashed writer',
         external_boundaries=['native SMR initialization','native pool insertion/publication','registry extension/lock','property table']))
    k=KC(args.kernel);words=select.source(k,args.output,SPANS)
    with TemporaryDirectory() as tmp:
        so=Path(tmp)/'symbol.so'
        subprocess.run(['gcc','-std=c11','-Wall','-Wextra','-Werror','-O2','-fPIC','-shared',str(HERE/'apfs_symbol.c'),'-o',str(so)],check=True)
        lib=C.CDLL(str(so));produced=symbols(args,k,words,lib);checks=[]
        specs=[('native-smr-missing','limits-512',0),('pool-missing','limits-512',1),
               ('registry-extension-missing','limits-512',2),
               ('table-512','limits-512',3),('table-4096','limits-4096',3),
               ('table-characteristics','solidstate-missing-plane',3)]
        for name,sample,level in specs:
            cases={a:inputs(args,k,produced,sample,a,level) for a in ACTORS}
            pc,missing= ((B+0x85c090c,(SMR+8,8)) if level==0 else
                         (B+0x85c0920,(POOL+0x10,8)) if level==1 else
                         (B+0x85fa8c8,(count.MEDIA+0x10,8)) if level==2 else
                         (B+0x85fa910,(count.MEDIA+0x20,8)))
            pair,m=caller.outer.stage(args.output,name,cases,words,lib,reference,pc,missing=missing,original=original)
            for a,row in pair.items():
                cells=memory(row['blocks']);f=row['frame'];initial=memory(cases[a]['blocks'])
                assert value(cells,THREAD+0x1a8,4)==(4 if level<2 else 3)
                assert f['x'][19:]==pair['target']['frame']['x'][19:]
                if level>=2:
                    obj=produced[cases[a]['property_literal']][a]['address']
                    assert value(cells,obj+8,4)==2 and value(cells,SLOTS)==0
                    assert f['x'][20]==count.MEDIA and f['x'][21]==obj
                if level==3:
                    assert value(cells,LOCK+8)==0x1234 and value(cells,LOCK+0x18)==THREAD
                    assert value(cells,LOCK+0x20,4)==1
                assert value(cells,limits.mount.SLOT+0x4f8,16)==value(initial,limits.mount.SLOT+0x4f8,16)
            checks.append(dict(name=name,sample=sample,words=pair['target']['instructions'],stop=hex(pc),
                               missing=[hex(missing[0]),missing[1]],symbol_return_supplied=False,
                               retained_symbol=level>=2,property_table_read_attempted=level==3))
        save(args.output/'checks.json',dict(status='PASS_APFS_SYMBOL',rows=checks,
             old_property_words_reexecuted=0,normal_symbols='actual constructor + no-copy initializer + Hashed writer',
             external_inputs='postallocation storage, cached pool and SMR inventory, detached registry lock',
             pending='native pool/lock producers and actual registry dictionary at media+0x20; no property result'))
        print('PASS_APFS_SYMBOL',len(checks),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-property')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-symbol')
    run(p.parse_args())
