"""Hypothesis: one explicit ordinary IOService parent edge and an inherited
empty dictionary property exercise native parent traversal, borrowed property
lookup and all iterator/reference cleanup without any physical media value.
The graph is software input: the existing DeviceTree snapshot has a different
plane and does not supply this IOMedia's IOService-parent edge. New dictionary
constructors, typed allocations and the derived metaclass-vptr publisher run.
OSOrderedSet metadata comes from the existing normal producer; CollectionIterator
base metadata and runtime zones/slabs are separate finite software ABI inputs.
Every new executed instruction is transcribed to independent scalar C with
strict Bus reads/writes, rather than supplying method returns or trace values.
"""
import argparse
import copy
import ctypes as C
import inspect
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
import apfs_iterator_check as iterator
from apfs_iterator_check import dictionary, symbol, count, limits, original
from apfs_hash_setup_check import ACTORS,B,Bus,KC,LIVE,Result,U,select
from apfs_name_select_check import HERE,THREAD,ctor,load,memory,put,save,value
from apfs_query_decode_check import declare
from mmu_runtime_device_mapper_check import Read,Write,Action,compressed
from mmu_runtime_device_chain_check import plain
from vnode_ops_initialize_check import section
import apfs_parent_translate as trans

ENTRY=B+0x85f7970
PARENT,LINKS,LINKDATA,EXTENSION,LOCK=(B+p for p in (0x18d60000,0x18d61000,0x18d62000,0x18d63000,0x18d64000))
CMETA,OVMETA=B+0xaba16d0,B+0xaba18a0
CVTABLE,AVTABLE=B+0x7a90fd0,B+0x7a90c18
HEAP,STATS=B+0x7a93b10,B+0x1c800000
STACK,SP=0x9e00000,0x9e01000

# Software IDs. The default heap occupies 600..621. Kheap_free at
# 8027314..31C checks the byte displacement against the real zone_array.
BOOLEAN_ID,SYMBOL_ID=630,631
DATA_BASE=640
DATA_HEAP=B+0x7ad5e60
NOTIFY_LOCK_ID,CLASS_LOCK_ID,DEVICE_ID=670,671,672
NX_GLOBAL_ID,NX_CACHE_ID=673,674
NX_DATA_ID,NX_OBJECT_ID,NX_REF_ID=675,676,677
NX_KEYBAG_ID=678
NX_BTREE_ID=679
NX_REAPER_ID,NX_REAP_LIST_ID,NX_SPACEMAN_ID=680,681,682
NX_OMAP_ID=683
NX_VOLUME_ID=684
NX_TRANSACTION_ID,NX_TRANSACTION_NODE_ID=685,686
NX_SM_TABLE_ID=687


def actual(c,words,decoded):
    # Unicorn can change a load destination before reporting a missing byte.
    # Retain the pre-instruction CPU context for a resumable strict boundary.
    # The 4096-bucket initialization loop exceeds 20k instructions. Keep
    # both executors on the same finite budget as apfs_parent_reference.
    source=inspect.getsource(symbol.oracle.original).replace('for _ in range(500):','for _ in range(30000):')
    if c.get('stop_ordinal',1)>1:
        # Repeated calls at a cache-window boundary. Stop before executing
        # the selected visit, including an entry at the sentinel as visit 1.
        source=source.replace("    stop=c['entry']","    stop=c['entry'];left=c['stop_ordinal']")
        source=source.replace("if pc==c.get('return_sentinel',c['registers'][30]):break",
            "if pc==c['return_sentinel']:\n            left-=1\n            if not left:break")
    source=source.replace("        elif op=='paciza':", "        elif op=='dmb':\n            events.append(dict(kind=11,pc=pc,operand=word,value=0));machine.emu_start(pc,0,count=1)\n        elif op=='paciza':")
    source=source.replace('            try:machine.emu_start(pc,0,count=1)\n            except Fault:break',
        '            before=machine.context_save()\n            try:machine.emu_start(pc,0,count=1)\n            except Fault:machine.context_restore(before);break')
    ns=dict(vars(symbol.oracle));exec(compile(source,__file__+':actual-parent-CPU','exec'),ns)
    row=ns['original'](c,words,decoded);row['fault_frame_policy']='pre-instruction';return row


def image(k):
    decoder=Cs(CS_ARCH_ARM64,CS_MODE_ARM);decoder.skipdata=True;words={};decoded={}
    for start,end in [(0x8570000,0x8620000),(0x8026000,0x8030000),(0x8088000,0x808e000),
                      (0x7fc0000,0x7fc7000),(0x8125000,0x8127000),
                      (0x85f0000,0x8600000),(0xa15d000,0xa15f800),
                      (0x81dfd50,0x81dfdb0),(0x81d31e8,0x81d31fc)]:
        for chunk in range(start,end,0x100):
            try:raw,_=section(k,B+chunk,min(0x100,end-chunk));pieces=[(B+chunk,raw)]
            except KeyError:
                pieces=[]
                for pc in range(B+chunk,B+min(chunk+0x100,end),4):
                    try:pieces.append((pc,k.word(pc)[0]))
                    except KeyError:pass
            for pc,raw in pieces:
                for i in decoder.disasm(raw,pc):
                    if len(i.bytes)==4:words[i.address]=bytes(i.bytes);decoded[i.address]=(i.mnemonic,i.op_str)
    return words,decoded


def base(parent,sample,actor):
    folder=parent/sample/'parent-table-missing';c=load(folder/f'{actor}-input.json.gz');row=load(folder/f'{actor}.json.gz')
    assert row['stop']==ENTRY and row['strict']==[[1,ENTRY,count.MEDIA+0x18,8]]
    iterator.advance(c,row,actor)
    return c


def reference(lib,c):
    cells=memory(c['blocks']);accesses=[];strict=[];events=[]
    @Read
    def read(_,pc,a,n,out):
        if any(a+j not in cells for j in range(n)):strict.append([1,pc,a,n]);return 0
        raw=bytes(cells[a+j] for j in range(n));out[0]=int.from_bytes(raw,'little');accesses.append(['r',pc,a,n,raw.hex()]);return 1
    @Write
    def write(_,pc,a,n,v):
        if any(a+j not in cells for j in range(n)):strict.append([2,pc,a,n]);return 0
        raw=v.to_bytes(n,'little');cells.update(enumerate(raw,a));accesses.append(['w',pc,a,n,raw.hex()]);return 1
    @Action
    def action(_,kind,pc,word,out):
        if kind==8:
            name={0xd538d080:'tpidr_el1',0xd53be0c0:'cntvctss_el0',
                  0xd53b4220:'daif'}.get(word&~31)
            if name not in c['architecture']:
                events.append(dict(kind=kind,pc=pc,operand=word))
                strict.append([3,pc,word,0]);return 0
            out[0]=c['architecture'][name]
        elif kind==11:out[0]=0
        else:strict.append([3,pc,word,0]);return 0
        events.append(dict(kind=kind,pc=pc,operand=word,value=out[0]));return 1
    bus=Bus(None,read,read,write,action);x=(U*31)(*c['registers']);sp=U(c['sp'])
    q=(U*64)(*struct.unpack('<64Q',bytes.fromhex(c['initial_q'])));f=C.c_uint(c['initial_nzcv']>>28);r=Result()
    fn=lib.apfs_parent_reference
    fn.argtypes=[C.POINTER(Bus),U,C.POINTER(U),C.POINTER(U),C.POINTER(U),C.POINTER(C.c_uint),U,C.POINTER(Result)]
    fn(C.byref(bus),c['entry'],x,C.byref(sp),q,C.byref(f),c['return_sentinel'],C.byref(r))
    if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
    return dict(status=r.status,stop=r.stop,result=plain(r),strict=strict,architecture_events=events,accesses=accesses,Device=[],
        frame=dict(x=list(x),sp=sp.value,pc=r.stop,nzcv=f.value,q=bytes(q).hex()),
        blocks=[dict(address=p['address'],data=bytes(cells[p['address']+j] for j in range(len(bytes.fromhex(p['data'])))).hex()) for p in c['blocks']])


def frames(cases,t,g):
    tf,gf=t['frame'],g['frame']
    if any(tf[k]!=gf[k] for k in ('sp','pc')) or tf['x'][19:]!=gf['x'][19:]:return False
    # Earlier saved C boundaries define X19..30, while dead caller-saved
    # registers can differ. An unchanged such register retains its own input.
    for i,(left,right) in enumerate(zip(tf['x'],gf['x'])):
        if left!=right and (left,right)!=(cases['target']['registers'][i],cases['C']['registers'][i]):return False
    for field,initial in [('q','initial_q'),('nzcv','initial_nzcv')]:
        left,right=tf[field],gf[field];a,b=(cases[x][initial] for x in ACTORS)
        if field=='nzcv':a>>=28;b>>=28
        if left!=right and (left,right)!=(a,b):return False
    return True


def stage(root,name,cases,words,end):
    folder=root/name;folder.mkdir(parents=True,exist_ok=True)
    for c in cases.values():c.update(name=name,return_sentinel=end)
    if (folder/'checks.json').exists() and all(load(folder/f'{a}-input.json.gz')==c for a,c in cases.items()):
        cached={a:load(folder/f'{a}.json.gz') for a in ACTORS}
        t=cached['target']
        coherent=frames(cases,t,cached['C'])
        if coherent and (not t['strict'] or t.get('fault_frame_policy')) and not (t['status']==4 and t['stop'] in words[0]):return cached
    same=(folder/'target.json.gz').exists() and load(folder/'target-input.json.gz')==cases['target']
    for a,c in cases.items():compressed(folder/f'{a}-input.json.gz',c)
    if same:
        target=load(folder/'target.json.gz')
        if target['strict'] and not target.get('fault_frame_policy'):same=False
        if target['status']==4 and target['stop'] in words[0]:same=False
    if not same:
        target=actual(cases['target'],*words);compressed(folder/'target.json.gz',target)
    text=trans.source(*words,target['trace']);translation=folder/'apfs_parent_translation.inc';translation.write_text(text)
    save(folder/'source.json',[[p,words[0][p].hex(),*words[1][p]] for p in sorted(set(target['trace']))])
    with TemporaryDirectory() as temp:
        so=Path(temp)/'parent.so'
        subprocess.run(['gcc','-std=c11','-Wall','-Wextra','-Werror','-Wno-unused-function','-O2','-fPIC','-shared',
                        '-DAPFS_PARENT_TRANSLATION="'+str(translation.resolve())+'"',str(HERE/'apfs_parent.c'),'-o',str(so)],check=True)
        result=reference(C.CDLL(str(so)),cases['C']);compressed(folder/'C.json.gz',result)
    select.compare_memory(target,result,(ctor.STACK,SP+0x100))
    assert target['stop']==result['stop'] and target['frame']['sp']==result['frame']['sp']
    assert frames(cases,target,result),[(key,target['frame'][key],result['frame'][key]) for key in target['frame'] if target['frame'][key]!=result['frame'][key]]
    save(folder/'checks.json',dict(words=target['instructions'],stop=hex(target['stop']),strict=target['strict']))
    print(name,target['instructions'],hex(target['stop']-B),target['strict'],flush=True)
    return {'target':target,'C':result}


def ordinary_sizes():
    # kalloc_init populated 22 uint32_t entries. The 29 uint16_t entries in
    # the fixed-type table diverge for larger allocations.
    saved=load(LIVE.parent/'typed-data-heap-init'/'checkpoint.json.gz')
    assert saved['check']['independent_C_22_sizes_name_and_allocation_request_equal']
    start=B+0xac14ab8
    for block in saved['memory']:
        offset=start-int(block['address'],16)
        if offset<0 or 2*(offset+88)>len(block['data_hex']):continue
        sizes=struct.unpack_from('<22I',bytes.fromhex(block['data_hex']),offset)
        assert all(a<b for a,b in zip(sizes,sizes[1:]))
        return sizes
    raise ValueError('missing kalloc_init size table')


class Inventory:
    def __init__(self,k):self.k=k;self.next_index=500;self.next_address=B+0x1c000000;self.zones={}
    def zone(self,cases,view,size):
        index=self.next_index;self.next_index+=1
        assert 0<=index*0xc0 < (0x40b<<7),index
        # The 16-byte name2oid allocation and larger I/O buffers belong
        # to the same data heap. Read its ID from the immutable descriptor.
        data_zone=DATA_BASE<=index<DATA_BASE+22
        heap_id=section(self.k,DATA_HEAP+0x10,1)[0][0] if data_zone else 1
        zone=B+0xab60f40+index*0xc0;stats=STATS+index*0x40;cache=B+0x1c900000+index*0x100;slots=cache+0x40;freed=cache+0x80
        # Keep the 32 KiB bucket-array elements disjoint. Only the page
        # containing each element start has a metadata consumer here.
        stride=(size+0x3fff)&~0x3fff
        pointers=[self.next_address+j*stride for j in range(8)];self.next_address+=8*stride
        for c in cases.values():
            for address,n in [(zone,0xc0),(stats,0x30),(cache,0xc0)]:ctor.add(c,address,n)
            for a,n,v in [(zone,8,zone),(zone+8,8,stats),(zone+0x30,4,((1<<32)+size-1)//size),
                          (zone+0x34,2,size),(zone+0x40,8,cache),(stats+0x1c,4,1),(cache+4,2,8),
                          (cache+8,8,slots),(cache+0x10,8,freed)]:put(c,a,v,n)
            cells=memory(c['blocks']);meta=value(cells,B+0x79d3b18)
            for j,p in enumerate(pointers):
                ctor.add(c,p,size);put(c,slots+8*j,p)
                dictionary.replace(c,meta+((p>>14)&0xffffffff)*16,16,index)
            dictionary.replace(c,B+0x79d69a8+index*4,4,heap_id<<8)
            low=value(cells,B+0x79d3ab0);high=value(cells,B+0x79d3ab8)
            dictionary.replace(c,B+0x79d3ab0,8,min(low,pointers[0]))
            dictionary.replace(c,B+0x79d3ab8,8,max(high,pointers[-1]+stride))
            if view:
                dictionary.replace(c,view,8,zone);dictionary.replace(c,view+8,8,stats)
        self.zones[view or size]=dict(index=index,zone=zone,stats=stats,cache=cache,pointers=pointers)

    def heap(self,cases):
        # Real fixed heap descriptors; runtime statistics and zone start are new.
        for c in cases.values():
            for a,n in [(HEAP+0x10,1),(HEAP+0x14,2),(dictionary.VIEW+0x48,4),
                        (dictionary.VIEW+8,8),(dictionary.VIEW+0x20,2)]:
                limits.omit(c,a,n);declare(c,self.k,a,n)
            dictionary.replace(c,HEAP,8,STATS);dictionary.replace(c,HEAP+0x16,2,600)
            ctor.add(c,STATS,0x30);put(c,STATS+0x1c,1,4)
            dictionary.replace(c,B+0xaba38b8,8,0)
        self.sizes=sizes=ordinary_sizes()
        # Used by the two dictionary producer requests (40 and0 bytes).
        for i in (0,2):
            old=self.next_index;self.next_index=600+i;self.zone(cases,None,sizes[i]);self.next_index=old


def fields(c,k):
    # Admit the actual format8 members for normal objects, not call returns.
    fixes=limits.fixups(k)
    for vtable,size in [(0x7a90c18,0x140),(0x7a90fd0,0x170),(0x7a91080,0x100),
                        (0x7a93d68,0x180),(0x7a92258,0x158),(0x7a923b0,0x100)]:
        for address,row in fixes.items():
            if B+vtable<=address<B+vtable+size:
                limits.omit(c,address,8);c['blocks'].append(dict(address=address,data=row['target'].to_bytes(8,'little').hex(),source=row))


def publication(c,k,actor,objects):
    registry=load(LIVE/'apfs-iterator'/'registry-object'/'initializer'/f'{actor}.json.gz')
    cells=memory(registry['blocks'])
    for address,n in [(iterator.REGDICT,48),(iterator.REGDATA,16)]:
        c['blocks'].append(dict(address=address,data=bytes(cells[address+j] for j in range(n)).hex(),
                              source=f'apfs-iterator/registry-object/initializer/{actor}.json.gz'))
    dictionary.replace(c,count.MEDIA+0x18,8,iterator.REGDICT)
    # Synthetic IOService-plane edge with the IOResources subclass vtable
    # (8616A28 / 8619244). Both arrays and ownership
    # are the normal OSArray/IORegistryEntry layouts in the local XNU source.
    for address,n in [(LINKS,40),(LINKDATA,16),(PARENT,48),(EXTENSION,0x80),(LOCK,0x28)]:ctor.add(c,address,n)
    for a,n,v in [(LINKS,8,AVTABLE),(LINKS+8,4,0x10001),(LINKS+0x14,4,1),
                  (LINKS+0x18,4,2),(LINKS+0x1c,4,2),(LINKS+0x20,8,LINKDATA),
                  (LINKDATA,8,PARENT),(PARENT,8,B+0x7a946b0),(PARENT+8,4,0x10002),
                  (PARENT+0x10,8,EXTENSION),(PARENT+0x20,8,objects[0]),(EXTENSION,8,LOCK)]:put(c,a,v,n)
    # The untouched parent's registry table is deliberately absent: finding
    # the property here must terminate before querying another parent edge.
    limits.omit(c,PARENT+0x18,8)
    plane=B+0x18d10000
    key=value(memory(c['blocks']),plane+0x18)
    for a,n,v in [(iterator.REGDICT+0x14,4,1),(iterator.REGDATA,8,key),(iterator.REGDATA+8,8,LINKS)]:put(c,a,v,n)
    table=objects[0];data=value(memory(c['blocks']),table+0x20);sym=symbol.OBJECTS[c['property_literal']]
    for a,n,v in [(table+0x14,4,1),(data,8,sym),(data+8,8,objects[1])]:put(c,a,v,n)
    # OSTaggedPtr's collection bucket is the high16 bits of OSObject's word.
    dictionary.replace(c,sym+8,4,0x10002);put(c,objects[1]+8,0x10001,4)
    # The actual prior producer supplies OSMetaClass state. PAC is opaque in
    # this software ABI, so only its vptr token is canonicalized.
    old=load(HERE.parent.parent.parent/'../ane-driver-collections/current.json.gz')
    oldcells={int(b['address'],0)+j:v for b in old['memory'] for j,v in enumerate(bytes.fromhex(b['data_hex']))}
    ctor.add(c,OVMETA,40)
    for j in range(40):put(c,OVMETA+j,oldcells[OVMETA+j],1)
    put(c,OVMETA,B+0x7a923b0)
    # CollectionIterator's base-metadata constructor ABI; the actual derived
    # vptr publisher executes independently below (no virtual method result).
    ctor.add(c,CMETA,40)
    for a,n,v in [(CMETA+0x10,8,B+0xaba3760),(CMETA+0x18,8,B+0x709cd98),
                  (CMETA+0x20,4,40),(CMETA+0x24,4,1)]:put(c,a,v,n)
    c.update(parent_input='ordinary detached IOService parent edge and published empty dictionary property',
             metadata_input='OSOrderedSet actual existing metadata producer; CollectionIterator base constructor ABI',
             hardware_property_values=False)


def resume(c,row):
    iterator.advance(c,row,'target')


def supply(cases,k,inventory,strict):
    kind,pc,address,n=strict[0];assert kind==1
    fixes=limits.fixups(k)
    if address in fixes:
        for c in cases.values():iterator.fix(c,k,address)
        return 'KC-format8'
    index=(address-(B+0xab60f40))//0xc0
    if 600<=index<600+len(inventory.sizes):
        old=inventory.next_index;inventory.next_index=index
        inventory.zone(cases,None,inventory.sizes[index-600]);inventory.next_index=old
        return 'detached-heap-zone'
    # Compiler-emitted typed view immutable size or untyped data view fields.
    if B+0x7ae0000<=address<B+0x7b40000:
        if pc in (B+0x8027108,B+0x802711c) and n==8:
            raw,_=section(k,address+0x2c,4);size=int.from_bytes(raw,'little')&0xfffff8
            assert 0<size<=0x1000,(hex(address),size)
            inventory.zone(cases,address,(size+15)&~15)
            for c in cases.values():declare(c,k,address+0x2c,4)
            return 'detached-typed-zone'
        for c in cases.values():limits.omit(c,address,n);declare(c,k,address,n)
        return 'KC-view'
    # Object and container accounting are ordinary external initial counters;
    # existing nonzero counters are retained, never synthesized query values.
    raise RuntimeError(('unprovided dependency',hex(pc),hex(address),n))


def drive(root,cases,words,k,inventory,end):
    rows=[]
    for i in range(40):
        pair=stage(root,f'slice-{i:02d}',cases,words,end)
        t=pair['target'];rows.append(dict(slice=i,words=t['instructions'],stop=hex(t['stop']),strict=t['strict']))
        for a,row in pair.items():resume(cases[a],row)
        if not t['strict']:
            assert t['stop']==end
            return pair,rows
        kind=supply(cases,k,inventory,t['strict']);rows[-1]['input']=kind
    raise RuntimeError('slice budget')


def run(args):
    args.output.mkdir(parents=True,exist_ok=True);save(args.output/'experiment.json',dict(hypothesis=__doc__))
    k=KC(args.kernel);words=image(k);inventory=Inventory(k)
    cases={a:base(args.parent,'table-512',a) for a in ACTORS}
    for c in cases.values():fields(c,k);ctor.add(c,STACK,0x2000,0xcc)
    inventory.heap(cases)
    # The actual known dictionary constructors create distinct parent table and
    # inherited value objects. Their helper stacks preserve the pending query.
    query={a:copy.deepcopy(c) for a,c in cases.items()};objects=[]
    for label in ('property-table','value'):
        for c in cases.values():
            c.update(entry=B+0x8589d3c,sp=SP);c['registers'][30]=ctor.END
            limits.omit(c,B+0x7a91428,8);declare(c,k,B+0x7a91428,8)
            if B+0xaba1744 not in memory(c['blocks']):dictionary.replace(c,B+0xaba1744,4,1)
        for part,entry in [('constructor',B+0x8589d3c),('initializer',B+0x8588eec)]:
            if part=='initializer':
                for c in cases.values():c.update(entry=entry);c['registers'][0]=made;c['registers'][1]=0;c['registers'][30]=ctor.END
            pair=stage(args.output/'objects'/label,part,cases,words,ctor.END)
            assert not pair['target']['strict'],pair['target']['strict']
            if part=='constructor':made=pair['target']['frame']['x'][0];assert made==pair['C']['frame']['x'][0]
            for a,row in pair.items():iterator.advance(cases[a],row,a)
        objects.append(made)
    for a,c in cases.items():
        blocks=c['blocks'];c.update(query[a]);c['blocks']=blocks
    save(args.output/'objects.json',dict(property_table=objects[0],value=objects[1]))
    for a,c in cases.items():publication(c,k,a,objects);iterator.free_inventory(c,k)
    # Publish the new class's derived vtable through its actual seven words.
    pending=copy.deepcopy(cases)
    for c in cases.values():c.update(entry=B+0x85858d4,sp=SP);c['registers'][0]=CMETA
    pair=stage(args.output/'metadata','collection-vptr',cases,words,B+0x85858f0)
    for a,row in pair.items():
        cases[a]=pending[a];cases[a]['blocks']=row['blocks']
    pair,rows=drive(args.output/'table-512',cases,words,k,inventory,B+0x85fa314)
    lookup=memory(pair['target']['blocks'])
    assert pair['target']['frame']['x'][24]==objects[1]
    assert value(lookup,PARENT+8,4)==0x20004 and value(lookup,LINKS+8,4)==0x10002
    assert value(lookup,objects[1]+8,4)==0x10001
    lookup_rows=rows
    pair,rows=drive(args.output/'table-512'/'cleanup',cases,words,k,inventory,B+0xa15db7c)
    final=memory(pair['target']['blocks'])
    assert pair['target']['frame']['x'][0]==objects[1]
    for address,expected in [(PARENT+8,0x10002),(LINKS+8,0x10001),(count.MEDIA+8,1),
                             (objects[1]+8,0x10001),(objects[0]+8,1),
                             (symbol.OBJECTS['IOStorageFeatures']+8,0x10002),
                             (CMETA+0x24,1),(OVMETA+0x24,2),(B+0xaba21ec,1)]:
        assert value(final,address,4)==expected,(hex(address),value(final,address,4),expected)
    assert value(final,iterator.ITER,0x50)==0
    assert value(final,iterator.FREED)==iterator.ITER
    assert value(final,iterator.REGLOCK+8,4)==0 and value(final,LOCK,0x28)==0
    assert value(final,B+0xaba38c0)==80 and value(final,B+0xaba38b8)==32
    releases=[]
    for view,z in inventory.zones.items():
        if view in (16,48):continue
        pointer=z['pointers'][-1];cache=z['cache'];size=value(final,z['zone']+0x34,2)
        assert value(final,cache+6,2)==1 and value(final,cache+0x80)==pointer,(hex(view),z)
        assert value(final,pointer,size)==0
        releases.append(dict(view=hex(view),address=hex(pointer),bytes=size))
    save(args.output/'checks.json',dict(status='PASS_APFS_PARENT',sample='table-512',
         lookup=lookup_rows,cleanup=rows,property_table=hex(objects[0]),value=hex(objects[1]),
         returned_to=hex(B+0xa15db7c),borrowed_value_reference=1,parent_reference=2,links_reference=1,
         root_reference=1,freed=releases,registry_iterator_freed=hex(iterator.ITER),
         full_active_registers_and_SP=True,ordered_visible_accesses_and_permanent_RAM=True,
         parent_edge='explicit normal software publication; actual media IOService parent not available',
         static_metadata='existing OSOrderedSet producer and CollectionIterator base-constructor ABI plus actual derived publisher',
         hardware_values_supplied=False,old_test_cases_reexecuted=0))
    print('PASS_APFS_PARENT',sum(r['words'] for r in lookup_rows+rows),hex(objects[1]),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-iterator')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-parent')
    run(p.parse_args())
