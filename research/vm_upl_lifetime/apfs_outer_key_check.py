"""Carry the resource-fork constructor stack, thread and source lock to the query key."""
import argparse
from functools import partial
from pathlib import Path

import apfs_name_select_check as select
import apfs_outer_lookup_check as outer
import apfs_resource_data_check as data
import apfs_release_check as release
from apfs_outer_name_check import supplement
from apfs_hash_setup_check import ACTORS, B, KC, LIVE
from apfs_name_select_check import INODE, SCRATCH, THREAD, ctor, load, memory, prepare, put, save, value
from apfs_vnode_output_check import INNER, OUTPUT
from vnode_mount_handoff_check import VP
from vnode_ops_initialize_check import section

FP = INNER+0x200
QUERY_SP = INNER-0x70
SPANS = data.KEY_SPANS+[(0xa7090b4,0xa7092b4),(0x85ed4c4,0x85ed4f4),
    (0x85ed560,0x85ed578),(0xa738670,0xa738798),(0x815b5a0,0x815b5ac),
    (0x81d10b0,0x81d10bc),(0x802dc10,0x802dcbc),(0xa79e658,0xa79e6dc),
    (0x8026c54,0x8026c98)]


def inputs(parent,a):
    c = load(parent/f'{a}-input.json.gz')
    call = load(parent/f'{a}.json.gz')
    assert call['stop']==B+0xa7090b4 and not call['status']
    c.update(entry=call['stop'],blocks=call['blocks'],sp=INNER,resume_initialized_node=True)
    if a=='target':
        f = call['frame']
        assert f['sp']==INNER
        c.update(registers=f['x'],initial_q=f['q'],initial_nzcv=f['nzcv']<<28)
    else:
        x = c['registers']
        x[19],x[20],x[22],x[23] = x[26],x[25],ctor.SP+0x38,call['result']['value']
        x[25],x[26],x[27],x[28] = x[24],INNER+0xf0,ctor.SP+0x28,data.read_access(call,0xa709098)
        x[0],x[29],x[30] = 1024,FP,B+0xa708de4
    return c


def stock(c,k):
    # A single magazine per size class. Its free side stays attached
    # through the key and scratch release paths.
    cells = memory(c['blocks'])
    root = value(cells,B+0x79d3b18)
    sizes = [(2,data.KEY,48)]
    if c.get('decoded_inode'):
        # The ordinary scan already returned its 1024-byte slot. The allocator
        # swaps the magazines when the allocation side is empty.
        slots = release.free.SLOTS+11*0x1000
        scratch = value(cells,slots)
        release.check_stocked_zone(cells,11,scratch,1024,returned=True)
        ctor.add(c,release.free.CACHE+11*0x100+0x30,8)
        c.update(reused_scratch=scratch)
    else:
        sizes.append((11,SCRATCH,1024))
    for index,address,size in sizes:
        release.zone(c,root,index,address,size)
        ctor.add(c,address,size)
        put(c,release.free.CACHE+index*0x100+4,1,2)
        put(c,release.free.SLOTS+index*0x1000+0x100,address)
    for address,n in [(B+0x7f70f78,4),(B+0x7f70f38,8),(B+0x7f70f50,2)]:
        raw,proof = section(k,address,n)
        c['blocks'].append(dict(address=address,data=raw.hex(),source=proof))
    c.update(stocked_query=True,native_zone_inventory=False)


def allocated(c,a,old,entry,sp,expected,index,size):
    assert not old['status'] and old['stop']==entry
    c.update(entry=entry,blocks=old['blocks'],sp=sp)
    if a=='target':
        frame = old['frame']
        assert frame['sp']==sp
        c.update(registers=frame['x'],initial_q=frame['q'],initial_nzcv=frame['nzcv']<<28)
    else:
        assert old['result']['returned']
        c['registers'][0] = old['result']['value']
        c['registers'][30] = entry
    m = memory(c['blocks'])
    assert c['registers'][0]==expected
    if index==11 and c.get('reused_scratch'):
        cache = release.free.CACHE+index*0x100
        stats = release.free.STATS+index*0x100
        slots = release.free.SLOTS+index*0x1000
        assert value(m,stats)==2*size and value(m,stats+8)==size
        assert value(m,cache+8)==slots and value(m,cache+0x10)==slots+0x100
        assert value(m,cache+4,4)==value(m,slots)==value(m,slots+0x100)==0
    else:
        release.check_stocked_zone(m,index,expected,size)
    assert value(m,THREAD+0x1a8,4)==0 and value(m,release.IO_BYTES)==16+24+1024
    assert not any(m[expected+j] for j in range(size))


def key_case(c,a,old,k):
    if c.get('stocked_query'):
        allocated(c,a,old,B+0xa79e6dc,QUERY_SP,data.KEY,2,48)
        x = c['registers']
        if a=='C':
            m = memory(c['blocks'])
            descriptor = value(m,ctor.NODE+0x150)
            size = 24+value(m,descriptor+2,2)
            x[25],x[26],x[28] = x[19],data.read_access(old,0xa7092ac),size-24
            x[19],x[23],x[24] = FP-0x68,size-25,size
        assert x[24]==47 and x[28]==23
    else:
        explicit_key(c,a,old)
    raw,proof = section(k,B+0xa79eb44,4)
    c['blocks'].append(dict(address=B+0xa79eb44,data=raw.hex(),source=proof))


def explicit_key(c,a,old):
    c.update(entry=B+0xa79e6dc,sp=QUERY_SP,blocks=old['blocks'],native_key_storage=False)
    if a=='target':
        f = old['strict_before_frame']
        cells = memory(c['blocks'])
        assert f['sp']==QUERY_SP-0x30
        x = list(f['x'])
        for j,reg in enumerate((22,21,20,19,29,30)):
            x[reg] = value(cells,f['sp']+8*j)
        assert x[30]==c['entry']
        size = x[24]
        c.update(registers=x,initial_q=f['q'],initial_nzcv=f['nzcv']<<28)
    else:
        x = c['registers']
        size = old['result']['value']
        x[25],x[26],x[28] = x[19],data.read_access(old,0xa7092ac),size-24
        x[19],x[23],x[24],x[30] = FP-0x68,size-25,size,c['entry']
    assert size==47
    x[0] = data.KEY
    ctor.add(c,data.KEY,size)


def run(args):
    out = args.output
    out.mkdir(parents=True,exist_ok=True)
    k = KC(args.kernel)
    lib = select.build(out)
    cases = {a:inputs(args.parent,a) for a in ACTORS}
    shared = bool(cases['C'].get('shared_source'))
    stocked = bool(cases['C'].get('descriptor_zone_inventory'))
    extra = [(0x85ed4f4,0x85ed510),(0x8026c98,0x8026e40),(0x8088eb0,0x8089050),(0x7fc6720,0x7fc67f0)]
    words = select.source(k,out,SPANS+extra if shared else SPANS)
    reference = partial(prepare.reference,profile=15) if stocked else prepare.reference
    def stage(name,pc,addr=None,width=None,stack=()):
        return outer.stage(out,name,cases,words,lib,reference,B+pc,
            missing=(B+addr,width) if addr is not None else None,private_end=INNER,stack_pcs={B+p for p in stack},
            retired_stack=(INNER,ctor.SP-0x60))
    if stocked:
        for c in cases.values():
            stock(c,k)
        scratch,_ = stage('scratch',0xa7090b8)
        for a,c in cases.items():
            allocated(c,a,scratch[a],prepare.POST,INNER,c.get('reused_scratch',SCRATCH),11,1024)
    elif shared:
        stage('scratch',0x8026d7c,0xab66288,8)
    else:
        stage('scratch',0x8026c78,0x7ad5e74,2)
    pointer = prepare.context_pointer(k)
    for c in cases.values():
        c.update(context_source='declared ordinary caller context')
        if not stocked:
            c.update(entry=prepare.POST,native_scratch=False)
            ctor.add(c,SCRATCH,1024,0xcc)
            c['registers'][0],c['registers'][30] = SCRATCH,prepare.POST
        if shared:
            supplement(c,[pointer])
        else:
            c['blocks'].append(pointer)
        global_address = pointer['source']['target']
        if not shared or global_address not in memory(c['blocks']):
            ctor.add(c,global_address,8)
            put(c,global_address,value(memory(c['blocks']),ctor.SP+8))
    if stocked:
        request,cells = stage('query-request',0xa79e6dc,stack=(0xa79e694,))
    else:
        request,cells = stage('query-request',0x8026c88,0x7f70f78,4,(0xa79e694,))
    assert value(cells,INNER+0xa0)==VP
    assert value(cells,INNER+0x68)==cases['C'].get('resource_output',OUTPUT)
    assert value(cells,INNER+0x70)==INODE+0xa0
    assert value(cells,INNER+0x78)==cases['C'].get('reused_scratch',SCRATCH)
    assert value(cells,INODE+0xac,4)==value(cells,THREAD+0x4a0,4)==0x1234
    charge = cases['C'].get('mount_charge',0)
    assert value(cells,THREAD+0x204,4)==1 and value(cells,data.ACCOUNT)==charge+464+1024
    for a,c in cases.items():
        key_case(c,a,request[a],k)
    if stocked:
        result,cells = stage('query-key',0xa79e804,stack=(0xa79e6e8,))
    else:
        result,cells = stage('query-key',0xa79e804,0xae14d28,8,(0xa79e6e8,))
    assert value(cells,data.KEY,2)==4 and value(cells,data.KEY+8)==value(cells,INODE+8)
    assert value(cells,data.KEY+0x14,2)==23
    assert bytes(cells[data.KEY+24+j] for j in range(23))==b'com.apple.ResourceFork\0'
    assert value(cells,data.ACCOUNT)==charge+464+1024+47
    for row in result.values():
        assert value(memory(row['blocks']),QUERY_SP)==FP-0x68
    save(out/'checks.json',dict(key_bytes=47,account=value(cells,data.ACCOUNT),
        lock_owner=hex(value(cells,INODE+0xac,4)),query_sp=hex(QUERY_SP),
        context_global=hex(global_address),stop=hex(result['C']['stop'])))


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel',type=Path,default=select.KERNEL)
    parser.add_argument('--parent',type=Path,default=LIVE/'apfs-outer-name/inner-call')
    parser.add_argument('--output',type=Path,default=LIVE/'apfs-outer-key')
    run(parser.parse_args())
