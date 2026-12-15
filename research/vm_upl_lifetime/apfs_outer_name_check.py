"""Carry the empty-vnode ABI through APFS name construction and the second lookup."""
import argparse
import ctypes as C
from pathlib import Path

import apfs_hash_lookup_check as lookup
import apfs_hash_setup_check as setup
import apfs_name_select_check as select
import apfs_outer_lookup_check as outer
import apfs_vnode_output_check as output
import apfs_xfield_append_check as fields
from apfs_hash_setup_check import ACTORS, B, Bus, KC, LIVE, Result, U
from apfs_name_select_check import (
    INODE, THREAD, WSP, ctor, load, memory, prepare, put, save, value,
)
from apfs_resource_data_check import ACCOUNT, read_access
from vnode_mount_handoff_check import VP
from vnode_ops_initialize_check import section

SP = ctor.SP
TABLE = ctor.NODE+0x148
INIT = B+0xa8163b4
NAME_DESC, NAME_DATA = B+0x18240000, B+0x18250000
SPANS = outer.SPANS+fields.SPANS+output.SPANS[1:3]+[
    (0xa708e00,0xa708f3c),(0x808de20,0x808de34),(0x802d334,0x802d3b4),
    (0x802bbfc,0x802bc50),(0x7fc68c0,0x7fc6924),(0xa8163b4,0xa816480),
    (0x7fc0c00,0x7fc0c20),(0x7fc0cfc,0x7fc0d28)]


def resume(c,a,old,entry):
    assert old['stop']==entry
    c.update(entry=entry,blocks=old['blocks'])
    if a=='target':
        f = old['frame']
        c.update(registers=f['x'],sp=f['sp'],initial_q=f['q'],initial_nzcv=f['nzcv']<<28)
    else:
        c['sp'] = SP
    return c['registers']


def inputs(args,a,k):
    c = load(args.parent/f'{a}-input.json.gz')
    miss = load(args.parent/f'{a}.json.gz')
    assert miss['stop']==outer.EMPTY and not miss['status']
    resume(c,a,miss,outer.EMPTY)
    empty = load(args.prefix/f'{a}-input.json.gz')
    pointer = value(memory(empty['blocks']),WSP+0xa0)
    assert pointer==VP and value(memory(c['blocks']),SP+0x38)==0
    c['blocks'].append(next(b for b in empty['blocks'] if b['address']==pointer))
    put(c,SP+0x38,pointer)
    c.update(entry=ctor.PRE,fsnode_profile=7,native_empty_vnode=False,
             empty_vnode_input='same-side vnode_initialize empty input at SP+38')
    raw,proof = section(k,B+0x7fc6800,32)
    c['blocks'].append(dict(address=B+0x7fc6800,data=raw.hex(),source=proof))
    return c


def allocation(c,a,result,pc,address,size):
    c.update(entry=pc,blocks=result['blocks'],native_xfield_storage=False)
    ctor.add(c,address,size,0xcc)
    x = c['registers']
    if a=='target':
        f = result['strict_before_frame']
        cells = memory(result['blocks'])
        x = list(f['x'])
        sp = f['sp']
        for j,reg in enumerate((22,21,20,19,29,30)):
            x[reg] = value(cells,sp+j*8)
        assert x[30]==B+0x85ed4a8 and x[19]==size
        for j,reg in enumerate((20,19,29,30)):
            x[reg] = value(cells,sp+0x30+j*8)
        assert x[30]==pc and sp+0x50==SP-0x30
        c.update(registers=x,initial_q=f['q'],initial_nzcv=f['nzcv']<<28)
    else:
        req = result['result']['pending']
        assert req['return_pc']==pc and req['arguments'][0]==size
        if pc==B+0xa8163ec:
            x[19],x[20] = x[:2]
        x[30] = pc
    x[0] = address
    c['sp'] = SP-0x30


def run(args):
    out = args.output
    out.mkdir(parents=True,exist_ok=True)
    k = KC(args.kernel)
    words = select.source(k,out,SPANS)
    lib,init,xf,cache = select.build(out),setup.build(out),fields.build(out),lookup.build(out)
    cache.apfs_outer_lookup_reference.argtypes = [
        C.POINTER(Bus),C.POINTER(U),U,C.c_uint,C.POINTER(Result)]
    cases = {a:inputs(args,a,k) for a in ACTORS}
    def stage(name,end,library=lib,reference=prepare.reference,missing=None):
        return outer.stage(out,name,cases,words,library,reference,end,missing=missing)
    stage('zone-request',B+0xa708e04,init,ctor.reference,(B+0xae14d20,8))
    raw = next(row for row in load(args.constructor/'inputs.json.gz')
               if row['name']=='postallocator-explicit-caller-groups-ordinary')
    for c in cases.values():
        c.update(entry=ctor.POST,native_fsnode_storage=False)
        c['blocks'].extend(b for b in raw['blocks'] if b['address']!=ctor.STACK)
        c['registers'][0] = ctor.NODE
    built,cells = stage('new-node',ctor.END,init,ctor.reference)
    assert value(cells,SP+0x28)==ctor.NODE and value(cells,SP+0x38)==VP
    for a,c in cases.items():
        x = resume(c,a,built[a],ctor.END)
        if a=='C':
            x[26] = built[a]['result']['fsnode']
    sized,_ = stage('name-length',INIT)
    for a,c in cases.items():
        x = resume(c,a,sized[a],INIT)
        if a=='C':
            r = sized[a]['result']
            x[0],x[1] = r['params'],r['value']
            x[27],x[28],x[30] = x[1],x[0],B+0xa708f08
        assert x[:2]==[TABLE,23]
    caller = {a:list(c['registers']) for a,c in cases.items()}
    missing = (B+0x7ad5e74,2)
    for name,pc,address,size in [('descriptor-request',0xa8163ec,NAME_DESC,16),
                                 ('name-request',0xa81643c,NAME_DATA,24)]:
        requests,_ = stage(name,B+0x8026c78,xf,fields.reference,missing)
        for a,c in cases.items():
            allocation(c,a,requests[a],B+pc,address,size)
    area,cells = stage('name-storage',B+0xa708f08,xf,fields.reference)
    assert value(cells,ACCOUNT)==0x1a8+16+24
    for a,c in cases.items():
        resume(c,a,area[a],B+0xa708f08)
        if a=='C':
            c['registers'] = caller[a]
    args_in,_ = stage('name-arguments',fields.ENTRY)
    for a,c in cases.items():
        x = resume(c,a,args_in[a],fields.ENTRY)
        if a=='C':
            r = args_in[a]['result']
            x[:5] = [r['params'],4,2,x[23],x[27]]
            x[22],x[28],x[30] = r['source_inode'],SP+0x27,B+0xa708f28
        assert x[:5]==[TABLE,4,2,outer.NAME,23]
    appended,cells = stage('name-append',B+0xa708f28,xf,fields.reference)
    assert [value(cells,TABLE+i,2) for i in (0,2,4,6)]==[1,4,24,24]
    assert value(cells,NAME_DESC,4)==0x00170204
    assert bytes(cells[NAME_DATA+j] for j in range(24))==b'com.apple.ResourceFork\0\0'
    for a,c in cases.items():
        resume(c,a,appended[a],B+0xa708f28)
    repeat,cells = stage('reload-id',outer.QUERY)
    assert value(cells,ctor.NODE+0x128)==ctor.NODE+0x120
    for a,c in cases.items():
        x = resume(c,a,repeat[a],outer.QUERY)
        if a=='C':
            x[26] = repeat[a]['result']['value']
        assert x[22]==INODE and x[26]==c['id_input']
    ready,cells = stage('second-lookup',outer.READY,cache,outer.query_reference)
    assert value(cells,THREAD+0x204,4)==0
    assert read_access(ready['C'],0xa708da8)==VP
    assert read_access(ready['C'],0xa79b824)==read_access(ready['C'],0xa79b8e8)
    for a,c in cases.items():
        resume(c,a,ready[a],outer.READY)
    call,cells = stage('inner-call',B+0xa7090b4)
    x = call['target']['frame']['x']
    assert [x[i] for i in (19,20,22,23,25,27,28)]==[
        cases['C']['id_input'],outer.VOLUME,SP+0x38,output.OUTPUT,prepare.SOURCE,SP+0x28,SP+0x27]
    assert call['C']['result']['value']==x[23]
    assert value(cells,SP+0x28)==ctor.NODE and value(cells,SP+0x38)==VP
    save(out/'checks.json',dict(name_length=23,stored_bytes=24,account=value(cells,ACCOUNT),
        source_id=hex(x[19]),node=hex(ctor.NODE),empty_vnode=hex(VP),output=hex(x[23]),
        stop=hex(call['target']['stop']),native_allocations=False))


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel',type=Path,default=select.KERNEL)
    parser.add_argument('--parent',type=Path,default=LIVE/'apfs-outer-lookup/resource')
    parser.add_argument('--prefix',type=Path,default=LIVE/'vnode-mount-handoff/prefix')
    parser.add_argument('--constructor',type=Path,default=LIVE.parent/'apfs-fsnode-initialize')
    parser.add_argument('--output',type=Path,default=LIVE/'apfs-outer-name')
    run(parser.parse_args())
