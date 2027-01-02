"""Carry the APFS outer result pointer into the registered vnode handoff."""
import argparse
import ctypes as C
from pathlib import Path

import apfs_name_select_check as select
import apfs_resource_data_check as data
import apfs_hash_lookup_check as lookup
from apfs_hash_setup_check import ACTORS, B, Bus, KC, LIVE, Result, U
from apfs_name_select_check import (
    THREAD, WSP, SOURCE, INODE, ctor, compressed, load, memory, prepare, prior, put, save, value,
)
from vnode_mount_handoff_check import VP, MOUNT_STACK

OUTPUT = B+0x18230000
INNER = ctor.SP-0x210
SPANS = [(0xa708c8c,0xa708cd4),(0xa708db0,0xa708de4),(0xa709054,0xa7090b4),
         (0xa7090c4,0xa7090c8),(0xa709984,0xa709988),(0xa7099a4,0xa7099d8),
         (0xa7094d8,0xa709528),(0x802e900,0x802e934),(0x802e72c,0x802e8ac),
         (0x81d10b0,0x81d10bc),(0x81cd470,0x81cd4a4)]


def outer_args(args,actor):
    source,_ = data.source_case(args.source,actor)
    x = [0]*31
    x[:6] = [SOURCE,prepare.NAME,OUTPUT,source['registers'][21],0,0x543210]
    x[30] = ctor.END
    c = dict(entry=B+0xa708c8c,sp=ctor.SP+0xa0,registers=x,return_sentinel=B+0xa708cd4,
             profile=1,architecture={},initial_q=bytes(512).hex(),initial_nzcv=0,blocks=[],
             caller_input='X2 is an explicit writable slot, with the saved ordinary caller flags')
    ctor.add(c,ctor.STACK,0x4000)
    ctor.add(c,OUTPUT,8,0xcc)
    return c


def next_outer(c,actor,old,entry,sp,end):
    if actor=='target':
        f = old['frame']
        x = list(f['x'])
        assert f['sp']==sp
        c.update(initial_q=f['q'],initial_nzcv=f['nzcv']<<28)
    else:
        x = list(c['registers'])
        if entry==B+0xa708db0:
            x[19],x[20],x[21],x[23],x[24] = old['result']['value'],x[5],x[3],x[1],x[0]
            x[29] = sp+0x90
        else:
            x[23] = old['result']['value']
    if entry==B+0xa708db0:
        x[25],x[26],x[28] = prepare.VOLUME,0x12345,ctor.SP+0x27
    c.update(entry=entry,sp=sp,registers=x,blocks=old['blocks'],return_sentinel=end)


def handoff(args,actor,outer):
    c = load(args.parent/f'{actor}-input.json.gz')
    old = load(args.parent/f'{actor}.json.gz')
    assert old['stop']==B+0xa709984
    _,early = data.source_case(args.source,actor)
    staged = memory(early['blocks'])
    if actor=='target':
        f = old['frame']
        x = f['x']
        assert f['sp']==WSP
        c.update(initial_q=f['q'],initial_nzcv=f['nzcv']<<28)
    else:
        stream = load(args.stream/'C.json.gz')
        x = c['registers']
        x[22] = (data.read_access(stream,0xa709700)>>1)&data.read_access(stream,0xa709708)&1
    c.update(entry=B+0xa709984,registers=x,blocks=old['blocks'],sp=WSP,return_sentinel=B+0xa709528,
             caller_abi='project SP+68 by relative offset, and supply the source inode to vnode backlink')
    assert x[25]==INODE and x[26]==VP and x[22]==0
    # The pre-existing name-selection workspace and outer constructor have
    # different SPs. Project the one live result carrier by frame offset.
    caller = memory(outer['blocks'])
    assert value(caller,INNER+0x68)==OUTPUT and value(caller,OUTPUT)==0
    c['blocks'].append(next(b for b in outer['blocks'] if b['address']==OUTPUT))
    put(c,WSP+0x68,value(caller,INNER+0x68))
    put(c,WSP+0x64,value(staged,WSP+0x64,4),4)
    temporary = value(staged,WSP+0x40)
    assert temporary==ctor.SP+0x28 and value(staged,temporary)==ctor.NODE
    put(c,temporary,value(staged,temporary))
    put(c,INODE+0x20,value(staged,WSP+0x58))
    return c


def run(args):
    out = args.output
    out.mkdir(parents=True,exist_ok=True)
    words = select.source(KC(args.kernel),out,SPANS)
    lib = select.build(out)
    output = lookup.build(out)
    output.apfs_output_vnode_reference.argtypes = [
        C.POINTER(Bus),C.POINTER(U),U,C.c_uint,C.POINTER(Result)]

    def publish(lib,c):
        def component(bus):
            r = Result()
            lib.apfs_output_vnode_reference(C.byref(bus),(U*31)(*c['registers']),c['sp'],7,C.byref(r))
            return r
        return prepare.reference(lib,c,component=component)

    cases = {a:outer_args(args,a) for a in ACTORS}
    rows = []
    for name,entry,sp,end in [('outer',0xa708c8c,ctor.SP+0xa0,0xa708cd4),
                              ('arguments',0xa708db0,ctor.SP,0xa7090b4),
                              ('save',0xa7090c4,INNER,0xa7090c8),
                              ('output',0xa709984,WSP,0xa709528)]:
        folder = out/name
        folder.mkdir(exist_ok=True)
        for a in ACTORS:
            if name=='output':
                cases[a] = handoff(args,a,results[a])
            elif name!='outer':
                next_outer(cases[a],a,results[a],B+entry,sp,B+end)
            compressed(folder/f'{a}-input.json.gz',cases[a])
        t = prior.raw(cases['target'],*words)
        compressed(folder/'target.json.gz',t)
        g = publish(output,cases['C']) if name=='output' else prepare.reference(lib,cases['C'])
        compressed(folder/'C.json.gz',g)
        print(name,t['instructions'],hex(t['stop']),hex(g['stop']),t['strict'],g['strict'])
        if name=='output':
            cells,count = select.compare_memory(t,g,(MOUNT_STACK,WSP))
        else:
            # Only the two sets of callee-save registers are private.
            cells,count = select.compare_memory(t,g,(ctor.SP-0x60,ctor.SP+0xa0),
                stack_pcs={B+pc for pc in (0xa708cb4,0xa708cc8,0xa708cd0,0xa708db0,
                                           0xa708db4,0xa708dc0,0xa708dc4,0xa709098)})
            right = memory(g['blocks'])
            assert all(cells[a]==right[a] for a in range(ctor.SP,ctor.SP+0x40))
        assert not t['status'] and t['stop']==g['stop']==B+end
        results = {'target':t,'C':g}
        rows.append(dict(stage=name,words=t['instructions'],accesses=count,stop=hex(t['stop'])))
    assert value(cells,OUTPUT)==VP and value(cells,ctor.SP+0x28)==0
    assert value(cells,VP+0xe0)==t['frame']['x'][19]==g['result']['value']==ctor.NODE
    assert value(cells,THREAD+0x204,4)+1==value(memory(cases['C']['blocks']),THREAD+0x204,4)
    assert value(cells,ctor.NODE+0xa8,4)==0x420000
    save(out/'checks.json',dict(stages=rows,output=hex(OUTPUT),vnode=hex(VP),fsnode=hex(ctor.NODE),
        constructor_slot_cleared=True,frame_projection=True,explicit_source_backlink=True))


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel',type=Path,default=select.KERNEL)
    parser.add_argument('--parent',type=Path,default=LIVE/'apfs-hash-publish/finish')
    parser.add_argument('--source',type=Path,default=LIVE.parent/'apfs-vnode-prepare')
    parser.add_argument('--stream',type=Path,default=LIVE/'apfs-resource-data/stream/data')
    parser.add_argument('--output',type=Path,default=LIVE/'apfs-vnode-output')
    run(parser.parse_args())
