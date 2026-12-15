"""Resume the first named vnode through VM file-cache policy to APFS."""
import argparse
import ctypes as C
from pathlib import Path

import apfs_name_select_check as select
import vnode_reference_check as vr
import vnode_ubc_initialize_check as ubc
from apfs_name_select_check import (
    B, U, KC, Bus, WSP, THREAD, ctor, prepare, prior, compressed, load, save, memory, value, put,
)
from vnode_mount_handoff_check import ACTORS, MOUNT_STACK, VP
from vnode_ops_initialize_check import section

PROC = B+0x17c00000
RETURN = B+0xa70949c
MODE, TOTAL = B+0x7a67c70, B+0xaba0c00
SPANS = [(0x8090af4,0x8090b88), (0x81a4760,0x81a4818), (0x81a4868,0x81a4870),
         (0x81a4a8c,0x81a4ab0), (0x80bd2c8,0x80bd364), (0x80e9f58,0x80e9fe4),
         (0x802dc10,0x802dcbc), (0x802e72c,0x802e8ac)]


def inputs(k, args, actor, process_flags, thread_flags, *, prefix=None, stack=ubc.SP,
           vnode=VP, return_pc=RETURN):
    parent = args.parent/'vnode-publication'
    c = load(parent/f'{actor}-input.json.gz')
    old = load(parent/f'{actor}.json.gz')
    c.update(entry=B+0x8090af4, blocks=old['blocks'], return_sentinel=return_pc)
    if actor == 'target':
        f = old['frame']
        assert f['pc'] == c['entry']
        c.update(registers=f['x'], sp=f['sp'], initial_q=f['q'], initial_nzcv=f['nzcv']<<28)
    else:
        call = old['result']['pending']
        assert call['target'] == c['entry']
        c['registers'][30] = call['return_pc']
        # 81A9170 clears W4 before the tail branch, 81A3530 saves it in X19.
        c['registers'][19] = 0
        entry = load((prefix or args.mount/'prefix')/'C-input.json.gz')
        c['saved_caller'] = entry['registers'][30]
        assert c['saved_caller'] == return_pc
    assert c['registers'][19] == 0 and c['registers'][21] == vnode and c['sp'] == stack
    if c.get('shared_source'):
        assert value(memory(c['blocks']),THREAD+0x3e0)==vr.TRO
        return c
    fresh = vr.pager_input(k,vr.fresh())
    cells = memory(c['blocks'])
    assert value(cells,THREAD+0x3e0) == 0
    row = vr.META+((vr.TRO>>14)&0xffffffff)*16
    root = value(cells,B+0x79d3b18) if B+0x79d3b18 in cells else None
    for block in fresh['blocks']:
        if block['address'] in (vr.TRO_PAGE,B+0x79d3ac0,B+0x79d8850,B+0x79d3b18,row):
            if root is not None:
                if block['address']==B+0x79d3b18:
                    continue
                if block['address']==row:
                    block = dict(block,address=root+(row-vr.META))
            assert not any(block['address']+i in cells for i in range(len(block['data'])//2))
            c['blocks'].append(block)
    c['thread_ro_input'] = fresh['thread_ro_input']
    if root is not None:
        c['thread_ro_metadata_root'] = root
        c['thread_ro_input'] = dict(c['thread_ro_input'],metadata_row=hex(root+(row-vr.META)))
    c['software_inputs'] = ['thread_ro mapped to the existing VFS thread',
                            'process and uthread rapid-aging flag bytes supplied at context entry']
    ctor.add(c,PROC+0x45a,1,process_flags)
    ctor.add(c,THREAD+0x669,1,thread_flags)
    put(c,THREAD+0x3e0,vr.TRO)
    put(c,vr.TRO,THREAD)
    put(c,vr.TRO+0x18,PROC)
    for a,n in ((MODE,1),(TOTAL,4)):
        raw,proof = section(k,a,n)
        assert not any(a+i in cells for i in range(n))
        c['blocks'].append(dict(address=a,data=raw.hex(),source=proof))
    return c


def reference(lib, c, state):
    result, code = ubc.Result(), U(0xffffffff)
    def component(bus):
        lib.vnode_ubc_complete_reference(C.byref(bus),(U*31)(*c['registers']),c['saved_caller'],
                                        7,C.byref(state),C.byref(code),C.byref(result))
        return result
    g = prepare.reference(lib,c,component=component)
    g['state'] = {key:getattr(state,key) for key,_ in ubc.State._fields_}
    if not result.status:
        g['result'].update(value=code.value,returned=True)
    return g


def run(args):
    out = args.output
    out.mkdir(parents=True,exist_ok=True)
    k = KC(args.kernel)
    words,decoded = select.source(k,out,SPANS)
    lib = ubc.build(out)
    lib.vnode_ubc_complete_reference.argtypes = [
        C.POINTER(Bus), C.POINTER(U), U, C.c_uint, C.POINTER(ubc.State), C.POINTER(U), C.POINTER(ubc.Result)]
    initial = load(args.mount/'C.json.gz')['state']
    rows = []
    for name,proc,thread in [('ordinary',0,0), ('process-aging',0x40,0), ('thread-aging',0,4)]:
        folder = out/name
        folder.mkdir(exist_ok=True)
        cases = {a:inputs(k,args,a,proc,thread) for a in ACTORS}
        for a,c in cases.items():
            c['name'] = name
            compressed(folder/f'{a}-input.json.gz',c)
        t = prior.raw(cases['target'],words,decoded)
        compressed(folder/'target.json.gz',t)
        g = reference(lib,cases['C'],ubc.State(**initial))
        compressed(folder/'C.json.gz',g)
        print(name,t['instructions'],hex(t['stop']),hex(g['stop']),t['strict'],g['strict'],flush=True)
        cells,count = select.compare_memory(t,g,(MOUNT_STACK,WSP))
        assert not t['status'] and t['stop'] == g['stop'] == RETURN
        assert t['frame']['sp'] == WSP and t['frame']['x'][0] == g['result']['value'] == 0
        before = memory(cases['C']['blocks'])
        obj = initial['object']
        assert value(cells,VP+0x78) == initial['ubc'] and value(cells,initial['ubc']+8) == obj
        assert value(cells,VP+0xb8) == value(before,VP+0xb8) != 0
        assert value(cells,MODE,1) == 2 and not value(before,obj+0xac,4)&0x02000000
        assert value(cells,obj+0xac,4) == value(before,obj+0xac,4)|0x02000000
        assert value(cells,TOTAL,4) == value(before,TOTAL,4)+value(before,obj+0x2c,4)
        assert value(cells,obj+0x10) == value(before,obj+0x10)
        assert value(cells,THREAD+0x204,4) == value(before,THREAD+0x204,4)
        assert value(cells,VP+0x54,4) == value(before,VP+0x54,4)|(0x10 if proc or thread else 0)
        assert any(row[1] == B+0x81a4774 for row in t['accesses']) == (not proc)
        rows.append(dict(name=name, words=t['instructions'], accesses=count, caller=hex(t['stop']),
                         return_value=t['frame']['x'][0], flags=hex(value(cells,VP+0x54,4)),
                         object_before=hex(value(before,obj+0xac,4)), object_after=hex(value(cells,obj+0xac,4)),
                         resident_pages=value(cells,obj+0x2c,4), eligible_total=value(cells,TOTAL,4)))
        save(out/'checks.json',dict(stages=rows,function_ABI=True,native_thread_ro=False))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel',type=Path,default=select.KERNEL)
    parser.add_argument('--parent',type=Path,default=ubc.LIVE/'vfs-string-cache')
    parser.add_argument('--mount',type=Path,default=ubc.LIVE/'vnode-mount-handoff')
    parser.add_argument('--output',type=Path,default=ubc.LIVE/'vnode-ubc-complete')
    run(parser.parse_args())
