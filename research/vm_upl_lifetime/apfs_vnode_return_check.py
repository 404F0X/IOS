"""Reconcile both APFS save areas and execute the two ordinary returns."""
import argparse
import ctypes as C
from pathlib import Path

import apfs_name_select_check as select
import apfs_resource_data_check as data
import apfs_vnode_output_check as output
from apfs_hash_setup_check import ACTORS, B, Bus, KC, LIVE, U
from apfs_name_select_check import ctor, load, memory, prepare, put, save, value
from vnode_mount_handoff_check import VP

SPANS = output.SPANS[:3]+[(0xa709840,0xa709864),(0xa708de4,0xa708df4),
                          (0xa708fcc,0xa708fd4),(0xa709008,0xa709044)]


def reference(lib,c):
    x,sp = (U*31)(*c['registers']),U(c['sp'])
    def component(bus):
        r = prepare.Result()
        lib.apfs_vnode_return_reference(C.byref(bus),c['entry'],x,C.byref(sp),7,C.byref(r))
        return r
    g = prepare.reference(lib,c,component=component)
    g['frame'] = dict(x=list(x),sp=sp.value,pc=g['stop'])
    return g


def join(args,a,prologue):
    c = load(args.parent/f'{a}-input.json.gz')
    old = load(args.parent/f'{a}.json.gz')
    assert old['stop']==B+0xa709840 and not old['status']
    if a=='target':
        f = old['frame']
        c.update(registers=f['x'],initial_q=f['q'],initial_nzcv=f['nzcv']<<28)
    c.update(entry=B+0xa709840,sp=output.INNER,blocks=old['blocks'],return_sentinel=B+0xa708de4,
             frame_projection='saved register pairs plus outer flag and cleared vnode slot')
    cells = memory(c['blocks'])
    source = memory(prologue['blocks'])
    # Rejoin the two save areas at the outer constructor SP. Keep the
    # published temporary slot at +28 from the actual handoff.
    for base in (ctor.SP-0x60,ctor.SP+0x40):
        for p in range(base,base+0x60,8):
            assert value(cells,p)==0xcccccccccccccccc
            put(c,p,value(source,p))
    link = load(args.link/f'{a}.json.gz')
    addr, = [p for op,pc,p,n,v in link['accesses'] if op=='w' and pc==B+0xa709680]
    assert addr==prepare.OUT and value(cells,addr)==value(memory(link['blocks']),addr)==0
    assert value(cells,ctor.SP+0x28)==0 and value(cells,output.OUTPUT)==VP
    put(c,ctor.SP+0x27,value(source,ctor.SP+0x27,1),1)
    put(c,ctor.SP+0x38,value(cells,addr))
    return c


def run(args):
    out = args.output
    out.mkdir(parents=True,exist_ok=True)
    words = select.source(KC(args.kernel),out,SPANS)
    lib = select.build(out)
    lib.apfs_vnode_return_reference.argtypes = [
        C.POINTER(Bus),U,C.POINTER(U),C.POINTER(U),C.c_uint,C.POINTER(prepare.Result)]
    cases = {a:output.outer_args(args,a) for a in ACTORS}
    initial = list(cases['C']['registers'])
    outer,_ = data.stage(out,'outer-save',cases,words,lib,B+0xa708cd4)
    for a,c in cases.items():
        output.next_outer(c,a,outer[a],B+0xa708db0,ctor.SP,B+0xa7090b4)
    caller = list(cases['C']['registers'])
    caller[30] = B+0xa708de4
    inner,_ = data.stage(out,'inner-save',cases,words,lib,B+0xa7090b4)
    cases = {a:join(args,a,inner[a]) for a in ACTORS}
    for name,end,sp,expected in [('inner-return',B+0xa708de4,ctor.SP,caller),
                                   ('outer-return',ctor.END,ctor.SP+0xa0,initial)]:
        results,cells = data.stage(out,name,cases,words,lib,end,component=reference)
        for a,c in cases.items():
            frame = results[a]['frame']
            assert frame['sp']==sp and frame['x'][0]==0
            assert frame['x'][19:]==expected[19:]
            c.update(entry=end,registers=frame['x'],sp=sp,blocks=results[a]['blocks'],
                     return_sentinel=ctor.END)
        assert value(cells,output.OUTPUT)==VP and value(cells,VP+0xe0)==ctor.NODE
    save(out/'checks.json',dict(errno=0,sp=hex(sp),return_pc=hex(end),output=hex(output.OUTPUT),
        vnode=hex(VP),fsnode=hex(ctor.NODE),restored='X19-X30 at both returns',projected_frames=True))


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel',type=Path,default=select.KERNEL)
    parser.add_argument('--source',type=Path,default=LIVE.parent/'apfs-vnode-prepare')
    parser.add_argument('--link',type=Path,default=LIVE/'apfs-vnode-link')
    parser.add_argument('--parent',type=Path,default=LIVE/'apfs-release/magazines')
    parser.add_argument('--output',type=Path,default=LIVE/'apfs-vnode-return')
    run(parser.parse_args())
