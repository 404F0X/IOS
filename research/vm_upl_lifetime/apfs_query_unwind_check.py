"""Return the original resource query's scratch, record and both caller frames."""
import argparse
import ctypes as C
from pathlib import Path

import apfs_name_select_check as select
import apfs_outer_lookup_check as outer
import apfs_query_decode_check as decode
import apfs_release_check as release
import apfs_vnode_return_check as returns
from apfs_hash_setup_check import ACTORS, B, Bus, KC, LIVE, U
from apfs_name_select_check import SCRATCH, THREAD, ctor, load, memory, prepare, put, save, value
from apfs_outer_key_check import FP
from apfs_query_check import free
from apfs_query_register_check import INNER, NODE, RETIRED, VP, data, output, resume, stage

FREE_RECORD = B+0x18e00000
INNER_RETURN = B+0xa708de4
SCRATCH_INDEX = 11
SPANS = release.SPANS+returns.SPANS[3:]


def inputs(args,a,k):
    c = resume(args.parent,a,release.START,INNER)
    m = memory(c['blocks'])
    scratch = c.get('reused_scratch',SCRATCH)
    decode.check_record(m,data.RECORD,slot=FP-0x68)
    assert c['registers'][24]==data.RECORD and value(m,INNER+0x78)==scratch
    assert value(m,decode.CACHE+0x10)==0 and value(m,decode.ZONE+0x34,2)==96
    assert value(m,decode.HEAP+0x16,2)==decode.ZONE_START
    for addr,n in [(B+0xa79df08,4),(B+0x7f70bb8,4),(B+0x7f70b78,8)]:
        decode.declare(c,k,addr,n)
    # Extend the explicit slab range to the previously supplied scratch.
    root = value(m,B+0x79d3b18)
    put(c,B+0x79d3ab0,min(scratch,value(m,B+0x79d3ab0)))
    if c.get('stocked_query'):
        release.check_stocked_zone(m,SCRATCH_INDEX,scratch,1024,
                                   allocations=2 if c.get('reused_scratch') else 1,
                                   swapped=bool(c.get('reused_scratch')))
        release.check_stocked_zone(m,2,data.KEY,48,returned=True)
    else:
        release.zone(c,root,SCRATCH_INDEX,scratch,1024)
    # Keep the allocation's original counter, empty allocation magazine
    # and consumed slot. Supply only its missing free-side metadata.
    index = (decode.ZONE-free.ZBASE)//0xc0
    meta = root+((data.RECORD>>14)&0xffffffff)*16
    security = free.SEC+index*4
    for addr,n in [(meta,2),(security,4),(FREE_RECORD,64)]:
        ctor.add(c,addr,n)
    put(c,meta,index,2)
    put(c,security,0x200,4)
    put(c,decode.ZONE+0x30,((1<<32)+95)//96,4)
    put(c,decode.CACHE+0x10,FREE_RECORD)
    c.update(native_zone_inventory=False,scratch_zone_index=decode.ZONE_START+SCRATCH_INDEX,
             opaque_return_pac=True,unicorn_cpu_model=3,boundaries=[],
             cpu_profile=dict(dczid_el0=4,zva_el1_allowed=True,native_observation=False))
    return c


def cleanup(args,k,words):
    out = args.output
    cases = {a:inputs(args,a,k) for a in ACTORS}
    before = memory(cases['C']['blocks'])
    scratch = cases['C'].get('reused_scratch',SCRATCH)
    allocations = 2 if cases['C'].get('reused_scratch') else 1
    def original(c,*w):
        return free.zva_original(c,*w,end=release.END)
    pair,m = outer.stage(out,'cleanup',cases,words,release.build(out),release.reference,
                         release.END,private_end=INNER,retired_stack=RETIRED,original=original)
    assert pair['C']['result']['returned'] and pair['target']['frame']['sp']==INNER
    assert value(m,data.ACCOUNT)==value(before,data.ACCOUNT)-1024-95==536+cases['C'].get('mount_charge',0)
    assert value(m,release.IO_BYTES)==value(before,release.IO_BYTES)-1024==80
    assert value(m,decode.STATS)==value(m,decode.STATS+8)==96
    assert value(m,decode.CACHE+6,2)==1 and value(m,FREE_RECORD)==data.RECORD
    assert value(m,free.STATS+SCRATCH_INDEX*0x100+8)==allocations*1024
    assert value(m,free.CACHE+SCRATCH_INDEX*0x100+6,2)==1
    free_slots = value(m,free.CACHE+SCRATCH_INDEX*0x100+0x10)
    assert value(m,free_slots)==scratch
    for actor,c in cases.items():
        if c.get('stocked_query'):
            cells = memory(pair[actor]['blocks'])
            release.check_stocked_zone(cells,SCRATCH_INDEX,scratch,1024,returned=True,
                                       allocations=allocations,swapped=bool(c.get('reused_scratch')))
            release.check_stocked_zone(cells,2,data.KEY,48,returned=True)
    assert not any(m[p+j] for p,n in [(scratch,1024),(data.RECORD,96)] for j in range(n))
    assert value(m,THREAD+0x1a8,4)==value(m,THREAD+0x204,4)==0


def unwind(args,words):
    out = args.output
    lib = select.build(out)
    lib.apfs_vnode_return_reference.argtypes = [
        C.POINTER(Bus),U,C.POINTER(U),C.POINTER(U),C.c_uint,C.POINTER(prepare.Result)]
    cases = {a:resume(out/'cleanup',a,release.END,INNER) for a in ACTORS}
    slot = cases['C'].get('resource_output',output.OUTPUT)
    outer_return = load(args.outer/'C-input.json.gz')['registers'][30]
    for name,end,sp,caller in [('inner',INNER_RETURN,ctor.SP,args.inner),
                               ('outer',outer_return,ctor.SP+0xa0,args.outer)]:
        pair,m = stage(out,name,cases,words,lib,returns.reference,end)
        for a,c in cases.items():
            expected = load(caller/f'{a}-input.json.gz')['registers']
            if name=='inner':
                expected[30] = INNER_RETURN
            frame = pair[a]['frame']
            assert frame['sp']==sp and frame['x'][0]==0 and frame['x'][19:]==expected[19:]
            c.update(entry=end,registers=frame['x'],sp=sp,blocks=pair[a]['blocks'])
            if a=='target':
                c.update(initial_q=frame['q'],initial_nzcv=frame['nzcv']<<28)
        assert value(m,slot)==VP and value(m,VP+0xe0)==NODE and value(m,NODE+0x20)==VP
        assert value(m,value(m,VP+0x78)+0x20)==value(m,NODE+0xe0)==value(m,NODE+0xf8)==65539
    save(out/'checks.json',dict(errno=0,sp=hex(sp),return_pc=hex(end),vnode=hex(VP),
         restored='X19-X30 from both original frames',record_charge=95,record_slot=96,
         scratch=1024,apfs_bytes=value(m,data.ACCOUNT),io_bytes=value(m,release.IO_BYTES),
         native_zone_inventory=False))


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel',type=Path,default=select.KERNEL)
    parser.add_argument('--parent',type=Path,default=LIVE/'apfs-query-register/release')
    parser.add_argument('--inner',type=Path,default=LIVE/'apfs-outer-name/inner-call')
    parser.add_argument('--outer',type=Path,default=LIVE/'apfs-vnode-return/outer-save')
    parser.add_argument('--output',type=Path,default=LIVE/'apfs-query-unwind')
    args = parser.parse_args()
    args.output.mkdir(parents=True,exist_ok=True)
    k = KC(args.kernel)
    words = select.source(k,args.output,SPANS)
    cleanup(args,k,words)
    unwind(args,words)
