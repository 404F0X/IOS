"""Return decoded attributes to the original vnode constructor after both frees."""
import argparse
from pathlib import Path

import apfs_name_select_check as select
import apfs_outer_lookup_check as outer
import apfs_query_check as query
import apfs_query_decode_check as decode
import apfs_release_check as release
import apfs_workspace_release_check as workspace
from apfs_hash_setup_check import ACTORS, B, KC, LIVE
from apfs_name_select_check import THREAD, ctor, load, memory, prepare, put, save, value
from apfs_outer_key_check import FP, INNER, QUERY_SP
from apfs_query_check import SP, WORK, data

RELEASE = B+0xa79e73c
PUBLISH = B+0xa79e76c
ERROR = B+0xa79e794
DECISION = B+0xa70938c
SPANS = workspace.SPANS+[(0xa79e92c,0xa79e950),(0xa79e73c,0xa79e76c)]
SPANS += release.SPANS[2:5]+[(0x7fc0cfc,0x7fc0d28)]+data.DECIDE


def resume(parent,actor,entry,sp):
    c = load(parent/f'{actor}-input.json.gz')
    old = load(parent/f'{actor}.json.gz')
    assert old['stop']==entry and not old['status']
    c.update(entry=entry,blocks=old['blocks'],sp=sp)
    if actor=='target':
        frame = old['frame']
        assert frame['sp']==sp
        c.update(registers=frame['x'],initial_q=frame['q'],initial_nzcv=frame['nzcv']<<28)
    elif 'frame' in old:
        # A C return epilogue has restored its caller's entire saved frame.
        frame = old['frame']
        assert frame['sp']==sp and frame['pc']==entry
        c['registers'] = frame['x']
    else:
        c['registers'][0] = old['result']['value']
    return c


def workspace_case(parent,actor):
    c = resume(parent,actor,decode.END,SP)
    c.update(opaque_return_pac=True,unicorn_cpu_model=3,boundaries=[],
             cpu_profile=dict(dczid_el0=4,zva_el1_allowed=True,native_observation=False))
    workspace.inventory(c,False)
    return c


def key_case(args,parent,actor,k):
    c = resume(parent,actor,RELEASE,QUERY_SP)
    if actor=='C':
        x = load(args.key/'query-key/C-input.json.gz')['registers']
        x[27],x[0] = x[0],c['registers'][0]
        c.update(registers=x)
    x = c['registers']
    assert (x[23],x[24],x[27])==(22,47,data.KEY)
    # Include the key in the slab range left by workspace release.
    put(c,B+0x79d3ab0,data.KEY)
    if c.get('stocked_query'):
        release.check_stocked_zone(memory(c['blocks']),2,data.KEY,48)
    else:
        # Older callers supplied 47 bytes without a charged zone slot.
        ctor.add(c,data.KEY+47,1,0xcc)
        root = value(memory(c['blocks']),B+0x79d3b18) if c.get('shared_source') else workspace.META_ROOT
        release.zone(c,root,2,data.KEY,48)
    for addr,n in [(B+0x7f70fc8,4),(B+0x7f70f88,8),(decode.HEAP,8),(decode.HEAP+0x10,1)]:
        if not any(b['address']==addr for b in c['blocks']):
            decode.declare(c,k,addr,n)
    c.update(explicit_key_slot_size=48,native_zone_inventory=False)
    return c


def publish_case(args,actor):
    c = resume(args.output/'key',actor,PUBLISH,QUERY_SP)
    if actor=='C':
        # The decision component consumes restored constructor registers.
        saved = load(args.key/'query-request/C-input.json.gz')
        call = load(args.key/'query-request/C.json.gz')
        x = saved['registers']
        x[24] = data.read_access(call,0xa709294)
        x[25] = data.read_access(call,0xa709190)
        x[28] = data.read_access(call,0xa709128)
        x[20] = c['registers'][0]
        c.update(registers=x)
    return c


def run(args):
    out = args.output
    out.mkdir(parents=True,exist_ok=True)
    k = KC(args.kernel)
    words = select.source(k,out,SPANS)
    cases = {a:workspace_case(args.parent,a) for a in ACTORS}
    m,row = workspace.stage(out,'workspace',cases,words,workspace.build(out),stack_pcs={B+0xa79e940})
    charge = cases['C'].get('mount_charge',0)
    success_only = cases['C'].get('shared_source',False)
    assert row['zva']==71 and value(m,data.ACCOUNT)==charge+1630
    assert not any(m[WORK+j] for j in range(query.SIZE))
    assert value(m,workspace.FREE_SLOTS)==WORK
    decode.check_record(m,data.RECORD)
    lib = release.build(out)
    paths = [('key',out/'workspace',PUBLISH,1583,0)]
    if not success_only:
        paths.append(('short-key',args.short,ERROR,1488,34))
    for name,parent,end,total,error in paths:
        cases = {a:key_case(args,parent,a,k) for a in ACTORS}
        pair,m = outer.stage(out,name,cases,words,lib,release.reference,end,
                             private_end=INNER,retired_stack=(INNER,ctor.SP-0x60))
        assert pair['target']['frame']['x'][20]==pair['C']['result']['value']==error
        assert value(m,data.ACCOUNT)==charge+total and value(m,release.free.SLOTS+0x2000)==data.KEY
        assert not any(m[data.KEY+j] for j in range(48))
        for actor,c in cases.items():
            if c.get('stocked_query'):
                release.check_stocked_zone(memory(pair[actor]['blocks']),2,data.KEY,48,returned=True)
        assert value(m,FP-0x68)==0
        if not error:
            decode.check_record(m,data.RECORD)
    cases = {a:publish_case(args,a) for a in ACTORS}
    pair,m = outer.stage(out,'publish',cases,words,select.build(out),prepare.reference,DECISION,
                         private_end=INNER,stack_pcs={B+0xa79e76c},retired_stack=(INNER,ctor.SP-0x60))
    assert pair['target']['frame']['sp']==INNER
    assert pair['target']['frame']['x'][27]==pair['C']['result']['value']==data.RECORD
    assert value(m,FP-0x68)==data.RECORD and value(m,THREAD+0x204,4)==1
    decode.check_record(m,data.RECORD)
    checks = dict(stop=hex(DECISION),record=hex(data.RECORD),charged=value(m,data.ACCOUNT),
                  slot_bytes=[48,96],native_zone_inventory=False)
    if not success_only:
        checks.update(short_error=34,short_charged=1488)
    if cases['C'].get('shared_source'):
        checks.update(shared_source=True,mount_charge=charge)
    save(out/'checks.json',checks)


if __name__=='__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-query-decode/record')
    p.add_argument('--short',type=Path,default=LIVE/'apfs-workspace-release/cached')
    p.add_argument('--key',type=Path,default=LIVE/'apfs-outer-key')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-query-publish')
    run(p.parse_args())
