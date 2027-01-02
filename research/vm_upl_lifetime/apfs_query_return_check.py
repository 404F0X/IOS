"""Return the ResourceFork leaf read to the query owner, preserving the outer reference."""
import argparse
from pathlib import Path

import apfs_name_select_check as select
import apfs_query_check as query
from apfs_hash_setup_check import ACTORS, B, KC, LIVE
from apfs_name_select_check import THREAD, load, memory, put, save, value
from apfs_query_check import SP, ROOT, REF

ENTRY, END = B+0xa7e1014,B+0xa79e8cc
SPANS = [(0xa7e1014,0xa7e1064),(0x802e72c,0x802e8e0),(0xa7f2f14,0xa7f2f7c),
         (0xa7f31b8,0xa7f31d8),(0x80282a0,0x80283ec)]


def resume(parent,actor,identifier):
    c = load(parent/f'{actor}-input.json.gz')
    old = load(parent/f'{actor}.json.gz')
    assert old['stop']==ENTRY and not old['status']
    c.update(entry=ENTRY,blocks=old['blocks'],sp=SP-0x80)
    if actor=='target':
        frame = old['frame']
        assert frame['sp']==c['sp']
        c.update(registers=frame['x'],initial_q=frame['q'],initial_nzcv=frame['nzcv']<<28)
    else:
        x = c['registers']
        x[0] = old['result']['value']
        x[19],x[26] = x[26],x[23]
        x[28] = value(memory(c['blocks']),c['sp']+0x18)
    assert c['registers'][19]==c['registers'][28]==ROOT
    if identifier:
        put(c,ROOT+0x70,identifier,8)
        c.update(explicit_leaf_identifier=identifier)
    return c


def run(args):
    out = args.output
    out.mkdir(parents=True,exist_ok=True)
    lib = query.build(out)
    words = select.source(KC(args.kernel),out,SPANS)
    rows = {}
    success = {a:resume(args.parent/'read',a,0) for a in ACTORS}
    shared = bool(success['C'].get('shared_source'))
    assert all(bool(c.get('shared_source'))==shared for c in success.values())
    variants = [('success','read',0,0)]
    if not shared:
        variants.extend([('hint','read',0x13579,0),('short','short',0x13579,34)])
    for name,parent,identifier,error in variants:
        cases = success if name=='success' else {a:resume(args.parent/parent,a,identifier) for a in ACTORS}
        slot = cases['C']['registers'][26]
        assert slot and cases['target']['registers'][26]==slot
        before = value(memory(cases['C']['blocks']),slot,16)
        result,m = query.stage(out,name,cases,words,lib,END)
        assert result['target']['frame']['sp']==SP
        assert result['target']['frame']['x'][0]==result['C']['result']['value']==error
        assert value(m,slot,16)==(before if error else identifier+(ROOT<<64))
        assert value(m,ROOT+0xb8,2)==0 and value(m,THREAD+0x204,4)==1
        assert value(m,REF)==1<<40
        rows[name] = dict(error=error,hint=[hex(value(m,slot)),hex(value(m,slot+8))],
                          readers=0,thread_locks=1,outer_refs=1)
    save(out/'checks.json',dict(stop=hex(END),results=rows,
                               shared_source=shared))


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel',type=Path,default=select.KERNEL)
    parser.add_argument('--parent',type=Path,default=LIVE/'apfs-query-leaf')
    parser.add_argument('--output',type=Path,default=LIVE/'apfs-query-return')
    run(parser.parse_args())
