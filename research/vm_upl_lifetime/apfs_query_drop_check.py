"""Follow the outer APFS tree release before the query owner decodes the record."""
import argparse
from pathlib import Path

import apfs_name_select_check as select
import apfs_query_check as query
from apfs_hash_setup_check import ACTORS, B, KC, LIVE
from apfs_name_select_check import THREAD, load, memory, put, save, value
from apfs_query_check import SP, ROOT, REF, WORK

ENTRY, DECODE, CLEANUP = B+0xa79e8cc,B+0xa79e914,B+0xa79e8dc
SPANS = [(0xa79e8cc,0xa79e8dc),(0xa7f2f14,0xa7f3010),(0xa7f316c,0xa7f3178),
         (0xa7f31b8,0xa7f31d8),(0x80282a0,0x80283ec),(0x802878c,0x80287f8),
         (0x802dcbc,0x802dcd4)]


def resume(parent,actor,tree_type,leaf=None):
    c = load(parent/f'{actor}-input.json.gz')
    old = load(parent/f'{actor}.json.gz')
    assert old['stop']==ENTRY and not old['status']
    c.update(entry=ENTRY,blocks=old['blocks'],sp=SP)
    if actor=='target':
        frame = old['frame']
        assert frame['sp']==SP
        c.update(registers=frame['x'],initial_q=frame['q'],initial_nzcv=frame['nzcv']<<28)
    else:
        # Restore the outer caller's callee-saves from its own query entry.
        saved = load((leaf or parent.parent.parent/'apfs-query-leaf')/'descend/C-input.json.gz')
        x = saved['registers']
        x[0] = old['result']['value']
        c.update(registers=x)
    assert c['registers'][26]==ROOT and c['registers'][21]==WORK
    if c.get('shared_source'):
        assert value(memory(c['blocks']),ROOT+0x24,2)==tree_type
    elif tree_type:
        put(c,ROOT+0x24,tree_type,2)
        c.update(explicit_root_type=tree_type)
    return c


def run(args):
    out = args.output
    out.mkdir(parents=True,exist_ok=True)
    lib = query.build(out)
    words = select.source(KC(args.kernel),out,SPANS)
    rows = {}
    shared = load(args.parent/'success/C-input.json.gz').get('shared_source',False)
    paths = [('success','success',13,DECODE)] if shared else [
        ('inherited','success',0,B+0x802dcd0),('success','success',13,DECODE),('short','short',13,CLEANUP)]
    for name,parent,tree_type,end in paths:
        cases = {a:resume(args.parent/parent,a,tree_type,getattr(args,'leaf',None)) for a in ACTORS}
        pair,m = query.stage(out,name,cases,words,lib,end,missing=None if tree_type else (0xfa,2))
        thread_id = value(m,THREAD+0x4a0,4)
        assert thread_id and value(m,THREAD+0x204,4)==1
        for result in pair.values():
            writes = [int.from_bytes(bytes.fromhex(data),'little')
                      for op,pc,addr,n,data in result['accesses'] if op=='w' and addr==REF]
            assert writes==([thread_id,0] if tree_type else [thread_id])
        assert B+0x80283d0 in pair['target']['trace']
        if tree_type:
            expected = 34 if end==CLEANUP else 0
            assert pair['target']['frame']['x'][24]==pair['C']['result']['value']==expected
        rows[name] = dict(stop=hex(end),ref_writes=writes,root_type=tree_type)
    save(out/'checks.json',rows)


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--leaf',type=Path,help='same-side query leaf root (contains descend/)')
    parser.add_argument('--kernel',type=Path,default=select.KERNEL)
    parser.add_argument('--parent',type=Path,default=LIVE/'apfs-query-return')
    parser.add_argument('--output',type=Path,default=LIVE/'apfs-query-drop')
    run(parser.parse_args())
