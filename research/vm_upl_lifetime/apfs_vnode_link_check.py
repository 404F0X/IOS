"""Restore the APFS caller ABI after the first successful VREG creation."""
import argparse
from pathlib import Path

import apfs_name_select_check as select
from apfs_name_handoff_check import produced_bytes
from apfs_name_select_check import (
    B, KC, WSP, ctor, prepare, prior, compressed, load, save, memory, value, put,
)
from vnode_mount_handoff_check import ACTORS, MOUNT_STACK
from vnode_ubc_initialize_check import LIVE
from vnode_ubc_complete_check import RETURN

END = B+0xa709694


def inputs(args, actor):
    c = load(args.parent/f'{actor}-input.json.gz')
    old = load(args.parent/f'{actor}.json.gz')
    assert old['stop'] == RETURN and not old['status']
    prefix = args.mount/'prefix'
    before = load(prefix/f'{actor}-writeback.json.gz')
    if actor == 'target':
        frame = old['frame']
        x = list(frame['x'])
        x[26],x[28] = before['frame']['x'][26],before['frame']['x'][28]
        c.update(sp=frame['sp'],initial_q=frame['q'],initial_nzcv=frame['nzcv'] << 28)
    else:
        x = [0]*31
        x[0] = old['result']['value']
        x[28] = before['result']['node']
        x[26] = x[28]+0xa0
        c['sp'] = load(prefix/'C-input.json.gz')['sp']
    # The earlier name-selection ABI omitted the outer X4 -> X22 carrier.
    # Supply the same caller-owned empty-vnode slot as the APFS prologue.
    x[22] = prepare.OUT
    assert x[26] == x[28]+0xa0 and c['sp'] == WSP
    c.update(entry=RETURN,registers=x,blocks=old['blocks'],return_sentinel=END,
             name='APFS-VREG-backlink',caller_carriers='X22 explicit original X4, X26/X28 from own resource_params')
    empty = load(prefix/f'{actor}-input.json.gz')
    original = value(memory(empty['blocks']),empty['registers'][3])
    ctor.add(c,x[22],8)
    put(c,x[22],original)
    # Both constructor stores straddle the back-pointer field.
    folder = args.constructor/'C' if actor == 'C' else args.constructor
    proof = produced_bytes(folder/f'postallocator-explicit-caller-groups-ordinary-{actor}.json.gz',
                           x[28]+0x1c,16,B+0xa708e50,B+0xa708e54)
    c['blocks'].append(dict(address=x[28]+0x20,data=proof['data'][8:24],source=proof))
    return c


def run(args):
    out = args.output
    out.mkdir(parents=True,exist_ok=True)
    words,decoded = select.source(KC(args.kernel),out,[
        (0xa70949c,0xa7094a0), (0xa709674,0xa709694), (0x81d1cc0,0x81d1ccc)])
    cases = {actor:inputs(args,actor) for actor in ACTORS}
    for actor,c in cases.items():
        compressed(out/f'{actor}-input.json.gz',c)
    t = prior.raw(cases['target'],words,decoded)
    compressed(out/'target.json.gz',t)
    g = prepare.reference(select.build(out),cases['C'])
    compressed(out/'C.json.gz',g)
    cells,count = select.compare_memory(t,g,(MOUNT_STACK,WSP))
    assert not t['status'] and t['stop'] == g['stop'] == END
    before = memory(cases['C']['blocks'])
    node = g['result']['node']
    vp = value(before,WSP+0xa0)
    assert vp == value(before,prepare.OUT) == g['result']['value'] == t['frame']['x'][26] != 0
    assert value(before,node+0x20) == 0 and value(cells,node+0x20) == vp
    assert value(cells,vp+0xe0) == node and value(cells,vp+0x72,2) == 25
    assert value(cells,WSP+0x30) == node+0xa0
    assert value(cells,WSP+0xa0) == value(cells,prepare.OUT) == 0
    row = dict(words=t['instructions'],accesses=count,stop=hex(END),vnode=hex(vp),fsnode=hex(node),
               tag=value(cells,vp+0x72,2),both_slots_cleared=True,explicit_outer_slot=True)
    save(out/'checks.json',row)
    print(row)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel',type=Path,default=select.KERNEL)
    parser.add_argument('--parent',type=Path,default=LIVE/'vnode-ubc-complete/ordinary')
    parser.add_argument('--mount',type=Path,default=LIVE/'vnode-mount-handoff')
    parser.add_argument('--constructor',type=Path,default=LIVE.parent/'apfs-fsnode-initialize')
    parser.add_argument('--output',type=Path,default=LIVE/'apfs-vnode-link')
    run(parser.parse_args())
