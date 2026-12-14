"""Consume the APFS-created vnode_fsparam on an explicit empty XNU vnode."""
import argparse
import copy
from pathlib import Path

import apfs_name_select_check as select
from apfs_name_handoff_check import ROOT, OPS
from apfs_name_select_check import (
    B, KC, WSP, ctor, prepare, prior, load, put, compressed, save, value,
)

VNODE = B + 0x17b90000
END = B + 0x81a3fa0


def entry(folder, actor):
    c = load(folder / f'{actor}-writeback-input.json.gz')
    result = load(folder / f'{actor}-writeback.json.gz')
    call = result['pending'][-1] if actor == 'target' else result['result']['pending']
    assert call['target'] == B + 0x81a9158 and call['return_pc'] == B + 0xa70949c
    x = call['arguments'][:4] + [0] * 26 + [call['return_pc']]
    c.update(entry=call['target'], registers=x, initial_q=bytes(512).hex(), initial_nzcv=0,
             blocks=copy.deepcopy(result['blocks']), return_sentinel=END,
             provenance='vnode_initialize ABI using this actor’s APFS arguments; explicit empty vnode, VL_DEAD set',
             native_empty_vnode=False)
    ctor.add(c, VNODE, 0x100, 0xcc)
    put(c, x[3], VNODE)
    put(c, VNODE + 8, 0, 8)
    put(c, VNODE + 0x58, 0x10, 2)
    return c


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel', type=Path, default=select.KERNEL)
    p.add_argument('--parent', type=Path, default=ROOT)
    p.add_argument('--output', type=Path, default=ROOT.parent / 'apfs-vnode-publish')
    args = p.parse_args()
    out = args.output
    out.mkdir(parents=True, exist_ok=True)
    lib = select.build(out)
    words, decoded = select.source(KC(args.kernel), out, [
        (0x81a9158, 0x81a9184), (0x81a350c, 0x81a3574), (0x81a359c, 0x81a35a8),
        (0x81a3614, 0x81a3654), (0x81a3f80, 0x81a3fa0)])
    rows = []
    for name in ('no-fields', 'aligned-utf8'):
        folder = out / name
        folder.mkdir(exist_ok=True)
        t_input, c_input = [entry(args.parent / name, actor) for actor in ('target', 'C')]
        compressed(folder / 'target-input.json.gz', t_input)
        compressed(folder / 'C-input.json.gz', c_input)
        t = prior.raw(t_input, words, decoded)
        compressed(folder / 'target.json.gz', t)
        g = prepare.reference(lib, c_input)
        compressed(folder / 'C.json.gz', g)
        cells, accesses = select.compare_memory(t, g, (WSP - 0xf0, WSP))
        assert not t['status'] and t['stop'] == g['stop'] == END
        assert not g['result']['returned'] and g['result']['prepared']
        assert value(cells, WSP + 0xa0) == 0
        assert value(cells, VNODE + 8) == value(cells, VNODE + 0x58, 2) == 0
        assert value(cells, VNODE + 0xd0) == value(cells, OPS)
        assert value(cells, VNODE + 0x70, 2) == 1
        assert value(cells, VNODE + 0xe0) == ctor.NODE
        rows.append(dict(name=name, words=t['instructions'], accesses=accesses,
                         v_op=hex(value(cells, OPS)), v_type=1, v_data=hex(ctor.NODE), stop=hex(END)))
    result = dict(status='PASS_XNU_VNODE_FIELDS_PUBLISHED', rows=rows,
                  native_empty_vnode=False, vnode_initialize_returned=False)
    save(out / 'checks.json', result)
    print(result)


if __name__ == '__main__':
    main()
