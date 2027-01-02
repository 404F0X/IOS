"""Carry each APFS name-selection actor through snprintf and into vnode parameters."""
from pathlib import Path
import argparse
import copy
import apfs_name_select_check as select
import apfs_resource_name as formatter
from apfs_name_select_check import (
    B, WSP, FP, SOURCE, SCRATCH, THREAD, WRITEBACK, ctor, prior, prepare,
    load, compressed, value, put, save,
)

OPS = B + 0xae14880
MOUNT = B + 0x17b80000
ROOT = select.OUTPUT.parent / 'apfs-name-handoff'


def produced_bytes(path, address, length, first_pc, last_pc):
    """Project the producer's writes only, requiring every consumed byte."""
    cells, writers = {}, []
    for mode, pc, a, width, data in load(path)['accesses']:
        if mode != 'w' or pc < first_pc or pc > last_pc:
            continue
        if address <= a and a + width <= address + length:
            cells.update(enumerate(bytes.fromhex(data), a))
            writers.append([pc, a, width, data])
    return dict(address=address, data=bytes(cells[address+i] for i in range(length)).hex(),
                source=str(path), writers=writers)


def dependencies(q, actor):
    base = Path('C') if actor == 'C' else Path()
    ops = q / 'vfs-vnode-ops-initialize' / base / f'apfs-registration-{actor}.json.gz'
    lock = q / 'apfs-fsnode-initialize' / base / f'postallocator-explicit-caller-groups-ordinary-{actor}.json.gz'
    return [produced_bytes(ops, OPS, 8, B + 0x81d0458, B + 0x81d0458),
            produced_bytes(lock, ctor.NODE + 0xa0, 16, B + 0x802d36c, B + 0x802d378)]


def writeback_input(c, blocks, frame, deps):
    assert frame['pc'] == WRITEBACK and frame['sp'] == WSP
    assert frame['x'][24:27] == [SCRATCH, select.INODE, WSP + 0xf0]
    assert frame['x'][28:30] == [ctor.NODE, FP]
    z = copy.deepcopy(c)
    z.update(entry=WRITEBACK, registers=frame['x'], initial_nzcv=frame['nzcv'] << 28,
             initial_q=frame['q'], blocks=copy.deepcopy(blocks), return_sentinel=ctor.END,
             producer_writes=deps, software_mount=MOUNT, software_thread=THREAD)
    ctor.add(z, SOURCE, 0x100)
    put(z, SOURCE + 0xd8, MOUNT)
    ctor.add(z, THREAD, 0x500)
    put(z, THREAD + 0x4a0, 0xa1b2c3d4, 4)
    for dep in deps:
        z['blocks'].append(dict(address=dep['address'], data=dep['data']))
    return z


def writeback(folder, lib, words, decoded, inputs, expected):
    for actor, z in inputs.items():
        compressed(folder / f'{actor}-writeback-input.json.gz', z)
    t = prior.raw(inputs['target'], words, decoded)
    compressed(folder / 'target-writeback.json.gz', t)
    g = prepare.reference(lib, inputs['C'])
    compressed(folder / 'C-writeback.json.gz', g)
    # Only the lock helper's private register saves are outside the C contract.
    cells, count = select.compare(t, g, (WSP - 0x30, WSP))
    assert t['stop'] == B + 0x81a9158 and t['frame']['x'][:4] == [0, 0x58, WSP+0xf0, WSP+0xa0]
    assert g['result']['prepared'] and g['result']['vtype'] == 1
    assert value(cells, WSP + 0xf0) == MOUNT and value(cells, WSP + 0xf8, 4) == 1
    assert value(cells, WSP + 0x110) == ctor.NODE
    assert value(cells, WSP + 0x118) == value(cells, OPS)
    assert value(cells, WSP + 0x138) == FP - 0xb0
    assert value(cells, FP - 0x98) == value(cells, FP - 0x88) == SCRATCH
    assert value(cells, FP - 0x90, 4) == 1024 and value(cells, FP - 0x80, 4) == len(expected)
    assert bytes(cells[SCRATCH+i] for i in range(len(expected)+1)) == expected + b'\0'
    assert value(cells, ctor.NODE + 0xac, 4) == value(cells, THREAD + 0x4a0, 4)
    assert value(cells, THREAD + 0x204, 4) == 1
    return dict(name=expected.decode(), length=len(expected), writeback_words=t['instructions'],
                writeback_accesses=count, ops=hex(value(cells, OPS)), vtype=1, pending=hex(t['stop']))


def format_input(case, selected, template, actor, expected):
    """Preserve defined call inputs; initialize scratch CPU state identically."""
    if actor == 'target':
        call = selected['pending'][-1]
        saved = selected['frame']['x'][19:30]
    else:
        call = selected['result']['pending']
        saved = case['registers'][19:30]
        saved[24 - 19] = call['arguments'][0]
    registers = list(call['arguments'][:3]) + [0] * 16 + saved + [call['return_pc']]
    blocks = copy.deepcopy(selected['blocks'])
    keep = {formatter.GUARD, *(row['address'] for row in template['constants'])}
    blocks.extend(b for b in template['blocks'] if b['address'] in keep)
    return dict(name=case['name'], entry=call['target'], sp=case['sp'], stop_pc=call['return_pc'],
                blocks=blocks, registers=registers, initial_nzcv=0, initial_q=bytes(512).hex(),
                expected=expected.hex(), APFS_caller_connected=True, actual_main=False,
                software_canary=template['software_canary'], constants=template['constants'],
                architecture=template['architecture'], function_ABI=True,
                writable=[[SCRATCH, SCRATCH + 0x400], [ctor.STACK, WSP]],
                normalized='X3-X18, SIMD and flags are volatile at this function ABI')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel', type=Path, default=select.KERNEL)
    p.add_argument('--selection', type=Path, default=select.OUTPUT)
    p.add_argument('--source-map', type=Path, default=formatter.SOURCE_MAP)
    p.add_argument('--q', type=Path, default=Path('../..'))
    p.add_argument('--output', type=Path, default=ROOT)
    args = p.parse_args()
    out = args.output
    out.mkdir(parents=True, exist_ok=True)
    k, library, words, ops, _ = formatter.build(args.kernel, args.source_map, out)
    template = formatter.cases(k)[0]
    lib = select.build(out)
    code, decoded = select.source(k, out, [(0xa709414, 0xa70949c), (0x81d0fb0, 0x81d0fd8),
                                           (0x802dc10, 0x802dcbc)])
    actors = ('target', 'C')
    deps = {actor: dependencies(args.q, actor) for actor in actors}
    rows = []
    for name, basename in [('no-fields', 'NO-NAME'), ('aligned-utf8', '笔记.txt')]:
        folder = out / name
        folder.mkdir(exist_ok=True)
        origin = args.selection / name
        c = load(origin / 'input.json.gz')
        expected = (basename + '/..namedfork/rsrc').encode()
        inputs = {}
        for actor in actors:
            selected = load(origin / f'{actor}.json.gz')
            inputs[actor] = format_input(c, selected, template, actor, expected)
        assert inputs['target'] == inputs['C']
        compressed(folder / 'format-input.json.gz', inputs['target'])
        target = formatter.original(inputs['target'], words, ops)
        compressed(folder / 'target-format.json.gz', target)
        own = formatter.reference(library, inputs['C'], words)
        compressed(folder / 'C-format.json.gz', own)
        check = formatter.compare(inputs['target'], target, own, folder)
        returns = {'target':target, 'C':own}
        write_inputs = {actor:writeback_input(c, result['blocks'], result['frame'], deps[actor])
                        for actor, result in returns.items()}
        row = writeback(folder, lib, code, decoded, write_inputs, expected)
        rows.append(dict(formatter=check, **row))
    result = dict(status='PASS_APFS_NAME_TO_VNODE_INITIALIZE_CALL', rows=rows,
                  native_metadata=False, native_empty_vnode=False, entry=hex(select.SELECT))
    save(out / 'checks.json', result)
    print(result)


if __name__ == '__main__':
    main()
