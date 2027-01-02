"""M4 VREG creation: UBC, vnode pager and named VM-object association."""
import argparse
import ctypes as C
from pathlib import Path
import subprocess
from types import SimpleNamespace

import apfs_name_select_check as select
from apfs_name_select_check import (
    B, KC, U, Bus, WSP, ctor, prepare, prior, compressed, load, memory, put, save, value,
)
from apfs_vnode_publish_check import END, VNODE
from apfs_name_handoff_check import MOUNT
from vnode_ops_initialize_check import format8_members, section

HERE = Path(__file__).resolve().parent
LIVE = select.OUTPUT.parent
UBC, PAGER, OBJECT = [B + offset for offset in (0x17ba0000, 0x17bb0000, 0x17bc0000)]
SP = WSP - 0xf0
STAGES = [
    ('vreg', END, 0, 0, 0, 0x84aed38, 0x7a852a8, 8),
    ('ubc', B+0x84aed48, UBC, 0x100, 0, 0x84aed80, 0x79d6500, 8),
    ('pager', B+0x84aed90, PAGER, 0x20, 0xcc, 0x80eef6c, 0x79d68a0, 8),
    ('object', B+0x80eef7c, OBJECT, 0x100, 0xcc, 0x81a4014, MOUNT-B+0x928, 1),
]
SPANS = [
    (0x81a3fa0, 0x81a401c), (0x84aecd4, 0x84aedfc), (0x84aee64, 0x84aeea8),
    (0x80efc34, 0x80efd3c), (0x80eeecc, 0x80ef264), (0x80aac94, 0x80aad3c),
    (0x80aad90, 0x80aadc0), (0x80bcd3c, 0x80bcec4), (0x80e9f58, 0x80e9fe4),
    (0x802dc10, 0x802dcbc), (0x802e72c, 0x802e8ac),
]
# Include every non-spill access to a local in the ordered comparison.
STACK_PCS = {B + pc for pc in (0x84aed0c, 0x84aed10, 0x80efc4c, 0x80aacb4,
                               0x80bcdfc, 0x80bce00, 0x80efd14, 0x84aeddc, 0x84aee74)}


class State(C.Structure):
    _fields_ = [(name, U) for name in 'vnode params stack filesize ubc pager object object_size'.split()]


class Result(C.Structure):
    _fields_ = [('pending', prepare.Call)] + [(name, U) for name in
        'stop missing width reads writes actions'.split()] + [('status', C.c_uint), ('ubc_returned', C.c_uint)]


def build(out):
    sources = ['vnode_ubc_initialize', 'vnode_reference', 'object_lock', 'object_unlock', 'abort_finish',
               'abort_range', 'error_completion', '../vm_bootstrap/object_initialize',
               'mount_initialize', 'vnode_mount_associate', 'page_release', 'delayed_queue', 'delayed_work',
               '../typed_heap/iomalloc_allocator']
    library = out / 'ubc.so'
    subprocess.run(['gcc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', '-shared',
                    '-fPIC', *[str(HERE / (s + '.c')) for s in sources], '-o', str(library)], check=True)
    lib = C.CDLL(str(library.resolve()))
    lib.vnode_ubc_initialize_reference.argtypes = [
        C.POINTER(Bus), U, C.POINTER(U), U, C.c_uint, C.POINTER(State), C.POINTER(Result)]
    return lib


def declarations(k):
    base = B + 0x7004000
    fixups = format8_members(SimpleNamespace(data=k.raw, read=lambda a,n:k.raw[a-base:a-base+n]))
    admissions = []
    for offset, size, role in [
        (0x700db38, 8, 'vnode pager header'),
        (0x7014f70, 0xe8, 'vm_object_template'),
        (0x700da10, 8, 'lock type'),
        (0x79d7724, 4, 'ordinary lock attribute, first use'),
        (0xab410d0, 0x28, 'VM lock group, first use'),
        (0xab5d048, 8, 'kernel object global, cold declaration'),
        (0x700ea10, 16, 'vnode pager attributes'),
        (0x80bced4, 4, 'attribute flavor 14 jump entry'),
        (0x79d6490, 8, 'pager reference operation'),
        (0x79d64a0, 8, 'pager initialize operation'),
    ]:
        address = B + offset
        raw, proof = section(k, address, size)
        fixup = fixups.get(address)
        if role.startswith('pager ') and role.endswith(' operation'):
            assert fixup and size == 8
            raw = fixup['target'].to_bytes(8, 'little')
        admissions.append(dict(address=address, data=raw.hex(), role=role, source=proof, fixup=fixup))
    return admissions


def start(parent, actor, size_override, *, stack=SP, vnode_address=VNODE):
    c = load(parent / f'{actor}-input.json.gz')
    result = load(parent / f'{actor}.json.gz')
    assert result['stop'] == END
    if actor == 'target':
        frame = result['frame']
        c.update(registers=frame['x'], sp=frame['sp'], initial_q=frame['q'], initial_nzcv=frame['nzcv'] << 28)
    else:
        slot = c['registers'][3]
        vnode = value(memory(c['blocks']), slot)
        x = [0] * 31
        x[8], x[21], x[24] = result['result']['vtype'], vnode, result['result']['params']
        c.update(registers=x, sp=c['sp']-0xf0)
    c.update(blocks=result['blocks'], entry=END, return_sentinel=ctor.END, native_allocations=False,
             software_inputs=[])
    assert c['sp'] == stack and c['registers'][21] == vnode_address
    if c.get('stock_vnode'):
        assert value(memory(c['blocks']),vnode_address+0x78)==0
    else:
        put(c, vnode_address+0x78, 0)
        c['software_inputs'].append('empty vnode union cleared before UBC attachment')
    if size_override is not None:
        put(c, c['registers'][24]+0x40, size_override)
        c['software_inputs'].append('explicit nonzero vnfs_filesize component input')
    return c


def resume(c, result, stage, declarations, actor, *, stack=SP):
    name, pc, storage, length, fill, *_ = stage
    c.update(entry=pc, blocks=result['blocks'])
    if actor == 'target':
        frame = result['strict_before_frame']
        c.update(registers=list(frame['x']), sp=frame['sp'], initial_q=frame['q'], initial_nzcv=frame['nzcv'] << 28)
        c['registers'][30] = pc
    else:
        c.update(registers=[0]*31, sp=stack-0x240-(0x70 if name == 'object' else 0))
    c['registers'][0] = storage
    ctor.add(c, storage, length, fill)
    c['software_inputs'].append(f'{name} raw allocation ABI at {pc:#x}, {length} bytes, fill {fill:#x}')
    if declarations is None:
        return
    if name == 'pager':
        c['blocks'].append(declarations[0])
    if name == 'object':
        c['blocks'].extend(declarations[1:])
        page_interval(c)


def page_interval(c):
    for offset, address in [(0x79d88e0, B+0x18000000), (0xab81af0, B+0x18003000)]:
        ctor.add(c, B+offset, 8)
        put(c, B+offset, address)
    c['software_inputs'].append('separate explicit vm_pages interval above allocated object')


def reference(lib, case, state, *, profile=7):
    def component(bus):
        result = Result()
        lib.vnode_ubc_initialize_reference(C.byref(bus), case['entry'], (U*31)(*case['registers']),
                                          case['sp'], profile, C.byref(state), C.byref(result))
        return result
    g = prepare.reference(lib, case, component=component)
    g['state'] = {name:getattr(state, name) for name, _ in State._fields_}
    return g


def check(t, g, stage, size):
    name, _, _, _, _, pc, missing, width = stage
    cells, count = select.compare_memory(t, g, (ctor.STACK, WSP), stack_pcs=STACK_PCS)
    assert t['strict'] == [[1, B+pc, B+missing, width]], t['strict']
    assert g['state']['filesize'] == size and g['state']['vnode'] == VNODE
    own = memory(g['blocks'])
    for address in (SP-0x58, SP-0x240+0x18):
        assert value(cells, address) == value(own, address)
    if name != 'vreg':
        assert value(cells, VNODE+0x78) == UBC and value(cells, UBC+0x10) == VNODE
    if name in ('pager', 'object'):
        assert value(cells, UBC) == PAGER and value(cells, PAGER+0x18) == VNODE
        assert value(cells, PAGER+4, 4) == 1 and g['state']['object_size'] == 0
    if name == 'object':
        assert g['result']['ubc_returned'] and t['frame']['sp'] == SP
        assert value(cells, UBC+8) == value(cells, PAGER+0x10) == OBJECT
        assert value(cells, UBC+0x28, 4) == 7 and value(cells, UBC+0x20) == size
        assert value(cells, OBJECT+0x50) == PAGER and value(cells, OBJECT+0x68) == OBJECT
        assert value(cells, OBJECT+0x18) == 0 and value(cells, OBJECT+0x70, 4) == 2
        assert value(cells, OBJECT+0x7c, 4) & 0x4001c0 == 0x4001c0
        assert value(cells, VNODE+0x58, 2) & 0x2000
        refs = [int.from_bytes(bytes.fromhex(data), 'little') for op, _, a, n, data in t['accesses']
                if op == 'w' and a == PAGER+4 and n == 4]
        assert refs == [2, 1], refs
    return dict(stage=name, words=t['instructions'], accesses=count, actions=len(t['architecture_events']),
                stop=hex(t['stop']), missing=hex(B+missing), ubc_returned=bool(g['result']['ubc_returned']))


def run_stages(lib, words, decoded, data, name, cases, size, directory):
    rows = []
    state = State()
    results = {}
    for stage in STAGES:
        folder = directory / stage[0]
        folder.mkdir(exist_ok=True)
        for actor, c in cases.items():
            if results:
                resume(c, results[actor], stage, data, actor)
            input_path = folder / f'{actor}-input.json.gz'
            if (folder / 'target.json.gz').exists():
                assert load(input_path) == c, 'changed input requires a fresh output directory'
            else:
                compressed(input_path, c)
        path = folder / 'target.json.gz'
        if not path.exists():
            compressed(path, prior.raw(cases['target'], words, decoded))
        t = load(path)
        g = reference(lib, cases['C'], state)
        compressed(folder / 'C.json.gz', g)
        results = {'target':t, 'C':g}
        row = check(t, g, stage, size or 0)
        rows.append(dict(case=name, **row))
    return rows, cases, results, state


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel', type=Path, default=select.KERNEL)
    p.add_argument('--parent', type=Path, default=LIVE / 'apfs-vnode-publish')
    p.add_argument('--output', type=Path, default=LIVE / 'vnode-ubc-initialize')
    args = p.parse_args()
    out = args.output
    out.mkdir(parents=True, exist_ok=True)
    lib = build(out)
    k = KC(args.kernel)
    words, decoded = select.source(k, out, SPANS)
    data = declarations(k)
    save(out / 'declarations.json', data)
    rows = []
    for name, parent, size in [('no-fields','no-fields',None), ('aligned-utf8','aligned-utf8',None),
                               ('nonzero-size','aligned-utf8',0x5234)]:
        directory = out / name
        directory.mkdir(exist_ok=True)
        cases = {actor:start(args.parent / parent, actor, size) for actor in ('target', 'C')}
        stages, _, _, _ = run_stages(lib, words, decoded, data, name, cases, size, directory)
        rows.extend(stages)
        print(name, stages, flush=True)
    save(out / 'checks.json', dict(status='PASS_VNODE_UBC_NAMED_OBJECT', rows=rows,
                                    native_allocations=False, vnode_initialize_returned=False))


if __name__ == '__main__':
    main()
