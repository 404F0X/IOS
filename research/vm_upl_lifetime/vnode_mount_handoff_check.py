"""Follow a VREG from APFS writeback through UBC and actual mount insertion."""
import argparse
import ctypes as C
from pathlib import Path

import apfs_name_select_check as select
import apfs_name_handoff_check as names
import apfs_vnode_publish_check as publish
import vnode_ubc_initialize_check as ubc
import mount_initialize_check as mount
import vnode_mount_associate_check as associate
import vnode_reference_check as vr
from apfs_name_select_check import (
    B, U, KC, Bus, WSP, THREAD, SCRATCH, ctor, prepare, prior, load, save, compressed,
    value, memory, put,
)

ACTORS = ('target', 'C')
VP = publish.VNODE
MP = names.MOUNT
MOUNT_STACK = ctor.STACK - 0x4000
NAME = '笔记.txt/..namedfork/rsrc'.encode()
PREFIX = [(0xa709414, 0xa70949c), (0x81d0fb0, 0x81d0fd8), (0x802dc10, 0x802dcbc),
          (0x81a9158, 0x81a9184), (0x81a350c, 0x81a3574), (0x81a359c, 0x81a35a8),
          (0x81a3614, 0x81a3654), (0x81a3f80, 0x81a3fa0)]
TAIL = [(0x81a4014, 0x81a4068), (0x81a4104, 0x81a4114), (0x81a44e0, 0x81a44e8),
        (0x81a463c, 0x81a46d0), (0x81a471c, 0x81a4730)]


def writeback_and_publish(parent, out, lib, words, decoded):
    inputs = {}
    fresh = vr.fresh()
    thread = memory(fresh['blocks'])
    for actor in ACTORS:
        c = load(parent / f'{actor}-writeback-input.json.gz')
        # Use the existing VFS caller's CPU and its mutex-compatible token from
        # the first fsnode lock onward. Never change the owner of a held lock.
        put(c, THREAD+0x4a0, value(thread, vr.THREAD+0x4a0, 4), 4)
        put(c, THREAD+0x1a0, vr.CPU)
        c['blocks'].append(next(b for b in fresh['blocks'] if b['address'] == vr.CPU))
        c['thread_source'] = 'vnode_reference_check.fresh, CPU pointer and owner token'
        inputs[actor] = c
    # The explicit empty vnode belongs to the next ABI at vnode_initialize.
    writeback_words = {pc:word for pc,word in words.items() if pc != B+0x81a9158}
    row = names.writeback(out, lib, writeback_words, decoded, inputs, NAME)
    cases = {}
    for actor in ACTORS:
        c = publish.entry(out, actor)
        # Fields of the explicit empty vnode needed by insmntque. VLISTNONE
        # is defined in xnu bsd/vfs/vfs_subr.c:327.
        for offset, data, width in [(0x10,0,8), (0x18,0xdeadb,8), (0x20,0,8), (0x28,0,8),
                                    (0x54,0,4), (0xb4,0,4), (0xd8,0,8)]:
            put(c, VP+offset, data, width)
        c['empty_vnode_fields'] = 'VLISTNONE, clear membership, flags, holds and mount'
        compressed(out / f'{actor}-input.json.gz', c)
        cases[actor] = c
    t = prior.raw(cases['target'], words, decoded)
    compressed(out / 'target.json.gz', t)
    g = prepare.reference(lib, cases['C'])
    compressed(out / 'C.json.gz', g)
    _, count = select.compare_memory(t, g, (ubc.SP, WSP))
    assert t['stop'] == g['stop'] == publish.END and not t['status']
    return dict(**row, publish_words=t['instructions'], publish_accesses=count)


def initialize_mount(k, lib, out, cases, results):
    # Build the same mount address consumed by the APFS parameter block.
    fresh = dict(blocks=[], provenance=[])
    mount.declare_inputs(k, fresh, mount=MP, stack=MOUNT_STACK)
    words, decoded, receipt = mount.bind(k)
    save(out / 'mount-source.json', receipt)
    lib.vfs_mount_initialize_reference.argtypes = [
        C.POINTER(Bus), C.POINTER(U), U, U, U, C.c_uint, prepare.Invoke, C.c_void_p, C.POINTER(mount.Result)]
    inputs = {}
    for actor in ACTORS:
        c = dict(cases[actor], blocks=list(results[actor]['blocks']))
        active = memory(c['blocks'])
        for block in fresh['blocks']:
            address = block['address']
            if address in active:
                assert address == B+0x700da10 and value(active, address) == int.from_bytes(bytes.fromhex(block['data']), 'little')
            else:
                c['blocks'].append(block)
        c.update(mount.stage_abi(fresh), return_sentinel=mount.BOUNDARY,
                 mount_initialize_geometry=fresh['mount_initialize_geometry'])
        compressed(out / f'{actor}-input.json.gz', c)
        inputs[actor] = c
    t = prior.raw(inputs['target'], words, decoded)
    compressed(out / 'target.json.gz', t)
    g = mount.reference(lib, inputs['C'])
    compressed(out / 'C.json.gz', g)
    cells, count = select.compare_memory(t, g, (MOUNT_STACK, WSP))
    assert not t['status'] and t['stop'] == g['stop'] == mount.BOUNDARY
    assert value(cells, MP+0x48) == MP+0x40
    assert ['w', B+0x81a2254, MP+0x928, 4, '00000000'] in t['accesses']
    return {'target':t, 'C':g}, dict(words=t['instructions'], accesses=count, stop=hex(t['stop']))


def resume_inputs(prefix, cases, results, mounts):
    # An already published mount lets the constructor consume the I/O flags.
    mounted = results['C']['stop']==B+0x81a4054
    frame = results['target']['frame' if mounted else 'strict_before_frame']
    target = dict(cases['target'], registers=frame['x'], sp=frame['sp'], entry=frame['pc'],
                  initial_q=frame['q'], initial_nzcv=frame['nzcv'] << 28, blocks=mounts['target']['blocks'])
    published = load(prefix / 'C.json.gz')
    entry = load(prefix / 'C-input.json.gz')
    def read_at(result, pc):
        data, = [raw for mode, address, _, _, raw in result['accesses'] if mode == 'r' and address == B+pc]
        return int.from_bytes(bytes.fromhex(data), 'little')
    x = [0] * 31
    x[8] = read_at(results['C'], 0x81a4014 if mounted else 0x81a4010)
    x[20] = entry['registers'][3]
    x[21] = results['C']['state']['vnode']
    x[23] = read_at(published, 0x81a3f84)
    x[24] = results['C']['state']['params']
    x[26] = read_at(published, 0x81a3f80)
    stack = results['C']['state']['stack']
    x[29] = stack+0xe0
    for index in (8,20,21,22,23,24,26,29):
        assert x[index] == frame['x'][index], index
    own = dict(cases['C'], registers=x, sp=stack, entry=results['C']['stop'], blocks=mounts['C']['blocks'])
    return target, own


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel', type=Path, default=select.KERNEL)
    parser.add_argument('--parent', type=Path, default=names.ROOT / 'aligned-utf8')
    parser.add_argument('--output', type=Path, default=ubc.LIVE / 'vnode-mount-handoff')
    args = parser.parse_args()
    out = args.output
    prefix, objects, mounts = out/'prefix', out/'objects', out/'mount'
    for folder in (prefix, objects, mounts):
        folder.mkdir(parents=True, exist_ok=True)
    k = KC(args.kernel)
    lib = ubc.build(out)
    words, decoded = select.source(k, prefix, PREFIX)
    first = writeback_and_publish(args.parent, prefix, select.build(prefix), words, decoded)
    cases = {actor:ubc.start(prefix, actor, None) for actor in ACTORS}
    words, decoded = select.source(k, objects, ubc.SPANS)
    stages, cases, results, state = ubc.run_stages(lib, words, decoded, ubc.declarations(k),
                                                  'vfs-thread', cases, None, objects)
    mounted, setup = initialize_mount(k, lib, mounts, cases, results)
    target, own = resume_inputs(prefix, cases, results, mounted)
    compressed(out / 'target-input.json.gz', target)
    compressed(out / 'C-input.json.gz', own)
    words, decoded = select.source(k, out, TAIL)
    extra, ops, receipt = associate.bind(k)
    words.update(extra)
    decoded.update(ops)
    save(out / 'insmntque-source.json', receipt)
    t = prior.raw(target, words, decoded)
    compressed(out / 'target.json.gz', t)
    g = ubc.reference(lib, own, state)
    compressed(out / 'C.json.gz', g)
    cells, count = select.compare(t, g, (MOUNT_STACK, WSP))
    assert t['stop'] == B+0x8189944 and t['frame']['x'][:4] == [SCRATCH, len(NAME), 0, 0]
    assert bytes(cells[SCRATCH+i] for i in range(len(NAME)+1)) == NAME+b'\0'
    assert value(cells, WSP+0xa0) == VP and value(cells, VP+0xd8) == MP
    assert value(cells, MP+0x40) == VP and value(cells, MP+0x48) == VP+0x20
    assert value(cells, VP+0x28) == MP+0x40 and value(cells, MP+0x10, 4) == 1
    assert value(cells, VP+0xb4, 4) == 1 and value(cells, VP+0x58, 2) & 0x6000 == 0x6000
    assert value(cells, THREAD+0x1a8, 4) == 0 and value(cells, MP+0x20) == 0
    result = dict(status='PASS_VREG_UBC_TO_MOUNT_QUEUE', prefix=first, ubc=stages, mount=setup,
                  name=NAME.decode(), bytes=len(NAME), words=t['instructions'], accesses=count,
                  pending=hex(t['stop']), native_mount=False, native_allocations=False)
    save(out / 'checks.json', result)
    print(result)


if __name__ == '__main__':
    main()
