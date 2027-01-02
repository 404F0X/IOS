"""Replay the cold VFS string table and the mounted APFS caller on two Buses."""
import argparse
import ctypes as C
from pathlib import Path
import subprocess
from types import SimpleNamespace

import apfs_name_select_check as select
from apfs_name_select_check import (
    B, KC, U, Bus, WSP, THREAD, SCRATCH, ctor, prepare, prior, compressed, load,
    memory, save, value,
)
from vnode_mount_handoff_check import NAME, VP, MOUNT_STACK, ACTORS
from vnode_ubc_initialize_check import LIVE, SP
from vnode_ops_initialize_check import format8_members, section

HERE = Path(__file__).resolve().parent
CRC, MASK, LOCK = B+0xabec3d8, B+0xabec7d8, B+0xab82948
TABLE, ENTRY, BUFFER = B+0x17bd0000, B+0x17be0000, B+0x17bf0000
CALLER = B+0x81a4730
SPANS = [
    (0x87303b4,0x873043c), (0x818d57c,0x818d620), (0x8026c54,0x8026c98),
    (0x8189944,0x8189dd4), (0x802dcbc,0x802dd54), (0x802cc18,0x802cc8c),
    (0x807f058,0x807f124), (0x802e72c,0x802e8ac), (0x8126370,0x8126400),
    (0x7fc6820,0x7fc68c0), (0x7fc0a50,0x7fc0b2c), (0x7fc0c80,0x7fc0d28),
    (0x7fc6950,0x7fc6adc), (0x802ca00,0x802cbc0), (0x81a4730,0x81a4760),
]


class State(C.Structure):
    _fields_ = [(key,U) for key in 'name length hash extra bucket mutex thread entry return_pc'.split()]


class Result(C.Structure):
    _fields_ = [('pending',prepare.Call)] + [
        (key,U) for key in 'value stop missing width reads writes actions'.split()
    ] + [('status',C.c_uint), ('returned',C.c_uint)]


def build(out):
    units = ['vfs_string_cache', 'vfs_name_copy', 'mount_initialize', 'object_lock', 'object_unlock',
             'abort_finish', 'abort_range', 'error_completion', 'page_release', 'delayed_queue',
             'delayed_work', '../vm_bootstrap/macho_query', '../typed_heap/iomalloc_allocator']
    path = out / 'cache.so'
    subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-fPIC','-shared',
                    *[str(HERE / (unit+'.c')) for unit in units], '-o', str(path)], check=True)
    lib = C.CDLL(str(path.resolve()))
    lib.vfs_string_cache_reference.argtypes = [
        C.POINTER(Bus), U, C.POINTER(U), U, C.c_uint, C.POINTER(State), C.POINTER(Result)]
    return lib


def declarations(k, out):
    base = B+0x7004000
    fix = format8_members(SimpleNamespace(data=k.raw, read=lambda a,n:k.raw[a-base:a-base+n]))
    fields = [B+0xac72158, B+0xac72160, B+0xac6a210, B+0xac6a218, B+0xac6a220]
    pointers = [fix[a]['target'] for a in fields]
    assert pointers == [B+i for i in (0x87303b4, 0xac6a210, 0xab82948, 0xab419c4, 0x7a66f28)]
    blocks, receipts = [], []
    for a, n in [(pointers[4],4), (LOCK,16), (pointers[3],24), (B+0xab82998,0x4000),
                 (MASK,20), (B+0x7a67c64,4)]:
        data, proof = section(k,a,n)
        blocks.append(dict(address=a, data=data.hex()))
        receipts.append(dict(address=hex(a), width=n, source=proof))
    descriptor = b''.join(p.to_bytes(8,'little') for p in pointers[2:])
    blocks.append(dict(address=pointers[1], data=descriptor.hex()))
    save(out/'declarations.json', dict(sections=receipts, startup=[dict(field=hex(a),**fix[a]) for a in fields]))
    return blocks


def crc_writes(folder, actor):
    cells = {}
    for mode, _, a, n, data in load(folder/f'{actor}.json.gz')['accesses']:
        if mode == 'w' and CRC <= a < CRC+1024:
            assert a+n <= CRC+1024
            cells.update(enumerate(bytes.fromhex(data), a))
    return dict(address=CRC, data=bytes(cells[CRC+j] for j in range(1024)).hex())


def scalar_hash(name):
    result = 0
    for byte in name:
        result ^= byte << 24
        for _ in range(8):
            result = ((result << 1) ^ (0x04c11db7 if result >> 31 else 0)) & 0xffffffff
    return result or 1


def reference(lib, c, state):
    def component(bus):
        result = Result()
        lib.vfs_string_cache_reference(C.byref(bus), c['entry'], (U*31)(*c['registers']),
                                       c['sp'], 7, C.byref(state), C.byref(result))
        return result
    g = prepare.reference(lib, c, component=component)
    g['state'] = {key:getattr(state,key) for key,_ in State._fields_}
    return g


def caller(parent, actor, *, name=NAME, stack=SP, name_address=SCRATCH, vnode=VP):
    c = load(parent/f'{actor}-input.json.gz')
    old = load(parent/f'{actor}.json.gz')
    c.update(entry=B+0x8189944, return_sentinel=CALLER, blocks=old['blocks'])
    if actor == 'target':
        f = old['frame']
        c.update(registers=f['x'], sp=f['sp'], initial_q=f['q'], initial_nzcv=f['nzcv'] << 28)
    else:
        call = old['result']['pending']
        c['registers'][:4] = call['arguments'][:4]
        c['registers'][30] = call['return_pc']
    assert c['registers'][:4] == [name_address,len(name),0,0] and c['registers'][30] == CALLER
    assert c['sp'] == stack and c['registers'][21] == vnode
    return c


def resume(c, actor, old, pc, storage):
    x = [0]*31
    c.update(entry=pc, registers=x, sp=SP-0x90, return_sentinel=CALLER)
    if actor == 'target':
        f = old['strict_before_frame']
        x[:] = f['x']
        c.update(initial_q=f['q'], initial_nzcv=f['nzcv'] << 28)
        if pc == B+0x8189cfc:
            # Restore the allocator caller's saved registers from its own frame.
            cells = memory(old['blocks'])
            assert f['sp']+0x30 == c['sp']
            for j, reg in enumerate((22,21,20,19,29,30)):
                x[reg] = value(cells,f['sp']+8*j)
            assert x[30] == pc
        else:
            assert f['sp'] == c['sp']
    x[0], x[30] = storage, pc
    if storage == ENTRY:
        ctor.add(c, ENTRY, 32)
    else:
        ctor.add(c, BUFFER, len(NAME)+1, 0xcc)


def run(args):
    out = args.output
    out.mkdir(parents=True, exist_ok=True)
    lib = build(out)
    k = KC(args.kernel)
    words, decoded = select.source(k,out,SPANS)
    cold = declarations(k,out)
    calls = {a:caller(args.parent,a) for a in ACTORS}
    state = State()
    rows = []

    def stage(name, cases, stop, strict=None):
        folder = out/name
        folder.mkdir(exist_ok=True)
        for actor,c in cases.items():
            c['name'] = name
            compressed(folder/f'{actor}-input.json.gz',c)
        t = prior.raw(cases['target'],words,decoded)
        compressed(folder/'target.json.gz',t)
        g = reference(lib,cases['C'],state)
        compressed(folder/'C.json.gz',g)
        print(name, t['instructions'], hex(t['stop']), hex(g['stop']), t['strict'], g['strict'], flush=True)
        compare = select.compare if stop == B+0x8090af4 else select.compare_memory
        cells, count = compare(t,g,(MOUNT_STACK,WSP))
        assert t['stop'] == g['stop'] == stop
        if strict:
            assert t['strict'] == [[1,stop,*strict]]
        elif stop != B+0x8090af4:
            assert not t['status']
        rows.append(dict(stage=name, words=t['instructions'], accesses=count, stop=hex(stop), strict=t['strict']))
        return {'target':t,'C':g},cells

    def setup(old, pc, arg, sentinel):
        cases = {}
        for actor, call in calls.items():
            c = dict(call, entry=B+pc, registers=[arg]+[0]*29+[ctor.END],
                     return_sentinel=sentinel, sp=ctor.STACK+0x2000)
            if old:
                c['blocks'] = list(old[actor]['blocks'])
            else:
                extra = cold+[crc_writes(args.crc,actor)]
                live = memory(call['blocks'])
                for block in extra:
                    assert not any(block['address']+j in live for j in range(len(block['data'])//2))
                c['blocks'] = call['blocks']+extra
                ctor.add(c,THREAD+0x514,1)
            if arg == TABLE:
                ctor.add(c,TABLE,0x4000)
            cases[actor] = c
        return cases

    started,_ = stage('startup',setup(None,0x87303b4,B+0xac6a210,ctor.END),ctor.END)
    request,_ = stage('table-request',setup(started,0x818d57c,0,ctor.END),
                      B+0x8026c88,(B+0x7aed9c8,4))
    ready,cells = stage('table',setup(request,0x818d598,TABLE,B+0x818d620),B+0x818d620)
    assert value(cells,MASK) == 2047 and value(cells,MASK+8) == TABLE
    assert value(cells,B+0xab419d4,4) == 1024 and value(cells,B+0xab419d8,4) == 1
    initial_depth = value(cells,THREAD+0x204,4)
    shared = value(cells,LOCK+8)

    def lookup(old):
        return {a:dict(calls[a],blocks=old[a]['blocks']) for a in ACTORS}

    current,_ = stage('miss',lookup(ready),B+0x8189cac,(B+0x7a66f20,8))
    expected = scalar_hash(NAME)
    assert state.hash == expected and state.bucket == TABLE+8*(expected & 2047)
    assert state.mutex == B+0xab82998+16*(expected & 1023)

    def check_name(results, cells, refs):
        assert results['target']['frame']['x'][0] == results['C']['result']['value'] == BUFFER
        assert results['C']['result']['returned'] and value(cells,state.bucket) == ENTRY
        assert value(cells,ENTRY) == 0 and value(cells,ENTRY+8) == state.bucket
        assert value(cells,ENTRY+16) == BUFFER and value(cells,ENTRY+24,4) == len(NAME)+1
        assert bytes(cells[BUFFER+i] for i in range(len(NAME)+1)) == NAME+b'\0'
        assert value(cells,ENTRY+28,4) == refs and value(cells,MASK+16,4) == 1
        assert value(cells,state.mutex+8) == 0 and value(cells,LOCK+8) == shared
        assert value(cells,THREAD+0x1a8,4) == 0 and value(cells,THREAD+0x204,4) == initial_depth

    for name, pc, storage, stop, strict in [
        ('entry-storage',0x8189cc8,ENTRY,B+0x8026c78,(B+0x7ad5e74,2)),
        ('insert',0x8189cfc,BUFFER,CALLER,None),
    ]:
        cases = lookup(current)
        for actor,c in cases.items():
            c['blocks'] = list(c['blocks'])
            resume(c,actor,current[actor],B+pc,storage)
        current,cells = stage(name,cases,stop,strict)
    check_name(current,cells,1)
    cases = lookup(current)
    for actor,c in cases.items():
        c.update(entry=CALLER,return_sentinel=ctor.END)
        if actor == 'target':
            f = current[actor]['frame']
            c.update(registers=f['x'],sp=f['sp'],initial_q=f['q'],initial_nzcv=f['nzcv']<<28)
        else:
            c['registers'] = list(c['registers'])
            c['registers'][0] = current[actor]['result']['value']
    published,cells = stage('vnode-publication',cases,B+0x8090af4)
    assert value(cells,VP+0xb8) == BUFFER
    repeated,cells = stage('repeat',lookup(published),CALLER)
    check_name(repeated,cells,2)
    save(out/'checks.json',dict(stages=rows, name=NAME.decode(), hash=hex(expected),
         bucket=expected & 2047, mutex=expected & 1023, refs=[1,2], filled=1,
         vnode_name=hex(value(cells,VP+0xb8)), raw_storage_bytes=[16384,32,len(NAME)+1],
         function_ABI=True, actual_main=False, native_allocator=False))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel',type=Path,default=select.KERNEL)
    parser.add_argument('--parent',type=Path,default=LIVE/'vnode-mount-handoff')
    parser.add_argument('--crc',type=Path,default=LIVE/'vfs-crc-table')
    parser.add_argument('--output',type=Path,default=LIVE/'vfs-string-cache')
    run(parser.parse_args())
