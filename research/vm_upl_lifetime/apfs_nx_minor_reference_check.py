"""Retain the geometry fixture, then check an isolated first-disk registration.

The conditional run supplies symbolic object identities to an ordinary
createNodes/MinorTable::insert handoff. Only normal integer and record
operations run. The caller's saved volume name, block vnode and media
provide separate observations. No external service call is executed.
"""
import argparse
import ctypes as C
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_MEM_WRITE, UC_HOOK_CODE
from unicorn import arm64_const as arm

import apfs_nx_dkopen_reference_check as bsd
import apfs_nx_service_identity_reference_check as registry
import apfs_nx_media_open_reference_check as media_open
from apfs_nx_media_open_reference_check import HERE, LIVE, KERNELS, MEMBER, B
from apfs_nx_recycle_reference_check import Snapshot

sys.path.insert(0, str(HERE.parent / 'recovery'))
from rebind_21g93 import KC

# Local symbolic handles, not kernel addresses. Neither the client nor
# either node is mapped or invoked. Name storage belongs to the sandbox.
CLIENT, BLOCK, CHARACTER = 0x101, 0x102, 0x103
STACK, REGISTRY, VECTOR, BUCKET, NAME, SLICE = 0x10000, 0x20000, 0x21000, 0x22000, 0x24000, 0x24100
GLOBALS = B + 0xadf6060
RECORD = 80
U32, U64 = C.c_uint32, C.c_uint64


class Input(C.Structure):
    _fields_ = [(key, U64) for key in
                ('media', 'client', 'name_storage', 'block_node', 'char_node', 'preferred_size')]
    _fields_ += [('major', U32), ('anchor', U32), ('slice', C.c_char_p)]


class Effect(C.Structure):
    _fields_ = [('offset', U64), ('size', U64), ('value', U64)]


class Registration(C.Structure):
    _fields_ = [(key, U32) for key in ('dev', 'minor', 'bucket_bytes', 'capacity')]
    _fields_ += [('name', C.c_char * 64), ('raw_name', C.c_char * 64),
                 ('slot', C.c_uint8 * RECORD), ('store_count', U64), ('stores', Effect * 24)]


def bind(lib):
    bsd.bind(lib)
    registry.bind(lib)
    reg = lib.apfs_nx_minor_registration
    reg.argtypes = [C.POINTER(Input), C.POINTER(Registration)]
    reg.restype = C.c_int


def run_registration(lib, config):
    out = Registration()
    result = lib.apfs_nx_minor_registration(C.byref(config), C.byref(out))
    return result, out


def native(kc, request):
    """Selected KC intervals ending at or starting after external operations."""
    cpu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    sp = STACK + 0x800
    cpu.reg_write(arm.UC_ARM64_REG_SP, sp)
    cpu.mem_map(STACK, 0x1000)
    cpu.mem_map(REGISTRY, 0x5000)
    cpu.mem_map(GLOBALS & ~0xfff, 0x1000)
    cpu.mem_map(request.media & ~0xfff, 0x1000)
    cpu.mem_write(GLOBALS + 8, struct.pack('<QI', REGISTRY, request.major))
    cpu.mem_write(REGISTRY, struct.pack('<QI', VECTOR, 0))  # fresh table
    cpu.mem_write(SLICE, request.slice + b'\0')
    cpu.mem_write(request.media + 0xc8, struct.pack('<Q', request.preferred_size))
    code_pages, executed, stores = set(), [], []

    def note_store(_cpu, _kind, address, size, val, _ctx):
        if BUCKET <= address < BUCKET + RECORD:
            if size == 16:
                assert val == 0
                stores.extend([(address - BUCKET, 8, 0), (address - BUCKET + 8, 8, 0)])
            else:
                stores.append((address - BUCKET, size, val & ((1 << (8 * size)) - 1)))

    cpu.hook_add(UC_HOOK_MEM_WRITE, note_store)
    cpu.hook_add(UC_HOOK_CODE, lambda _uc, pc, _n, _ctx: executed.append(pc))

    def execute(start, end):
        for pc in range(B + start, B + end, 4):
            page = pc & ~0xfff
            if page not in code_pages:
                cpu.mem_map(page, 4096)
                code_pages.add(page)
            word, section = kc.word(pc)
            assert section['member'] == MEMBER and len(word) == 4
            cpu.mem_write(pc, word)
        cpu.emu_start(B + start, B + end, count=128)
        assert cpu.reg_read(arm.UC_ARM64_REG_PC) == B + end, hex(start)

    def set_x(reg, val):
        cpu.reg_write(getattr(arm, f'UC_ARM64_REG_X{reg}'), val)

    def x(reg):
        return cpu.reg_read(getattr(arm, f'UC_ARM64_REG_X{reg}'))

    def literal(address):
        # The two retained kernels have their common KC base at K+0x7004000.
        index = address - (B + 0x7004000)
        assert 0 <= index < len(kc.raw) - 32
        return kc.raw[index:index + 32].split(b'\0', 1)[0]

    # The client's this, media and minor table are passed through createNodes.
    set_x(0, request.client)
    set_x(1, request.media)
    execute(0xa15b744, 0xa15b760)
    set_x(25, request.anchor)
    set_x(23, SLICE)
    execute(0xa15b878, 0xa15b88c)
    assert [x(i) for i in range(5)] == [REGISTRY, request.media, request.anchor,
                                       request.client, SLICE]
    # Check the direct call into insert before starting its scalar body.
    call, section = kc.word(B + 0xa15b88c)
    opcode = int.from_bytes(call, 'little')
    assert section['member'] == MEMBER and opcode >> 26 == 0b100101
    assert 0xa15b88c + 4 * (opcode & 0x3ffffff) == 0xa15bf68
    caller = {i: x(i) for i in range(19, 29)}

    # Allocation and clear are host services on a new bucket. No original
    # memory is changed: the old fixture only described a single 80-byte slot.
    execute(0xa15bf9c, 0xa15c01c)
    bucket_bytes = x(1)
    assert bucket_bytes == 64 * RECORD
    set_x(0, BUCKET)
    execute(0xa15c020, 0xa15c040)
    assert x(0) == BUCKET and x(1) == bucket_bytes
    cpu.mem_write(BUCKET, bytes(bucket_bytes))
    execute(0xa15c044, 0xa15c058)
    capacity, = struct.unpack('<I', cpu.mem_read(REGISTRY + 8, 4))
    assert literal(x(0)) == b'disk#'
    set_x(0, len(literal(x(0))))
    execute(0xa15c05c, 0xa15c098)
    assert x(0) == SLICE
    set_x(0, len(request.slice))
    execute(0xa15c09c, 0xa15c0a8)
    name_size = x(0)
    set_x(0, NAME)
    execute(0xa15c0ac, 0xa15c0c4)

    # Preserve both devfs argument lists. The host only supplies their
    # opaque return identities and the ordinary string-formatting service.
    execute(0xa15c160, 0xa15c190)
    dev = x(0)
    assert x(1) == 1
    block_name = literal(x(5)) % (request.anchor, request.slice)
    set_x(0, request.block_node)
    execute(0xa15c194, 0xa15c1bc)
    assert x(0) == dev and x(1) == 0
    char_name = literal(x(5)) % (request.anchor, request.slice)
    set_x(0, request.char_node)
    execute(0xa15c1c0, 0xa15c1f0)
    assert x(0) == NAME and x(1) == name_size == len(block_name) + 1
    anchor, path = struct.unpack('<QQ', cpu.mem_read(sp, 16))
    assert path == SLICE and literal(x(2)) % (anchor, request.slice) == block_name
    cpu.mem_write(NAME, block_name + b'\0')
    execute(0xa15c1f4, 0xa15c294)

    # Execute the observed getPreferredBlockSize data load independently.
    set_x(0, x(21))
    execute(0xa159924, 0xa159928)
    assert x(0) == request.preferred_size
    execute(0xa15c2d0, 0xa15c30c)
    assert x(0) == request.client  # argument of the next retain, not executed
    record = bytes(cpu.mem_read(BUCKET, RECORD))
    minor = x(19)

    # Only project setProperty arguments. The retain/registry work between
    # insert and these calls remains an explicit, separate call boundary.
    for i, val in caller.items():
        set_x(i, val)
    set_x(0, minor)
    execute(0xa15b890, 0xa15b8c4)
    assert x(2) == NAME
    execute(0xa15b8dc, 0xa15b8e8)
    assert x(0) == request.media
    properties = {literal(x(1)).decode(): block_name.decode()}
    for move, start, end in ((0xa15b8f4, 0xa15b910, 0xa15b920),
                             (None, 0xa15b944, 0xa15b958),
                             (0xa15b964, 0xa15b980, 0xa15b990)):
        if move is not None:
            execute(move, move + 4)
        execute(start, end)
        assert x(0) == request.media and x(3) == 32
        properties[literal(x(1)).decode()] = x(2)
    return dict(dev=dev, minor=minor, block=block_name, character=char_name,
                capacity=capacity, bucket_bytes=bucket_bytes, record=record,
                stores=stores, properties=properties, executed=executed)


def prepare(lib, live, profile, actor, criteria):
    """Pair the original record and the independent first-slot projection."""
    saved = bsd.prepare(live, profile, actor)
    address, raw, writable = bsd.archived_minor(live, profile, actor, saved)
    old = bsd.minor_input(saved.dev_minor, raw)
    source = Snapshot(live / 'apfs-nx-volume-recirculate' / profile / f'returned-{actor}.json.gz')
    node = source.uint(B + 0xae14960)
    assert source.uint(node + 16) == saved.vnode
    node_path = source.read(node + 32, 64).split(b'\0', 1)[0]
    assert source.uint(source.uint(bsd.MINOR_TABLE) + 8, 4) == 1
    assert source.read(address, RECORD) == raw
    preferred = source.uint(old.media + 0xc8)
    assert preferred == struct.unpack_from('<Q', raw, 32)[0] == 512

    # Split this specific volume path. We have not reconstructed the IORegistry
    # ancestry walk which normally supplies the anchor and the slice string.
    path = source.case['mount_source_input']['path']
    fields = re.fullmatch(r'/dev/disk([0-9]+)(s[0-9]+)s[0-9]+', path)
    assert fields, path
    anchor, suffix = int(fields[1]), fields[2].encode('ascii')
    missing = (8, 24, 40, 56)
    identities = [struct.unpack_from('<Q', raw, offset)[0] for offset in missing]
    assert not any(identities)
    original = Input(old.media, *identities, preferred, saved.major, anchor, suffix)
    status, empty = run_registration(lib, original)
    assert status == 15 and not empty.store_count
    pending = bsd.project(lib, saved, old, writable=writable)
    assert pending.blockers == bsd.NEED_CLIENT and not pending.call_ready

    config = Input(old.media, CLIENT, NAME, BLOCK, CHARACTER, preferred, saved.major, anchor, suffix)
    status, out = run_registration(lib, config)
    assert status == 0 and out.store_count == 23
    assert out.dev == saved.dev and out.minor == saved.dev_minor
    assert b'/dev/' + out.name == node_path and out.raw_name == b'r' + out.name
    assert (out.bucket_bytes, out.capacity) == (5120, 64)
    comparable = bytearray(out.slot)
    for offset, identity in zip(missing, (CLIENT, NAME, BLOCK, CHARACTER)):
        assert struct.unpack_from('<Q', comparable, offset)[0] == identity
        comparable[offset:offset + 8] = bytes(8)
    assert comparable == raw
    current = bsd.minor_input(out.minor, bytes(out.slot))
    request = bsd.project(lib, saved, current, writable=writable)
    assert request.call_ready and not request.blockers
    assert (request.client, request.media) == (config.client, config.media)
    assert (request.level_before, request.level_after) == (0, request.access)
    assert (request.bdev_count_after, request.bdev_level_after) == (1, request.level_after)
    assert request.level_after == pending.level_after and request.options == 0

    # Read the service result from the retained matching case independently.
    root, state, dev = registry.vfs_device(live, profile, actor)
    assert registry.same_device(lib, dev, out.dev)
    registry.check_vfs_result(lib, root, state, dev, actor, criteria)
    properties = {'BSD Name': out.name.decode(), 'BSD Unit': anchor,
                  'BSD Major': criteria.criteria_major, 'BSD Minor': criteria.criteria_minor}
    assert registry.same_device(lib, out.dev, (properties['BSD Major'], properties['BSD Minor']))
    details = dict(path=path, properties=properties, character=out.raw_name.decode(),
                   block_size=preferred, saved_capacity=1, projected_capacity=out.capacity,
                   non_identity_bytes=RECORD - 8 * len(missing), missing_identity_offsets=missing,
                   stores=out.store_count, fmode=saved.flags, access=request.access,
                   level=request.level_after, bdev_count=request.bdev_count_after,
                   service=criteria.service, eligibility_errno=criteria.eligibility_errno,
                   class_count=criteria.class_count, class_capacity=criteria.class_capacity)
    return config, out, saved, request, details


def compare(lib, kc, words, case):
    config, out, saved, request, details = case
    actual = native(kc, config)
    assert actual['record'] == bytes(out.slot)
    assert actual['stores'] == [(effect.offset, effect.size, effect.value)
                                for effect in out.stores[:out.store_count]]
    assert actual['block'] == out.name and actual['character'] == out.raw_name
    for key in ('dev', 'minor', 'bucket_bytes', 'capacity'):
        assert actual[key] == getattr(out, key), key
    properties = actual['properties']
    assert properties == details['properties']
    assert registry.same_device(lib, actual['dev'], (properties['BSD Major'], properties['BSD Minor']))
    bsd.compare_words(words, saved, request, actual['record'], BUCKET)
    return len(actual['executed'])


def prepare_cases(lib, live):
    cases = {}
    for actor in ('target', 'C'):
        _, _, device = registry.vfs_device(live, 'vm', actor)
        criteria = registry.check_matching_chain(lib, live, 1, actor, device)
        for profile in ('vm', '8g'):
            cases[f'{profile}/{actor}'] = prepare(lib, live, profile, actor, criteria)
    return cases


def check(live=LIVE):
    with TemporaryDirectory(prefix='apfs-minor-') as tmp:
        shared = Path(tmp) / 'minor.so'
        sources = [HERE / f'apfs_nx_{name}_reference.c'
                   for name in ('minor', 'dkopen', 'service_identity')]
        subprocess.run(['gcc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-O2',
                        '-shared', '-fPIC', *sources, '-o', shared], check=True)
        lib = C.CDLL(str(shared))
        bind(lib)
        cases = prepare_cases(lib, live)
        builds = {}
        for build, kernel in KERNELS.items():
            kc = KC(kernel)
            words = {pc: kc.word(pc)[0] for start, end in bsd.SLICES for pc in range(start, end, 4)}
            builds[build] = {name: compare(lib, kc, words, case) for name, case in cases.items()}
            del kc
        levels = {case[3].level_after for case in cases.values()}
        assert len(levels) == 1
    media = media_open.check(root=live, request=levels.pop())
    return dict(status='PASS_APFS_NX_MINOR_REFERENCE', registration_instructions=builds,
                cases={name: case[4] for name, case in cases.items()}, media=media['candidate'],
                identities='external tokens for client, name storage and two devfs nodes',
                service_publication=None, provider_open_return=None, actual_open_return=None)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--live', type=Path, default=LIVE)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    report = check(args.live)
    if args.output:
        args.output.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(report['status'], report['registration_instructions'])
    print(report['cases']['vm/target'], report['media'])


if __name__ == '__main__':
    main()
