"""Project the saved normal block open to the IOMedia::open call boundary.

The archived vn_open never executed VNOP_OPEN. The ordinary XNU source path
passes fmode through VNOP_OPEN, and the isolated target spec_open call setup
passes a_mode to d_open. The MinorSlot and IOMedia writability exercised here
are existing software inputs. The provider and media-open result are external.
"""
import argparse
import ctypes as C
from dataclasses import dataclass
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

from apfs_nx_vnode_open_reference_check import BASE, LIVE, case_memory, load, read, value


HERE = Path(__file__).resolve().parent
ARTIFACTS = HERE.parents[2] / 'recovered-artifacts'
PRIMARY = ARTIFACTS / 'firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'
RETAINED = ARTIFACTS / 'vm-vfs-upl/evidence/target/kernelcache.macho'
BDEVSW = BASE + 0xab3bb78
DISK_TABLE = BASE + 0xadf5e10
DKOPEN = BASE + 0xa15a524
MEDIA_OPEN_CALL = BASE + 0xa15a97c
MINOR_TABLE = BASE + 0xadf6068
MINOR_SIZE = 0x50
NEED_CLIENT, NEED_MEDIA, NEED_WRITABLE = 1, 2, 4


@dataclass(frozen=True)
class SavedOpen:
    vnode: int
    vnode_type: int
    dev: int
    flags: int
    proc: int
    context: int
    major: int
    dev_minor: int
    route_slot: int
    strategy: int
    ioctl: int
    device_type: int = 0x6000
    dkopen: int = DKOPEN


class DkopenInput(C.Structure):
    _fields_ = [
        ('proc', C.c_uint64), ('dev', C.c_uint32), ('flags', C.c_uint32),
        ('vnode_type', C.c_uint32), ('device_type', C.c_uint32),
    ]


class MinorInput(C.Structure):
    _fields_ = [
        ('client', C.c_uint64), ('media', C.c_uint64), ('dev_minor', C.c_uint32),
        ('slot_flags', C.c_uint32), ('bdev_count', C.c_uint32), ('bdev_level', C.c_uint32),
        ('cdev_count', C.c_uint32), ('cdev_level', C.c_uint32),
    ]


class MediaOpenRequest(C.Structure):
    _fields_ = [('media', C.c_uint64), ('client', C.c_uint64)] + [
        (name, C.c_uint32) for name in (
            'options', 'access', 'level_before', 'level_after',
            'bdev_count_before', 'bdev_count_after', 'bdev_level_before', 'bdev_level_after',
            'cdev_count', 'cdev_level', 'blockers', 'call_ready',
        )
    ]


def bind(lib):
    function = lib.apfs_nx_dkopen_reference
    function.argtypes = [C.POINTER(DkopenInput), C.POINTER(MinorInput), C.c_int32,
                         C.POINTER(MediaOpenRequest)]
    function.restype = C.c_int


def minor_input(dev_minor, record):
    if len(record) != MINOR_SIZE or not 0 <= dev_minor <= 0xffffff:
        raise ValueError('Expected the selected device minor and its 80-byte MinorSlot')
    client, media = struct.unpack_from('<QQ', record, 0x08)
    bdev_count, bdev_level = struct.unpack_from('<II', record, 0x30)
    cdev_count, cdev_level = struct.unpack_from('<II', record, 0x40)
    return MinorInput(client, media, dev_minor, record[0],
                      bdev_count, bdev_level, cdev_count, cdev_level)


def project(lib, saved, minor, *, writable=None):
    """Return the conditional call projection. call_ready requires its object inputs."""
    if writable is not None and not isinstance(writable, bool):
        raise TypeError('writable must be a boolean or None')
    config = DkopenInput(saved.proc, saved.dev, saved.flags, saved.vnode_type, saved.device_type)
    output = MediaOpenRequest()
    status = lib.apfs_nx_dkopen_reference(C.byref(config), C.byref(minor),
                                          -1 if writable is None else int(writable),
                                          C.byref(output))
    if status:
        raise ValueError('Expected the recorded normal first block-device open')
    return output


def prepare(live, profile, actor):
    """Read the saved vnode and fmode before the external vn_open join."""
    registered = live / 'apfs-nx-volume-register' / profile
    caller = load(registered / f'open-{actor}.json.gz')
    entry = load(registered / f'{actor}.json.gz')
    state = case_memory(entry)
    assert caller['entry'] == BASE + 0x81a9618 and entry['entry'] == BASE + 0x81cb5ac
    nameidata, fmode_address = entry['registers'][:2]
    flags = value(state, fmode_address, 4)
    assert caller['registers'][1] == flags
    context = value(state, nameidata + 0x158)
    thread = value(state, context)
    assert thread == entry['architecture']['tpidr_el1']
    tro = value(state, thread + 0x3e0)
    proc = value(state, tro + 0x18)
    assert proc
    vnode = int(entry['volume_input']['device_vnode'], 16)
    vnode_type = value(state, vnode + 0x70, 2)
    spec = value(state, vnode + 0x78)
    assert not value(state, spec + 0x10, 8) & 1
    dev = value(state, spec + 0x18, 4)
    major, dev_minor = dev >> 24, dev & 0xffffff
    route = BDEVSW + major * 0x38
    assert route not in state
    strategy, ioctl = value(state, route + 0x10), value(state, route + 0x18)

    reference_input = load(live / 'apfs-nx-volume-lookup' / profile / 'ref' /
                           'slice-00' / f'{actor}-input.json.gz')
    assert reference_input['registers'][:2] == [vnode, flags]
    return SavedOpen(vnode, vnode_type, dev, flags, proc, context, major, dev_minor,
                     route, strategy, ioctl)


def archived_minor(live, profile, actor, saved):
    """Read the earlier software descriptor and writable field before dkclose."""
    close = live / 'apfs-nx-volume-close' / profile
    driver = load(close / f'driver-{actor}.json.gz')
    assert driver['registers'][0] == saved.dev
    state = case_memory(driver)
    table = value(state, MINOR_TABLE)
    assert saved.dev_minor < value(state, table + 8, 4)
    groups = value(state, table)
    group = value(state, groups + (saved.dev_minor >> 6) * 8)
    minor_address = group + (saved.dev_minor & 0x3f) * MINOR_SIZE
    record = read(state, minor_address, MINOR_SIZE)
    layout = minor_input(saved.dev_minor, record)
    writable = value(state, layout.media + 0x9d, 1)
    assert writable in (0, 1)
    return minor_address, record, bool(writable)


# These slices cover call setup, access initialization, the None aggregation,
# open-state writes and the last three argument loads before driver dispatch.
SPEC_ARGS = (BASE + 0x81e0cd0, BASE + 0x81e0ce0)
ACCESS = (BASE + 0xa15a5e4, BASE + 0xa15a5f8)
LEVELS = (BASE + 0xa15a728, BASE + 0xa15a7d8)
UPDATE = (BASE + 0xa15a81c, BASE + 0xa15a8e8)
MEDIA_PAIR = (BASE + 0xa15a93c, BASE + 0xa15a940)
MEDIA_ARGS = (BASE + 0xa15a96c, BASE + 0xa15a974)
SLICES = (SPEC_ARGS, ACCESS, LEVELS, UPDATE, MEDIA_PAIR, MEDIA_ARGS)


def image(primary, retained):
    from apfs_nx_spec_check import KC, parent

    kernels = (KC(primary), KC(retained))
    words = {}
    for start, stop in (*SLICES, (MEDIA_OPEN_CALL, MEDIA_OPEN_CALL + 4)):
        for pc in range(start, stop, 4):
            first, first_section = kernels[0].word(pc)
            second, second_section = kernels[1].word(pc)
            assert first == second and first_section['member'] == second_section['member']
            words[pc] = first
    tables = [parent.limits.fixups(kernel) for kernel in kernels]
    targets = {
        address: tables[0][address]['target']
        for address in (DISK_TABLE, DISK_TABLE + 0x10, DISK_TABLE + 0x18, BDEVSW + 0x38)
    }
    assert all(target == tables[1][address]['target'] for address, target in targets.items())
    return words, targets


def compare_words(words, saved, request, record, minor_address):
    from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, Uc
    from unicorn import arm64_const as regs

    cpu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    scratch = 0x10000
    pages = {(address & ~0xfff) for address in words}
    pages.update((scratch, minor_address & ~0xfff))
    for address in pages:
        cpu.mem_map(address, 0x1000)
    for address, word in words.items():
        cpu.mem_write(address, word)
    cpu.mem_write(scratch + 0x10, struct.pack('<I', saved.flags))
    cpu.mem_write(minor_address, record)
    cpu.reg_write(regs.UC_ARM64_REG_SP, scratch + 0x800)

    def reg(number):
        return getattr(regs, f'UC_ARM64_REG_X{number}')

    def execute(bounds, registers=()):
        for number, operand in registers:
            cpu.reg_write(reg(number), operand)
        cpu.emu_start(*bounds, count=100)
        assert cpu.reg_read(regs.UC_ARM64_REG_PC) == bounds[1]

    def get(*numbers):
        return [cpu.reg_read(reg(number)) for number in numbers]

    execute(SPEC_ARGS, ((20, scratch), (21, saved.dev), (22, saved.proc)))
    assert get(0, 1, 2, 3) == [saved.dev, saved.flags, saved.device_type, saved.proc]
    execute(ACCESS, ((21, get(1)[0]),))
    assert get(11) == [request.access]
    execute(LEVELS, ((26, minor_address - (saved.dev_minor & 0x3f) * MINOR_SIZE),
                     (27, saved.dev_minor & 0x3f)))
    assert get(24, 21) == [request.level_before, request.level_after]

    # This independent slice enters after the saved software writable condition.
    execute(UPDATE, ((20, saved.device_type),))
    after = bytes(cpu.mem_read(minor_address, MINOR_SIZE))
    predicted = bytearray(record)
    struct.pack_into('<II', predicted, 0x30, request.bdev_count_after, request.bdev_level_after)
    assert after == predicted

    execute(MEDIA_PAIR, ((24, minor_address),))
    execute(MEDIA_ARGS)
    assert get(0, 1, 2, 3) == [request.media, request.client, request.options, request.access]


def run(args):
    words, targets = image(args.kernel, args.retained)
    cases = {}
    with TemporaryDirectory(prefix='apfs-nx-dkopen-reference-') as tmp:
        shared = Path(tmp) / 'reference.so'
        subprocess.run([
            'gcc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', '-shared', '-fPIC',
            str(HERE / 'apfs_nx_dkopen_reference.c'), '-o', str(shared),
        ], check=True)
        lib = C.CDLL(str(shared))
        bind(lib)
        for profile in args.samples:
            cases[profile] = {}
            for actor in ('target', 'C'):
                saved = prepare(args.live, profile, actor)
                assert targets[DISK_TABLE] == saved.dkopen
                assert targets[saved.route_slot] != saved.dkopen
                assert targets[DISK_TABLE + 0x10] == saved.strategy
                assert targets[DISK_TABLE + 0x18] == saved.ioctl
                address, record, writable = archived_minor(args.live, profile, actor, saved)
                layout = minor_input(saved.dev_minor, record)
                pending = project(lib, saved, layout)
                assert pending.blockers == NEED_CLIENT | NEED_WRITABLE and not pending.call_ready
                request = project(lib, saved, layout, writable=writable)
                assert request.blockers == NEED_CLIENT and not request.call_ready
                compare_words(words, saved, request, record, address)
                cases[profile][actor] = {
                    'dev': hex(saved.dev),
                    'fmode': hex(saved.flags),
                    'software_proc': hex(saved.proc),
                    'candidate_dkopen': hex(saved.dkopen),
                    'media_open_call': hex(MEDIA_OPEN_CALL),
                    'minor': hex(address),
                    'writable_source': 'archived software IOMedia fixture',
                    'writable': writable,
                    'media': hex(request.media),
                    'client': hex(request.client),
                    'options': request.options,
                    'access': request.access,
                    'conditional_block_open': [request.bdev_count_after, request.bdev_level_after],
                    'call_ready': bool(request.call_ready),
                }
            row = cases[profile]['target']
            print(f"{profile} target/C: fmode {row['fmode']}, access {row['access']}, "
                  f"projected bdevOpen/Level {row['conditional_block_open']}, BSD client missing")
    status = 'PASS_APFS_NX_DKOPEN_REFERENCE'
    if args.output:
        result = {
            'status': status, 'reports': cases, 'matched_21G93_21G101_words': len(words),
            'bounded_instruction_slices': len(SLICES),
            'provider': 'external to the IOMedia::open boundary',
        }
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    print(status, len(words), '21G93/21G101 words')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--live', type=Path, default=LIVE)
    parser.add_argument('--kernel', type=Path, default=PRIMARY)
    parser.add_argument('--retained', type=Path, default=RETAINED)
    parser.add_argument('--samples', nargs='+', choices=('vm', '8g'), default=('vm', '8g'))
    parser.add_argument('--output', type=Path)
    run(parser.parse_args())
