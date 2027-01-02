"""Check the ordinary final block-device close against isolated scalar words."""
import argparse
import ctypes as C
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

import apfs_nx_dkopen_reference_check as opening
from apfs_nx_vnode_open_reference_check import BASE, LIVE, case_memory, load, read


HERE = Path(__file__).resolve().parent
DRIVER = BASE + 0xa15aa54
OLD_ACCESS = (BASE + 0xa15aab4, BASE + 0xa15ab1c)
UPDATE = (BASE + 0xa15ab4c, BASE + 0xa15ac44)
UPDATE_WORDS = (
    (BASE + 0xa15ab4c, BASE + 0xa15ab5c),
    (BASE + 0xa15ab64, BASE + 0xa15ab7c),
)
CLIENT = (BASE + 0xa15ac44, BASE + 0xa15ac48)
MEDIA = (BASE + 0xa15ac70, BASE + 0xa15ac74)
KEEP_SLOT = (BASE + 0xa15aca4, BASE + 0xa15acbc)
KEEP_SLOT_WORDS = (BASE + 0xa15aca4, BASE + 0xa15acac)
CLOSE_ARGS = (BASE + 0xa15ace8, BASE + 0xa15acfc)
RETURN_ZERO = (BASE + 0xa15ad5c, BASE + 0xa15ad60)
MINOR_SIZE = 0x50
BLOCK_DEVICE = 0x6000
NEED_CLIENT = 1


class Balance(C.Structure):
    _fields_ = [
        ('slot', C.c_ubyte * MINOR_SIZE),
        ('previous_block_size', C.c_uint64),
        ('preferred_block_size', C.c_uint64),
        ('media', C.c_uint64),
        ('client', C.c_uint64),
        ('device', C.c_uint32),
        ('options', C.c_uint32),
        ('previous_access', C.c_uint32),
        ('remaining_access', C.c_uint32),
        ('previous_open_count', C.c_uint32),
        ('remaining_open_count', C.c_uint32),
        ('blockers', C.c_uint32),
        ('call_ready', C.c_uint32),
        ('errno_after_completion', C.c_uint32),
    ]


def bind(lib):
    model = lib.apfs_nx_dkclose_balance_reference
    model.argtypes = [C.POINTER(C.c_ubyte), C.c_uint32, C.c_uint32,
                      C.c_uint64, C.POINTER(Balance)]
    model.restype = C.c_int


def project(lib, record, *, dev, preferred_block_size, device_type=BLOCK_DEVICE):
    """Project an independent, already open 80-byte record through close.

    The input record is unchanged. Model output contains the proposed bytes,
    access/count balance and pending IOMedia close arguments. call_ready only
    reports the presence of both supplied object pointers.
    """
    if len(record) != MINOR_SIZE:
        raise ValueError('Expected an 80-byte MinorSlot')
    if not (0 <= dev <= 0xffffffff and 0 <= device_type <= 0xffffffff and
            0 <= preferred_block_size <= 0xffffffffffffffff):
        raise ValueError('The ABI arguments must fit their target widths')
    slot = (C.c_ubyte * MINOR_SIZE).from_buffer_copy(record)
    result = Balance()
    if not lib.apfs_nx_dkclose_balance_reference(slot, dev, device_type,
                                                 preferred_block_size, C.byref(result)):
        raise ValueError('Expected a live, non-obsolete last-close block record with access 7')
    return result


def image(primary, retained):
    from apfs_nx_spec_check import KC, parent

    kernels = KC(primary), KC(retained)
    words = {}
    windows = (OLD_ACCESS, *UPDATE_WORDS, CLIENT, MEDIA, KEEP_SLOT_WORDS,
               CLOSE_ARGS, (CLOSE_ARGS[1], CLOSE_ARGS[1] + 4), RETURN_ZERO)
    for start, end in windows:
        for address in range(start, end, 4):
            left, left_section = kernels[0].word(address)
            right, right_section = kernels[1].word(address)
            assert left == right and left_section['member'] == right_section['member']
            assert left_section['member'] == 'com.apple.iokit.IOStorageFamily'
            words[address] = left
    route = opening.DISK_TABLE + 8
    assert all(parent.limits.fixups(kernel)[route]['target'] == DRIVER for kernel in kernels)
    return words


def compare_words(words, address, record, preferred, close_type, result):
    from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, Uc
    from unicorn import arm64_const as regs

    cpu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    pages = {(pc & ~0xfff) for pc in words} | {address & ~0xfff}
    for page in pages:
        cpu.mem_map(page, 0x1000)
    for pc, word in words.items():
        cpu.mem_write(pc, word)
    cpu.mem_write(address, record)

    def reg(number):
        return getattr(regs, f'UC_ARM64_REG_X{number}')

    def execute(bounds, **registers):
        for name, value in registers.items():
            cpu.reg_write(reg(int(name[1:])), value)
        cpu.emu_start(*bounds, count=64)
        assert cpu.reg_read(regs.UC_ARM64_REG_PC) == bounds[1]

    execute(OLD_ACCESS, x19=close_type, x21=result.device, x22=address)
    assert cpu.reg_read(reg(23)) == result.previous_access
    execute(UPDATE, x0=preferred)
    assert bytes(cpu.mem_read(address, MINOR_SIZE)) == bytes(result.slot)
    assert cpu.reg_read(reg(20)) == result.remaining_access
    execute(CLIENT)
    assert cpu.reg_read(reg(20)) == result.client
    execute(MEDIA)
    assert cpu.reg_read(reg(19)) == result.media
    execute(KEEP_SLOT)
    execute(CLOSE_ARGS)
    assert [cpu.reg_read(reg(i)) for i in (0, 1, 2)] == [result.media, result.client, result.options]
    execute(RETURN_ZERO)
    assert cpu.reg_read(reg(0)) == result.errno_after_completion


def preferred_at_stop(close, actor, address):
    stores = []
    for path in sorted((close / 'client').glob(f'slice-*/{actor}.json.gz')):
        stores.extend(
            int.from_bytes(bytes.fromhex(raw), 'little')
            for kind, pc, destination, size, raw in load(path)['accesses']
            if kind == 'w' and pc == UPDATE[0] and destination == address + 0x20 and size == 8
        )
    assert len(stores) == 1, (close, actor, stores)
    return stores[0]


def run_case(lib, words, live, profile, actor):
    close = live / 'apfs-nx-volume-close' / profile
    saved = opening.prepare(live, profile, actor)
    address, original, writable = opening.archived_minor(live, profile, actor, saved)
    request = opening.project(lib, saved, opening.minor_input(saved.dev_minor, original),
                              writable=writable)
    assert request.blockers == opening.NEED_CLIENT and not request.call_ready

    # The independent dkopen projection supplies these two words. This
    # conditional record is local to the offline scalar comparison.
    opened = bytearray(original)
    struct.pack_into('<II', opened, 0x30, request.bdev_count_after, request.bdev_level_after)
    opened = bytes(opened)

    driver = load(close / f'driver-{actor}.json.gz')
    pending = load(close / f'{actor}.json.gz')
    assert driver['entry'] == DRIVER and driver['registers'][0] == saved.dev
    assert pending['entry'] == CLIENT[0] and pending['registers'][22] == address
    close_type = driver['registers'][2]
    preferred = preferred_at_stop(close, actor, address)
    result = project(lib, opened, dev=saved.dev, preferred_block_size=preferred, device_type=close_type)
    assert bytes(result.slot) == read(case_memory(pending), address, MINOR_SIZE)
    assert (result.previous_access, result.remaining_access) == (request.access, 0)
    assert (result.previous_open_count, result.remaining_open_count) == (request.bdev_count_after, 0)
    assert result.blockers == NEED_CLIENT and not result.call_ready
    compare_words(words, address, opened, preferred, close_type, result)
    print(f'{profile}/{actor} size={result.preferred_block_size} '
          f'opens={result.previous_open_count}->{result.remaining_open_count} '
          f'access={result.previous_access}->{result.remaining_access} '
          f'IOMedia::close({result.media:#x}, {result.client:#x}, {result.options}) pending', flush=True)


def run(args):
    words = image(args.kernel, args.retained)
    with TemporaryDirectory(prefix='apfs-dkclose-balance-') as tmp:
        library = Path(tmp) / 'reference.so'
        subprocess.run([
            'gcc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', '-shared', '-fPIC',
            str(HERE / 'apfs_nx_dkclose_balance_reference.c'),
            str(HERE / 'apfs_nx_dkopen_reference.c'), '-o', str(library),
        ], check=True)
        lib = C.CDLL(str(library))
        bind(lib)
        opening.bind(lib)
        for profile in ('vm', '8g'):
            for actor in ('target', 'C'):
                run_case(lib, words, args.live, profile, actor)
    print(f'PASS_APFS_NX_DKCLOSE_BALANCE_REFERENCE {len(words)} shared KC words', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--live', type=Path, default=LIVE)
    parser.add_argument('--kernel', type=Path, default=opening.PRIMARY)
    parser.add_argument('--retained', type=Path, default=opening.RETAINED)
    run(parser.parse_args())
