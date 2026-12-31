"""Check dkopen's normal scalar completion with explicit IOMedia::open results.

The old software minor has no BSD client. The two booleans are conditional
caller inputs. The target snippets cover the result test, ordinary block
rollback, errno assignment and return-value setup. No helper is called.
"""
import argparse
import ctypes as C
from dataclasses import dataclass
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

import apfs_nx_dkopen_reference_check as dkopen


HERE = Path(__file__).resolve().parent
BASE = dkopen.BASE
OPEN_RESULT = BASE + 0xa15a980
STATE_LOCK_CALLER = BASE + 0xa15a988
BLOCK_ROLLBACK = (BASE + 0xa15a990, BASE + 0xa15a9bc)
LIVE_SLOT_TEST = (BASE + 0xa15a9dc, BASE + 0xa15a9f8)
STATE_UNLOCK_CALLER = BASE + 0xa15aa08
BUSY_RESULT = BASE + 0xa15aa10
OPEN_UNLOCK_CALLER = BASE + 0xa15aa14
RETURN_VALUE = BASE + 0xa15a5bc
SLICES = (
    (OPEN_RESULT, STATE_LOCK_CALLER),
    BLOCK_ROLLBACK,
    LIVE_SLOT_TEST,
    (BUSY_RESULT, OPEN_UNLOCK_CALLER),
    (RETURN_VALUE, RETURN_VALUE + 4),
)


class BlockUpdate(C.Structure):
    _fields_ = [(name, C.c_uint32) for name in (
        'bdev_count_before', 'bdev_count_after', 'bdev_level_before', 'bdev_level_after',
    )]


MinorBytes = C.c_uint8 * dkopen.MINOR_SIZE


class Result(C.Structure):
    _fields_ = [('call_record', MinorBytes), ('record', MinorBytes), ('error', C.c_int32)]


@dataclass(frozen=True)
class Outcome:
    errno: int
    record: bytes
    call_record: bytes
    request_ready: bool


def bind(lib):
    function = lib.apfs_nx_dkopen_outcome_reference
    function.argtypes = [C.POINTER(C.c_uint8), C.POINTER(BlockUpdate), C.c_uint32, C.POINTER(Result)]
    function.restype = C.c_int


def project(lib, record, request, *, media_opened):
    """Apply an explicit lower-result control to the given registered MinorSlot."""
    if not isinstance(media_opened, bool):
        raise TypeError('media_opened must be an explicit boolean')
    if len(record) != dkopen.MINOR_SIZE:
        raise ValueError('Expected an 80-byte MinorSlot')
    client, media = struct.unpack_from('<QQ', record, 8)
    cdev_count, cdev_level = struct.unpack_from('<II', record, 0x40)
    if ((client, media, cdev_count, cdev_level) !=
            (request.client, request.media, request.cdev_count, request.cdev_level) or
            request.options != 0 or request.level_before != request.bdev_level_before or
            request.access != request.level_after or request.level_after != request.bdev_level_after):
        raise ValueError('The open request and registered MinorSlot do not match')
    update = BlockUpdate(*(getattr(request, name) for name, _ in BlockUpdate._fields_))
    initial = MinorBytes.from_buffer_copy(record)
    result = Result()
    status = lib.apfs_nx_dkopen_outcome_reference(initial, C.byref(update), media_opened,
                                                   C.byref(result))
    if status:
        raise ValueError('Expected a current, assigned MinorSlot on its first block open')
    return Outcome(result.error, bytes(result.record), bytes(result.call_record),
                   bool(request.call_ready))


def image(primary, retained):
    from apfs_nx_spec_check import KC

    kernels = [KC(path) for path in (primary, retained)]
    words = {}
    for start, stop in SLICES:
        for pc in range(start, stop, 4):
            a, a_section = kernels[0].word(pc)
            b, b_section = kernels[1].word(pc)
            assert a == b and a_section['member'] == b_section['member'], hex(pc)
            words[pc] = a
    return words


def compare_words(words, saved, first, request, minor_address, media_opened, outcome):
    from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, Uc
    from unicorn.arm64_const import (UC_ARM64_REG_PC, UC_ARM64_REG_SP, UC_ARM64_REG_X0,
                                     UC_ARM64_REG_X22, UC_ARM64_REG_X25, UC_ARM64_REG_X26,
                                     UC_ARM64_REG_X27)

    cpu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    stack = 0x10000
    minor_page = minor_address & ~0xfff
    for address in {stack, minor_page, *(pc & ~0xfff for pc in words)}:
        cpu.mem_map(address, 0x1000)
    for address, word in words.items():
        cpu.mem_write(address, word)

    # State at the lower callback: normal block-open update, saved old level.
    record_in_call = bytearray(first)
    struct.pack_into('<II', record_in_call, 0x30, request.bdev_count_after, request.bdev_level_after)
    assert record_in_call == outcome.call_record
    cpu.mem_write(minor_address, bytes(record_in_call))
    cpu.reg_write(UC_ARM64_REG_SP, stack)
    cpu.mem_write(stack + 8, struct.pack('<II', request.bdev_level_before, saved.device_type))

    index = saved.dev_minor & 0x3f
    cpu.reg_write(UC_ARM64_REG_X22, minor_address + 0x34)
    cpu.reg_write(UC_ARM64_REG_X25, minor_address)
    cpu.reg_write(UC_ARM64_REG_X26, minor_address - index * dkopen.MINOR_SIZE)
    cpu.reg_write(UC_ARM64_REG_X27, index)
    cpu.reg_write(UC_ARM64_REG_X0, int(media_opened))

    def execute(start, stop):
        cpu.emu_start(start, stop, count=32)
        assert cpu.reg_read(UC_ARM64_REG_PC) == stop, (hex(start), hex(stop))

    execute(OPEN_RESULT, OPEN_UNLOCK_CALLER if media_opened else STATE_LOCK_CALLER)
    if not media_opened:
        # Resume at the scalar rollback after the table lock would be retaken.
        execute(BLOCK_ROLLBACK[0], LIVE_SLOT_TEST[0])
        execute(LIVE_SLOT_TEST[0], STATE_UNLOCK_CALLER)
        execute(BUSY_RESULT, OPEN_UNLOCK_CALLER)
    execute(RETURN_VALUE, RETURN_VALUE + 4)
    assert cpu.reg_read(UC_ARM64_REG_X0) == outcome.errno
    assert bytes(cpu.mem_read(minor_address, dkopen.MINOR_SIZE)) == outcome.record


def run(args):
    words = image(args.kernel, args.retained)
    with TemporaryDirectory(prefix='apfs-nx-dkopen-outcome-') as tmp:
        shared = Path(tmp) / 'reference.so'
        sources = [HERE / f'apfs_nx_dkopen_{part}reference.c' for part in ('', 'outcome_')]
        subprocess.run([
            'gcc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', '-shared', '-fPIC',
            *(str(path) for path in sources), '-o', str(shared),
        ], check=True)
        lib = C.CDLL(str(shared))
        dkopen.bind(lib)
        bind(lib)
        for profile in args.samples:
            for actor in ('target', 'C'):
                saved = dkopen.prepare(args.live, profile, actor)
                address, record, writable = dkopen.archived_minor(args.live, profile, actor, saved)
                request = dkopen.project(lib, saved, dkopen.minor_input(saved.dev_minor, record),
                                         writable=writable)
                assert request.blockers == dkopen.NEED_CLIENT
                failed = project(lib, record, request, media_opened=False)
                opened = project(lib, record, request, media_opened=True)
                assert failed == Outcome(16, record, opened.call_record, False)
                assert opened.errno == 0 and opened.record == opened.call_record
                assert struct.unpack_from('<II', opened.record, 0x30) == (1, 7)
                assert not opened.request_ready
                compare_words(words, saved, record, request, address, False, failed)
                compare_words(words, saved, record, request, address, True, opened)
            print(f'{profile} target/C: false -> 16 and [0, 0]; true -> 0 and [1, 7]')
    print('PASS_APFS_NX_DKOPEN_OUTCOME_REFERENCE', len(words), '21G93/21G101 words')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--live', type=Path, default=dkopen.LIVE)
    parser.add_argument('--kernel', type=Path, default=dkopen.PRIMARY)
    parser.add_argument('--retained', type=Path, default=dkopen.RETAINED)
    parser.add_argument('--samples', nargs='+', choices=('vm', '8g'), default=('vm', '8g'))
    run(parser.parse_args())
