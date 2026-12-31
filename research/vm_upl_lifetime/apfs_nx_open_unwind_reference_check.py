"""Compare ordinary vn_open_auth EBUSY cleanup around the vnode_put boundary."""
import argparse
import ctypes as C
from pathlib import Path
from struct import pack
import subprocess
from tempfile import TemporaryDirectory

from apfs_nx_dkopen_reference_check import PRIMARY, RETAINED
from apfs_nx_vnode_open_reference_check import (
    BASE, LIVE, READ, WRITE, case_memory, load, read, value,
)

HERE = Path(__file__).resolve().parent
ENTRY = BASE + 0x81cb5ac
AFTER_OPEN = BASE + 0x81cbd0c
PUT_CALL = BASE + 0x81cbecc
AFTER_PUT = BASE + 0x81cbed0
CONTINUATION = BASE + 0x81a96ec
EBUSY = 16
NI_VP = 0x28
V_FLAG = 0x54
WINDOWS = (
    (AFTER_OPEN, BASE + 0x81cbd28),
    (BASE + 0x81cbd70, BASE + 0x81cbd7c),
    (BASE + 0x81cbe90, BASE + 0x81cbea0),
    (BASE + 0x81cbec8, AFTER_PUT),
    (AFTER_PUT, BASE + 0x81cbee0),
    (BASE + 0x81cbef8, BASE + 0x81cbefc),
    (BASE + 0x81cc064, BASE + 0x81cc088),
)


class Pending(C.Structure):
    _fields_ = [
        ('vnode', C.c_uint64),
        ('put_entry', C.c_uint64),
        ('put_return', C.c_uint64),
        ('open_errno', C.c_uint32),
    ]


class Result(C.Structure):
    _fields_ = [
        ('return_pc', C.c_uint64),
        ('error', C.c_uint32),
        ('retry', C.c_uint32),
    ]


def bind(lib):
    lib.apfs_nx_open_unwind_prepare.argtypes = [
        C.c_uint64, C.c_uint64, C.c_uint32, C.c_uint32,
        READ, WRITE, C.c_void_p, C.POINTER(Pending),
    ]
    lib.apfs_nx_open_unwind_prepare.restype = C.c_int
    lib.apfs_nx_open_unwind_finish.argtypes = [
        C.POINTER(Pending), C.c_uint32, C.POINTER(Result),
    ]
    lib.apfs_nx_open_unwind_finish.restype = C.c_int


def prepare(lib, state, *, nameidata, vnode, fmode, open_errno):
    """Clear the lookup's ni_vp and describe the external vnode_put call."""
    if (not vnode or value(state, nameidata + NI_VP) != vnode
            or value(state, vnode + V_FLAG, 4) & (1 << 22)):
        raise ValueError('Expected a looked-up ordinary vnode')

    @READ
    def fetch(_, address, dest, size):
        C.memmove(dest, read(state, address, size), size)
        return 1

    @WRITE
    def store(_, address, source, size):
        state.update(enumerate(C.string_at(source, size), address))
        return 1

    pending = Pending()
    if not lib.apfs_nx_open_unwind_prepare(
        nameidata, vnode, fmode, open_errno, fetch, store, None, C.byref(pending),
    ):
        raise ValueError('Expected mode 0x13 with VNOP_OPEN returning EBUSY')
    return pending


def finish(lib, pending, *, vnode_put_result):
    """Consume the completed vnode_put boundary and return the VNOP_OPEN error."""
    result = Result()
    if not lib.apfs_nx_open_unwind_finish(C.byref(pending), vnode_put_result, C.byref(result)):
        raise ValueError('Expected the ordinary EBUSY vnode_put continuation')
    return result


def image(primary, retained):
    from apfs_nx_spec_check import KC

    left, right = KC(primary), KC(retained)
    words = {}
    for start, end in WINDOWS:
        for pc in range(start, end, 4):
            word, region = left.word(pc)
            peer, peer_region = right.word(pc)
            assert word == peer and region['member'] == peer_region['member']
            words[pc] = word
    return words


def compare_words(words, frame, state, nameidata, vnode, fmode, pending, result,
                  put_result):
    from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
    from unicorn import UC_MEM_WRITE, UC_MODE_ARM, Uc
    from unicorn import arm64_const as regs

    cpu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    cpu.ctl_set_cpu_model(regs.UC_CPU_ARM64_MAX)
    sp = frame['sp'] - 0xf0
    ni_vp = nameidata + NI_VP
    v_flag = vnode + V_FLAG
    pages = {address & ~0xfff for address in (*words, ni_vp, v_flag, sp, frame['sp'] - 1)}
    for page in sorted(pages):
        cpu.mem_map(page, 0x1000)
    for pc, word in words.items():
        cpu.mem_write(pc, word)
    cpu.mem_write(ni_vp, read(state, ni_vp, 8))
    cpu.mem_write(v_flag, read(state, v_flag, 4))
    cpu.mem_write(sp + 0x60, pack('<Q', ni_vp))
    entry_regs = frame['registers']
    # The entry prologue saves pairs X28--X19, then X29 and X30.
    saved_order = (28, 27, 26, 25, 24, 23, 22, 21, 20, 19, 29, 30)
    cpu.mem_write(sp + 0x90, pack('<12Q', *(entry_regs[index] for index in saved_order)))
    cpu.reg_write(regs.UC_ARM64_REG_SP, sp)
    cpu.reg_write(regs.UC_ARM64_REG_X0, pending.open_errno)
    cpu.reg_write(regs.UC_ARM64_REG_X27, vnode)
    cpu.reg_write(regs.UC_ARM64_REG_X28, fmode)

    accesses = []
    visited = []

    def observe_memory(_, access, address, size, data, __):
        if address in (ni_vp, v_flag):
            accesses.append((access == UC_MEM_WRITE, address, size, data))

    def observe_code(uc, address, _size, _data):
        visited.append(address)
        if address not in words:
            uc.emu_stop()

    cpu.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, observe_memory)
    cpu.hook_add(UC_HOOK_CODE, observe_code)
    cpu.emu_start(AFTER_OPEN, PUT_CALL, count=32)
    assert cpu.reg_read(regs.UC_ARM64_REG_PC) == PUT_CALL
    assert cpu.reg_read(regs.UC_ARM64_REG_X0) == pending.vnode
    assert accesses == [(True, ni_vp, 8, 0), (False, v_flag, 4, 0)]
    assert bytes(cpu.mem_read(ni_vp, 8)) == bytes(8)
    cpu.emu_start(PUT_CALL, pending.put_entry, count=1)
    assert cpu.reg_read(regs.UC_ARM64_REG_PC) == pending.put_entry
    assert cpu.reg_read(regs.UC_ARM64_REG_X30) == pending.put_return

    cpu.reg_write(regs.UC_ARM64_REG_X0, put_result)
    cpu.emu_start(AFTER_PUT, CONTINUATION, count=32)
    assert cpu.reg_read(regs.UC_ARM64_REG_PC) == result.return_pc
    assert cpu.reg_read(regs.UC_ARM64_REG_X0) == result.error
    assert cpu.reg_read(regs.UC_ARM64_REG_SP) == frame['sp']
    assert all(cpu.reg_read(getattr(regs, f'UC_ARM64_REG_X{index}')) == entry_regs[index]
               for index in saved_order)
    assert all(pc in words for pc in visited) and not result.retry


def run_case(lib, words, live, profile, actor):
    entry = load(live / 'apfs-nx-volume-register' / profile / f'{actor}.json.gz')
    assert entry['entry'] == ENTRY and entry['registers'][30] == CONTINUATION
    looked_up = load(live / 'apfs-nx-volume-lookup' / profile / f'get-{actor}.json.gz')
    vnode = int(entry['volume_input']['device_vnode'], 16)
    nameidata, fmode_address = entry['registers'][:2]
    registration = case_memory(entry)
    reference = case_memory(looked_up)
    fmode = value(registration, fmode_address, 4)
    assert value(reference, vnode + 0x70, 2) == 3
    assert [value(reference, vnode + offset, 4) for offset in (0x60, 0x64, 0xb0)] == [0, 1, 0]
    # The lookup result is an input to this slice.
    assert value(registration, nameidata + NI_VP) == 0
    before = dict(enumerate(pack('<Q', vnode), nameidata + NI_VP))
    before.update(enumerate(read(reference, vnode + V_FLAG, 4), vnode + V_FLAG))
    after = before.copy()
    pending = prepare(lib, after, nameidata=nameidata, vnode=vnode, fmode=fmode,
                      open_errno=EBUSY)
    assert after == (before | dict(enumerate(bytes(8), nameidata + NI_VP)))
    put_result = 0
    result = finish(lib, pending, vnode_put_result=put_result)
    compare_words(words, entry, before, nameidata, vnode, fmode, pending, result,
                  put_result)
    print(f'{profile}/{actor} ni_vp=0 put={pending.put_entry:#x} '
          f'return={result.return_pc:#x} errno={result.error} retry={result.retry}')


def run(args):
    words = image(args.kernel, args.retained)
    with TemporaryDirectory(prefix='apfs-open-unwind-') as tmp:
        library = Path(tmp) / 'reference.so'
        subprocess.run([
            'gcc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', '-shared', '-fPIC',
            str(HERE / 'apfs_nx_open_unwind_reference.c'), '-o', str(library),
        ], check=True)
        lib = C.CDLL(str(library))
        bind(lib)
        for profile in ('vm', '8g'):
            for actor in ('target', 'C'):
                run_case(lib, words, args.live, profile, actor)
    print(f'PASS_APFS_NX_OPEN_UNWIND_REFERENCE 4 cases, {len(words)} shared KC words')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--live', type=Path, default=LIVE)
    parser.add_argument('--kernel', type=Path, default=PRIMARY)
    parser.add_argument('--retained', type=Path, default=RETAINED)
    run(parser.parse_args())
