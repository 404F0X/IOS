"""Carry one conditional media refusal to the outer APFS mount cleanup.

Inputs remaining outside the chain: successful lookup of the block vnode,
uncontended devsw inventory from the sibling controls, a registered BSD route,
the isolated media tokens and a refusing provider. Nothing is mounted.
"""
import argparse
import ctypes as C
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory

from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, Uc
from unicorn import arm64_const as arm

from apfs_device_dispatch_check import spec_vector
from apfs_nx_minor_reference_check import B, KC, KERNELS, LIVE, bsd, media_open
from apfs_nx_media_lifecycle_check import registration, spec, opening, media, outcome, library
from apfs_nx_spec_close_reference_check import value, read
import apfs_nx_vnode_decline_reference_check as wrapper
import apfs_nx_open_unwind_reference_check as unwind
import apfs_nx_open_put_reference_check as put
import apfs_nx_vnode_open_error_result_reference_check as rollback
import apfs_nx_open_error_caller_reference_check as caller

VNOP_OPEN = B + 0xab37bb0
SPEC_OPEN = B + 0x81e0b38
VNOP_ARGS = (B + 0x81cbccc, B + 0x81cbd04)
U = C.c_uint64


class Dispatch(C.Structure):
    _fields_ = [('descriptor', U), ('vnode', U), ('mode', C.c_uint32),
                ('padding', C.c_uint32), ('context', U), ('spec_open', U),
                ('driver_slot', U), ('driver_args', U * 4)]


def bind(lib):
    for module in (unwind, put, caller):
        module.bind(lib)
    common = [spec.READ, spec.WRITE, C.c_void_p]
    begin, reject = lib.apfs_nx_spec_open_begin, lib.apfs_nx_spec_open_reject
    begin.argtypes = [C.POINTER(spec.Inputs), U, *common, C.POINTER(Dispatch)]
    reject.argtypes = [C.POINTER(spec.Inputs), C.POINTER(Dispatch), C.c_int32, *common,
                       C.POINTER(C.c_int32)]
    begin.restype = reject.restype = C.c_int


def compare_args(words, state, call):
    """Check the VNOP argument block and the selected vector entry, up to dispatch."""
    cpu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    sp = 0x10000
    vector = value(state, call.vnode + 0xd0)
    pages = {address & ~0xfff for address in (sp, call.vnode, vector, VNOP_OPEN, *words)}
    for page in pages:
        cpu.mem_map(page, 4096)
    for address, word in words.items():
        cpu.mem_write(address, word)
    for address, width in ((VNOP_OPEN, 4), (call.vnode + 0xd0, 8), (vector, 63 * 8)):
        cpu.mem_write(address, read(state, address, width))
    cpu.reg_write(arm.UC_ARM64_REG_SP, sp)
    cpu.reg_write(arm.UC_ARM64_REG_X19, call.context)
    cpu.reg_write(arm.UC_ARM64_REG_X27, call.vnode)
    cpu.reg_write(arm.UC_ARM64_REG_X28, call.mode)
    cpu.mem_write(sp + 0x70, bytes([0xff]) * 32)
    cpu.emu_start(*VNOP_ARGS, count=20)
    assert cpu.reg_read(arm.UC_ARM64_REG_PC) == VNOP_ARGS[1]
    assert cpu.reg_read(arm.UC_ARM64_REG_X0) == sp + 0x70
    assert cpu.reg_read(arm.UC_ARM64_REG_X8) == call.spec_open == SPEC_OPEN
    assert bytes(cpu.mem_read(sp + 0x70, 32)) == bytes(call)[:32]


def images(kernels):
    from apfs_device_limits_check import fixups
    reports = {}
    for name, kernel in kernels.items():
        fix = fixups(kernel)
        # The registered driver table and the firmware's default switch are
        # distinct. Use the former as an explicit input, never edit the latter.
        assert fix[bsd.DISK_TABLE]['target'] == bsd.DKOPEN
        assert fix[bsd.BDEVSW + 0x38]['target'] != bsd.DKOPEN
        by_actor = {actor: spec_vector(kernel, actor) for actor in ('target', 'C')}
        words = {pc: kernel.word(pc)[0] for pc in range(*VNOP_ARGS, 4)}
        reports[name] = by_actor, words
    return reports


def lock_check(root, actor, phase, state, cache, slot):
    recorded = spec.memory(spec.load(root / f'{phase}-{actor}.json.gz'))
    for address, width in ((spec.DEV_HEAD, 16), (cache, 192), (slot, 48)):
        assert read(state, address, width) == read(recorded, address, width), (phase, hex(address))


def acquire(lib, live, profile, actor, images, state, config, saved):
    root = live / 'apfs-nx-volume-close' / profile
    cache, slots = spec.lock_inventory(root, actor, state)
    assert VNOP_OPEN not in state
    for vectors, _ in images.values():
        offsets, raw = vectors[actor]
        assert offsets[VNOP_OPEN] == 7
        assert read(state, value(state, saved.vnode + 0xd0), len(raw)) == raw
    state.update(enumerate(struct.pack('<I', offsets[VNOP_OPEN]), VNOP_OPEN))
    args = spec.Inputs(config.vnode, config.fmode, saved.context, config.thread,
                       0, 0, spec.KERNPROC, spec.DEV_HEAD, spec.DEV_VIEW, spec.BDEVSW)
    call = Dispatch()
    rd, wr, errors = spec.memory_callbacks(state)
    status = lib.apfs_nx_spec_open_begin(C.byref(args), VNOP_OPEN, rd, wr, None, C.byref(call))
    assert status == 0 and not errors, errors
    for _, words in images.values():
        compare_args(words, state, call)
    assert call.driver_slot == saved.route_slot and call.driver_slot not in state
    assert list(call.driver_args) == [saved.dev, saved.flags, saved.device_type, saved.proc]
    lock_check(root, actor, 'locked', state, cache, slots[0])
    return args, call, cache, slots[0]


def reject(lib, live, profile, actor, state, dispatch, case, config, media_call, candidate):
    args, call, cache, slot = dispatch
    _, registered, saved, request, _ = case
    assert call.driver_args[0] == registered.dev and call.driver_args[1] == config.fmode
    assert request.call_ready and request.level_after == candidate['request']
    # Supply only the provider's refusal. The BSD error comes from dkopen.
    step = media.invoke(media_call, candidate, open_provider=True, open_return=False,
                        open_options=request.options)['open']
    driver = outcome.project(lib, bytes(registered.slot), request, media_opened=step['return'])
    assert driver.record == bytes(registered.slot) and driver.request_ready
    config.d_open_result = driver.errno
    assert not opening.execute(lib.apfs_nx_vnode_open_reference, opening.SPEC, config, state)
    result = C.c_int32()
    rd, wr, errors = spec.memory_callbacks(state)
    status = lib.apfs_nx_spec_open_reject(C.byref(args), C.byref(call), driver.errno,
                                          rd, wr, None, C.byref(result))
    assert status == 0 and not errors and result.value == driver.errno
    assert value(state, value(state, saved.vnode + 0x78) + 0x1c, 4) == 0
    lock_check(live / 'apfs-nx-volume-close' / profile, actor, 'unlocked', state, cache, slot)
    return result.value


def begin(lib, live, name, case, records, media_call, candidate):
    profile, actor = name.split('/')
    entry, cfg, state = wrapper.lookup_input(live, profile, actor)
    assert cfg.vn_open_result == cfg.d_open_result == -1
    opening.execute(lib.apfs_nx_vnode_open_reference, opening.GET, cfg, state)
    assert value(state, cfg.vnode + 0x64, 4) == 1
    assert cfg.vnode == case[2].vnode
    # The retained path supplies a found device. Name lookup remains external.
    state.update(enumerate(struct.pack('<Q', cfg.vnode), cfg.nameidata + unwind.NI_VP))
    dispatch = acquire(lib, live, profile, actor, records, state, cfg, case[2])
    errno = reject(lib, live, profile, actor, state, dispatch, case, cfg, media_call, candidate)
    pending = unwind.prepare(lib, state, nameidata=cfg.nameidata, vnode=cfg.vnode,
                             fmode=cfg.fmode, open_errno=errno)
    assert value(state, cfg.nameidata + unwind.NI_VP) == 0 and pending.vnode == cfg.vnode
    _, original = put.put_snapshot(lib, cfg, state)
    assert original['stop'] == 'dealloc_level' and original['result'] is None
    level, _ = put.saved_level(live, profile, actor)
    state, returned = put.put_snapshot(lib, cfg, state, dealloc_level=level)
    assert returned['stop'] == 'returned' and returned['queue_action'] == 'skipped'
    assert not any(returned[x] for x in ('usecount', 'iocount', 'writecount', 'holdcount', 'lock'))
    result = unwind.finish(lib, pending, vnode_put_result=returned['result'])
    assert not result.retry and result.return_pc == wrapper.CONTINUATION
    assert result.error == cfg.d_open_result
    cfg.vn_open_result = result.error
    frame = wrapper.continuation(entry, state, result.error)
    placements = list(wrapper.ownership(state, cfg))
    accesses = opening.execute(lib.apfs_nx_vnode_open_reference, opening.PUBLISH, cfg, state)
    wrapper.order(accesses, cfg, placements)
    assert value(state, cfg.output_slot) == 0
    for address, size, _, _, cell in placements:
        assert read(state, address, size) == bytes(size) and value(state, cell) == address
    outer, state, code = rollback.wrapper_return(frame, cfg, state)
    assert code == result.error and outer['entry'] == rollback.ENTRY
    return outer, state, code


def run_case(lib, kernel, outer, state, code):
    before = rollback.bind_free_view(kernel, outer, state)
    node = value(before, rollback.HEAD)
    stop, after, errno = rollback.model(lib, outer, before, code)
    assert stop.pc == rollback.DIAGNOSTIC and errno == code == 16
    assert value(after, rollback.HEAD) == 0 and read(after, node, 96) == bytes(96)
    assert value(before, rollback.COUNT, 4) == 2 and value(after, rollback.COUNT, 4) == 1
    assert value(before, rollback.ACCOUNTING) - value(after, rollback.ACCOUNTING) == 96
    assert value(after, stop.sp + 0xd0) == 0 and value(after, stop.sp + 0xdc, 4) == code
    # Without a diagnostic return, the request and caller are still live.
    pending, unchanged, retained_errno = caller.model(lib, stop, after, errno)
    assert bytes(pending) == bytes(stop) and unchanged == after and retained_errno == code
    # Completing the log service is a separate condition. Keep APFS's request
    # accounting (324) distinct from the allocator's physical slot size (384).
    bound = caller.bind_arguments_view(kernel, outer, after)
    final, released, result = caller.model(lib, stop, bound, errno, diagnostic_completed=True)
    assert final.pc == caller.COMPONENT_RETURN and result == code
    assert value(released, rollback.ACCOUNTING) == value(after, rollback.ACCOUNTING) - 324
    assert read(released, stop.x[19], 384) == bytes(384)
    assert value(released, B + 0x7ad5e60) == value(bound, B + 0x7ad5e60)
    stats = value(bound, B + 0x7ad5e60)
    assert value(released, stats + 8) == value(bound, stats + 8) + 384
    return dict(errno=errno, si_opencount=0, final_references=[0, 0, 0], retry=False,
                typed_frees=[464, 416, 96], registration_count=[2, 1], diagnostic=hex(stop.pc),
                after_diagnostic=dict(request_bytes=324, slot_bytes=384, errno=result,
                                      component_return=hex(final.pc)))


def check(live=LIVE):
    with TemporaryDirectory(prefix='apfs-decline-') as tmp:
        lib = library(tmp, extra=('open_put', 'open_unwind', 'vnode_open_error_result',
                                  'open_error_caller'))
        bind(lib)
        media_call = media.build(tmp)
        cases = registration.prepare_cases(lib, live)
        levels = {case[3].level_after for case in cases.values()}
        assert len(levels) == 1
        candidate = media_open.check(root=live, request=levels.pop())['candidate']
        kernels = {build: KC(path) for build, path in KERNELS.items()}
        records = images(kernels)
        runs = {}
        for name, case in cases.items():
            start = begin(lib, live, name, case, records, media_call, candidate)
            runs[name] = {build: run_case(lib, kernel, *start) for build, kernel in kernels.items()}
    return dict(status='PASS_APFS_NX_OPEN_FAILURE', cases=runs,
                supplied=['lookup vnode', 'uncontended devsw stock', 'registered d_open route',
                          'client and devfs identities', 'provider refusal', 'saved vn_dealloc_level',
                          'matching typed free views', 'independent diagnostic completion'])


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--live', type=Path, default=LIVE)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    report = check(args.live)
    if args.output:
        args.output.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(report['status'], list(report['cases']))
    print(report['cases']['vm/target'])
