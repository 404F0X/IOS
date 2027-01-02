"""One isolated first-open/last-close lifetime with two explicit lower outcomes.

Every transition consumes the preceding C output. The successful path still
uses the archived vn_open/lookup, inventory and APFS middle frames. No driver
object is registered and no provider is called. The original client-less
MinorSlot and the pending provider result remain separate observations.
"""
import argparse
import ctypes as C
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM
from unicorn import arm64_const as arm

import apfs_nx_minor_reference_check as registration
import apfs_nx_dkopen_outcome_reference_check as outcome
import apfs_nx_dkclose_balance_reference_check as last
import apfs_nx_media_balance_reference_check as media
import apfs_nx_mount_error_reference_check as mount
from apfs_nx_minor_reference_check import HERE, LIVE, KERNELS, KC, B, BUCKET, bsd, media_open
from apfs_nx_mount_error_reference_check import opening, spec, value

CLOSE_WINDOWS = (last.OLD_ACCESS, *last.UPDATE_WORDS, last.CLIENT, last.MEDIA,
                 last.KEEP_SLOT_WORDS, last.CLOSE_ARGS, last.RETURN_ZERO)
SPEC_DECISION = B + 0x81e0ce8
UNLOCK_CALL = B + 0x81e0cf8
COUNT_BRANCH = B + 0x81e0ddc


def library(tmp, extra=()):
    shared = Path(tmp) / 'lifetime.so'
    names = ('minor', 'dkopen', 'service_identity', 'dkopen_outcome', 'dkclose_balance',
             'vnode_open', 'spec_close', 'mount_error', *extra)
    subprocess.run(['gcc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-O2', '-shared', '-fPIC',
                    *(HERE / f'apfs_nx_{name}_reference.c' for name in names), '-o', shared],
                   check=True)
    lib = C.CDLL(str(shared))
    for module in (registration, mount, outcome, last):
        module.bind(lib)
    return lib


def decision(kc, saved, result):
    """Run just the d_open decision and, on refusal, the saved errno moves."""
    cpu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    cpu.mem_map(SPEC_DECISION & ~0xfff, 4096)
    for pc in range(SPEC_DECISION, B + 0x81e0d08, 4):
        cpu.mem_write(pc, kc.word(pc)[0])
    cpu.reg_write(arm.UC_ARM64_REG_X0, result.errno)
    cpu.reg_write(arm.UC_ARM64_REG_X21, saved.dev)
    stop = UNLOCK_CALL if result.errno else COUNT_BRANCH
    cpu.emu_start(SPEC_DECISION, stop, count=6)
    assert cpu.reg_read(arm.UC_ARM64_REG_PC) == stop
    if result.errno:
        assert cpu.reg_read(arm.UC_ARM64_REG_X0) == saved.dev
        assert cpu.reg_read(arm.UC_ARM64_REG_X1) == saved.device_type
        # Preserve the external unlock boundary. Check the caller's separate
        # return move from x23, independent of the service's return register.
        assert cpu.reg_read(arm.UC_ARM64_REG_X23) == result.errno
        cpu.emu_start(UNLOCK_CALL + 4, B + 0x81e0d08, count=3)
        assert cpu.reg_read(arm.UC_ARM64_REG_PC) == B + 0x81e0d08
        assert cpu.reg_read(arm.UC_ARM64_REG_X0) == result.errno


def refused(lib, live, sample, actor, saved, result):
    config, state = opening.open_snapshot(lib, live, sample, actor, d_open_result=result.errno)
    assert config.vnode == saved.vnode and config.d_open_result == 16 and config.vn_open_result == -1
    info = value(state, config.vnode + 0x78)
    assert value(state, info + 0x18, 4) == saved.dev
    assert value(state, info + 0x1c, 4) == 0 and not value(state, info + 0x10) & 1
    # There is still one outstanding GET. Do not consume the success-only
    # REF/PUBLISH/PUT records or pretend to know the entire failure unwind.
    assert [value(state, config.vnode + off, 4) for off in (0x60, 0x64, 0xb0)] == [0, 1, 0]
    return dict(d_open=config.d_open_result, si_opencount=0, iocount=1, mounted=False,
                continuation='spec_open unlock arguments', vn_open_return=None)


def accepted(lib, media_call, live, sample, actor, case, candidate, opened, pending_close):
    cfg, slot, saved, request, details = case
    root = live / 'apfs-nx-volume-close' / sample
    handoff, _ = mount.close_entry(lib, live, sample, actor, d_open_result=opened.errno)
    entry, inputs, state, regions = spec.prepare(root, actor, handoff)
    stop, events = spec.model(lib, inputs, state, regions, None)
    assert not stop.returned and stop.driver == last.DRIVER and inputs.vnode == saved.vnode
    dev, flags, device_type, proc = stop.driver_args
    assert dev == slot.dev and device_type == saved.device_type and proc
    assert flags == inputs.flags
    count_before = value(state, regions['specinfo'][0] + 0x1c, 4)
    count_after = struct.unpack_from('<I', events[6]['specinfo'], 0x1c)[0]
    assert (count_before, count_after) == (1, 0)
    closed = last.project(lib, opened.record, dev=dev, preferred_block_size=cfg.preferred_size,
                          device_type=device_type)
    assert closed.call_ready and (closed.media, closed.client) == (request.media, request.client)
    assert closed.previous_access == pending_close['open']['state']['client_level']
    assert bytes(closed.slot) == bytes(slot.slot)
    # Only supply the final provider condition once dkclose has produced its
    # arguments. The C media simulator recomputes its two transitions together.
    finished = media.invoke(media_call, candidate, open_provider=True, open_return=True,
                            close_provider=True, open_options=request.options,
                            close_options=closed.options)
    assert finished['open'] == pending_close['open']
    assert pending_close['close']['status'] == 'pending' and finished['close']['status'] == 'completed'
    final_media = finished['close']['state']
    assert final_media['client_count'] == final_media['media_level'] == final_media['open_property'] == 0
    assert final_media['register_pending'] == 1
    code = closed.errno_after_completion
    snapshots, spans = mount.run_control(lib, entry, inputs, state, regions, code)
    assert snapshots['closed'][2][0] == code and snapshots['return'][2][0] == details['eligibility_errno']
    for label, snapshot in snapshots.items():
        mount.compare(root, actor, 'ok-' + label, snapshot, spans, entry['sp'])
    return closed, dict(d_open=opened.errno, d_close=code, open_flags=saved.flags,
                        close_flags=flags, si_opencount=[0, count_before, count_after],
                        bdev_opens=[request.bdev_count_before, request.bdev_count_after,
                                    closed.remaining_open_count],
                        media_after_open=finished['open']['state'], media_after_close=final_media,
                        slot_round_trip=bytes(closed.slot) == bytes(slot.slot),
                        vfs_return=snapshots['return'][2][0])


def run_case(lib, media_call, live, name, case, candidate):
    sample, actor = name.split('/')
    _, slot, saved, request, _ = case
    prior = bytes(slot.slot)
    assert request.level_after == candidate['request']
    at_provider = media.invoke(media_call, candidate, open_options=request.options)
    assert at_provider['open']['return'] is None and at_provider['close']['status'] == 'not_started'
    projections = {}
    for supplied in (False, True):
        path = media.invoke(media_call, candidate, open_provider=True, open_return=supplied,
                            open_options=request.options)
        result = outcome.project(lib, prior, request, media_opened=path['open']['return'])
        assert result.request_ready
        projections[supplied] = result
        if not supplied:
            assert result.record == prior and path['close']['status'] == 'not_started'
            rejected = refused(lib, live, sample, actor, saved, result)
        else:
            assert result.errno == 0 and result.record == result.call_record
            closed, success = accepted(lib, media_call, live, sample, actor, case, candidate, result, path)
    assert projections[False].call_record == projections[True].call_record
    return projections, closed, dict(rejected=rejected, accepted=success)


def compare_kernel(lib, kernel, cases, results):
    kc = KC(kernel)

    def windows(bounds):
        return {pc: kc.word(pc)[0] for start, end in bounds for pc in range(start, end, 4)}

    prepare = windows(bsd.SLICES)
    response = windows(outcome.SLICES)
    close = windows(CLOSE_WINDOWS)
    comparisons = {}
    for name, case in cases.items():
        cfg, slot, saved, request, _ = case
        projections, closed, _ = results[name]
        count = registration.compare(lib, kc, prepare, case)
        for accepted_open, result in projections.items():
            outcome.compare_words(response, saved, bytes(slot.slot), request, BUCKET, accepted_open, result)
            decision(kc, saved, result)
        last.compare_words(close, BUCKET, projections[True].record, cfg.preferred_size,
                           saved.device_type, closed)
        comparisons[name] = dict(registration_instructions=count, spec_decisions=2, last_close=1)
    return comparisons


def check(live=LIVE):
    with TemporaryDirectory(prefix='apfs-lifetime-') as tmp:
        lib = library(tmp)
        media_call = media.build(tmp)
        cases = registration.prepare_cases(lib, live)
        levels = {case[3].level_after for case in cases.values()}
        assert len(levels) == 1
        candidate = media_open.check(root=live, request=levels.pop())['candidate']
        results = {name: run_case(lib, media_call, live, name, case, candidate)
                   for name, case in cases.items()}
        builds = {build: compare_kernel(lib, kernel, cases, results)
                  for build, kernel in KERNELS.items()}
    return dict(status='PASS_APFS_NX_MEDIA_LIFECYCLE', builds=builds, candidate=candidate,
                cases={name: result[2] for name, result in results.items()},
                external=['client/name/devfs identities', 'provider presence and open return',
                          'provider close completion', 'path resolution and successful vn_open',
                          'APFS teardown frame and allocator inventory'],
                observed_open_return=None, observed_close_return=None)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--live', type=Path, default=LIVE)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    result = check(args.live)
    if args.output:
        args.output.write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    print(result['status'], list(result['builds']), list(result['cases']))
    print(result['cases']['vm/target'])
