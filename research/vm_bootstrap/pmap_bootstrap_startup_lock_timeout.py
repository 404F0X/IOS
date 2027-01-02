"""Bind 21G93 ml_init_lock_timeout and its own cold compiler storage."""
from __future__ import annotations

import struct

from pmap_bootstrap_cpu_selection_check import B, boot, save, section

ENTRY, RETURN = B + 0x8736B94, B + 0x8730CF4
LOCK, TICKET, MUTEX = B + 0x7A64CD8, B + 0x7A64CE0, B + 0x7A64CE8
USEC, LOW, HIGH = B + 0xAB81CA8, B + 0xAB81CB0, B + 0xAB81CB8
RTC, BOOTARGS, NAMES = B + 0xAB28000, B + 0x7AD5568, B + 0x705CD29
CACHE_BASE = B + 0x7004000
# Live producer bytes and typed origins always win in these ranges. Only
# USEC..HIGH's own compiler storage is admitted as cold by this binding.
MUTABLE_STORAGE = ((LOCK, 24), (USEC, 24))
INHERITED_INPUTS = (
    (BOOTARGS, 8, "BootArgs pointer; its command line at +0x6c is live cpumask=64"),
    (RTC, 4, "live RTClockData.rtc_sec_divisor, 24000000 Hz"),
    (LOCK, 8, "record 246 machine_timeout_init output, default 6000000 ticks"),
    (TICKET, 8, "record 244 machine_timeout_init output, default 3000000 ticks"),
    (MUTEX, 8, "record 247 machine_timeout_init output, default 240 ticks"),
)


def bind(k, out):
    """Return (words, decoded, cold); the caller supplies tunable_parser.

    Fill missing mutable storage only, retaining existing live bytes/origins.
    Existing immutable name bytes must match the KC. The timeout inputs,
    rtclock divisor, BootArgs, and callback/parser stacks are inherited; their
    static zero declarations are never admitted as a substitute for producers.
    """
    out.mkdir(parents=True, exist_ok=True)
    words, decoded, source = boot.dt.vr.source(k, [ENTRY])
    assert len(words) == 123 and max(words) == B + 0x8736D7C
    cold, declarations = {}, []
    for address, size, role, expected in (
        (NAMES, 35, "immutable four legacy bootarg names", b"slto_us\0tlto_us\0mtxspin\0max_wfe_us\0"),
        (USEC, 24, "mutable LockTimeOutUsec, low_MutexSpin, high_MutexSpin compiler storage", bytes(24)),
    ):
        data, proof = section(k, address, size)
        assert data == expected
        if address == USEC:
            assert proof["zero_fill"]
        cold.update(enumerate(data, address))
        declarations.append(dict(address=address, bytes=size, data=data.hex(), role=role, source=proof))

    # These are provenance for mandatory upstream publications, not cold RAM.
    upstream = []
    for record, argument, output, default, name in (
        (244, B + 0xAB301E8, TICKET, 3000000, b"ticket-lock"),
        (246, B + 0xAB301A8, LOCK, 6000000, b"lock"),
        (247, B + 0xAB30228, MUTEX, 240, b"mutex-spin"),
    ):
        raw, proof = section(k, argument, 64)
        pointer, actual_default, unit = struct.unpack_from("<QQQ", raw)
        assert pointer and not pointer >> 63 and not (pointer >> 30) & 3
        assert (pointer >> 32) & 0x7FFFF == 0
        assert CACHE_BASE + (pointer & 0x3FFFFFFF) == output
        assert (actual_default, unit) == (default, 0)
        assert raw[24:50].split(b"\0", 1)[0] == name
        assert struct.unpack_from("<Q", raw, 56)[0] == 0
        upstream.append(dict(record=record, callback=B + 0x8033060,
                             spec=argument, output=output, default=default,
                             unit_scale=unit, name=name.decode(), raw=raw.hex(),
                             source=proof, admitted_as_cold=False))

    save(out / "lock-timeout-source.json", dict(
        build="21G93", entry=ENTRY, runtime_return="inherited caller X30, normally K+8730CF4",
        public=["osfmk/arm64/machine_routines.c:107..115,639..701",
                "osfmk/kern/startup.h:471..486"],
        functions=source["functions"], declarations=declarations,
        mutable_storage=MUTABLE_STORAGE, inherited_inputs=INHERITED_INPUTS,
        mutable_overlap_policy="fill absent bytes only; retain live values and typed origins",
        immutable_overlap_policy="existing name bytes must match the KC",
        upstream_timeout_declarations=upstream,
        parser=dict(entry=B + 0x870136C, implementation="shared tunable_parser(h)",
                    names=["slto_us", "tlto_us", "mtxspin", "max_wfe_us"],
                    return_PCs=[B + x for x in (0x8736BF0, 0x8736C90, 0x8736CF0, 0x8736D68)]),
        normal_CPU6=dict(command_line="cpumask=64", rtc_sec_divisor=24000000,
                         required_inputs=[[LOCK, 6000000], [TICKET, 3000000], [MUTEX, 240]],
                         global_writes=[[B + 0x8736C6C, USEC, 8, 250000],
                                        [B + 0x8736CC8, TICKET, 8, 3000000],
                                        [B + 0x8736D34, LOW, 8, 240],
                                        [B + 0x8736D3C, HIGH, 8, 240]],
                         mutex_reads=[B + 0x8736D28, B + 0x8736D2C],
                         final_local_max_wfe_us=500, X0=0,
                         caller_registers="restore X19..X24/FP/LR and SP with their typed origins"),
        target_build_detail="after max_wfe_us parser return the actual KC immediately restores and returns; no ml_wfe_hint_max_interval publication occurs",
        architecture_actions=[17, 18], parser_returns_supplied_by_host=0,
        words=[[pc, value.hex(), *decoded[pc]] for pc, value in sorted(words.items())]))
    return words, decoded, cold
