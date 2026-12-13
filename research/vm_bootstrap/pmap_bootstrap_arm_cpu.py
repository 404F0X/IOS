"""Bind cpu_init through cache/debug identification without hardware fixtures."""
from __future__ import annotations

from pmap_bootstrap_cpu_selection_check import B, boot, save, section

ENTRY, AFTER_CACHE, CACHE, TAIL = (B + n for n in (0x8152FBC, 0x8153064, 0x8154464, 0x81679AC))
CPU, THREAD = B + 0xAB4C630, B + 0xAC15D88
CPUID, DEBUG, MVFP, CONFIGURED = (B + n for n in (0x7A64C54, 0xABEB9C8, 0xABEB9D0, 0xABEBE38))
REGISTERS = {
    B + 0x8152FD8: (0xD538D088, "tpidr_el1"),
    B + 0x8153034: (0xD5380008, "midr_el1"),
    B + 0x8153064: (0xD5380508, "id_aa64dfr0_el1"),
}
# These are this component's own compiler declarations only. All CPU/thread
# bytes, including the nonzero live cpu_sleep_token, are inherited unchanged
# until their corresponding target instructions consume or publish them.
MUTABLE_STORAGE = ((CPUID, 4), (DEBUG, 20), (CONFIGURED, 1))


def bind(k, out):
    """Return (words, decoded, cold), writing arm-cpu-source.json proof.

    Mutable declarations fill absent storage only, preserving live values and
    origins. Existing immutable constants must agree. No CPU/thread storage
    and no architectural register value is admitted by this binding.
    """
    out.mkdir(parents=True, exist_ok=True)
    words, decoded, source = boot.dt.vr.source(k, [ENTRY])
    assert len(words) == 92 and max(words) == B + 0x8153128
    for pc, (word, name) in REGISTERS.items():
        assert int.from_bytes(words[pc], "little") == word
        assert decoded[pc] == ("mrs", "x8, " + name)
    cold, declarations = {}, []
    for address, size, expected, role in (
        (B + 0x700D958, 8, bytes.fromhex("0000004400000000"), "immutable timer queue initializer; already present in CPU6 parent"),
        (B + 0x700DBA8, 8, bytes.fromhex("ecfffffff4ffffff"), "immutable SIMD shift lanes -20/-12 for WRPs/BRPs"),
        (CPUID, 4, bytes(4), "cpuid_cpu_info compiler declaration; actual MIDR with architecture nibble set to 0xD produces it"),
        (DEBUG, 8, bytes(8), "cpuid_debug_info compiler declaration; real DFR0 fields determine its conditional write"),
        (MVFP, 12, bytes(12), "cpuid_mvfp_info compiler declaration; actual target publishes three u32 ones"),
        (CONFIGURED, 1, bytes(1), "actually consumed byte of kpc_configured compiler declaration (public initial value zero)"),
    ):
        data, proof = section(k, address, size)
        assert data == expected
        cold.update(enumerate(data, address))
        declarations.append(dict(address=address, bytes=size, data=data.hex(), role=role, source=proof))
    save(out / "arm-cpu-source.json", dict(
        build="21G93", entry=ENTRY, after_cache=AFTER_CACHE, cache_entry=CACHE, tail_entry=TAIL,
        public=["osfmk/arm64/cpu.c:689..751", "osfmk/arm/cpuid.c:90..104",
                "osfmk/arm/machine_cpuid.c:74..102", "osfmk/arm64/kpc.c:203,949..962"],
        functions=source["functions"], registers={str(pc): [word, name] for pc, (word, name) in REGISTERS.items()},
        declarations=declarations, declared_bytes=len(cold), mutable_storage=MUTABLE_STORAGE,
        mutable_overlap_policy="fill absent bytes only; retain live values and typed origins",
        immutable_overlap_policy="actual KC constants must agree with existing bytes",
        inherited_inputs=dict(thread=THREAD, thread_cpu_data_field=THREAD + 0x1A0,
                              CPU=CPU, cpu_type=[CPU + 4, 4],
                              caller_LR=B + 0x814FABC,
                              CPU_data="all bytes inherited; no cold CPU/template replacement",
                              cpu_sleep_token=[CPU + 0x1D4, 4, "live cpu_data_init value 0x50535553"]),
        prefix_writes=dict(cpu_type=0x0100000C,
                           queue_self=[CPU + 0x110, CPU + 0x110],
                           queue_constant=[CPU + 0x138, 0x44000000],
                           queue_zero=CPU + 0x120,
                           deadline_pair=[CPU + 0x140, 0x144, 0xFFFFFFFFFFFFFFFF],
                           cpuid="(actual MIDR_EL1 & 0xfff0ffff) | 0x000d0000",
                           mvfp_u32=[1, 1, 1], cache_call_LR=AFTER_CACHE),
        after_cache_writes=dict(debug_info="if DFR0[3:0] != 0: u32[(DFR0>>20 & 15)+1, (DFR0>>12 & 15)+1]",
                               cpu_subtype="1 for architecture 0xC; 2 for 0xD; unknown architecture stops at 8153110",
                               cpu_threadtype=0, wake_counter_offsets=[0x288, 0x298, 0x2A8],
                               cpu_running_offset=0x61, cpu_running=1,
                               cpu_sleep_token_last="copy actual CPU+1D4 to CPU+1D8, then clear CPU+1D4",
                               normal_tail_X0=CPU, normal_tail_LR=B + 0x814FABC,
                               normal_tail_NZCV=8),
        boundaries=dict(already_initialized=B + 0x81530C4, nonboot_CPU=B + 0x8153024,
                        unknown_subtype=B + 0x8153110, configured_KPC=B + 0x8168AB4),
        hardware_values_supplied=False, cache_return_supplied=False,
        words=[[pc, raw.hex(), *decoded[pc]] for pc, raw in sorted(words.items())]))
    return words, decoded, cold
