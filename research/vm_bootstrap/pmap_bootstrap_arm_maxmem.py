"""Bind ordinary arm_init maxmem/default-memory selection and PE_get_default."""
from __future__ import annotations

from pmap_bootstrap_cpu_selection_check import B, boot, save, section

ENTRY, HANDOFF, DEFAULT = (B + n for n in (0x814FAC0, 0x814FB4C, 0x8701AE0))
ACK_TIMEOUT, IMMEDIATE_NMI = B + 0xAB81B38, B + 0xAB81EC4
MUTABLE_STORAGE = ((ACK_TIMEOUT, 8), (IMMEDIATE_NMI, 4))
ROUTES = {
    ENTRY: "arm_maxmem",
    B + 0x814FAF8: "arm_maxmem_after_default",
    B + 0x814FB14: "arm_maxmem_finish",
    DEFAULT: "arm_maxmem_default",
    B + 0x8701B20: "arm_maxmem_default_lookup",
    B + 0x8701B50: "arm_maxmem_default_property",
    B + 0x8701B7C: "arm_maxmem_default_iokit",
    B + 0x8701B94: "arm_maxmem_default_copied",
}
INHERITED_INPUTS = (
    ("X20", "live arm_init register; [X20+0x568] is the BootArgs pointer"),
    ("X21", "live arm_init register pointing to RTClockData.rtc_sec_divisor"),
    ("SP", "live arm_init frame, including output locals +0x38 and +0x3c"),
    (B + 0x7AD53D8, "DT base published by the actual tree producer"),
    (B + 0x7AD53E8, "DT end published by the actual tree producer"),
    ("DT RAM", "the actual published CPU6 combined tree, including /defaults"),
    ("stack/PAC", "live caller and nested parser/DT stack backing, typed spills, IB key/control"),
)


def bind(k, out):
    """Return words, decoded, cold; external tunable and DT binders are separate.

    Mutable declarations fill missing bytes only: retain upstream live values
    and typed origins. Immutable literal overlaps must match actual KC bytes.
    All DT results and nested returns come from the real registered services.
    """
    out.mkdir(parents=True, exist_ok=True)
    words, decoded, source = boot.dt.vr.source(k, [DEFAULT])
    assert len(words) == 51 and max(words) == B + 0x8701BA8
    cs = boot.dt.Cs(boot.dt.CS_ARCH_ARM64, boot.dt.CS_MODE_ARM)
    caller_source = []
    for pc in range(ENTRY, HANDOFF, 4):
        raw, proof = k.word(pc)
        op = next(cs.disasm(raw, pc))
        words[pc] = raw
        decoded[pc] = (op.mnemonic, op.op_str)
        if pc in (ENTRY, HANDOFF - 4):
            caller_source.append(dict(pc=pc, source=proof))
    assert len(words) == 86
    cold, declarations = {}, []
    for address, expected, role, mutable in (
        (B + 0x705B580, b"maxmem\0hw.memsize\0immediate_NMI\0", "three immutable bootarg/property names", False),
        (B + 0x70AF8DC, b"/defaults\0", "immutable DT lookup path", False),
        (ACK_TIMEOUT, bytes(8), "xcall_ack_timeout_abstime compiler storage", True),
        (IMMEDIATE_NMI, bytes(4), "force_immediate_debug_halt compiler storage", True),
    ):
        data, proof = section(k, address, len(expected))
        assert data == expected, role
        cold.update(enumerate(data, address))
        declarations.append(dict(address=address, bytes=len(data), role=role,
                                 data=data.hex(), mutable=mutable, source=proof))
    save(out / "arm-maxmem-source.json", dict(
        build="21G93", entry=ENTRY, handoff=HANDOFF,
        functions=source["functions"], caller_source=caller_source,
        public=["osfmk/arm64/sptm/arm_init_sptm.c:731..773",
                "pexpert/gen/bootargs.c:507..552"],
        routes=ROUTES, declarations=declarations,
        mutable_storage=MUTABLE_STORAGE, inherited_inputs=INHERITED_INPUTS,
        mutable_overlap_policy="fill absent bytes only; retain all live values and typed origins",
        immutable_overlap_policy="actual literal bytes must agree",
        external_binders=["tunable_parser@870136C", "SecureDTLookupEntry@8700A50",
                          "SecureDTGetProperty@8700D6C"],
        calls=[dict(pc=B + call, target=B + target, return_PC=B + ret)
               for call, target, ret in (
                   (0x814FADC, 0x870136C, 0x814FAE0),
                   (0x814FAF4, 0x8701AE0, 0x814FAF8),
                   (0x814FB48, 0x870136C, 0x814FB4C),
                   (0x8701B1C, 0x8700A50, 0x8701B20),
                   (0x8701B4C, 0x8700D6C, 0x8701B50),
                   (0x8701B78, 0x85F25FC, 0x8701B7C),
                   (0x8701B90, 0x7FC0A50, 0x8701B94))],
        strict_external_boundaries=[B + 0x85F25FC, B + 0x7FC0A50],
        normal_CPU6=dict(command_line="cpumask=64", rtc_sec_divisor=24000000,
                         defaults="lookup the live /defaults; absent hw.memsize returns zero",
                         X19_if_hw_memsize_absent=0,
                         ack_timeout_address=ACK_TIMEOUT, ack_timeout_value=144000000,
                         immediate_NMI="unmatched bootarg leaves the inherited output value",
                         stop=HANDOFF, instruction_at_handoff="MSR PAN,#1, not executed"),
        words=[[pc, value.hex(), *decoded[pc]] for pc, value in sorted(words.items())]))
    return words, decoded, cold
