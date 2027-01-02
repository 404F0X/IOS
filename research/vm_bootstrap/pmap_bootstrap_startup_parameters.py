"""21G93 zone_tunables_fixup and parse_bsd_args callback bindings."""
from __future__ import annotations

from pmap_bootstrap_cpu_selection_check import B, boot, save, section

ZONE, PARAMETERS = B + 0x87324FC, B + 0x84156D4
RETURN = B + 0x8730CF4
MUTABLE_STORAGE = (
    (B + 0xAB2E26C, 4),  # zone_map_jetsam_limit
    (B + 0x79D3A90, 4),  # zone_exhausted_timeout
    (B + 0x7A7F640, 4),  # boothowto
    (B + 0xAB9A0A8, 8),  # max_nbuf_headers, customnbuf
    (B + 0xAB9A87C, 4),  # darkboot
)


def bind(k, out):
    """Return (words, decoded, cold), saving parameters-source.json proof.

    Parser instructions are supplied by the caller. Mutable compiler storage
    fills absent backing only; preserve all existing live bytes and origins.
    Immutable argument names must agree with any already admitted bytes.
    The live BootArgs pointer, Revision/bootFlags, canary and stack are inherited.
    """
    out.mkdir(parents=True, exist_ok=True)
    words, decoded, source = boot.dt.vr.source(k, [ZONE, PARAMETERS])
    assert len(words) == 42 + 73
    cold, declarations = {}, []
    rows = (
        (B + 0xAB2E26C, 4, "mutable zone_map_jetsam_limit compiler declaration", bytes.fromhex("5f000000")),
        (B + 0x79D3A90, 4, "mutable zone_exhausted_timeout compiler declaration", bytes.fromhex("88130000")),
        (B + 0x7A7F640, 4, "mutable boothowto compiler declaration", bytes(4)),
        (B + 0xAB9A0A8, 8, "mutable max_nbuf_headers/customnbuf compiler declarations", bytes(8)),
        (B + 0xAB9A87C, 4, "mutable darkboot compiler declaration; real callback writes it", bytes(4)),
        (B + 0x7052855, 8, "immutable wdt and zet argument names", b"wdt\0zet\0"),
        (B + 0x70AAE1B, 3, "immutable -s argument name", b"-s\0"),
        (B + 0x70868FA, 8, "immutable -x and nbuf argument names", b"-x\0nbuf\0"),
    )
    for address, size, role, expected in rows:
        data, proof = section(k, address, size)
        assert data == expected
        cold.update(enumerate(data, address))
        declarations.append(dict(address=address, bytes=size, data=data.hex(), role=role, source=proof))
    save(out / "parameters-source.json", dict(
        build="21G93", entries=dict(zone_tunables_fixup=ZONE, parse_bsd_args=PARAMETERS),
        runtime_return="inherited caller X30, normally K+8730CF4",
        functions=source["functions"],
        public=["osfmk/kern/zalloc.c:527..528,5013..5030,9989..10014",
                "bsd/kern/bsd_init.c:1201..1231"],
        declarations=declarations, declared_bytes=len(cold), mutable_storage=MUTABLE_STORAGE,
        mutable_overlap_policy="fill missing bytes only; retain existing live values and typed origins",
        immutable_overlap_policy="existing bytes must match the actual KC",
        inherited_dependencies=dict(parser=B + 0x870136C, BootArgs_pointer=B + 0x7AD5568,
                                    BootArgs_Revision_offset=0, BootArgs_bootFlags_offset=0x470,
                                    stack_guard=B + 0xAB4D000, stack="live caller stack backing"),
        architecture_actions=[17, 18], external_canary_failure=B + 0x7FC826C,
        normal_CPU6=dict(command_line="cpumask=64", BootArgs_Revision=0,
                         zone=dict(parser_names=["wdt"], zone_map_jetsam_limit=95,
                                   zone_exhausted_timeout=5000, X0=0, NZCV=0),
                         parameters=dict(public_function="parse_bsd_args", parser_names=["-s", "-x", "nbuf"],
                                         boothowto=0, max_nbuf_headers=0, customnbuf=0,
                                         darkboot=0, X0=0, NZCV=6),
                         normal_global_writes=[[B + 0x84157C8, B + 0xAB9A87C, 4, 0]]),
        caller_registers="X19/X20/FP/LR and SP are restored with their own origins",
        supplied_parser_results=0, runtime_guard_or_BootArgs_redeclared=False,
        words=[[pc, value.hex(), *decoded[pc]] for pc, value in sorted(words.items())]))
    return words, decoded, cold
