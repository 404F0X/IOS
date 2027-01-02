"""Ordinary cpu_init tail: fixed PMCs and the real software KPC query."""
from __future__ import annotations

from pmap_bootstrap_cpu_selection_check import B, boot, save, section

ENTRY, KPC, RETURN = (B + n for n in (0x81679AC, 0x812C5E8, 0x814FABC))
MODES, ENABLE = (B + n for n in (0x81679C8, 0x81679E0))
CPU = B + 0xAB4C630
READS = {
    B + 0x81679C8: (0xD539F108, "pmcr1_el1"),
    B + 0x81679E0: (0xD539F008, "pmcr0_el1"),
}
WRITES = {
    B + 0x81679BC: (0xD51AF008, "pmc0"),
    B + 0x81679C4: (0xD51AF108, "pmc1"),
    B + 0x81679D4: (0xD519F108, "pmcr1_el1"),
    B + 0x81679D8: (0xD519F748, "pmcr1_el12"),
    B + 0x8167A80: (0xD519F008, "pmcr0_el1"),
}
REGISTERS = READS | WRITES
# Actual bytes consumed by the software query. The target reads only the
# low byte of kpc_pm_pmc_mask, so no adjacent unused BSS bytes are declared.
MUTABLE_STORAGE = ((B + 0xABEA000, 17), (B + 0xABEBE20, 4), (B + 0xABEBE28, 8))


def bind(k, out):
    """Return (words, decoded, cold), writing arm-cpu-tail-source.json.

    Fill missing KPC compiler storage only. Existing values and origins win;
    the software query computes the live state and noncold configurations
    stop at their actual branch. CPU snapshots and PMCR inputs are inherited.
    READS use action 8; WRITES use action 32 and consume actual X8.
    """
    out.mkdir(parents=True, exist_ok=True)
    words, decoded, source = boot.dt.vr.source(k, [ENTRY, KPC])
    assert len(words) == 56 + 39
    for pc, (word, name) in REGISTERS.items():
        assert int.from_bytes(words[pc], "little") == word
        assert decoded[pc][0] == ("mrs" if pc in READS else "msr")
    cold, declarations = {}, []
    for address, size in MUTABLE_STORAGE:
        data, proof = section(k, address, size)
        assert proof["zero_fill"] and data == bytes(size)
        cold.update(enumerate(data, address))
        declarations.append(dict(address=address, bytes=size, data=data.hex(), source=proof,
                                 role="actual KPC software-state compiler declaration; fill absent bytes only"))
    save(out / "arm-cpu-tail-source.json", dict(
        build="21G93", entry=ENTRY, expected_input_X0=CPU, expected_caller_LR=RETURN,
        resume_entries={str(ENTRY): "arm_cpu_tail", str(MODES): "arm_cpu_tail_modes",
                        str(ENABLE): "arm_cpu_tail_enable"},
        staged_stops=[MODES, ENABLE, RETURN],
        public=["osfmk/arm64/monotonic_arm64.c:187..196,225..265,1245..1274",
                "osfmk/kern/kpc_common.c:58..64,229..289", "osfmk/arm64/kpc.c:201..202,509..520"],
        functions=source["functions"], declarations=declarations,
        mutable_storage=MUTABLE_STORAGE, declared_bytes=len(cold),
        mutable_overlap_policy="fill missing bytes only; preserve existing runtime values and typed origins",
        software_fields=[dict(address=B + a, bytes=n, name=name) for a, n, name in (
            (0xABEA000, 8, "kpc_pm_handler"), (0xABEA008, 4, "force_all_ctrs"),
            (0xABEA00C, 4, "kpc_pm_has_custom_config"), (0xABEA010, 1, "consumed low byte of kpc_pm_pmc_mask"),
            (0xABEBE20, 4, "kpc_running_classes"), (0xABEBE28, 8, "kpc_running_cfg_pmc_mask"))],
        registers={str(pc): dict(word=word, register=name, action=8 if pc in READS else 32,
                                  actual_assembly=decoded[pc]) for pc, (word, name) in REGISTERS.items()},
        inherited_snapshots=[[CPU + 0x240, 8], [CPU + 0x248, 8]],
        CPU_or_thread_storage_admitted=False, hardware_values_supplied=False,
        normal=dict(instructions=61, reads=10, writes=2, actions=9,
                    kpc_query_result=0, X0=0, NZCV=6, return_pc=RETURN,
                    system_writes=[dict(pc=B + 0x81679BC, name="pmc0", value="actual CPU+240"),
                                   dict(pc=B + 0x81679C4, name="pmc1", value="actual CPU+248"),
                                   dict(pc=B + 0x81679D4, name="pmcr1_el1", value="actual PMCR1_EL1 | 0x03030303"),
                                   dict(pc=B + 0x81679D8, name="pmcr1_el12", value="same produced PMCR1 value"),
                                   dict(pc=B + 0x8167A80, name="pmcr0_el1", value="actual PMCR0_EL1 | 0x07003403")],
                    caller="restore typed FP/LR and incoming SP; actual RETAB via action 18"),
        noncold_boundary=B + 0x81679F8,
        words=[[pc, raw.hex(), *decoded[pc]] for pc, raw in sorted(words.items())]))
    return words, decoded, cold
